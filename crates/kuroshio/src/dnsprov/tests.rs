//! `plan()` 的單元測試：3.5 `reconcile()` 對帳情境（tests/ddns.rs）逐一改寫，結果要跟搬之前一樣

use super::*;

const CF: Settings = Settings {
    ttl: 1,
    proxied: Some(false),
};

/// Cloudflare 的記錄（自己的有標記）
fn rec(id: &str, content: &str, owned: bool) -> Rec {
    Rec {
        id: Some(id.into()),
        content: content.into(),
        ttl: 1,
        owned,
        extra: json!({ "proxied": false }),
    }
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn map(v: &[(&str, &str)]) -> HashMap<String, String> {
    v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn counts(v: &[(&str, u32)]) -> HashMap<String, u32> {
    v.iter().map(|(a, n)| (a.to_string(), *n)).collect()
}

fn none() -> HashMap<String, String> {
    HashMap::new()
}

/// （動作, 內容）：看起來跟 `/api/ddns` 的 `records[].action` 一樣
fn shape(p: &Plan) -> Vec<(String, String)> {
    p.ops
        .iter()
        .map(|o| {
            let a = match o {
                Op::Keep { .. } | Op::Update { kind: UpdKind::Mark, .. } => "unchanged",
                Op::Update { .. } => "updated",
                Op::Create { .. } => "created",
                Op::Delete { .. } => "deleted",
                Op::Kept { .. } | Op::Foreign { .. } | Op::Deferred(_) => "kept",
            };
            (a.to_string(), o.content().to_string())
        })
        .collect()
}

fn s(a: &str, c: &str) -> (String, String) {
    (a.to_string(), c.to_string())
}

/// create_skip_update：沒有 → 建立；一樣 → 不動；IP 變了 → 就地更新（不是刪掉再建）
#[test]
fn create_keep_update_in_place() {
    let p = plan(&[], &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert_eq!(shape(&p), vec![s("created", "203.0.113.5")]);
    assert!(!p.pending && p.has_writes());

    let have = [rec("R1", "203.0.113.5", true)];
    let p = plan(&have, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.5")]);
    assert!(!p.has_writes(), "一樣：不呼叫 API");

    let p = plan(
        &have,
        &set(&["203.0.113.77"]),
        true,
        &map(&[("203.0.113.77", "203.0.113.5")]),
        &HashMap::new(),
        3,
        CF,
    );
    assert_eq!(
        p.ops,
        vec![Op::Update {
            rec: have[0].clone(),
            content: "203.0.113.77".into(),
            kind: UpdKind::Content
        }]
    );
}

/// multiple_egresses_as_a_record_set：一個出口換 IP 只改它原本那一筆；出口不見了連續 3 次才刪；回來就歸零
#[test]
fn multiple_egresses() {
    let two = [rec("R1", "203.0.113.5", true), rec("R2", "198.51.100.7", true)];
    // wan1 換 IP（知道是哪個出口）：改 R1，wan2 的 R2 不動
    let p = plan(
        &two,
        &set(&["198.51.100.7", "203.0.113.88"]),
        true,
        &map(&[("203.0.113.88", "203.0.113.5")]),
        &HashMap::new(),
        3,
        CF,
    );
    assert_eq!(shape(&p), vec![s("unchanged", "198.51.100.7"), s("updated", "203.0.113.88")]);
    match &p.ops[1] {
        Op::Update { rec, .. } => assert_eq!(rec.id.as_deref(), Some("R1")),
        o => panic!("{o:?}"),
    }

    // wan2 不見了（另一個出口還在）：第 1、2 次保留，第 3 次刪除
    let now = [rec("R1", "203.0.113.88", true), rec("R2", "198.51.100.7", true)];
    let want = set(&["203.0.113.88"]);
    let mut misses = HashMap::new();
    for n in 1..=2 {
        let p = plan(&now, &want, true, &none(), &misses, 3, CF);
        assert_eq!(
            shape(&p),
            vec![s("unchanged", "203.0.113.88"), s("kept", "198.51.100.7")],
            "第 {n} 次"
        );
        assert!(p.pending);
        match &p.ops[1] {
            Op::Kept { note, .. } => assert_eq!(note, &format!("不在目前的出口上（{n} / 3 次後刪除）")),
            o => panic!("{o:?}"),
        }
        assert_eq!(p.misses, counts(&[("198.51.100.7", n)]));
        misses = p.misses;
    }
    let p = plan(&now, &want, true, &none(), &misses, 3, CF);
    assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.88"), s("deleted", "198.51.100.7")]);
    assert!(matches!(p.ops[1], Op::Delete { why: Why::Gone(3), .. }));
    assert!(p.misses.is_empty() && !p.pending);

    // 中途回來：計數歸零
    let p = plan(
        &now,
        &set(&["203.0.113.88", "198.51.100.7"]),
        true,
        &none(),
        &counts(&[("198.51.100.7", 2)]),
        3,
        CF,
    );
    assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.88"), s("unchanged", "198.51.100.7")]);
    assert!(p.misses.is_empty());
}

/// web_detection_per_interface、unknown_state_after_restart_does_not_rewrite：有出口偵測失敗時不刪、不改寫別的記錄，只補新的
#[test]
fn detection_failure_does_not_delete_or_rewrite() {
    // 重新啟動後（不記得上次的 IP）出口 b 問不到：舊的兩筆都保留，新 IP 另外建立
    let two = [rec("R1", "203.0.113.5", true), rec("R2", "198.51.100.7", true)];
    let p = plan(&two, &set(&["203.0.113.66"]), false, &none(), &counts(&[("203.0.113.5", 2)]), 3, CF);
    assert_eq!(
        shape(&p),
        vec![s("created", "203.0.113.66"), s("kept", "203.0.113.5"), s("kept", "198.51.100.7")]
    );
    assert!(p.pending);
    assert!(matches!(&p.ops[1], Op::Kept { note, .. } if note == "有出口這次偵測失敗，先保留"));
    assert_eq!(p.misses, counts(&[("203.0.113.5", 2)]), "計數不變");

    // 出口 a 換 IP、b 還是問不到（b 上次的 IP 保留在這一組裡）：只改 a 那一筆
    let p = plan(
        &two,
        &set(&["198.51.100.7", "203.0.113.66"]),
        false,
        &map(&[("203.0.113.66", "203.0.113.5")]),
        &HashMap::new(),
        3,
        CF,
    );
    assert_eq!(shape(&p), vec![s("unchanged", "198.51.100.7"), s("updated", "203.0.113.66")]);

    // 不知道是哪個出口換的、又有出口問不到：不拿舊記錄來改
    let one = [rec("R1", "203.0.113.5", true)];
    let p = plan(&one, &set(&["203.0.113.66"]), false, &none(), &HashMap::new(), 3, CF);
    assert_eq!(shape(&p), vec![s("created", "203.0.113.66"), s("kept", "203.0.113.5")]);
    // 都有明確結果：拿舊的那一筆來改
    let p = plan(&one, &set(&["203.0.113.66"]), true, &none(), &HashMap::new(), 3, CF);
    assert_eq!(shape(&p), vec![s("updated", "203.0.113.66")]);
}

/// legacy_takeover_and_foreign_records：舊版的記錄第一次接手；只補標記不算變更；設定被改掉改回來；別人的記錄不動
#[test]
fn takeover_mark_settings_and_foreign() {
    // 這個名稱還沒有自己的記錄：沒標記的舊記錄可以拿來改
    let legacy = [rec("R1", "203.0.113.1", false)];
    let p = plan(&legacy, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert!(matches!(&p.ops[0], Op::Update { kind: UpdKind::Content, rec, .. } if rec.content == "203.0.113.1"));

    // 內容一樣但沒標記：只補標記（算 unchanged，但要呼叫 API）
    let unmarked = [rec("R1", "203.0.113.5", false)];
    let p = plan(&unmarked, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert!(matches!(&p.ops[0], Op::Update { kind: UpdKind::Mark, .. }));
    assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.5")]);
    assert!(p.has_writes());

    // TTL 被改掉、代理被打開：改回設定的值
    let mut ttl = rec("R1", "203.0.113.5", true);
    ttl.ttl = 300;
    let p = plan(&[ttl], &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert!(matches!(
        &p.ops[0],
        Op::Update {
            kind: UpdKind::Settings,
            ..
        }
    ));
    let mut px = rec("R1", "203.0.113.5", true);
    px.extra = json!({ "proxied": true });
    let p = plan(&[px], &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert!(matches!(
        &p.ops[0],
        Op::Update {
            kind: UpdKind::Settings,
            ..
        }
    ));

    // 別人手動加的：跑再多次都不刪，IP 變了也不會改到它
    let mixed = [rec("R1", "203.0.113.5", true), rec("R2", "192.0.2.50", false)];
    let mut misses = HashMap::new();
    for _ in 0..4 {
        let p = plan(&mixed, &set(&["203.0.113.5"]), true, &none(), &misses, 3, CF);
        assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.5"), s("kept", "192.0.2.50")]);
        assert!(matches!(p.ops[1], Op::Foreign { .. }));
        assert!(!p.pending);
        misses = p.misses;
    }
    let p = plan(&mixed, &set(&["203.0.113.9"]), true, &none(), &misses, 3, CF);
    assert_eq!(shape(&p), vec![s("updated", "203.0.113.9"), s("kept", "192.0.2.50")]);
    assert!(matches!(&p.ops[0], Op::Update { rec, .. } if rec.id.as_deref() == Some("R1")));
}

/// pagination_over_100_records：已經有自己的那一筆，別人的 130 筆都沒動
#[test]
fn many_foreign_records() {
    let mut have: Vec<Rec> = (0..130)
        .map(|i| rec(&format!("R{i}"), &format!("192.0.2.{}", i % 250 + 1), false))
        .collect();
    have.push(rec("RX", "203.0.113.5", true));
    let p = plan(&have, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 3, CF);
    assert!(!p.has_writes());
    assert_eq!(p.ops.iter().filter(|o| matches!(o, Op::Foreign { .. })).count(), 130);
}

/// 同一個 IP 重複的記錄：多的那一筆照規則（連續 gone_runs 次）刪掉；計數照 3.5 的做法累加
#[test]
fn duplicates() {
    let dup = [rec("R1", "203.0.113.5", true), rec("R2", "203.0.113.5", true)];
    let p = plan(&dup, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 1, CF);
    assert_eq!(shape(&p), vec![s("unchanged", "203.0.113.5"), s("deleted", "203.0.113.5")]);
    assert!(matches!(&p.ops[1], Op::Delete { rec, .. } if rec.id.as_deref() == Some("R2")));
}

/// ipv6_is_opt_in_and_removed_when_switched_off：關掉一族刪掉自己的，別人的不動
#[test]
fn family_switched_off() {
    let have = [rec("R1", "2001:db8::5", true), rec("R2", "2001:db8::aaaa", false)];
    let p = plan_off(&have, CF);
    assert_eq!(shape(&p), vec![s("deleted", "2001:db8::5"), s("kept", "2001:db8::aaaa")]);
    assert!(matches!(p.ops[0], Op::Delete { why: Why::Off, .. }));
    assert!(plan_off(&[], CF).ops.is_empty());
}

/// 寫入上限：超過的留到下一輪（刪除的計數留著，下一輪接著刪）
#[test]
fn write_limit_defers() {
    let have: Vec<Rec> = (1..=10).map(|i| rec(&format!("R{i}"), &format!("192.0.2.{i}"), true)).collect();
    let mut p = plan(&have, &set(&["203.0.113.5"]), true, &none(), &HashMap::new(), 1, CF);
    assert_eq!(p.ops.iter().filter(|o| o.writes()).count(), 10, "1 筆改寫 + 9 筆刪除");
    p.limit(1 + 4);
    assert_eq!(p.ops.iter().filter(|o| o.writes()).count(), 5);
    assert_eq!(p.ops.iter().filter(|o| matches!(o, Op::Deferred(_))).count(), 5);
    assert!(p.pending);
    assert_eq!(p.misses.len(), 5, "留到下一輪的刪除：計數留著");
    assert!(matches!(p.ops[0], Op::Update { .. }), "先做這一組要的");
    // 照計畫執行之後的一整組：留到下一輪的還在
    assert_eq!(p.final_set().len(), 1 + 5);
}

/// 沒有記錄標記的業者（deSEC）：讀回來的一律是自己的、沒有代理；計畫算成最後的一整組
#[test]
fn whole_set_provider() {
    let ds = Settings { ttl: 60, proxied: None };
    let have: Vec<Rec> = ["203.0.113.5", "198.51.100.7"]
        .iter()
        .map(|c| Rec { ttl: 60, ..Rec::new(c) })
        .collect();
    let p = plan(&have, &set(&["198.51.100.7", "203.0.113.5"]), true, &none(), &HashMap::new(), 3, ds);
    assert!(!p.has_writes(), "一樣：不寫");
    let p = plan(
        &have,
        &set(&["198.51.100.7", "203.0.113.9"]),
        true,
        &map(&[("203.0.113.9", "203.0.113.5")]),
        &HashMap::new(),
        3,
        ds,
    );
    assert!(p.has_writes());
    assert_eq!(p.final_set(), vec!["198.51.100.7", "203.0.113.9"]);
    // TTL 不同：整組重寫
    let p = plan(
        &have,
        &set(&["198.51.100.7", "203.0.113.5"]),
        true,
        &none(),
        &HashMap::new(),
        3,
        Settings { ttl: 3600, proxied: None },
    );
    assert!(p.has_writes());
    assert_eq!(plan_off(&have, ds).final_set(), Vec::<String>::new());
}

#[test]
fn caps_and_throttle() {
    assert_eq!(
        Caps {
            multi_ip: false,
            https_record: false,
            txt: true,
            owner_mark: false,
            proxied: false,
            read_back: false
        }
        .json()["multiIp"],
        json!(false)
    );
    assert_eq!(retry_after(Some("120")), Duration::from_secs(120));
    assert_eq!(retry_after(None), THROTTLE_DEFAULT);
    assert_eq!(retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")), THROTTLE_DEFAULT);
    assert_eq!(retry_after(Some("99999")), THROTTLE_MAX, "最多 1 小時");
    let key = "test|throttle-unit";
    assert!(throttled(key).is_none());
    let e = note_throttle(key, "測試", Some("30"));
    assert!(is_throttled(&e));
    assert_eq!(e.to_string(), "業者限制請求頻率，30 秒後再試");
    let (left, _) = throttled(key).unwrap();
    assert!(left <= Duration::from_secs(30) && left > Duration::from_secs(28));
    assert!(check_throttle(key).is_err());
    assert_eq!(scrub("GET /update?token=abcdef123".into(), "abcdef123"), "GET /update?token=***");
    assert!(Provider::new("dynv6", "", "", "", None).is_err(), "不認識的業者：不猜");
}

#[test]
fn duckdns_names() {
    assert_eq!(duckdns::sub_name("example.duckdns.org").unwrap(), "example");
    assert_eq!(duckdns::sub_name("a.example.duckdns.org").unwrap(), "example");
    assert_eq!(duckdns::sub_name("_acme-challenge.example.duckdns.org.").unwrap(), "example");
    for bad in ["example.com", "duckdns.org", "example.duckdns.org.example.com"] {
        assert_eq!(
            duckdns::sub_name(bad).unwrap_err().to_string(),
            "DuckDNS 只能更新 duckdns.org 底下的名稱",
            "{bad}"
        );
    }
    assert!(duckdns::check_acme(&["example.duckdns.org".into(), "example2.duckdns.org".into()]).is_ok());
    assert_eq!(
        duckdns::check_acme(&["example.duckdns.org".into(), "*.example.duckdns.org".into()])
            .unwrap_err()
            .to_string(),
        "DuckDNS 一次只能放一筆驗證記錄，不能同時申請 example.duckdns.org 與 *.example.duckdns.org"
    );
}

/// Dynu（3.6.1）：名稱、認證欄位、預設網址與等待時間；HTTPS 記錄的參數照 Dynu 的 svcParams 結構
#[test]
fn dynu_basics() {
    assert!(PROVIDERS.contains(&"dynu"));
    assert_eq!(
        (label("dynu"), token_label("dynu"), id_label("dynu")),
        ("Dynu", "Dynu Secret", Some("Dynu Client ID"))
    );
    assert_eq!(id_label("desec"), None, "其他業者不用 ID");
    assert_eq!(default_api("dynu"), "https://api.dynu.com/v2");
    assert_eq!(default_propagation("dynu"), Duration::from_secs(60));
    assert_eq!(missing_credential("dynu", "", "s"), Some("Dynu Client ID"));
    assert_eq!(missing_credential("dynu", "id", ""), Some("Dynu Secret"));
    assert_eq!(missing_credential("dynu", "id", "s"), None);
    assert_eq!(missing_credential("desec", "", "t"), None, "deSEC 不用 ID");
    assert_eq!(missing_credential("duckdns", "", ""), Some("DuckDNS Token"));
    assert_eq!(
        dynu::svc_params("alpn=\"h3,h2\""),
        vec![json!({ "type": "ALPN", "alpnIds": ["h3", "h2"] })]
    );
    assert_eq!(
        dynu::svc_params("alpn=\"h3\" no-default-alpn port=8444"),
        vec![
            json!({ "type": "ALPN", "alpnIds": ["h3"] }),
            json!({ "type": "NoDefaultALPN" }),
            json!({ "type": "Port", "port": 8444 })
        ]
    );
    let p = Provider::open("dynu", "http://192.0.2.1", "id", "secret", "", None).unwrap();
    assert_eq!((p.id(), p.label()), ("dynu", "Dynu"));
    assert!(p.multi_ip(false) && p.multi_ip(true), "還沒被拒過：可以多筆");
}
