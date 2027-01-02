//! 兩邊接起來的部分：併 JSON、匿名門檻、存檔的次數（不連外）

use super::*;

fn hub(tag: &str) -> (Arc<LineHub>, Arc<Cdn>) {
    let (cdn, _) = crate::cdntest::cdn(&format!("linehub-{tag}"), json!({}));
    let cfg = kuroshio_config::with_overrides(&json!({
        "upstream": { "pinned": ["udp://127.0.0.1:9"], "fallback": [] },
        "resolver": { "lastResort": [], "rankIps": false, "cacheMax": 100 },
    }));
    let resolver = crate::app::build_resolver(&cfg).unwrap();
    let dir = std::env::temp_dir().join(format!("kuroshio-linehub-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let p = Mutex::new(Persister::new(&dir, crate::app::persist_policy(&cfg)));
    let h = LineHub::new(&cfg, &resolver, &cdn, &p).expect("預設開著");
    (h, cdn)
}

#[test]
fn merge_keeps_own_first_and_adds_official() {
    let own = json!({
        "enabled": true, "latency": { "t0": 0, "stepSec": 300, "orig": [1.0] },
        "services": [{ "id": "a", "name": "A", "measured": false }, { "id": "b", "name": "B", "measured": true }],
        "cdn": [{ "id": "cloudfront", "name": "Amazon CloudFront", "own": { "state": "ok", "tw": true },
                  "pops": [{ "code": "NRT", "own": "ok", "ownMs": 38.0 }, { "code": "TPE", "own": "slow" }] }],
    });
    let ext = json!({
        "enabled": true, "ispGroup": "cht", "isp": [null, 35.0], "ispNote": "說明",
        "services": [{ "id": "b", "official": { "state": "ok", "url": "https://status.example.com/", "days": { "t0": 0, "ok": [1.0, null, 0.5, 1.0, 1.0] } } },
                     { "id": "a", "official": null }],
        "cdn": [{ "id": "gcp", "name": "Google Cloud", "official": { "state": "minor", "days": { "ok": [1.0, 1.0] } }, "pops": [], "incidents": [] },
                { "id": "cloudfront", "name": "AWS", "official": { "state": "ok" }, "incidents": [{ "title": "x", "since": 1 }],
                  "pops": [{ "code": "HKG", "official": "maint", "officialDays": 3, "days": { "ok": [0.0, 0.0, 0.3] } }, { "code": "TPE", "official": "ok" }] }],
        "sources": [{ "id": "atlas" }],
    });
    let v = merge(own, ext, false);
    assert_eq!((&v["isp"], &v["chainedFromUpstream"]), (&json!("cht"), &json!(false)));
    assert_eq!(v["latency"]["isp"], json!([null, 35.0]));
    assert_eq!(v["latency"]["orig"], json!([1.0]), "自己量到的不動");
    // 每天的明細換成一個數字；沒有官方來源的是 null
    assert_eq!(v["services"][0]["official"], Value::Null);
    assert_eq!(
        v["services"][1]["official"],
        json!({ "state": "ok", "url": "https://status.example.com/", "uptime": 0.875 })
    );
    let c = &v["cdn"];
    assert_eq!((&c[0]["id"], &c[0]["name"]), (&json!("cloudfront"), &json!("Amazon CloudFront")));
    assert_eq!(
        c[0]["pops"],
        json!([
            { "code": "TPE", "own": "slow", "official": "ok" },
            { "code": "HKG", "own": "nodata", "official": "maint", "officialDays": 3, "uptime": 0.1 },
            { "code": "NRT", "own": "ok", "ownMs": 38.0 },
        ]),
        "照固定順序，兩邊合成一格"
    );
    assert_eq!(c[0]["incidents"][0]["title"], "x");
    assert_eq!((&c[1]["id"], &c[1]["own"]["state"]), (&json!("gcp"), &json!("nodata")));
    assert!(c[1]["official"].get("uptime").is_none(), "不滿 3 天不給");
    assert_eq!(
        merge(json!({ "enabled": false }), json!({ "enabled": true }), false),
        json!({ "enabled": false })
    );
}

#[test]
fn hub_reports_both_sides_and_hides_rare_sites() {
    let (h, _) = hub("json");
    for r in [Range::Day, Range::Week, Range::Month] {
        let v = h.public_json(r, 2);
        assert_eq!(v["enabled"], true);
        for k in [
            "generatedAt",
            "range",
            "level",
            "summary",
            "latency",
            "services",
            "cdn",
            "stages",
            "events",
            "sources",
            "chainedFromUpstream",
            // 公開的跟後台一樣完整
            "tracked",
            "routes",
            "speeds",
            "alert",
            "budget",
            "ext",
            "web",
        ] {
            assert!(v.get(k).is_some(), "少了 {k}");
        }
        // 外部來源：沒有錯誤原文（可能帶位址）、沒有 RIPE Atlas 探測點的編號
        let src = v["ext"]["sources"].as_array().unwrap();
        assert!(src.len() > 20 && src.iter().all(|s| s["error"] == ""));
        assert_eq!(v["ext"]["atlas"], Value::Null);
        assert_eq!(
            v["latency"]["isp"].as_array().unwrap().len(),
            match r {
                Range::Day => 288,
                Range::Week => 168,
                Range::Month => 30,
            }
        );
        // 官方的機房名稱是代碼，來源網址是網域：公開的這一份不會有位址
        let text = v.to_string();
        let digits = text.split(|c: char| !(c.is_ascii_digit() || c == '.'));
        assert!(
            digits.filter(|s| !s.is_empty()).all(|s| s.parse::<std::net::Ipv4Addr>().is_err()),
            "{text}"
        );
    }
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let a = h.admin_json(Range::Day);
    assert_eq!(keys(&a), keys(&h.public_json(Range::Day, 2)));
    assert!(a["ext"].is_object() && a["tracked"].is_array() && a["routes"].is_array());
    // 頁面「今天用了多少」要的欄位
    for k in [
        "httpsToday",
        "connsToday",
        "speedBytesToday",
        "speedDailyMB",
        "extBytesToday",
        "totalBytesToday",
        "dailyMB",
        "flashBytes",
    ] {
        assert!(a["budget"][k].is_u64(), "budget.{k}：{}", a["budget"]);
    }
    let s = h.status_json();
    assert_eq!((&s["enabled"], &s["ext"]["enabled"]), (&json!(true), &json!(true)));
}

/// 有人用的服務才交給 CDN 那一邊；次數沒變的不算，換日從 0 重來也認得
#[test]
fn used_services_come_from_stats() {
    let (h, cdn) = hub("used");
    let used = |t| {
        h.note_used(t);
        h.hits.lock().unwrap().iter().sum::<u64>()
    };
    assert_eq!(used(100), 0);
    let host = h
        .hosts
        .keys()
        .find(|k| crate::stats::site_of(k).as_deref() == Some(k.as_str()))
        .unwrap()
        .clone();
    h.resolver.stats.note_site_for_test(&host, std::net::IpAddr::from([192, 168, 1, 2]));
    assert_eq!(used(200), 1);
    assert_eq!(used(900), 1);
    let _ = cdn;
}

/// 一天最多寫 4 次（UTC 0、6、12、18），停止與手動儲存另外寫；寫出來的讀得回去
#[test]
fn saved_four_times_a_day_and_on_demand() {
    let (h, _) = hub("save");
    let t0 = (now() / SAVE_EVERY_SECS) * SAVE_EVERY_SECS;
    assert!(h.snapshots_at(t0 + 300).is_empty(), "剛啟動的那個時段不寫");
    let n = (1..=288).filter(|i| !h.snapshots_at(t0 + i * 300).is_empty()).count();
    assert_eq!(n, 4, "每 5 分鐘登記一次，24 小時");
    h.save_now();
    let v = h.snapshots_at(t0 + 86_700);
    let names: Vec<&str> = v.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, [OWN_FILE, ext::FILE]);
    assert!(h.snapshots_at(t0 + 86_700).is_empty(), "只有那一次");
    for (name, s, _) in v {
        let Snapshot::Bytes(b) = s else { panic!("{name}") };
        assert!(serde_json::from_slice::<Value>(&b).is_ok(), "{name}");
    }
}
