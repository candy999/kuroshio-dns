//! 積極台灣節點（3.5.2，`cdn.twFirst`）：IPv6 換不到台灣、IPv4 是台灣節點而且不塞時，AAAA 先回空答案、
//! HTTPS 記錄拿掉 ipv6hint。假的網路、文件用 IP（Cloudflare 的範圍換成 198.51.100.0/24、2001:db8::/33；
//! 2001:db8:8000::/33 當成不是 CDN 的位址）

use super::*;
use crate::explain::Context;
use crate::pools::{cidr, PoolNode};
use crate::svcb;
use crate::util::{intern, now_ms, Num};
use kuroshio_net::iprank::Latency;
use kuroshio_proto::message::{rtype, RData};

/// 已經在台灣的 IPv4（範圍 198.51.100.0/25）、國外的 IPv4（198.51.100.128/25）
const TW4: &str = "198.51.100.10";
const ABROAD4: &str = "198.51.100.200";
/// 台灣的 IPv6 節點（2001:db8:10::/48）、國外的 IPv6（例如新加坡）
const TW6: &str = "2001:db8:10::1";
const ABROAD6: &str = "2001:db8:99::1";
const SITE: &str = "www.example.com";

/// 串接的下游黑潮指定「積極台灣節點」（另一項照這台的設定）
fn tw(on: bool) -> crate::V6Prefs {
    crate::V6Prefs {
        tw_first: Some(on),
        ..Default::default()
    }
}

fn node(i: &str, ms: f64) -> PoolNode {
    let mut n = PoolNode::new(ip(i));
    n.ms = Num::V(ms);
    n.pop = Some(intern("TPE"));
    n
}

fn setup(over: Value) -> (Arc<Cdn>, Arc<MockNet>) {
    let (c, net) = setup_unmeasured(over);
    // 健檢量過、不塞
    measured(&c, false);
    (c, net)
}

/// 一輪健檢量完（兩輪：從很塞恢復要連續兩輪不塞）
fn measured(c: &Arc<Cdn>, busy: bool) {
    use crate::twfirst::FamRound;
    let r = if busy {
        FamRound {
            nodes: 4,
            bad: 4,
            median_ms: None,
        }
    } else {
        FamRound {
            nodes: 4,
            bad: 0,
            median_ms: Some(3.0),
        }
    };
    c.with_state(|st| {
        for _ in 0..2 {
            c.tw_first_round(st, "cloudflare", Some(r), None);
        }
    });
}

/// 剛開機：健檢還沒跑完，不知道 IPv4 台灣節點塞不塞
fn setup_unmeasured(over: Value) -> (Arc<Cdn>, Arc<MockNet>) {
    let net = MockNet::new();
    let mut cfg = json!({
        "enabled": true, "trialTtl": 10, "v6Policy": "keep", "twFirst": true,
        "providers": { "cloudflare": { "enabled": true }, "fastly": { "enabled": true }, "akamai": { "enabled": true, "ecs": true } },
        "ecs": { "twSubnets": [] }
    });
    kuroshio_config::merge(&mut cfg, &over);
    let c = cdn_with(cfg, paths_no_seed("twfirst"), net.clone());
    c.with_state(|st| {
        let cf = st.pools.p.get_mut("cloudflare").unwrap();
        cf.pool4 = vec![node(TW4, 3.0), node("198.51.100.11", 4.0)];
        cf.pool6 = vec![node(TW6, 3.0)];
        cf.marks.clear_all();
        cf.range4 = cidr(&["198.51.100.0/24"]);
        cf.range6 = cidr(&["2001:db8::/33"]);
        cf.tw = cidr(&["198.51.100.0/25"]);
        cf.global = cidr(&["198.51.100.128/25"]);
        cf.dead = cidr(&[]);
        cf.tw48 = cidr(&["2001:db8:10::/48"]);
        let f = st.pools.p.get_mut("fastly").unwrap();
        f.pool4 = vec![];
        f.pool6 = vec![];
        f.marks.clear_all();
        f.range4 = cidr(&["203.0.113.0/24"]);
        f.range6 = cidr(&["2001:db8:b000::/36"]);
        f.tw = cidr(&[]);
        f.global = cidr(&[]);
        f.dead = cidr(&[]);
    });
    // 台灣 IP 範圍（tw-ip.json 的替身）：192.0.2.0/25 當成台灣業者的網段
    c.set_tw_ip(["192.0.2.0/25"]);
    (c, net)
}

fn verdict(c: &Cdn, name: &str, fam: u8, v: &str, ipx: Option<&str>) {
    c.with_state(|st| {
        st.db.set_verdict(name, fam, |x| {
            x.verdict = Some(intern(v));
            x.until = Some(now_ms() + 3_600_000);
            x.ip = ipx.map(ip);
        })
    });
}

/// 先問一次 A（記下這個網域的 IPv4 答案），IPv4 驗證通過（台灣節點）
fn v4_ok(c: &Arc<Cdn>, name: &str) {
    let mut m = msg(name, 1, &[ABROAD4], vec![]);
    c.apply(&mut m, name, 1);
    verdict(c, name, 4, "ok", Some(TW4));
    let mut m = msg(name, 1, &[ABROAD4], vec![]);
    c.apply(&mut m, name, 1);
    assert_eq!(answer_ips(&m, 1)[0], TW4, "IPv4 換成台灣節點");
}

fn aaaa(c: &Arc<Cdn>, name: &str, v6: &str) -> (Message, crate::ApplyResult) {
    let mut m = msg("edge.example.net", 28, &[v6], vec![cname(name, "edge.example.net", 300)]);
    let r = c.apply(&mut m, name, rtype::AAAA);
    (m, r)
}

fn https(name: &str, v4: &str, v6: &str) -> Message {
    let mut d = vec![0, 1, 0];
    let mut p = |k: u16, v: &[u8]| {
        d.extend_from_slice(&k.to_be_bytes());
        d.extend_from_slice(&(v.len() as u16).to_be_bytes());
        d.extend_from_slice(v);
    };
    p(1, &[2, b'h', b'2']);
    p(4, &v4.parse::<std::net::Ipv4Addr>().unwrap().octets());
    p(6, &v6.parse::<std::net::Ipv6Addr>().unwrap().octets());
    let mut m = Message::default();
    m.answers.push(Record {
        name: name.into(),
        rtype: rtype::HTTPS,
        class: 1,
        ttl: 300,
        data: RData::Raw(d),
    });
    m
}

fn hints(m: &Message) -> (Vec<String>, Vec<String>) {
    let RData::Raw(d) = &m.answers[0].data else { panic!() };
    let (a, b) = svcb::hints(d);
    (a.iter().map(|x| x.to_string()).collect(), b.iter().map(|x| x.to_string()).collect())
}

fn explain_tw(c: &Cdn, name: &str) -> (String, String) {
    let v = c.explain(name, Context::default());
    (
        v["twFirst"]["decision"].as_str().unwrap_or("").to_string(),
        v["text"].as_str().unwrap_or("").to_string(),
    )
}

/// 開啟、IPv4 是台灣、IPv6 不是 → AAAA 空答案（CNAME 留著）、TTL 60、計數；HTTPS 拿掉 ipv6hint；explain 說明
#[test]
fn suppress_when_v4_tw_and_v6_abroad() {
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty(), "AAAA 回空答案");
    assert_eq!(m.answers.len(), 1, "CNAME 留著（NOERROR、沒有 AAAA 記錄）");
    assert_eq!(m.answers[0].rtype, rtype::CNAME);
    assert!(m.authorities.is_empty(), "照黑潮其他空答案的慣例不造 SOA");
    assert_eq!(r.ttl_cap, Some(60));
    assert!(r.tags.iter().any(|t| t.contains("積極台灣")), "{:?}", r.tags);
    assert_eq!(c.stats().aaaa_suppressed, 1);
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "suppress");
    assert!(text.contains("積極台灣節點：IPv6 不是台灣節點，先不回 AAAA"), "{text}");
    assert!(text.contains("讓裝置走 IPv4 的台灣節點"), "{text}");

    // HTTPS 記錄：ipv4hint 換成台灣節點、ipv6hint 拿掉
    let mut h = https(SITE, ABROAD4, ABROAD6);
    let r = c.apply(&mut h, SITE, rtype::HTTPS);
    let (h4, h6) = hints(&h);
    assert_eq!(h4[0], TW4);
    assert!(h6.is_empty(), "ipv6hint 拿掉，瀏覽器不會照提示走 IPv6");
    assert_eq!(r.ttl_cap, Some(60));
    assert_eq!(c.stats().aaaa_suppressed, 2);
    let st = c.status_lite();
    assert_eq!(st["stats"]["aaaaSuppressed"], 2);
    assert_eq!(st["twFirst"]["enabled"], true);

    // IPv6 還在驗證（試用期，`v6Policy` 預設的 drop 也一樣）：IPv4 是台灣就先不回，TTL 照試用期的 10 秒
    let (c, _) = setup(json!({ "v6Policy": "drop" }));
    v4_ok(&c, SITE);
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty());
    assert_eq!(r.ttl_cap, Some(10), "比 60 短的照短的");
    assert!(
        c.take_tasks()
            .iter()
            .any(|t| matches!(t, crate::cdn::Task::Verify { family: 6, .. })),
        "IPv6 照樣排驗證"
    );

    // 原本的 IPv4 答案就在台灣（沒有驗證結果）
    let (c, _) = setup(json!({}));
    let mut m = msg("tw.example.com", 1, &[TW4], vec![]);
    c.apply(&mut m, "tw.example.com", 1);
    let (m, _) = aaaa(&c, "tw.example.com", ABROAD6);
    assert!(answer_ips(&m, 28).is_empty(), "原本就在台灣的 IPv4 也算");
}

/// `v6Policy = drop` 把 AAAA 丟光的空答案：開了積極台灣節點時 TTL 最多 60 秒；關掉時照舊用原始 TTL
#[test]
fn v6_policy_drop_ttl_capped_when_on() {
    for (tw_first, want) in [(true, Some(60)), (false, None)] {
        let (c, _) = setup(json!({ "v6Policy": "drop", "twFirst": tw_first }));
        v4_ok(&c, SITE);
        // IPv6 驗證失敗：`v6Policy = drop` 丟掉這家的 AAAA
        verdict(&c, SITE, 6, "fail", Some(TW6));
        let (m, r) = aaaa(&c, SITE, ABROAD6);
        assert!(answer_ips(&m, 28).is_empty(), "v6Policy 丟掉");
        assert!(r.tags.iter().any(|t| t.contains("V6丟棄")), "{:?}", r.tags);
        assert_eq!(r.ttl_cap, want, "twFirst = {tw_first}");
        assert_eq!(c.stats().aaaa_suppressed, 0, "是 v6Policy 丟的，不算積極台灣節點");
        // 這家沒有台灣 IPv6 節點池：一樣
        c.with_state(|st| st.pools.p.get_mut("cloudflare").unwrap().pool6 = vec![]);
        let (m, r) = aaaa(&c, "nopool.example.com", ABROAD6);
        assert!(answer_ips(&m, 28).is_empty());
        assert_eq!(r.ttl_cap, want);
    }
    // 丟掉這家之後還有別的 AAAA（不是空答案）：不動 TTL
    let (c, _) = setup(json!({ "v6Policy": "drop" }));
    c.with_state(|st| st.pools.p.get_mut("cloudflare").unwrap().pool6 = vec![]);
    let mut m = msg(
        "edge.example.net",
        28,
        &[ABROAD6, "2001:db8:ffff::1"],
        vec![cname(SITE, "edge.example.net", 300)],
    );
    let r = c.apply(&mut m, SITE, rtype::AAAA);
    assert_eq!(answer_ips(&m, 28), ["2001:db8:ffff::1"]);
    assert_eq!(r.ttl_cap, None);
}

/// IPv6 是台灣節點（換好的、或原本就是）→ 照常回
#[test]
fn keep_when_v6_is_tw() {
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "ok", Some(TW6));
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [TW6], "IPv6 換成台灣節點，照常回");
    assert_eq!(r.ttl_cap, Some(crate::watch::SWITCH_TTL));
    let (m, _) = aaaa(&c, "tw6.example.com", "2001:db8:10::99");
    assert_eq!(answer_ips(&m, 28), ["2001:db8:10::99"], "原本就在台灣");
    assert_eq!(c.stats().aaaa_suppressed, 0);
    assert_eq!(explain_tw(&c, SITE).0, "v6-tw");
}

/// IPv4 不是台灣（驗證沒過、還在驗證）→ 照常回
#[test]
fn keep_when_v4_not_tw() {
    let (c, _) = setup(json!({}));
    // 第一次查到、還在驗證（試用期）
    let mut m = msg(SITE, 1, &[ABROAD4], vec![]);
    c.apply(&mut m, SITE, 1);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "IPv4 還在驗證：不捨棄");
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "v4-trial", "{text}");
    // 驗證沒過
    verdict(&c, SITE, 4, "fail", Some(TW4));
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "IPv4 也換不到：捨棄了也沒有好處");
    assert_eq!(explain_tw(&c, SITE).0, "v4-not-tw");
    // 驗證過的 IPv4 節點已經不在節點池（查詢路徑這時先回原本的答案）
    verdict(&c, SITE, 4, "ok", Some("198.51.100.99"));
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6]);
    assert_eq!(c.stats().aaaa_suppressed, 0);
}

/// IPv4 很塞（或剛開機還沒量過）→ 照常回
#[test]
fn keep_when_v4_busy_or_unmeasured() {
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    measured(&c, true);
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "IPv4 很塞：照常回 IPv6");
    assert!(r.tags.iter().any(|t| t.contains("IPv4 很塞")), "{:?}", r.tags);
    assert_eq!((c.stats().aaaa_suppressed, c.stats().aaaa_kept_busy), (0, 1));
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "v4-busy");
    assert!(text.contains("IPv4 很塞，照常回 IPv6"), "{text}");
    // 不塞了：先不回
    measured(&c, false);
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty());
    // E7 的保險絲跳了（很多網站的台灣節點都比原本慢）：也當成很塞
    c.with_state(|st| {
        let now = now_ms();
        for _ in 0..crate::reach::FUSE_MIN {
            st.line.fuse.note(true, now);
        }
    });
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "保險絲跳了：照常回");

    // 剛開機、健檢還沒跑完：不知道塞不塞，照常回
    let (c, _) = setup_unmeasured(json!({}));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "還沒量過：照常回");
    assert_eq!(explain_tw(&c, SITE).0, "unmeasured");
    // 量過、不塞，但健檢太久沒跑（3 輪再加 10 分鐘，預設 100 分鐘）：量測過期，當成不知道
    measured(&c, false);
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty());
    c.with_state(|st| st.line.tw.age(101 * 60_000));
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6], "量測過期：照常回");
}

/// 非 CDN 網域、設定關閉 → 照常；串接的下游指定的設定優先
#[test]
fn untouched_when_not_cdn_or_off() {
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    // 非 CDN 網域（位址不在任何 CDN 的範圍）
    let mut m = msg("plain.example.net", 28, &["2001:db8:ffff::1"], vec![]);
    let r = c.apply(&mut m, "plain.example.net", rtype::AAAA);
    assert_eq!(answer_ips(&m, 28), ["2001:db8:ffff::1"]);
    assert_eq!(r, crate::ApplyResult::default());
    // 串接的下游黑潮說它關著：照常回
    let mut m = msg("edge.example.net", 28, &[ABROAD6], vec![cname(SITE, "edge.example.net", 300)]);
    c.apply_with(&mut m, SITE, rtype::AAAA, tw(false));
    assert_eq!(answer_ips(&m, 28), [ABROAD6]);
    assert_eq!(c.stats().aaaa_suppressed, 0);

    // 設定關閉（預設）：照常
    let (c, _) = setup(json!({ "twFirst": false }));
    v4_ok(&c, SITE);
    verdict(&c, SITE, 6, "fail", Some(TW6));
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6]);
    assert_eq!(r.ttl_cap, None);
    let mut h = https(SITE, ABROAD4, ABROAD6);
    c.apply(&mut h, SITE, rtype::HTTPS);
    assert_eq!(hints(&h).1, [ABROAD6], "ipv6hint 留著");
    assert!(c.explain(SITE, Context::default()).get("twFirst").is_none());
    assert_eq!(c.status_lite()["twFirst"]["enabled"], false);
    // 串接的下游黑潮說它開著：照下游的
    let mut m = msg("edge.example.net", 28, &[ABROAD6], vec![cname(SITE, "edge.example.net", 300)]);
    c.apply_with(&mut m, SITE, rtype::AAAA, tw(true));
    assert!(answer_ips(&m, 28).is_empty());
    // A 查詢不受影響
    let mut m = msg(SITE, 1, &[ABROAD4], vec![]);
    c.apply_with(&mut m, SITE, 1, tw(true));
    assert_eq!(answer_ips(&m, 1)[0], TW4);
    // 手動「不換」的網域不碰
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    c.with_state(|st| {
        st.db.set_policy(SITE, crate::db::Policy::Never);
    });
    let (m, _) = aaaa(&c, SITE, ABROAD6);
    assert_eq!(answer_ips(&m, 28), [ABROAD6]);
    assert_eq!(explain_tw(&c, SITE).0, "not-applicable");
}

/// 健檢量到的結果更新「很塞」：連不上兩成以上 → 很塞；連續兩輪正常才恢復
#[tokio::test]
async fn health_round_sets_busy_flag() {
    let (c, net) = setup_unmeasured(json!({}));
    assert_eq!(c.tw_flags.get("cloudflare"), (false, false));
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d2 = down.clone();
    net.on_http(|_, _| resp(200, &[("cf-ray", "8a-TPE"), ("server", "cloudflare")], ""));
    net.on_ping(move |i| {
        if d2.load(std::sync::atomic::Ordering::Relaxed) && i.is_ipv4() && i.to_string() == TW4 {
            Latency {
                ok: false,
                ms: f64::INFINITY,
            }
        } else {
            lat(3.0)
        }
    });
    c.health_check().await;
    assert_eq!(c.tw_flags.get("cloudflare"), (true, false));
    // 三個 IPv4 節點壞一個（33%，節點 ≥ 3）
    down.store(true, std::sync::atomic::Ordering::Relaxed);
    c.with_state(|st| st.pools.p.get_mut("cloudflare").unwrap().pool4.push(node("198.51.100.12", 5.0)));
    c.health_check().await;
    assert_eq!(c.tw_flags.get("cloudflare"), (true, true), "這一輪就進入很塞");
    let j = c.tw_first_json();
    let p = j["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["provider"] == "cloudflare")
        .unwrap()
        .clone();
    assert_eq!(p["reason"], "loss");
    down.store(false, std::sync::atomic::Ordering::Relaxed);
    c.with_state(|st| st.pools.p.get_mut("cloudflare").unwrap().marks.clear_all());
    c.health_check().await;
    assert_eq!(c.tw_flags.get("cloudflare"), (true, true), "正常一輪還不恢復");
    c.health_check().await;
    assert_eq!(c.tw_flags.get("cloudflare"), (true, false), "連續兩輪正常才恢復");
}

/// Akamai（ECS 型）：實際要回的 IPv4（ECS 採用的結果，或原本的答案）在台灣 IP 範圍裡＝台灣業者網路裡的節點 → 捨棄 AAAA；
/// 不在台灣範圍 → 照常。Fastly（最近節點型）的節點在 HKG（不在台灣範圍）→ 照常
#[test]
fn ecs_and_nearest_use_tw_ip_ranges() {
    const AK: &str = "e1.dscx.akamaiedge.net";
    let ak_a = |c: &Arc<Cdn>, name: &str, v4: &str| {
        let mut m = msg(AK, 1, &[v4], vec![cname(name, AK, 300)]);
        c.apply(&mut m, name, 1);
        m
    };
    let ak_aaaa = |c: &Arc<Cdn>, name: &str| {
        let mut m = msg(AK, 28, &["2001:db8:a000::1"], vec![cname(name, AK, 300)]);
        let r = c.apply(&mut m, name, rtype::AAAA);
        (m, r)
    };
    let set_ecs = |c: &Arc<Cdn>, name: &str, v4: &str| {
        c.with_state(|st| {
            st.db.set_ecs(
                name,
                crate::db::Ecs {
                    verdict: Some(intern("ok")),
                    ips4: Some(ips(&[v4])),
                    until: Some(now_ms() + 3_600_000),
                    ..Default::default()
                },
            )
        });
    };
    let (c, _) = setup(json!({}));
    // ECS 帶台灣網段問到的是台灣業者網路裡的 Akamai 節點
    let m = ak_a(&c, "ak.example.com", "192.0.2.200");
    assert_eq!(answer_ips(&m, 1), ["192.0.2.200"], "ECS 還沒有結果：原本的答案");
    set_ecs(&c, "ak.example.com", "192.0.2.10");
    let m = ak_a(&c, "ak.example.com", "192.0.2.200");
    assert_eq!(answer_ips(&m, 1), ["192.0.2.10"], "A 回 ECS 採用的結果");
    let (m, r) = ak_aaaa(&c, "ak.example.com");
    assert!(answer_ips(&m, 28).is_empty(), "IPv4 是台灣業者網路裡的節點：捨棄 AAAA");
    assert_eq!(r.ttl_cap, Some(60));
    let (d, text) = explain_tw(&c, "ak.example.com");
    assert_eq!(d, "suppress");
    assert!(text.contains("IPv4 是台灣業者網路裡的 Akamai 節點"), "{text}");
    // ECS 採用的不在台灣範圍：照常
    set_ecs(&c, "ak.example.com", "192.0.2.150");
    let (m, _) = ak_aaaa(&c, "ak.example.com");
    assert_eq!(answer_ips(&m, 28), ["2001:db8:a000::1"]);
    let v = c.explain("ak.example.com", Default::default());
    // 3.7.3：IPv4 的說明寫已經換了，IPv6 的不能說「也沒有換」
    assert_eq!(
        (v["decision"].as_str(), v["twFirst"]["decision"].as_str()),
        (Some("ecs"), Some("v4-not-tw")),
        "{v}"
    );
    let text = v["twFirst"]["text"].as_str().unwrap();
    assert!(text.contains("IP 不在台灣 IP 清單裡") && !text.contains("沒有換到"), "{text}");
    // 沒有 ECS 結果、原本的答案就在台灣範圍：原本就在台灣
    ak_a(&c, "ak2.example.com", "192.0.2.20");
    let (m, _) = ak_aaaa(&c, "ak2.example.com");
    assert!(answer_ips(&m, 28).is_empty());
    // 原本的答案不在台灣範圍、也沒有 ECS 結果：照常
    ak_a(&c, "ak3.example.com", "192.0.2.220");
    let (m, _) = ak_aaaa(&c, "ak3.example.com");
    assert_eq!(answer_ips(&m, 28), ["2001:db8:a000::1"]);
    // E7 保險絲跳了：沒有節點池健檢的 CDN 也當成很塞
    c.with_state(|st| {
        let now = now_ms();
        for _ in 0..crate::reach::FUSE_MIN {
            st.line.fuse.note(true, now);
        }
    });
    let (m, _) = ak_aaaa(&c, "ak2.example.com");
    assert_eq!(answer_ips(&m, 28), ["2001:db8:a000::1"]);

    // Fastly（最近節點型）：節點在 HKG、原本的答案也不在台灣範圍 → 照常
    let (c, net) = setup(json!({}));
    c.with_state(|st| {
        let mut n = PoolNode::new(ip("203.0.113.5"));
        n.ms = Num::V(20.0);
        n.pop = Some(intern("HKG"));
        st.pools.p.get_mut("fastly").unwrap().pool4 = vec![n];
    });
    net.set_cached("203.0.113.200", 90.0);
    let mut m = msg("fastly.example.com", 1, &["203.0.113.200"], vec![]);
    c.apply(&mut m, "fastly.example.com", 1);
    verdict(&c, "fastly.example.com", 4, "ok", Some("203.0.113.5"));
    let mut m = msg("fastly.example.com", 28, &["2001:db8:b000::1"], vec![]);
    c.apply(&mut m, "fastly.example.com", rtype::AAAA);
    assert_eq!(answer_ips(&m, 28), ["2001:db8:b000::1"], "HKG 不是台灣：照常回");
    assert_eq!(explain_tw(&c, "fastly.example.com").0, "v4-not-tw");
    assert_eq!(c.stats().aaaa_suppressed, 0);
}

/// 上游本來就沒有 AAAA（最近的答案沒有 IPv6、也沒有驗證過 IPv6）：explain 不說「先不回」，說本來就沒有 IPv6；
/// 有了 IPv6 答案、而且不是台灣之後才是 `suppress`（Windows 實測：thetrevorproject.org、www.nvidia.com）
#[test]
fn explain_says_no_v6_when_upstream_has_none() {
    let (c, _) = setup(json!({}));
    v4_ok(&c, SITE);
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "no-v6", "{text}");
    assert!(!text.contains("先不回 AAAA"), "{text}");
    let v = c.explain(SITE, Context::default());
    assert!(v["twFirst"]["text"].as_str().unwrap_or("").contains("本來就沒有 IPv6"), "{v}");
    let _ = aaaa(&c, SITE, ABROAD6);
    let (d, _) = explain_tw(&c, SITE);
    assert_eq!(d, "suppress");
}

/// 網站自己不讓 IPv6 進來（IPv6 回 403、IPv4 正常，3.7.0）：先不回 IPv6；IPv6 好了、關掉開關 → 照常回
#[test]
fn site_that_refuses_v6_uses_v4() {
    let status = |c: &Cdn, fam: u8, s: f64| {
        c.with_state(|st| {
            st.db
                .set_verdict(SITE, fam, |x| (x.status, x.algo) = (Num::V(s), Some(crate::verifier::VERIFY_ALGO)))
        })
    };
    let ready = |over: Value| {
        let (c, _) = setup(over);
        v4_ok(&c, SITE);
        verdict(&c, SITE, 6, "ok", Some(TW6));
        status(&c, 4, 200.0);
        status(&c, 6, 403.0);
        c
    };
    // 跟「積極台灣節點」無關
    let c = ready(json!({ "twFirst": false }));
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty());
    assert_eq!((m.answers.len(), r.ttl_cap), (1, Some(60)), "CNAME 留著");
    assert!(r.tags.iter().any(|t| t.contains("網站拒絕 IPv6")), "{:?}", r.tags);
    assert_eq!(c.stats().aaaa_slow, 1);
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "v6-slow");
    assert!(text.contains("用 IPv6 開會被拒絕"), "{text}");
    let mut m = msg(SITE, 1, &[ABROAD4], vec![]);
    c.apply(&mut m, SITE, 1);
    assert_eq!(answer_ips(&m, 1)[0], TW4, "A 查詢不受影響");
    // 重新驗證之後 IPv6 開得了：恢復
    status(&c, 6, 200.0);
    assert_eq!(answer_ips(&aaaa(&c, SITE, ABROAD6).0, 28)[0], TW6);
    let c = ready(json!({ "twFirst": false, "v6SlowSkip": false }));
    assert_eq!(answer_ips(&aaaa(&c, SITE, ABROAD6).0, 28)[0], TW6, "關掉就照常回");
}

/// IPv6 比較慢時先走 IPv4（3.7.0，`cdn.v6SlowSkip`）：兩邊都是台灣節點、IPv6 連續兩輪明顯比較慢 → 先不回 IPv6；
/// 恢復、關掉、IPv4 變塞、WAN 變動、下游說不要 → 照常回
#[test]
fn v6_slower_than_v4_is_skipped() {
    use crate::twfirst::FamRound;
    let fam = |ms: f64| {
        Some(FamRound {
            nodes: 4,
            bad: 0,
            median_ms: Some(ms),
        })
    };
    let rounds = |c: &Arc<Cdn>, v6: f64, n: usize| {
        c.with_state(|st| (0..n).for_each(|_| c.tw_first_round(st, "cloudflare", fam(3.0), fam(v6))));
    };
    let ready = |over: Value| {
        let (c, _) = setup(over);
        v4_ok(&c, SITE);
        verdict(&c, SITE, 6, "ok", Some(TW6));
        c
    };
    let c = ready(json!({}));
    let kept = |c: &Arc<Cdn>| !answer_ips(&aaaa(c, SITE, ABROAD6).0, 28).is_empty();
    assert_eq!(answer_ips(&aaaa(&c, SITE, ABROAD6).0, 28)[0], TW6, "差不多快：照常回台灣 IPv6");
    rounds(&c, 60.0, 1);
    assert!(kept(&c), "一輪還不算");
    rounds(&c, 60.0, 1);
    let (m, r) = aaaa(&c, SITE, ABROAD6);
    assert!(answer_ips(&m, 28).is_empty(), "IPv6 明顯比較慢：先不回");
    assert_eq!(m.answers.len(), 1, "CNAME 留著");
    assert_eq!(r.ttl_cap, Some(60));
    assert!(r.tags.iter().any(|t| t.contains("IPv6 比較慢")), "{:?}", r.tags);
    assert_eq!((c.stats().aaaa_slow, c.stats().aaaa_suppressed), (1, 0), "分開計數");
    let (d, text) = explain_tw(&c, SITE);
    assert_eq!(d, "v6-slow");
    assert!(text.contains("IPv6 台灣節點的延遲明顯比 IPv4 高"), "{text}");
    // 原本的答案就是台灣 IPv6：一樣
    let (m, _) = aaaa(&c, SITE, TW6);
    assert!(answer_ips(&m, 28).is_empty());
    // HTTPS 記錄拿掉 ipv6hint、IPv4 提示留著
    let mut h = https(SITE, ABROAD4, TW6);
    c.apply(&mut h, SITE, rtype::HTTPS);
    assert_eq!(hints(&h).0[0], TW4);
    assert!(hints(&h).1.is_empty());
    // A 查詢不受影響
    let mut m = msg(SITE, 1, &[ABROAD4], vec![]);
    c.apply(&mut m, SITE, 1);
    assert_eq!(answer_ips(&m, 1)[0], TW4);
    // 串接的下游黑潮偏好 IPv6：照下游的
    let mut m = msg(SITE, 28, &[TW6], vec![]);
    let no = crate::V6Prefs {
        v6_slow: Some(false),
        ..Default::default()
    };
    c.apply_with(&mut m, SITE, rtype::AAAA, no);
    assert_eq!(answer_ips(&m, 28)[0], TW6);
    // 這個網域的 IPv4 沒有台灣節點可用：照常回 IPv6
    let mut m = msg("other.example.com", 28, &[TW6], vec![]);
    c.apply(&mut m, "other.example.com", rtype::AAAA);
    assert_eq!(answer_ips(&m, 28)[0], TW6);
    // 一輪不慢就恢復
    rounds(&c, 3.0, 1);
    assert!(kept(&c));
    // WAN 變動：重新量
    rounds(&c, 60.0, 2);
    assert!(!kept(&c));
    c.on_wan_changed();
    assert!(kept(&c));
    // IPv4 變塞：照常回 IPv6
    rounds(&c, 60.0, 2);
    assert!(!kept(&c));
    measured(&c, true);
    assert!(kept(&c));

    // 關掉（偏好 IPv6 優先）
    let c = ready(json!({ "v6SlowSkip": false }));
    rounds(&c, 60.0, 3);
    assert!(kept(&c));
    assert_eq!(c.stats().aaaa_slow, 0);
    assert_eq!(c.status_lite()["twFirst"]["v6SlowSkip"], false);
    // 只關「積極台灣節點」：兩個開關分開
    let c = ready(json!({ "twFirst": false }));
    assert!(c.explain(SITE, Context::default()).get("twFirst").is_none());
    rounds(&c, 60.0, 2);
    assert!(!kept(&c));
    assert_eq!(explain_tw(&c, SITE).0, "v6-slow");
}
