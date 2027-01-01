//! 線路與服務觀測（3.8.0，`linewatch.rs`）：量測、基準、uptime、JSON、存檔。假的網路、注入的時間

use super::*;
use crate::db::Ecs;
use crate::linewatch::alert::Quota;
use crate::linewatch::route::Route;
use crate::linewatch::*;
use crate::pools::PoolNode;
use crate::util::now_ms;
use kuroshio_net::probe::{SpeedSample, Timing};

/// 2027-01-01 00:00:00 UTC
pub const DAY0: u64 = 1_798_761_600;

/// 一台跑著的黑潮：網站 `shop.example.com` 原本的答案在國外（192.0.2.1，150 毫秒），黑潮換到 198.51.100.1，
/// 備用 203.0.113.1。業者用 `gcore`：沒有台灣節點、有測速檔、用鄰近網段找節點
pub struct Sim {
    pub c: Arc<Cdn>,
    pub net: Arc<MockNet>,
    pub now: Arc<Mutex<u64>>,
    /// 每一輪都有人用的：（網站、節點）
    pub used: Vec<(String, IpAddr)>,
}

pub const ORIG: &str = "192.0.2.1";
pub const NODE: &str = "198.51.100.1";
pub const ALT: &str = "203.0.113.1";
pub const SITE: &str = "shop.example.com";

pub fn page(connect: f64, total: f64) -> ProbeResult {
    ProbeResult {
        timing: Timing {
            connect_ms: connect,
            tls_ms: connect,
            ttfb_ms: (total - connect * 2.0).max(1.0),
        },
        ms: total,
        ..resp(200, &[], "<title>x</title>")
    }
}

pub fn sample(mbps: f64, bytes: u64) -> SpeedSample {
    SpeedSample {
        mbps,
        bytes,
        secs: 1.0,
        status: 200,
        ..Default::default()
    }
}

/// 各節點平常的延遲
pub fn usual(i: IpAddr) -> f64 {
    match i.to_string().as_str() {
        ORIG => 150.0,
        s if s.starts_with("198.51.100.") => 71.0,
        s if s.starts_with("203.0.113.") => 38.0,
        _ => 4.0,
    }
}

pub fn ecs(a: &str, alt: &str) -> Ecs {
    Ecs {
        verdict: Some("ok".into()),
        ips4: Some(ips(&[a])),
        alt4: (!alt.is_empty()).then(|| ips(&[alt])),
        near: Some(true),
        until: Some(now_ms() + 40 * 86_400_000),
        ..Default::default()
    }
}

pub fn add_site(c: &Cdn, site: &str, orig: &str, e: Ecs) {
    c.with_state(|st| {
        st.db.touch(site, "gcore", "cname", &ips(&[orig]), &[], None);
        // 使用時間由測試給，不用真實時間
        st.db.domains.get_mut(site).unwrap().last_seen = 0;
        st.db.set_ecs(site, e);
        st.db.set_best(site, crate::db::Strategy::Ecs);
    });
}

pub fn sim_with(cfg: Value) -> Sim {
    let net = MockNet::new();
    let mut all = json!({ "cdn": { "providers": { "cloudflare": { "enabled": true } } } });
    kuroshio_config::merge(&mut all, &cfg);
    let c = Cdn::load(&all, paths_no_seed("linewatch"), net.clone());
    c.record_tasks();
    c.no_spread();
    add_site(&c, SITE, ORIG, ecs(NODE, ALT));
    // 對照：別家業者的台灣節點
    c.with_state(|st| {
        let mut n = PoolNode::new(ip("198.18.9.1"));
        n.ms = crate::util::Num::V(4.0);
        n.pop = Some("TPE".into());
        st.pools.p.get_mut("cloudflare").unwrap().pool4 = vec![n];
    });
    net.on_ping(|i| lat(usual(i)));
    net.on_https(|i, _| page(usual(i), usual(i) * 3.0));
    net.on_sample(|_, max| sample(5.0, max));
    Sim {
        c,
        net,
        now: Arc::new(Mutex::new(DAY0)),
        used: vec![(SITE.into(), ip(NODE))],
    }
}

pub fn sim() -> Sim {
    sim_with(json!({}))
}

impl Sim {
    /// 走一輪（時間 `t`）
    pub async fn tick(&self, t: u64) {
        *self.now.lock().unwrap() = t;
        self.c.with_state(|st| {
            for (s, ip) in &self.used {
                if !st.pools.is_down(*ip) {
                    st.watch.used(s, [*ip], t);
                }
            }
        });
        self.c.watch_tick_at(t).await;
    }

    /// 從 `from` 到 `to`（含）每 30 秒一輪
    pub async fn run(&self, from: u64, to: u64) {
        for t in (from..=to).step_by(30) {
            self.tick(t).await;
        }
    }

    pub fn admin(&self, range: Range) -> Value {
        let now = *self.now.lock().unwrap();
        self.c.state().lw.admin_json(range, now, &[])
    }

    pub fn public(&self, range: Range, shown: &dyn Fn(&str) -> bool) -> Value {
        let now = *self.now.lock().unwrap();
        self.c.state().lw.public_json(range, now, shown, &[])
    }

    /// 節點所在路線的狀態
    pub fn state(&self, node: &str) -> String {
        let net = node.rsplit_once('.').unwrap().0;
        let v = self.admin(Range::Day);
        let r = v["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["net"].as_str().unwrap().starts_with(net))
            .cloned();
        r.map_or("none".into(), |r| r["state"].as_str().unwrap().into())
    }

    /// 現在會給裝置的第一個位址
    pub fn served(&self) -> String {
        let mut m = msg("x.gcdn.co", 1, &[ORIG], vec![cname(SITE, "x.gcdn.co", 600)]);
        self.c.apply(&mut m, SITE, 1);
        answer_ips(&m, 1)[0].clone()
    }

    /// 這個節點的答案裝置最多記多久
    pub fn ttl(&self, node: &str) -> u32 {
        let on = self.c.any_alert.load(std::sync::atomic::Ordering::Relaxed);
        let now = *self.now.lock().unwrap();
        let cap = if on { self.c.state().lw.ttl_cap(ip(node), now) } else { None };
        cap.unwrap_or(crate::watch::SWITCH_TTL)
    }

    pub fn kinds(&self) -> Vec<String> {
        let v = self.admin(Range::Month);
        let l = v["events"].as_array().unwrap().iter().rev();
        l.map(|e| format!("{}/{}", e["kind"].as_str().unwrap(), e["reason"].as_str().unwrap()))
            .collect()
    }

    pub fn stat(&self, k: &str) -> u64 {
        self.admin(Range::Day)["alert"]["stats"][k].as_u64().unwrap()
    }
}

/// 一個網站的格子（後台），只留有資料的尾巴
fn strip(v: &Value, site: &str, line: &str) -> String {
    let t = v["tracked"].as_array().unwrap().iter().find(|t| t["site"] == site).unwrap();
    t["strip"][line].as_str().unwrap().trim_matches('0').into()
}

fn route() -> Route {
    Route::new(1, ip(NODE), 288)
}

/// 每個時段放同一個延遲，從時段 `from` 開始
fn fill(r: &mut Route, from: u32, list: &[f64]) -> u32 {
    for (i, ms) in list.iter().enumerate() {
        r.push(*ms, false, u64::from(from + i as u32) * 300 + 10);
        r.close_slot(from + i as u32);
    }
    from + list.len() as u32
}

#[test]
fn baseline_is_p25_and_skips_slow_slots() {
    let mut r = route();
    let at = fill(&mut r, 100, &[40.0, 41.0, 42.0, 43.0, 44.0, 45.0, 46.0, 47.0]);
    assert_eq!(r.usual(), Some(41.0), "第 25 百分位");
    // 變慢的時段不放進去：再怎麼久都不會把平常拉高
    fill(&mut r, at, &[200.0; 30]);
    assert_eq!(r.usual(), Some(41.0));
    // 24 小時以前的自己失效
    fill(&mut r, 100 + 288, &[41.0; 8]);
    assert_eq!(r.usual(), Some(41.0));
}

#[test]
fn no_baseline_before_six_slots() {
    let mut r = route();
    let at = fill(&mut r, 100, &[40.0; 5]);
    assert_eq!(r.usual(), None);
    // 沒有平常就不判變慢
    r.push(900.0, false, u64::from(at) * 300);
    assert!(!r.slow_now());
    r.close_slot(at);
    assert!(r.usual().is_some());
}

#[test]
fn verdict_insufficient_same_better_worse() {
    let c = |up, slow, down| Counts { up, slow, down };
    assert_eq!(verdict(c(200, 0, 50), c(250, 0, 0), false), Verdict::Insufficient);
    assert_eq!(verdict(c(298, 0, 2), c(300, 0, 0), false), Verdict::Same);
    assert_eq!(verdict(c(297, 0, 3), c(300, 0, 0), false), Verdict::Better);
    assert_eq!(verdict(c(300, 0, 0), c(200, 97, 3), false), Verdict::Worse);
    // 小機器一天 96 個時段
    assert_eq!(verdict(c(90, 0, 6), c(96, 0, 0), true), Verdict::Better);
    assert_eq!(c(1, 1, 2).avail(), Some(0.5));
    assert_eq!(c(1, 1, 2).good(), Some(0.25));
    assert_eq!(c(0, 0, 0).avail(), None, "沒有資料不是 0 也不是 1");
}

#[test]
fn tracked_sites_sticky_24h_and_capped() {
    let s = |n: &str| -> Arc<str> { Arc::from(n) };
    let cand = |n: &str, p: &'static str, t: u64| Cand {
        site: s(n),
        provider: p,
        last_used: t,
        first: false,
    };
    let now = 1_000_000;
    let l = [
        cand("a.example.com", "gcore", now),
        cand("b.example.com", "gcore", now - 1),
        cand("c.example.com", "fastly", now - 50),
        cand("d.example.com", "gcore", now - 2),
    ];
    let pick = |kept: &[Kept], max: usize, now: u64| -> Vec<String> {
        pick_tracked(kept, &l, max, 6 * 3600, now).iter().map(|x| x.to_string()).collect()
    };
    assert_eq!(pick(&[], 2, now), ["a.example.com", "c.example.com"], "每家業者先各一個");
    assert_eq!(pick(&[], 3, now), ["a.example.com", "c.example.com", "b.example.com"]);
    let k = |since: u64, last_used: u64, off: u64| {
        vec![Kept {
            site: s("old.example.com"),
            provider: "gcore",
            since,
            last_used,
            off,
        }]
    };
    assert_eq!(pick(&k(now - 86_000, now - 3600, 0), 1, now), ["old.example.com"], "24 小時內固定");
    assert_eq!(pick(&k(now - 86_500, now - 3600, 0), 1, now), ["a.example.com"]);
    assert_eq!(
        pick(&k(now - 100, now - 7 * 3600, 0), 1, now),
        ["a.example.com"],
        "6 小時沒有人用就放掉"
    );
    assert_eq!(pick(&k(now - 100, now, 3600), 1, now), ["a.example.com"], "一小時沒有被改寫就放掉");
    assert_eq!(
        pick(&k(now - 100, now, 600), 1, now),
        ["old.example.com"],
        "暫時換回原本的還要繼續比"
    );
}

/// 一個時段一次，三條線同一個位址只量一次；不重複做 `watch` 的檢查
#[tokio::test(start_paused = true)]
async fn same_ip_measured_once_fills_both() {
    let s = sim();
    s.run(DAY0, DAY0 + 1770).await;
    let n = |ip: &str| s.net.calls(&format!("https {ip} {SITE}")).len();
    // 6 個時段（第一個不完整的也量，只是不記）：第一次選的跟現在給的是同一個節點
    assert_eq!((n(ORIG), n(NODE), n(ALT)), (6, 6, 0));
    s.tick(DAY0 + 1800).await;
    let v = s.admin(Range::Day);
    assert_eq!(v["tracked"][0]["slots"], 5);
    assert_eq!((&v["summary"]["sites"], &v["summary"]["slots"]), (&json!(1), &json!(5)));
    assert_eq!(v["summary"]["orig"]["avail"], json!(1.0));
    assert_eq!(v["summary"]["pinned"]["avail"], json!(1.0));
    assert_eq!(v["summary"]["verdict"], "insufficient");
    assert_eq!(v["summary"]["deltaPp"], Value::Null, "資料不足不給差別");
    let lat = &v["latency"];
    let last = |k: &str| lat[k].as_array().unwrap().last().unwrap().clone();
    assert_eq!((last("orig"), last("servedNear")), (json!(150.0), json!(71.0)));
    assert_eq!(lat["servedTw"], Value::Null, "沒有節點在台灣的網站");
    assert_eq!(lat["orig"].as_array().unwrap().len(), 288);
}

#[tokio::test(start_paused = true)]
async fn watch_deep_result_not_probed_twice() {
    let s = sim();
    // `watch` 每 10 分鐘挑一個節點做 HTTPS：追蹤中的網站用同一個結果
    s.run(DAY0, DAY0 + 3570).await;
    assert_eq!(s.net.calls(&format!("https {NODE} ")).len(), 12);
}

#[tokio::test(start_paused = true)]
async fn slot_pairing_requires_both_lines() {
    let s = sim();
    s.run(DAY0, DAY0 + 600).await;
    // 第一次選的不見了，原本的也沒有：只有一邊有資料的時段不算
    s.c.with_state(|st| st.db.domains.get_mut(SITE).unwrap().ips4 = Box::default());
    s.run(DAY0 + 630, DAY0 + 1500).await;
    let v = s.admin(Range::Day);
    assert_eq!(v["tracked"][0]["slots"], 2, "後面三個時段只有黑潮那一邊");
}

/// 家裡斷線：三條線都沒有資料，另外算一筆斷線
#[tokio::test(start_paused = true)]
async fn line_down_slot_is_nodata_for_all() {
    let s = sim();
    s.run(DAY0, DAY0 + 900).await;
    s.net.on_ping(|_| Latency {
        ok: false,
        ms: f64::INFINITY,
    });
    s.net.on_https(|_, _| fail("ETIMEDOUT"));
    s.run(DAY0 + 930, DAY0 + 1170).await;
    s.net.on_ping(|i| lat(usual(i)));
    s.net.on_https(|i, _| page(usual(i), usual(i) * 3.0));
    s.run(DAY0 + 1200, DAY0 + 1530).await;
    let v = s.admin(Range::Day);
    assert_eq!(v["summary"]["lineDownSlots"], 1);
    assert_eq!(v["summary"]["orig"]["avail"], json!(1.0), "不算進任何一條線");
    assert_eq!(v["tracked"][0]["slots"], 3);
    assert_eq!(s.state(NODE), "ok");
    assert!(s.kinds().is_empty());
}

#[tokio::test(start_paused = true)]
async fn restart_gap_is_nodata() {
    let s = sim();
    s.run(DAY0, DAY0 + 1800).await;
    // 停了一小時
    s.run(DAY0 + 5400, DAY0 + 7200).await;
    let v = s.admin(Range::Day);
    let n = v["tracked"][0]["slots"].as_u64().unwrap();
    assert_eq!(n, 12, "停的那段沒有資料，不推算");
    // 格子：停掉的那段是 0
    assert!(strip(&v, SITE, "served").contains('0'), "{}", v["tracked"][0]["strip"]);
    assert!(v["latency"]["orig"].as_array().unwrap().iter().filter(|x| !x.is_null()).count() == 12);
}

/// 黑潮給的比原本的差：照實記，不藏
#[tokio::test(start_paused = true)]
async fn worse_is_reported_not_hidden() {
    // 預警關掉：不換走，一直用壞的
    let s = sim_with(json!({ "linewatch": { "alert": false } }));
    s.net.on_https(|i, _| {
        if i == ip(NODE) {
            fail("ETIMEDOUT")
        } else {
            page(usual(i), usual(i) * 3.0)
        }
    });
    // `watch` 自己的檢查會把這個網站換掉：這裡只看記錄，讓它一直給同一個
    for t in (DAY0..=DAY0 + 90_000).step_by(30) {
        s.c.with_state(|st| st.db.set_ecs(SITE, ecs(NODE, "")));
        s.tick(t).await;
    }
    let v = s.admin(Range::Day);
    assert_eq!(v["summary"]["verdict"], "worse");
    assert!(v["summary"]["deltaPp"].as_f64().unwrap() < -99.0);
    assert!(v["summary"]["deltaMinutes"].as_i64().unwrap() < -1400);
    assert_eq!(s.public(Range::Day, &|_| false)["summary"], v["summary"], "公開的也一樣");
    // 7 天、30 天從每日的彙總算
    for r in [Range::Week, Range::Month] {
        let v = s.admin(r);
        assert_eq!(v["summary"]["verdict"], "worse");
        assert!(v["summary"]["slots"].as_u64().unwrap() >= 288);
    }
}

#[tokio::test(start_paused = true)]
async fn speed_not_measured_is_not_extrapolated() {
    let s = sim();
    s.net
        .on_sample(|i, max| if i == ip(NODE) { sample(0.1, 200_000) } else { sample(5.0, max) });
    s.c.with_state(|st| {
        st.lw.note_speed(ip(NODE), false, &sample(0.1, 200_000), DAY0);
    });
    s.run(DAY0, DAY0 + 600).await;
    let v = s.admin(Range::Day);
    // 上一次測速很慢，但這個時段沒有測：時段的狀態只由其他項目決定
    assert_eq!(strip(&v, SITE, "served"), "1");
}

#[tokio::test(start_paused = true)]
async fn provider_without_speed_url_is_no_speed_data() {
    let s = sim();
    s.c.with_state(|st| {
        st.db.domains.get_mut(SITE).unwrap().provider = crate::util::Field::Val(crate::util::intern("cdn77"));
    });
    s.run(DAY0, DAY0 + 600).await;
    assert!(s.net.calls("speed ").is_empty());
    let v = s.admin(Range::Day);
    assert_eq!(v["stages"]["served"]["mbps"], Value::Null);
    assert_eq!(v["stages"]["served"]["states"]["speed"], "nodata");
    assert_eq!(v["stages"]["served"]["content"], "ok");
    assert_eq!(strip(&v, SITE, "served"), "1");
}

#[tokio::test(start_paused = true)]
async fn strip_downsample_takes_worst() {
    let s = sim();
    s.run(DAY0, DAY0 + 600).await;
    // 只壞一個時段；同一個半小時、同一天都要看得到
    s.net.on_https(|i, _| {
        if i == ip(ORIG) {
            resp(502, &[], "")
        } else {
            page(usual(i), usual(i) * 3.0)
        }
    });
    s.run(DAY0 + 630, DAY0 + 1170).await;
    s.net.on_https(|i, _| page(usual(i), usual(i) * 3.0));
    s.run(DAY0 + 1200, DAY0 + 4000).await;
    let v = s.admin(Range::Day);
    assert_eq!((strip(&v, SITE, "orig"), strip(&v, SITE, "served")), ("311".into(), "111".into()));
    let t = &v["tracked"][0]["strip"];
    assert_eq!((t["orig"].as_str().unwrap().len(), &t["stepSec"]), (48, &json!(1800)));
    assert_eq!(t["t0"].as_u64().unwrap() + 48 * 1_800_000, (DAY0 + 5400) * 1000);
    assert_eq!(strip(&s.admin(Range::Week), SITE, "orig"), "3");
    assert_eq!(strip(&s.admin(Range::Month), SITE, "orig"), "3");
}

#[tokio::test(start_paused = true)]
async fn unswitched_sites_not_tracked() {
    let mut s = sim();
    // 找不到更近的節點、照原本的答案
    add_site(
        &s.c,
        "plain.example.com",
        "192.0.2.7",
        Ecs {
            verdict: Some("fail".into()),
            ips4: None,
            ..ecs(NODE, "")
        },
    );
    s.used.push(("plain.example.com".into(), ip("192.0.2.7")));
    s.run(DAY0, DAY0 + 600).await;
    assert_eq!(s.admin(Range::Day)["tracked"].as_array().unwrap().len(), 1);
    assert!(
        s.net.calls("https ").iter().filter(|x| x.contains("plain")).count() <= 1,
        "只有 watch 原本的檢查"
    );
}

/// 有人用的內建服務：沒有換節點也量，一次填兩條線；轉址、403 都算有回應
#[tokio::test(start_paused = true)]
async fn used_services_are_measured_once_and_marked_same() {
    let s = sim();
    let svc = |id: &str, host: &str| LineService {
        id: id.into(),
        name: id.to_uppercase(),
        hosts: vec![host.into()],
    };
    s.c.set_line_services(vec![
        svc("one", "one.example.net"),
        svc("two", "two.example.net"),
        svc("idle", "idle.example.net"),
        // 黑潮有換節點的服務
        svc("shop", SITE),
    ]);
    let u = |id: &str, ip: Option<IpAddr>| ServiceUse {
        id: id.into(),
        last_used: DAY0,
        ip,
    };
    s.c.note_services_used(&[u("one", Some(ip("192.0.2.50"))), u("two", None)]);
    s.net.hosts.lock().unwrap().insert("two.example.net".into(), ips(&["192.0.2.60"]));
    s.c.with_state(|st| st.db.domains.get_mut(SITE).unwrap().last_seen = DAY0 * 1000);
    s.net.on_https(|i, h| match h {
        "one.example.net" => resp(403, &[], "no robots"),
        "two.example.net" => resp(503, &[], ""),
        _ => page(usual(i), usual(i) * 3.0),
    });
    s.run(DAY0, DAY0 + 1200).await;
    assert_eq!(s.net.calls("https 192.0.2.50 one.example.net").len(), 5, "一個時段一次");
    assert!(s.net.calls("https ").iter().all(|x| !x.contains("idle")), "沒有人用的不量");
    let v = s.admin(Range::Day);
    let of = |id: &str| v["services"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap().clone();
    assert_eq!((&of("one")["same"], &of("one")["orig"]["avail"]), (&json!(true), &json!(1.0)));
    assert_eq!(of("two")["served"]["avail"], json!(0.0));
    assert_eq!(of("idle"), json!({ "id": "idle", "name": "IDLE", "measured": false }));
    assert_eq!(of("shop").get("same"), None, "黑潮有換節點的兩條線分開量");
    // 一樣的不放進合計；沒達到匿名門檻的公開頁看不出來有人用
    assert_eq!(v["summary"]["sites"], 1);
    let p = s.public(Range::Day, &|id| id == "one");
    let of = |id: &str| p["services"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap().clone();
    assert_eq!(of("one")["measured"], true);
    assert_eq!(of("two"), json!({ "id": "two", "name": "TWO", "measured": false }));
}

/// 連得上、但節點自己拒絕這個網站：只換這個網站，不動整條路線
#[tokio::test(start_paused = true)]
async fn content_failure_replaces_only_the_site() {
    let s = sim();
    s.run(DAY0, DAY0 + 600).await;
    s.net.on_https(|i, _| {
        if i == ip(NODE) {
            resp(403, &[], "<center>cloudflare</center>")
        } else {
            page(usual(i), usual(i) * 3.0)
        }
    });
    s.run(DAY0 + 630, DAY0 + 900).await;
    assert_eq!(s.served(), ALT, "改用備用的");
    assert_eq!(s.state(NODE), "ok");
    assert!(!s.c.state().pools.is_down(ip(NODE)));
}

#[tokio::test(start_paused = true)]
async fn lite_uses_15min_slots_and_3_sites() {
    let mut s = sim_with(json!({ "linewatch": { "lite": true } }));
    for i in 2..8 {
        let site = format!("s{i}.example.com");
        add_site(&s.c, &site, ORIG, ecs(&format!("198.51.100.{i}"), ""));
        s.used.push((site, ip(&format!("198.51.100.{i}"))));
    }
    s.run(DAY0, DAY0 + 2690).await;
    assert_eq!(
        s.net.calls("https ").iter().filter(|x| x.contains(ORIG)).count(),
        9,
        "一個時段每個網站一次"
    );
    s.tick(DAY0 + 2700).await;
    let v = s.admin(Range::Day);
    assert_eq!((&v["slotSec"], v["tracked"].as_array().unwrap().len()), (&json!(900), 3));
    assert_eq!(v["tracked"][0]["slots"], 2);
    assert_eq!(v["latency"]["orig"].as_array().unwrap().len(), 96);
}

/// 關掉：什麼都不做，跟 3.7 一樣
#[tokio::test(start_paused = true)]
async fn disabled_does_nothing_extra() {
    for cfg in [json!({ "linewatch": { "enabled": false } }), json!({ "cdn": { "watch": false } })] {
        let s = sim_with(cfg);
        s.run(DAY0, DAY0 + 1800).await;
        assert!(s.net.calls("speed ").is_empty());
        assert!(s.net.calls("https ").len() <= 3, "只有 watch 原本的檢查");
        for v in [s.public(Range::Day, &|_| true), s.admin(Range::Day)] {
            assert_eq!(v, json!({ "enabled": false }));
        }
        assert!(s.c.state().lw.approx_bytes() < 2048);
    }
}

#[tokio::test(start_paused = true)]
async fn wan_change_clears_baselines() {
    let s = sim();
    s.run(DAY0, DAY0 + 2400).await;
    let n = |v: &Value| v["routes"].as_array().unwrap().iter().filter(|r| !r["usualMs"].is_null()).count();
    assert_eq!(n(&s.admin(Range::Day)), 1);
    s.c.on_wan_changed();
    assert_eq!(n(&s.admin(Range::Day)), 0);
    s.tick(DAY0 + 2430).await;
    assert_eq!(n(&s.admin(Range::Day)), 0);
    assert_eq!(s.admin(Range::Day)["tracked"][0]["slots"], 7, "歷史留著");
}

/// 塞滿的一份：32 個網站 × 31 天、事件滿的
async fn full(s: &Sim) {
    s.run(DAY0, DAY0 + 900).await;
    let day = DAY0 / 86_400;
    let days: Vec<Value> = (0..31)
        .map(|i| json!([day - 30 + i, 288, 11, 12, 13, 14, 288, 15, 16, 17, 18, 255, 255, 0]))
        .collect();
    let hist: Vec<Value> = (0..32)
        .map(|i| json!([format!("a-rather-long-site-name-{i:03}.cdn.example.com"), days]))
        .collect();
    let events: Vec<Value> = (0..64)
        .map(|i| {
            json!([
                DAY0 + i,
                "switch",
                "slow",
                "cloudfront",
                "SIN",
                "NRT",
                710,
                7330,
                "a-rather-long-site-name.cdn.example.com",
                "2001:db8:1111:2222:3333:4444:5555:6666",
                "2001:db8:1111:2222:3333:4444:5555:7777"
            ])
        })
        .collect();
    let v = json!({ "v": 1, "slotSec": 300, "hist": hist, "events": events,
        "hour": [(DAY0 / 3600) - 167, vec![12_345; 168 * 3]], "day": [day - 30, vec![12_345; 31 * 3]], "days": [day - 30, vec![300; 31 * 2]],
        "quota": [day, 3, 5, 1, 600, 2048, 1024, 99] });
    let now = *s.now.lock().unwrap();
    s.c.with_state(|st| st.lw.restore(v.to_string().as_bytes(), now));
}

#[tokio::test(start_paused = true)]
async fn snapshot_roundtrip_and_size_under_64k() {
    let s = sim();
    full(&s).await;
    let a = s.c.linewatch_snapshot();
    assert!(a.len() <= 64 * 1024, "{}", a.len());
    assert!(a.len() > 30 * 1024, "沒有放掉太多：{}", a.len());
    let t = sim();
    let now = DAY0 + 900;
    *t.now.lock().unwrap() = now;
    t.c.with_state(|st| st.lw.restore(&a, now));
    assert_eq!(t.c.linewatch_snapshot(), a, "讀回來再存一樣");
    let (x, y) = (s.admin(Range::Month), t.admin(Range::Month));
    assert_eq!(
        (&x["summary"]["slots"], &x["latency"], &x["events"]),
        (&y["summary"]["slots"], &y["latency"], &y["events"])
    );
    assert_eq!(y["alert"]["quota"]["switches"]["used"], 3, "重新啟動不會多出名額");
    assert_eq!(y["budget"]["speedBytesToday"], 3072 * 1024);
    // 不認得的版本、壞掉的、時段長度不一樣的：整份不用
    for bad in [
        b"not json".to_vec(),
        b"{\"v\":2,\"slotSec\":300}".to_vec(),
        String::from_utf8(a.clone())
            .unwrap()
            .replace("\"slotSec\":300", "\"slotSec\":900")
            .into_bytes(),
        b"{\"v\":1,\"slotSec\":300,\"hist\":[[1,2],[\"x\",[[1]]],null],\"events\":[[9],[1,\"<b>\",\"slow\"]],\"hour\":[1]}".to_vec(),
    ] {
        let t = sim();
        t.c.with_state(|st| st.lw.restore(&bad, now));
        assert_eq!(t.admin(Range::Month)["summary"]["slots"], 0);
        assert!(t.kinds().is_empty());
    }
}

/// 規劃 5.1：一般 160 KB、小機器 64 KB 以內（不含外部資料）
#[tokio::test(start_paused = true)]
async fn memory_stays_within_the_plan() {
    for (lite, max) in [(false, 150 * 1024), (true, 60 * 1024)] {
        let mut s = sim_with(json!({ "linewatch": { "lite": lite }, "cdn": { "lite": lite } }));
        for i in 0..70u8 {
            let (site, node) = (format!("site{i}.example.com"), format!("198.18.{i}.1"));
            add_site(&s.c, &site, ORIG, ecs(&node, ""));
            s.used.push((site, ip(&node)));
        }
        s.c.set_line_services(
            (0..30)
                .map(|i| LineService {
                    id: format!("svc{i}"),
                    name: format!("服務 {i}"),
                    hosts: vec![format!("svc{i}.example.net")],
                })
                .collect(),
        );
        let l: Vec<ServiceUse> = (0..30)
            .map(|i| ServiceUse {
                id: format!("svc{i}"),
                last_used: DAY0,
                ip: Some(ip("192.0.2.50")),
            })
            .collect();
        s.c.note_services_used(&l);
        full(&s).await;
        s.run(DAY0 + 930, DAY0 + 8000).await;
        let v = s.admin(Range::Day);
        let b = v["budget"]["memoryBytes"].as_u64().unwrap();
        assert_eq!(v["routes"].as_array().unwrap().len(), if lite { 24 } else { 64 });
        assert_eq!(v["tracked"].as_array().unwrap().len(), if lite { 6 } else { 16 });
        assert!(b <= max, "lite={lite}：{b}");
        let before = b;
        s.c.linewatch_release_memory();
        assert!(s.admin(Range::Day)["budget"]["memoryBytes"].as_u64().unwrap() < before);
    }
}

/// 公開的那一份：整份掃一遍，不能有位址、網段、沒達到門檻的網站名稱
#[tokio::test(start_paused = true)]
async fn public_json_has_no_address_or_site_name() {
    fn walk(v: &Value, f: &mut dyn FnMut(&str, bool)) {
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| {
                f(k, true);
                walk(v, f);
            }),
            Value::Array(l) => l.iter().for_each(|v| walk(v, f)),
            Value::String(s) => f(s, false),
            _ => {}
        }
    }
    let s = sim();
    s.c.set_line_services(vec![LineService {
        id: "svc".into(),
        name: "服務".into(),
        hosts: vec!["svc.example.net".into()],
    }]);
    s.c.note_services_used(&[ServiceUse {
        id: "svc".into(),
        last_used: DAY0,
        ip: Some(ip("192.0.2.50")),
    }]);
    full(&s).await;
    for range in [Range::Day, Range::Week, Range::Month] {
        let v = s.public(range, &|_| true);
        assert_eq!(v["enabled"], true);
        for k in ["tracked", "routes", "alert", "budget", "speeds"] {
            assert_eq!(v.get(k), None, "{k}");
        }
        assert!(!v["events"].as_array().unwrap().is_empty());
        walk(&v, &mut |x, key| {
            assert!(!x.contains("example."), "網站名稱：{x}");
            assert!(
                x.split(|c: char| !(c.is_ascii_hexdigit() || ".:".contains(c)))
                    .all(|w| w.parse::<IpAddr>().is_err()),
                "位址：{x}"
            );
            assert!(!x.contains("/24") && !x.contains("/48"), "網段：{x}");
            assert!(
                !key || !["node", "net", "route", "from", "to", "probe", "ip"].contains(&x),
                "欄位：{x}"
            );
        });
        assert_eq!(v["stages"]["site"], Value::Null);
        // 後台的有
        let a = s.admin(range).to_string();
        assert!(a.contains(SITE) && a.contains(NODE) && a.contains("198.51.100.0/24"));
    }
    let st = s.c.linewatch_status();
    assert_eq!(
        (&st["enabled"], &st["level"], &st["speed"]),
        (&json!(true), &json!("calm"), &json!("observe"))
    );
}

#[test]
fn speed_quota_is_spread_over_the_day() {
    let mb = 48;
    let day = DAY0;
    let mut q = Quota::default();
    q.roll(day);
    // 例行：照時間平均分配，最多用到三分之二
    let mut used = vec![];
    for t in (day..day + 86_400).step_by(60) {
        q.roll(t);
        if q.speed_ok(true, 1, mb, t) {
            q.use_speed(true, 524_288);
            used.push(t - day);
        }
    }
    assert_eq!(used.len(), 64, "32 MiB");
    assert!(used.iter().filter(|t| **t < 43_200).count() <= 41, "不會早早用完");
    assert!(*used.last().unwrap() > 70_000);
    // 懷疑時：台灣晚上 8 點以前最多用掉保留的一半，晚上一定還有
    let mut q = Quota::default();
    q.roll(day);
    let mut n = 0;
    while q.speed_ok(false, 1, mb, day + 100) {
        q.use_speed(false, 524_288);
        n += 1;
    }
    assert_eq!(n, 16);
    assert!(q.speed_ok(false, 3, mb, day + 12 * 3600));
    // 0 = 不測；換日歸零
    assert!(!Quota::default().speed_ok(true, 1, 0, day) && !Quota::default().speed_ok(false, 1, 0, day));
    q.roll(day + 86_400);
    assert_eq!(q.speed_kb(), 0);
}

/// 頁面用到的欄位與列舉值（`data/dashboard/dashboard.js`、`tools/line-fixture.js`）
#[tokio::test(start_paused = true)]
async fn public_json_matches_the_page() {
    let s = sim();
    s.c.set_line_services(vec![LineService {
        id: "svc".into(),
        name: "服務".into(),
        hosts: vec!["svc.example.net".into()],
    }]);
    s.c.note_services_used(&[ServiceUse {
        id: "svc".into(),
        last_used: DAY0,
        ip: Some(ip("192.0.2.50")),
    }]);
    // 剛啟動：還沒有任何時段
    s.tick(DAY0 + 30).await;
    let v = s.public(Range::Day, &|_| true);
    assert_eq!(v["summary"]["verdict"], "insufficient");
    assert_eq!((&v["summary"]["slots"], &v["summary"]["orig"]), (&json!(0), &Value::Null));
    s.run(DAY0 + 60, DAY0 + 900).await;
    s.net.on_ping(|i| lat(usual(i) + if i == ip(NODE) { 500.0 } else { 0.0 }));
    s.run(DAY0 + 930, DAY0 + 4500).await;
    for range in [Range::Day, Range::Week, Range::Month] {
        let v = s.public(range, &|_| true);
        assert_eq!((&v["startedAt"], &v["range"]), (&json!((DAY0 + 30) * 1000), &json!(range.name())));
        for k in [
            "sites",
            "slots",
            "orig",
            "pinned",
            "served",
            "verdict",
            "deltaPp",
            "deltaMinutes",
            "switchDeltaPp",
            "switches",
            "lineDownSlots",
        ] {
            assert!(v["summary"].get(k).is_some(), "summary.{k}");
        }
        for (x, keys) in [
            (&v["others"], vec!["sites", "slots", "orig", "served", "strip"]),
            (
                &v["services"][0],
                vec!["id", "name", "measured", "slots", "orig", "served", "verdict", "strip", "same"],
            ),
            (&v["latency"], vec!["t0", "stepSec", "orig", "servedTw", "servedNear"]),
            (
                &v["stages"]["served"],
                vec!["connectMs", "tlsMs", "ttfbMs", "mbps", "content", "states"],
            ),
            (&v["cdn"][0], vec!["id", "name", "own", "pops"]),
        ] {
            for k in keys {
                assert!(x.get(k).is_some(), "{k}：{x}");
            }
        }
        assert_eq!(v["others"]["sites"], 1);
        for line in ["orig", "served"] {
            assert!(["ok", "mismatch", "refused", "error"].contains(&v["stages"][line]["content"].as_str().unwrap()));
            let st = v["stages"][line]["states"].as_object().unwrap();
            assert_eq!(st.len(), 5);
            for k in ["connect", "tls", "ttfb", "speed", "content"] {
                assert!(["ok", "slow", "down", "nodata"].contains(&st[k].as_str().unwrap()), "{k}");
            }
        }
        for c in v["cdn"].as_array().unwrap() {
            assert!(crate::providers::get(c["id"].as_str().unwrap()).is_some());
            for p in c["pops"].as_array().unwrap() {
                assert!(["ok", "slow", "down", "nodata"].contains(&p["own"].as_str().unwrap()));
                assert_eq!(p["code"].as_str().unwrap().len(), 3);
            }
        }
        for e in v["events"].as_array().unwrap() {
            let kinds = ["suspect", "switch", "degraded", "recover", "busy", "ext", "new-normal", "flapping"];
            assert!(kinds.contains(&e["kind"].as_str().unwrap()), "{e}");
            assert!(!e["text"].as_str().unwrap().is_empty());
        }
    }
}
