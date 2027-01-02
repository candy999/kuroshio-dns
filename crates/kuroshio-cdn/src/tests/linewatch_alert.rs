//! 線路與服務觀測的預警（3.8.0，`linewatch/alert.rs`）：狀態機（純函式）、名額、換走與恢復、2027-01-01 事件重播

use super::linewatch::*;
use super::*;
use crate::config::{LineWatchCfg, SpeedMode};
use crate::linewatch::alert::*;
use crate::linewatch::route::Route;
use crate::linewatch::{ExtHint, Range, RouteState};
use kuroshio_net::probe::SpeedSample;
use std::sync::atomic::Ordering::Relaxed;

const T: u64 = 1_000_000;

fn k() -> K {
    K::new(&LineWatchCfg::from_value(&json!({}), true, false), false)
}

fn input() -> In {
    In {
        alert: true,
        slow: false,
        severe: false,
        first_slow: None,
        clear_for: 0,
        used: true,
        held: false,
        alt_dead: false,
        can: Can::Yes,
        room: true,
    }
}

fn confirm(at: u64) -> Confirm {
    Confirm {
        at,
        cur_bad: true,
        control_slow: false,
        better: true,
        why: WHY_SLOW,
        alt: Some(ip(ALT)),
    }
}

/// 已經進入懷疑 `ago` 秒
fn suspect(ago: u64) -> Alert {
    Alert {
        state: RouteState::Suspect,
        why: WHY_SLOW,
        since: T - ago,
        asked: T - 30,
        ttl_until: T + 1000,
        ..Default::default()
    }
}

/// 有平常（40 毫秒）的路線
fn route() -> Route {
    let mut r = Route::new(1, ip(NODE), 288);
    r.set_usual(40.0);
    r
}

fn feed(r: &mut Route, from: u64, list: &[f64]) -> u64 {
    for (i, ms) in list.iter().enumerate() {
        r.push(*ms, false, from + i as u64 * 30);
    }
    from + (list.len() as u64 - 1) * 30
}

#[test]
fn single_slow_sample_does_nothing() {
    let mut r = route();
    let t = feed(&mut r, T, &[40.0, 40.0, 40.0, 40.0, 40.0, 300.0]);
    assert!(!r.slow_for(120, 30, t, false) && !r.slow_for(60, 30, t, true));
    // 慢 50% 但不到 30 毫秒：不算
    let mut r = route();
    let t = feed(&mut r, T, &[65.0; 6]);
    assert!(!r.slow_for(120, 30, t, false));
}

#[test]
fn suspect_after_120s_majority_slow() {
    let mut r = route();
    let t = feed(&mut r, T, &[40.0, 90.0, 90.0]);
    assert!(!r.slow_for(120, 30, t, false), "還沒涵蓋 120 秒");
    let t = feed(&mut r, t + 30, &[90.0, 90.0, 40.0]);
    assert!(r.slow_for(120, 30, t, false), "三分之二以上慢就算");
    assert_eq!(r.first_slow(120, t), Some(T + 30));
    assert!(!r.slow_for(120, 30, t, true), "不嚴重");
    // 一輪裡有好幾個節點：最快的那個不慢就不是路線的問題
    let mut r = route();
    for i in 0..6 {
        r.push(90.0, false, T + i * 30);
        r.push(41.0, false, T + i * 30);
    }
    assert!(!r.slow_for(120, 30, T + 150, false));
    // 進入懷疑：馬上排一次確認，有效時間最多縮短 30 分鐘
    let mut a = Alert::default();
    let i = In {
        slow: true,
        first_slow: Some(T - 120),
        ..input()
    };
    assert_eq!(step(&mut a, &i, &k(), T), [Act::Log("suspect")]);
    assert_eq!(
        (a.state, a.since, a.want, a.ttl_until),
        (RouteState::Suspect, T - 120, true, T + 1800)
    );
}

#[test]
fn switch_needs_240s_confirm_and_better_alt() {
    let i = In { slow: true, ..input() };
    // 還沒滿 240 秒
    let mut a = suspect(210);
    a.confirm = Some(confirm(T - 10));
    assert!(step(&mut a, &i, &k(), T).is_empty());
    // 滿了但沒有新的確認：再排一次
    let mut a = suspect(240);
    a.confirm = Some(confirm(T - 200));
    a.asked = T - 60;
    assert!(step(&mut a, &i, &k(), T).is_empty());
    assert!(a.want);
    // 確認過、有更好的
    let mut a = suspect(240);
    a.confirm = Some(confirm(T - 30));
    assert_eq!(step(&mut a, &i, &k(), T), [Act::Hold(WHY_SLOW), Act::Log("switch")]);
    assert_eq!((a.state, a.switches_24h(T)), (RouteState::Held, 1));
    assert_eq!(a.alt, crate::pools::net_key(ip(ALT)), "換過去的那條也縮短");
}

#[test]
fn severe_path_60_120() {
    let mut r = route();
    let t = feed(&mut r, T, &[40.0, 700.0, 700.0]);
    assert!(!r.slow_for(60, 30, t, true), "60 秒內要全部都嚴重");
    let t = feed(&mut r, t + 30, &[700.0]);
    assert!(r.slow_for(60, 30, t, true));
    let i = In {
        severe: true,
        slow: true,
        ..input()
    };
    let mut a = suspect(90);
    a.severe = true;
    a.confirm = Some(confirm(T - 30));
    assert!(step(&mut a, &i, &k(), T).is_empty());
    a.since = T - 120;
    assert_eq!(step(&mut a, &i, &k(), T)[0], Act::Hold(WHY_SLOW));
}

#[test]
fn lite_severe_needs_two_samples() {
    let c = LineWatchCfg::from_value(&json!({}), true, true);
    let k = K::new(&c, true);
    assert_eq!((k.tick, k.severe_suspect, k.severe_confirm), (60, 120, 180));
    let mut r = route();
    r.push(700.0, false, T);
    assert!(!r.slow_for(k.severe_suspect, k.tick, T, true));
    r.push(700.0, false, T + 60);
    r.push(700.0, false, T + 120);
    assert!(r.slow_for(k.severe_suspect, k.tick, T + 120, true));
}

#[test]
fn no_switch_when_control_slow() {
    let i = In { slow: true, ..input() };
    let busy = Confirm {
        control_slow: true,
        ..confirm(T)
    };
    let fine = Confirm {
        cur_bad: false,
        ..confirm(T)
    };
    for (c, why) in [(busy, "line-busy"), (fine, "not-confirmed")] {
        let mut a = suspect(300);
        a.confirm = Some(c);
        assert_eq!(step(&mut a, &i, &k(), T), [Act::Log(why)]);
        assert_eq!(a.state, RouteState::Ok);
        // 還是慢：5 分鐘內不再懷疑，不會每一輪都確認一次
        assert!(step(&mut a, &i, &k(), T + 270).is_empty());
        assert_eq!(a.state, RouteState::Ok);
        step(&mut a, &i, &k(), T + 300);
        assert_eq!(a.state, RouteState::Suspect);
    }
}

#[test]
fn no_better_alt_goes_degraded_with_ttl_only() {
    let i = In { slow: true, ..input() };
    let mut a = suspect(300);
    a.confirm = Some(Confirm {
        better: false,
        ..confirm(T)
    });
    assert_eq!(step(&mut a, &i, &k(), T), [Act::Log("degraded")]);
    assert_eq!(a.state, RouteState::Degraded);
    // 之後找到更好的：換走
    a.confirm = Some(confirm(T + 60));
    assert_eq!(step(&mut a, &i, &k(), T + 60)[0], Act::Hold(WHY_SLOW));
    // 一次事件的確認次數有上限：之後每個時段一次
    let mut a = Alert {
        state: RouteState::Degraded,
        since: T,
        ..Default::default()
    };
    let mut n = 0;
    for t in (T..T + 9000).step_by(30) {
        step(&mut a, &i, &k(), t);
        n += usize::from(std::mem::take(&mut a.want));
    }
    assert!((30..=56).contains(&n), "{n}");
}

#[test]
fn route_flap_cap_4_per_day_then_finding() {
    let mut q = Quota::default();
    q.roll(T);
    let mut a = Alert::default();
    for n in 0..4 {
        assert_eq!(q.can_switch(&a, &k(), 0, T), Can::Yes);
        a.switches[n] = T - 3600 * n as u64;
    }
    assert_eq!(q.can_switch(&a, &k(), 0, T), Can::RouteMax);
    assert_eq!(q.can_switch(&a, &k(), 0, T + 76_000), Can::Yes, "最早那一次滿 24 小時");
    let i = In {
        slow: true,
        can: Can::RouteMax,
        ..input()
    };
    let mut b = Alert {
        switches: a.switches,
        confirm: Some(confirm(T)),
        ..suspect(300)
    };
    // 固定用的節點壞掉、放回來之後又慢：不再換走
    assert_eq!(step(&mut b, &i, &k(), T), [Act::Log("degraded")]);
    // 同一輪已經換過別條：等下一輪，不降級
    let i = In { can: Can::Later, ..i };
    let mut b = suspect(300);
    b.confirm = Some(confirm(T));
    assert!(step(&mut b, &i, &k(), T).is_empty());
    assert_eq!(b.state, RouteState::Suspect);
}

#[test]
fn global_switch_cap() {
    let (k, a) = (k(), Alert::default());
    let mut q = Quota::default();
    q.roll(T);
    assert_eq!(q.can_switch(&a, &k, 1, T), Can::Later, "一輪一個");
    q.switches = k.switch_day;
    assert_eq!(q.can_switch(&a, &k, 0, T), Can::DayMax);
    q.roll(T + 86_400);
    assert_eq!(q.can_switch(&a, &k, 0, T + 86_400), Can::Yes);
}

#[test]
fn recheck_quota_episode_hour_day() {
    let k = k();
    // 從 UTC 0 點開始算
    let t0 = T / 86_400 * 86_400;
    let mut q = Quota::default();
    q.roll(t0);
    assert_eq!(q.recheck_left(&k), 8);
    q.use_recheck(8);
    q.use_recheck(8);
    q.use_recheck(5);
    assert_eq!(q.recheck_left(&k), 3);
    q.use_recheck(3);
    assert_eq!(q.recheck_left(&k), 0);
    for h in 1..=3 {
        q.roll(t0 + h * 3600);
        assert_eq!(q.recheck_left(&k), 8);
        q.use_recheck(24);
    }
    q.roll(t0 + 4 * 3600);
    assert_eq!(q.recheck_left(&k), 0, "一天的上限");
    q.roll(t0 + 86_400);
    assert_eq!(q.recheck_left(&k), 8);
}

#[test]
fn speed_is_judged_by_comparing_on_the_spot() {
    let j = |cur: SpeedSample, alt: Option<SpeedSample>, alt_ok: bool, ctl: Option<SpeedSample>| {
        speed_judge(&cur, alt.as_ref(), alt_ok, ctl.as_ref(), SPEED_POOR_MBPS)
    };
    let (slow, good) = (sample(0.15, 400_000), sample(5.0, 524_288));
    assert_eq!(j(slow, Some(good), true, Some(good)), SpeedVerdict::Better);
    assert_eq!(
        j(slow, Some(good), true, Some(sample(0.3, 524_288))),
        SpeedVerdict::Busy,
        "對照沒有快 3 倍"
    );
    assert_eq!(
        j(slow, Some(sample(0.46, 524_288)), true, Some(good)),
        SpeedVerdict::Poor,
        "候選不到 0.5 MB/s"
    );
    assert_eq!(j(slow, Some(good), true, None), SpeedVerdict::Poor, "沒有對照：不換");
    assert_eq!(j(sample(0.25, 524_288), Some(good), true, Some(good)), SpeedVerdict::Fine);
    // 候選沒有測速檔：幾乎收不到資料才換
    assert_eq!(j(slow, None, true, Some(good)), SpeedVerdict::Poor);
    assert_eq!(j(sample(0.01, 20_000), None, true, Some(good)), SpeedVerdict::Better);
    assert_eq!(j(sample(0.01, 20_000), None, false, Some(good)), SpeedVerdict::Poor);
    // 不是 2xx、沒有連上：沒有資料，不算失敗
    let bad = |status| SpeedSample { status, ..sample(0.0, 0) };
    assert_eq!(j(bad(403), Some(good), true, Some(good)), SpeedVerdict::Unknown);
    assert_eq!(j(bad(0), Some(good), true, Some(good)), SpeedVerdict::Unknown);
    // 相對變慢只在 switch 才改門檻
    assert_eq!(speed_floor(SpeedMode::Observe, Some(5.0)), SPEED_POOR_MBPS);
    assert_eq!(speed_floor(SpeedMode::Switch, Some(5.0)), 1.0);
    assert_eq!(speed_floor(SpeedMode::Switch, Some(2.0)), 0.6);
    assert!(speed_relative_slow(0.9, Some(5.0)) && !speed_relative_slow(0.9, None) && !speed_relative_slow(1.1, Some(9.0)));
}

// ============================================================ 接起來

/// 有平常之後的開始時間
const WARM: u64 = DAY0 + 2400;

async fn warm(cfg: Value) -> Sim {
    let s = sim_with(cfg);
    s.run(DAY0, WARM).await;
    assert_eq!(s.state(NODE), "ok");
    s
}

/// 從現在起 `f(節點)` 的延遲
fn ping(s: &Sim, f: impl Fn(IpAddr) -> f64 + Send + Sync + Clone + 'static) {
    let g = f.clone();
    s.net.on_ping(move |i| lat(f(i)));
    s.net.on_https(move |i, _| page(g(i), g(i) * 3.0));
}

fn slow_node(i: IpAddr) -> f64 {
    usual(i) + if i == ip(NODE) { 500.0 } else { 0.0 }
}

/// 慢了就換走；連得上不算恢復，要連續 5 分鐘不慢、網站確認正常
#[tokio::test(start_paused = true)]
async fn held_node_not_recovered_by_tcp_alone() {
    let s = warm(json!({})).await;
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 90).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE)), ("suspect", 20));
    assert_eq!(s.served(), NODE);
    s.run(WARM + 120, WARM + 150).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("held", ALT));
    assert_eq!(s.ttl(ALT), 20, "換過去的也縮短，才能很快換回來");
    let down = WARM + 150;
    s.run(down + 30, down + 1800).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("held", ALT), "連得上但還是慢");
    assert_eq!(s.ttl(ALT), 60, "最多縮短 30 分鐘");
    assert_eq!(s.stat("improved"), 1);
    // 恢復
    ping(&s, usual);
    let t = down + 1830;
    s.run(t, t + 270).await;
    assert_eq!(s.state(NODE), "held");
    s.run(t + 300, t + 330).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str(), s.ttl(NODE)), ("ok", NODE, 60));
    assert_eq!(s.kinds(), ["suspect/slow", "switch/slow", "recover/slow"]);
    let v = s.public(Range::Day, &|_| false);
    assert_eq!(v["summary"]["switches"], 1);
}

#[tokio::test(start_paused = true)]
async fn recover_after_300s_clear_and_probe_ok() {
    let s = warm(json!({})).await;
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 180).await;
    assert_eq!(s.state(NODE), "held");
    // 延遲正常了，但網站還打不開
    s.net.on_ping(|i| lat(usual(i)));
    s.net
        .on_https(|i, _| if i == ip(NODE) { fail("ETIMEDOUT") } else { page(usual(i), 500.0) });
    s.run(WARM + 210, WARM + 1500).await;
    assert_eq!(s.state(NODE), "held");
    s.net.on_https(|i, _| page(usual(i), 500.0));
    s.run(WARM + 1530, WARM + 1950).await;
    assert_eq!(s.state(NODE), "ok");
}

#[tokio::test(start_paused = true)]
async fn new_normal_after_3h_releases_hold() {
    let s = warm(json!({})).await;
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 10_860).await;
    assert_eq!(s.stat("newNormal"), 1);
    s.run(WARM + 10_890, WARM + 10_980).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("ok", NODE));
    let v = s.admin(Range::Day);
    let r = v["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["net"] == "198.51.100.0/24")
        .unwrap();
    assert_eq!(r["usualMs"], 571.0);
    s.run(WARM + 11_010, WARM + 13_000).await;
    assert_eq!(s.stat("suspect"), 1, "不再因為同一件事懷疑");
}

/// 六成以上的路線一起慢：整條線路的問題，不動
#[tokio::test(start_paused = true)]
async fn all_slow_sets_busy_and_no_ttl_change() {
    let mut s = sim();
    for i in 1..=3 {
        s.used.push((format!("tw{i}.example.com"), ip(&format!("198.18.{i}.1"))));
    }
    s.run(DAY0, WARM).await;
    ping(&s, |i| usual(i) + 200.0);
    s.run(WARM + 30, WARM + 900).await;
    let v = s.public(Range::Day, &|_| false);
    assert_eq!(v["level"], "busy");
    assert!(v["levelText"].as_str().unwrap().contains("線路整體變慢"));
    assert_eq!((s.ttl(NODE), s.stat("switched"), s.served().as_str()), (60, 0, NODE));
    assert!(!s.c.any_alert.load(Relaxed));
    assert!(s.kinds().contains(&"busy/line-busy".to_string()));
}

/// 對照節點也慢：家裡在大量下載，不換
#[tokio::test(start_paused = true)]
async fn control_node_slow_means_the_line_is_busy() {
    let s = warm(json!({})).await;
    ping(&s, |i| usual(i) + 200.0);
    s.run(WARM + 30, WARM + 600).await;
    assert_eq!((s.stat("switched"), s.served().as_str()), (0, NODE));
    assert!(s.stat("lineBusy") >= 1);
}

#[tokio::test(start_paused = true)]
async fn uplink_suspect_freezes() {
    let s = warm(json!({})).await;
    ping(&s, slow_node);
    let n = s.net.calls("https ").len();
    for t in (WARM + 30..WARM + 600).step_by(30) {
        s.net.uplink.note_no_route(ip("1.1.1.1"));
        assert!(s.net.uplink.suspect(false));
        s.tick(t).await;
    }
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE), s.served().as_str()), ("ok", 60, NODE));
    assert!(s.net.calls("https ").len() <= n + 3, "只有 watch 原本的檢查");
}

#[tokio::test(start_paused = true)]
async fn no_probe_while_linegate_active() {
    let s = warm(json!({})).await;
    let gate = crate::jobs::linegate::LineGate::new(s.net.clone());
    let w = gate.watch("test", 10, vec![]).await;
    assert!(crate::jobs::linegate::active());
    let n = s.net.calls("speed ").len();
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 300).await;
    assert_eq!(s.state(NODE), "suspect", "狀態照走");
    assert_eq!(s.net.calls("speed ").len(), n);
    assert_eq!(s.served(), NODE, "沒有確認就不換");
    drop(w);
    assert!(!crate::jobs::linegate::active());
    s.run(WARM + 330, WARM + 390).await;
    assert_eq!(s.served(), ALT);
}

#[tokio::test(start_paused = true)]
async fn alert_off_measures_but_never_acts() {
    let s = warm(json!({ "linewatch": { "alert": false } })).await;
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 1800).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE), s.served().as_str()), ("ok", 60, NODE));
    let v = s.admin(Range::Day);
    assert!(v["summary"]["served"]["good"].as_f64().unwrap() < 1.0, "照樣記變慢");
    assert_eq!(v["summary"]["served"]["avail"], 1.0);
    assert!(s.kinds().is_empty());
}

#[tokio::test(start_paused = true)]
async fn ttl_cap_20_never_below_trial_ttl() {
    for (trial, want) in [(10, 20), (30, 30), (90, 60)] {
        let s = warm(json!({ "cdn": { "trialTtl": trial } })).await;
        ping(&s, slow_node);
        s.run(WARM + 30, WARM + 120).await;
        assert_eq!(s.ttl(NODE), want);
        assert_eq!(s.ttl("198.18.7.7"), 60, "別的路線不變");
        // 背景停了：自己失效
        *s.now.lock().unwrap() = WARM + 120 + 121;
        assert_eq!(s.ttl(NODE), 60);
    }
}

/// 真的查詢：平常 60 秒，縮短中 20 秒（查詢路徑用真實時間）
#[tokio::test(start_paused = true)]
async fn query_path_reads_only_bool_when_calm() {
    let s = sim();
    let ask = || {
        let mut m = msg("x.gcdn.co", 1, &[ORIG], vec![cname(SITE, "x.gcdn.co", 600)]);
        s.c.apply(&mut m, SITE, 1).ttl_cap
    };
    let now = crate::util::now_ms() / 1000;
    s.run(now - 2700, now - 120).await;
    assert_eq!(ask(), Some(60));
    ping(&s, slow_node);
    s.run(now - 90, now).await;
    assert_eq!(s.state(NODE), "suspect");
    assert_eq!(ask(), Some(20));
    // 旗標沒亮：不去查名單
    s.c.any_alert.store(false, Relaxed);
    assert_eq!(ask(), Some(60));
}

/// 沒有更好的：留著，縮短有效時間最多 30 分鐘
#[tokio::test(start_paused = true)]
async fn ttl_episode_max_30min() {
    let s = warm(json!({})).await;
    s.c.with_state(|st| st.db.set_ecs(SITE, ecs(NODE, "")));
    // 慢一點點：原本的答案（150 毫秒）沒有比較好
    ping(&s, |i| usual(i) + if i == ip(NODE) { 50.0 } else { 0.0 });
    s.run(WARM + 30, WARM + 600).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE), s.served().as_str()), ("degraded", 20, NODE));
    s.run(WARM + 630, WARM + 2100).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE)), ("degraded", 60));
    ping(&s, usual);
    s.run(WARM + 2130, WARM + 2460).await;
    assert_eq!(s.state(NODE), "ok");
    assert_eq!(s.kinds(), ["suspect/slow", "degraded/slow", "recover/slow"]);
}

fn official(p: &str) -> ExtHint {
    ExtHint::ProviderStatus { provider: p.into() }
}

/// 外部提示：只排確認、縮短鄰近國家節點的有效時間，不改狀態
#[tokio::test(start_paused = true)]
async fn ext_hint_only_schedules_confirm() {
    let mut s = sim();
    s.used.push(("tw.example.com".into(), ip("198.18.9.1")));
    s.run(DAY0, WARM).await;
    s.c.with_state(|st| {
        let r = st.lw.route_mut(ip("198.18.9.1")).unwrap();
        (r.place, r.tw) = (*b"TPE", true);
    });
    let n = s.net.calls("https ").len();
    s.c.linewatch_hint_at(&ExtHint::IspSlow { until: WARM + 600 }, WARM);
    s.tick(WARM + 30).await;
    assert!(s.net.calls("https ").len() >= n + 2, "確認了一次");
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("ok", NODE));
    assert_eq!((s.ttl(NODE), s.ttl("198.18.9.1")), (20, 60), "台灣的不縮短");
    assert_eq!(s.public(Range::Day, &|_| false)["level"], "watch");
    s.run(WARM + 60, WARM + 630).await;
    assert_eq!(
        (s.ttl(NODE), s.public(Range::Day, &|_| false)["level"].clone()),
        (60, json!("calm"))
    );
    // 官方燈號：只確認那一家，不縮短
    let n = s.net.calls("https ").len();
    s.c.linewatch_hint_at(&official("fastly"), WARM + 630);
    assert_eq!(s.stat("hints"), 1, "沒有在用的那一家不算");
    s.c.linewatch_hint_at(&official("gcore"), WARM + 630);
    s.tick(WARM + 660).await;
    assert!(s.net.calls("https ").len() >= n + 2);
    assert_eq!(s.ttl(NODE), 60);
    assert_eq!(s.kinds(), ["ext/isp", "ext/official"]);
}

#[tokio::test(start_paused = true)]
async fn ext_actions_capped_per_day() {
    let s = warm(json!({})).await;
    for i in 0..20 {
        s.c.linewatch_hint_at(&official("gcore"), WARM + i);
    }
    assert_eq!(s.stat("hints"), 6);
}

/// 全域縮短一次最多 20 分鐘、一天最多 3 小時
#[tokio::test(start_paused = true)]
async fn ttl_global_daily_cap() {
    let s = warm(json!({})).await;
    let (mut short, mut longest, mut run) = (0, 0, 0);
    for t in (WARM + 30..WARM + 6 * 3600).step_by(30) {
        s.c.linewatch_hint_at(&ExtHint::IspSlow { until: t + 300 }, t);
        s.tick(t).await;
        run = if s.ttl(NODE) == 20 { run + 30 } else { 0 };
        short += u32::from(run > 0) * 30;
        longest = longest.max(run);
    }
    assert!(longest <= 1200 && longest > 600, "{longest}");
    assert!(short <= 10_800, "{short}");
    assert_eq!(s.stat("hints"), 1, "一直成立的是同一次");
}

/// 反應快但下載很慢：兩次都不能用、對照正常、候選快很多 → 換走（`observe` 也會）
#[tokio::test(start_paused = true)]
async fn speed_dead_twice_with_control_ok_switches_even_in_observe() {
    let s = warm(json!({})).await;
    s.net
        .on_sample(|i, max| if i == ip(NODE) { sample(0.15, 300_000) } else { sample(5.0, max) });
    let n = s.net.calls(&format!("speed {NODE}")).len();
    let mut t = WARM;
    while s.net.calls(&format!("speed {NODE}")).len() == n {
        t += 30;
        assert!(t < WARM + 14_400, "例行測速四小時一次");
        s.tick(t).await;
    }
    assert_eq!(s.served(), NODE, "一次不換");
    s.tick(t + 30).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE)), ("suspect", 20));
    s.run(t + 60, t + 120).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("held", ALT));
    assert_eq!(s.kinds(), ["suspect/speed", "switch/speed"]);
    let v = s.admin(Range::Day);
    assert!(v["events"][0]["text"].as_str().unwrap().contains("下載很慢"), "{}", v["events"][0]);
    // 速度沒恢復就不換回來；恢復了才換回來
    s.run(t + 150, t + 1800).await;
    assert_eq!(s.state(NODE), "held");
    s.net.on_sample(|_, max| sample(5.0, max));
    // 一直不行就越隔越久才再測（最久 40 分鐘）
    s.run(t + 1830, t + 1800 + 2700).await;
    assert_eq!((s.state(NODE).as_str(), s.served().as_str()), ("ok", NODE));
}

/// 沒有更好的可以換：那個時段算不可用（反應快但實際上不能用）
#[tokio::test(start_paused = true)]
async fn unusable_speed_counts_as_down() {
    let s = warm(json!({})).await;
    s.c.with_state(|st| st.db.set_ecs(SITE, ecs(NODE, "")));
    // 原本的節點下載也普通：沒有快到值得換
    s.net.on_sample(|i, max| match i.to_string().as_str() {
        NODE => sample(0.15, 300_000),
        ORIG => sample(0.4, max),
        _ => sample(5.0, max),
    });
    s.run(WARM + 30, WARM + 16_000).await;
    assert_eq!((s.stat("switched"), s.state(NODE).as_str()), (0, "degraded"));
    let v = s.admin(Range::Day);
    assert!(v["summary"]["served"]["avail"].as_f64().unwrap() < 1.0);
    assert_eq!(v["summary"]["orig"]["avail"], 1.0);
    assert_eq!(v["stages"]["served"]["states"]["connect"], "ok");
}

/// 對照也慢：家裡或整條線路，不換、也不算不可用
#[tokio::test(start_paused = true)]
async fn speed_poor_everywhere_is_not_the_nodes_fault() {
    let s = warm(json!({})).await;
    s.net.on_sample(|_, _| sample(0.15, 300_000));
    s.run(WARM + 30, WARM + 15_000).await;
    assert_eq!((s.stat("switched"), s.served().as_str()), (0, NODE));
    assert!(s.stat("lineBusy") >= 1);
    let v = s.admin(Range::Day);
    assert_eq!(v["summary"]["served"]["avail"], 1.0);
    assert_eq!(v["summary"]["orig"]["avail"], 1.0);
}

#[tokio::test(start_paused = true)]
async fn speed_relative_slow_observe_does_not_switch() {
    for (mode, switched) in [("observe", 0), ("switch", 1)] {
        let s = warm(json!({ "linewatch": { "speed": mode } })).await;
        s.c.with_state(|st| {
            for i in 0..6 {
                st.lw.note_speed(ip(NODE), false, &sample(5.0, 524_288), WARM - 14_400 + i);
            }
        });
        s.net
            .on_sample(|i, max| if i == ip(NODE) { sample(0.6, max) } else { sample(5.0, max) });
        s.run(WARM + 30, WARM + 3600).await;
        assert_eq!(s.stat("switched"), switched, "{mode}");
        assert!(s.stat("suspect") >= 1);
        let v = s.admin(Range::Day);
        assert_eq!(v["summary"]["served"]["avail"], 1.0);
        assert!(v["summary"]["served"]["good"].as_f64().unwrap() < 1.0, "{mode}：顯示成變慢");
    }
}

#[tokio::test(start_paused = true)]
async fn speed_daily_cap_stops_tests() {
    let s = warm(json!({ "linewatch": { "speedDailyMB": 3 } })).await;
    s.net
        .on_sample(|i, max| if i == ip(NODE) { sample(0.15, max) } else { sample(5.0, max) });
    s.c.with_state(|st| st.db.set_ecs(SITE, ecs(NODE, "")));
    s.run(WARM + 30, WARM + 80_000).await;
    let b = s.admin(Range::Day)["budget"]["speedBytesToday"].as_u64().unwrap();
    assert!(b <= 3 * 1024 * 1024 && b > 0, "{b}");
    let off = warm(json!({ "linewatch": { "speedDailyMB": 0 } })).await;
    let none = warm(json!({ "linewatch": { "speed": "off" } })).await;
    for s in [off, none] {
        ping(&s, slow_node);
        s.run(WARM + 30, WARM + 300).await;
        assert!(s.net.calls("speed ").is_empty());
        assert_eq!(s.served(), ALT, "不測速也會因為延遲換走");
    }
}

/// 沒有別的可以給：換走之後排一次重新探測（有備用的不排，備用的本來就驗證過）
#[tokio::test(start_paused = true)]
async fn sites_without_a_spare_are_searched_again() {
    use crate::cdn::Task;
    for spare in [true, false] {
        let s = warm(json!({})).await;
        if !spare {
            s.c.with_state(|st| st.db.set_ecs(SITE, ecs(NODE, "")));
        }
        s.c.take_tasks();
        ping(&s, slow_node);
        s.run(WARM + 30, WARM + 180).await;
        let n = s.c.take_tasks().iter().filter(|t| matches!(t, Task::Ecs { .. })).count();
        assert_eq!(n, usize::from(!spare));
        assert_eq!(s.served(), if spare { ALT } else { ORIG });
        assert_eq!(s.admin(Range::Day)["alert"]["quota"]["recheckDay"]["used"], usize::from(!spare));
    }
}

/// 一天的模擬：每小時不穩 10 分鐘（比試算的事件率高很多），換走次數不超過上限
#[tokio::test(start_paused = true)]
async fn unstable_day_stays_within_limits() {
    let s = sim();
    for t in (DAY0..DAY0 + 86_370).step_by(30) {
        match (t - DAY0) % 3600 {
            1800 if t > WARM => ping(&s, slow_node),
            2400 => ping(&s, usual),
            _ => {}
        }
        s.tick(t).await;
    }
    assert_eq!(s.stat("switched"), 4, "同一條路線一天最多 4 次");
    assert!(s.kinds().iter().any(|k| k.starts_with("flapping")));
    let https = s.admin(Range::Day)["budget"]["httpsToday"].as_u64().unwrap();
    assert!(https < 2500, "{https}");
}

// ============================================================ 2027-01-01 重播

/// 規劃 4.8：16:15～16:25（UTC）往新加坡 71 → 733 毫秒、掉包 79%；往東京 16:18～16:22 多 70 毫秒、
/// 16:23～16:24 多 400 毫秒。台灣的節點不變。
/// 198.51.100.0/24＝新加坡、203.0.113.0/24＝東京、192.0.2.1＝原本的（美國，整個請求 520 毫秒）、198.18.N.1＝台灣
#[tokio::test(start_paused = true)]
async fn event_2027_01_01_replay() {
    const EV: u64 = DAY0 + 16 * 3600 + 15 * 60;
    fn ms_at(i: IpAddr, t: u64) -> f64 {
        let base = usual(i);
        match base as u32 {
            71 if (EV..EV + 600).contains(&t) => 733.0,
            38 if (EV + 180..EV + 420).contains(&t) => base + 70.0,
            38 if (EV + 480..=EV + 540).contains(&t) => base + 400.0,
            _ => base,
        }
    }
    let m = |min: u64, sec: u64| DAY0 + 16 * 3600 + min * 60 + sec;
    let mut s = sim();
    s.used.push(("news.example.com".into(), ip(ALT)));
    for i in 1..=5 {
        s.used.push((format!("tw{i}.example.com"), ip(&format!("198.18.{i}.1"))));
    }
    let now = s.now.clone();
    let first: Mutex<HashMap<IpAddr, u64>> = Default::default();
    s.net.on_ping(move |i| {
        let t = *now.lock().unwrap();
        // 掉包：每一輪第一次都沒連上，重試才上
        let lost = ms_at(i, t) == 733.0 && first.lock().unwrap().insert(i, t) != Some(t);
        Latency {
            ok: !lost,
            ms: if lost { f64::INFINITY } else { ms_at(i, t) },
        }
    });
    let now = s.now.clone();
    s.net.on_https(move |i, _| {
        let c = ms_at(i, *now.lock().unwrap());
        if c == 733.0 {
            return fail("ETIMEDOUT");
        }
        if i == ip(ORIG) {
            return page(c, 520.0);
        }
        let pop = if usual(i) == 71.0 { "sin1-a" } else { "nrt1-b" };
        // 整個請求：平常 190 毫秒，加上這時候多出來的延遲
        let mut r = page(c, 190.0 + c - usual(i));
        r.timing.tls_ms = 30.0;
        r.timing.ttfb_ms = r.ms - c - 30.0;
        ProbeResult {
            headers: vec![("x-id".into(), pop.into())],
            ..r
        }
    });
    let now = s.now.clone();
    s.net.on_sample(move |i, max| {
        if ms_at(i, *now.lock().unwrap()) == 733.0 {
            sample(0.004, 20_480)
        } else {
            sample(5.0, max)
        }
    });
    let (sin, tyo) = (NODE, ALT);
    let now3 = |s: &Sim, node: &str| (s.state(node), s.ttl(node), s.served());
    let want = |st: &str, ttl: u32, served: &str| (st.to_string(), ttl, served.to_string());
    s.run(EV - 2400, EV - 30).await;
    assert_eq!(now3(&s, sin), want("ok", 60, sin));
    // 16:15:00、16:15:30：嚴重，但還沒滿 60 秒
    for t in [m(15, 0), m(15, 30)] {
        s.tick(t).await;
        assert_eq!(now3(&s, sin), want("ok", 60, sin), "{t}");
    }
    // 16:16:00：懷疑，有效時間 20 秒
    for t in [m(16, 0), m(16, 30)] {
        s.tick(t).await;
        assert_eq!(now3(&s, sin), want("suspect", 20, sin), "{t}");
    }
    // 16:17:00：滿 120 秒、確認過 → 換到東京
    s.tick(m(17, 0)).await;
    assert_eq!((s.state(sin), s.ttl(tyo), s.served()), want("held", 20, tyo));
    // 東京 16:18 起多 70 毫秒：懷疑，但是沒有更好的
    s.run(m(17, 30), m(19, 0)).await;
    assert_eq!(s.state(tyo), "ok");
    s.run(m(19, 30), m(21, 30)).await;
    assert_eq!((s.state(tyo), s.served()), ("suspect".into(), tyo.into()));
    s.tick(m(22, 0)).await;
    assert_eq!(s.state(tyo), "degraded");
    // 新加坡停用時間到了，但是還慢：不換回去；東京又慢一次也不換
    s.run(m(22, 30), m(24, 30)).await;
    assert_eq!(
        (s.state(sin), s.state(tyo), s.served()),
        ("held".into(), "degraded".into(), tyo.into())
    );
    assert_eq!(s.public(Range::Day, &|_| false)["level"], "watch", "不是整條線路");
    // 16:25:00 事件結束；16:29:30 東京連續 5 分鐘不慢
    s.run(m(25, 0), m(29, 0)).await;
    assert_eq!(s.state(tyo), "degraded");
    s.tick(m(29, 30)).await;
    assert_eq!((s.state(sin), s.state(tyo), s.served()), ("held".into(), "ok".into(), tyo.into()));
    // 16:30:00 新加坡連續 5 分鐘不慢、完整檢查正常 → 換回
    s.tick(m(30, 0)).await;
    assert_eq!(now3(&s, sin), want("ok", 60, sin));
    let v = s.admin(Range::Day);
    let text: Vec<&str> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|e| e["text"].as_str().unwrap())
        .collect();
    assert!(text.contains(&"往新加坡的節點變慢（71 → 733 毫秒），改用東京的節點"), "{text:#?}");
    let e = v["events"].as_array().unwrap().iter().find(|e| e["kind"] == "switch").unwrap();
    assert_eq!(
        (&e["place"], &e["toPlace"], &e["from"], &e["to"]),
        (&json!("SIN"), &json!("NRT"), &json!(sin), &json!(tyo))
    );
    // 16:15～16:30 三個時段：原本 3/3、不切換 1/3、黑潮 2/3，照實寫
    s.run(m(30, 30), m(35, 0)).await;
    let v = s.admin(Range::Day);
    let sum = &v["summary"];
    let n = sum["slots"].as_u64().unwrap() as f64;
    let down = |k: &str| ((1.0 - sum[k]["avail"].as_f64().unwrap()) * n).round() as u32;
    assert_eq!((down("orig"), down("pinned"), down("served")), (0, 2, 1), "{sum}");
}

// ============================================================ 獨立審查找到的

/// 同一個時段裡換了節點：上一個節點的壞結果不能拿來判斷新的（節點＋備用、答案有兩個節點都試；每 30 秒一種時間點）
#[tokio::test(start_paused = true)]
async fn a_stale_result_never_removes_the_next_node() {
    const NODE2: &str = "198.51.100.2";
    for two in [false, true] {
        let next = if two { NODE2 } else { ALT };
        for start in (0u64..1800).step_by(30) {
            let mut s = sim();
            if two {
                s.c.with_state(|st| {
                    let mut e = ecs(NODE, ALT);
                    e.ips4 = Some(ips(&[NODE, NODE2]));
                    st.db.set_ecs(SITE, e);
                });
            }
            s.used.push((SITE.into(), ip(next)));
            s.run(DAY0, WARM + start).await;
            s.net.on_https(|i, _| {
                if i == ip(NODE) {
                    resp(503, &[], "")
                } else {
                    page(usual(i), usual(i) * 3.0)
                }
            });
            s.run(WARM + start + 30, WARM + start + 1200).await;
            let e = s.c.state().db.get(SITE).unwrap().ecs.as_deref().cloned().unwrap();
            assert_eq!(e.verdict.as_deref(), Some("ok"), "two={two} start={start}：{:?}", e.reason);
            assert_eq!(s.served(), next, "two={two} start={start}");
            // 換掉之前那次不可用照樣算進可用率
            let v = s.admin(Range::Day);
            assert!(v["summary"]["served"]["avail"].as_f64().unwrap() < 1.0, "two={two} start={start}");
        }
    }
}

/// 只確認連線的時段沿用的是舊的內容結論：不能拿來換節點
#[tokio::test(start_paused = true)]
async fn connection_only_slots_never_replace_a_node() {
    let s = sim_with(json!({ "linewatch": { "dailyMB": 10 } }));
    s.run(DAY0, WARM).await;
    // 兩邊都打不開：不是節點的問題，不換
    s.net.on_https(|_, _| resp(503, &[], ""));
    s.run(WARM + 30, WARM + 1200).await;
    assert_eq!(s.served(), NODE);
    // 流量用完、原本的換了位址（沒有壞的紀錄）：只連得上，看不出誰好誰壞
    s.c.with_state(|st| {
        st.lw.quota.https_kb = 10 * 1024;
        st.db.domains.get_mut(SITE).unwrap().ips4 = ips(&["192.0.2.5"]).into();
    });
    let n = s.net.calls("https ").iter().filter(|x| x.contains("192.0.2.5")).count();
    s.run(WARM + 1230, WARM + 3000).await;
    // 節點真的做了檢查是壞的，才去看原本的；原本的也壞，就不換（半小時最多 3 次）
    let more = s.net.calls("https ").iter().filter(|x| x.contains("192.0.2.5")).count() - n;
    assert!(more <= 3, "{more}");
    let v = s.admin(Range::Day);
    assert_eq!(v["tracked"][0]["stages"]["served"]["content"], "error", "舊的結論還留著");
    assert_eq!(
        s.c.state().db.get(SITE).unwrap().ecs.as_deref().unwrap().verdict.as_deref(),
        Some("ok")
    );
}

/// 一天換走第 4 次之後固定用換過去的節點；24 小時內的次數降下來才放回來。換過去的壞了就不固定
#[tokio::test(start_paused = true)]
async fn flapping_route_stays_on_the_other_node() {
    for alt_dies in [false, true] {
        let s = warm(json!({})).await;
        let first = WARM - 3000;
        s.c.with_state(|st| st.lw.route_mut(ip(NODE)).unwrap().a.switches = [first, first + 1000, first + 2000, 0]);
        ping(&s, slow_node);
        s.run(WARM + 30, WARM + 300).await;
        assert_eq!(s.served(), ALT);
        assert_eq!(s.kinds().iter().filter(|k| k.starts_with("flapping")).count(), 1);
        assert_eq!(s.c.linewatch_status()["flapping"], 1);
        // 恢復了也不放回來
        ping(&s, usual);
        s.run(WARM + 330, WARM + 4 * 3600).await;
        assert_eq!((s.served().as_str(), s.state(NODE).as_str()), (ALT, "held"));
        if alt_dies {
            s.net.on_ping(|i| {
                if i == ip(ALT) {
                    Latency {
                        ok: false,
                        ms: f64::INFINITY,
                    }
                } else {
                    lat(usual(i))
                }
            });
            s.run(WARM + 4 * 3600 + 30, WARM + 4 * 3600 + 1200).await;
            assert_eq!(s.served(), NODE, "換過去的壞了：照常放回來");
            assert_eq!(s.c.linewatch_status()["flapping"], 0);
        } else {
            s.run(WARM + 4 * 3600 + 30, first + 86_400 - 60).await;
            assert_eq!(s.served(), ALT);
            s.run(first + 86_400, first + 86_400 + 1200).await;
            assert_eq!((s.served().as_str(), s.state(NODE).as_str()), (NODE, "ok"));
            assert_eq!(s.c.linewatch_status()["flapping"], 0);
        }
    }
}

/// 系統時間往回跳一小時：圖繼續記、停著的節點會恢復、預警照常
#[tokio::test(start_paused = true)]
async fn clock_going_back_does_not_stall() {
    let s = sim();
    s.run(DAY0, DAY0 + 9000).await;
    ping(&s, slow_node);
    s.run(DAY0 + 9030, DAY0 + 9300).await;
    assert_eq!(s.served(), ALT);
    ping(&s, usual);
    let t = DAY0 + 5400;
    s.run(t, t + 900).await;
    assert_eq!(s.served(), NODE, "停用不會等到時鐘追上");
    let v = s.admin(Range::Day);
    assert!(!v["latency"]["orig"].as_array().unwrap()[287].is_null(), "圖接著記");
    assert_eq!(v["tracked"][0]["slots"], 20, "跳之前的歷史留著");
    assert!(v["web"]["orig"].as_array().unwrap().iter().filter(|x| !x.is_null()).count() >= 6);
    ping(&s, slow_node);
    s.run(t + 930, t + 1300).await;
    assert_eq!(s.served(), ALT, "預警照常");
    // 校時只差幾秒、剛好跨過時段：不算往回跳
    let n = s.admin(Range::Day)["tracked"][0]["slots"].as_u64().unwrap();
    s.tick(t + 1500).await;
    s.tick(t + 1499).await;
    s.tick(t + 1530).await;
    assert_eq!(s.admin(Range::Day)["tracked"][0]["slots"].as_u64().unwrap(), n + 1);
}

/// 懷疑期間一直沒有結論：確認最多 30 次，之後一個時段一次
#[test]
fn suspect_asks_at_most_fast_max_then_slows_down() {
    let mut a = suspect(0);
    a.rounds = 1;
    let i = In { slow: true, ..input() };
    let mut n = 0;
    for t in (T..T + 7200).step_by(30) {
        step(&mut a, &i, &k(), t);
        n += usize::from(std::mem::take(&mut a.want));
    }
    assert!((45..=50).contains(&n), "30 分鐘 30 次，之後 90 分鐘 18 次：{n}");
}

/// 背景掃描很久：狀態停在懷疑，縮短的有效時間 30 分鐘內一定恢復
#[tokio::test(start_paused = true)]
async fn ttl_recovers_during_a_long_background_scan() {
    let s = warm(json!({})).await;
    let gate = crate::jobs::linegate::LineGate::new(s.net.clone());
    let w = gate.watch("test", 10, vec![]).await;
    ping(&s, slow_node);
    s.run(WARM + 30, WARM + 300).await;
    assert_eq!(s.ttl(NODE), 20);
    s.run(WARM + 330, WARM + 2400).await;
    assert_eq!((s.state(NODE).as_str(), s.ttl(NODE)), ("suspect", 60));
    drop(w);
    s.run(WARM + 2430, WARM + 2520).await;
    assert_eq!(s.served(), ALT, "掃描結束就接著確認");
}

/// 今天的流量用完之後，追蹤中的網站在節點上壞了（連得上、回 503）還是要換掉；一小時最多 6 次
#[tokio::test(start_paused = true)]
async fn broken_node_is_replaced_after_the_daily_limit() {
    let mut s = sim_with(json!({ "linewatch": { "dailyMB": 1 } }));
    s.used.push((SITE.into(), ip(ALT)));
    s.run(DAY0, WARM + 300).await;
    assert!(!s.c.linewatch_ext_bytes_at(4 << 20, WARM + 300), "今天的流量用完了");
    let before = s.net.calls("https 198.51.100.1").len();
    s.run(WARM + 330, WARM + 300 + 3600).await;
    let n = s.net.calls("https 198.51.100.1").len() - before;
    assert!((1..=7).contains(&n), "沒壞的時候一小時 {n} 次");
    s.net.on_https(|i, _| {
        if i == ip(NODE) {
            resp(503, &[], "")
        } else {
            page(usual(i), usual(i) * 3.0)
        }
    });
    s.run(WARM + 330 + 3600, WARM + 300 + 2 * 3600).await;
    assert_eq!(s.served(), ALT, "流量用完之後壞掉的節點沒有被換掉");
}
