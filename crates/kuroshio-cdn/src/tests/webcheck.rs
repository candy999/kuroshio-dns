//! 網頁回應檢查：判斷、名額、存檔、優先順序，以及用實測資料算誤判與抓到的組數

use crate::webcheck::*;
use kuroshio_net::probe::Timing;
use std::collections::BTreeMap;
use std::net::IpAddr;

const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn shot(c: f64, h: f64, t: f64) -> Shot {
    Shot {
        t: Timing {
            connect_ms: c,
            tls_ms: h,
            ttfb_ms: t,
        },
        status: 200,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// 跑完一次檢查；回傳結論與多連了幾次
fn run(mut c: Check, mut f: impl FnMut(Page, Side, usize) -> Shot) -> (Outcome, usize) {
    let (mut n, mut seen) = (0, BTreeMap::new());
    while let Some(s) = c.next() {
        assert!(s.wait_ms >= 2_000);
        for side in s.order {
            let k = seen.entry((s.page as u8, side as u8)).or_insert(0);
            c.add(s.page, side, f(s.page, side, *k));
            *k += 1;
            n += 1;
        }
    }
    (c.outcome(), n)
}

#[test]
fn first_pair_is_enough_when_not_slower() {
    let c = Check::new(shot(50.0, 50.0, 100.0), shot(5.0, 10.0, 100.0), true, true);
    let (o, n) = run(c, |_, _, _| unreachable!("不多連線"));
    assert_eq!((o.verdict, o.why, n), (Verdict::Pass, Why::First, 0));
}

#[test]
fn slow_first_byte_is_seen_even_if_total_is_not_slower() {
    // 連線、握手省了 140 毫秒，開始回應多 130 毫秒：合計看不出來
    let (o, c) = (shot(80.0, 90.0, 120.0), shot(10.0, 20.0, 250.0));
    let (r, n) = run(Check::new(o, c, false, false), |_, s, _| if s == Side::Orig { o } else { c });
    assert_eq!((r.verdict, r.why, n), (Verdict::Veto, Why::Slow, 6));
}

#[test]
fn cold_first_time_passes_after_retest_and_order_alternates() {
    let o = shot(50.0, 50.0, 60.0);
    let mut c = Check::new(o, shot(5.0, 10.0, 900.0), false, false);
    let mut first = Vec::new();
    while let Some(s) = c.next() {
        first.push(s.order[0]);
        for side in s.order {
            // 候選 3 次裡只有一次恢復也算好
            let k = first.len();
            c.add(s.page, side, if side == Side::Orig || k == 3 { o } else { shot(5.0, 10.0, 900.0) });
        }
    }
    assert_eq!(first, [Side::Cand, Side::Orig, Side::Cand]);
    assert_eq!(c.outcome().why, Why::Retested);
}

#[test]
fn static_file_decides_when_home_is_slow() {
    let (o, slow) = (shot(50.0, 50.0, 60.0), shot(20.0, 20.0, 400.0));
    let go = |taiwan, has, static_slow: bool| {
        let (r, n) = run(Check::new(o, slow, taiwan, has), |p, s, _| {
            if s == Side::Cand && (p == Page::Home || static_slow) {
                slow
            } else {
                o
            }
        });
        (r.verdict, r.why, n)
    };
    assert_eq!(go(false, true, false), (Verdict::Pass, Why::StaticFine, 12));
    assert_eq!(go(true, true, true), (Verdict::Veto, Why::Slow, 12), "台灣節點兩種都慢也要擋");
    assert_eq!(go(false, false, true), (Verdict::Veto, Why::Slow, 6));
    assert_eq!(
        go(true, false, true),
        (Verdict::Pass, Why::Taiwan, 6),
        "沒有靜態檔可比：台灣節點不因首頁慢就換掉"
    );
}

#[test]
fn not_comparable_is_unknown_never_veto() {
    let o = shot(50.0, 50.0, 60.0);
    let st = |s: u16| Shot {
        status: s,
        ..shot(5.0, 5.0, 900.0)
    };
    for (a, b) in [
        (o, st(302)),
        (Shot { status: 403, ..o }, st(403)),
        (Shot { status: 429, ..o }, st(429)),
        (o, Shot::default()),
        (
            Shot {
                t: Timing::default(),
                status: 200,
            },
            st(200),
        ),
        (shot(50.0, f64::NAN, 60.0), st(200)),
    ] {
        let (r, n) = run(Check::new(a, b, false, false), |_, _, _| unreachable!());
        assert_eq!((r.verdict, r.why, n), (Verdict::Unknown, Why::NotComparable, 0));
    }
    // 重量時有效次數不夠
    let slow = shot(5.0, 5.0, 900.0);
    let (r, _) = run(Check::new(o, slow, false, false), |_, s, k| match (s, k) {
        (Side::Orig, _) => o,
        (_, 0) => slow,
        (_, 1) => shot(1_050.0, 5.0, 900.0),
        _ => Shot::default(),
    });
    assert_eq!((r.verdict, r.why), (Verdict::Unknown, Why::TooFew));
    // 名額用完、中途停掉
    let mut c = Check::new(o, slow, false, false);
    assert!(c.next().is_some());
    c.stop();
    assert_eq!(
        (c.outcome().verdict, c.outcome().why, c.next()),
        (Verdict::Unknown, Why::Stopped, None)
    );
}

#[test]
fn resend_is_measured_again_not_counted() {
    let (o, good) = (shot(50.0, 50.0, 60.0), shot(5.0, 10.0, 60.0));
    for (a, b) in [(o, shot(1_060.0, 10.0, 60.0)), (shot(1_060.0, 50.0, 60.0), good)] {
        let (r, n) = run(Check::new(a, b, false, false), |_, s, k| match (s, k) {
            (Side::Orig, _) => o,
            (_, 1) => shot(1_080.0, 10.0, 60.0),
            _ => good,
        });
        assert_eq!((r.verdict, r.why, n), (Verdict::Pass, Why::Retested, 6));
    }
}

#[test]
fn static_path_only_takes_simple_same_host_files() {
    let f = |b: &str| static_path("www.example.com", b);
    assert_eq!(f(r#"<link href="/a/site.css">"#).as_deref(), Some("/a/site.css"));
    assert_eq!(f(r#"<img src='https://WWW.example.com/i/x.png'>"#).as_deref(), Some("/i/x.png"));
    assert_eq!(f(r#"<img src="//www.example.com/y.svg">"#).as_deref(), Some("/y.svg"));
    for bad in [
        r#""https://cdn.example.net/x.js""#,
        r#""//cdn.example.net/x.js""#,
        r#""/x.js?token=1""#,
        r#""/../x.js""#,
        "\"/a b.js\"",
        "\"/a\r\nHost: x.js\"",
        r#""x.js""#,
        r#""https://www.example.com""#,
        "",
    ] {
        assert_eq!(f(bad), None, "{bad}");
    }
    assert_eq!(f(&format!("\"/{}.js\"", "a".repeat(300))), None);
}

#[test]
fn budget_limits_day_change_and_clock_steps() {
    let mut w = WebCheck::default();
    for _ in 0..30 {
        assert!(w.start(true, T0));
    }
    assert!(!w.start(true, T0), "小機器一天 30 站");
    assert!(w.start(false, T0), "同一份紀錄，一般機器還有");
    assert!(!w.start(true, T0 - DAY), "時間往回一天以內：不重給名額");
    assert!(w.start(true, T0 + DAY), "隔天歸零");
    w.spend(5 * 1024 * 1024, T0 + DAY);
    assert!(!w.start(true, T0 + DAY), "小機器一天 5 MB");
    assert!(w.start(true, T0 - 30 * DAY), "時鐘曾經跑到未來：不可以卡住");
    w.spend(u64::MAX, T0);
    w.spend(u64::MAX, T0);
    assert!(!w.start(false, T0));
    assert_eq!(w.status(false, T0 + DAY)["kbToday"], 0);
}

#[test]
fn veto_doubles_to_seven_days_and_a_pass_resets() {
    let (mut w, n) = (WebCheck::default(), ip("192.0.2.9"));
    let mut now = T0;
    for days in [1, 2, 4, 7, 7] {
        assert!(w.slow("www.example.com", n, false, false, now));
        assert_eq!(w.until("www.example.com", n, now), now + days * DAY);
        assert!(w.slow("www.example.com", n, false, false, now + 60), "停用中再慢一次不加長");
        assert_eq!(w.until("www.example.com", n, now), now + days * DAY);
        now += days * DAY + 1;
        assert!(!w.blocked("www.example.com", n, now));
    }
    w.passed("www.example.com", n, now);
    assert!(w.slow("www.example.com", n, false, false, now));
    assert_eq!(w.until("www.example.com", n, now), now + DAY, "比過沒問題之後從頭算");
    w.passed("www.example.com", n, now + 5);
    assert!(w.blocked("www.example.com", n, now + 5), "停用中不提早解除");
    assert!(w.blocked("www.example.com", ip("192.0.2.77"), now), "同網段一起算");
    assert!(!w.blocked("www.example.com", ip("198.51.100.9"), now) && !w.blocked("www.example.net", n, now));
}

#[test]
fn node_in_use_needs_two_slow_checks() {
    let (mut w, n) = (WebCheck::default(), ip("2001:db8::1"));
    assert!(!w.slow("www.example.com", n, true, false, T0));
    assert!(!w.blocked("www.example.com", n, T0));
    assert!(!w.slow("www.example.com", n, true, false, T0 + 60), "太近的不算第二次");
    assert!(w.slow("www.example.com", n, true, false, T0 + 660));
    assert!(w.blocked("www.example.com", n, T0 + 660));
    // 到期、又換過去：還是要兩次，但時間加倍
    let t = T0 + 2 * DAY;
    assert!(!w.slow("www.example.com", n, true, false, t));
    assert!(w.slow("www.example.com", n, true, false, t + 700));
    assert_eq!(w.until("www.example.com", n, t + 700), t + 700 + 2 * DAY);
    // 中間正常過就重來
    let mut w = WebCheck::default();
    assert!(!w.slow("www.example.com", n, true, false, T0));
    w.passed("www.example.com", n, T0 + 300);
    assert!(!w.slow("www.example.com", n, true, false, T0 + 700));
}

#[test]
fn rows_are_bounded_and_snapshot_survives_bad_data() {
    let mut w = WebCheck::default();
    for i in 0..300u32 {
        w.slow(&format!("s{i}.example.com"), ip("192.0.2.9"), false, true, T0 + u64::from(i));
    }
    assert_eq!(w.status(true, T0 + 300)["vetoed"], 128, "小機器最多 128 筆");
    assert!(w.blocked("s299.example.com", ip("192.0.2.9"), T0 + 300) && !w.blocked("s0.example.com", ip("192.0.2.9"), T0 + 300));
    assert!(w.start(true, T0));
    w.slow("v6.example.com", ip("2001:db8::1"), false, true, T0 + 400);
    let b = w.snapshot(T0 + 400);
    assert!(b.len() < 16 * 1024);
    let r = WebCheck::restore(&b, true, T0 + 400);
    assert_eq!(r.snapshot(T0 + 400), b);
    assert!(r.blocked("v6.example.com", ip("2001:db8::2"), T0 + 400));
    // 系統時間往回 30 天：不會停用 37 天
    assert!(!r.blocked("v6.example.com", ip("2001:db8::2"), T0 - 30 * DAY));
    assert_eq!(WebCheck::restore(&b, true, T0 - 30 * DAY).status(true, T0 - 30 * DAY)["vetoed"], 0);
    // 壞掉的一筆只略過那一筆；沒有的欄位當 0
    let mixed = format!(
        r#"{{"v":1,"rows":[null,["a"],["b",9,"1",1,1,1],["c",4,"zz",1,1,1],["ok.example.com",4,"c00002",{T0},{},1,"多的欄位"],["",4,"1",1,1,1]]}}"#,
        T0 + DAY
    );
    let r = WebCheck::restore(mixed.as_bytes(), false, T0);
    assert_eq!(r.status(false, T0)["vetoed"], 1);
    for bad in ["", "[]", "{", r#"{"v":2,"sites":9}"#, r#"{"v":1,"rows":5,"day":-1,"kb":1e99}"#] {
        assert_eq!(WebCheck::restore(bad.as_bytes(), false, T0).status(false, T0)["vetoed"], 0);
    }
    assert!(WebCheck::restore(&vec![b' '; 200 * 1024], false, T0).snapshot(T0).len() < 100);
}

// ============================================================ 實測資料

type Data = BTreeMap<(u16, char, char), Vec<Shot>>;

fn data() -> Data {
    include_str!("data/webcheck.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let mut p = l.split(' ');
            let id = p.next().unwrap().parse().unwrap();
            let mut ch = || p.next().unwrap().chars().next().unwrap();
            let key = (id, ch(), ch());
            let shots = p
                .map(|x| {
                    let v: Vec<f64> = x.split(',').map(|y| y.parse().unwrap()).collect();
                    Shot {
                        status: v[3] as u16,
                        ..shot(v[0] / 10.0, v[1] / 10.0, v[2] / 10.0)
                    }
                })
                .collect();
            (key, shots)
        })
        .collect()
}

fn mid(v: &[Shot]) -> f64 {
    let mut x: Vec<f64> = v
        .iter()
        .filter(|s| s.status != 0 && s.t.connect_ms <= RESEND_MS)
        .map(|s| s.t.connect_ms)
        .collect();
    x.sort_by(f64::total_cmp);
    x.get(x.len() / 2).copied().unwrap_or(f64::NAN)
}

/// 同一個節點自己跟自己比：應該都不慢，判成慢的就是誤判
#[test]
fn real_data_false_veto() {
    let d = data();
    let (mut n, mut again, mut veto) = (0, 0, 0);
    for v in d.values().filter(|v| v.iter().all(|s| s.status == v[0].status && s.status != 0)) {
        // 第一次用 1、2；重量只剩 4 次，兩邊輪流拿、重複一次湊滿 3 次
        for (a, b, o, c) in [(1, 2, [3, 5, 3], [2, 4, 2]), (2, 1, [2, 4, 2], [3, 5, 3])] {
            let (r, extra) = run(Check::new(v[a], v[b], false, false), |_, s, k| {
                v[if s == Side::Orig { o[k] } else { c[k] }]
            });
            n += 1;
            again += u32::from(extra > 0);
            veto += u32::from(r.verdict == Verdict::Veto);
        }
    }
    println!(
        "自己比自己：{n} 次，要重量 {again}，誤否決 {veto}（{:.1}%）",
        f64::from(veto) * 100.0 / f64::from(n)
    );
    assert_eq!((n, again, veto), (624, 129, 16));
}

/// 80 個網站照實際流程跑一次：第 0 次當驗證時的連線，之後 3 次當重量
#[test]
fn real_data_replay() {
    let d = data();
    let mut count: BTreeMap<(bool, String), u32> = BTreeMap::new();
    let (mut conns, mut truly, mut caught) = (0, 0, 0);
    for id in 1..=80u16 {
        let g = |p, w| &d[&(id, p, w)];
        let (ho, hc) = (g('h', 'o'), g('h', 'c'));
        let (mo, mc) = (mid(ho), mid(hc));
        let near = mo - mc >= 8.0 && mc <= mo * 0.7;
        let (r, n) = run(Check::new(ho[0], hc[0], mc < 15.0, true), |p, s, k| {
            let v = g(if p == Page::Home { 'h' } else { 's' }, if s == Side::Orig { 'o' } else { 'c' });
            v[if p == Page::Home { k + 1 } else { k }]
        });
        conns += n;
        *count.entry((near, format!("{:?}/{:?}", r.verdict, r.why))).or_default() += 1;
        // 對照：5 次的中位數，首頁、靜態檔都慢五成而且多 100 毫秒＝很確定真的慢
        let sure = |p| {
            let med = |w, ttfb: bool| {
                let ok = g(p, w)[1..].iter().filter(|s| s.status == 200 && s.t.connect_ms <= RESEND_MS);
                let mut x: Vec<f64> = ok.map(|s| if ttfb { s.t.ttfb_ms } else { s.t.request_ms().unwrap() }).collect();
                x.sort_by(f64::total_cmp);
                x.get(x.len() / 2).copied().unwrap_or(f64::NAN)
            };
            [false, true]
                .iter()
                .any(|t| med('c', *t) > med('o', *t) * 1.5 && med('c', *t) - med('o', *t) > 100.0)
        };
        if sure('h') && sure('s') {
            truly += 1;
            caught += u32::from(r.verdict == Verdict::Veto);
        }
    }
    println!("多連 {conns} 次；很確定真的慢的 {truly} 站，擋下 {caught}");
    for (k, v) in &count {
        println!("  {} {}：{v}", if k.0 { "延遲明顯改善" } else { "沒有明顯改善" }, k.1);
    }
    assert_eq!((conns, truly, caught), (264, 7, 4));
    let veto: u32 = count.iter().filter(|x| x.0 .1.starts_with("Veto")).map(|x| x.1).sum();
    assert_eq!(veto, 8);
}

/// 固定節點池的網站也比網頁（3.8.1）：節點連得到、但網頁慢很多 → 重量 3 輪，同網段先不用、換下一個；
/// 都慢就先用原本的答案，不算失敗、節點不標壞。一定換、本來就不慢的不多連線
#[tokio::test(start_paused = true)]
async fn pool_sites_are_compared_too() {
    use super::{selftest::setup, *};
    let (name, o) = ("www.example.com", "104.21.0.5");
    let page = |connect: f64, ttfb: f64, pop: &str, body: &str| {
        let mut r = resp(200, &[("cf-ray", &format!("x-{pop}")), ("server", "cloudflare")], body);
        r.timing = kuroshio_net::probe::Timing {
            connect_ms: connect,
            tls_ms: connect,
            ttfb_ms: ttfb,
        };
        r.ms = connect * 2.0 + ttfb;
        r
    };
    let html = r#"<link rel="stylesheet" href="/a.css">"#;
    let touch = |c: &Arc<Cdn>| {
        c.with_state(|st| {
            st.db.touch(name, "cloudflare", "ip", &ips(&[o]), &[], None);
        })
    };
    let orig = move || page(130.0, 200.0, "LAX", html);

    // 全部都慢：量兩個就不量了，先用原本的
    let (c, net) = setup(json!({}));
    touch(&c);
    net.on_https(move |i, _| if i == ip(o) { orig() } else { page(4.0, 900.0, "TPE", html) });
    assert_eq!(c.verify(name, "cloudflare", 4, Some(ip(o))).await, Some("fail"));
    let v = c.state().db.get(name).unwrap().v4.clone().unwrap();
    assert!(v.reason.as_deref().unwrap().contains("網頁比原本慢"), "{:?}", v.reason);
    assert_eq!(v.fails, Some(0), "節點沒有壞");
    assert!(v.until.unwrap() > crate::util::now_ms() + 20 * 3_600_000, "照停用的時間再試");
    assert!(c.state().pools.p["cloudflare"].marks.count() == 0);
    let e = c.explain(name, crate::explain::Context::default());
    assert_eq!(e["decision"], "slower", "{e}");
    assert!(
        e["text"].as_str().unwrap().contains("網頁比原本慢") && !e["text"].as_str().unwrap().contains("握手"),
        "{e}"
    );
    let n = net.calls("https ").len();
    assert!(n <= 1 + 3 * 2 + 2 * 12 + 1, "{n}");
    assert_eq!(c.stats().slower_fallback, 1);

    // 只有第一個慢：換下一個不同網段的
    let (c, net) = setup(json!({}));
    touch(&c);
    let first = c.state().pools.serve_ips("cloudflare", 4)[0];
    net.on_https(move |i, _| match i {
        i if i == ip(o) => orig(),
        i if i == first => page(4.0, 900.0, "TPE", html),
        _ => page(4.0, 190.0, "TPE", html),
    });
    assert_eq!(c.verify(name, "cloudflare", 4, Some(ip(o))).await, Some("ok"));
    let v = c.state().db.get(name).unwrap().v4.clone().unwrap();
    assert!(v.ip != Some(first) && !v.ips.unwrap().contains(&first));
    assert_eq!(
        (
            v.conn_ms.get(),
            c.state().db.get(name).unwrap().base.as_ref().unwrap().conn_ms.get()
        ),
        (Some(4.0), Some(130.0))
    );

    // 手動「一定換」、本來就不慢：不重量
    for (always, ttfb) in [(true, 900.0), (false, 190.0)] {
        let (c, net) = setup(json!({}));
        touch(&c);
        if always {
            c.with_state(|st| {
                st.db.set_policy(name, crate::db::Policy::Always);
            });
        }
        net.on_https(move |i, _| if i == ip(o) { orig() } else { page(4.0, ttfb, "TPE", html) });
        assert_eq!(c.verify(name, "cloudflare", 4, Some(ip(o))).await, Some("ok"));
        assert_eq!(c.state().web.status(false, crate::util::now_ms() / 1000)["sitesToday"], 0);
    }
}
