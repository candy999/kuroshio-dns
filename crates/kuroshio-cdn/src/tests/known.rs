//! 已知的節點先試（3.8.0，規格 06 第 3.18 節）：自己收過的、附帶的節點庫，都不行或不夠近才問 DNS

use super::*;
use crate::nodelib::tests::{block, write, N};
use crate::nodelib::{tune, FILE, FILE6};
use crate::util::{now_ms, Num};
use crate::Task;
use kuroshio_proto::message::rtype;

const ORIG: &str = "198.51.100.9";
const TW: &str = "1.160.0.0";
const TW2: &str = "168.95.0.0";

/// 一家 CDN77 的節點庫：`tw` 台灣有沒有、`share` 可借用程度；原本的節點 120 毫秒。
/// DNS：台灣網段給 `192.0.2.1`、鄰近網段給 `192.0.2.2`
fn lib_setup(tw: u8, share: u8, nodes: &[N], isp: bool) -> (Arc<Cdn>, Arc<MockNet>) {
    let mut paths = paths_no_seed("known");
    paths.seed_dir = paths.state_dir.join("../seed");
    let b = block(&[(share, "rsc.cdn77.org")], nodes);
    write(&paths.seed_dir.join(FILE), 3462, &[("cdn77", tw, share, nodes.len() as u32, b)]);
    let net = MockNet::new();
    let cfg = json!({ "ecs": {
        "twSubnets": [format!("{TW}/24"), format!("{TW2}/24")], "nearSubnets": ["203.0.113.0/24"], "resolvers": ["udp://192.0.2.53"]
    } });
    let c = cdn_with(cfg, paths, net.clone());
    c.set_line_asns(if isp { &[3462] } else { &[64500] });
    net.on_dns(|_, name, qtype, ecs| {
        let near = ecs.is_some_and(|e| e.0 == ip("203.0.113.0"));
        let a = [if near { "192.0.2.2" } else { "192.0.2.1" }];
        Some(msg(name, qtype, if qtype == rtype::A { &a[..] } else { &[] }, vec![]))
    });
    net.set_cached(ORIG, 120.0);
    net.on_https(|_, _| resp(200, &[], "<title>x</title>"));
    net.on_quality(|i| Quality {
        ms: if i == ip("192.0.2.1") { 5.0 } else { 30.0 },
        jitter: 0.0,
        loss: 0.0,
        n: 6,
    });
    (c, net)
}

async fn probe(c: &Arc<Cdn>, name: &str) -> Option<crate::db::Ecs> {
    c.with_state(|st| {
        st.db
            .touch(name, "cdn77", "cname", &ips(&[ORIG]), &[], Some(&format!("{name}.rsc.cdn77.org")));
    });
    c.ecs_probe(name, &ips(&[ORIG]), &[]).await;
    c.state().db.get(name).unwrap().ecs.as_deref().cloned()
}

/// 新安裝、第一次看到的網站：不必等原本的量過，馬上排探測；節點庫裡有台灣的就直接驗證、換過去，一次 DNS 都不問
#[tokio::test]
async fn new_install_uses_the_library_without_asking_dns() {
    let (c, net) = lib_setup(2, 2, &[("198.51.100.1", 1, 3, 1), ("203.0.113.5", 2, 3, 1)], true);
    net.set_cached("198.51.100.1", 6.0);
    net.set_cached("203.0.113.5", 9.0);
    net.cache.lock().unwrap().remove(&ip(ORIG));
    let mut m = msg("a.rsc.cdn77.org", 1, &[ORIG], vec![cname("www.example.com", "a.rsc.cdn77.org", 60)]);
    let r = c.apply(&mut m, "www.example.com", 1);
    assert_eq!(answer_ips(&m, 1), [ORIG], "第一次照原本的答案，不讓用戶端等");
    assert!(r.ttl_cap.is_some_and(|t| t <= 60), "{:?}", r.ttl_cap);
    assert!(c.take_tasks().iter().any(|t| matches!(t, Task::Ecs { .. })));
    net.set_cached(ORIG, 120.0);
    let e = probe(&c, "www.example.com").await.unwrap();
    assert!(e.is("ok") && e.near.is_none());
    assert_eq!((e.ips4, e.alt4), (Some(ips(&["198.51.100.1"])), Some(ips(&["203.0.113.5"]))));
    assert!(net.calls("dns").is_empty());
    assert_eq!(net.calls("https").len(), 3, "原本的一次、已知的兩次");
    assert_eq!(net.calls("rank").len(), 3);
    // 驗證過的才算自己的
    assert!(c.state().nodes.providers["cdn77"].nodes.contains_key(&ip("198.51.100.1")));
}

/// 已知的只有日本的：先用著，同一輪照樣問 DNS；問到台灣的就換，日本的當備用；差不多快的不換
#[tokio::test]
async fn far_known_node_is_used_but_taiwan_is_still_looked_for() {
    let jp = [("198.51.100.1", 8, 3, 1)];
    let (c, net) = lib_setup(1, 2, &jp, true);
    net.set_cached("198.51.100.1", 32.0);
    net.set_cached("192.0.2.1", 5.0);
    let e = probe(&c, "www.example.com").await.unwrap();
    assert_eq!((e.ips4, e.alt4), (Some(ips(&["192.0.2.1"])), Some(ips(&["198.51.100.1"]))));
    assert_eq!(e.subnet.as_deref(), Some("1.160.0.0/24"));
    let (c, net) = lib_setup(1, 2, &jp, true);
    net.set_cached("198.51.100.1", 32.0);
    net.set_cached("192.0.2.1", 110.0);
    net.set_cached("192.0.2.2", 29.0);
    let e = probe(&c, "www.example.com").await.unwrap();
    assert_eq!((e.ips4, e.near), (Some(ips(&["198.51.100.1"])), Some(true)));
    assert_eq!(e.alt4, Some(ips(&["192.0.2.2"])), "問到的驗證過，當備用");
}

/// 可借用程度低的類型、節點庫壞掉：跟沒有節點庫一樣，只問 DNS
#[tokio::test]
async fn low_share_or_no_library_goes_straight_to_dns() {
    let (c, net) = lib_setup(1, 0, &[("198.51.100.1", 1, 3, 1)], true);
    net.set_cached("198.51.100.1", 5.0);
    net.set_cached("192.0.2.1", 8.0);
    let e = probe(&c, "www.example.com").await.unwrap();
    assert_eq!(e.ips4, Some(ips(&["192.0.2.1"])));
    assert!(net.calls("rank 198.51.100.1").is_empty());
}

/// 憑證不符：同一輪不再試別的已知節點；節點不算壞、整家不停；同一種類型連續很多次才改成偶爾試，別種類型照試
#[tokio::test]
async fn certificate_mismatch_only_slows_down_that_kind() {
    let known = [("198.51.100.1", 1, 3, 1), ("198.51.101.1", 1, 2, 1)];
    let (c, net) = lib_setup(1, 2, &known, true);
    net.set_cached("198.51.100.1", 5.0);
    net.set_cached("198.51.101.1", 6.0);
    net.set_cached("192.0.2.1", 110.0);
    net.set_cached("192.0.2.2", 115.0);
    c.with_state(|st| st.nodes.note("cdn77", ip("198.51.101.1"), Some(6.0), 6.0, 1));
    net.on_https(|i, _| {
        if i == ip(ORIG) {
            resp(200, &[], "<title>x</title>")
        } else {
            ProbeResult::failed("ERR_TLS_CERT_ALTNAME_INVALID", true)
        }
    });
    let e = probe(&c, "www.s0.test").await.unwrap();
    assert!(e.is("fail"));
    assert_eq!(net.calls("https").len(), 2, "原本的一次、已知的一次：{:?}", net.calls("https"));
    for i in 1..20 {
        probe(&c, &format!("www.s{i}.test")).await;
    }
    let now = (now_ms() / 60_000) as u32;
    let mut st = c.state();
    assert!(!st.nodes.paused("cdn77", now), "不讓整家停掉");
    assert!(st.nodes.providers["cdn77"].nodes.contains_key(&ip("198.51.101.1")), "節點沒有壞");
    assert!(
        !st.nodes.providers["cdn77"].nodes.contains_key(&ip("198.51.100.1")),
        "沒驗證過的不收"
    );
    assert!((0..7).any(|_| !st.nodes.borrow_ready("cdn77", "rsc.cdn77.org")));
    assert!(st.nodes.borrow_ready("cdn77", "ssl.cdn77.org"));
    drop(st);
    let tried = net.calls("https 198.51").iter().filter(|x| !x.contains(ORIG)).count();
    assert!(tried <= tune::BORROW_FAILS as usize + 2, "{tried}");
}

/// 台灣沒有節點的業者：第一次把台灣網段都問過，之後一週內只問一個；問到台灣的就恢復全問
#[tokio::test]
async fn provider_without_taiwan_nodes_is_asked_less() {
    let (c, net) = lib_setup(0, 2, &[("198.51.100.1", 8, 3, 1)], true);
    net.set_cached("198.51.100.1", 32.0);
    net.set_cached("192.0.2.1", 110.0);
    net.set_cached("192.0.2.2", 110.0);
    let tw = |net: &MockNet| net.calls("dns").iter().filter(|x| x.contains(TW) || x.contains(TW2)).count();
    assert!(probe(&c, "www.a.test").await.unwrap().is("ok"));
    assert_eq!(tw(&net), 2);
    probe(&c, "www.b.test").await;
    assert_eq!(tw(&net), 3, "只問一個：減量，不是關掉");
    net.set_cached("192.0.2.1", 5.0);
    assert_eq!(probe(&c, "www.c.test").await.unwrap().ips4, Some(ips(&["192.0.2.1"])));
    assert_eq!(tw(&net), 4);
    net.set_cached("192.0.2.1", 110.0);
    c.with_state(|st| st.nodes.providers["cdn77"].nodes.clear());
    probe(&c, "www.d.test").await;
    assert_eq!(tw(&net), 6, "它在台灣有節點了：照常全問");
}

/// 不是來源電信：先分散抽量，不照節點庫的順序；自己量過的比節點庫優先
#[tokio::test]
async fn other_isp_samples_and_own_nodes_come_first() {
    let list: Vec<String> = (1..=9).map(|i| format!("198.51.{i}.1")).collect();
    let nodes: Vec<N> = list.iter().enumerate().map(|(i, s)| (s.as_str(), i as u8 + 1, 3, 1)).collect();
    let run = |isp: bool| {
        let (c, net) = lib_setup(1, 2, &nodes, isp);
        net.on_ping(|_| lat(60.0));
        async move {
            probe(&c, "www.example.com").await;
            let mut v: Vec<String> = net.calls("rank 198.51.").iter().map(|x| x[5..].to_string()).collect();
            v.retain(|x| x != ORIG);
            v
        }
    };
    assert_eq!(run(true).await, ["198.51.1.1", "198.51.2.1", "198.51.3.1"]);
    assert_eq!(run(false).await, ["198.51.1.1", "198.51.4.1", "198.51.7.1"]);
    // 自己收過的先：節點庫只補剩下的位子，自己知道的那幾個照自己量的
    let (c, net) = lib_setup(1, 2, &nodes, true);
    net.on_ping(|_| lat(8.0));
    c.with_state(|st| {
        for (i, m) in [("192.0.2.77", 7.0), ("198.51.1.1", 9.0)] {
            st.nodes.note("cdn77", ip(i), Some(m), 7.0, 1);
        }
    });
    probe(&c, "www.example.com").await;
    assert_eq!(
        net.calls("rank")[1..],
        ["rank 192.0.2.77", "rank 198.51.1.1", "rank 198.51.2.1"].map(String::from)
    );
}

/// 第一次看到的網站原本就快：量了就結束，不找、不記、不算失敗
#[tokio::test]
async fn fast_original_stops_early() {
    let (c, net) = lib_setup(2, 2, &[("198.51.100.1", 1, 3, 1)], true);
    net.set_cached(ORIG, 8.0);
    assert!(probe(&c, "www.example.com").await.is_none());
    assert_eq!(
        (net.calls("rank").len(), net.calls("dns").len(), net.calls("https").len()),
        (1, 0, 0)
    );
}

/// 最壞的情況（已知的都不行、每個網段都給一堆 IP、都驗證不過）：連線數、HTTPS 次數有上限
#[tokio::test]
async fn worst_case_is_bounded() {
    let list: Vec<String> = (1..=9).map(|i| format!("198.51.{i}.1")).collect();
    let nodes: Vec<N> = list.iter().map(|s| (s.as_str(), 8, 3, 1)).collect();
    let (c, net) = lib_setup(1, 2, &nodes, true);
    net.on_dns(|_, name, qtype, ecs| {
        let o = ecs.map_or(0, |e| match e.0 {
            IpAddr::V4(v) => v.octets()[0],
            _ => 0,
        });
        let l: Vec<String> = (1..=8).map(|i| format!("192.0.2.{}", (o as u32 * 8 + i) % 250 + 1)).collect();
        let l: Vec<&str> = l.iter().map(|s| s.as_str()).collect();
        Some(msg(name, qtype, &l, vec![]))
    });
    net.on_ping(|_| lat(35.0));
    net.on_https(|i, _| resp(if i == ip(ORIG) { 200 } else { 500 }, &[], "<title>x</title>"));
    assert!(probe(&c, "www.example.com").await.unwrap().is("fail"));
    assert!(net.calls("https").len() <= tune::HTTPS_MAX as usize);
    // 原本的、已知的、兩個台灣網段各 8 個、鄰近的
    assert!(
        net.calls("rank").len() <= 1 + tune::KNOWN_TRY + 16 + tune::NEAR_CONNECTS,
        "{}",
        net.calls("rank").len()
    );
}

/// IPv6：用的是已知的 IPv4 節點時，另外帶一個台灣網段問，不會因為少問 DNS 就少了 IPv6
#[tokio::test]
async fn known_node_still_gets_ipv6() {
    let (c, net) = lib_setup(2, 2, &[("198.51.100.1", 1, 3, 1)], true);
    net.set_cached("198.51.100.1", 6.0);
    net.set_cached("2001:db8::1", 6.0);
    net.on_dns(|_, name, _, _| {
        let mut m = msg(name, rtype::AAAA, &[], vec![]);
        m.answers.push(Record::aaaa(name, 60, "2001:db8::1".parse().unwrap()));
        Some(m)
    });
    probe(&c, "www.example.com").await;
    c.ecs_probe("www.example.com", &ips(&[ORIG]), &ips(&["2001:db8:9::9"])).await;
    let e = c.state().db.get("www.example.com").unwrap().ecs.clone().unwrap();
    assert_eq!(
        (e.ips4.as_deref(), e.ips6.as_deref()),
        (Some(&ips(&["198.51.100.1"])[..]), Some(&ips(&["2001:db8::1"])[..]))
    );
    assert_eq!(net.calls("dns").len(), 1);
}

/// 一次回應，帶分段時間（握手、開始回應）；連線時間由節點決定
fn timed(connect: f64, ttfb: f64) -> ProbeResult {
    let mut r = resp(200, &[], "<title>x</title>");
    r.timing = kuroshio_net::probe::Timing {
        connect_ms: connect,
        tls_ms: connect,
        ttfb_ms: ttfb,
    };
    r
}

/// 延遲比較低、但節點回主機很慢：重量 3 輪之後不換，記著；下次不再試那個節點，也不算借不到。原本的連不上時照用
#[tokio::test(start_paused = true)]
async fn near_but_slow_page_is_not_used() {
    let (c, net) = lib_setup(1, 2, &[("198.51.100.1", 3, 3, 1)], true);
    net.set_cached("198.51.100.1", 30.0);
    net.on_dns(|_, name, qtype, _| Some(msg(name, qtype, &[], vec![])));
    net.on_https(|i, _| if i == ip(ORIG) { timed(120.0, 130.0) } else { timed(30.0, 600.0) });
    let e = probe(&c, "www.example.com").await.unwrap();
    assert!(e.is("fail") && e.ips4.is_none());
    let why = e.reason.unwrap();
    assert!(why.contains("網頁沒有變快") && why.contains("130 → 600"), "{why}");
    assert_eq!(net.calls("https").len(), 2 + 6, "驗證時的兩次，加 3 輪");
    let saved = String::from_utf8(c.state().nodes.to_json()).unwrap();
    assert!(!saved.contains("\"borrow\""), "節點是好的，不算借不到：{saved}");
    // 停用期間：不再驗證、不再重量
    probe(&c, "www.example.com").await;
    assert_eq!(net.calls("https").iter().filter(|x| x.contains("198.51.100.1 ")).count(), 4);
    // 存檔、讀回來還記得
    let bytes = c.state().web.snapshot(now_ms() / 1000);
    let w = crate::webcheck::WebCheck::restore(&bytes, false, now_ms() / 1000);
    assert!(w.blocked("www.example.com", ip("198.51.100.1"), now_ms() / 1000));
    assert!(!w.blocked("b.example.com", ip("198.51.100.1"), now_ms() / 1000), "只記這個網站");
}

/// 第一次慢、之後就快（冷節點）：照樣換過去。看起來就不慢的不多連線。名額用完的照只看延遲的方式換
#[tokio::test(start_paused = true)]
async fn cold_node_and_quota_still_switch() {
    let (c, net) = lib_setup(1, 2, &[("198.51.100.1", 3, 3, 1)], true);
    net.set_cached("198.51.100.1", 30.0);
    net.on_dns(|_, name, qtype, _| Some(msg(name, qtype, &[], vec![])));
    let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let m = n.clone();
    net.on_https(move |i, h| {
        let cold = i != ip(ORIG) && h == "a.example.com" && m.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
        let always = i != ip(ORIG) && h == "c.example.com";
        if i == ip(ORIG) {
            timed(120.0, 130.0)
        } else {
            timed(30.0, if cold || always { 900.0 } else { 40.0 })
        }
    });
    assert!(probe(&c, "a.example.com").await.unwrap().is("ok"));
    assert_eq!(net.calls("https").len(), 8);
    assert!(probe(&c, "b.example.com").await.unwrap().is("ok"));
    assert_eq!(net.calls("https").len(), 10, "不慢的只用驗證時的兩次");
    c.with_state(|st| while st.web.start(false, now_ms() / 1000) {});
    let e = probe(&c, "c.example.com").await.unwrap();
    assert!(e.is("ok"), "名額用完：沒比過，照只看延遲的方式換");
    assert_eq!(net.calls("https").len(), 12);
}

/// 已經換過去的，複查時第一次變慢先不動，隔 10 分鐘以上第二次還是慢才換回
#[tokio::test(start_paused = true)]
async fn serving_node_needs_two_slow_checks() {
    let (c, net) = lib_setup(1, 2, &[("198.51.100.1", 3, 3, 1)], true);
    net.set_cached("198.51.100.1", 30.0);
    net.on_dns(|_, name, qtype, _| Some(msg(name, qtype, &[], vec![])));
    net.on_https(|i, _| timed(if i == ip(ORIG) { 120.0 } else { 30.0 }, 130.0));
    assert!(probe(&c, "www.example.com").await.unwrap().is("ok"));
    net.on_https(|i, _| if i == ip(ORIG) { timed(120.0, 130.0) } else { timed(30.0, 700.0) });
    assert!(probe(&c, "www.example.com").await.unwrap().is("ok"), "第一次慢：先不動");
    let now = now_ms() / 1000;
    assert!(!c.state().web.blocked("www.example.com", ip("198.51.100.1"), now));
    assert!(c.with_state(|st| st.web.slow("www.example.com", ip("198.51.100.1"), true, false, now + 601)));
}

// ---------------- IPv6 自己走一輪（3.8.1，`ecs6.rs`） ----------------

const ORIG6: &str = "2001:db8:9::9";

/// IPv6 節點庫也有 CDN77；IPv4 原本就快（5 毫秒），IPv6 原本 120 毫秒。DNS 的 AAAA 給 `2001:db8:a::1`
fn six_setup(nodes: &[N]) -> (Arc<Cdn>, Arc<MockNet>) {
    let mut paths = paths_no_seed("known6");
    paths.seed_dir = paths.state_dir.join("../seed");
    let b = block(&[(2, "rsc.cdn77.org")], nodes);
    write(&paths.seed_dir.join(FILE6), 3462, &[("cdn77", 2, 2, nodes.len() as u32, b)]);
    let net = MockNet::new();
    let c = cdn_with(
        json!({ "ecs": { "twSubnets": [format!("{TW}/24")], "nearSubnets": [], "resolvers": ["udp://192.0.2.53"] } }),
        paths,
        net.clone(),
    );
    c.set_line_asns(&[3462]);
    net.on_dns(|_, name, qtype, _| {
        let mut m = msg(name, qtype, &[], vec![]);
        m.answers.push(Record::aaaa(name, 60, "2001:db8:a::1".parse().unwrap()));
        Some(m)
    });
    net.set_cached(ORIG, 5.0);
    net.set_cached(ORIG6, 120.0);
    net.on_https(|_, _| resp(200, &[], "<title>x</title>"));
    net.on_quality(|_| Quality {
        ms: 30.0,
        jitter: 0.0,
        loss: 0.0,
        n: 6,
    });
    c.with_state(|st| {
        st.db.touch(SITE, "cdn77", "cname", &ips(&[ORIG]), &[], Some("x.rsc.cdn77.org"));
    });
    (c, net)
}

const SITE: &str = "www.example.com";

/// 一次 AAAA 查詢：（給裝置的，排了哪些工作）
fn ask6(c: &Arc<Cdn>) -> (Vec<String>, Vec<Task>) {
    let mut m = msg(SITE, rtype::AAAA, &[], vec![cname(SITE, "x.rsc.cdn77.org", 60)]);
    m.answers.push(Record::aaaa("x.rsc.cdn77.org", 60, ORIG6.parse().unwrap()));
    c.take_tasks();
    c.apply(&mut m, SITE, rtype::AAAA);
    (answer_ips(&m, rtype::AAAA), c.take_tasks())
}

/// IPv4 本來就快、只有 IPv6 慢（3.8.0 以前完全不處理）：自己找 IPv6，只換 IPv6；之後不再重找
#[tokio::test]
async fn only_ipv6_is_slow() {
    let (c, net) = six_setup(&[("2001:db8:1::1", 1, 3, 1), ("2001:db8:2::1", 2, 3, 1)]);
    net.set_cached("2001:db8:1::1", 6.0);
    net.set_cached("2001:db8:2::1", 9.0);
    let (a, t) = ask6(&c);
    assert_eq!(a, [ORIG6], "第一次照原本的答案");
    let Some(Task::Ecs { name, ips4, ips6 }) = t.iter().find(|t| matches!(t, Task::Ecs { .. })) else {
        panic!("{t:?}")
    };
    assert!(ips4.is_empty());
    c.ecs_probe(name, ips4, ips6).await;
    let e = c.state().db.get(SITE).unwrap().ecs.as_deref().cloned().unwrap();
    assert!(e.is("none") && e.ips4.is_none(), "IPv4 不動");
    assert_eq!(e.ips6, Some(ips(&["2001:db8:1::1", "2001:db8:2::1"])));
    assert_eq!((e.orig6_ms, e.ecs6_ms, e.near6), (Num::V(120.0), Num::V(6.0), Some(false)));
    assert!(net.calls("dns").is_empty(), "已知的夠近：不問 DNS");
    let (a, t) = ask6(&c);
    assert_eq!(a, ["2001:db8:1::1", "2001:db8:2::1"]);
    assert!(t.is_empty(), "{t:?}");
    let mut m = msg(SITE, 1, &[ORIG], vec![cname(SITE, "x.rsc.cdn77.org", 60)]);
    c.apply(&mut m, SITE, 1);
    assert_eq!(answer_ips(&m, 1), [ORIG]);
    // 驗證過的收進自己的 IPv6 節點，不跟 IPv4 混在一起；存檔也分開
    {
        let st = c.state();
        assert!(st.nodes6.providers["cdn77"].nodes.contains_key(&ip("2001:db8:1::1")));
        assert!(!st.nodes.providers.values().any(|p| p.nodes.keys().any(|i| i.is_ipv6())));
        assert_eq!(st.nodes.status(&st.nodes6, 1)["cdn77"]["nodes6"], 2, "原本的太慢，不收");
    }
    // 那個節點後來對這個網站出錯：只拿掉那一個
    c.site_broken(SITE, ip("2001:db8:1::1"));
    assert_eq!(ask6(&c).0, ["2001:db8:2::1"]);
}

/// 已知的沒有更近的：帶台灣網段問 AAAA；也沒有就記下來，不每次重找。原本就近的完全不動
#[tokio::test]
async fn ipv6_falls_back_to_dns_and_remembers() {
    let far = [("2001:db8:1::1", 9, 3, 1)];
    let (c, net) = six_setup(&far);
    net.set_cached("2001:db8:1::1", 110.0);
    net.set_cached("2001:db8:a::1", 7.0);
    c.ecs_probe(SITE, &[], &ips(&[ORIG6])).await;
    assert_eq!(ask6(&c).0, ["2001:db8:a::1"]);
    let (c, net) = six_setup(&far);
    net.set_cached("2001:db8:1::1", 110.0);
    net.set_cached("2001:db8:a::1", 115.0);
    c.ecs_probe(SITE, &[], &ips(&[ORIG6])).await;
    let (a, t) = ask6(&c);
    assert_eq!((a, t.len()), (vec![ORIG6.to_string()], 0));
    assert!(net.calls("https").is_empty(), "沒有明顯更近的不驗證");
    let (c, net) = six_setup(&far);
    net.set_cached(ORIG6, 6.0);
    assert!(ask6(&c).1.is_empty(), "已知夠近：不排");
    c.ecs_probe(SITE, &[], &ips(&[ORIG6])).await;
    assert_eq!(net.calls("rank").len(), 1, "{:?}", net.log.lock().unwrap());
    assert_eq!(ask6(&c).0, [ORIG6]);
}

/// 憑證不符的不換；這台沒有 IPv6 就不找
#[tokio::test]
async fn ipv6_must_serve_the_site() {
    let (c, net) = six_setup(&[("2001:db8:1::1", 1, 3, 1), ("2001:db8:2::1", 1, 3, 1)]);
    net.set_cached("2001:db8:1::1", 6.0);
    net.set_cached("2001:db8:2::1", 7.0);
    net.set_cached("2001:db8:a::1", 118.0);
    net.on_https(|i, _| {
        if i == ip(ORIG6) {
            resp(200, &[], "<title>x</title>")
        } else {
            ProbeResult::failed("ERR_TLS_CERT_ALTNAME_INVALID", true)
        }
    });
    c.ecs_probe(SITE, &[], &ips(&[ORIG6])).await;
    assert_eq!(ask6(&c).0, [ORIG6]);
    assert_eq!(net.calls("https").len(), 2, "原本的一次、第一個憑證不符就停");
    let (c, net) = six_setup(&[("2001:db8:1::1", 1, 3, 1)]);
    *net.v6.lock().unwrap() = Some(false);
    assert!(ask6(&c).1.is_empty());
    c.ecs_probe(SITE, &[], &ips(&[ORIG6])).await;
    assert!(net.log.lock().unwrap().is_empty());
}

// ---------------- 離峰重新驗證（3.8.1，`jobs/recheck.rs`） ----------------

use crate::jobs::{recheck, JobCtx};

fn down() -> Latency {
    Latency { ok: false, ..lat(1200.0) }
}

/// 這一家有一個正在用的網站（找過節點），自己收過的是 `own`（很久以前量的）
fn in_use(c: &Arc<Cdn>, own: &[(&str, f64)]) -> JobCtx {
    c.with_state(|st| {
        st.db.touch(SITE, "cdn77", "cname", &ips(&[ORIG]), &[], Some("x.rsc.cdn77.org"));
        st.db.set_ecs(
            SITE,
            crate::db::Ecs {
                verdict: Some("none".into()),
                until: Some(now_ms() + 1000),
                ..Default::default()
            },
        );
        for (i, ms) in own {
            st.nodes.note("cdn77", ip(i), Some(*ms), 5.0, 1);
        }
        st.nodes.dirty = false;
    });
    JobCtx::new(json!({}), c.clone())
}

fn ms_of(c: &Arc<Cdn>, i: &str) -> Option<f32> {
    c.state().nodes.providers["cdn77"].nodes.get(&ip(i)).map(|n| n.0)
}

/// 自己的重新量、節點庫的比較快而且驗證過才收；做完一輪，7 天內不重做
#[tokio::test(start_paused = true)]
async fn recheck_measures_own_and_adopts_better_library_nodes() {
    let lib = [
        ("198.51.101.1", 1, 3, 1), // 快，驗證通過
        ("198.51.102.1", 2, 3, 1), // 快，但網站開不起來
        ("198.51.103.1", 2, 2, 1), // 這條線路上很慢
    ];
    let (c, net) = lib_setup(2, 2, &lib, true);
    let own = [("203.0.113.1", 40.0), ("203.0.113.2", 41.0), ("203.0.113.3", 42.0)];
    let ctx = in_use(&c, &own);
    net.on_ping(|i| match i.to_string().as_str() {
        "198.51.101.1" => lat(6.0),
        "198.51.102.1" => lat(7.0),
        "203.0.113.1" => lat(30.0),
        "203.0.113.2" => down(),
        _ => lat(45.0),
    });
    net.on_https(|i, _| {
        if i == ip("198.51.102.1") {
            resp(503, &[], "")
        } else {
            resp(200, &[], "<title>x</title>")
        }
    });
    let r = recheck::run_at(&ctx, false).await;
    assert_eq!((r.kinds, r.measured, r.adopted, r.left, r.offline), (1, 6, 1, 0, false), "{r:?}");
    assert_eq!((ms_of(&c, "203.0.113.1"), ms_of(&c, "198.51.101.1")), (Some(30.0), Some(6.0)));
    assert_eq!((ms_of(&c, "198.51.102.1"), ms_of(&c, "198.51.103.1")), (None, None));
    assert_eq!(
        c.state().nodes.providers["cdn77"].nodes[&ip("203.0.113.2")].2,
        1,
        "連不上記一次，還不淘汰"
    );
    // 挑的時候新收的排最前面
    let pick = c.with_state(|st| st.nodes.pick("cdn77", "rsc.cdn77.org", &[], &[], 1));
    assert_eq!(pick, ips(&["198.51.101.1"]));
    // 隔天：這一輪做完了，不重做；滿 7 天開始新的一輪
    let r = recheck::run_at(&ctx, false).await;
    assert_eq!(r.measured, 0);
    c.with_state(|st| {
        st.nodes.round.start -= 8 * 24 * 60;
        st.nodes.providers["cdn77"].nodes.values_mut().for_each(|n| n.1 -= 8 * 24 * 60);
    });
    let b = c.state().nodes.to_json();
    assert_eq!(
        crate::nodes::Nodes::from_json(&b).unwrap().round,
        c.state().nodes.round,
        "進度存得住"
    );
    assert_eq!(recheck::run_at(&ctx, false).await.measured, 6);
}

/// 一晚有上限：小機器 100 個，沒做完的隔天接著做，不重複；線路不通時不記、也不淘汰
#[tokio::test(start_paused = true)]
async fn recheck_has_a_nightly_limit_and_resumes() {
    let paths = paths_no_seed("recheck");
    let net = MockNet::new();
    let c = cdn_with(json!({ "lite": true }), paths, net.clone());
    let own: Vec<String> = (0..130).map(|i| format!("198.51.100.{i}")).collect();
    let own: Vec<(&str, f64)> = own.iter().map(|i| (i.as_str(), 10.0)).collect();
    let ctx = in_use(&c, &own);
    net.on_ping(|_| down());
    let r = recheck::run_at(&ctx, false).await;
    assert!(r.offline && r.measured == 0, "{r:?}");
    assert!(c.state().nodes.providers["cdn77"].nodes.values().all(|n| n.1 == 1 && n.2 == 0));
    net.on_ping(|_| lat(9.0));
    let n = |v: &str| net.calls(v).len();
    let r = recheck::run_at(&ctx, false).await;
    assert_eq!((r.measured, r.left), (100, 30));
    let r = recheck::run_at(&ctx, false).await;
    assert_eq!((r.measured, r.left), (30, 0));
    assert_eq!(n("https"), 0);
    // 沒有在用的：一個都不量
    c.with_state(|st| st.db.domains.get_mut(SITE).unwrap().last_seen = 1);
    assert_eq!(recheck::run_at(&ctx, false).await.kinds, 0);
}

/// 晚上尖峰：只量最快的前 3 個；塞車的往後排；3 天內不重量
#[tokio::test(start_paused = true)]
async fn peak_hours_demote_congested_nodes() {
    let (c, net) = lib_setup(1, 0, &[], true);
    let own = [
        ("203.0.113.1", 6.0),
        ("203.0.113.2", 9.0),
        ("203.0.113.3", 12.0),
        ("203.0.113.4", 20.0),
    ];
    let ctx = in_use(&c, &own);
    net.on_ping(|i| lat(if i == ip("203.0.113.1") { 60.0 } else { 10.0 }));
    assert_eq!(recheck::run_at(&ctx, true).await.measured, 3);
    let pick = |c: &Arc<Cdn>| c.with_state(|st| st.nodes.pick("cdn77", "rsc.cdn77.org", &[], &[], 3));
    assert_eq!(pick(&c)[..2], ips(&["203.0.113.2", "203.0.113.3"]));
    // 原本第 4 名的遞補進來，量一次；其他的 3 天內不重量
    assert_eq!(recheck::run_at(&ctx, true).await.measured, 1);
    assert_eq!(recheck::run_at(&ctx, true).await.measured, 0);
}

// ---------------- IPv4、IPv6 互比網頁（3.8.1，`v6comp.rs`） ----------------

const SIX: [&str; 2] = ["2001:db8:1::1", "2001:db8:2::1"];

/// 當成一小時前比的：紀錄往前調、今天比過的忘掉
fn later(c: &Arc<Cdn>, secs: u64) {
    c.with_state(|st| {
        let now = now_ms() / 1000;
        let mut v: Value = serde_json::from_slice(&st.web.snapshot(now)).unwrap();
        for r in v["rows"].as_array_mut().unwrap() {
            r[3] = (r[3].as_u64().unwrap() - secs).into();
            r[4] = r[4].as_u64().unwrap().saturating_sub(secs).into();
        }
        st.web = crate::webcheck::WebCheck::restore(v.to_string().as_bytes(), false, now);
        st.v6comp = Default::default();
    });
}

fn v6_setup(slow: &'static [&'static str]) -> (Arc<Cdn>, Arc<MockNet>) {
    let (c, net) = six_setup(&[]);
    *net.v6.lock().unwrap() = Some(true);
    SIX.iter().for_each(|i| net.set_cached(i, 6.0));
    c.with_state(|st| {
        for _ in 0..3 {
            st.db
                .touch(SITE, "cdn77", "cname", &ips(&[ORIG]), &ips(&SIX), Some("x.rsc.cdn77.org"));
        }
    });
    net.on_https(move |i, _| timed(5.0, if slow.iter().any(|s| ip(s) == i) { 700.0 } else { 80.0 }));
    (c, net)
}

fn aaaa(c: &Arc<Cdn>) -> Vec<String> {
    let mut m = msg(SITE, rtype::AAAA, &[], vec![cname(SITE, "x.rsc.cdn77.org", 60)]);
    for i in SIX {
        m.answers.push(Record::aaaa("x.rsc.cdn77.org", 60, i.parse().unwrap()));
    }
    c.apply(&mut m, SITE, rtype::AAAA);
    answer_ips(&m, rtype::AAAA)
}

/// 連線一樣快、IPv6 的網頁都慢：第二次也慢才先走 IPv4；一天後重新比，恢復了就放回來
#[tokio::test(start_paused = true)]
async fn slow_ipv6_pages_go_back_to_ipv4_after_two_checks() {
    let (c, net) = v6_setup(&SIX);
    c.v6_compare_tick().await;
    assert_eq!(aaaa(&c), SIX, "第一次慢：還不動");
    assert_eq!(net.calls("https").len(), 6, "三個位址各兩次");
    c.v6_compare_tick().await;
    assert_eq!(net.calls("https").len(), 6, "一小時內不重比");
    later(&c, 3700);
    c.v6_compare_tick().await;
    assert!(aaaa(&c).is_empty());
    let s = c.status()["v6Compare"].clone();
    assert_eq!((s["slowSites"].clone(), s["pulled"].clone()), (json!(1), json!(0)));
    // 停用期間不比；到期後恢復了
    later(&c, 3700);
    let n = net.calls("https").len();
    c.v6_compare_tick().await;
    assert_eq!(net.calls("https").len(), n);
    later(&c, 90_000);
    net.on_https(|_, _| timed(5.0, 80.0));
    c.v6_compare_tick().await;
    assert_eq!(aaaa(&c), SIX);
    later(&c, 3700);
    c.v6_compare_tick().await;
    assert_eq!(aaaa(&c), SIX);
}

/// 只有一個 IPv6 特別慢：只拿掉那一個。這台沒有 IPv6、或這個功能關著就不比
#[tokio::test(start_paused = true)]
async fn only_the_slow_ipv6_is_pulled() {
    let (c, net) = v6_setup(&SIX[..1]);
    c.v6_compare_tick().await;
    later(&c, 3700);
    c.v6_compare_tick().await;
    assert_eq!(aaaa(&c), [SIX[1]]);
    assert_eq!(c.status()["v6Compare"]["pulled"], 1);
    let (c, net2) = v6_setup(&SIX);
    *net2.v6.lock().unwrap() = None;
    c.v6_compare_tick().await;
    assert!(net2.calls("https").is_empty() && !net.calls("https").is_empty());
}
