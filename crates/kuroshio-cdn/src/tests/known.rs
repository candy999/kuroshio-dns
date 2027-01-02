//! 已知的節點先試（3.8.0，規格 06 第 3.18 節）：自己收過的、附帶的節點庫，都不行或不夠近才問 DNS

use super::*;
use crate::nodelib::tests::{block, write, N};
use crate::nodelib::{tune, FILE};
use crate::util::now_ms;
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
