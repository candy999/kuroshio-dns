//! 認得出是哪一台裝置（3.7.0）：本機 dnsmasq 附上的 IP、MAC 只在本機相信；轉給上游之前一定拿掉；不影響快取與安全判斷

use kuroshio::resolver::{Ctx, FilterCheck, Resolver, Verdict};
use kuroshio_proto::logic::ecs_option;
use kuroshio_proto::message::{opt_code, rtype, Message, Opt, Record};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

const MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
type Seen = Arc<Mutex<Vec<Message>>>;

/// 假上游：回 192.0.2.1，記下收到的每一筆查詢
async fn upstream() -> (SocketAddr, Seen) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let seen: Seen = Default::default();
    let log = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            let q = Message::parse(&buf[..n]).unwrap();
            let mut r = Message::response_to(&q, 0);
            r.opt = None;
            r.answers = vec![Record::a(&q.questions[0].name, 300, Ipv4Addr::new(192, 0, 2, 1))];
            log.lock().unwrap().push(q);
            s.send_to(&r.encode(), peer).await.unwrap();
        }
    });
    (addr, seen)
}

fn build(up: SocketAddr, extra: Value) -> Arc<Resolver> {
    let mut c = kuroshio_config::with_overrides(&json!({
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": false },
        "cdn": { "enabled": false },
        "system": { "persistDir": std::env::temp_dir().join("kuroshio-clients-test").to_string_lossy() },
        "listen": { "plain": { "clientInfo": true } },
        "clients": [
            { "name": "客廳電視", "ids": ["192.168.1.50"], "tags": ["device_tv"] },
            { "name": "手機", "ids": ["aa:bb:cc:dd:ee:ff"] },
        ],
        "log": { "queryLog": true },
        "upstream": { "pinned": [format!("udp://{up}")], "fallback": [] },
        "resolver": { "timeoutMs": 800, "collectWindowMs": 50, "lastResort": [], "rankIps": false }
    }));
    kuroshio_config::merge(&mut c, &extra);
    kuroshio::app::build_resolver(&c).unwrap()
}

/// dnsmasq 附上裝置資訊的查詢
fn attached(name: &str, ip: &str, mac: bool, qclass: u16) -> Vec<u8> {
    let mut q = Message::parse(&kuroshio_proto::build_query(7, name, rtype::A)).unwrap();
    q.questions[0].qclass = qclass;
    let ip: IpAddr = ip.parse().unwrap();
    let mut options = vec![(opt_code::ECS, ecs_option(ip, if ip.is_ipv4() { 32 } else { 128 }))];
    if mac {
        options.push((opt_code::DNSMASQ_MAC, MAC.to_vec()));
        options.push((opt_code::DNSMASQ_MAC_TEXT, b"aa:bb:cc:dd:ee:ff".to_vec()));
    }
    q.opt = Some(Opt {
        udp_size: 1232,
        options,
        ..Default::default()
    });
    q.encode()
}

async fn ask(r: &Arc<Resolver>, src: &str, q: &[u8]) -> Message {
    let ctx = Ctx {
        proto: "udp",
        client: src.parse().unwrap(),
    };
    Message::parse(&r.handle(q, &ctx).await.unwrap()).unwrap()
}

fn options(m: &Message) -> Vec<(u16, Vec<u8>)> {
    m.opt.as_ref().map(|o| o.options.clone()).unwrap_or_default()
}

/// 裝置的 IP、MAC 不外流，也不是快取鍵；相信與不相信的來源都一樣
#[tokio::test]
async fn device_info_never_reaches_the_upstream() {
    for trust in [true, false] {
        let (up, seen) = upstream().await;
        let r = build(up, json!({ "listen": { "plain": { "clientInfo": trust } } }));
        let own = ("198.51.100.0".parse().unwrap(), 24);
        *r.ecs_subnet.write().unwrap() = Some(own);
        for (src, ip) in [
            ("127.0.0.1", "192.168.1.50"),
            ("127.0.0.1", "2001:db8::50"),
            ("192.168.1.99", "192.0.2.77"),
        ] {
            let a = ask(&r, src, &attached("www.example.com", ip, true, 1)).await;
            assert_eq!(a.answers.len(), 1);
            assert!(
                options(&a).iter().all(|(c, _)| *c == opt_code::EDE),
                "回應也不帶裝置資訊：{:?}",
                options(&a)
            );
        }
        let got = seen.lock().unwrap();
        assert_eq!(got.len(), 1, "不同裝置共用同一份快取（trust={trust}）");
        // 只有黑潮自己的 ECS（本機對外 IP 的 /24）
        assert_eq!(options(&got[0]), vec![(opt_code::ECS, ecs_option(own.0, own.1))]);
    }
}

/// 照原封包轉給本機 dnsmasq 的那條路（localForward）也一樣
#[tokio::test]
async fn local_forward_drops_device_info() {
    let (up, _) = upstream().await;
    let (lan, seen) = upstream().await;
    let fwd = json!({ "server": format!("udp://{lan}"), "domains": ["lan"] });
    let r = build(up, json!({ "resolver": { "localForward": fwd } }));
    assert_eq!(
        ask(&r, "192.168.1.99", &attached("nas.lan", "192.168.1.50", true, 1))
            .await
            .answers
            .len(),
        1
    );
    let got = seen.lock().unwrap();
    assert_eq!((got.len(), options(&got[0])), (1, vec![]));
}

/// 統計、查詢紀錄看得到真正的裝置；安全判斷看連進來的位址
#[tokio::test]
async fn stats_show_the_device_but_security_uses_the_real_source() {
    let (up, _) = upstream().await;
    let r = build(up, json!({}));
    ask(&r, "127.0.0.1", &attached("a.example.com", "192.168.1.50", false, 1)).await;
    ask(&r, "127.0.0.1", &attached("a.example.com", "2001:db8::50", true, 1)).await;
    // 區網裝置自己帶著別台的位址：不採用
    ask(&r, "192.168.1.99", &attached("a.example.com", "192.168.1.50", true, 1)).await;
    let ips: Vec<String> = r.stats.top_clients(9).iter().map(|(ip, _)| ip.to_string()).collect();
    assert_eq!(ips.len(), 3);
    for want in ["192.168.1.50", "192.168.1.99", "2001:db8::50"] {
        assert!(ips.iter().any(|i| i == want), "{want}：{ips:?}");
    }
    let log = r.querylog.read(
        kuroshio::querylog::now(),
        kuroshio::querylog::Filter {
            limit: 10,
            name: None,
            client: Some("192.168.1.50".parse().unwrap()),
            since: None,
            until: None,
            result: None,
        },
    );
    assert_eq!(log["total"], 1, "{log}");

    // version.kuroshio 只回答區網：附上公網位址不影響本機；從公網來的附上區網位址也騙不過
    let v = |src: &'static str, ip: &'static str| {
        let r = r.clone();
        async move { ask(&r, src, &attached("version.kuroshio", ip, false, 3)).await.rcode }
    };
    let before = v("192.0.2.9", "192.168.1.50").await;
    assert_eq!(v("127.0.0.1", "192.0.2.9").await, 0);
    assert_ne!(before, 5, "不是串接的查詢，照一般查詢處理");
    let chain = ask(&r, "192.0.2.9", &attached("chain.kuroshio", "192.168.1.50", false, 3)).await;
    assert_eq!(chain.rcode, 5, "串接的身分只看連進來的位址");
}

/// 過濾拿到的是認出來的裝置
struct OnlyTv;
impl FilterCheck for OnlyTv {
    fn check(&self, _: &str, _: u16) -> Option<Verdict> {
        None
    }
    fn check_client(&self, _: &str, _: u16, c: &kuroshio_filter::ClientRef<'_>) -> Option<Verdict> {
        (c.name == Some("客廳電視") && c.tags == ["device_tv".to_string()]).then(|| Verdict {
            block: true,
            allow: false,
            category: "custom",
            rule: "測試".into(),
            bypass: false,
            rewrite: None,
        })
    }
}

#[tokio::test]
async fn filter_sees_the_device() {
    let (up, _) = upstream().await;
    let r = build(up, json!({}));
    r.set_filter(Some(Arc::new(OnlyTv)));
    let first = |m: Message| kuroshio_proto::logic::ips_of(&m, rtype::A)[0].to_string();
    let q = |ip| attached("b.example.com", ip, false, 1);
    assert_eq!(first(ask(&r, "127.0.0.1", &q("192.168.1.50")).await), "0.0.0.0");
    assert_eq!(first(ask(&r, "127.0.0.1", &q("192.168.1.51")).await), "192.0.2.1");
    assert_eq!(first(ask(&r, "192.168.1.99", &q("192.168.1.50")).await), "192.0.2.1", "冒充的不算");
}
