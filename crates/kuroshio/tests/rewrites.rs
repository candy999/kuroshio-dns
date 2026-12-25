//! 自訂網域對應（3.7.0，`rewrites`）：答案、只給區網、先於過濾、CNAME 目標往下查、不進快取與排行

use kuroshio::resolver::{Ctx, FilterCheck, Resolver, Verdict};
use kuroshio_proto::message::{rtype, Message, RData, Record};
use kuroshio_proto::rewrite::Rewrite;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

/// 假上游：記下問了哪些名稱。`gone.*` 不存在、`fail.*` 失敗，其他 A 回 198.51.100.10、AAAA 是空的
async fn upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (len, peer) = s.recv_from(&mut buf).await.unwrap();
            let q = Message::parse(&buf[..len]).unwrap();
            let name = q.questions[0].name.to_ascii_lowercase();
            log.lock().unwrap().push(name.clone());
            let rcode = if name.starts_with("gone.") {
                3
            } else if name.starts_with("fail.") {
                2
            } else {
                0
            };
            let mut r = Message::response_to(&q, rcode);
            if rcode == 0 && q.questions[0].qtype == rtype::A {
                r.answers.push(Record::a(&name, 300, Ipv4Addr::new(198, 51, 100, 10)));
            } else if rcode != 2 {
                r.authorities.push(kuroshio_proto::rewrite::negative_soa("example.net", 120));
            }
            s.send_to(&r.encode(), peer).await.unwrap();
        }
    });
    (addr, asked)
}

fn build(up: SocketAddr, over: Value) -> Arc<Resolver> {
    let mut c = kuroshio_config::with_overrides(&json!({
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": false },
        "log": { "queryLog": true },
        "system": { "persistDir": std::env::temp_dir().join("kuroshio-rwtest").to_string_lossy() },
        "upstream": { "pinned": [format!("udp://{up}")], "fallback": [] },
        "resolver": { "timeoutMs": 800, "collectWindowMs": 100, "lastResort": [], "rankIps": false }
    }));
    kuroshio_config::merge(&mut c, &over);
    kuroshio::app::build_resolver(&c).unwrap()
}

const LAN: Ctx = Ctx {
    proto: "udp",
    client: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
};
/// 外面用 DoH 連進來的
const OUTSIDE: Ctx = Ctx {
    proto: "doh",
    client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
};

async fn ask(r: &Arc<Resolver>, name: &str, t: u16, ctx: &Ctx) -> Message {
    let b = r.handle(&kuroshio_proto::build_query(7, name, t), ctx).await.unwrap();
    Message::parse(&b).unwrap()
}

/// 答案的文字：IP，或 CNAME 的目標
fn texts(m: &Message) -> Vec<String> {
    let one = |r: &Record| match &r.data {
        RData::A(a) => a.to_string(),
        RData::Aaaa(a) => a.to_string(),
        RData::Name(n) => n.clone(),
        x => format!("{x:?}"),
    };
    m.answers.iter().map(one).collect()
}

/// 擋掉 `ads.*`；`rule.example.com` 用 `$dnsrewrite` 指到 `nas.example.com`、`||self.example.com^` 指到自己底下的 www
struct Rules;
impl FilterCheck for Rules {
    fn check(&self, name: &str, _t: u16) -> Option<Verdict> {
        let to = |c: &str| {
            Some(Arc::new(Rewrite {
                cname: Some(c.into()),
                ..Default::default()
            }))
        };
        let rewrite = match name {
            "rule.example.com" => to("nas.example.com"),
            "self.example.com" | "www.self.example.com" => to("www.self.example.com"),
            "ping.example.com" => to("pong.example.com"),
            "pong.example.com" => to("ping.example.com"),
            _ => None,
        };
        (name.starts_with("ads.") || rewrite.is_some()).then(|| Verdict {
            block: rewrite.is_none(),
            allow: false,
            category: "ads",
            rule: name.into(),
            bypass: false,
            rewrite,
        })
    }
}

#[tokio::test]
async fn answers_from_the_table_without_asking_upstream() {
    let (up, asked) = upstream().await;
    let r = build(
        up,
        json!({ "rewrites": [
            { "domain": "nas.example.com", "answer": "192.168.1.2" },
            { "domain": "nas.example.com", "answer": "192.168.1.3" },
            { "domain": "*.lab.example.com", "answer": "2001:db8::5" },
        ] }),
    );
    let m = ask(&r, "NAS.example.com", rtype::A, &LAN).await;
    assert_eq!(texts(&m), ["192.168.1.2", "192.168.1.3"]);
    assert_eq!((m.answers[0].name.as_str(), m.answers[0].ttl), ("NAS.example.com", 60));
    // 只設 IPv4：AAAA、HTTPS、MX 是空答案，附 SOA（裝置記得住，不會一直重問）
    for t in [rtype::AAAA, rtype::HTTPS, rtype::MX] {
        let m = ask(&r, "nas.example.com", t, &LAN).await;
        assert_eq!((m.rcode, m.answers.len()), (0, 0), "類型 {t}");
        assert_eq!(kuroshio_proto::logic::negative_ttl(&m), 60, "類型 {t}");
    }
    assert_eq!(texts(&ask(&r, "a.b.lab.example.com", rtype::AAAA, &LAN).await), ["2001:db8::5"]);
    assert_eq!(ask(&r, "a.b.lab.example.com", rtype::A, &LAN).await.answers.len(), 0);
    assert!(asked.lock().unwrap().is_empty(), "一次都沒問上游");
    // 不進快取、不進熱門與網站排行
    assert_eq!(r.cache.lock().unwrap().len(), 0);
    let st = r.stats.summary();
    assert_eq!((&st["topDomains"], &st["today"]["query"]), (&json!([]), &json!(0)));
    assert_eq!(r.stats.anon_ranking(1, false, 1, 10), json!([]));
    // 查詢紀錄標「自訂對應」
    let filter = kuroshio::querylog::Filter {
        limit: 100,
        result: Some("rewrite".into()),
        name: Some("nas.example.com".into()),
        ..Default::default()
    };
    let log = r.querylog.read(kuroshio::querylog::now(), filter);
    let e = log["entries"].as_array().unwrap();
    assert_eq!(e.len(), 4, "{log}");
    let first = e.iter().find(|x| x["type"] == 1).unwrap();
    assert_eq!(first["answers"], json!(["192.168.1.2", "192.168.1.3"]));
    assert_eq!((&first["client"], &first["source"]), (&json!("192.168.1.50"), &json!("自訂對應")));
}

/// 從外面進來的當作沒有這筆對應；打開 `rewritesPublic` 才也給外面
#[tokio::test]
async fn outside_clients_do_not_see_it_unless_public() {
    let (up, asked) = upstream().await;
    let list = json!([
        { "domain": "nas.example.com", "answer": "192.168.1.2" },
        { "domain": "alias.example.com", "answer": "nas.example.com" },
    ]);
    let r = build(up, json!({ "rewrites": list }));
    r.set_filter(Some(Arc::new(Rules)));
    assert_eq!(texts(&ask(&r, "nas.example.com", rtype::A, &OUTSIDE).await), ["198.51.100.10"]);
    // `$dnsrewrite` 指到只給區網的名稱：外面的照樣看不到區網位址
    assert_eq!(
        texts(&ask(&r, "rule.example.com", rtype::A, &OUTSIDE).await),
        ["nas.example.com", "198.51.100.10"]
    );
    assert_eq!(
        texts(&ask(&r, "rule.example.com", rtype::A, &LAN).await),
        ["nas.example.com", "192.168.1.2"]
    );
    // 上面外面問的已經在快取裡，區網拿到的還是對應
    assert_eq!(texts(&ask(&r, "nas.example.com", rtype::A, &LAN).await), ["192.168.1.2"]);
    assert!(!asked.lock().unwrap().is_empty());

    let r = build(up, json!({ "rewrites": list, "rewritesPublic": true }));
    assert_eq!(
        texts(&ask(&r, "alias.example.com", rtype::A, &OUTSIDE).await),
        ["nas.example.com", "192.168.1.2"]
    );
}

/// 對應到另一個網域：回 CNAME，接上目標的答案（自訂對應、過濾、快取、上游都照規矩）
#[tokio::test]
async fn cname_target_is_resolved() {
    let (up, asked) = upstream().await;
    let r = build(
        up,
        json!({ "rewrites": [
            { "domain": "*.example.com", "answer": "www.example.com" },
            { "domain": "a.example.com", "answer": "b.example.com" },
            { "domain": "b.example.com", "answer": "real.example.net" },
            { "domain": "gone.example.com", "answer": "gone.example.net" },
            { "domain": "fail.example.com", "answer": "fail.example.net" },
            { "domain": "blocked.example.com", "answer": "ads.example.net" },
            { "domain": "ads.example.com", "answer": "192.168.1.2" },
            { "domain": "bad.example.com", "answer": "nothing.invalid" },
        ] }),
    );
    r.set_filter(Some(Arc::new(Rules)));
    // 一層接一層，最後問上游；CNAME 鏈依順序
    let m = ask(&r, "a.example.com", rtype::A, &LAN).await;
    assert_eq!(texts(&m), ["b.example.com", "real.example.net", "198.51.100.10"]);
    let owners: Vec<&str> = m.answers.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(owners, ["a.example.com", "b.example.com", "real.example.net"]);
    assert_eq!((m.id, m.questions[0].name.as_str()), (7, "a.example.com"));
    ask(&r, "a.example.com", rtype::A, &LAN).await;
    assert_eq!(*asked.lock().unwrap(), ["real.example.net"], "目標用一般的快取：只問一次上游");
    // 萬用字元指到自己底下的名稱：不繞圈，目標照平常解析
    assert_eq!(
        texts(&ask(&r, "x.example.com", rtype::A, &LAN).await),
        ["www.example.com", "198.51.100.10"]
    );
    assert_eq!(texts(&ask(&r, "www.example.com", rtype::A, &LAN).await), ["198.51.100.10"]);
    // 只問 CNAME：不用查目標
    assert_eq!(texts(&ask(&r, "a.example.com", rtype::CNAME, &LAN).await), ["b.example.com"]);
    // 目標沒有 AAAA：CNAME ＋ SOA
    let m = ask(&r, "b.example.com", rtype::AAAA, &LAN).await;
    assert_eq!(
        (m.rcode, texts(&m), m.authorities.len()),
        (0, vec!["real.example.net".to_string()], 1)
    );
    // 目標不存在：NXDOMAIN ＋ CNAME ＋ SOA；本機回答的特殊用途網域沒有 SOA，也補上
    for (n, target) in [("gone.example.com", "gone.example.net"), ("bad.example.com", "nothing.invalid")] {
        let m = ask(&r, n, rtype::A, &LAN).await;
        assert_eq!((m.rcode, texts(&m)), (3, vec![target.to_string()]), "{n}");
        assert_eq!(m.authorities[0].rtype, rtype::SOA, "{n}");
    }
    // 目標解析失敗：整筆是失敗，不回半截的 CNAME
    let m = ask(&r, "fail.example.com", rtype::A, &LAN).await;
    assert_eq!((m.rcode, m.answers.len(), m.questions[0].name.as_str()), (2, 0, "fail.example.com"));
    // 目標被過濾擋：照擋。名稱本身被擋、但使用者自己設了對應：照對應回
    assert_eq!(
        texts(&ask(&r, "blocked.example.com", rtype::A, &LAN).await),
        ["ads.example.net", "0.0.0.0"]
    );
    assert_eq!(texts(&ask(&r, "ads.example.com", rtype::A, &LAN).await), ["192.168.1.2"]);
}

/// 繞圈：設定裡互相指的載入時就拿掉（照平常解析）；規則造成的有層數上限，全程不問上游
#[tokio::test]
async fn loops_end_locally() {
    let (up, asked) = upstream().await;
    let r = build(
        up,
        json!({ "rewrites": [
            { "domain": "l1.example.com", "answer": "l2.example.com" },
            { "domain": "l2.example.com", "answer": "l1.example.com" },
            { "domain": "in.example.com", "answer": "ping.example.com" },
        ] }),
    );
    r.set_filter(Some(Arc::new(Rules)));
    for n in ["ping.example.com", "in.example.com"] {
        let m = ask(&r, n, rtype::A, &LAN).await;
        assert_eq!((m.rcode, m.answers.len()), (2, 0), "{n}");
    }
    assert!(asked.lock().unwrap().is_empty(), "繞圈不能變成一直問上游");
    assert_eq!(texts(&ask(&r, "l1.example.com", rtype::A, &LAN).await), ["198.51.100.10"]);
    assert!(r.rewrites.get().unwrap().warning().unwrap().contains("第 1 筆（l1.example.com）"));
    // `||self.example.com^$dnsrewrite=www.self.example.com`：問 www 本身時當作沒有改寫
    assert_eq!(texts(&ask(&r, "www.self.example.com", rtype::A, &LAN).await), ["198.51.100.10"]);
    assert_eq!(
        texts(&ask(&r, "self.example.com", rtype::A, &LAN).await),
        ["www.self.example.com", "198.51.100.10"]
    );
}

/// 先於本機 dnsmasq（`resolver.localForward`）；對應到 dnsmasq 管的名稱時，目標交給 dnsmasq
#[tokio::test]
async fn comes_before_local_forward() {
    let (up, asked) = upstream().await;
    let (lan, lan_asked) = upstream().await;
    let r = build(
        up,
        json!({
            "resolver": { "localForward": { "server": format!("udp://{lan}"), "domains": ["lan"] } },
            "rewrites": [
                { "domain": "nas.lan", "answer": "192.168.1.2" },
                { "domain": "tv.example.com", "answer": "tv.lan" },
            ],
        }),
    );
    assert_eq!(texts(&ask(&r, "nas.lan", rtype::A, &LAN).await), ["192.168.1.2"]);
    assert!(lan_asked.lock().unwrap().is_empty());
    assert_eq!(texts(&ask(&r, "tv.example.com", rtype::A, &LAN).await), ["tv.lan", "198.51.100.10"]);
    ask(&r, "pc.lan", rtype::A, &LAN).await;
    assert_eq!(*lan_asked.lock().unwrap(), ["tv.lan", "pc.lan"], "沒設對應的照舊交給 dnsmasq");
    assert!(asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nothing_configured_leaves_the_table_unset() {
    let (up, _) = upstream().await;
    let r = build(up, json!({}));
    assert!(r.rewrites.get().is_none(), "沒設定：查詢路徑只多一次原子讀取");
}
