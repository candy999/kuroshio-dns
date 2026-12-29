//! 3.7.1 逐項檢查 3.6～3.7 時找到、修掉的問題

use kuroshio::resolver::{Ctx, FilterCheck, Verdict};
use kuroshio_proto::message::{Message, RData, Record};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Default)]
struct Fake {
    names: Mutex<HashMap<String, u32>>,
}

/// `dead` 開頭 → SERVFAIL；`shop.` → CNAME 到 tracker.example.net；其他 → A
async fn fake() -> (SocketAddr, Arc<Fake>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let f = Arc::new(Fake::default());
    let me = f.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((len, peer)) = s.recv_from(&mut buf).await else { break };
            let q = Message::parse(&buf[..len]).unwrap();
            let name = q.questions[0].name.clone();
            *me.names.lock().unwrap().entry(name.clone()).or_default() += 1;
            let dead = name.starts_with("dead");
            let mut r = Message::response_to(&q, if dead { 2 } else { 0 });
            r.opt = None;
            if !dead {
                if name.starts_with("shop.") {
                    r.answers.push(Record {
                        name: name.clone(),
                        rtype: 5,
                        class: 1,
                        ttl: 300,
                        data: RData::Name("tracker.example.net".into()),
                    });
                    r.answers.push(Record::a("tracker.example.net", 300, Ipv4Addr::new(192, 0, 2, 9)));
                } else {
                    r.answers.push(Record::a(&name, 300, Ipv4Addr::new(192, 0, 2, 1)));
                }
            }
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    (addr, f)
}

fn cfg(tag: &str, ups: &[SocketAddr]) -> Value {
    kuroshio_config::with_overrides(&json!({
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": false },
        "cdn": { "enabled": false },
        "system": { "persistDir": std::env::temp_dir().join(format!("kuroshio-r371-{tag}-{}", std::process::id())).to_string_lossy() },
        "upstream": { "pinned": ups.iter().map(|u| format!("udp://{u}")).collect::<Vec<_>>(), "fallback": [] },
        "resolver": { "timeoutMs": 200, "collectWindowMs": 50, "lastResort": [], "rankIps": false, "fastPath": false, "parallel": 0 }
    }))
}

const CTX: Ctx = Ctx {
    proto: "test",
    client: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

async fn ask(r: &Arc<kuroshio::resolver::Resolver>, name: &str) -> Message {
    Message::parse(&r.handle(&kuroshio_proto::build_query(7, name, 1), &CTX).await.unwrap()).unwrap()
}

/// 開機預熱：上游對某個網域回 SERVFAIL（那個網域自己壞了）時，換一台補問一次就算失敗，不會一直放回去只問它
async fn warm_with_dead_names(tag: &str, ups: usize, dead: usize) {
    let mut fakes = Vec::new();
    for _ in 0..ups {
        fakes.push(fake().await);
    }
    let addrs: Vec<SocketAddr> = fakes.iter().map(|f| f.0).collect();
    let r = kuroshio::app::build_resolver(&cfg(tag, &addrs)).unwrap();
    let mut keys: Vec<String> = (0..6).map(|i| format!("1|www{i}.example.com")).collect();
    keys.extend((0..dead).map(|i| format!("1|dead{i}.example.com")));
    let run = kuroshio::warmup::run(r.clone(), keys, 50, Duration::ZERO);
    tokio::time::timeout(Duration::from_secs(40), run).await.expect("預熱做不完");
    let w = r.warm.json(json!([]));
    assert_eq!((&w["state"], &w["failed"]), (&json!("done"), &json!(dead)), "{w}");
    for i in 0..dead {
        let name = format!("dead{i}.example.com");
        let asked: u32 = fakes
            .iter()
            .map(|f| f.1.names.lock().unwrap().get(&name).copied().unwrap_or(0))
            .sum();
        assert_eq!(asked, 2, "{name} 最多問兩次");
    }
}

#[tokio::test]
async fn warmup_finishes_with_a_dead_name_on_one_upstream() {
    warm_with_dead_names("w1", 1, 1).await;
}

#[tokio::test]
async fn warmup_finishes_with_dead_names_on_two_upstreams() {
    warm_with_dead_names("w2", 2, 2).await;
}

/// 重新載入（換一個執行環境）之後，工作執行緒延遲照樣量得到
#[test]
fn lag_watch_survives_reload() {
    let stalls = || kuroshio::lagwatch::json()["stalls"].as_u64().unwrap();
    let round = || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            kuroshio::lagwatch::spawn();
            tokio::time::sleep(Duration::from_millis(400)).await;
            std::thread::sleep(Duration::from_millis(1600));
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        rt.shutdown_timeout(Duration::from_millis(200));
    };
    round();
    let first = stalls();
    assert!(first >= 1);
    round();
    assert!(stalls() > first, "重新載入之後沒有人在量");
}

struct BlockTracker;
impl FilterCheck for BlockTracker {
    fn check(&self, name: &str, _qtype: u16) -> Option<Verdict> {
        (name == "tracker.example.net").then(|| Verdict {
            block: true,
            allow: false,
            category: "ads",
            rule: "||tracker.example.net^".into(),
            bypass: false,
            rewrite: None,
        })
    }
}

/// 暫時放行：被擋的是 CNAME 指到的網域時也有效，放行查的名稱或那個目標都可以；取消之後照擋
#[tokio::test]
async fn temp_allow_covers_cname_blocks() {
    let (up, _f) = fake().await;
    let r = kuroshio::app::build_resolver(&cfg("allow", &[up])).unwrap();
    r.set_filter(Some(Arc::new(BlockTracker)));
    let ips = |m: &Message| m.answers.iter().filter_map(kuroshio_proto::logic::ip_of).collect::<Vec<_>>();
    let real = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))];
    let now = kuroshio::querylog::now();
    for allow in ["shop.example.com", "tracker.example.net"] {
        assert_ne!(ips(&ask(&r, "shop.example.com").await), real, "平常照擋");
        r.allow_for(allow, 30, now).unwrap();
        assert_eq!(ips(&ask(&r, "shop.example.com").await), real, "放行 {allow}");
        assert_ne!(
            ips(&ask(&r, "shop.example.net").await) == real,
            allow == "shop.example.com",
            "只放行查的名稱時，別的網站照擋"
        );
        r.allow_for(allow, 0, now).unwrap();
    }
}
