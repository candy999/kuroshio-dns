//! 預取與開機預熱（3.7.0）：更新失敗後不一直重問、TTL 很短的不每次都更新、預取有沒有用到、
//! 預熱照每台上游的狀況調整速度。全部用本機的假上游，不問真的公共 DNS

use kuroshio::resolver::Ctx;
use kuroshio_proto::message::{Message, Record};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// 假上游的行為（可以隨時改）
#[derive(Default)]
struct Fake {
    /// 答案的 TTL
    ttl: AtomicU32,
    /// 1 = 完全不回
    down: AtomicU32,
    /// 每秒最多回幾筆（0 = 不限）
    limit: AtomicU32,
    /// 超過時：0 = 丟掉、1 = 回 REFUSED
    refuse: AtomicU32,
    got: AtomicU32,
    over: AtomicU32,
    names: Mutex<HashMap<String, u32>>,
}

impl Fake {
    fn got(&self) -> u32 {
        self.got.load(Ordering::SeqCst)
    }
}

async fn fake(ttl: u32) -> (SocketAddr, Arc<Fake>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let f = Arc::new(Fake::default());
    f.ttl.store(ttl, Ordering::SeqCst);
    let me = f.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        // 權杖桶：跟真的限速一樣，存量是一秒的量
        let (mut tokens, mut last) = (f64::MAX, Instant::now());
        loop {
            let Ok((len, peer)) = s.recv_from(&mut buf).await else { break };
            me.got.fetch_add(1, Ordering::SeqCst);
            let q = Message::parse(&buf[..len]).unwrap();
            let name = q.questions[0].name.clone();
            *me.names.lock().unwrap().entry(name.clone()).or_default() += 1;
            if me.down.load(Ordering::SeqCst) == 1 {
                continue;
            }
            let limit = f64::from(me.limit.load(Ordering::SeqCst));
            let mut rcode = 0;
            if limit > 0.0 {
                tokens = (tokens + last.elapsed().as_secs_f64() * limit).min(limit);
                last = Instant::now();
                if tokens < 1.0 {
                    me.over.fetch_add(1, Ordering::SeqCst);
                    if me.refuse.load(Ordering::SeqCst) == 0 {
                        continue;
                    }
                    rcode = 5;
                } else {
                    tokens -= 1.0;
                }
            }
            let mut r = Message::response_to(&q, rcode);
            r.opt = None;
            if rcode == 0 {
                r.answers
                    .push(Record::a(&name, me.ttl.load(Ordering::SeqCst), Ipv4Addr::new(192, 0, 2, 1)));
            }
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    (addr, f)
}

fn cfg(ups: &[SocketAddr], extra: Value) -> Value {
    let mut c = kuroshio_config::with_overrides(&json!({
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": false },
        "cdn": { "enabled": false },
        "system": { "persistDir": std::env::temp_dir().join(format!("kuroshio-ptest-{}", std::process::id())).to_string_lossy() },
        "upstream": { "pinned": ups.iter().map(|u| format!("udp://{u}")).collect::<Vec<_>>(), "fallback": [] },
        "resolver": { "timeoutMs": 200, "collectWindowMs": 50, "lastResort": [], "rankIps": false, "fastPath": false, "parallel": 0 }
    }));
    kuroshio_config::merge(&mut c, &extra);
    c
}

const CTX: Ctx = Ctx {
    proto: "test",
    client: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

async fn ask(r: &Arc<kuroshio::resolver::Resolver>, name: &str) -> Message {
    Message::parse(&r.handle(&kuroshio_proto::build_query(7, name, 1), &CTX).await.unwrap()).unwrap()
}

fn sleep_ms(ms: u64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(ms))
}

/// 更新失敗之後，同一個名稱先直接回舊答案，不再每一筆都去問已經失敗的上游（RFC 8767 的 failure recheck timer）
#[tokio::test]
async fn failed_refresh_is_not_repeated_on_every_query() {
    let (up, f) = fake(1).await;
    let r = kuroshio::app::build_resolver(&cfg(&[up], json!({}))).unwrap();
    ask(&r, "www.example.com").await;
    f.down.store(1, Ordering::SeqCst);
    sleep_ms(1100).await;
    let before = f.got();
    for _ in 0..15 {
        let m = ask(&r, "www.example.com").await;
        assert_eq!((m.rcode, m.answers.len()), (0, 1), "一直有舊答案");
        sleep_ms(100).await;
    }
    assert_eq!(f.got() - before, 1, "斷線時 1.5 秒內 15 筆同名查詢，只重問上游一次");
}

/// TTL 很短的名稱：門檻不超過原始 TTL 的一半，不是每次命中都更新
#[tokio::test]
async fn short_ttl_is_not_refreshed_on_every_hit() {
    let (up, f) = fake(4).await;
    let r = kuroshio::app::build_resolver(&cfg(&[up], json!({}))).unwrap();
    for _ in 0..15 {
        ask(&r, "api.example.com").await;
        sleep_ms(100).await;
    }
    assert_eq!(f.got(), 1, "TTL 4 秒：前 2 秒不必更新");
}

/// 關掉 `resolver.prefetch`：快過期不預取；過期的照樣先回舊答案、背景更新。開著時預取的有沒有用到算得出來
#[tokio::test]
async fn prefetch_switch_and_usefulness() {
    for (on, want) in [(true, 2), (false, 1)] {
        let (up, f) = fake(2).await;
        let c = cfg(&[up], json!({ "resolver": { "prefetch": on } }));
        let r = kuroshio::app::build_resolver(&c).unwrap();
        ask(&r, "www.example.com").await;
        sleep_ms(1300).await;
        ask(&r, "www.example.com").await; // 剩不到 1 秒（TTL 的一半）
        sleep_ms(200).await;
        assert_eq!(f.got(), want, "prefetch = {on}");
        ask(&r, "www.example.com").await;
        ask(&r, "www.example.com").await;
        assert_eq!(
            r.cache.lock().unwrap().prefetch_used(),
            (u32::from(on), 0),
            "第一次用到才算、只算一次"
        );
        if !on {
            sleep_ms(900).await;
            assert_eq!(ask(&r, "www.example.com").await.answers.len(), 1, "過期先回舊答案");
            sleep_ms(200).await;
            assert_eq!(f.got(), 2, "背景更新照舊");
            assert_eq!(r.cache.lock().unwrap().prefetch_used(), (0, 0), "過期後的更新不是預取");
        }
    }
}

// ================= 開機預熱 =================

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("1|www{i}.s{}.example.com", i / 8)).collect()
}

fn warm_json(r: &kuroshio::resolver::Resolver) -> Value {
    r.warm.json(r.upstreams.slowed_json())
}

/// 每個網域只問 1 台、分散到各台；成敗不算進上游的紀錄；快取裡已經有的不問
#[tokio::test]
async fn warmup_asks_one_upstream_per_name() {
    let mut ups = Vec::new();
    for _ in 0..3 {
        ups.push(fake(300).await);
    }
    let addrs: Vec<SocketAddr> = ups.iter().map(|u| u.0).collect();
    let (dir, c) = auto_cfg("one", &addrs, json!({}));
    let r = kuroshio::app::build_resolver(&c).unwrap();
    let keys = names(13);
    ask(&r, "www12.s1.example.com").await; // 有人先查過了（問全部 3 台）
    new_way(&r, &keys, 50).await;
    let got: Vec<u32> = ups.iter().map(|u| u.1.got() - 1).collect();
    assert_eq!(got.iter().sum::<u32>(), 12, "{got:?}");
    assert!(got.iter().all(|n| (2..=6).contains(n)), "分散：{got:?}");
    assert_eq!(cached(&r, &keys), 13);
    for u in r.upstreams.list_json().as_array().unwrap() {
        assert!(u["ok"].as_u64().unwrap() <= 1 && u["fail"] == json!(0), "只有使用者那一筆：{u}");
    }
    let w = warm_json(&r);
    assert_eq!(
        (&w["state"], &w["total"], &w["done"], &w["stored"], &w["failed"]),
        (&json!("done"), &json!(13), &json!(13), &json!(12), &json!(0)),
        "{w}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 一台完全不回：失敗的換另一台補查、很快只剩試探；預熱造成的失敗不會害它被暫停
#[tokio::test]
async fn warmup_retries_elsewhere_and_never_pauses() {
    let (dead, df) = fake(300).await;
    df.down.store(1, Ordering::SeqCst);
    let (good, gf) = fake(300).await;
    let (dir, c) = auto_cfg("retry", &[dead, good], json!({}));
    let r = kuroshio::app::build_resolver(&c).unwrap();
    let keys = names(12);
    new_way(&r, &keys, 50).await;
    assert_eq!(cached(&r, &keys), 12, "全部補查到");
    assert_eq!(gf.got(), 12);
    assert!((1..=4).contains(&df.got()), "不通的那台很快就不再問：{}", df.got());
    assert_eq!(paused(&r), 0);
    assert!(r.upstreams.list_json().as_array().unwrap().iter().all(|u| u["fail"] == json!(0)));
    let w = warm_json(&r);
    assert_eq!((&w["failed"], &w["retried"]), (&json!(0), &json!(df.got())), "{w}");
    if df.got() >= 2 {
        assert_eq!(w["slowed"][0]["id"], json!(format!("udp://{dead}")), "{w}");
        assert_eq!(w["slowed"][0]["why"], json!("timeout"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 上游全部不通：很快停手、只剩試探，名單留著；這一輪交棒之後自己停
#[tokio::test]
async fn warmup_backs_off_when_everything_is_down_and_stops_on_reload() {
    let mut ups = Vec::new();
    for _ in 0..2 {
        let u = fake(300).await;
        u.1.down.store(1, Ordering::SeqCst);
        ups.push(u);
    }
    let addrs: Vec<SocketAddr> = ups.iter().map(|u| u.0).collect();
    let (dir, c) = auto_cfg("down", &addrs, json!({}));
    let r = kuroshio::app::build_resolver(&c).unwrap();
    let keys = names(100);
    let t = tokio::spawn({
        let (r, keys) = (r.clone(), keys.clone());
        async move { new_way(&r, &keys, 50).await }
    });
    sleep_ms(3000).await;
    let sent: u32 = ups.iter().map(|u| u.1.got()).sum();
    assert!((2..=10).contains(&sent), "3 秒內只送出幾筆：{sent}（舊做法會送 200 筆以上）");
    assert_eq!(warm_json(&r)["state"], json!("running"));
    r.serving.retire();
    tokio::time::timeout(Duration::from_secs(3), t)
        .await
        .expect("交棒之後要停")
        .unwrap();
    let w = warm_json(&r);
    assert_eq!((&w["state"], &w["why"]), (&json!("stopped"), &json!("reload")), "{w}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 用自動上游（會被暫停的那一種）的設定：評測結果寫在 `upstreams.json`
fn auto_cfg(tag: &str, ups: &[SocketAddr], extra: Value) -> (std::path::PathBuf, Value) {
    let dir = std::env::temp_dir().join(format!("kuroshio-warm-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sel: Vec<Value> = ups.iter().map(|u| json!({ "id": format!("udp://{u}"), "type": "udp" })).collect();
    std::fs::write(
        dir.join("upstreams.json"),
        json!({ "generatedAt": "2026-01-01T00:00:00Z", "selected": sel }).to_string(),
    )
    .unwrap();
    let mut c = cfg(&[], json!({ "upstream": { "autoTypes": ["udp"], "autoMax": 6 } }));
    c["system"]["persistDir"] = json!(dir.to_string_lossy());
    c["system"]["runtimeDir"] = json!(dir.join("run").to_string_lossy());
    kuroshio_config::merge(&mut c, &extra);
    (dir, c)
}

fn paused(r: &kuroshio::resolver::Resolver) -> usize {
    r.upstreams
        .list_json()
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["paused"] == json!(true))
        .count()
}

fn cached(r: &kuroshio::resolver::Resolver, names: &[String]) -> usize {
    let c = r.cache.lock().unwrap();
    names
        .iter()
        .filter(|n| c.peek(n).is_some_and(|e| e.class == kuroshio_proto::logic::Class::Ok))
        .count()
}

/// 舊做法（3.6.x）：固定每秒 `rate` 個，不看成敗，每個都照一般查詢的方式問（同時問 `parallel` 台，0 = 全部）
async fn old_way(r: &Arc<kuroshio::resolver::Resolver>, keys: &[String], rate: u64) {
    let mut set = tokio::task::JoinSet::new();
    for k in keys {
        let name = k.split_once('|').unwrap().1.to_string();
        let r = r.clone();
        set.spawn(async move {
            ask(&r, &name).await;
        });
        sleep_ms(1000 / rate).await;
    }
    while set.join_next().await.is_some() {}
}

/// 新舊做法的比較（預設不跑）：`cargo test -p kuroshio --test prefetch -- --ignored --nocapture --test-threads=1 compare`
#[tokio::test]
#[ignore]
async fn compare_old_and_new_warmup() {
    // （說明, 各上游每秒最多回幾筆（0 = 不限）, 超過時回 REFUSED）
    let cases: [(&str, &[u32], bool); 6] = [
        ("4 台都是每秒 8 筆，超過丟包", &[8, 8, 8, 8], false),
        ("4 台都是每秒 8 筆，超過回 REFUSED", &[8, 8, 8, 8], true),
        ("1 台每秒 1 筆丟包，3 台不限", &[1, 0, 0, 0], false),
        ("2 台都是每秒 5 筆，超過丟包", &[5, 5], false),
        ("只有 1 台，每秒 8 筆，超過丟包", &[8], false),
        ("都不限速", &[0, 0, 0, 0], false),
    ];
    let keys: Vec<String> = names(200);
    let parallel: u32 = std::env::var("WARM_PARALLEL").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    println!("WARM parallel = {parallel}");
    for (label, limits, refuse) in cases {
        for new in [false, true] {
            let mut ups = Vec::new();
            for l in limits {
                let (a, f) = fake(300).await;
                f.limit.store(*l, Ordering::SeqCst);
                f.refuse.store(refuse as u32, Ordering::SeqCst);
                ups.push((a, f));
            }
            let addrs: Vec<SocketAddr> = ups.iter().map(|u| u.0).collect();
            let (dir, c) = auto_cfg(
                "cmp",
                &addrs,
                json!({ "resolver": { "timeoutMs": 1500, "collectWindowMs": 600, "fastPath": true, "parallel": parallel } }),
            );
            let r = kuroshio::app::build_resolver(&c).unwrap();
            let t0 = Instant::now();
            if new {
                new_way(&r, &keys, 20).await;
            } else {
                old_way(&r, &keys, 20).await;
            }
            let (got, over) = ups
                .iter()
                .fold((0, 0), |a, u| (a.0 + u.1.got(), a.1 + u.1.over.load(Ordering::SeqCst)));
            println!(
                "WARM {label}／{}：{:.1} 秒，送出 {got}，被限速 {over}（{:.0}%），快取到 {}/{}，被暫停的上游 {}",
                if new { "新" } else { "舊" },
                t0.elapsed().as_secs_f64(),
                f64::from(over) * 100.0 / f64::from(got.max(1)),
                cached(&r, &keys),
                keys.len(),
                paused(&r)
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

async fn new_way(r: &Arc<kuroshio::resolver::Resolver>, keys: &[String], rate: u32) {
    kuroshio::warmup::run(r.clone(), keys.to_vec(), rate, Duration::ZERO).await;
}
