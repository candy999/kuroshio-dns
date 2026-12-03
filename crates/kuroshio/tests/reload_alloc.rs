//! 重新載入設定之後還活著的配置不隨次數成長（3.6.1 D3：每次重新載入 RSS 還多約 0.35 MB）。
//!
//! 這個檔案有自己的配置器（記錄目前配置中的位元組數、筆數），所以獨立成一個測試執行檔。照正式的重新載入跑好幾輪
//! （自己的執行環境、啟動、查詢與網頁、`shutdown_reload`、關掉執行環境），每一輪結束後量一次：
//! 前幾輪有一次性的初始化（行程層級的表、交接的位置），之後每一輪結束時應該回到差不多同一個數字。
//!
//! 量測用：`KUROSHIO_RELOAD_ROUNDS=20 cargo test -p kuroshio --test reload_alloc -- --nocapture` 印出每一輪的數字
//! （每一輪的網域都不一樣、快取上限 300 筆：舊的一輪配置的快取項目在新的一輪被換掉）。

use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::{Duration, Instant};

/// 記錄目前配置中的位元組數與筆數
struct Live;
static BYTES: AtomicIsize = AtomicIsize::new(0);
static COUNT: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Live {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        BYTES.fetch_add(l.size() as isize, Ordering::Relaxed);
        COUNT.fetch_add(1, Ordering::Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        BYTES.fetch_sub(l.size() as isize, Ordering::Relaxed);
        COUNT.fetch_sub(1, Ordering::Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        BYTES.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static A: Live = Live;

/// 清單伺服器（一般的執行緒，跨好幾個執行環境）：每份清單 `n` 條規則
fn list_server(n: usize) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 2048];
            let len = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..len]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
            let mut body = String::from("! 測試清單\n");
            for i in 0..n {
                body.push_str(&format!("||{path}-{i}.example.com^\n"));
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{path}\"\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    addr
}

/// 假的上游：A 查詢回 198.51.100.10
fn upstream() -> std::net::SocketAddr {
    use kuroshio_proto::message::{Message, Record};
    let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = u.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, from)) = u.recv_from(&mut buf) {
            let Ok(m) = Message::parse(&buf[..len]) else { continue };
            let Some(q) = m.questions.first().cloned() else { continue };
            let mut r = Message::response_to(&m, 0);
            if q.qtype == 1 {
                r.answers.push(Record::a(&q.name, 300, "198.51.100.10".parse().unwrap()));
            }
            let _ = u.send_to(&r.encode(), from);
        }
    });
    addr
}

/// UDP 與 TCP 都空著的埠（固定的埠才會經過行程層級的 `listenbank`，同正式執行）
fn free_port() -> u16 {
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> u16 {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

struct Ports {
    plain: u16,
    dot: u16,
}

/// 過濾（3 份清單＋自訂規則）、CDN（種子）、公開頁與 DoH、DoT、管理 API、背景工作的預設排程都開著；
/// 每一輪改一個不相干的小設定（同 D3 的做法）
fn config(dir: &Path, lists: std::net::SocketAddr, up: std::net::SocketAddr, ports: &Ports, round: u32) -> Value {
    let ls: Vec<Value> = ["a", "b", "c"]
        .iter()
        .map(|n| json!({ "name": n, "url": format!("http://{lists}/{n}"), "category": "ads" }))
        .collect();
    let data = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data");
    kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": dir.join("state").to_string_lossy(), "dataDir": data.to_string_lossy(),
                    "runtimeDir": dir.join("run").to_string_lossy(), "memoryRestart": false },
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": true, "customRules": ["./custom-rules.txt"], "lists": ls, "blockedTtl": 30 + round },
        "community": { "enabled": false, "dir": dir.join("keys").to_string_lossy() },
        "listen": { "plain": { "binds": ["127.0.0.1"], "port": ports.plain },
                    "doh": { "enabled": true, "host": "127.0.0.1", "port": 0, "tls": false },
                    "dot": { "enabled": true, "host": "127.0.0.1", "port": ports.dot,
                             "cert": dir.join("cert.pem").to_string_lossy(), "key": dir.join("key.pem").to_string_lossy() } },
        "site": { "enabled": true, "hostname": "" },
        "upstream": { "pinned": [format!("udp://{up}")], "fallback": [], "autoTypes": [] },
        "resolver": { "lastResort": [], "rankIps": false, "cacheMax": 300 },
    }))
}

/// 照正式的重新載入跑一輪：等清單載入、一般 DNS 查 `queries` 個這一輪才有的網域、DoT、公開頁與管理 API，`shutdown_reload`
fn round(cfg: &Value, ports: &Ports, round: u32, queries: u16) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let s = kuroshio::app::start(cfg).await.unwrap();
        let fs = s.state.filter.clone().expect("過濾開著");
        let end = Instant::now() + Duration::from_secs(20);
        while fs.list_rules() < 600 {
            assert!(Instant::now() < end, "等不到過濾清單載入");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let doh = s.encrypted.doh.expect("DoH 有啟動");
        let admin = s.admin.expect("管理 API 有啟動");
        let plain = ports.plain;
        tokio::task::spawn_blocking(move || {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            udp.connect(("127.0.0.1", plain)).unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut b = [0u8; 512];
            for k in 0..queries {
                udp.send(&kuroshio_proto::build_query(k, &format!("r{round}-n{k}.example.net"), 1))
                    .unwrap();
                let _ = udp.recv(&mut b);
            }
            for p in ["/", "/api/public/info", "/api/public/stats?range=today"] {
                assert_eq!(http_get(doh, p), 200, "{p}");
            }
            for p in ["/api/status", "/api/cdn/status"] {
                assert_eq!(http_get(admin, p), 200, "{p}");
            }
        })
        .await
        .unwrap();
        let u = kuroshio::upstream::Upstream::parse(&format!("tls://127.0.0.1:{}", ports.dot)).unwrap();
        for k in 0..3u16 {
            let r = u
                .exchange(&kuroshio_proto::build_query(k, "dot.example.net", 1), Duration::from_secs(3))
                .await
                .unwrap();
            assert!(!r.is_empty());
        }
        s.shutdown_reload().await;
    });
    rt.shutdown_timeout(Duration::from_secs(3));
}

/// 這一輪的執行環境關掉之後，等背景的收尾（blocking 執行緒）做完、數字穩定下來
fn settled() -> (isize, isize) {
    let mut last = (BYTES.load(Ordering::Relaxed), COUNT.load(Ordering::Relaxed));
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(100));
        let now = (BYTES.load(Ordering::Relaxed), COUNT.load(Ordering::Relaxed));
        if now == last {
            break;
        }
        last = now;
    }
    last
}

/// 3.6.1 D3：重新載入很多次之後，還活著的配置不隨次數成長。x86_64 量到的是每一輪結束都回到同一個數字
/// （3.6.1 量測：20 輪、每輪 4,000 個新網域，第 4 輪之後每輪的差都在 ±3 KB 內）；給的容許量是每輪平均 16 KB，
/// 比 D3 回報的每次約 350 KB 小很多：真的有東西每一輪重複配置、沒放掉（舊一輪的工作、循環參照、
/// 一直加的全域登記表）就會超過
#[test]
fn live_allocations_do_not_grow_with_reloads() {
    let dir = std::env::temp_dir().join(format!("kuroshio-reload-alloc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    std::fs::write(dir.join("custom-rules.txt"), "||ads.example.com^\n").unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), ck.key_pair.serialize_pem()).unwrap();
    kuroshio::tls::add_root(rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec()));
    let (lists, up) = (list_server(300), upstream());
    let ports = Ports {
        plain: free_port(),
        dot: free_port(),
    };
    let rounds: u32 = std::env::var("KUROSHIO_RELOAD_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10)
        .max(6);
    // 前 3 輪是暖身（一次性的初始化），之後才開始比
    const WARM: u32 = 3;
    let mut seen: Vec<(isize, isize)> = Vec::new();
    for i in 0..rounds {
        round(&config(&dir, lists, up, &ports, i), &ports, i, 400);
        let (bytes, count) = settled();
        eprintln!("第 {i} 輪結束：活著的配置 {} KB、{count} 筆", bytes / 1024);
        seen.push((bytes, count));
    }
    let base = seen[WARM as usize - 1];
    let last = *seen.last().unwrap();
    let n = (rounds - WARM) as isize;
    let grew = last.0 - base.0;
    assert!(
        grew < n * 16 * 1024,
        "重新載入 {n} 次之後活著的配置多了 {} KB（每次約 {} KB）：{:?}",
        grew / 1024,
        grew / n / 1024,
        seen.iter().map(|x| x.0 / 1024).collect::<Vec<_>>()
    );
    assert!(
        last.1 - base.1 < n * 16,
        "重新載入 {n} 次之後活著的配置多了 {} 筆：{:?}",
        last.1 - base.1,
        seen.iter().map(|x| x.1).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
