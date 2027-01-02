//! 重新載入設定（3.5.1 測試版 D3：每次 SIGHUP RSS 長約 10 MB、不會降）：一輪結束、執行環境關掉之後，
//! 這一輪的結構（整體狀態、解析器、過濾服務、CDN 資料庫）都要放掉，不能被循環參照或背景工作抓著。
//!
//! 每一輪照正式執行的方式在自己的執行環境裡跑（`main.rs` 的 `generation`）：建立、啟動、`shutdown`、關掉執行環境。

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// 交接用的是行程層級的位置（快取、清單層、監聽）：這個檔案的測試一個一個跑
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// 清單伺服器（跨好幾個執行環境，所以用一般的執行緒）：每份清單 `n` 條規則，回傳（位址, 收到的請求數）
fn list_server(n: usize) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 2048];
            let len = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..len]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
            h.fetch_add(1, Ordering::SeqCst);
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
    (addr, hits)
}

fn lists(addr: std::net::SocketAddr, names: &[&str]) -> Value {
    Value::Array(
        names
            .iter()
            .map(|n| json!({ "name": n, "url": format!("http://{addr}/{n}"), "category": "ads" }))
            .collect(),
    )
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kuroshio-reload-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("state")).unwrap();
    d
}

/// 公開頁、CDN、過濾（自訂規則）都開著；只聽 127.0.0.1 的任意埠、不連外
fn config(dir: &Path, over: Value) -> Value {
    std::fs::write(dir.join("custom-rules.txt"), "||ads.example.com^\n").unwrap();
    let mut cfg = kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": dir.join("state").to_string_lossy(), "dataDir": root().join("data").to_string_lossy(),
                    "runtimeDir": dir.join("run").to_string_lossy(), "memoryRestart": false },
        "admin": { "port": 0, "auth": false },
        "filter": { "enabled": true, "customRules": ["./custom-rules.txt"], "lists": [] },
        "community": { "enabled": false, "dir": dir.join("keys").to_string_lossy() },
        "listen": { "plain": { "binds": ["127.0.0.1"], "port": 0 },
                    "doh": { "enabled": true, "host": "127.0.0.1", "port": 0, "tls": false } },
        "site": { "enabled": true, "hostname": "" },
        "upstream": { "pinned": ["udp://127.0.0.1:9"], "fallback": [], "autoTypes": [] },
        "resolver": { "lastResort": [], "rankIps": false },
        "jobs": { "dns-benchmark": { "enabled": false }, "cdn-pool": { "enabled": false }, "cdn-recheck": { "enabled": false }, "cdn-ranges": { "enabled": false },
                  "cdn-scan": { "enabled": false }, "tw-ip": { "enabled": false } },
    }));
    kuroshio_config::merge(&mut cfg, &over);
    cfg
}

/// 先放一份累積過的網域資料庫（3.8.0 起種子不帶網站紀錄，新安裝是空的）
fn put_domains(dir: &Path) {
    let at = 1_794_000_000_000u64;
    let list: Vec<Value> = (0..3000u64)
        .map(|i| {
            json!({ "name": format!("www.site{i}.example.com"), "provider": "cloudflare", "via": "cname",
                    "cname": format!("www.site{i}.example.com.cdn.cloudflare.net"), "firstSeen": at - i, "lastSeen": at + i,
                    "hits": i % 50 + 1, "ips4": [format!("198.51.100.{}", i % 254 + 1)], "ips6": [], "policy": "auto" })
        })
        .collect();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    std::fs::write(
        dir.join("state").join(kuroshio_cdn::db::FILE),
        serde_json::to_vec(&json!({ "domains": list })).unwrap(),
    )
    .unwrap();
}

/// 一輪留下的弱參照
struct Gen {
    state: Weak<kuroshio::app::AppState>,
    resolver: Weak<kuroshio::resolver::Resolver>,
    filter: Option<Weak<kuroshio::filtering::FilterService>>,
    cdn: Option<Weak<kuroshio_cdn::Cdn>>,
    access: Option<Weak<kuroshio::ipfilter::Access>>,
    /// 快照寫入器：還沒寫出去的 CDN 分片抓著 `Cdn`，它沒放掉、`Cdn` 就可能也放不掉（3.7.2）
    persister: Weak<std::sync::Mutex<kuroshio::persist::Persister>>,
}

impl Gen {
    fn of(s: &kuroshio::app::Started) -> Gen {
        Gen {
            state: Arc::downgrade(&s.state),
            resolver: Arc::downgrade(&s.resolver),
            filter: s.state.filter.as_ref().map(Arc::downgrade),
            cdn: s.resolver.cdn.read().unwrap().as_ref().map(Arc::downgrade),
            access: s.resolver.access.get().map(Arc::downgrade),
            persister: Arc::downgrade(&s.persister),
        }
    }

    /// 還被誰抓著（空的 = 全部放掉了）
    fn alive(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.state.upgrade().is_some() {
            v.push("AppState");
        }
        if self.resolver.upgrade().is_some() {
            v.push("Resolver");
        }
        if self.filter.as_ref().is_some_and(|w| w.upgrade().is_some()) {
            v.push("FilterService");
        }
        if self.cdn.as_ref().is_some_and(|w| w.upgrade().is_some()) {
            v.push("Cdn");
        }
        if self.access.as_ref().is_some_and(|w| w.upgrade().is_some()) {
            v.push("Access");
        }
        if self.persister.upgrade().is_some() {
            v.push("Persister");
        }
        v
    }
}

/// 照正式執行的方式跑一輪：自己的執行環境、啟動、（重新載入的）`shutdown`、關掉執行環境
fn generation(cfg: &Value) -> Gen {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let g = rt.block_on(async {
        let s = kuroshio::app::start(cfg).await.unwrap();
        // 讓背景工作（過濾清單載入、CDN、維護）都跑起來
        tokio::time::sleep(Duration::from_millis(500)).await;
        let g = Gen::of(&s);
        assert!(s.resolver.site.get().is_some(), "公開頁開著（循環參照要有機會出現）");
        s.shutdown();
        g
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    g
}

/// 等到全部放掉（blocking 執行緒收尾要一點時間），回傳還抓著的。
/// 平常馬上放掉；最多等 60 秒：CI 的 Windows 機器偶爾停十幾秒（3.6.9 的 CI 遇過一次剩 CDN 還沒放），
/// 要分得出「慢」跟「真的互相抓著、永遠不放」，檢查的是後者
fn settle(g: &Gen) -> Vec<&'static str> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let v = g.alive();
        if v.is_empty() || Instant::now() > end {
            return v;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 一輪結束之後整體狀態、解析器、過濾服務、CDN 資料庫、存取控制都放掉了。以前公開頁抓著整體狀態
/// （`AppState` → `Resolver` → `Site` → `AppState`），每次重新載入整輪都留在記憶體裡；
/// 存取控制與台灣 IP 清單的工作互相抓著（`Access` → `update_status` → `TwIpJob` → `Access`）
#[test]
fn ended_generation_is_dropped() {
    let _g = serial();
    let dir = tmp("drop");
    let cfg = config(&dir, json!({}));
    let first = generation(&cfg);
    assert!(
        first.filter.is_some() && first.cdn.is_some() && first.access.is_some(),
        "過濾、CDN、存取控制都有啟動"
    );
    assert_eq!(settle(&first), Vec::<&str>::new(), "第一輪結束後還被抓著");
    // 第二輪（重新載入）：上一輪交出的快取、工作、上游狀態接手之後，第二輪結束一樣全部放掉
    let second = generation(&cfg);
    assert_eq!(settle(&second), Vec::<&str>::new(), "第二輪結束後還被抓著");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.7.2：結束時快照來不及寫完（CI 的 Windows 第一輪要寫兩百多個檔），沒寫的 CDN 分片還登記在快照寫入器裡、
/// 抓著 `Cdn`。以前行程層級的串接同步抓著上一輪的寫入器，要到下一輪啟動才換掉，整份 CDN 資料庫跟著留住
#[test]
fn unwritten_snapshots_do_not_keep_generation() {
    let _g = serial();
    let dir = tmp("unwritten");
    put_domains(&dir);
    let cfg = config(&dir, json!({}));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let g = rt.block_on(async {
        let s = kuroshio::app::start(&cfg).await.unwrap();
        let g = Gen::of(&s);
        s.shutdown_within(Duration::ZERO);
        assert!(
            s.persister.lock().unwrap().is_pending(&kuroshio_cdn::db::shard_file(256, 0)),
            "要有沒寫完的 CDN 分片，這個測試才有意義"
        );
        g
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    assert_eq!(settle(&g), Vec::<&str>::new(), "沒寫完的快照不能留住這一輪");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 跑一輪，過濾清單載入（規則數 ≥ `rules`）之後交給 `f`，再照重新載入的方式結束
fn generation_with<T>(cfg: &Value, rules: u64, f: impl FnOnce(&kuroshio::app::Started) -> T) -> T {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let s = kuroshio::app::start(cfg).await.unwrap();
        let fs = s.state.filter.clone().expect("過濾開著");
        let end = Instant::now() + Duration::from_secs(20);
        while fs.list_rules() < rules {
            assert!(Instant::now() < end, "等不到過濾清單載入");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // 開機排程（2 秒後才開始）跑過一次：接手的那一輪這時候不能重建、也不能去問清單伺服器
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let out = f(&s);
        s.shutdown();
        out
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    out
}

/// 3.5.1 測試版 D3：只改一個小設定（`filter.blockedTtl`）重新載入，過濾清單層沿用上一輪的同一份
/// （不重新讀副本、不重新解析、不去問清單伺服器）；清單改了才重建，交出的那一份也跟著放掉
#[test]
fn reload_keeps_list_layer_when_lists_unchanged() {
    let _g = serial();
    let dir = tmp("lists");
    let (addr, hits) = list_server(2000);
    let base = json!({ "filter": { "lists": lists(addr, &["a", "b"]), "blockedTtl": 60 }, "cdn": { "enabled": false } });
    let cfg1 = config(&dir, base.clone());
    let (layer, n1) = generation_with(&cfg1, 4000, |s| {
        let f = s.state.filter.as_ref().unwrap();
        (Arc::downgrade(&f.lists_layer()), f.rebuild_count())
    });
    assert!(n1 >= 1, "第一輪建過清單層");
    assert!(kuroshio::filtering::lists_handoff_pending(), "清單層交給下一輪");
    let asked = hits.load(Ordering::SeqCst);
    assert_eq!(asked, 2, "第一輪下載兩份清單");

    // 只改被擋的 TTL：同一份清單層、沒有重建、沒有再問清單伺服器
    let mut over = base.clone();
    over["filter"]["blockedTtl"] = json!(30);
    let cfg2 = config(&dir, over);
    let (same, n2) = generation_with(&cfg2, 4000, |s| {
        let f = s.state.filter.as_ref().unwrap();
        let l = f.lists_layer();
        (layer.upgrade().is_some_and(|old| Arc::ptr_eq(&old, &l)), f.rebuild_count())
    });
    assert!(same, "只改 blockedTtl：沿用上一輪的同一份清單層");
    assert_eq!(n2, 0, "接手的那一輪沒有重建");
    assert_eq!(hits.load(Ordering::SeqCst), asked, "沒有再去問清單伺服器");

    // 清單改了（少一份）：重建；上一輪交出的那一份放掉
    let mut over = base.clone();
    over["filter"]["lists"] = lists(addr, &["a"]);
    let cfg3 = config(&dir, over);
    let n3 = generation_with(&cfg3, 2000, |s| s.state.filter.as_ref().unwrap().rebuild_count());
    assert!(n3 >= 1, "清單改了：重建");
    // 第三輪結束時又交出它自己的清單層；第一份（第一、二輪用的）已經沒人抓著
    let end = Instant::now() + Duration::from_secs(10);
    while layer.upgrade().is_some() {
        assert!(Instant::now() < end, "清單改了，舊的清單層還被抓著");
        std::thread::sleep(Duration::from_millis(50));
    }

    // 下一輪沒開過濾：交出的清單層丟掉
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let s = kuroshio::app::start(&config(
            &dir,
            json!({ "filter": { "enabled": false }, "cdn": { "enabled": false } }),
        ))
        .await
        .unwrap();
        assert!(!kuroshio::filtering::lists_handoff_pending(), "沒開過濾：交出的清單層丟掉");
        s.shutdown();
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.6.3（3.6.2 D3）：新設定啟動失敗（一般 DNS 的埠被別的程式佔著）時，改回上一份設定的那一輪照樣沿用上一輪建好的
/// 清單層（同一份、不重建、不再問清單伺服器）。以前失敗的那一輪已經拿走交出的清單層，改回來的那一輪只好用磁碟上的副本重建，
/// 副本比記憶體裡的舊時（更新之後副本存不下），正在用的清單就退回更新前的內容
#[test]
fn failed_reload_leaves_list_layer_for_previous_config() {
    let _g = serial();
    let dir = tmp("failed");
    let (addr, hits) = list_server(2000);
    let base = json!({ "filter": { "lists": lists(addr, &["a", "b"]) }, "cdn": { "enabled": false } });
    let cfg1 = config(&dir, base.clone());
    let layer = generation_with(&cfg1, 4000, |s| Arc::downgrade(&s.state.filter.as_ref().unwrap().lists_layer()));
    assert!(kuroshio::filtering::lists_handoff_pending(), "清單層交給下一輪");
    let asked = hits.load(Ordering::SeqCst);

    // 新設定：一般 DNS 改到別的程式佔著的埠（UDP、TCP 都佔）
    let busy_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = busy_udp.local_addr().unwrap().port();
    let _busy_tcp = std::net::TcpListener::bind(("127.0.0.1", busy)).ok();
    // 3.7.2：連過濾也關掉、連快照目錄也換掉的新設定，失敗之後一樣要還原得回來
    for extra in [
        json!({}),
        json!({ "filter": { "enabled": false } }),
        json!({ "system": { "persistDir": dir.join("other").to_string_lossy() } }),
    ] {
        let mut over = base.clone();
        kuroshio_config::merge(&mut over, &extra);
        over["listen"]["plain"] = json!({ "binds": ["127.0.0.1"], "port": busy });
        let rt = runtime();
        let err = rt
            .block_on(kuroshio::app::start(&config(&dir, over)))
            .err()
            .expect("埠被佔著：啟動失敗");
        rt.shutdown_timeout(Duration::from_secs(3));
        assert!(err.to_string().contains("沒有任何監聽位址"), "{err:#}");
        assert!(
            kuroshio::filtering::lists_handoff_pending(),
            "失敗的那一輪沒有拿走交出的清單層（{extra}）"
        );
    }

    // 改回上一份設定：同一份清單層、沒有重建、沒有再問清單伺服器
    let (same, rebuilds) = generation_with(&cfg1, 4000, |s| {
        let f = s.state.filter.as_ref().unwrap();
        (
            layer.upgrade().is_some_and(|old| Arc::ptr_eq(&old, &f.lists_layer())),
            f.rebuild_count(),
        )
    });
    assert!(same, "改回上一份設定：沿用上一輪的同一份清單層");
    assert_eq!(rebuilds, 0, "沒有重建");
    assert_eq!(hits.load(Ordering::SeqCst), asked, "沒有再去問清單伺服器");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.7.2：上一次重新載入留下來、沒人接手的東西，下一次重新載入開始時清掉（例如快照目錄換過，背景工作一直沒人接）；
/// 啟動成功之後，自動上游與清單的交接區是空的
#[test]
fn stale_handoffs_are_cleared_by_next_reload() {
    use kuroshio::handoff;
    let _g = serial();
    let dir = tmp("stale");
    let other = dir.join("elsewhere");
    let job = kuroshio_jobs::scheduler::JobHandoff {
        queued: vec![("tw-ip".into(), "測試".into(), false)],
        running: None,
    };
    handoff::with(|x| x.jobs.give(&other, job));
    handoff::with(|x| x.ups.give(&other, Default::default()));
    let cfg = config(&dir, json!({ "cdn": { "enabled": false } }));
    generation_with(&cfg, 0, |_| {
        handoff::with(|x| {
            assert!(x.jobs.is_some(), "快照目錄不同：不接手");
            assert!(!x.ups.is_some(), "一般 DNS 綁好之後就清掉");
        })
    });
    assert!(!kuroshio::app::job_handoff_pending(), "下一次重新載入開始時清掉");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.6.3 D3：新設定啟動失敗（一般 DNS 的埠被佔用）之後，改回上一份設定的那一輪照樣接手上一輪的 DNS 快取。
/// 以前失敗的那一輪在綁監聽之前就把快取拿走、失敗之後不還（43,787 筆只剩 101 筆）；
/// 新設定連上游、解析的設定也改了（不接手）時，交出的快取也要留給下一輪
#[test]
fn failed_reload_gives_dns_cache_back() {
    let _g = serial();
    let dir = tmp("cacheback");
    let (up, asked) = counting_upstream(Duration::ZERO);
    let port = free_dns_port();
    let cfg = plain_config(&dir, port, up, json!({}));
    let busy_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = busy_udp.local_addr().unwrap().port();
    let _busy_tcp = std::net::TcpListener::bind(("127.0.0.1", busy)).ok();
    // 一輪：查 a.example.com（第二次以後應該從快取回答），然後交出快取（重新載入）
    let round = |cfg: &Value| {
        let rt = runtime();
        let out = rt.block_on(async {
            let s = kuroshio::app::start(cfg).await.unwrap();
            let adopted = s.resolver.cache_adopted.load(Ordering::SeqCst);
            let r = tokio::task::spawn_blocking(move || {
                let c = udp_client(port, Duration::from_secs(3));
                c.send(&kuroshio_proto::build_query(7, "a.example.com", 1)).unwrap();
                recv_answer(&c)
            })
            .await
            .unwrap();
            s.shutdown_reload().await;
            (adopted, r)
        });
        rt.shutdown_timeout(Duration::from_secs(3));
        out
    };
    let failing = |over: Value| {
        let mut c = cfg.clone();
        c["listen"]["plain"]["port"] = json!(busy);
        kuroshio_config::merge(&mut c, &over);
        let rt = runtime();
        let err = rt.block_on(kuroshio::app::start(&c)).err().expect("埠被佔著：啟動失敗");
        rt.shutdown_timeout(Duration::from_secs(3));
        assert!(err.to_string().contains("沒有任何監聽位址"), "{err:#}");
    };
    assert_eq!(round(&cfg), (false, Some((7, 0, vec![answer_ip()]))));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // 只改了埠：失敗的那一輪接手了快取，失敗之後交回去
    failing(json!({}));
    // 連解析的設定也改了：不接手，留給下一輪
    failing(json!({ "resolver": { "timeoutMs": 1400 } }));
    failing(json!({ "system": { "persistDir": dir.join("other").to_string_lossy() } }));
    // 改回上一份設定：接手同一份快取，a.example.com 不用再問上游
    assert_eq!(
        round(&cfg),
        (true, Some((7, 0, vec![answer_ip()]))),
        "改回上一份設定的那一輪接手快取"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1, "快取還在：沒有再問上游");
    drop(busy_udp);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.5.1 D3：存不了本機副本（儲存空間不夠）的清單留在記憶體。改了清單設定（停用一份）重新載入時，
/// 還在設定裡、沒有副本的清單內容交給下一輪：新的一輪第一次建好時就是完整的規則，不再問清單伺服器
/// （以前清單有變就丟掉，約 20 秒後重新下載才換上，這段時間那份清單的規則不生效）；停用的那份不交
#[test]
fn reload_with_changed_lists_keeps_lists_without_copy() {
    use kuroshio::resolver::FilterCheck;
    let _g = serial();
    let dir = tmp("held");
    let (addr, hits) = list_server(1000);
    // 保留量 90%：清單副本一律存不下（只能留在記憶體）
    let base = json!({ "filter": { "lists": lists(addr, &["a", "b", "c"]) }, "cdn": { "enabled": false },
                       "system": { "storageReservePercent": 90 } });
    let held1 = generation_with(&config(&dir, base.clone()), 3000, |s| {
        s.state.filter.as_ref().unwrap().held_stats().0
    });
    assert_eq!(held1, 3, "三份都存不了副本，留在記憶體");
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // 停用 c 之後重新載入
    let mut over = base.clone();
    over["filter"]["lists"][2]["enabled"] = json!(false);
    let (rebuilds, rules, held, blocked) = generation_with(&config(&dir, over), 2000, |s| {
        let f = s.state.filter.as_ref().unwrap();
        (
            f.rebuild_count(),
            f.list_rules(),
            f.held_stats().0,
            f.check("b-999.example.com", 1).is_some_and(|v| v.block),
        )
    });
    assert_eq!((rebuilds, rules), (1, 2000), "只建一次，第一次建好就有 a、b 的全部規則");
    assert!(blocked);
    assert_eq!(held, 2, "停用的那份不交");
    assert_eq!(hits.load(Ordering::SeqCst), 3, "沒有再問清單伺服器");

    // 再改回來：c 沒有交下來，照開機排程（10～15 秒後）下載；a、b 照樣沿用
    let (rules, held) = generation_with(&config(&dir, base), 2000, |s| {
        let f = s.state.filter.as_ref().unwrap();
        (f.list_rules(), f.held_stats().0)
    });
    assert_eq!((rules, held), (2000, 2), "c 還沒下載");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 接手的清單照上一輪最後一次檢查的時間排下一次更新：用副本與記憶體裡的內容建好、1 分鐘後（照舊）
/// 再等到更新間隔，不是一分鐘後就把每份清單都問一次
#[test]
fn lists_without_copy_keep_check_schedule_after_reload() {
    use kuroshio::resolver::FilterCheck;
    let _g = serial();
    let dir = tmp("held-sched");
    let (addr, hits) = list_server(300);
    let state = dir.join("state");
    let small = || {
        let mut p = kuroshio::persist::Persister::new(
            &state,
            kuroshio::persist::Policy::new(kuroshio::sysinfo::StorageClass::Disk, 0, 4096),
        );
        p.set_free_probe(|_| Some(1 << 20));
        Arc::new(std::sync::Mutex::new(p))
    };
    let cfg = |names: &[&str]| kuroshio_config::with_overrides(&json!({ "filter": { "customRules": [], "lists": lists(addr, names) } }));
    runtime().block_on(async {
        let f1 = kuroshio::filtering::FilterService::from_cfg(&cfg(&["a", "b"]), &dir).unwrap();
        f1.set_copies(small());
        assert!(f1.update_lists(false).await.unwrap());
        assert_eq!(f1.held_stats().0, 2);
        f1.hand_over_lists(&state);
        drop(f1);
        let f2 = kuroshio::filtering::FilterService::from_cfg(&cfg(&["a"]), &dir).unwrap();
        f2.set_copies(small());
        assert!(!f2.adopt_lists(&state), "清單有變：清單層不接手");
        assert_eq!(f2.held_stats().0, 1, "只接手還在設定裡的");
        let sleeps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let rec = sleeps.clone();
        let hooks = kuroshio::filtering::BootHooks {
            sleep: Box::new(move |d| {
                rec.lock().unwrap().push(d);
                Box::pin(async {})
            }),
            synced: Box::new(|| true),
            pressure: Box::new(|| kuroshio::sysinfo::Pressure::Normal),
            jitter_ms: 0,
        };
        assert_eq!(f2.boot(&hooks).await, 0);
        assert_eq!(f2.rebuild_count(), 1);
        assert!(f2.check("a-299.example.com", 1).unwrap().block);
        let s = sleeps.lock().unwrap().clone();
        assert_eq!(s.len(), 2, "{s:?}");
        assert_eq!(s[0], kuroshio::filtering::ALL_COPIES_WAIT);
        assert!(s[1] > Duration::from_secs(24 * 3600 - 120), "等到更新間隔：{s:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "沒有再問清單伺服器");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- 重新載入的交接那一刻（3.5.1）----------------

/// 假的上游（一般執行緒，跨好幾個執行環境）：A 查詢回 198.51.100.10（TTL 300），每筆延遲 `delay`；回傳（位址, 收到幾筆）
fn counting_upstream(delay: Duration) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    use kuroshio_proto::message::{Message, Record};
    let u = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
    let addr = u.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let n = asked.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, from)) = u.recv_from(&mut buf) {
            let Ok(m) = Message::parse(&buf[..len]) else { continue };
            let Some(q) = m.questions.first().cloned() else { continue };
            n.fetch_add(1, Ordering::SeqCst);
            let mut r = Message::response_to(&m, 0);
            if q.qtype == 1 {
                r.answers.push(Record::a(&q.name, 300, answer_ip()));
            }
            let u = u.clone();
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                let _ = u.send_to(&r.encode(), from);
            });
        }
    });
    (addr, asked)
}

fn answer_ip() -> std::net::Ipv4Addr {
    "198.51.100.10".parse().unwrap()
}

/// UDP 與 TCP 都空著的埠（一般 DNS 的監聽要固定的埠才會經過 `listenbank`）
fn free_dns_port() -> u16 {
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// 收一筆回應：（id, rcode, A 記錄）
fn recv_answer(sock: &std::net::UdpSocket) -> Option<(u16, u16, Vec<std::net::Ipv4Addr>)> {
    use kuroshio_proto::message::{Message, RData};
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).ok()?;
    let m = Message::parse(&buf[..n]).ok()?;
    let ips = m
        .answers
        .iter()
        .filter_map(|r| match r.data {
            RData::A(a) => Some(a),
            _ => None,
        })
        .collect();
    Some((m.id, m.rcode, ips))
}

fn udp_client(port: u16, wait: Duration) -> std::net::UdpSocket {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(wait)).unwrap();
    s
}

/// 只開一般 DNS（固定的埠）、上游只有假的上游
fn plain_config(dir: &Path, port: u16, up: std::net::SocketAddr, over: Value) -> Value {
    let mut v = config(
        dir,
        json!({
            "upstream": { "pinned": [format!("udp://{up}")] },
            "listen": { "plain": { "binds": ["127.0.0.1"], "port": port }, "doh": { "enabled": false } },
            "site": { "enabled": false },
            "cdn": { "enabled": false },
        }),
    );
    kuroshio_config::merge(&mut v, &over);
    v
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// 每 10 ms 送一筆 `name` 的查詢（id 從 1000 起），直到 `stop`
fn flood(s: std::net::UdpSocket, name: &'static str, stop: Arc<AtomicBool>, sent: Arc<AtomicUsize>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut id = 1000u16;
        while !stop.load(Ordering::SeqCst) {
            s.send(&kuroshio_proto::build_query(id, name, 1)).unwrap();
            sent.fetch_add(1, Ordering::SeqCst);
            id += 1;
            std::thread::sleep(Duration::from_millis(10));
        }
    })
}

/// 重新載入的交接那一刻（3.5.1）：舊的一輪交出快取之前先停止收查詢、等處理中的做完。
/// - 交接期間一直送的查詢（快取命中的名稱）每一筆都剛好得到一次正確的答案：舊的一輪回答，或留在核心的
///   接收緩衝區給新的一輪回答；沒有 SERVFAIL、沒有空答案、沒有被丟掉的。
/// - 交接時正在問上游的查詢照常回完，問到的答案跟著快取交出去（新的一輪不用再問）。
/// - 快取交出去之後舊的一輪不再讀監聽 socket（以前會讀走、快取沒命中又去問上游，
///   碰上執行環境關閉時回 SERVFAIL，或跟著執行環境一起丟掉）
#[test]
fn reload_stops_reading_before_handing_over_cache() {
    let _g = serial();
    let dir = tmp("quiesce");
    let (up, asked) = counting_upstream(Duration::from_millis(300));
    let port = free_dns_port();
    let cfg = plain_config(&dir, port, up, json!({}));

    // 交接期間一直送的查詢：另一條執行緒收回應，送完之後連續 2 秒收不到才結束
    let client = udp_client(port, Duration::from_millis(200));
    let (stop, sent) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let reader = {
        let (s, stop) = (client.try_clone().unwrap(), stop.clone());
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut idle = 0;
            while idle < 10 {
                match recv_answer(&s) {
                    Some(r) => got.push(r),
                    None if stop.load(Ordering::SeqCst) => idle += 1,
                    None => {}
                }
            }
            got
        })
    };

    let rt = runtime();
    let (b, late) = rt.block_on(async {
        let s = kuroshio::app::start(&cfg).await.unwrap();
        // 第一輪：a.example.com 進快取
        let c = udp_client(port, Duration::from_secs(3));
        c.send(&kuroshio_proto::build_query(1, "a.example.com", 1)).unwrap();
        let a = tokio::task::spawn_blocking(move || recv_answer(&c)).await.unwrap();
        assert_eq!(a, Some((1, 0, vec![answer_ip()])));
        let tx = flood(client.try_clone().unwrap(), "a.example.com", stop.clone(), sent.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        // 交接時正在問上游的查詢（上游 300 ms 才回）
        let cb = udp_client(port, Duration::from_millis(1));
        cb.send(&kuroshio_proto::build_query(2, "b.example.com", 1)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.shutdown_reload().await;
        assert!(s.resolver.serving.retired(), "快取交出去了");
        assert_eq!(s.resolver.serving.pending(), 0, "處理中的查詢都做完才交出快取");
        // 交接時正在問上游的那一筆：交出快取之前舊的一輪就回了
        let b = recv_answer(&cb);
        // 快取交出去之後送的查詢：舊的一輪（執行環境還在）不讀，留給新的一輪
        let late = udp_client(port, Duration::from_millis(300));
        late.send(&kuroshio_proto::build_query(3, "a.example.com", 1)).unwrap();
        let (late, r) = tokio::task::spawn_blocking(move || {
            let r = recv_answer(&late);
            (late, r)
        })
        .await
        .unwrap();
        assert_eq!(r, None, "快取交出去之後舊的一輪不再讀監聽 socket");
        drop(tx);
        (b, late)
    });
    assert_eq!(b, Some((2, 0, vec![answer_ip()])), "交接時正在問上游的查詢照常回完");
    rt.shutdown_timeout(Duration::from_secs(3));

    // 第二輪（新的一輪）：接手快取（a、b 都在），留在接收緩衝區的查詢由它回答
    let rt = runtime();
    rt.block_on(async {
        let s = kuroshio::app::start(&cfg).await.unwrap();
        assert!(s.resolver.cache_adopted.load(Ordering::SeqCst), "接手上一輪的快取");
        late.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let r = tokio::task::spawn_blocking(move || recv_answer(&late)).await.unwrap();
        assert_eq!(r, Some((3, 0, vec![answer_ip()])), "空窗期間送的查詢由新的一輪回答");
        // b 跟著快取交過來：不用再問上游
        let c = udp_client(port, Duration::from_secs(3));
        c.send(&kuroshio_proto::build_query(4, "b.example.com", 1)).unwrap();
        let r = tokio::task::spawn_blocking(move || recv_answer(&c)).await.unwrap();
        assert_eq!(r, Some((4, 0, vec![answer_ip()])));
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.shutdown_reload().await;
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    let got = reader.join().unwrap();
    let sent = sent.load(Ordering::SeqCst);
    assert!(sent > 10, "交接期間送了 {sent} 筆");
    let bad: Vec<_> = got.iter().filter(|(_, rcode, ips)| *rcode != 0 || *ips != [answer_ip()]).collect();
    assert!(bad.is_empty(), "答案不對（id, rcode, A）：{bad:?}");
    let mut ids: Vec<u16> = got.iter().map(|r| r.0).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!((ids.len(), got.len()), (sent, sent), "每一筆都剛好回一次");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "上游只被問過 a、b 各一次（交接時沒有因為快取不在而去問）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 重新載入且接手了上一輪的 DNS 快取（3.5.1）：不重跑開機預熱、不送任何查詢；開機與快取沒接手
/// （上游、解析的設定改了）時照舊預熱。以前每次重新載入都把整份常用網域名單再問一次上游
#[test]
fn reload_with_adopted_cache_skips_warmup() {
    let _g = serial();
    let dir = tmp("warm");
    std::fs::write(
        dir.join("state").join("hot-names.json"),
        r#"["1|w1.example.com","1|w2.example.com","28|w1.example.com"]"#,
    )
    .unwrap();
    let (up, asked) = counting_upstream(Duration::ZERO);
    let cfg = plain_config(
        &dir,
        0,
        up,
        // 串接開著時要先等第一次路徑檢查（3.7.0），這裡不測
        json!({ "resolver": { "warmRate": 20 }, "upstream": { "chain": false } }),
    );
    let warm = std::cell::RefCell::new(Value::Null);
    let state = || warm.borrow()["state"].clone();
    let round = |cfg: &Value| {
        let rt = runtime();
        let adopted = rt.block_on(async {
            let s = kuroshio::app::start(cfg).await.unwrap();
            // 預熱 3 秒後開始，每秒 2 個起（3.7.0），3 個約 1 秒
            tokio::time::sleep(Duration::from_millis(5000)).await;
            let adopted = s.resolver.cache_adopted.load(Ordering::SeqCst);
            *warm.borrow_mut() = s.resolver.warm.json(json!([]));
            s.shutdown_reload().await;
            adopted
        });
        rt.shutdown_timeout(Duration::from_secs(3));
        (adopted, asked.load(Ordering::SeqCst))
    };
    // 開機：照舊預熱名單裡的 3 個
    assert_eq!(round(&cfg), (false, 3), "開機照舊預熱");
    assert_eq!(state(), "done");
    // 名單裡多一個快取裡沒有的（實際上是過期、被清掉或 CNAME 被丟掉的）：以前接手快取之後還是會去問
    std::fs::write(
        dir.join("state").join("hot-names.json"),
        r#"["1|w1.example.com","1|w2.example.com","28|w1.example.com","1|w3.example.com"]"#,
    )
    .unwrap();
    // 重新載入、接手快取：不預熱
    assert_eq!(round(&cfg), (true, 3), "接手快取的那一輪不預熱、不送查詢");
    assert_eq!(state(), "skipped");
    // 解析的設定改了（快取重新開始）：照舊預熱
    let mut changed = cfg.clone();
    changed["resolver"]["timeoutMs"] = json!(1400);
    // 名單是上一輪寫出的（3.5.1 起跟上一份合併）。`28|w1` 在假的上游是沒有 AAAA：預熱問過才會從名單拿掉，
    // 上面手動寫回去之後還沒預熱過，所以還在（4 個）
    // 3.7.0：5 分鐘內重新啟動過，先等 15 秒穩定才開始，不是馬上把名單再問一次
    assert_eq!(round(&changed), (false, 3), "快取沒接手：有排預熱，但先等");
    assert_eq!(
        (state(), warm.borrow()["total"].clone()),
        (json!("waiting"), json!(4)),
        "{}",
        warm.borrow()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.7.0：改了自訂網域對應重新載入，馬上照新的回；DNS 快取照樣接手、不重跑開機預熱
#[test]
fn reload_applies_rewrites_and_keeps_cache() {
    use kuroshio_proto::message::{Message, RData};
    let _g = serial();
    let dir = tmp("rewrites");
    std::fs::write(dir.join("state").join("hot-names.json"), r#"["1|w1.example.com"]"#).unwrap();
    let (up, asked) = counting_upstream(Duration::ZERO);
    let round = |rewrites: Value| {
        let cfg = plain_config(&dir, 0, up, json!({ "rewrites": rewrites, "resolver": { "warmRate": 20 } }));
        let rt = runtime();
        let out = rt.block_on(async {
            let s = kuroshio::app::start(&cfg).await.unwrap();
            let ctx = kuroshio::resolver::Ctx {
                proto: "udp",
                client: "192.168.1.50".parse().unwrap(),
            };
            let mut got = Vec::new();
            for name in ["nas.example.com", "www.example.com"] {
                let b = s.resolver.handle(&kuroshio_proto::build_query(1, name, 1), &ctx).await.unwrap();
                match Message::parse(&b).unwrap().answers[0].data {
                    RData::A(a) => got.push(a.to_string()),
                    _ => panic!("{name}"),
                }
            }
            // 預熱 3 秒後開始
            tokio::time::sleep(Duration::from_millis(3600)).await;
            let adopted = s.resolver.cache_adopted.load(Ordering::SeqCst);
            s.shutdown_reload().await;
            (adopted, got)
        });
        rt.shutdown_timeout(Duration::from_secs(3));
        out
    };
    let real = answer_ip().to_string();
    assert_eq!(round(json!([])), (false, vec![real.clone(), real.clone()]));
    let n = asked.load(Ordering::SeqCst);
    let nas = json!([{ "domain": "nas.example.com", "answer": "192.168.1.2" }]);
    assert_eq!(
        round(nas),
        (true, vec!["192.168.1.2".to_string(), real.clone()]),
        "快取裡有舊答案也照新的對應回"
    );
    // 停用之後恢復成平常的答案（還在快取裡）
    let off = json!([{ "domain": "nas.example.com", "answer": "192.168.1.2", "enabled": false }]);
    assert_eq!(round(off), (true, vec![real.clone(), real]));
    assert_eq!(asked.load(Ordering::SeqCst), n, "兩次重新載入都沒有問上游、沒有預熱");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- 重新載入的 RSS（3.5.1 測試版 D3 第二次回報）----------------

/// 一般 DNS 的 TCP 查詢（2 bytes 長度 + 訊息），回傳回應
fn tcp_query(s: &mut std::net::TcpStream, id: u16, name: &str) -> Vec<u8> {
    let q = kuroshio_proto::build_query(id, name, 1);
    s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
    s.write_all(&q).unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).unwrap();
    let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut r).unwrap();
    r
}

/// 純 HTTP/1.1 GET（公開頁、DoH 都在 DoH 的埠上），回傳狀態碼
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

/// base64url（不補 `=`），DoH GET 用
fn b64url(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..=c.len() {
            s.push(T[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    s
}

/// 一輪留下的弱參照，加上監聽與記憶體控制
struct GenMore {
    gen: Gen,
    server: Weak<kuroshio::server::Server>,
    memgov: Option<Weak<kuroshio::memgov::Governor>>,
}

impl GenMore {
    fn alive(&self) -> Vec<&'static str> {
        let mut v = self.gen.alive();
        if self.server.upgrade().is_some() {
            v.push("Server");
        }
        if self.memgov.as_ref().is_some_and(|w| w.upgrade().is_some()) {
            v.push("Governor");
        }
        v
    }
}

/// 照 D3 的情況跑一輪、照正式的重新載入結束（[`kuroshio::app::Started::shutdown_reload`]，`main.rs` 的 `generation`）：
/// 一般 DNS 的 UDP、TCP，DoT、DoH 的查詢，公開頁與它的統計（儀表板統計），預熱名單寫出（`hot_prev`）。
/// 結束的時候用戶端還開著：一條查過的 TCP、剛連上還沒送查詢的 TCP 與 DoH（`Serving::accept` 的登記）、一條查過的 DoT
/// （連線池）——這些連線的工作要跟著執行環境一起放掉，不能抓著這一輪。回傳弱參照與還開著的用戶端（呼叫端檢查完才關）
fn generation_with_traffic(cfg: &Value, port: u16) -> (GenMore, Vec<std::net::TcpStream>) {
    let rt = runtime();
    let out = rt.block_on(async {
        let s = kuroshio::app::start(cfg).await.unwrap();
        let doh = s.encrypted.doh.expect("DoH 有啟動");
        let dot = s.encrypted.dot.expect("DoT 有啟動");
        assert!(s.resolver.site.get().is_some(), "公開頁開著");
        let g = GenMore {
            gen: Gen::of(&s),
            server: Arc::downgrade(&s.server),
            memgov: s.state.memgov.as_ref().map(Arc::downgrade),
        };
        // 用戶端在另一條執行緒（一般的阻塞 socket），跟這一輪的執行環境無關
        let clients = tokio::task::spawn_blocking(move || {
            let mut keep = Vec::new();
            let udp = udp_client(port, Duration::from_secs(3));
            for round in 0..3u16 {
                for (k, n) in ["a.example.net", "b.example.net", "c.example.net"].iter().enumerate() {
                    udp.send(&kuroshio_proto::build_query(round * 10 + k as u16, n, 1)).unwrap();
                    assert!(recv_answer(&udp).is_some(), "UDP 有回答");
                }
            }
            let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            for id in 0..3 {
                assert!(!tcp_query(&mut tcp, 100 + id, "a.example.net").is_empty());
            }
            keep.push(tcp);
            for path in [
                "/".to_string(),
                "/api/public/info".to_string(),
                "/api/public/stats?range=today".to_string(),
                "/api/public/stats?range=7d".to_string(),
                "/api/public/presence".to_string(),
                format!("/dns-query?dns={}", b64url(&kuroshio_proto::build_query(0, "b.example.net", 1))),
            ] {
                assert_eq!(http_get(doh, &path), 200, "{path}");
            }
            // 剛連上、還沒送查詢（交接時算進處理中，最多等一下就放掉）
            keep.push(std::net::TcpStream::connect(("127.0.0.1", port)).unwrap());
            keep.push(std::net::TcpStream::connect(doh).unwrap());
            keep
        })
        .await
        .unwrap();
        // DoT：用黑潮自己的上游用戶端（連線池會留著這條連線）
        let u = kuroshio::upstream::Upstream::parse(&format!("tls://{dot}")).unwrap();
        for i in 0..3u16 {
            let r = u
                .exchange(&kuroshio_proto::build_query(i, "c.example.net", 1), Duration::from_secs(3))
                .await
                .unwrap();
            assert!(!r.is_empty());
        }
        s.shutdown_reload().await;
        drop(s);
        (g, clients)
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    out
}

/// 3.5.1 測試版 D3 第二次回報（每次重新載入 RSS 約多 1.1 MB）：reloadgap、w5a、viz 之後的重新載入
/// （停止收查詢、等處理中的做完、剛接受的連線算處理中、預熱名單合併、儀表板統計）沒有讓結束的一輪又被抓住。
/// 結束時用戶端的連線（查過的 TCP、剛連上的 TCP 與 DoH、DoT）都還開著；連續三輪（接手上一輪的快取、清單層、工作）
/// 每一輪結束後都要全部放掉
#[test]
fn ended_generation_is_dropped_after_traffic() {
    let _g = serial();
    let dir = tmp("traffic");
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), ck.key_pair.serialize_pem()).unwrap();
    kuroshio::tls::add_root(rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec()));
    let (up, _) = counting_upstream(Duration::ZERO);
    let port = free_dns_port();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    let cfg = config(
        &dir,
        json!({
            "upstream": { "pinned": [format!("udp://{up}")] },
            "listen": {
                "plain": { "binds": ["127.0.0.1"], "port": port },
                "dot": { "enabled": true, "host": "127.0.0.1", "port": 0,
                         "cert": cert.to_string_lossy(), "key": key.to_string_lossy() },
            },
        }),
    );
    for round in 1..=3 {
        let (g, clients) = generation_with_traffic(&cfg, port);
        let end = Instant::now() + Duration::from_secs(10);
        let mut left = g.alive();
        while !left.is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
            left = g.alive();
        }
        assert_eq!(left, Vec::<&str>::new(), "第 {round} 輪結束後還被抓著（用戶端的連線還開著）");
        drop(clients);
    }
    assert!(
        dir.join("state").join("hot-names.json").exists(),
        "預熱名單有寫出（hot_prev 有用到）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- `/api/status.reload`（3.6.1 D3：重新載入 20 次後還是 `{"at": null}`）----------------

/// 管理 API 的 GET（不用登入），回傳 JSON
fn admin_json(addr: std::net::SocketAddr, path: &str) -> Value {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let body = text.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{path} 不是 JSON：{e}：{body:.200}"))
}

/// 3.6.1：`reload` 記在行程層級，重新載入之後新的一輪的 `/api/status.reload.at` 有值、次數加一。
/// 以前只有重新載入失敗才記，成功時 `at` 一直是 `null`
#[test]
fn status_reload_at_after_reload() {
    let _g = serial();
    let dir = tmp("status-reload");
    let cfg = cdn_config(&dir, json!({ "cdn": { "enabled": false } }));
    let status = |cfg: &Value, reload: bool| {
        let rt = runtime();
        let v = rt.block_on(async {
            let s = kuroshio::app::start(cfg).await.unwrap();
            let admin = s.admin.expect("管理 API 有啟動");
            let v = tokio::task::spawn_blocking(move || admin_json(admin, "/api/status")).await.unwrap();
            if reload {
                s.shutdown_reload().await;
            } else {
                s.shutdown_for(kuroshio::app::StopReason::Quit);
            }
            v
        });
        rt.shutdown_timeout(Duration::from_secs(3));
        v["reload"].clone()
    };
    let before = status(&cfg, true);
    let n0 = before["count"].as_u64().expect("有次數");
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // 上一輪用重新載入結束：新的一輪看得到時間與次數
    let after = status(&cfg, true);
    assert_eq!(after["count"].as_u64(), Some(n0 + 1), "{after}");
    let at = after["at"].as_u64().unwrap_or_else(|| panic!("重新載入之後 at 有值：{after}"));
    assert!(at + 5_000 >= t0, "at 是剛剛那一次：{at} < {t0}");
    assert_eq!(after["usingPrevious"], false);
    assert!(after["error"].is_null());
    // 再一次：次數一直加、時間不往回
    let again = status(&cfg, false);
    assert_eq!(again["count"].as_u64(), Some(n0 + 2), "{again}");
    assert!(again["at"].as_u64().unwrap() >= at);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.7.2：記憶體不足時把記憶體控制與看門狗都關掉再重新載入：沒有人會再寫的旗標要回到預設值
/// （以前一直停在「不足」：新的加密連線全部拒絕、背景工作一直延後）
#[test]
fn reload_without_governor_resets_memory_flags() {
    use kuroshio::memgov;
    let _g = serial();
    let dir = tmp("mem-flags");
    let run = |on: bool| {
        let over = json!({ "cdn": { "enabled": false }, "system": { "memoryGovernor": on, "memoryWatchdog": on } });
        let cfg = cdn_config(&dir, over);
        let rt = runtime();
        let p = rt.block_on(async {
            memgov::set_signal(kuroshio::sysinfo::Pressure::Critical, true);
            let s = kuroshio::app::start(&cfg).await.unwrap();
            let p = (memgov::pressure(), memgov::futile(), memgov::growth_allowed());
            s.shutdown_reload().await;
            p
        });
        rt.shutdown_timeout(Duration::from_secs(3));
        p
    };
    run(true);
    assert_eq!(run(false), (kuroshio::sysinfo::Pressure::Normal, false, true));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- CDN 網域資料庫的交接（3.6.0 F2）----------------

/// 一輪啟動之後的 CDN 網域資料庫
struct CdnSeen {
    /// 接手上一輪的（沒有讀檔）
    adopted: bool,
    len: usize,
    /// 移出記憶體、留在磁碟上的冷資料
    evicted: usize,
    /// 每一筆的內容（排序）
    content: Vec<String>,
    /// 名稱（同一份記憶體才會是同一個 `Arc`）
    keys: Vec<Arc<str>>,
}

fn cdn_seen(c: &kuroshio_cdn::Cdn) -> CdnSeen {
    c.with_state(|st| {
        let mut content: Vec<String> = st.db.domains.values().map(|d| serde_json::to_string(d).unwrap()).collect();
        content.sort();
        CdnSeen {
            adopted: c.adopted_db(),
            len: st.db.domains.len(),
            evicted: st.db.evicted_count(),
            content,
            keys: st.db.domains.keys().take(200).cloned().collect(),
        }
    })
}

/// 跑一輪：啟動之後看 CDN 網域資料庫，再照正式的重新載入結束（`shutdown_reload`）。CDN 沒開是 None
fn cdn_round(cfg: &Value) -> Option<CdnSeen> {
    let rt = runtime();
    let seen = rt.block_on(async {
        let s = kuroshio::app::start(cfg).await.unwrap();
        let seen = s.resolver.cdn().map(|c| cdn_seen(&c));
        s.shutdown_reload().await;
        seen
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    seen
}

/// CDN 開著，公開頁與 DoH 關掉
fn cdn_config(dir: &Path, over: Value) -> Value {
    let mut base = json!({ "site": { "enabled": false }, "listen": { "doh": { "enabled": false } } });
    kuroshio_config::merge(&mut base, &over);
    config(dir, base)
}

/// 3.6.0 F2：重新載入時 CDN 網域資料庫整個交給下一輪，不重新讀檔（D3 每次重讀約 11 MB、musl 上每次多留約 0.45 MB）。
/// CDN 的設定改了也照樣交接（資料是同一份）；快照目錄換了、關掉 CDN 時不交接
#[test]
fn reload_hands_over_cdn_db() {
    let _g = serial();
    let dir = tmp("cdn-handoff");
    put_domains(&dir);
    let cfg = cdn_config(&dir, json!({}));
    // 第一輪：從檔案讀
    let first = cdn_round(&cfg).expect("CDN 開著");
    assert!(!first.adopted && first.len > 1000, "第一輪從檔案讀：{} 筆", first.len);
    assert!(kuroshio::app::cdn_handoff_pending(), "交給下一輪");

    // 第二輪（改了 CDN 的設定）：接手，內容一樣、是同一份記憶體（沒有讀檔）
    let cfg2 = cdn_config(&dir, json!({ "cdn": { "verifyPerMin": 7, "lite": true } }));
    let second = cdn_round(&cfg2).unwrap();
    assert!(second.adopted, "接手上一輪的 CDN 網域資料庫");
    assert_eq!((second.len, second.evicted), (first.len, first.evicted));
    assert!(second.content == first.content, "內容一樣");
    assert!(!second.keys.is_empty());
    for k in &second.keys {
        assert!(
            first.keys.iter().any(|a| Arc::ptr_eq(a, k)) || !first.keys.iter().any(|a| a == k),
            "同一份記憶體：{k}"
        );
    }
    let same = second.keys.iter().filter(|k| first.keys.iter().any(|a| Arc::ptr_eq(a, k))).count();
    assert!(same > 0, "名稱是同一份記憶體（沒有重新讀檔）");

    // 快照目錄換了：不交接（讀新目錄自己的），交出的那一份丟掉
    let other = tmp("cdn-handoff-other");
    put_domains(&other);
    let third = cdn_round(&cdn_config(&other, json!({}))).unwrap();
    assert!(!third.adopted, "快照目錄換了不交接");

    // 關掉 CDN：不交接、交出的那一份丟掉
    assert!(kuroshio::app::cdn_handoff_pending(), "第三輪結束時交出它自己的");
    assert!(cdn_round(&cdn_config(&other, json!({ "cdn": { "enabled": false } }))).is_none());
    assert!(!kuroshio::app::cdn_handoff_pending(), "關掉 CDN：交出的那一份丟掉");

    // 再開回來：從磁碟讀（第二輪結束時寫出的），筆數一樣
    let fourth = cdn_round(&cfg).unwrap();
    assert!(!fourth.adopted);
    assert_eq!(fourth.len + fourth.evicted, first.len + first.evicted, "磁碟上的一筆不少");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

// ---------------- 綁不上監聽位址（3.6.2）----------------

/// 別的程式佔著 127.0.0.1 的同一個埠（UDP 與 TCP）
fn occupied_port() -> (u16, std::net::UdpSocket, std::net::TcpListener) {
    loop {
        let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = t.local_addr().unwrap().port();
        if let Ok(u) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
            return (port, u, t);
        }
    }
}

/// 3.6.2：一般 DNS 的位址全部綁不上時，錯誤訊息帶出位址與原因（以前只寫「沒有任何監聽位址（listen.plain.binds）」，
/// 原因只在前面的警告裡）。重新載入失敗時這句記進 `/api/status` 的 `reload.error` 與 `warnings`（同 main.rs 的做法）
#[test]
fn bind_failure_names_address_and_reason() {
    let _g = serial();
    let dir = tmp("bind-fail");
    let (up, _) = counting_upstream(Duration::ZERO);
    let (busy, _hold_udp, _hold_tcp) = occupied_port();
    let good = free_dns_port();
    let bad_cfg = plain_config(&dir, busy, up, json!({}));
    let good_cfg = plain_config(&dir, good, up, json!({}));
    let check = |msg: &str| {
        assert!(msg.contains(&format!("127.0.0.1:{busy}")), "有位址：{msg}");
        assert!(msg.contains("埠已被其他程式佔用"), "有白話的原因：{msg}");
        assert!(msg.contains("沒有任何監聽位址"), "{msg}");
    };
    // 回傳（錯誤訊息, 啟動花了多久——不含關掉執行環境）
    let fail = |cfg: &Value| {
        let rt = runtime();
        let t0 = Instant::now();
        let err = rt.block_on(async {
            match kuroshio::app::start(cfg).await {
                Ok(_) => panic!("埠被佔著，不該啟動成功"),
                Err(e) => format!("{e:#}"),
            }
        });
        let took = t0.elapsed();
        rt.shutdown_timeout(Duration::from_secs(3));
        (err, took)
    };
    // 啟動：直接失敗，錯誤訊息就有位址與原因
    check(&fail(&bad_cfg).0);

    // 重新載入：好的設定跑一輪 → 換成被佔用的埠（失敗）→ 用上一份設定接著跑，狀態 API 看得到原因
    let rt = runtime();
    rt.block_on(async {
        let s = kuroshio::app::start(&good_cfg).await.unwrap();
        s.shutdown_reload().await;
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    let (err, took) = fail(&bad_cfg);
    check(&err);
    // 重新載入不等獨佔綁定（Windows）：以前新設定的埠被佔著時先重試 3 秒才失敗，這段時間一般 DNS 已經停止收查詢，
    // 原本的埠跟著不回答（3.6.2 Windows 實測）。Unix 本來就不重試
    assert!(took < Duration::from_secs(2), "重新載入綁不上時不該等：{took:?}");
    kuroshio::integration::set_reload_error(Some(err));
    let rt = runtime();
    let status = rt.block_on(async {
        let s = kuroshio::app::start(&good_cfg).await.unwrap();
        let admin = s.admin.expect("管理 API 有啟動");
        let v = tokio::task::spawn_blocking(move || admin_json(admin, "/api/status")).await.unwrap();
        s.shutdown_for(kuroshio::app::StopReason::Quit);
        v
    });
    rt.shutdown_timeout(Duration::from_secs(3));
    kuroshio::integration::set_reload_error(None);
    let reload_error = status["reload"]["error"]
        .as_str()
        .unwrap_or_else(|| panic!("reload.error：{}", status["reload"]));
    check(reload_error);
    assert_eq!(status["reload"]["usingPrevious"], true);
    let warnings = status["warnings"].as_array().unwrap();
    let warned = warnings.iter().filter_map(Value::as_str).find(|w| w.contains("新設定無法套用"));
    check(warned.unwrap_or_else(|| panic!("warnings：{}", status["warnings"])));
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.6.0 F2：連續重新載入 20 次，CDN 網域資料庫的筆數不變、每一次都是接手的
#[test]
fn reload_20_times_keeps_cdn_db() {
    let _g = serial();
    let dir = tmp("cdn-20");
    put_domains(&dir);
    let first = cdn_round(&cdn_config(&dir, json!({}))).unwrap();
    for i in 1..=20 {
        // 每次改一個不相干的小設定（同 D3 的做法）
        let s = cdn_round(&cdn_config(&dir, json!({ "filter": { "blockedTtl": 30 + i } }))).unwrap();
        assert!(s.adopted, "第 {i} 次重新載入沒有接手");
        assert_eq!((s.len, s.evicted), (first.len, first.evicted), "第 {i} 次重新載入筆數變了");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
