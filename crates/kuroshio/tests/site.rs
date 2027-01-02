//! 公開網頁：路由、標頭、網域代入、使用偵測、描述檔、公開統計、詳細頁的唯讀 API 與 IP 打馬賽克，
//! 以及跟 node 版的對照（tests/vectors/site/cases.json 由 tests/vectors/site/gen.js 產生）。
//!
//! 不啟動任何監聽、不連外：AppState 直接組出來，上游指向不會用到的本機位址。

use kuroshio::app::{AppState, Encrypted};
use kuroshio::persist::Persister;
use kuroshio::presence::Presence;
use kuroshio::site::{Site, SiteResponse, READ_ONLY};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kuroshio-site-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("state")).unwrap();
    d
}

fn config(dir: &std::path::Path, over: Value) -> Value {
    let mut cfg = kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": dir.join("state").to_string_lossy(), "dataDir": root().join("data").to_string_lossy() },
        "upstream": { "pinned": ["udp://127.0.0.1:9"], "fallback": [] },
        "resolver": { "lastResort": [], "rankIps": false, "cacheMax": 100 },
        "cdn": { "enabled": false },
        "site": { "enabled": true, "hostname": "dns.example" },
    }));
    kuroshio_config::merge(&mut cfg, &over);
    cfg
}

fn state(cfg: &Value) -> Arc<AppState> {
    let dir = kuroshio::app::persist_dir(cfg);
    let resolver = kuroshio::app::build_resolver(cfg).unwrap();
    Arc::new(AppState {
        resolver,
        persister: Arc::new(Mutex::new(Persister::new(&dir, kuroshio::app::persist_policy(cfg)))),
        info: kuroshio::sysinfo::SysInfo::detect(),
        reserve: kuroshio::memgov::reserve_from_cfg(cfg),
        persist_dir: dir.clone(),
        warm_names: 0,
        filter: None,
        ddns: None,
        acme: None,
        community: None,
        snap_sources: vec![],
        webui: Arc::new(kuroshio::webui::WebUi::new(cfg, &dir, &dir)),
        reload: Arc::new(tokio::sync::Notify::new()),
        scheduler: None,
        encrypted: Encrypted::default(),
        backup: kuroshio::backup::Locations::from_cfg(cfg),
        cfg: Arc::new(cfg.clone()),
        memgov: None,
        line: None,
    })
}

/// 回傳的 `AppState` 要留著：`Site` 只抓弱參照（正式執行時由這一輪的 `Started` 抓著），丟掉的話公開頁的 API 回「重新載入中」
fn site(cfg: &Value) -> (Arc<Site>, Arc<AppState>, Option<Arc<Presence>>) {
    let st = state(cfg);
    let p = Presence::from_cfg(cfg);
    (Site::new(cfg, st.clone(), p.clone()).expect("site.enabled"), st, p)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

async fn get(s: &Site, target: &str) -> Option<SiteResponse> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    s.handle("GET", path, query, ip("192.0.2.10"), Some("ignored.example")).await
}

fn text(r: &SiteResponse) -> String {
    String::from_utf8(r.body.to_vec()).unwrap()
}

fn json_of(r: &SiteResponse) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[tokio::test]
async fn routing_and_headers() {
    let dir = tmp("routing");
    let (s, _st, _) = site(&config(&dir, json!({})));

    let r = get(&s, "/").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(r.header("cache-control"), Some("no-cache"));
    assert_eq!(
        r.header("x-robots-tag"),
        Some("noindex, nofollow, noarchive, nosnippet, noimageindex")
    );
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.header("referrer-policy"), Some("no-referrer"));
    let html = text(&r);
    assert!(html.contains("黑潮 DNS"));
    assert!(html.contains("https://dns.example/dns-query"), "網域與 DoH 路徑已代入");
    assert!(!html.contains("{{"), "沒有剩下的佔位字");
    assert!(!html.contains("ignored.example"), "有設定網域時不用 Host 標頭");
    assert_eq!(get(&s, "/index.html").await.unwrap().status, 200);

    let r = get(&s, "/robots.txt").await.unwrap();
    assert_eq!((r.status, text(&r).as_str()), (200, "User-agent: *\nDisallow: /\n"));
    let r = get(&s, "/favicon.ico").await.unwrap();
    assert_eq!(r.header("content-type"), Some("image/svg+xml"));
    assert_eq!(r.header("cache-control"), Some("max-age=86400"));
    assert!(text(&r).starts_with("<svg"));
    assert_eq!(get(&s, "/favicon.svg").await.unwrap().status, 200);
    let r = get(&s, "/nope").await.unwrap();
    assert_eq!((r.status, text(&r).as_str()), (404, "Not found"));

    // 交給 DoH 的請求
    assert!(get(&s, "/dns-query").await.is_none());
    assert!(get(&s, "/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB")
        .await
        .is_none());
    assert!(get(&s, "/?dns=AAAB").await.is_none(), "任何帶 ?dns= 的請求");
    assert!(s.handle("POST", "/", "", ip("192.0.2.10"), None).await.is_none());
    assert!(s.handle("PUT", "/robots.txt", "", ip("192.0.2.10"), None).await.is_none());

    // HEAD：標頭一樣、沒有內容
    let full = get(&s, "/robots.txt").await.unwrap();
    let h = s.handle("HEAD", "/robots.txt", "", ip("192.0.2.10"), None).await.unwrap();
    assert_eq!(h.status, 200);
    assert!(h.body.is_empty());
    assert_eq!(h.header("content-length"), Some(full.body.len().to_string().as_str()));
    assert_eq!(h.header("content-type"), full.header("content-type"));

    // 詳細頁
    let r = get(&s, "/detail").await.unwrap();
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location"), Some("/detail/"));
    assert_eq!(r.header("x-robots-tag"), Some(kuroshio::site::NOINDEX));
    for p in ["/detail/", "/detail/index.html"] {
        let r = get(&s, p).await.unwrap();
        assert_eq!(r.status, 200, "{p}");
        assert_eq!(r.header("cache-control"), Some("no-store"));
        assert!(text(&r).contains("黑潮 DNS · 詳細數據"));
    }
    assert_eq!(get(&s, "/detailed").await.unwrap().status, 404, "只認整段路徑");
    let r = get(&s, "/detail/api/public?range=7d").await.unwrap();
    assert_eq!(json_of(&r)["range"], "7d");
    assert_eq!(r.header("cache-control"), Some("no-store"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn custom_paths() {
    let dir = tmp("paths");
    // 詳細頁路徑撞到保留路徑 → 用預設；DoH 路徑改過 → 那個路徑交給 DoH
    let cfg = config(
        &dir,
        json!({ "site": { "detailPath": "/api" }, "listen": { "doh": { "path": "/q" } } }),
    );
    let (s, _st, _) = site(&cfg);
    assert_eq!(s.detail_path(), "/detail");
    assert!(get(&s, "/q").await.is_none());
    assert!(get(&s, "/dns-query").await.is_none());
    assert!(text(&get(&s, "/").await.unwrap()).contains("https://dns.example/q"));
    let cfg = config(&dir, json!({ "site": { "detailPath": "secret/" } }));
    let (s, _st, _) = site(&cfg);
    assert_eq!(get(&s, "/secret").await.unwrap().header("location"), Some("/secret/"));
    assert_eq!(get(&s, "/detail/").await.unwrap().status, 404);
    // 自己的網頁檔
    std::fs::write(dir.join("mine.html"), "<p>{{HOST}}{{DOH_PATH}}</p>").unwrap();
    let cfg = config(&dir, json!({ "site": { "htmlFile": dir.join("mine.html").to_string_lossy() } }));
    let (s, _st, _) = site(&cfg);
    assert_eq!(text(&get(&s, "/").await.unwrap()), "<p>dns.example/dns-query</p>");
    // 檔案改了就重新讀
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(dir.join("mine.html"), "<p>改過了 {{HOST}}</p>").unwrap();
    let f = std::fs::File::options().write(true).open(dir.join("mine.html")).unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(text(&get(&s, "/").await.unwrap()), "<p>改過了 dns.example</p>");
    // 網頁檔讀不到 → 500
    let cfg = config(&dir, json!({ "system": { "dataDir": dir.join("none").to_string_lossy() } }));
    let (s, _st, _) = site(&cfg);
    assert_eq!(get(&s, "/").await.unwrap().status, 500);
    assert_eq!(get(&s, "/robots.txt").await.unwrap().status, 200);
    // 關掉
    let off = config(&dir, json!({ "site": { "enabled": false } }));
    assert!(Site::new(&off, state(&off), None).is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn empty_hostname_uses_host_header() {
    let dir = tmp("nohost");
    let (s, _st, p) = site(&config(&dir, json!({ "site": { "hostname": "" } })));
    let c = ip("192.0.2.10");
    let html = text(&s.handle("GET", "/", "", c, Some("Router.Example:8443")).await.unwrap());
    assert!(
        html.contains("https://router.example:8443/dns-query"),
        "Host 帶的埠號就是 DoH 的埠號"
    );
    let html = text(&s.handle("GET", "/", "", c, Some("router.example")).await.unwrap());
    assert!(html.contains("https://router.example/dns-query"));
    let html = text(&s.handle("GET", "/", "", c, Some("<script>")).await.unwrap());
    assert!(html.contains(kuroshio::site::PLACEHOLDER_HOST), "奇怪的 Host 改用佔位網域");
    assert!(!html.contains("{{HOST}}"));
    let html = text(&s.handle("GET", "/", "", c, None).await.unwrap());
    assert!(html.contains("https://dns.example/dns-query"));
    let info: Value = json_of(&s.handle("GET", "/api/public/info", "", c, Some("[2001:db8::1]:443")).await.unwrap());
    assert_eq!(info["doh"], "https://[2001:db8::1]/dns-query");
    let info: Value = json_of(
        &s.handle("GET", "/api/public/info", "", c, Some("[2001:db8::1]:8443"))
            .await
            .unwrap(),
    );
    assert_eq!(info["doh"], "https://[2001:db8::1]:8443/dns-query");
    // 沒有網域：TTL 不壓、只能判斷到 network
    let p = p.unwrap();
    assert_eq!(p.own_host_ttl("router.example"), None);
    p.record("doh", c, "router.example");
    assert_eq!(
        json_of(&s.handle("GET", "/api/public/presence", "", c, None).await.unwrap())["state"],
        "network"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn presence_and_info() {
    let dir = tmp("presence");
    let (s, _st, p) = site(&config(&dir, json!({})));
    let p = p.unwrap();
    let me = ip("2001:db8:aa:bb::1");
    let presence = |client: IpAddr| {
        let s = s.clone();
        async move {
            let r = s.handle("GET", "/api/public/presence", "", client, None).await.unwrap();
            assert_eq!(r.header("cache-control"), Some("no-store"));
            json_of(&r)
        }
    };
    assert_eq!(presence(me).await, json!({ "state": "no" }));
    p.record("dot", ip("2001:db8:aa:bb::99"), "DNS.EXAMPLE.");
    let st = presence(me).await;
    assert_eq!(st["state"], "yes", "同一個 /64");
    assert_eq!(st["protocol"], "DoT");
    assert!(st.get("ip").is_none());
    p.record("udp", ip("192.0.2.50"), "www.example.com");
    assert_eq!(presence(ip("192.0.2.50")).await["state"], "network");
    assert_eq!(presence(ip("192.0.2.51")).await["state"], "no");
    assert_eq!(p.own_host_ttl("dns.example"), Some(10));
    assert_eq!(p.own_host_ttl("example.com"), None);

    s.set_ips(vec![ip("192.0.2.1")], vec![ip("2001:db8::1")]);
    let info = json_of(&get(&s, "/api/public/info").await.unwrap());
    assert_eq!(info["host"], "dns.example");
    assert_eq!(info["doh"], "https://dns.example/dns-query");
    assert_eq!(info["dot"], "dns.example");
    assert_eq!(info["dotPort"], 853);
    assert_eq!(info["ipv4"], json!(["192.0.2.1"]));
    assert_eq!(info["ipv6"], json!(["2001:db8::1"]));
    assert_eq!(info["presence"], json!({ "enabled": true, "method": "ip" }));

    // 偵測關掉：公開頁回 unknown
    let cfg = config(&dir, json!({ "check": { "enabled": false } }));
    let (s, _st, p) = site(&cfg);
    assert!(p.is_none());
    assert_eq!(
        json_of(&get(&s, "/api/public/presence").await.unwrap()),
        json!({ "state": "unknown" })
    );
    assert_eq!(json_of(&get(&s, "/api/public/info").await.unwrap())["presence"], Value::Null);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn mobileconfig() {
    let dir = tmp("apple");
    let (s, _st, _) = site(&config(&dir, json!({})));
    let doh = get(&s, "/apple/doh.mobileconfig").await.unwrap();
    assert_eq!(doh.status, 200);
    assert_eq!(doh.header("content-type"), Some("application/x-apple-aspen-config"));
    assert_eq!(
        doh.header("content-disposition"),
        Some("attachment; filename=\"dns.example-doh.mobileconfig\"")
    );
    let x = text(&doh);
    assert!(x.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist"));
    assert!(x.ends_with("</plist>\n"));
    for tag in ["dict", "array", "plist"] {
        assert_eq!(
            x.matches(&format!("<{tag}>")).count() + x.matches(&format!("<{tag} ")).count(),
            x.matches(&format!("</{tag}>")).count(),
            "{tag} 成對"
        );
    }
    assert_eq!(x.matches("<string>").count(), x.matches("</string>").count());
    assert!(x.contains("<key>ServerURL</key><string>https://dns.example/dns-query</string>"));
    assert!(x.contains("<key>PayloadIdentifier</key><string>example.dns.doh</string>"));
    assert!(x.contains("黑潮 DNS"));
    assert_eq!(
        x,
        text(&get(&s, "/apple/doh.mobileconfig").await.unwrap()),
        "每次下載都一樣（UUID 固定）"
    );
    let dot = text(&get(&s, "/apple/dot.mobileconfig").await.unwrap());
    assert!(dot.contains("<key>ServerName</key><string>dns.example</string>"));
    assert!(!dot.contains("ServerURL"));
    let uuids = |t: &str| {
        t.match_indices("<key>PayloadUUID</key><string>")
            .map(|(i, _)| t[i + 31..i + 67].to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(uuids(&x).len(), 2);
    assert_ne!(uuids(&x), uuids(&dot), "DoH 與 DoT 的 UUID 不同");
    // XML 跳脫
    let odd = kuroshio::site::mobileconfig("dot", "a&b.test", "/dns-query", 443);
    assert!(odd.contains("<string>a&amp;b.test</string>"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn public_stats_ranges() {
    let dir = tmp("stats");
    let (s, st, _) = site(&config(&dir, json!({ "site": { "minClients": 2 } })));
    let stats = &st.resolver.stats;
    // 過去 40 天的快照（每天 query = 日序、blocked = 1），只會留 31 天
    let today = kuroshio::stats::taipei_date(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let days: Vec<Value> = (1..=40)
        .map(|d| {
            json!({ "date": format!("2001-{:02}-{:02}", 1 + (d - 1) / 28, 1 + (d - 1) % 28), "query": d, "hit": 1, "blocked": 1, "blockedAds": 1,
                "route": { "cloudflare": { "n": 10, "abroad": 4, "acc": 3, "miss": 1, "saved": 30, "savedN": 3 } },
                "cross": { "fastly>cloudflare": 1 }, "crossRewrite": 1, "cdn": { "cloudflare": 2 },
                "sites": { "example.com": [5, 3], "solo.example": [9, 1] } })
        })
        .collect();
    assert!(stats.restore(&serde_json::to_vec(&json!({ "version": 1, "days": days })).unwrap()));
    for _ in 0..4 {
        stats.count(kuroshio::stats::Kind::Query);
    }
    stats.count(kuroshio::stats::Kind::Hit);
    stats.site("www.example.com", ip("192.0.2.1"));
    stats.site("img.example.com", ip("192.0.2.2"));
    stats.site("only.example.net", ip("192.0.2.1"));

    let t = s.public_stats("today");
    assert_eq!(t["range"], "today");
    assert_eq!(t["days"], 1);
    assert_eq!(t["totals"]["queries"], 4);
    assert_eq!(t["totals"]["cacheHitRate"], 0.25);
    assert_eq!(
        t["topSites"],
        json!([{ "site": "example.com", "count": 2 }]),
        "只有一人造訪的網站不列"
    );
    assert_eq!(t["realtime"].as_array().unwrap().len(), 60);
    assert_eq!(t["opportunity"]["connections"], 0.0);
    assert_eq!(t["privacy"]["minClients"], 2);
    assert_eq!(t["trend"].as_array().unwrap().len(), 30);
    assert_eq!(t["trend"].as_array().unwrap().last().unwrap()["date"], today);
    assert!(t["generatedAt"].as_str().unwrap().ends_with('Z'));
    assert!(t["system"]["upstreams"].as_u64().unwrap() >= 1);

    let w = s.public_stats("7d");
    assert_eq!(w["days"], 7);
    // 過去 6 天是 35..=40
    assert_eq!(w["totals"]["queries"], (35..=40).sum::<u64>() + 4);
    assert_eq!(w["totals"]["blocked"], 6);
    assert_eq!(w["opportunity"]["connections"], 60.0);
    assert_eq!(w["opportunity"]["wouldGoAbroad"], 24.0);
    assert_eq!(w["opportunity"]["accelerated"], 18.0 + 6.0, "跨 CDN 也算加速");
    assert_eq!(w["opportunity"]["crossAccelerated"], 6);
    assert_eq!(w["opportunity"]["otherDnsAbroadShare"], 0.4);
    assert_eq!(w["opportunity"]["avgSavedMs"], 10.0);
    assert_eq!(w["routing"][0]["label"], "Cloudflare");
    assert_eq!(w["routing"][0]["successRate"], 0.75);
    assert_eq!(
        w["crossCdn"]["pairs"][0],
        json!({ "from": "fastly", "fromLabel": "Fastly", "to": "cloudflare", "toLabel": "Cloudflare", "count": 6 })
    );
    assert_eq!(w["cdn"][0]["share"], 1.0);
    assert_eq!(w["topSites"][0], json!({ "site": "example.com", "count": 5 * 6 + 2 }));
    assert_eq!(w["topSites"].as_array().unwrap().len(), 1);

    let m = s.public_stats("30d");
    assert_eq!(m["days"], 30);
    assert_eq!(m["totals"]["queries"], (12..=40).sum::<u64>() + 4);
    // 3.5.1：站長把某一天標成異常（壓測那天）→ 7 天、30 天的統計與排行跳過那一天，今天照常；可以取消
    let ex = |q: &str| kuroshio::admin::parse_query(q);
    assert!(
        kuroshio::admin::is_action("/api/stats/exclude", &ex("date=2001-02-12")),
        "改標記只接受 POST"
    );
    assert!(!kuroshio::admin::is_action("/api/stats/exclude", &ex("")));
    let r = kuroshio::admin::route(&st, "/api/stats/exclude", &ex("date=2001-02-12")).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["excluded"], json!(["2001-02-12"]));
    assert_eq!(r.body["changed"], true);
    // 公開頁的統計有 1 分鐘的快取：用管理 API 的儀表板（同一份統計、不快取）看
    let dash = |range: &str| {
        let st = st.clone();
        let q = ex(&format!("range={range}"));
        async move { kuroshio::admin::route(&st, "/api/dashboard", &q).await.body }
    };
    let w2 = dash("7d").await;
    assert_eq!(w2["totals"]["queries"], (35..=39).sum::<u64>() + 4, "第 40 天不算");
    assert_eq!(w2["days"], 6);
    assert_eq!(w2["excludedDays"], json!(["2001-02-12"]));
    assert_eq!(dash("30d").await["totals"]["queries"], (12..=39).sum::<u64>() + 4);
    assert_eq!(dash("today").await["excludedDays"], json!([]), "只看今天不受影響");
    assert_eq!(
        kuroshio::admin::route(&st, "/api/stats/exclude", &ex("")).await.body["excluded"],
        json!(["2001-02-12"])
    );
    assert_eq!(
        kuroshio::admin::route(&st, "/api/stats/exclude", &ex("date=1999-01-01")).await.code,
        404,
        "沒有這一天"
    );
    assert_eq!(kuroshio::admin::route(&st, "/api/stats/exclude", &ex("date=bad")).await.code, 400);
    let r = kuroshio::admin::route(&st, "/api/stats/exclude", &ex("date=2001-02-12&on=0")).await;
    assert_eq!(r.body["excluded"], json!([]));
    assert_eq!(dash("7d").await["totals"]["queries"], (35..=40).sum::<u64>() + 4);
    assert_eq!(s.public_stats("bogus")["range"], "today", "不認識的期間當成今天");
    let r = get(&s, "/api/public/stats?range=30d").await.unwrap();
    assert_eq!(r.header("cache-control"), Some("no-cache"));
    assert_eq!(json_of(&r)["days"], 30);
    let body = text(&r);
    assert!(!body.contains("192.0.2."), "公開統計不含 IP");
    // 3.5.0 E8、E9：兩條路比對、過期快取比率、24 小時歷史是營運狀態，公開頁不帶（paths_absent_from_public_stats）
    for k in ["paths", "stale", "history"] {
        assert!(t.get(k).is_none() && w.get(k).is_none(), "公開頁不該有 {k}");
    }

    // 管理介面的儀表板（LuCI、Windows 設定頁）：同一份統計，但排行不受 site.minClients 限制
    let q = kuroshio::admin::parse_query("range=today");
    let a = kuroshio::admin::route(&st, "/api/dashboard", &q).await.body;
    assert_eq!(a["range"], "today");
    assert_eq!(a["totals"]["queries"], 4);
    assert_eq!(a["privacy"]["minClients"], 1);
    assert_eq!(a["paths"]["sites"], 0, "CDN 沒開：沒有網站");
    assert!(a["stale"]["rateToday"].is_number());
    assert_eq!(a["history"]["stepSec"], 300);
    // existing_dashboard_fields_unchanged：3.4.4 的欄位都還在（LuCI 與公開頁在讀）
    for k in [
        "generatedAt",
        "range",
        "days",
        "totals",
        "acceleration",
        "trend",
        "cdn",
        "routing",
        "opportunity",
        "flows",
        "toPops",
        "routes",
        "crossCdn",
        "realtime",
        "outcomes",
        "topSites",
        "topBlocked",
        "privacy",
        "system",
    ] {
        assert!(a.get(k).is_some() && t.get(k).is_some(), "{k}");
    }
    let names: Vec<&str> = a["topSites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["site"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"example.com") && names.contains(&"example.net"), "{names:?}");
    std::fs::remove_dir_all(&dir).unwrap();

    // 預設 site.minClients = 1：只有一個人造訪的網站也列出來（站長可以調高）
    let dir = tmp("stats-default");
    let (s, st, _) = site(&config(&dir, json!({})));
    st.resolver.stats.site("www.example.com", ip("192.0.2.1"));
    st.resolver.stats.site("only.example.net", ip("192.0.2.1"));
    let t = s.public_stats("today");
    assert_eq!(t["privacy"]["minClients"], 1);
    assert_eq!(t["topSites"].as_array().unwrap().len(), 2, "{}", t["topSites"]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 3.5.1：連線去向圖的三塊加起來等於連線數；排行、跨 CDN 配對前幾名以外的合併成「其他」（以前直接丟掉）
#[tokio::test]
async fn dashboard_flow_parts_and_other() {
    let dir = tmp("stats-other");
    let (_s, st, _) = site(&config(&dir, json!({})));
    let today = kuroshio::stats::taipei_date(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    // 10 家 CDN（排行列 8 家）、10 組跨 CDN 配對（列 8 組，其中一組改走的 CDN 沒記到）
    let names = [
        "cloudflare",
        "cloudfront",
        "akamai",
        "gcore",
        "azure",
        "apple",
        "line",
        "bunny",
        "cdn77",
        "keycdn",
    ];
    let cdn: serde_json::Map<String, Value> = names
        .iter()
        .enumerate()
        .map(|(i, p)| (p.to_string(), json!(100 - i * 10)))
        .collect();
    let cross: serde_json::Map<String, Value> = names
        .iter()
        .enumerate()
        .map(|(i, p)| (format!("fastly>{p}"), json!(20 - i)))
        .collect();
    let mut cross = cross;
    cross.insert("fastly>?".into(), json!(15));
    let day = json!({ "date": today, "query": 1,
        "route": {
            "cloudflare": { "n": 820, "abroad": 330, "acc": 296, "miss": 34, "saved": 8436, "savedN": 296 },
            "cloudfront": { "n": 410, "abroad": 250, "acc": 201, "miss": 49, "saved": 0, "savedN": 0 },
            "akamai": { "n": 260, "abroad": 18, "acc": 0, "miss": 18 },
        },
        "cdn": cdn, "cross": cross, "crossRewrite": 7 });
    assert!(st
        .resolver
        .stats
        .restore(&serde_json::to_vec(&json!({ "version": 1, "days": [day] })).unwrap()));
    let q = kuroshio::admin::parse_query("range=today");
    let a = kuroshio::admin::route(&st, "/api/dashboard", &q).await.body;
    let f = |v: &Value| v.as_f64().unwrap();
    for r in a["routing"].as_array().unwrap() {
        assert_eq!(
            f(&r["alreadyTw"]) + f(&r["accelerated"]) + f(&r["stillAbroad"]),
            f(&r["connections"]),
            "{r}"
        );
        assert_eq!(f(&r["alreadyTw"]), f(&r["connections"]) - f(&r["wouldGoAbroad"]), "{r}");
    }
    assert_eq!(a["routing"][0]["alreadyTw"], 490.0);
    assert_eq!(a["routing"][0]["savedSamples"], 296.0);
    let o = &a["opportunity"];
    assert_eq!(o["alreadyTw"], 490.0 + 160.0 + 242.0);
    assert_eq!(
        f(&o["alreadyTw"]) + f(&o["routedAccelerated"]) + f(&o["stillAbroad"]),
        f(&o["connections"])
    );
    assert_eq!(o["accelerated"], 497.0 + 7.0, "跨 CDN 照舊算進加速次數，但不在三塊裡");
    assert_eq!(o["savedSamples"], 296.0);
    // 最常用到的 CDN：前 8 家，其餘 2 家（20 + 10）合併；比例加起來是 100%
    assert_eq!(a["cdn"].as_array().unwrap().len(), 8);
    assert_eq!(a["cdnOther"], json!({ "providers": 2, "count": 30, "share": 0.0545 }));
    let shares: f64 = a["cdn"].as_array().unwrap().iter().map(|c| f(&c["share"])).sum::<f64>() + f(&a["cdnOther"]["share"]);
    assert!((shares - 1.0).abs() < 0.001, "{shares}");
    // 跨 CDN 配對：前 8 組；改走的 CDN 沒記到的那組（15 次）照樣排在裡面，沒有被併進「其他」
    let pairs = a["crossCdn"]["pairs"].as_array().unwrap();
    assert_eq!(pairs.len(), 8);
    assert!(pairs.iter().any(|p| p["to"] == "?" && p["count"] == 15), "{pairs:?}");
    assert_eq!(a["crossCdn"]["pairsOther"], json!({ "pairs": 3, "count": 13 + 12 + 11 }));
    assert_eq!(a["flowsOther"], json!({ "pops": 0, "count": 0, "fixed": 0 }), "CDN 沒開：沒有機房");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 3.5.1：在台灣有節點的 CDN 走跨 CDN、又被記成那家 CDN 的「拉回」：同一次連線各個總數只加 1。
/// 3.5.1 之前存下來的日子沒有 `cross` 欄位，照舊（不回頭修）
#[tokio::test]
async fn cross_cdn_counted_once() {
    let dir = tmp("cross-once");
    let (_s, st, _) = site(&config(&dir, json!({})));
    let stats = &st.resolver.stats;
    // 一筆舊的日子（2.x～3.5.0 的格式：route 沒有 cross）：跨 CDN 2 次、拉回 5 次 → 照舊算 7
    let old = json!({ "date": "2001-01-01", "query": 1, "crossRewrite": 2, "cross": { "cloudflare>cloudfront": 2 },
        "route": { "cloudflare": { "n": 9, "abroad": 6, "acc": 5, "miss": 1 } } });
    assert!(stats.restore(&serde_json::to_vec(&json!({ "version": 1, "days": [old] })).unwrap()));
    // 今天：同一次連線是跨 CDN 又是拉回
    stats.cdn("cloudflare", Some("cross"), Some("cloudfront"));
    stats.route("cloudflare", true, true, Some(12.0), true);
    let q = kuroshio::admin::parse_query("range=today");
    let a = kuroshio::admin::route(&st, "/api/dashboard", &q).await.body;
    assert_eq!(a["totals"]["accelerated"], 1.0);
    assert_eq!(a["opportunity"]["accelerated"], 1.0);
    assert_eq!(a["opportunity"]["crossAccelerated"], 1);
    assert_eq!(a["opportunity"]["routedAccelerated"], 1.0, "連線去向圖裡照樣是這家 CDN 的拉回");
    assert_eq!(a["routing"][0]["accelerated"], 1.0);
    let rt: f64 = a["realtime"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["accelerated"].as_f64().unwrap())
        .sum();
    assert_eq!(rt, 1.0, "每分鐘的拉回也只算一次");
    // 舊的日子（沒有 cross）：照舊相加
    let q = kuroshio::admin::parse_query("range=30d");
    let m = kuroshio::admin::route(&st, "/api/dashboard", &q).await.body;
    assert_eq!(m["opportunity"]["accelerated"], (5.0 + 2.0) + 1.0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// DoH 用 443 以外的埠號（例如 443 被占用改用 8443）：公開頁、描述檔、QR 碼、連線資訊都要帶埠號
#[tokio::test]
async fn doh_on_other_port() {
    let dir = tmp("port");
    let (s, _st, _) = site(&config(
        &dir,
        json!({ "listen": { "doh": { "enabled": true, "host": "0.0.0.0", "port": 8443, "tls": true } } }),
    ));
    let at = |host: &'static str, target: &'static str| {
        let s = s.clone();
        async move {
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            s.handle("GET", path, query, ip("192.0.2.10"), Some(host)).await.unwrap()
        }
    };
    // 瀏覽器連 https://dns.example:8443/：Host 標頭帶 8443
    let info = json_of(&at("dns.example:8443", "/api/public/info").await);
    assert_eq!(info["doh"], "https://dns.example:8443/dns-query");
    assert_eq!(info["dohPort"], 8443);
    assert_eq!(info["site"], "https://dns.example:8443/");
    assert_eq!(info["dot"], "dns.example", "Android 私人 DNS 只填主機名稱");
    let html = text(&at("dns.example:8443", "/").await);
    assert!(html.contains("https://dns.example:8443/dns-query"), "設定教學的 DoH 網址帶埠號");
    assert!(html.contains("https://dns.example:8443/"), "分享區的網址帶埠號");
    assert!(!html.contains("https://dns.example/dns-query"), "沒有漏掉埠號的 DoH 網址");
    assert!(html.contains("853"), "說明 Android 私人 DNS 只能用 DoT 853");
    let apple = text(&at("dns.example:8443", "/apple/doh.mobileconfig").await);
    assert!(apple.contains("<key>ServerURL</key><string>https://dns.example:8443/dns-query</string>"));
    let qr = |t: &str| kuroshio::about::qr_svg(t).unwrap();
    assert_eq!(
        text(&at("dns.example:8443", "/qr.svg?for=doh").await),
        qr("https://dns.example:8443/dns-query")
    );
    assert_eq!(
        text(&at("dns.example:8443", "/qr.svg?for=site").await),
        qr("https://dns.example:8443/")
    );
    // 詳細頁也一樣
    let detail = text(&at("dns.example:8443", "/detail/").await);
    assert!(!detail.contains("{{"));

    // 埠號轉送（外面 443 → 本機 8443）：瀏覽器連的是 443，Host 標頭沒有埠號
    let info = json_of(&at("dns.example", "/api/public/info").await);
    assert_eq!(info["doh"], "https://dns.example/dns-query");
    assert_eq!(info["dohPort"], 443);
    // Host 是反向代理改寫過的本機位址（不是這個網域）：用設定的埠號
    let info = json_of(&at("127.0.0.1:8053", "/api/public/info").await);
    assert_eq!(info["doh"], "https://dns.example:8443/dns-query");
    // 設定了對外埠號
    let (s2, _st, _) = site(&config(
        &dir,
        json!({ "listen": { "doh": { "enabled": true, "host": "0.0.0.0", "port": 8443, "tls": true, "publicPort": 443 } } }),
    ));
    let r = s2.handle("GET", "/api/public/info", "", ip("192.0.2.10"), None).await.unwrap();
    assert_eq!(json_of(&r)["doh"], "https://dns.example/dns-query");

    // 共用儀表板的檔案
    for (p, ct) in [
        ("/assets/dashboard.js", "text/javascript; charset=utf-8"),
        ("/assets/dashboard.css", "text/css; charset=utf-8"),
    ] {
        let r = at("dns.example:8443", p).await;
        assert_eq!((r.status, r.header("content-type")), (200, Some(ct)), "{p}");
    }
    assert_eq!(at("dns.example:8443", "/assets/other.js").await.status, 404);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn read_only_api_hides_personal_doh_paths() {
    // 個人 DoH 網址的路徑常帶帳號代碼：詳細頁（公開）只給協議 + 主機（+ 非預設埠），管理 API 照樣給完整網址
    let dir = tmp("doh-path");
    let cfg = config(
        &dir,
        json!({ "upstream": { "pinned": ["https://doh.example/dns-query/secret-token", "https://doh.example:8443/q/other-token"] } }),
    );
    let (s, st, _) = site(&cfg);
    for p in ["/detail/api/upstreams", "/detail/api/status"] {
        let r = get(&s, p).await.unwrap();
        assert_eq!(r.status, 200);
        let body = text(&r);
        assert!(!body.contains("token"), "{p}：{body}");
    }
    let v = json_of(&get(&s, "/detail/api/upstreams").await.unwrap());
    let ids: Vec<&str> = v.as_array().unwrap().iter().map(|u| u["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["https://doh.example", "https://doh.example:8443"]);
    let raw = kuroshio::admin::route(&st, "/api/upstreams", &Default::default()).await.body;
    assert_eq!(raw[0]["id"], "https://doh.example/dns-query/secret-token");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn read_only_api_and_masking() {
    let dir = tmp("readonly");
    let (s, st, _) = site(&config(&dir, json!({})));
    st.resolver.stats.query_name("www.example.com", ip("203.0.113.77"));
    st.resolver.stats.query_name("www.example.com", ip("2001:db8:5:6::7"));

    let r = get(&s, "/detail/api/status").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let v = json_of(&r);
    let names: Vec<&str> = v["stats"]["topClients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"203.0.x.x"));
    assert!(names.contains(&"2001:db8:…"));
    assert!(!text(&r).contains("203.0.113.77"));
    assert_eq!(v["stats"]["topDomains"][0]["name"], "www.example.com", "網域不打馬賽克");
    // 本機的資料夾路徑不給外面看
    assert_eq!(v["system"]["persist"].get("dir"), None);
    assert!(!text(&r).contains(&dir.to_string_lossy().to_string()), "回應裡沒有狀態目錄的路徑");
    assert!(v["system"]["cores"].is_u64(), "其他欄位照舊");
    assert!(v["system"].get("tier").is_none(), "沒有硬體等級");
    // 本機管理 API 不受影響
    let raw = kuroshio::admin::route(&st, "/api/status", &Default::default()).await.body;
    assert_eq!(raw["stats"]["topClients"][0]["name"], "203.0.113.77");
    assert!(raw["system"]["persist"]["dir"].is_string());

    for p in [
        "/api/cache/flush",
        "/api/jobs/run",
        "/api/filter/update",
        "/api/cdn/verify",
        "/api/cdn/policy",
        "/api/ddns/update",
        "/api/nope",
        "/api/sysinfo",
    ] {
        let r = get(&s, &format!("/detail{p}?name=x")).await.unwrap();
        assert_eq!(r.status, 404, "{p} 不在唯讀清單");
        assert_eq!(json_of(&r), json!({ "error": "not found" }));
    }
    for p in ["/api/upstreams", "/api/jobs", "/api/routing"] {
        assert_eq!(get(&s, &format!("/detail{p}")).await.unwrap().status, 200, "{p}");
    }
    assert_eq!(
        get(&s, "/detail/api/filter/check").await.unwrap().status,
        400,
        "交給管理 API 判斷參數"
    );
    // 追蹤會讓這台去問所有上游、測 IP：同時最多 2 個，多的直接回 429（不排隊）
    let t = "/detail/api/trace?name=www.example.com";
    let (a, b, c, d) = tokio::join!(get(&s, t), get(&s, t), get(&s, t), get(&s, t));
    let codes: Vec<u16> = [a, b, c, d].into_iter().map(|r| r.unwrap().status).collect();
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 2, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 429).count(), 2, "{codes:?}");
    // 本機管理 API 不受這個限制
    let q = [("name".to_string(), "www.example.com".to_string())].into_iter().collect();
    assert_eq!(kuroshio::admin::route(&st, "/api/trace", &q).await.code, 200);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn csv_download_with_cdn() {
    let dir = tmp("csv");
    let cfg = config(&dir, json!({ "cdn": { "enabled": true } }));
    let (s, st, _) = site(&cfg);
    let net: Arc<dyn kuroshio_cdn::Net> = Arc::new(kuroshio_cdn::RealNet::new(st.resolver.iprank.clone()));
    let cdn = kuroshio_cdn::Cdn::load(&cfg, kuroshio_cdn::Paths::new(dir.join("state"), dir.join("data")), net);
    st.resolver.set_cdn(Some(cdn));
    let r = get(&s, "/detail/api/cdn/domains?format=csv&provider=cloudflare").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/csv; charset=utf-8"));
    assert_eq!(
        r.header("content-disposition"),
        Some("attachment; filename=\"cdn-domains-cloudflare.csv\"")
    );
    assert_eq!(r.header("cache-control"), Some("no-store"));
    // 查詢參數帶換行：不能進到回應標頭（DoH 伺服器組回應時遇到不合法的標頭會 panic，正式版 panic = 整個服務結束）
    for evil in ["x%0d%0aSet-Cookie:%20a=b", "%0a", "%00", "a%22b"] {
        let r = get(&s, &format!("/detail/api/cdn/domains?format=csv&provider={evil}"))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        for (k, v) in &r.headers {
            assert!(http::HeaderValue::from_str(v).is_ok(), "{k}: {v:?} 不是合法的標頭");
            assert!(!v.contains(['\r', '\n', '\0']), "{k}: {v:?}");
        }
        let cd = r.header("content-disposition").unwrap();
        assert!(
            cd.starts_with("attachment; filename=\"cdn-domains-") && cd.ends_with(".csv\""),
            "{cd}"
        );
        assert_eq!(cd.matches('"').count(), 2, "{cd}");
    }
    // 整個資料庫的輸出每分鐘有上限（上面已經要了 5 次）
    let mut limited = 0;
    for _ in 0..40 {
        let r = get(&s, "/detail/api/cdn/domains?limit=5").await.unwrap();
        if r.status == 429 {
            limited += 1;
            assert_eq!(r.header("cache-control"), Some("no-store"));
        }
    }
    assert_eq!(limited, 15, "每分鐘 30 次");
    // CDN 開著時公開統計也算得出來：加速成效、原本的 POP → 台灣 POP（依查詢次數加權）
    let entries = [
        json!({ "name": "a.example", "provider": "cloudflare", "hits": 5, "base": { "pop": "SJC", "ms": 150, "connMs": 130 }, "v4": { "verdict": "ok", "pop": "TPE", "ms": 20, "connMs": 4 } }),
        json!({ "name": "b.example", "provider": "akamai", "hits": 0, "base": { "pop": "HKG", "ms": 50 }, "ecs": { "verdict": "ok", "gainMs": 40 } }),
        json!({ "name": "c.example", "provider": "fastly", "hits": 2, "base": { "pop": "TPE" },
                "cross4": { "verdict": "ok", "from": "fastly", "to": "cloudflare" } }),
        // 3.5.1：網站中位數跟「兩條路」同一個定義：台灣節點比較慢的網站也算（負的）
        json!({ "name": "d.example", "provider": "cloudflare", "hits": 0, "base": { "pop": "TPE", "ms": 10 }, "v4": { "verdict": "fail", "ms": 60 } }),
        json!({ "name": "e.example", "provider": "cloudflare", "hits": 0, "base": { "pop": "TPE", "ms": 20 }, "v4": { "verdict": "fail", "ms": 80 } }),
    ];
    st.resolver.cdn().unwrap().with_state(|x| {
        for e in &entries {
            let d: kuroshio_cdn::db::Domain = serde_json::from_value(e.clone()).unwrap();
            x.db.domains.insert(d.name.clone(), d);
        }
    });
    let v = s.public_stats("7d");
    assert_eq!(v["acceleration"]["verifiedSites"], 2);
    assert_eq!(v["acceleration"]["sitesRoutedAbroad"], 2);
    // 兩邊都量到延遲的 3 個網站：150 − 20 = 130、10 − 60 = −50、20 − 80 = −60（ECS 的增益不算，跟 paths 一樣）
    assert_eq!(v["acceleration"]["samples"], 3);
    assert_eq!(v["acceleration"]["medianSavedMs"], -50.0, "多數網站台灣節點比較慢：中位數是負的");
    assert_eq!(
        v["flows"],
        json!([{ "pop": "SJC", "count": 5, "fixed": 5 }, { "pop": "HKG", "count": 1, "fixed": 0 }])
    );
    assert_eq!(v["toPops"], json!({ "TPE": 5 }));
    // 3.8.0：只有台灣。3.8.1：兩邊都是連線延遲，不是整頁的時間
    assert_eq!(
        v["routes"],
        json!([{ "to": "TW", "count": 6, "fromMs": 130.0, "toMs": 4.0, "pops": ["TPE"],
                 "from": [{ "pop": "SJC", "count": 5 }, { "pop": "HKG", "count": 1 }] }])
    );
    assert_eq!(v["crossCdn"]["explored"], 1);
    assert_eq!(v["crossCdn"]["successRate"], 1.0);
    assert_eq!(
        v["crossCdn"]["byTo"],
        json!([{ "provider": "cloudflare", "label": "Cloudflare", "sites": 1 }])
    );
    assert_eq!(
        v["crossCdn"]["byFrom"],
        json!([{ "provider": "fastly", "label": "Fastly", "explored": 1, "ok": 1 }])
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 分享用的 QR 碼：只產生固定的三種內容（這個頁面、DoH 網址、原始碼），不認識的一律當成這個頁面
#[tokio::test]
async fn share_qr_codes() {
    let dir = tmp("qr");
    let (s, _st, _) = site(&config(
        &dir,
        json!({ "about": { "sourceUrl": "https://git.example.org/me/kuroshio" } }),
    ));
    let qr = |t: &str| kuroshio::about::qr_svg(t).unwrap();
    for (q, want) in [
        ("for=site", qr("https://dns.example/")),
        ("for=doh", qr("https://dns.example/dns-query")),
        ("for=source", qr("https://git.example.org/me/kuroshio")),
        ("for=https://evil.example/", qr("https://dns.example/")),
        ("for=", qr("https://dns.example/")),
        ("", qr("https://dns.example/")),
    ] {
        let r = get(&s, &format!("/qr.svg?{q}")).await.unwrap();
        assert_eq!(r.status, 200, "{q}");
        assert_eq!(r.header("content-type"), Some("image/svg+xml"), "{q}");
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
        let body = text(&r);
        assert!(body.contains("<svg"), "{q}");
        assert_eq!(body, want, "{q}");
    }
    assert_ne!(
        text(&get(&s, "/qr.svg?for=doh").await.unwrap()),
        text(&get(&s, "/qr.svg?for=site").await.unwrap())
    );

    // 網頁：分享區、關於（版本與原始碼由 /api/public/info 的 about 帶入，不寫死）
    let html = text(&get(&s, "/").await.unwrap());
    for x in [
        "/qr.svg?for=site",
        "/qr.svg?for=doh",
        "/qr.svg?for=source",
        "GPL-3.0",
        "id=\"abSrc\"",
        "https://dns.example/",
        "rel=\"noopener noreferrer\"",
    ] {
        assert!(html.contains(x), "首頁缺少 {x}");
    }
    let detail = text(&get(&s, "/detail/").await.unwrap());
    for x in ["/qr.svg?for=source", "/api/public/info", "GPL-3.0", "id=\"abSrc\""] {
        assert!(detail.contains(x), "詳細頁缺少 {x}");
    }
    let info = json_of(&get(&s, "/api/public/info").await.unwrap());
    assert_eq!(info["about"]["source"], "https://git.example.org/me/kuroshio");
    assert_eq!(info["about"]["license"], "GPL-3.0-or-later");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 跟 node 版對照
#[test]
fn parity_with_node() {
    let v: Value = serde_json::from_slice(&std::fs::read(root().join("tests/vectors/site/cases.json")).unwrap()).unwrap();
    for c in v["mobileconfig"].as_array().unwrap() {
        let (host, kind) = (c["host"].as_str().unwrap(), c["kind"].as_str().unwrap());
        let x = kuroshio::site::mobileconfig(kind, host, "/dns-query", 443);
        let pick = |key: &str| -> Vec<String> {
            let pat = format!("<key>{key}</key><string>");
            x.match_indices(&pat)
                .map(|(i, _)| {
                    let rest = &x[i + pat.len()..];
                    rest[..rest.find('<').unwrap()].to_string()
                })
                .collect()
        };
        let want = |k: &str| -> Vec<String> { c[k].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect() };
        assert_eq!(pick("PayloadUUID"), want("uuids"), "{host} {kind}");
        assert_eq!(pick("PayloadIdentifier"), want("identifiers"), "{host} {kind}");
        assert_eq!(pick("ServerURL"), want("serverUrl"), "{host} {kind}");
        assert_eq!(pick("ServerName"), want("serverName"), "{host} {kind}");
    }
    for c in v["sites"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        assert_eq!(
            kuroshio::stats::site_of(name).map(Value::from).unwrap_or(Value::Null),
            c["site"],
            "{name}"
        );
    }
    for c in v["groups"].as_array().unwrap() {
        let (a, b) = (ip(c["a"].as_str().unwrap()), ip(c["b"].as_str().unwrap()));
        assert_eq!(
            kuroshio::presence::Key::of(a) == kuroshio::presence::Key::of(b),
            c["same"].as_bool().unwrap(),
            "{a} / {b}"
        );
    }
    let mut ro: Vec<&str> = READ_ONLY.to_vec();
    ro.sort();
    assert_eq!(json!(ro), v["readOnly"]);
}

/// 不可以寫死任何真實網域
#[test]
fn no_hardcoded_domain() {
    for f in [
        "data/site/index.html",
        "data/site/detail.html",
        "crates/kuroshio/src/site.rs",
        "crates/kuroshio/src/presence.rs",
    ] {
        let t = std::fs::read_to_string(root().join(f)).unwrap().to_lowercase();
        assert!(!t.contains("candy"), "{f}");
    }
}

/// 3.5.1：公開頁只抓這一輪整體狀態的弱參照（以前的強參照讓每次重新載入整輪都放不掉）。
/// 這一輪已經結束（重新載入中）時詳細頁的 API 回 503、公開統計是空的，不會出錯
#[tokio::test]
async fn ended_round_answers_reloading() {
    let dir = tmp("ended");
    let (s, st, _) = site(&config(&dir, json!({})));
    let r = get(&s, "/detail/api/status").await.unwrap();
    assert_eq!(r.status, 200, "這一輪還在");
    drop(st);
    let r = get(&s, "/detail/api/status").await.unwrap();
    assert_eq!(r.status, 503);
    let r = get(&s, "/detail/api/public?range=30d").await.unwrap();
    assert_eq!(json_of(&r), json!({}));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 3.5.3：對外開放（公開頁、DoH 都開、有網域）時，詳細頁不用猜得到的預設路徑：第一次產生隨機路徑、存在快照目錄、
/// 重新啟動沿用；唯讀 API 再收斂（網域排行照 site.minClients、CDN 網域資料庫不開放、追蹤不回報快取）。
/// 沒對外開放時照舊用 /detail
#[tokio::test]
async fn public_detail_uses_random_path_and_hides_activity() {
    let dir = tmp("public-detail");
    let file = dir.join("state").join(kuroshio::site::DETAIL_PATH_FILE);
    // 沒對外開放（DoH 沒開）：照舊 /detail，不產生檔案
    let (s, _st, _) = site(&config(&dir, json!({})));
    assert_eq!(s.detail_path(), "/detail");
    assert_eq!(get(&s, "/detail/").await.unwrap().status, 200);
    assert!(!file.exists());

    let cfg = config(&dir, json!({ "listen": { "doh": { "enabled": true } } }));
    let (s, st, _) = site(&cfg);
    let dp = s.detail_path().to_string();
    assert!(dp.starts_with("/d-") && dp.len() == 19, "{dp}");
    assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), dp, "存在快照目錄");
    // 預設路徑不再是詳細頁
    for p in ["/detail", "/detail/", "/detail/api/status", "/detail/api/cdn/domains"] {
        assert_eq!(get(&s, p).await.unwrap().status, 404, "{p}");
    }
    let page = get(&s, &format!("{dp}/")).await.unwrap();
    assert_eq!(page.status, 200);
    assert!(text(&page).contains("'domains,crosscdn'"), "詳細頁不顯示 CDN 網域資料庫");
    // 重新啟動（重新建立）沿用同一個路徑；同一個設定的其他地方（cmd 的網址）也一樣
    let (s2, _st2, _) = site(&cfg);
    assert_eq!(s2.detail_path(), dp);
    assert_eq!(kuroshio::site::effective_detail_path(&cfg).path, dp);
    // 自己填了 /detail 也一樣換成隨機路徑；填了別的照用
    let mut own = cfg.clone();
    own["site"]["detailPath"] = json!("/detail");
    assert_eq!(kuroshio::site::effective_detail_path(&own).path, dp);
    own["site"]["detailPath"] = json!("/my-own-long-path-77");
    assert_eq!(kuroshio::site::effective_detail_path(&own).path, "/my-own-long-path-77");
    assert!(kuroshio::site::regenerate_detail_path(&own).is_none(), "自己設的路徑不重新產生");

    // 管理 API 的狀態帶完整網址（管理頁顯示）
    let _ = st.resolver.site.set(s.clone());
    let raw = kuroshio::admin::route(&st, "/api/status", &Default::default()).await.body;
    let url = raw["site"]["detailUrl"].as_str().unwrap();
    assert!(url.starts_with("https://dns.example") && url.ends_with(&format!("{dp}/")), "{url}");
    assert_eq!(
        (raw["site"]["public"].as_bool(), raw["site"]["detailRandom"].as_bool()),
        (Some(true), Some(true))
    );

    // 網域排行套用 site.minClients（對外開放 auto = 2）：只有一個人去過的不列
    let (a, b) = (ip("203.0.113.1"), ip("203.0.113.2"));
    for c in [a, b] {
        st.resolver.stats.query_name("www.example.com", c);
        st.resolver.stats.site("www.example.com", c);
    }
    st.resolver.stats.query_name("lonely.example.net", a);
    st.resolver.stats.site("lonely.example.net", a);
    let r = get(&s, &format!("{dp}/api/status")).await.unwrap();
    assert_eq!(r.status, 200);
    let v = json_of(&r);
    let names: Vec<&str> = v["stats"]["topDomains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert!(!names.is_empty() && names.iter().all(|n| n.contains("example.com")), "{names:?}");
    assert!(!text(&r).contains("lonely"), "只有一台裝置去過的網站不列");
    assert!(!text(&r).contains("203.0.113.1"), "用戶端照舊打馬賽克");
    // 管理 API 照舊是完整的排行
    let raw = kuroshio::admin::route(&st, "/api/status", &Default::default()).await.body;
    assert!(raw["stats"]["topDomains"].to_string().contains("lonely.example.net"));

    // CDN 網域資料庫不開放（管理 API 照舊）
    let r = get(&s, &format!("{dp}/api/cdn/domains?limit=5")).await.unwrap();
    assert_eq!(r.status, 404);
    assert_eq!(json_of(&r), json!({ "error": "not found" }));
    // 追蹤：不回報快取與網域資料庫的紀錄（看得出最近有沒有人查過）
    let r = get(&s, &format!("{dp}/api/trace?name=www.example.com")).await.unwrap();
    assert_eq!(r.status, 200);
    let v = json_of(&r);
    assert!(v.get("cache").is_none() && v.get("cdnDb").is_none(), "{v}");
    assert!(v.get("upstreams").is_some());

    // 重新產生：換一個新的，重新建立後生效
    let n = kuroshio::site::regenerate_detail_path(&cfg).unwrap();
    assert_ne!(n, dp);
    let (s3, _st3, _) = site(&cfg);
    assert_eq!(s3.detail_path(), n);
    assert_eq!(get(&s3, &format!("{dp}/")).await.unwrap().status, 404, "舊的隨機路徑失效");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 3.8.0：線路與服務（`/line`、`/api/public/line`、詳細頁）
fn site_with_line(dir: &std::path::Path, over: Value) -> (Arc<Site>, Arc<AppState>) {
    let mut o = json!({ "cdn": { "enabled": true } });
    kuroshio_config::merge(&mut o, &over);
    let cfg = config(dir, o);
    let mut st = Arc::into_inner(state(&cfg)).unwrap();
    let net: Arc<dyn kuroshio_cdn::Net> = Arc::new(kuroshio_cdn::RealNet::new(st.resolver.iprank.clone()));
    let cdn = kuroshio_cdn::Cdn::load(&cfg, kuroshio_cdn::Paths::new(dir.join("state"), dir.join("data")), net);
    st.line = kuroshio::linewatch::LineHub::new(&cfg, &st.resolver, &cdn, &st.persister);
    let st = Arc::new(st);
    (Site::new(&cfg, st.clone(), None).expect("site.enabled"), st)
}

#[tokio::test]
async fn line_page_and_api() {
    let dir = tmp("line");
    let (s, st) = site_with_line(&dir, json!({}));
    let r = get(&s, "/line").await.unwrap();
    assert_eq!((r.status, r.header("content-type")), (200, Some("text/html; charset=utf-8")));
    assert!(!text(&r).contains("{{"), "佔位字都換掉");
    for range in ["24h", "7d", "30d", "nonsense"] {
        let r = get(&s, &format!("/api/public/line?range={range}")).await.unwrap();
        let v = json_of(&r);
        assert_eq!((r.status, &v["enabled"]), (200, &json!(true)));
        assert_eq!(v["range"], if range == "nonsense" { "24h" } else { range });
        assert!(v["sources"].as_array().unwrap().len() > 10);
        // 後台有的公開頁都有（3.8.0）
        for k in ["tracked", "routes", "speeds", "alert", "budget", "ext", "web"] {
            assert!(v.get(k).is_some(), "{k}：{v}");
        }
    }
    // 詳細頁給的也是公開的那一份
    let v = json_of(&get(&s, "/detail/api/linewatch?range=7d").await.unwrap());
    assert_eq!((&v["enabled"], &v["range"]), (&json!(true), &json!("7d")));
    assert!(v["tracked"].is_array() && v["ext"]["atlas"].is_null(), "{v}");
    let q = [("range".to_string(), "30d".to_string())].into_iter().collect();
    let a = kuroshio::admin::route(&st, "/api/linewatch", &q).await.body;
    assert!(a["tracked"].is_array() && a["ext"].is_object() && a["range"] == "30d");
    let status = kuroshio::admin::route(&st, "/api/status", &Default::default()).await.body;
    assert_eq!(status["linewatch"]["enabled"], true);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn line_off_or_private() {
    // 不公開：沒有這一頁，API 回 200、`enabled: false`（首頁就不顯示）；後台照樣看得到
    let dir = tmp("line-private");
    let (s, st) = site_with_line(&dir, json!({ "linewatch": { "public": false } }));
    assert_eq!(get(&s, "/line").await.unwrap().status, 404);
    let r = get(&s, "/api/public/line").await.unwrap();
    assert_eq!((r.status, json_of(&r)), (200, json!({ "enabled": false })));
    assert_eq!(
        kuroshio::admin::route(&st, "/api/linewatch", &Default::default()).await.body["enabled"],
        true
    );
    std::fs::remove_dir_all(&dir).unwrap();
    // 關掉：三個地方都說沒開
    let dir = tmp("line-off");
    let (s, st) = site_with_line(&dir, json!({ "linewatch": { "enabled": false } }));
    assert!(st.line.is_none());
    assert_eq!(get(&s, "/line").await.unwrap().status, 404);
    for p in ["/api/public/line", "/detail/api/linewatch"] {
        assert_eq!(json_of(&get(&s, p).await.unwrap()), json!({ "enabled": false }), "{p}");
    }
    let a = kuroshio::admin::route(&st, "/api/linewatch", &Default::default()).await;
    assert_eq!((a.code, a.body), (200, json!({ "enabled": false })));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 3.8.0：對外開放的詳細頁不說只給區網的自訂網域對應（有哪些、指到哪裡、哪一筆寫錯）
#[tokio::test]
async fn public_detail_hides_lan_only_rewrites() {
    let dir = tmp("public-rewrites");
    let rewrites = json!([
        { "domain": "nas.example.com", "answer": "192.168.1.2" },
        { "domain": "www.example.com", "answer": "192.168.1.2" },
        { "domain": "typo.example.com", "answer": "not an address!" },
    ]);
    for (doh, open) in [(true, false), (true, true), (false, false)] {
        let cfg = config(
            &dir,
            json!({ "listen": { "doh": { "enabled": doh } }, "rewrites": rewrites, "rewritesPublic": open }),
        );
        let (s, st, _) = site(&cfg);
        let dp = s.detail_path().to_string();
        let trace = json_of(&get(&s, &format!("{dp}/api/trace?name=nas.example.com")).await.unwrap());
        let status = text(&get(&s, &format!("{dp}/api/status")).await.unwrap()).to_string();
        let shown = !doh || open;
        assert_eq!(trace.get("rewrite").is_some_and(|r| !r.is_null()), shown, "{trace}");
        assert_eq!(trace.to_string().contains("192.168.1.2"), shown);
        assert_eq!(status.contains("typo.example.com"), shown, "對外 {doh}、對應也對外 {open}");
        // 管理 API 一直看得到
        let raw = kuroshio::admin::route(&st, "/api/status", &Default::default()).await.body;
        assert!(raw["warnings"].to_string().contains("typo.example.com"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 地圖的國家切換（3.8.0）：換到鄰近國家的依機房代碼或網段分開計，認不出來的歸「other」；不含網域與 IP
#[tokio::test]
async fn nearby_countries_are_counted_apart_from_taiwan() {
    let dir = tmp("near-country");
    let cfg = config(&dir, json!({ "cdn": { "enabled": true } }));
    let (s, st, _) = site(&cfg);
    let net: Arc<dyn kuroshio_cdn::Net> = Arc::new(kuroshio_cdn::RealNet::new(st.resolver.iprank.clone()));
    let paths = kuroshio_cdn::Paths::new(dir.join("state"), dir.join("data"));
    st.resolver.set_cdn(Some(kuroshio_cdn::Cdn::load(&cfg, paths, net)));
    let put = |name: &str, hits: u64, base: Value, ecs: Value| {
        let x = json!({ "name": name, "provider": "cloudfront", "hits": hits, "base": base, "ecs": ecs });
        let x: kuroshio_cdn::db::Domain = serde_json::from_value(x).unwrap();
        st.resolver.cdn().unwrap().with_state(|t| t.db.domains.insert(x.name.clone(), x));
    };
    assert_eq!(s.public_stats("today")["routes"], json!([]), "完全沒有資料");
    let ecs = |near: bool, pop: Option<&str>, net: &str, orig: f64, now: f64| json!({ "verdict": "ok", "near": near, "pop": pop, "subnet": net, "ips4": ["192.0.2.9"], "origMs": orig, "ecsMs": now });
    let lax = json!({ "pop": "LAX", "ms": 140 });
    put(
        "a.example.com",
        30,
        lax.clone(),
        ecs(true, Some("NRT"), "60.56.0.0/24", 140.0, 34.0),
    );
    put(
        "b.example.com",
        10,
        lax.clone(),
        ecs(true, Some("KIX"), "60.56.0.0/24", 180.0, 38.0),
    );
    put("c.example.com", 20, json!({}), ecs(true, None, "219.76.0.0/24", 90.0, 22.0));
    put("d.example.com", 4, lax.clone(), ecs(true, None, "192.0.2.0/24", 150.0, 40.0));
    put(
        "e.example.com",
        3,
        lax.clone(),
        ecs(false, Some("TPE"), "198.51.100.0/24", 130.0, 6.0),
    );
    // 沒有換成功的、本來就在台灣的不算
    put("f.example.com", 99, lax.clone(), json!({ "verdict": "fail" }));
    put(
        "g.example.com",
        99,
        json!({ "pop": "TPE", "ms": 5 }),
        ecs(false, None, "198.51.100.0/24", 30.0, 5.0),
    );
    let v = s.public_stats("7d");
    assert_eq!(
        v["routes"],
        json!([
            { "to": "TW", "count": 3, "fromMs": 130.0, "toMs": 6.0, "pops": ["TPE"], "from": [{ "pop": "LAX", "count": 3 }] },
            { "to": "JP", "count": 40, "fromMs": 150.0, "toMs": 35.0, "pops": ["NRT", "KIX"], "from": [{ "pop": "LAX", "count": 40 }] },
            { "to": "HK", "count": 20, "fromMs": 90.0, "toMs": 22.0, "pops": [], "from": [] },
            { "to": "other", "count": 4, "fromMs": 150.0, "toMs": 40.0, "pops": [], "from": [{ "pop": "LAX", "count": 4 }] },
        ])
    );
    let t = v["routes"].to_string();
    assert!(
        !t.contains("example") && !t.contains("192.0.2") && !t.contains("219.76"),
        "不含網域與 IP：{t}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
