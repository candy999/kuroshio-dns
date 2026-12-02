//! DNS 業者（3.6.0 P2、P3）：本機模擬 deSEC 與 DuckDNS 的 API（加上 /cdn-cgi/trace）
//!
//! - deSEC：找網域、讀不到就建立、多 IP 一整組、一樣不寫、IP 換了整組換、一族關掉刪整組、TTL、HTTPS 記錄、TXT、429
//! - DuckDNS：單一出口、多出口只發布第一個、KO、NOCHANGE、關掉 IPv6 的清除再寫回、TXT、名稱檢查
//! - token 不出現在錯誤訊息、狀態、日誌

use kuroshio::ddns::{Config, Ddns, IfaceSel};
use kuroshio::dnsprov::{Provider, RType};
use kuroshio::netif::{Addr, Iface, Scope};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Handler = Arc<dyn Fn(&str, &str, &str, &[u8]) -> (u16, String, String) + Send + Sync>;

/// 最簡單的 HTTP/1.1 伺服器：每個請求交給 `h(方法, 路徑, 標頭, 內容)`，回（狀態碼, 另外的標頭, 內容）
async fn serve(h: Handler) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    buf.push(b[0]);
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).await.unwrap();
                let mut p = head.split_whitespace();
                let (method, path) = (p.next().unwrap().to_string(), p.next().unwrap().to_string());
                let (code, extra, resp) = h(&method, &path, &head, &body);
                let out = format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: {}\r\n\r\n{resp}", resp.len());
                let _ = s.write_all(out.as_bytes()).await;
            });
        }
    });
    addr
}

fn iface(name: &str, addrs: &[&str]) -> Iface {
    Iface {
        name: name.into(),
        label: name.into(),
        up: true,
        addrs: addrs
            .iter()
            .map(|ip| Addr {
                ip: ip.parse().unwrap(),
                scope: Scope::Public,
                temporary: false,
                deprecated: false,
            })
            .collect(),
    }
}

type Nics = Arc<Mutex<Vec<Iface>>>;

fn ddns_with(c: Config, nics: &Nics) -> Arc<Ddns> {
    let n = nics.clone();
    Ddns::with_netif(c, Arc::new(move || n.lock().unwrap().clone()))
}

/// 讀網卡的設定（不用連線偵測）
fn iface_cfg(provider: &str, addr: SocketAddr, api: &str, names: &[&str]) -> Config {
    Config {
        provider: provider.into(),
        api_token: TOKEN.into(),
        records: vec![RECORD.into()],
        api: format!("http://{addr}{api}"),
        ip_source: "interface".into(),
        interfaces: names.iter().map(|n| IfaceSel::both(n)).collect(),
        ..Default::default()
    }
}

/// 一定不能出現在任何訊息裡的 token
const TOKEN: &str = "TOKEN-c2VjcmV0LXZhbHVl";
const RECORD: &str = "example.dedyn.io";

fn no_token(v: &Value) {
    assert!(!v.to_string().contains(TOKEN), "token 不能出現在狀態裡：{v}");
}

// ---------------- deSEC ----------------

#[derive(Default)]
struct Desec {
    /// （子名稱, 類型）→（TTL, 記錄）
    rrsets: BTreeMap<(String, String), (u64, Vec<String>)>,
    calls: Vec<String>,
    /// 寫入回 429（帶這個 Retry-After）
    throttle: Option<u32>,
}

impl Desec {
    fn writes(&self) -> usize {
        self.calls.iter().filter(|c| !c.starts_with("GET ")).count()
    }
    fn set(&self, sub: &str, t: &str) -> Option<(u64, Vec<String>)> {
        self.rrsets.get(&(sub.to_string(), t.to_string())).cloned()
    }
}

async fn desec_mock(st: Arc<Mutex<Desec>>) -> SocketAddr {
    serve(Arc::new(move |method, path, head, body| {
        assert!(head.contains(&format!("Authorization: Token {TOKEN}")), "要帶 token：{head}");
        let mut st = st.lock().unwrap();
        st.calls.push(format!("{method} {}", path.split('?').next().unwrap()));
        if let Some(q) = path.strip_prefix("/domains/?owns_qname=") {
            let found = q == RECORD || q.ends_with(".example.dedyn.io");
            let v = if found {
                json!([{ "name": "example.dedyn.io", "minimum_ttl": 60 }])
            } else {
                json!([])
            };
            return (200, String::new(), v.to_string());
        }
        let rest = path.strip_prefix("/domains/example.dedyn.io/rrsets/").expect(path);
        let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
        let key = (parts[0].to_string(), parts[1].to_string());
        if method != "GET" {
            if let Some(t) = st.throttle {
                return (
                    429,
                    format!("Retry-After: {t}\r\n"),
                    json!({ "detail": "Request was throttled." }).to_string(),
                );
            }
        }
        match method {
            "GET" => match st.rrsets.get(&key) {
                None => (404, String::new(), json!({ "detail": "Not found." }).to_string()),
                Some((ttl, recs)) => (200, String::new(), json!({ "ttl": ttl, "records": recs }).to_string()),
            },
            "PUT" => {
                let v: Value = serde_json::from_slice(body).unwrap();
                let recs: Vec<String> = v["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
                assert!(!recs.is_empty(), "空的一整組要用 DELETE");
                st.rrsets.insert(key, (v["ttl"].as_u64().unwrap(), recs));
                (200, String::new(), v.to_string())
            }
            "DELETE" => {
                st.rrsets.remove(&key);
                (204, String::new(), String::new())
            }
            m => panic!("{m}"),
        }
    }))
    .await
}

/// 找網域、讀不到（404）就建立、多 IP 一整組、一樣不寫、IP 換了整組換、TTL 用網域的最小值
#[tokio::test]
async fn desec_ddns_record_set() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan1", &["203.0.113.5"]), iface("wan2", &["198.51.100.7"])]));
    let mut c = iface_cfg("desec", addr, "", &["wan1", "wan2"]);
    c.records = vec![RECORD.into(), "home.example.dedyn.io".into()];
    c.proxied = true;
    let d = ddns_with(c, &nics);
    let r = d.update(false).await;
    no_token(&r);
    assert_eq!(r["provider"], "desec");
    assert_eq!(r["caps"]["ownerMark"], false);
    assert_eq!(r["skipped"], json!([{ "what": "proxied", "note": "deSEC 沒有代理功能，已略過" }]));
    {
        let s = st.lock().unwrap();
        assert_eq!(
            s.set("@", "A"),
            Some((60, vec!["198.51.100.7".into(), "203.0.113.5".into()])),
            "網域本身寫 @"
        );
        assert_eq!(s.set("home", "A"), Some((60, vec!["198.51.100.7".into(), "203.0.113.5".into()])));
        assert_eq!(s.writes(), 2, "每個名稱一次整組 PUT");
        assert_eq!(s.calls.iter().filter(|c| *c == "GET /domains/").count(), 2, "所屬的網域找過就記住");
    }
    let recs = r["records"].as_array().unwrap();
    assert_eq!(recs.iter().filter(|x| x["action"] == "created").count(), 4, "{r}");
    assert!(recs.iter().all(|x| x["ttl"] == 60), "狀態寫出實際用的 TTL：{r}");

    // 一樣：不寫（強制確認也只讀）
    let n = st.lock().unwrap().writes();
    let r = d.update(true).await;
    assert!(r["records"].as_array().unwrap().iter().all(|x| x["action"] == "unchanged"), "{r}");
    assert_eq!(st.lock().unwrap().writes(), n);

    // wan1 換 IP：整組換（一次 PUT）
    nics.lock().unwrap()[0] = iface("wan1", &["203.0.113.88"]);
    d.update(false).await;
    {
        let s = st.lock().unwrap();
        assert_eq!(s.set("@", "A").unwrap().1, vec!["198.51.100.7", "203.0.113.88"]);
        assert_eq!(s.writes(), n + 2);
    }

    // TTL：有填時取 max(填的, 最小 TTL)
    for (ttl, want) in [(30u64, 60u64), (300, 300)] {
        let mut c = iface_cfg("desec", addr, "", &["wan1", "wan2"]);
        c.ttl = ttl;
        let r = ddns_with(c, &nics).update(false).await;
        assert_eq!(st.lock().unwrap().set("@", "A").unwrap().0, want, "ttl {ttl}：{r}");
    }
}

/// 一族關掉時刪掉整組；別的名稱、別的類型不碰
#[tokio::test]
async fn desec_family_off_deletes_set() {
    let st = Arc::new(Mutex::new(Desec::default()));
    st.lock()
        .unwrap()
        .rrsets
        .insert(("@".into(), "TXT".into()), (3600, vec!["\"v=spf1 -all\"".into()]));
    let addr = desec_mock(st.clone()).await;
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan", &["203.0.113.5", "2001:db8::5"])]));
    let mut c = iface_cfg("desec", addr, "", &["wan"]);
    c.ipv6 = true;
    ddns_with(c.clone(), &nics).update(false).await;
    assert_eq!(st.lock().unwrap().set("@", "AAAA").unwrap().1, vec!["2001:db8::5"]);
    c.ipv6 = false;
    let r = ddns_with(c, &nics).update(false).await;
    let aaaa: Vec<&Value> = r["records"].as_array().unwrap().iter().filter(|x| x["type"] == "AAAA").collect();
    assert_eq!(aaaa.len(), 1);
    assert_eq!(aaaa[0]["action"], "deleted");
    let s = st.lock().unwrap();
    assert!(s.set("@", "AAAA").is_none(), "整組刪除");
    assert!(s.calls.contains(&"DELETE /domains/example.dedyn.io/rrsets/@/AAAA/".to_string()));
    assert_eq!(s.set("@", "A").unwrap().1, vec!["203.0.113.5"]);
    assert_eq!(s.set("@", "TXT").unwrap().1, vec!["\"v=spf1 -all\""], "別的類型不碰");
}

/// HTTPS 記錄：DoH 在 443 寫在網域本身；其他埠寫在 `_<埠>._https`；一樣不寫
#[tokio::test]
async fn desec_https_records() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan", &["203.0.113.5"])]));
    let mut c = iface_cfg("desec", addr, "", &["wan"]);
    c.https_record = Some(RECORD.into());
    let r = ddns_with(c.clone(), &nics).update(false).await;
    let h = r["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["type"] == "HTTPS")
        .unwrap()
        .clone();
    assert_eq!(h["action"], "created", "{r}");
    assert_eq!(
        st.lock().unwrap().set("@", "HTTPS"),
        Some((300, vec!["1 . alpn=\"h3,h2\"".to_string()]))
    );
    let r = ddns_with(c.clone(), &nics).update(true).await;
    let h = r["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["type"] == "HTTPS")
        .unwrap()
        .clone();
    assert_eq!(h["action"], "unchanged");
    c.https_ports = (8443, 8443);
    ddns_with(c, &nics).update(false).await;
    assert_eq!(
        st.lock().unwrap().set("_8443._https", "HTTPS").unwrap().1,
        vec!["1 example.dedyn.io. alpn=\"h3,h2\" port=8443"]
    );
}

/// ACME 的 TXT：加入既有的組（加雙引號）、刪除只拿掉自己的，剩下空的就刪整組
#[tokio::test]
async fn desec_txt() {
    let st = Arc::new(Mutex::new(Desec::default()));
    st.lock()
        .unwrap()
        .rrsets
        .insert(("_acme-challenge".into(), "TXT".into()), (3600, vec!["\"other\"".into()]));
    let addr = desec_mock(st.clone()).await;
    let p = Provider::new("desec", &format!("http://{addr}"), TOKEN, "", None).unwrap();
    let name = "_acme-challenge.example.dedyn.io";
    let h1 = p.add_txt(name, "value-1").await.unwrap();
    let h2 = p.add_txt(name, "value-2").await.unwrap();
    assert_eq!(
        st.lock().unwrap().set("_acme-challenge", "TXT"),
        Some((60, vec!["\"other\"".into(), "\"value-1\"".into(), "\"value-2\"".into()])),
        "同一個名稱兩個驗證值（網域本身與萬用字元），TTL 用最小值"
    );
    p.remove_txt(&h1).await.unwrap();
    p.remove_txt(&h2).await.unwrap();
    assert_eq!(st.lock().unwrap().set("_acme-challenge", "TXT").unwrap().1, vec!["\"other\""]);
    // 只有自己的：刪掉之後整組刪除
    let h = p.add_txt("_acme-challenge.home.example.dedyn.io", "v").await.unwrap();
    p.remove_txt(&h).await.unwrap();
    assert!(st.lock().unwrap().set("_acme-challenge.home", "TXT").is_none());
    assert!(st
        .lock()
        .unwrap()
        .calls
        .contains(&"DELETE /domains/example.dedyn.io/rrsets/_acme-challenge.home/TXT/".to_string()));
}

/// 429 照 Retry-After；找不到網域的錯誤寫清楚；token 不出現在錯誤訊息與狀態
#[tokio::test]
async fn desec_errors_and_throttle() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan", &["203.0.113.5"])]));
    let mut c = iface_cfg("desec", addr, "", &["wan"]);
    c.records = vec!["home.example.net".into()];
    let r = ddns_with(c, &nics).update(false).await;
    no_token(&r);
    assert_eq!(
        r["records"][0]["error"],
        "這個 deSEC 帳號沒有 home.example.net 所屬的網域（請確認名稱與 token）"
    );

    st.lock().unwrap().throttle = Some(120);
    let d = ddns_with(iface_cfg("desec", addr, "", &["wan"]), &nics);
    let r = d.update(false).await;
    no_token(&r);
    assert!(r["throttledUntil"].as_u64().is_some(), "{r}");
    assert!(r["records"][0]["error"].as_str().unwrap().contains("120 秒後再試"), "{r}");
    st.lock().unwrap().throttle = None;
    let n = st.lock().unwrap().calls.len();
    d.update(true).await;
    // ACME 用同一個網址：一樣延後
    let p = Provider::new("desec", &format!("http://{addr}"), TOKEN, "", None).unwrap();
    let e = p.add_txt("_acme-challenge.example.dedyn.io", "x").await.unwrap_err();
    assert!(e.to_string().contains("業者限制請求頻率"));
    assert_eq!(st.lock().unwrap().calls.len(), n, "120 秒內沒有任何請求");
}

// ---------------- DuckDNS ----------------

#[derive(Default)]
struct Duck {
    /// 名稱 →（IPv4, IPv6, TXT）
    names: HashMap<String, (String, String, String)>,
    /// 每次呼叫的查詢參數（token 換成 *）
    calls: Vec<String>,
    /// /trace 回的 IP
    ip: String,
}

fn q<'a>(path: &'a str, k: &str) -> Option<&'a str> {
    path.split_once('?')?.1.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}=")))
}

async fn duck_mock(st: Arc<Mutex<Duck>>) -> SocketAddr {
    serve(Arc::new(move |_method, path, _head, _body| {
        let mut st = st.lock().unwrap();
        if path == "/trace" {
            return (200, String::new(), format!("ip={}\n", st.ip));
        }
        assert!(path.starts_with("/update?"), "{path}");
        st.calls.push(path.split_once('?').unwrap().1.replace(TOKEN, "*"));
        let d = q(path, "domains").unwrap().to_string();
        if q(path, "token") != Some(TOKEN) || !d.starts_with("example") {
            return (200, String::new(), "KO".into());
        }
        let e = st.names.entry(d).or_default();
        let before = e.clone();
        if q(path, "clear") == Some("true") {
            if q(path, "txt").is_some() {
                e.2.clear();
            } else {
                *e = (String::new(), String::new(), e.2.clone());
            }
        } else if let Some(t) = q(path, "txt") {
            e.2 = t.to_string();
        } else {
            if let Some(ip) = q(path, "ip") {
                e.0 = ip.to_string();
            }
            if let Some(ip) = q(path, "ipv6") {
                e.1 = ip.to_string();
            }
        }
        let tag = if *e == before { "NOCHANGE" } else { "UPDATED" };
        (200, String::new(), format!("OK\n{}\n{}\n{tag}", e.0, e.1))
    }))
    .await
}

fn duck_cfg(addr: SocketAddr, names: &[&str]) -> Config {
    let mut c = iface_cfg("duckdns", addr, "/update", names);
    c.records = vec!["example.duckdns.org".into()];
    c
}

/// 單一出口：web 偵測、更新、NOCHANGE；KO；名稱不在 duckdns.org 底下
#[tokio::test]
async fn duckdns_single_egress() {
    let st = Arc::new(Mutex::new(Duck {
        ip: "203.0.113.5".into(),
        ..Default::default()
    }));
    let addr = duck_mock(st.clone()).await;
    let c = Config {
        provider: "duckdns".into(),
        api_token: TOKEN.into(),
        records: vec!["example.duckdns.org".into()],
        url4: format!("http://{addr}/trace"),
        url6: format!("http://{addr}/trace"),
        api: format!("http://{addr}/update"),
        https_record: Some("example.duckdns.org".into()),
        ..Default::default()
    };
    let d = Ddns::new(c.clone());
    let r = d.update(false).await;
    no_token(&r);
    assert_eq!(r["records"][0]["action"], "updated", "{r}");
    assert_eq!(r["caps"]["readBack"], false);
    assert_eq!(r["skipped"][0]["what"], "httpsRecord");
    assert_eq!(st.lock().unwrap().calls, ["domains=example&token=*&ip=203.0.113.5&verbose=true"]);
    // 沒變：不呼叫；強制確認：NOCHANGE
    d.update(false).await;
    assert_eq!(st.lock().unwrap().calls.len(), 1);
    let r = d.update(true).await;
    assert_eq!(r["records"][0]["action"], "unchanged");
    // 更深一層的名稱：跟 example.duckdns.org 是同一個
    let mut deep = c.clone();
    deep.records = vec!["a.example.duckdns.org".into()];
    Ddns::new(deep).update(false).await;
    assert!(st.lock().unwrap().calls.last().unwrap().starts_with("domains=example&"));

    // KO：token 不對
    let mut bad = c.clone();
    bad.api_token = "WRONG-TOKEN-value".into();
    let r = Ddns::new(bad).update(false).await;
    assert_eq!(r["records"][0]["error"], "DuckDNS 拒絕更新（名稱或 token 不對）");
    assert!(!r.to_string().contains("WRONG-TOKEN-value"));
    // 不是 duckdns.org 底下的名稱
    let mut other = c;
    other.records = vec!["home.example.com".into()];
    let r = Ddns::new(other).update(false).await;
    assert_eq!(r["records"][0]["error"], "DuckDNS 只能更新 duckdns.org 底下的名稱");
}

/// 多出口只發布第一個（預設路由 / 清單裡第一個偵測成功的），其他寫進 skipped
#[tokio::test]
async fn duckdns_multi_egress_publishes_first() {
    let st = Arc::new(Mutex::new(Duck::default()));
    let addr = duck_mock(st.clone()).await;
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan1", &["203.0.113.5"]), iface("wan2", &["198.51.100.7"])]));
    let r = ddns_with(duck_cfg(addr, &["wan1", "wan2"]), &nics).update(false).await;
    assert_eq!(r["ips4"], json!(["203.0.113.5"]));
    assert_eq!(r["sources"].as_array().unwrap().len(), 2);
    assert_eq!(
        r["skipped"],
        json!([{ "what": "multiIp", "note": "DuckDNS 只能放一個 IPv4，其他出口沒有發布（只發布 203.0.113.5）" }])
    );
    assert_eq!(st.lock().unwrap().names["example"].0, "203.0.113.5");
    // 第一個不見了：換成下一個偵測成功的
    nics.lock().unwrap().remove(0);
    let r = ddns_with(duck_cfg(addr, &["wan1", "wan2"]), &nics).update(false).await;
    assert_eq!(r["ips4"], json!(["198.51.100.7"]));
    assert_eq!(r["skipped"], json!([]));
}

/// 關掉 IPv6：上次是黑潮發布的 AAAA 才清（clear=true 再寫回 IPv4），只做一次；日誌與狀態不含 token
#[tokio::test]
async fn duckdns_ipv6_off_clears_and_rewrites() {
    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || Writer(sink.clone()))
            .with_ansi(false)
            .finish(),
    );
    let st = Arc::new(Mutex::new(Duck::default()));
    let addr = duck_mock(st.clone()).await;
    let dir = std::env::temp_dir().join(format!("kuroshio-duck-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let nics: Nics = Arc::new(Mutex::new(vec![iface("wan", &["203.0.113.5", "2001:db8::5"])]));
    let mut c = duck_cfg(addr, &["wan"]);
    c.state_dir = Some(dir.clone());
    c.ipv6 = true;
    let r = ddns_with(c.clone(), &nics).update(false).await;
    no_token(&r);
    assert_eq!(
        st.lock().unwrap().calls,
        [
            "domains=example&token=*&ip=203.0.113.5&verbose=true",
            "domains=example&token=*&ip=203.0.113.5&ipv6=2001:db8::5&verbose=true",
        ],
        "AAAA 同時帶上 IPv4，不讓 DuckDNS 自己猜"
    );
    // 重新載入（新的 Ddns）、IPv6 關掉：清掉兩筆，緊接著寫回 IPv4
    c.ipv6 = false;
    st.lock().unwrap().calls.clear();
    let r = ddns_with(c.clone(), &nics).update(false).await;
    no_token(&r);
    let aaaa: Vec<&Value> = r["records"].as_array().unwrap().iter().filter(|x| x["type"] == "AAAA").collect();
    assert_eq!(aaaa[0]["action"], "deleted");
    assert_eq!(st.lock().unwrap().names["example"].0, "203.0.113.5");
    assert_eq!(st.lock().unwrap().names["example"].1, "", "AAAA 清掉了");
    let calls = st.lock().unwrap().calls.clone();
    assert_eq!(calls[0], "domains=example&token=*&ip=203.0.113.5&verbose=true", "A 這一輪照常確認");
    assert_eq!(calls[1], "domains=example&token=*&clear=true&verbose=true");
    assert_eq!(calls[2], "domains=example&token=*&ip=203.0.113.5&verbose=true");
    // 再重新載入一次：已經清過，不再清
    st.lock().unwrap().calls.clear();
    ddns_with(c, &nics).update(false).await;
    assert!(!st.lock().unwrap().calls.iter().any(|x| x.contains("clear=true")));
    let text = String::from_utf8_lossy(&logs.lock().unwrap()).to_string();
    assert!(
        text.contains("清掉 DuckDNS 上 example.duckdns.org 的 AAAA 記錄 2001:db8::5"),
        "{text}"
    );
    assert!(!text.contains(TOKEN), "日誌不含 token");
    let saved = std::fs::read_to_string(dir.join("ddns-duckdns.json")).unwrap();
    assert!(!saved.contains(TOKEN), "記住的發布狀態不含 token");
    let _ = std::fs::remove_dir_all(&dir);
}

/// ACME 的 TXT：新增、刪除；連不上時錯誤訊息只寫 /update
#[tokio::test]
async fn duckdns_txt_and_errors() {
    let st = Arc::new(Mutex::new(Duck::default()));
    let addr = duck_mock(st.clone()).await;
    let p = Provider::new("duckdns", &format!("http://{addr}/update"), TOKEN, "", None).unwrap();
    assert!(!p.caps().multi_ip && !p.caps().https_record && p.caps().txt);
    let h = p.add_txt("_acme-challenge.example.duckdns.org", "dns-value").await.unwrap();
    assert_eq!(st.lock().unwrap().names["example"].2, "dns-value");
    p.remove_txt(&h).await.unwrap();
    assert_eq!(st.lock().unwrap().names["example"].2, "");
    assert_eq!(
        st.lock().unwrap().calls,
        [
            "domains=example&token=*&txt=dns-value&verbose=true",
            "domains=example&token=*&txt=&clear=true",
        ]
    );
    assert!(p.read("example.duckdns.org", RType::A).await.unwrap().is_none(), "沒有讀取的 API");
    // 連不上：錯誤訊息只寫 /update，不寫完整網址（token 在查詢字串裡）
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let p = Provider::new("duckdns", &format!("http://{dead}/update"), TOKEN, "", None).unwrap();
    let e = format!("{:#}", p.add_txt("_acme-challenge.example.duckdns.org", "v").await.unwrap_err());
    assert!(e.starts_with("DuckDNS GET /update："), "{e}");
    assert!(!e.contains(TOKEN), "{e}");
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
