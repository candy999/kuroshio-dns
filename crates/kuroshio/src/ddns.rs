//! DDNS（對齊 2.x 的 lib/ddns.js）：公網 IP 變了就透過 DNS 業者（Cloudflare / deSEC / DuckDNS / Dynu）更新 DNS 記錄
//!
//! - IP 來源：`web` = 問 Cloudflare 的 /cdn-cgi/trace（用 IP 位址連線，分得出 IPv4 / IPv6）；`interface` = 讀本機網卡
//! - 多網卡 / 多出口（`ddns.interfaces`）：每張網卡各偵測一次（`web` 會從那張網卡連出去問），
//!   一個名稱可以同時有好幾筆 A / AAAA 記錄；沒有指定網卡 = 系統預設路由。
//!   業者只能放一個 IP（DuckDNS；Dynu 不接受同名多筆時）只發布預設路由的（有指定網卡時用清單裡第一個偵測成功的），
//!   其他寫進狀態的 `skipped`
//! - IPv6 預設不發布（`ddns.ipv6 = false`）：中華電信的線路常常擋掉連入的 IPv6
//! - 只在 IP 變了、或距上次確認超過 forceHours 才呼叫 API（業者 API 有頻率限制）；
//!   連續失敗第 3 次起間隔加倍（最多 1 小時），被限制請求頻率（429）時照 `Retry-After` 延後
//! - 記錄以「一組 IP」對帳：先算計畫（[`dnsprov::plan`]，純函式），再交給業者執行。**正確優先**：
//!   - 偵測失敗（問不到）不代表出口不見了：保留上次的記錄，整族都問不到時完全不動
//!   - 只有在同一族還有其他出口偵測成功、而且這個 IP 連續 `GONE_RUNS` 次都確定不在了，才刪除
//!   - 整族都「確定沒有」（網卡在、只是沒有公網位址；IPv6 另外看整台機器有沒有公網 IPv6）連續 `GONE_RUNS` 次：
//!     刪掉自己發布的那一族（3.6.5；問不到照舊保留）。位址回來時照常重新建立
//!   - 只刪除黑潮 DNS 自己建立 / 接手的記錄（Cloudflare：記錄的 comment 有 `kuroshio-ddns`；
//!     deSEC、Dynu：`ddns.records` 裡的名稱的 A / AAAA 整組由黑潮管理）；其他類型、其他名稱、別人手動加的記錄一律不動
//!   - 關掉某一族（例如 `ddns.ipv6 = false`）：下次執行時刪掉自己發布的那一族記錄並記到日誌
//!   - 每個名稱每一族一輪的寫入次數有上限，超過的留到下一輪
//! - 選用：發布網域的 HTTPS 記錄（`alpn="h3,h2"`），讓瀏覽器第一次連線就用 HTTP/3（規格 07 第 2.3 節）

use crate::dnsprov::{self, ApplyError, Op, Provider, RType, Settings, UpdKind, Why};
use crate::netif::{self, Iface};
use anyhow::{bail, Result};
use kuroshio_net::fetch::{request_from, LocalBind, Request};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// 黑潮 DNS 建立 / 接手的記錄在 Cloudflare 上的註解（comment）：只有帶這個標記的記錄才會被刪除
pub use crate::dnsprov::MARK;

/// 一個 IP 連續幾次「確定不在任何出口上」才刪除它的記錄
pub const GONE_RUNS: u32 = 3;

/// 要偵測的網卡（出口）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceSel {
    pub name: String,
    pub v4: bool,
    pub v6: bool,
}

impl IfaceSel {
    pub fn both(name: &str) -> IfaceSel {
        IfaceSel {
            name: name.to_string(),
            v4: true,
            v6: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// DNS 業者：`cloudflare` / `desec` / `duckdns` / `dynu`（其他值：記錯誤並停用 DDNS，不猜）
    pub provider: String,
    /// 除了 token 還要的 ID（`ddns.apiId`：Dynu 的 OAuth2 Client ID；其他業者不用）
    pub api_id: String,
    /// 業者的 token（Dynu：OAuth2 的 Secret）
    pub api_token: String,
    pub records: Vec<String>,
    pub zone: String,
    pub ipv4: bool,
    pub ipv6: bool,
    pub proxied: bool,
    pub ttl: u64,
    pub interval: Duration,
    pub force: Duration,
    pub ip_source: String,
    /// 指定的網卡（出口）；空的 = 系統預設路由
    pub interfaces: Vec<IfaceSel>,
    pub url4: String,
    pub url6: String,
    pub api: String,
    /// 發布 HTTPS 記錄（alpn h3,h2）的網域；空白 = 不發布
    pub https_record: Option<String>,
    /// 裝置從外面連 DoH 的埠號：（TCP, DoH3 的 UDP），見 [`crate::app::public_doh_port`]
    pub https_ports: (u16, u16),
    /// 連續幾次確定不在了才刪除（預設 `GONE_RUNS`）
    pub gone_runs: u32,
    /// 狀態目錄（DuckDNS 讀不到目前的記錄，發布過什麼記在這裡）；None = 只記在記憶體
    pub state_dir: Option<PathBuf>,
    /// 關掉的那一族在 DuckDNS 上還有黑潮不記得發布過的記錄時，查一次公共 DNS 確認、清掉（3.6.5；
    /// 設定檔來的一律打開，單元測試預設關掉，免得測試去查真的網路）
    pub check_stale: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            provider: "cloudflare".into(),
            api_id: String::new(),
            api_token: String::new(),
            records: Vec::new(),
            zone: String::new(),
            ipv4: true,
            ipv6: false,
            proxied: false,
            ttl: 1,
            interval: Duration::from_secs(300),
            force: Duration::from_secs(86400),
            ip_source: "web".into(),
            interfaces: Vec::new(),
            url4: "https://1.1.1.1/cdn-cgi/trace".into(),
            url6: "https://[2606:4700:4700::1111]/cdn-cgi/trace".into(),
            api: dnsprov::cloudflare::API.into(),
            https_record: None,
            https_ports: (443, 443),
            gone_runs: GONE_RUNS,
            state_dir: None,
            check_stale: false,
        }
    }
}

/// HTTPS 記錄（RFC 9460）的（名稱, target, SvcParams）。
///
/// - DoH 在 443：記錄放在網域本身，`target = "."`（同一個名稱）
/// - DoH 在其他埠（例如 8443）：瀏覽器查的是 `_8443._https.<網域>`（RFC 9460 第 9.1 節），
///   target 要寫網域本身（`_8443._https…` 沒有 A / AAAA），並加上 `port=`
/// - DoH3 的 UDP 埠跟 TCP 不同：記錄只宣告 h3（`no-default-alpn`，不支援 HTTP/3 的用戶端會略過這筆、直接連原本的埠），
///   `port=` 是 UDP 的埠號
pub fn https_record(domain: &str, tcp: u16, udp: u16) -> (String, String, String) {
    let (name, target) = if tcp == 443 {
        (domain.to_string(), ".".to_string())
    } else {
        (format!("_{tcp}._https.{domain}"), format!("{domain}."))
    };
    let value = if udp == tcp {
        if tcp == 443 {
            "alpn=\"h3,h2\"".to_string()
        } else {
            format!("alpn=\"h3,h2\" port={tcp}")
        }
    } else {
        format!("alpn=\"h3\" no-default-alpn port={udp}")
    };
    (name, target, value)
}

/// `ddns.interfaces`；沒寫時，`ipSource = interface` 沿用舊的 `iface4` / `iface6`
/// （舊欄位分開指定 IPv4 / IPv6 用哪張網卡；`iface6` 沒填時 IPv6 也用 `iface4`）。
/// `ipSource = web` 以前不看 `iface4` / `iface6`，現在也不看（行為不變）。
pub fn interfaces_from_cfg(cfg: &Value) -> Vec<IfaceSel> {
    let g = |k: &str| kuroshio_config::get(cfg, &format!("ddns.{k}"));
    let s = |k: &str| g(k).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
    let mut out: Vec<IfaceSel> = Vec::new();
    for name in g("interfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        if !out.iter().any(|i| i.name == name) {
            out.push(IfaceSel::both(name));
        }
    }
    if out.is_empty() && s("ipSource") == "interface" {
        let (i4, i6) = (s("iface4"), s("iface6"));
        if !i4.is_empty() {
            out.push(IfaceSel {
                v4: true,
                v6: i6.is_empty() || i6 == i4,
                name: i4.clone(),
            });
        }
        if !i6.is_empty() && i6 != i4 {
            out.push(IfaceSel {
                name: i6,
                v4: false,
                v6: true,
            });
        }
    }
    out
}

impl Config {
    pub fn from_cfg(cfg: &Value) -> Option<Config> {
        let g = |k: &str| kuroshio_config::get(cfg, &format!("ddns.{k}"));
        if !g("enabled").and_then(Value::as_bool).unwrap_or(false) {
            return None;
        }
        let d = Config::default();
        let s = |k: &str, d: &str| g(k).and_then(Value::as_str).filter(|v| !v.is_empty()).unwrap_or(d).to_string();
        let n = |k: &str, d: u64| g(k).and_then(Value::as_u64).unwrap_or(d);
        let b = |k: &str, d: bool| g(k).and_then(Value::as_bool).unwrap_or(d);
        let domain = kuroshio_config::get(cfg, "site.hostname")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let h3 = kuroshio_config::get(cfg, "listen.doh.http3")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && kuroshio_config::get(cfg, "listen.doh.enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let provider = s("provider", "cloudflare").trim().to_string();
        Some(Config {
            api_id: s("apiId", "").trim().to_string(),
            api_token: dnsprov::resolve_token(cfg, &provider, s("apiToken", "").trim()),
            records: g("records")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|r| r.trim().to_string())
                        .filter(|r| !r.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            zone: s("zone", ""),
            ipv4: b("ipv4", true),
            ipv6: b("ipv6", false),
            proxied: b("proxied", false),
            ttl: n("ttl", 1),
            interval: Duration::from_secs(n("intervalMin", 5).max(1) * 60),
            force: Duration::from_secs(n("forceHours", 24) * 3600),
            ip_source: s("ipSource", "web"),
            interfaces: interfaces_from_cfg(cfg),
            url4: s("url4", &d.url4),
            url6: s("url6", &d.url6),
            api: s("api", dnsprov::default_api(&provider)),
            https_record: (b("httpsRecord", true) && h3 && !domain.is_empty()).then_some(domain),
            https_ports: {
                let tls = crate::app::doh_uses_tls(cfg, &crate::app::config_dir(cfg));
                (crate::app::public_doh_port(cfg, tls), crate::app::public_doh3_port(cfg, tls))
            },
            gone_runs: GONE_RUNS,
            state_dir: Some(crate::app::persist_dir(cfg)),
            check_stale: true,
            provider,
        })
    }

    /// 這個業者用的 TTL 設定值（`1` = 業者自動）
    fn ttl32(&self) -> u32 {
        self.ttl.min(u32::MAX as u64) as u32
    }
}

/// IPv6 問不到（`Failed`）時再看一次整台機器：列得出網卡、卻沒有任何一張連線中的網卡有公網 IPv6，
/// 就是「確定沒有」（`Gone`），不是問不到（3.6.5 D3：線路沒有 IPv6 了，網域還一直指向失效的 IPv6）。
/// IPv4 不這樣判斷：NAT 後面的機器本來就沒有公網 IPv4，問不到只能當成問不到。列不出網卡時照舊
///
/// 3.6.6：還要系統沒有 IPv6 的對外路由（`route6` = 往網際網路的 IPv6 來源位址，[`netif::default_source`]）。
/// 容器、Docker 的橋接網路、NAT66 後面只有 ULA（`fd00::/8`）卻連得出去：查 IP 的網站一時問不到不能當成沒有。
/// 只在區網有 ULA（OpenWrt 預設的 `ula_prefix`）、WAN 沒有 IPv6 時沒有預設路由，照樣是確定沒有。
fn settle_v6(srcs: &mut [Source], ifs: &[Iface], route6: impl FnOnce() -> Option<IpAddr>) {
    if ifs.is_empty() || ifs.iter().any(|i| i.up && !i.public_addrs(true).is_empty()) || !srcs.iter().any(|s| s.state == State::Failed) {
        return;
    }
    if route6().is_some() {
        return;
    }
    for s in srcs.iter_mut().filter(|s| s.state == State::Failed) {
        s.state = State::Gone;
        let e = s.error.take().unwrap_or_default();
        s.error = Some(if e.is_empty() {
            "這台機器沒有公網 IPv6 位址，也沒有 IPv6 的對外路由".into()
        } else {
            format!("{e}；這台機器沒有公網 IPv6 位址，也沒有 IPv6 的對外路由")
        });
    }
}

/// 一個出口的偵測結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ok,
    /// 確定沒有：網卡不存在、沒連線、沒有這一族的位址
    Gone,
    /// 偵測失敗（問不到）：不確定，保留上次的結果
    Failed,
}

#[derive(Debug, Clone)]
struct Source {
    /// 網卡名稱；空白 = 系統預設路由
    interface: String,
    v6: bool,
    ip: Option<IpAddr>,
    state: State,
    error: Option<String>,
}

impl Source {
    fn ok(interface: &str, v6: bool, ip: IpAddr) -> Source {
        Source {
            interface: interface.to_string(),
            v6,
            ip: Some(ip),
            state: State::Ok,
            error: None,
        }
    }
    fn bad(interface: &str, v6: bool, state: State, error: String) -> Source {
        Source {
            interface: interface.to_string(),
            v6,
            ip: None,
            state,
            error: Some(error),
        }
    }
    fn json(&self) -> Value {
        json!({
            "interface": self.interface, "family": if self.v6 { 6 } else { 4 },
            "ip": self.ip.map(|i| i.to_string()), "ok": self.state == State::Ok, "error": self.error,
        })
    }
}

/// 從指定網卡連出去要綁的來源位址（Linux 另外綁網卡本身）
pub fn egress_bind(ifs: &[Iface], name: &str, v6: bool) -> std::result::Result<LocalBind, String> {
    let fam = if v6 { 6 } else { 4 };
    let Some(i) = netif::find(ifs, name) else {
        return Err(format!("找不到網卡 {name}"));
    };
    if !i.up {
        return Err(format!("網卡 {name} 沒有連線"));
    }
    match i.source_addr(v6) {
        Some(ip) => Ok(LocalBind {
            ip,
            device: Some(i.name.clone()),
        }),
        None => Err(format!("網卡 {name} 沒有 IPv{fam} 位址")),
    }
}

/// 問 /cdn-cgi/trace：回傳看到的公網 IP 與整份回應（`from` = 從哪個出口問；None = 預設路由）
pub async fn trace(url: &str, from: Option<&LocalBind>) -> Result<(Option<IpAddr>, String)> {
    let (status, body) = request_from(
        url,
        &Request {
            method: "GET",
            ..Default::default()
        },
        65536,
        Duration::from_secs(8),
        from,
    )
    .await?;
    if status != 200 {
        bail!("{url} HTTP {status}");
    }
    let text = String::from_utf8_lossy(&body).to_string();
    let ip = text
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    Ok((ip, text))
}

type NetifFn = Arc<dyn Fn() -> Vec<Iface> + Send + Sync>;
/// 往網際網路的 IPv6 來源位址（沒有 IPv6 的對外路由是 None）：正式是 [`netif::default_source`]，測試換成假的
pub type Route6Fn = Arc<dyn Fn() -> Option<IpAddr> + Send + Sync>;
/// 查名稱上的位址（不拿掉 IPv6）：正式是 [`kuroshio_net::tls::resolve_host_unfiltered`]，測試換成假的
pub type LookupFn = Arc<dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<IpAddr>> + Send>> + Send + Sync>;

/// 連續失敗幾次之後開始拉長間隔
pub const BACKOFF_FROM: u32 = 3;
/// 拉長之後最多隔多久
pub const BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// 對帳用的狀態（只在記憶體裡；重新啟動後從業者上的記錄重新對一次）
#[derive(Default)]
struct Memory {
    /// `類型|名稱` → （上次對帳的 IP 組合, 時間, 還有待處理的記錄）
    last: HashMap<String, (String, Instant, bool)>,
    /// `類型|名稱` → （內容 → 連續幾次確定不在了）
    misses: HashMap<String, HashMap<String, u32>>,
    /// （網卡, 是不是 IPv6）→ 上次偵測到的 IP
    last_src: HashMap<(String, bool), Vec<IpAddr>>,
    /// 已經清過的「關掉的那一族」：`類型|名稱`
    off_done: HashSet<String>,
    /// 整族都確定沒有位址的連續次數（[IPv4, IPv6]）
    gone_streak: [u32; 2],
    /// 已經因為「確定沒有位址」清過的：`類型|名稱`（位址回來時清空）
    gone_done: HashSet<String>,
    /// 已經提醒過的「不是黑潮 DNS 建立的記錄」
    foreign_warned: HashSet<String>,
    /// 連續失敗的次數（業者 API 錯誤；被限制請求頻率不算）
    fails: u32,
    /// 這個帳號不能新增 HTTPS 記錄（例如 Dynu 免費帳號）：（說明, 到什麼時候以前不再試）。重新載入後重試
    https_off: Option<(String, Instant)>,
}

/// 帳號不能新增 HTTPS 記錄時，多久再試一次
pub const HTTPS_OFF_RETRY: Duration = Duration::from_secs(86400);

pub struct Ddns {
    pub cfg: Config,
    /// 設定選到的業者（不認識的業者：錯誤訊息，DDNS 停用）
    prov: std::result::Result<Provider, String>,
    mem: Mutex<Memory>,
    status: Mutex<Value>,
    /// 一次只更新一輪（3.7.2）：定時、手動、WAN 變動剛好碰在一起時，以前會各讀一次、各新增一筆重複的紀錄
    turn: tokio::sync::Mutex<()>,
    netif: NetifFn,
    lookup: LookupFn,
    route6: Route6Fn,
}

fn fam_of(rtype: &str) -> u8 {
    if rtype == "AAAA" {
        6
    } else {
        4
    }
}

/// 計畫裡每一筆的結果（`/api/ddns` 的 `records`；格式同 3.5）
fn result_of(name: &str, rtype: &str, op: &Op, action: Option<&'static str>) -> Value {
    let res = |ip: &str, action: &str| json!({ "name": name, "type": rtype, "content": ip, "ip": ip, "ok": true, "action": action });
    let mut v = match op {
        Op::Keep { content } => res(content, "unchanged"),
        Op::Update {
            content,
            kind: UpdKind::Mark,
            ..
        } => res(content, "unchanged"),
        Op::Update {
            content,
            kind: UpdKind::Settings,
            ..
        } => {
            let mut v = res(content, "updated");
            v["previous"] = json!(content);
            v
        }
        Op::Update { rec, content, .. } => {
            let mut v = res(content, "updated");
            v["previous"] = json!(rec.content);
            v
        }
        Op::Create { content } => {
            let mut v = res(content, "created");
            v["previous"] = Value::Null;
            v
        }
        Op::Delete { rec, .. } => res(&rec.content, "deleted"),
        Op::Kept { rec, note } => {
            let mut v = res(&rec.content, "kept");
            v["note"] = json!(note);
            v
        }
        Op::Foreign { rec } => {
            let mut v = res(&rec.content, "kept");
            v["note"] = json!("不是黑潮 DNS 建立的記錄，沒有更動");
            v
        }
        Op::Deferred(o) => {
            let mut v = res(o.content(), "kept");
            v["note"] = json!("這一輪的寫入次數到上限，下一輪再處理");
            v
        }
    };
    if let (Some(a), true) = (action, op.writes()) {
        v["action"] = json!(a);
    }
    v
}

/// 寫入成功之後的日誌（文字同 3.5）
fn log_op(name: &str, rtype: &str, op: &Op, action: Option<&'static str>) {
    let fam = fam_of(rtype);
    if let Some(a) = action {
        // 業者自己回報結果（DuckDNS）：沒變就不寫
        if a == "updated" && op.writes() {
            info!("DDNS {name} {rtype} → {}（已更新）", op.content());
        }
        return;
    }
    match op {
        Op::Update {
            content,
            kind: UpdKind::Settings,
            ..
        } => info!("DDNS {name} {rtype} {content}：更新代理 / TTL 設定"),
        Op::Update {
            rec,
            content,
            kind: UpdKind::Content,
        } => info!("DDNS {name} {rtype} → {content}（更新，原本是 {}）", rec.content),
        Op::Create { content } => info!("DDNS {name} {rtype} → {content}（建立）"),
        Op::Delete { rec, why: Why::Gone(n) } => {
            info!(
                "DDNS {name} {rtype} {}：這個 IP 已經不在任何出口上（連續 {n} 次），刪除記錄",
                rec.content
            )
        }
        Op::Delete { rec, why: Why::Off } => {
            info!(
                "DDNS：IPv{fam} 已關閉（ddns.ipv{fam} = false），刪除 {name} 的 {rtype} 記錄 {}",
                rec.content
            )
        }
        _ => {}
    }
}

fn real_lookup() -> LookupFn {
    Arc::new(|h: String| Box::pin(async move { kuroshio_net::tls::resolve_host_unfiltered(&h).await.unwrap_or_default() }))
}

impl Ddns {
    pub fn new(cfg: Config) -> Arc<Ddns> {
        Ddns::with_all(cfg, Arc::new(netif::list), real_lookup(), Arc::new(|| netif::default_source(true)))
    }

    /// 測試用：自訂「本機有哪些網卡」。IPv6 的對外路由也看這些假網卡：連線中的網卡有 IPv6 公網位址或 ULA 才當成有
    pub fn with_netif(cfg: Config, netif: NetifFn) -> Arc<Ddns> {
        Ddns::with_parts(cfg, netif, real_lookup())
    }

    /// 測試用：再自訂「查名稱上的位址」（[`Config::check_stale`] 打開時才會用到）
    pub fn with_parts(cfg: Config, netif: NetifFn, lookup: LookupFn) -> Arc<Ddns> {
        let n = netif.clone();
        let route6: Route6Fn = Arc::new(move || {
            n().iter()
                .filter(|i| i.up)
                .flat_map(|i| i.addrs.iter())
                .find(|a| a.ip.is_ipv6() && matches!(a.scope, netif::Scope::Public | netif::Scope::Ula))
                .map(|a| a.ip)
        });
        Ddns::with_all(cfg, netif, lookup, route6)
    }

    /// 測試用：全部自訂（IPv6 的對外路由也是假的）
    pub fn with_all(cfg: Config, netif: NetifFn, lookup: LookupFn, route6: Route6Fn) -> Arc<Ddns> {
        let state = cfg
            .state_dir
            .as_ref()
            .filter(|_| cfg.provider == "duckdns")
            .map(|d| d.join("ddns-duckdns.json"));
        let prov = Provider::open(&cfg.provider, &cfg.api, &cfg.api_id, &cfg.api_token, &cfg.zone, state);
        let mut st = json!({ "enabled": true, "provider": cfg.provider });
        match &prov {
            Ok(p) => st["caps"] = p.caps().json(),
            Err(e) => st["error"] = json!(e),
        }
        Arc::new(Ddns {
            prov,
            cfg,
            mem: Mutex::new(Memory::default()),
            status: Mutex::new(st),
            turn: Default::default(),
            netif,
            lookup,
            route6,
        })
    }

    pub fn status(&self) -> Value {
        self.status.lock().unwrap().clone()
    }

    /// 下一次執行之前等多久：平常是 `ddns.intervalMin`；連續失敗第 3 次起加倍（10、20、40 分鐘…），最多 1 小時；
    /// 被業者限制請求頻率時至少等到限制結束
    pub fn next_wait(&self) -> Duration {
        let base = self.cfg.interval;
        let f = self.mem.lock().unwrap().fails;
        let mut wait = if f < BACKOFF_FROM {
            base
        } else {
            base.saturating_mul(1u32 << (f - BACKOFF_FROM + 1).min(16))
                .min(BACKOFF_MAX.max(base))
        };
        if let Some((left, _)) = self.prov.as_ref().ok().and_then(Provider::throttled) {
            wait = wait.max(left);
        }
        wait
    }

    async fn detect(&self, v6: bool, ifs: &[Iface]) -> Vec<Source> {
        let c = &self.cfg;
        let fam = if v6 { 6 } else { 4 };
        let sel: Vec<&IfaceSel> = c.interfaces.iter().filter(|i| if v6 { i.v6 } else { i.v4 }).collect();
        let mut out = Vec::new();
        if c.ip_source == "interface" {
            // 讀網卡上設定的公網位址
            let targets: Vec<(String, Option<&Iface>)> = if c.interfaces.is_empty() {
                // 沒有指定：預設路由走的那張網卡
                vec![(String::new(), netif::default_iface(ifs, v6))]
            } else {
                sel.iter().map(|s| (s.name.clone(), netif::find(ifs, &s.name))).collect()
            };
            for (name, iface) in targets {
                let shown = if name.is_empty() {
                    "預設路由的網卡".to_string()
                } else {
                    format!("網卡 {name}")
                };
                match iface {
                    None if name.is_empty() => out.push(Source::bad(
                        &name,
                        v6,
                        State::Failed,
                        format!("找不到 IPv{fam} 預設路由的網卡（請在 ddns.interfaces 指定網卡）"),
                    )),
                    None => out.push(Source::bad(&name, v6, State::Gone, format!("找不到{shown}"))),
                    Some(i) if !i.up => out.push(Source::bad(&name, v6, State::Gone, format!("{shown}沒有連線"))),
                    Some(i) => {
                        let ips = i.public_addrs(v6);
                        if ips.is_empty() {
                            out.push(Source::bad(
                                &name,
                                v6,
                                State::Gone,
                                format!("{shown}沒有公網 IPv{fam} 位址（在 NAT 後面的話請把 IP 來源改成 web）"),
                            ));
                        }
                        out.extend(ips.into_iter().map(|ip| Source::ok(&name, v6, ip)));
                    }
                }
            }
            return out;
        }
        // web：從每個出口各問一次（沒有指定網卡 = 預設路由問一次）
        let url = if v6 { &c.url6 } else { &c.url4 };
        let binds: Vec<(String, std::result::Result<Option<LocalBind>, String>)> = if c.interfaces.is_empty() {
            vec![(String::new(), Ok(None))]
        } else {
            sel.iter()
                .map(|s| (s.name.clone(), egress_bind(ifs, &s.name, v6).map(Some)))
                .collect()
        };
        for (name, bind) in binds {
            let bind = match bind {
                Ok(b) => b,
                Err(e) => {
                    out.push(Source::bad(&name, v6, State::Gone, e));
                    continue;
                }
            };
            match trace(url, bind.as_ref()).await {
                Ok((Some(ip), _)) if ip.is_ipv6() == v6 => out.push(Source::ok(&name, v6, ip)),
                Ok(_) => out.push(Source::bad(&name, v6, State::Failed, format!("取不到公網 IPv{fam}"))),
                Err(e) => out.push(Source::bad(&name, v6, State::Failed, format!("{e:#}"))),
            }
        }
        out
    }

    /// 把 `name` 的 `rtype` 記錄對成 `want` 這一組 IP：讀 → 算計畫（[`dnsprov::plan`]）→ 業者執行。
    ///
    /// - `determinate`：這一族每個出口這次都有明確結果（成功，或確定沒有）。有出口偵測失敗時不刪除、不改寫別的記錄。
    /// - `prev`：新 IP → 同一個出口上次的 IP（就地更新時優先改那一筆）
    ///
    /// 回傳（每筆記錄的結果, 還有沒有待處理的記錄）
    async fn reconcile(
        &self,
        prov: &Provider,
        name: &str,
        rt: RType,
        want: &BTreeSet<String>,
        determinate: bool,
        prev: &HashMap<String, String>,
    ) -> Result<(Vec<Value>, bool)> {
        let c = &self.cfg;
        let rtype = rt.as_str();
        let ttl = prov.effective_ttl(name, c.ttl32()).await?;
        let existing = prov.read(name, rt).await?.unwrap_or_default();
        let key = format!("{rtype}|{name}");
        let misses = self.mem.lock().unwrap().misses.get(&key).cloned().unwrap_or_default();
        let settings = Settings {
            ttl,
            proxied: prov.caps().proxied.then_some(c.proxied),
        };
        let mut plan = dnsprov::plan(&existing, want, determinate, prev, &misses, c.gone_runs, settings);
        plan.limit(prov.write_limit(want.len()));
        let r = prov.apply(name, rt, &plan).await;
        let (done, action) = match &r {
            Ok(a) => (a.done, a.action),
            Err(e) => (e.done, None),
        };
        for op in plan.ops.iter().take(done) {
            log_op(name, rtype, op, action);
        }
        r.map_err(|e: ApplyError| e.error)?;
        {
            let mut m = self.mem.lock().unwrap();
            if plan.misses.is_empty() {
                m.misses.remove(&key);
            } else {
                m.misses.insert(key, plan.misses.clone());
            }
        }
        // 別人的記錄：不動，只提醒一次
        for op in &plan.ops {
            if let Op::Foreign { rec } = op {
                let ip = &rec.content;
                if self.mem.lock().unwrap().foreign_warned.insert(format!("{rtype}|{name}|{ip}")) {
                    warn!(
                        "DDNS {name} {rtype} {ip}：這筆記錄不是黑潮 DNS 建立的，沒有更動（不需要的話請到 {} 手動刪除）",
                        prov.label()
                    );
                }
            }
        }
        let mut results: Vec<Value> = plan.ops.iter().map(|op| result_of(name, rtype, op, action)).collect();
        if matches!(prov.id(), "desec" | "dynu") {
            // deSEC、Dynu：寫出實際用的 TTL（deSEC：網域的最小 TTL；Dynu：網域物件上的 TTL）
            for v in results.iter_mut() {
                v["ttl"] = json!(ttl);
            }
        }
        Ok((results, plan.pending))
    }

    /// 刪掉這一族自己發布過的記錄。
    ///
    /// - `Why::Off`：這一族關掉了（每次啟動、每個名稱檢查一次；force 時再檢查一次）
    /// - `Why::Gone(n)`：整族連續 n 次確定沒有位址（3.6.5；每個名稱清一次，位址回來之後才會再清）
    async fn clear_own(&self, prov: &Provider, v6: bool, force: bool, why: Why) -> Vec<Value> {
        let rt = RType::of(v6);
        let rtype = rt.as_str();
        let fam = if v6 { 6 } else { 4 };
        let off = why == Why::Off;
        let reason = match why {
            Why::Off => format!("IPv{fam} 已關閉（ddns.ipv{fam} = false）"),
            Why::Gone(n) => format!("連續 {n} 次確定沒有公網 IPv{fam}"),
        };
        let mut results = Vec::new();
        for name in &self.cfg.records {
            let key = format!("{rtype}|{name}");
            {
                let m = self.mem.lock().unwrap();
                let done = if off { &m.off_done } else { &m.gone_done };
                if (!force || !off) && done.contains(&key) {
                    continue;
                }
            }
            let r: Result<bool> = async {
                if let Provider::Duckdns(d) = prov {
                    // DuckDNS 不能只清一族：上次是黑潮發布的才清（清掉兩筆，緊接著寫回另一族）
                    if let Some(ip) = d.clear_family(name, rt).await? {
                        info!("DDNS：{reason}，清掉 DuckDNS 上 {name} 的 {rtype} 記錄 {ip}（DuckDNS 只能兩筆一起清，另一族已經寫回）");
                        results.push(json!({ "name": name, "type": rtype, "content": ip, "ip": ip, "ok": true, "action": "deleted" }));
                    } else if off && self.cfg.check_stale {
                        // 黑潮不記得發布過：查一次公共 DNS，名稱上還有這一族的位址就清（3.6.5）
                        let found = (self.lookup)(name.clone()).await.into_iter().find(|i| i.is_ipv6() == v6);
                        if let Some(ip) = found {
                            if d.clear_stale(name, rt).await? {
                                info!("DDNS：{reason}，DuckDNS 上 {name} 還有 {rtype} 記錄 {ip}（不是這台記得發布過的），清掉（DuckDNS 只能兩筆一起清，另一族已經寫回）");
                                results.push(json!({ "name": name, "type": rtype, "content": ip, "ip": ip, "ok": true, "action": "deleted" }));
                            } else if self.mem.lock().unwrap().foreign_warned.insert(format!("{key}|stale")) {
                                warn!("DDNS：{reason}，但 DuckDNS 上 {name} 還有 {rtype} 記錄 {ip}；這台還沒發布過另一族，清掉會連另一族一起清，沒有更動（不需要的話請到 DuckDNS 手動清除）");
                            }
                        }
                    }
                    return Ok(true);
                }
                let existing = prov.read(name, rt).await?.unwrap_or_default();
                let mut plan = dnsprov::plan_off(
                    &existing,
                    Settings {
                        ttl: self.cfg.ttl32(),
                        proxied: None,
                    },
                );
                if let Why::Gone(n) = why {
                    for op in plan.ops.iter_mut() {
                        if let Op::Delete { why, .. } = op {
                            *why = Why::Gone(n);
                        }
                    }
                }
                plan.limit(prov.write_limit(0));
                let r = prov.apply(name, rt, &plan).await;
                let done = match &r {
                    Ok(a) => a.done,
                    Err(e) => e.done,
                };
                for op in plan.ops.iter().take(done) {
                    log_op(name, rtype, op, None);
                    if matches!(op, Op::Delete { .. }) {
                        results.push(result_of(name, rtype, op, None));
                    }
                }
                r.map_err(|e| e.error)?;
                for op in plan.ops.iter().filter(|o| matches!(o, Op::Deferred(_))) {
                    results.push(result_of(name, rtype, op, None));
                }
                let others: Vec<&str> = plan
                    .ops
                    .iter()
                    .filter_map(|o| match o {
                        Op::Foreign { rec } => Some(rec.content.as_str()),
                        _ => None,
                    })
                    .collect();
                if !others.is_empty() && self.mem.lock().unwrap().foreign_warned.insert(format!("{key}|{off}")) {
                    warn!(
                        "DDNS：{reason}，但 {name} 還有 {} 筆不是黑潮 DNS 建立的 {rtype} 記錄（{}），沒有更動；不需要的話請到 {} 手動刪除",
                        others.len(),
                        others.join(", "),
                        prov.label()
                    );
                }
                Ok(!plan.pending)
            }
            .await;
            match r {
                Ok(true) => {
                    let mut m = self.mem.lock().unwrap();
                    // 清掉了：位址回來時不能當成「跟上次一樣」略過，要重新建立
                    m.last.remove(&key);
                    if off {
                        m.off_done.insert(key);
                    } else {
                        m.gone_done.insert(key);
                    }
                }
                Ok(false) => {}
                Err(e) => warn!("DDNS {name} {rtype}（{reason}，清除自己發布的記錄）：{e:#}"),
            }
        }
        results
    }

    /// 立即檢查並更新；force = 不管 IP 有沒有變都呼叫 API 確認
    pub async fn update(&self, force: bool) -> Value {
        let _turn = self.turn.lock().await;
        let c = &self.cfg;
        if !crate::clock::synced() {
            // 系統時間沒對時：TLS 驗不過，不做也不蓋掉上次的狀態
            let mut st = self.status();
            st["deferred"] = json!(true);
            st["note"] = json!("系統時間還沒對時，DDNS 延後到對時之後");
            return st;
        }
        let prov = match &self.prov {
            Ok(p) => p,
            Err(e) => {
                let st = json!({ "enabled": true, "provider": c.provider, "lastRun": kuroshio_net::fetch::now_ms(), "error": e });
                *self.status.lock().unwrap() = st.clone();
                return st;
            }
        };
        let caps = prov.caps();
        // 業者限制請求頻率中：這段期間不呼叫它的 API，狀態保留上次的結果
        if let Some((left, until)) = prov.throttled() {
            let mut st = self.status();
            st["lastRun"] = json!(kuroshio_net::fetch::now_ms());
            st["error"] = json!(dnsprov::Throttled {
                secs: left.as_secs().max(1)
            }
            .to_string());
            st["throttledUntil"] = json!(until);
            *self.status.lock().unwrap() = st.clone();
            return st;
        }
        let mut st = json!({
            "enabled": true, "provider": prov.id(), "caps": caps.json(), "lastRun": kuroshio_net::fetch::now_ms(), "ip4": null, "ip6": null,
            "ips4": [], "ips6": [], "sources": [], "records": [], "skipped": [], "throttledUntil": null, "error": null,
        });
        let mut skipped: Vec<Value> = Vec::new();
        let (mut had_err, mut throttle_hit) = (false, false);
        if let Some(what) = dnsprov::missing_credential(prov.id(), &c.api_id, &c.api_token) {
            st["error"] = json!(format!("沒有設定 {what}"));
        } else if c.records.is_empty() {
            st["error"] = json!("沒有設定要更新的記錄");
        } else {
            let mut results = Vec::new();
            let mut sources = Vec::new();
            // 有指定網卡、或直接讀網卡時才列舉本機網卡
            // IPv6 也要列舉（3.6.5）：問不到時看整台機器還有沒有公網 IPv6（[`settle_v6`]）
            let ifs = if c.interfaces.is_empty() && c.ip_source != "interface" && !c.ipv6 {
                Vec::new()
            } else {
                (self.netif)()
            };
            for v6 in [false, true] {
                let rt = RType::of(v6);
                let rtype = rt.as_str();
                let fam = if v6 { 6 } else { 4 };
                if (!v6 && !c.ipv4) || (v6 && !c.ipv6) {
                    results.extend(self.clear_own(prov, v6, force, Why::Off).await);
                    continue;
                }
                let mut srcs = self.detect(v6, &ifs).await;
                if v6 {
                    settle_v6(&mut srcs, &ifs, || (self.route6)());
                }
                sources.extend(srcs.iter().map(Source::json));
                let mut ok: BTreeSet<IpAddr> = srcs.iter().filter(|s| s.state == State::Ok).filter_map(|s| s.ip).collect();
                // 只能放一個 IP 的業者：預設路由的那個出口（有指定網卡時是清單裡第一個偵測成功的）。
                // Dynu 本來可以多筆，但這一族同名多筆被拒過時也一樣（24 小時後再試）
                let multi = prov.multi_ip(v6);
                let single = (!multi)
                    .then(|| srcs.iter().find(|s| s.state == State::Ok).and_then(|s| s.ip))
                    .flatten();
                if let Some(ip) = single {
                    if ok.len() > 1 {
                        let note = if prov.id() == "dynu" {
                            format!(
                                "{} 不接受同一個名稱多筆 IPv{fam}，其他出口沒有發布（只發布 {ip}；24 小時後再試多筆）",
                                prov.label()
                            )
                        } else {
                            format!("{} 只能放一個 IPv{fam}，其他出口沒有發布（只發布 {ip}）", prov.label())
                        };
                        skipped.push(json!({ "what": "multiIp", "note": note }));
                    }
                    ok = BTreeSet::from([ip]);
                }
                st[if v6 { "ip6" } else { "ip4" }] = json!(ok.iter().next().map(|i| i.to_string()));
                st[if v6 { "ips6" } else { "ips4" }] = json!(ok.iter().map(|i| i.to_string()).collect::<Vec<_>>());
                // 整族都確定沒有位址（不是問不到）連續幾次（3.6.5）
                let all_gone = !srcs.is_empty() && srcs.iter().all(|s| s.state == State::Gone);
                let streak = {
                    let mut m = self.mem.lock().unwrap();
                    let i = usize::from(v6);
                    m.gone_streak[i] = if all_gone { m.gone_streak[i].saturating_add(1) } else { 0 };
                    if !ok.is_empty() {
                        // 位址回來了：下次再整族消失時可以再清
                        let p = format!("{rtype}|");
                        m.gone_done.retain(|k| !k.starts_with(&p));
                    }
                    m.gone_streak[i]
                };
                if ok.is_empty() && all_gone && streak >= c.gone_runs {
                    // 確定沒有了：刪掉自己發布的這一族（每個名稱清一次；位址回來時照常重新建立）
                    let why = srcs
                        .iter()
                        .find_map(|s| s.error.clone())
                        .unwrap_or_else(|| format!("沒有公網 IPv{fam}"));
                    if st["error"].is_null() {
                        st["error"] = json!(why);
                    }
                    let cleared = self.clear_own(prov, v6, force, Why::Gone(streak)).await;
                    if cleared.is_empty() {
                        for name in &c.records {
                            results.push(json!({ "name": name, "type": rtype, "ok": true, "action": "none", "note": format!("沒有公網 IPv{fam}，沒有發布") }));
                        }
                    }
                    results.extend(cleared);
                    continue;
                }
                if ok.is_empty() {
                    // 整族都問不到（或確定沒有、還沒連續到 gone_runs 次）：完全不動（保留上次的記錄）
                    let why = srcs
                        .iter()
                        .find_map(|s| s.error.clone())
                        .unwrap_or_else(|| format!("取不到公網 IPv{fam}"));
                    if st["error"].is_null() {
                        st["error"] = json!(why);
                    }
                    for name in &c.records {
                        results.push(
                            json!({ "name": name, "type": rtype, "ok": false, "action": "skip", "error": format!("取不到公網 IPv{fam}") }),
                        );
                    }
                    continue;
                }
                // 這一組 = 這次偵測到的 + 偵測失敗的出口上次的 IP（保留）
                let determinate = srcs.iter().all(|s| s.state != State::Failed);
                let mut want: BTreeSet<String> = ok.iter().map(|i| i.to_string()).collect();
                let mut prev: HashMap<String, String> = HashMap::new();
                {
                    let mut m = self.mem.lock().unwrap();
                    let mut by_iface: HashMap<&str, (Vec<IpAddr>, State)> = HashMap::new();
                    for s in &srcs {
                        let e = by_iface.entry(s.interface.as_str()).or_insert((Vec::new(), s.state));
                        e.0.extend(s.ip);
                        e.1 = s.state;
                    }
                    for (iface, (ips, state)) in by_iface {
                        let key = (iface.to_string(), v6);
                        match state {
                            State::Failed => {
                                if multi {
                                    want.extend(m.last_src.get(&key).into_iter().flatten().map(|i| i.to_string()));
                                }
                            }
                            State::Gone => {
                                m.last_src.remove(&key);
                            }
                            State::Ok => {
                                let old = m.last_src.insert(key, ips.clone()).unwrap_or_default();
                                let mut gone = old.iter().filter(|o| !ips.contains(o));
                                for new in ips.iter().filter(|n| !old.contains(n)) {
                                    if let Some(o) = gone.next() {
                                        prev.insert(new.to_string(), o.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                let finger = format!("{}|{determinate}", want.iter().cloned().collect::<Vec<_>>().join(","));
                for name in &c.records {
                    let key = format!("{rtype}|{name}");
                    let fresh = self
                        .mem
                        .lock()
                        .unwrap()
                        .last
                        .get(&key)
                        .map(|(p, at, pending)| *p == finger && !pending && at.elapsed() < c.force)
                        .unwrap_or(false);
                    if !force && fresh {
                        results.extend(
                            want.iter().map(
                                |ip| json!({ "name": name, "type": rtype, "content": ip, "ip": ip, "ok": true, "action": "unchanged" }),
                            ),
                        );
                        continue;
                    }
                    match self.reconcile(prov, name, rt, &want, determinate, &prev).await {
                        Ok((r, pending)) => {
                            self.mem.lock().unwrap().last.insert(key, (finger.clone(), Instant::now(), pending));
                            results.extend(r);
                        }
                        Err(e) => {
                            warn!("DDNS {name} {rtype}：{e:#}");
                            if dnsprov::is_throttled(&e) {
                                throttle_hit = true;
                            } else {
                                had_err = true;
                            }
                            self.mem.lock().unwrap().last.remove(&key);
                            let ip = want.iter().next().cloned();
                            results.push(
                                json!({ "name": name, "type": rtype, "content": ip, "ip": ip, "ok": false, "action": "error", "error": e.to_string() }),
                            );
                        }
                    }
                }
            }
            // HTTPS 記錄：一天確認一次
            if let Some(domain) = &c.https_record {
                if !caps.https_record {
                    skipped.push(json!({
                        "what": "httpsRecord",
                        "note": format!("{} 不支援 HTTPS 記錄：瀏覽器第一次連線先走 HTTP/2，之後照常換成 HTTP/3", prov.label()),
                    }));
                } else {
                    let (name, target, value) = https_record(domain, c.https_ports.0, c.https_ports.1);
                    let key = format!("HTTPS|{name}|{value}");
                    let fresh = self
                        .mem
                        .lock()
                        .unwrap()
                        .last
                        .get(&key)
                        .map(|(_, at, _)| at.elapsed() < Duration::from_secs(86400))
                        .unwrap_or(false);
                    // 帳號不能新增 HTTPS 記錄：24 小時內不再試（手動「立即更新」照樣試一次），一直寫在「略過」
                    let off = {
                        let mut m = self.mem.lock().unwrap();
                        if m.https_off.as_ref().is_some_and(|(_, until)| Instant::now() >= *until) {
                            m.https_off = None;
                        }
                        m.https_off.as_ref().map(|(note, _)| note.clone())
                    };
                    if let Some(note) = off.filter(|_| !force) {
                        skipped.push(json!({ "what": "httpsRecord", "note": note }));
                    } else if force || !fresh {
                        match prov.https(&name, &target, &value).await {
                            Ok(action) => {
                                let mut m = self.mem.lock().unwrap();
                                m.last.insert(key, (String::new(), Instant::now(), false));
                                m.https_off = None;
                                drop(m);
                                results.push(json!({ "name": name, "type": "HTTPS", "ok": true, "action": action }));
                            }
                            Err(e) if dnsprov::unavailable(&e).is_some() => {
                                let note = dnsprov::unavailable(&e).unwrap_or_default();
                                warn!("DDNS {name} HTTPS 記錄：{note}");
                                self.mem.lock().unwrap().https_off = Some((note.clone(), Instant::now() + HTTPS_OFF_RETRY));
                                skipped.push(json!({ "what": "httpsRecord", "note": note }));
                            }
                            Err(e) => {
                                if dnsprov::is_throttled(&e) {
                                    throttle_hit = true;
                                } else {
                                    had_err = true;
                                }
                                results
                                    .push(json!({ "name": name, "type": "HTTPS", "ok": false, "action": "error", "error": e.to_string() }))
                            }
                        }
                    }
                }
            }
            st["sources"] = Value::Array(sources);
            st["records"] = Value::Array(results);
        }
        if c.proxied && !caps.proxied {
            skipped.push(json!({ "what": "proxied", "note": format!("{} 沒有代理功能，已略過", prov.label()) }));
        }
        st["skipped"] = Value::Array(skipped);
        if let Some((left, until)) = prov.throttled() {
            st["throttledUntil"] = json!(until);
            if st["error"].is_null() {
                st["error"] = json!(dnsprov::Throttled {
                    secs: left.as_secs().max(1)
                }
                .to_string());
            }
        }
        {
            // 連續失敗的次數（被限制請求頻率另外照 Retry-After，不算）
            let mut m = self.mem.lock().unwrap();
            if had_err {
                m.fails = m.fails.saturating_add(1);
            } else if !throttle_hit {
                m.fails = 0;
            }
        }
        *self.status.lock().unwrap() = st.clone();
        st
    }

    pub fn spawn(self: &Arc<Self>) {
        if let Err(e) = &self.prov {
            error!("DDNS 停用：{e}");
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            loop {
                // 業者 API 與 web 偵測都是 TLS：系統時間對時之後才做（不記成失敗）
                crate::clock::wait_synced().await;
                me.update(false).await;
                tokio::time::sleep(me.next_wait()).await;
            }
        });
    }
}

#[cfg(test)]
mod https_record_tests {
    use super::*;

    #[test]
    fn port_443_and_others() {
        assert_eq!(
            https_record("dns.example.net", 443, 443),
            ("dns.example.net".into(), ".".into(), "alpn=\"h3,h2\"".into())
        );
        // DoH 在 8443（443 被占用）：瀏覽器查 _8443._https，target 是網域本身
        assert_eq!(
            https_record("dns.example.net", 8443, 8443),
            (
                "_8443._https.dns.example.net".into(),
                "dns.example.net.".into(),
                "alpn=\"h3,h2\" port=8443".into()
            )
        );
        // DoH3 另外用 UDP 8444：只宣告 h3
        assert_eq!(
            https_record("dns.example.net", 443, 8444).2,
            "alpn=\"h3\" no-default-alpn port=8444"
        );
    }

    #[test]
    fn ports_from_config() {
        let c = |over: Value| {
            let mut cfg = kuroshio_config::build(&json!({ "domain": "dns.example.net", "ddns": { "enabled": true } }));
            kuroshio_config::merge(&mut cfg, &over);
            Config::from_cfg(&cfg).unwrap().https_ports
        };
        // 自己做 TLS（明確給了憑證）、聽 8443：外面也是 8443，DoH3 預設同一個埠號
        let tls = json!({ "listen": { "doh": { "enabled": true, "host": "0.0.0.0", "port": 8443, "tls": true, "http3": true } } });
        assert_eq!(c(tls.clone()), (8443, 8443));
        let mut sep = tls.clone();
        sep["listen"]["doh"]["http3Port"] = json!(8444);
        assert_eq!(c(sep), (8443, 8444));
        // 路由器把 WAN 443 轉到本機 8443
        let mut fwd = tls;
        fwd["listen"]["doh"]["publicPort"] = json!(443);
        assert_eq!(c(fwd), (443, 443));
        // 反向代理在前面（DoH 本身是明文）：外面是 443
        assert_eq!(
            c(json!({ "listen": { "doh": { "enabled": true, "host": "127.0.0.1", "port": 8053, "tls": false, "http3": true } } })),
            (443, 443)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_and_legacy_fields() {
        let c = |v: Value| interfaces_from_cfg(&kuroshio_config::with_overrides(&json!({ "ddns": v })));
        assert!(c(json!({})).is_empty(), "預設：系統預設路由");
        assert_eq!(
            c(json!({ "interfaces": ["pppoe-wan", " wanb ", "pppoe-wan", ""] })),
            vec![IfaceSel::both("pppoe-wan"), IfaceSel::both("wanb")]
        );
        // 舊欄位：只有「讀網卡」模式用到；iface6 沒填時 IPv6 也讀 iface4
        assert_eq!(
            c(json!({ "ipSource": "interface", "iface4": "eth1" })),
            vec![IfaceSel::both("eth1")]
        );
        assert_eq!(
            c(json!({ "ipSource": "interface", "iface4": "eth1", "iface6": "eth2" })),
            vec![
                IfaceSel {
                    name: "eth1".into(),
                    v4: true,
                    v6: false
                },
                IfaceSel {
                    name: "eth2".into(),
                    v4: false,
                    v6: true
                }
            ]
        );
        assert!(
            c(json!({ "ipSource": "web", "iface4": "eth1" })).is_empty(),
            "web 模式以前不看 iface4：行為不變"
        );
        assert_eq!(
            c(json!({ "ipSource": "interface", "iface4": "eth1", "interfaces": ["wan"] })),
            vec![IfaceSel::both("wan")],
            "有寫 interfaces 就以它為準"
        );
    }

    #[test]
    fn defaults_publish_ipv4_only() {
        let c = Config::from_cfg(&kuroshio_config::with_overrides(
            &json!({ "domain": "dns.example.com", "ddns": { "enabled": true, "apiToken": "x" } }),
        ))
        .unwrap();
        assert!(c.ipv4 && !c.ipv6, "IPv6 預設不發布");
        assert_eq!(c.records, vec!["dns.example.com"], "只填綁定網域：更新它");
        assert!(c.interfaces.is_empty());
        assert_eq!(c.gone_runs, GONE_RUNS);
    }
}
