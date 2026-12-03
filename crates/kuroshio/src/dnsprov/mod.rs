//! DNS 業者介面（3.6.0 P1，規格 12 第 2 節）：DDNS 與內建 ACME 共用
//!
//! - 業者：Cloudflare（自己的網域）、deSEC（`<名稱>.dedyn.io`）、DuckDNS（`<名稱>.duckdns.org`）、
//!   Dynu（`<名稱>.freeddns.org` 等，3.6.1）
//! - 以「一個名稱、一種類型的一整組記錄」為單位：先讀（[`DnsProvider::read`]），用純函式 [`plan`] 算出每筆要怎麼做，
//!   再交給業者照計畫寫入（[`DnsProvider::apply`]：Cloudflare、Dynu 逐筆、deSEC 整組 `PUT`、DuckDNS 一次更新）
//! - 共用的錯誤處理：HTTP 429 照 `Retry-After`（沒給就 60 秒，最多 1 小時），這段期間這個業者的請求全部延後；
//!   錯誤訊息只寫業者名稱、方法、路徑（不含查詢字串）與業者回的訊息，不寫 token

pub mod cloudflare;
pub mod desec;
pub mod desec_signup;
pub mod duckdns;
pub mod dynu;

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;

pub use cloudflare::Cloudflare;
pub use desec::Desec;
pub use duckdns::DuckDns;
pub use dynu::Dynu;

/// 黑潮 DNS 建立 / 接手的記錄在 Cloudflare 上的註解（comment）：只有帶這個標記的記錄才會被刪除
pub const MARK: &str = "kuroshio-ddns";

/// 認得的業者（`ddns.provider`、`acme.provider`）
pub const PROVIDERS: [&str; 4] = ["cloudflare", "desec", "duckdns", "dynu"];

/// 業者的顯示名稱
pub fn label(id: &str) -> &'static str {
    match id {
        "desec" => "deSEC",
        "duckdns" => "DuckDNS",
        "dynu" => "Dynu",
        _ => "Cloudflare",
    }
}

/// token 欄位的名稱（錯誤訊息、設定頁用）
pub fn token_label(id: &str) -> &'static str {
    match id {
        "desec" => "deSEC Token",
        "duckdns" => "DuckDNS Token",
        "dynu" => "Dynu Secret",
        _ => "Cloudflare API Token",
    }
}

/// 除了 token 還要另外一個 ID 的業者（Dynu 的 OAuth2 Client ID，`ddns.apiId` / `acme.apiId`）：欄位的名稱
pub fn id_label(id: &str) -> Option<&'static str> {
    match id {
        "dynu" => Some("Dynu Client ID"),
        _ => None,
    }
}

/// 少了哪一個認證資料（狀態、錯誤訊息用）：None = 都有
pub fn missing_credential(provider: &str, api_id: &str, token: &str) -> Option<&'static str> {
    if let Some(l) = id_label(provider).filter(|_| api_id.trim().is_empty()) {
        return Some(l);
    }
    token.trim().is_empty().then(|| token_label(provider))
}

/// 業者 API 的預設網址（`ddns.api`、`acme.api` 可以覆寫，測試用）
pub fn default_api(id: &str) -> &'static str {
    match id {
        "desec" => desec::API,
        "duckdns" => duckdns::API,
        "dynu" => dynu::API,
        _ => cloudflare::API,
    }
}

/// 內建 ACME 加完驗證記錄後預設等多久（`acme.propagationSec = 0` 時；deSEC、DuckDNS、Dynu 待實測後定案）
pub fn default_propagation(id: &str) -> Duration {
    Duration::from_secs(match id {
        "desec" | "duckdns" | "dynu" => 60,
        _ => 15,
    })
}

/// 設定裡的 token 交給業者之前都經過這裡（DDNS 與 ACME 共用）。
/// deSEC 多一個退路（設定頁註冊完成、還沒套用時用狀態目錄裡的 token，規格 12 第 7A 節），集中在 [`desec::token`]
pub fn resolve_token(cfg: &Value, provider: &str, configured: &str) -> String {
    match provider {
        "desec" => desec::token(cfg, configured),
        _ => configured.to_string(),
    }
}

/// 記錄類型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RType {
    A,
    Aaaa,
    Https,
    Txt,
}

impl RType {
    pub fn of(v6: bool) -> RType {
        if v6 {
            RType::Aaaa
        } else {
            RType::A
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            RType::A => "A",
            RType::Aaaa => "AAAA",
            RType::Https => "HTTPS",
            RType::Txt => "TXT",
        }
    }
}

/// 業者能做到哪些事（規格 12 第 2.2 節的表）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// 同一個名稱多筆 A / AAAA
    pub multi_ip: bool,
    /// HTTPS 記錄（含 `_<埠>._https.<網域>`）
    pub https_record: bool,
    /// ACME 的 TXT
    pub txt: bool,
    /// 記錄能標記「是黑潮建立的」
    pub owner_mark: bool,
    /// Cloudflare 代理
    pub proxied: bool,
    /// 讀得到目前的記錄
    pub read_back: bool,
}

impl Caps {
    pub fn json(&self) -> Value {
        json!({
            "multiIp": self.multi_ip, "httpsRecord": self.https_record, "txt": self.txt,
            "ownerMark": self.owner_mark, "proxied": self.proxied, "readBack": self.read_back,
        })
    }
}

/// 業者上的一筆記錄
#[derive(Debug, Clone, PartialEq)]
pub struct Rec {
    pub id: Option<String>,
    pub content: String,
    pub ttl: u32,
    /// 黑潮 DNS 建立 / 接手的（不支援 `owner_mark` 的業者一律 true：這組名稱整組由黑潮管理）
    pub owned: bool,
    /// 業者自己的欄位（Cloudflare：`proxied`）
    pub extra: Value,
}

impl Rec {
    pub fn new(content: &str) -> Rec {
        Rec {
            id: None,
            content: content.to_string(),
            ttl: 0,
            owned: true,
            extra: Value::Null,
        }
    }
}

/// 記錄要有的設定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub ttl: u32,
    /// 代理（`None` = 這家沒有代理功能，不比對）
    pub proxied: Option<bool>,
}

/// 就地更新的種類
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdKind {
    /// 內容一樣，只是標記成黑潮 DNS 管理（結果算 unchanged）
    Mark,
    /// 內容一樣，代理 / TTL 不同
    Settings,
    /// 換內容（同一個出口換 IP）
    Content,
}

/// 為什麼刪
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// 連續幾次確定不在任何出口上
    Gone(u32),
    /// 這一族關掉了（`ddns.ipv4` / `ddns.ipv6 = false`）
    Off,
}

/// 計畫裡的一筆
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// 一樣，不動
    Keep {
        content: String,
    },
    /// 就地更新：`rec` 是原本那一筆，`content` 是新的內容
    Update {
        rec: Rec,
        content: String,
        kind: UpdKind,
    },
    Create {
        content: String,
    },
    Delete {
        rec: Rec,
        why: Why,
    },
    /// 先保留（`note` 寫原因）
    Kept {
        rec: Rec,
        note: String,
    },
    /// 不是黑潮 DNS 建立的記錄：不動
    Foreign {
        rec: Rec,
    },
    /// 這一輪的寫入次數到上限：留到下一輪
    Deferred(Box<Op>),
}

impl Op {
    /// 要不要呼叫業者的 API
    pub fn writes(&self) -> bool {
        matches!(self, Op::Update { .. } | Op::Create { .. } | Op::Delete { .. })
    }
    /// 這筆記錄的內容（結果、日誌用）
    pub fn content(&self) -> &str {
        match self {
            Op::Keep { content } | Op::Create { content } | Op::Update { content, .. } => content,
            Op::Delete { rec, .. } | Op::Kept { rec, .. } | Op::Foreign { rec } => &rec.content,
            Op::Deferred(op) => op.content(),
        }
    }
}

/// 一個名稱、一種類型的計畫
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub ops: Vec<Op>,
    /// 還有待處理的記錄（先保留的、留到下一輪的）
    pub pending: bool,
    /// 連續幾次確定不在了（內容 → 次數）：計畫執行成功後取代原本的計數
    pub misses: HashMap<String, u32>,
    pub settings: Settings,
}

fn same_settings(r: &Rec, s: &Settings) -> bool {
    r.ttl == s.ttl && s.proxied.is_none_or(|p| r.extra["proxied"].as_bool().unwrap_or(false) == p)
}

/// 把 `existing`（業者上這個名稱、這種類型的記錄）對成 `want` 這一組內容的計畫。純函式，規則同 3.5 的 `reconcile()`：
///
/// - 已經有的：設定一樣就不動；代理 / TTL 不同、或還沒標記成自己的，就地更新
/// - 可以改寫的舊記錄：自己的；這個名稱還沒有任何自己的記錄時（舊版建立的、第一次接手）也包含沒標記的
/// - 缺的：知道是哪個出口換了 IP（`prev`：新 IP → 同一個出口上次的 IP）就改它原本那一筆；
///   不知道時，只有在每個出口都有明確結果（`determinate`）才拿別的舊記錄來改，否則建立
/// - 多出來的舊記錄：有出口偵測失敗時先保留（計數不變）；連續 `gone_runs` 次都確定不在任何出口上才刪除
/// - 別人的記錄不動
pub fn plan(
    existing: &[Rec],
    want: &BTreeSet<String>,
    determinate: bool,
    prev: &HashMap<String, String>,
    misses: &HashMap<String, u32>,
    gone_runs: u32,
    settings: Settings,
) -> Plan {
    let any_owned = existing.iter().any(|r| r.owned);
    let mut ops = Vec::new();
    let mut pending = false;

    // 1. 已經有的
    let mut have: BTreeSet<String> = BTreeSet::new();
    let mut stale: Vec<&Rec> = Vec::new();
    for r in existing {
        if !want.contains(&r.content) || !have.insert(r.content.clone()) {
            stale.push(r); // 不在這一組裡，或同一個內容重複的記錄
            continue;
        }
        let same = same_settings(r, &settings);
        if same && r.owned {
            ops.push(Op::Keep {
                content: r.content.clone(),
            });
            continue;
        }
        ops.push(Op::Update {
            rec: r.clone(),
            content: r.content.clone(),
            kind: if same { UpdKind::Mark } else { UpdKind::Settings },
        });
    }

    // 2. 可以改寫的舊記錄
    let (mut pool, foreign): (Vec<&Rec>, Vec<&Rec>) = stale.into_iter().partition(|r| r.owned || !any_owned);

    // 3. 缺的
    for ip in want.iter().filter(|ip| !have.contains(*ip)) {
        let pick = prev
            .get(ip)
            .and_then(|p| pool.iter().position(|r| r.content == *p))
            .or(if determinate && !pool.is_empty() { Some(0) } else { None });
        match pick {
            Some(i) => {
                let old = pool.remove(i);
                ops.push(Op::Update {
                    rec: old.clone(),
                    content: ip.clone(),
                    kind: UpdKind::Content,
                });
            }
            None => ops.push(Op::Create { content: ip.clone() }),
        }
    }

    // 4. 多出來的舊記錄
    let mut work = misses.clone();
    let mut live: HashSet<String> = HashSet::new();
    let g = gone_runs.max(1);
    for r in pool {
        if !determinate {
            live.insert(r.content.clone());
            ops.push(Op::Kept {
                rec: r.clone(),
                note: "有出口這次偵測失敗，先保留".into(),
            });
            pending = true;
            continue;
        }
        let n = {
            let n = work.entry(r.content.clone()).or_insert(0);
            *n += 1;
            *n
        };
        if n >= g {
            work.remove(&r.content);
            ops.push(Op::Delete {
                rec: r.clone(),
                why: Why::Gone(n),
            });
        } else {
            live.insert(r.content.clone());
            ops.push(Op::Kept {
                rec: r.clone(),
                note: format!("不在目前的出口上（{n} / {g} 次後刪除）"),
            });
            pending = true;
        }
    }
    // 回到出口上、或已經不存在的記錄：計數歸零
    work.retain(|k, _| live.contains(k));

    // 5. 別人的記錄
    for r in foreign {
        ops.push(Op::Foreign { rec: r.clone() });
    }
    Plan {
        ops,
        pending,
        misses: work,
        settings,
    }
}

/// 關掉的那一族：自己的記錄全部刪除，別人的不動
pub fn plan_off(existing: &[Rec], settings: Settings) -> Plan {
    let ops = existing
        .iter()
        .map(|r| {
            if r.owned {
                Op::Delete {
                    rec: r.clone(),
                    why: Why::Off,
                }
            } else {
                Op::Foreign { rec: r.clone() }
            }
        })
        .collect();
    Plan {
        ops,
        pending: false,
        misses: HashMap::new(),
        settings,
    }
}

impl Plan {
    /// 這一輪最多呼叫幾次 API：超過的留到下一輪（原則 2、5：一直跳的出口不變成對業者的大量寫入）
    pub fn limit(&mut self, max: usize) {
        let mut n = 0;
        for op in self.ops.iter_mut() {
            if !op.writes() {
                continue;
            }
            n += 1;
            if n <= max {
                continue;
            }
            if let Op::Delete { rec, why: Why::Gone(k) } = op {
                // 下一輪接著刪：計數留著
                self.misses.insert(rec.content.clone(), *k);
            }
            let o = std::mem::replace(op, Op::Keep { content: String::new() });
            *op = Op::Deferred(Box::new(o));
            self.pending = true;
        }
    }

    /// 要不要寫入
    pub fn has_writes(&self) -> bool {
        self.ops.iter().any(Op::writes)
    }

    /// 照計畫執行之後的一整組內容（deSEC 整組 `PUT` 用；順序照計畫）
    pub fn final_set(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |c: &str| {
            if !c.is_empty() && !out.iter().any(|x| x == c) {
                out.push(c.to_string());
            }
        };
        for op in &self.ops {
            match op {
                Op::Keep { content } | Op::Create { content } | Op::Update { content, .. } => push(content),
                Op::Kept { rec, .. } | Op::Foreign { rec } => push(&rec.content),
                Op::Delete { .. } => {}
                Op::Deferred(o) => match o.as_ref() {
                    Op::Update { rec, .. } | Op::Delete { rec, .. } => push(&rec.content),
                    _ => {}
                },
            }
        }
        out
    }
}

/// 執行的結果
#[derive(Debug, Clone, Default)]
pub struct Applied {
    /// 照順序做完幾筆（日誌用）
    pub done: usize,
    /// 呼叫了幾次會改記錄的 API
    pub writes: u32,
    /// 業者自己回報的結果（DuckDNS：`updated` / `unchanged`），蓋過計畫的動作
    pub action: Option<&'static str>,
}

/// 執行到一半失敗：前 `done` 筆已經做完
#[derive(Debug)]
pub struct ApplyError {
    pub done: usize,
    pub error: anyhow::Error,
}

impl From<anyhow::Error> for ApplyError {
    fn from(error: anyhow::Error) -> ApplyError {
        ApplyError { done: 0, error }
    }
}

/// ACME 驗證記錄：之後刪除要用的憑據
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtHandle {
    pub name: String,
    pub value: String,
    /// 業者的記錄 id（Cloudflare：記錄 id；Dynu：`<網域 id>/<記錄 id>`）
    pub id: Option<String>,
}

/// 業者介面（以「一個名稱、一種類型的一整組記錄」為單位）
#[allow(async_fn_in_trait)]
pub trait DnsProvider {
    /// `cloudflare` / `desec` / `duckdns` / `dynu`
    fn id(&self) -> &'static str;
    fn caps(&self) -> Caps;
    /// 讀目前的記錄（`read_back` 為 false 的業者回 None）
    async fn read(&self, name: &str, rtype: RType) -> Result<Option<Vec<Rec>>>;
    /// 照計畫寫入
    async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError>;
    /// ACME：新增驗證用的 TXT
    async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle>;
    async fn remove_txt(&self, h: &TxtHandle) -> Result<()>;
    /// 實際用的 TTL（`ddns.ttl`：1 = 業者自動）
    async fn effective_ttl(&self, _name: &str, ttl: u32) -> Result<u32> {
        Ok(ttl)
    }
    /// 每個名稱每一族一輪最多呼叫幾次會改記錄的 API
    fn write_limit(&self, _want: usize) -> usize {
        usize::MAX
    }
}

/// 設定選到的業者
pub enum Provider {
    Cloudflare(Cloudflare),
    Desec(Desec),
    Duckdns(DuckDns),
    Dynu(Dynu),
}

macro_rules! each {
    ($s:expr, $p:ident => $e:expr) => {
        match $s {
            Provider::Cloudflare($p) => $e,
            Provider::Desec($p) => $e,
            Provider::Duckdns($p) => $e,
            Provider::Dynu($p) => $e,
        }
    };
}

impl Provider {
    /// `state` = DuckDNS 記住自己發布過什麼的檔案（沒有讀取的 API；None = 只記在記憶體）
    pub fn new(id: &str, api: &str, token: &str, zone: &str, state: Option<PathBuf>) -> std::result::Result<Provider, String> {
        Provider::open(id, api, "", token, zone, state)
    }
    /// 同 [`Provider::new`]，多一個 `api_id`（Dynu 的 OAuth2 Client ID；其他業者不用）
    pub fn open(
        id: &str,
        api: &str,
        api_id: &str,
        token: &str,
        zone: &str,
        state: Option<PathBuf>,
    ) -> std::result::Result<Provider, String> {
        match id {
            "cloudflare" => Ok(Provider::Cloudflare(Cloudflare::new(api, token, zone))),
            "desec" => Ok(Provider::Desec(Desec::new(api, token))),
            "duckdns" => Ok(Provider::Duckdns(DuckDns::new(api, token, state))),
            "dynu" => Ok(Provider::Dynu(Dynu::new(api, api_id, token))),
            other => Err(format!(
                "不認識的 DNS 業者「{}」（只支援 cloudflare / desec / duckdns / dynu）",
                kuroshio_net::text::clean_text(other, 32)
            )),
        }
    }
    pub fn id(&self) -> &'static str {
        each!(self, p => p.id())
    }
    pub fn caps(&self) -> Caps {
        each!(self, p => p.caps())
    }
    pub fn label(&self) -> &'static str {
        label(self.id())
    }
    pub async fn read(&self, name: &str, rtype: RType) -> Result<Option<Vec<Rec>>> {
        each!(self, p => p.read(name, rtype).await)
    }
    pub async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError> {
        each!(self, p => p.apply(name, rtype, plan).await)
    }
    pub async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle> {
        each!(self, p => p.add_txt(name, value).await)
    }
    pub async fn remove_txt(&self, h: &TxtHandle) -> Result<()> {
        each!(self, p => p.remove_txt(h).await)
    }
    pub async fn effective_ttl(&self, name: &str, ttl: u32) -> Result<u32> {
        each!(self, p => p.effective_ttl(name, ttl).await)
    }
    pub fn write_limit(&self, want: usize) -> usize {
        each!(self, p => p.write_limit(want))
    }
    /// 這一族（`v6`）同一個名稱可以放多筆嗎：能力表的 `multi_ip`；Dynu 被拒過時暫時不行
    pub fn multi_ip(&self, v6: bool) -> bool {
        match self {
            Provider::Dynu(p) => p.multi_ip(v6),
            p => p.caps().multi_ip,
        }
    }
    /// HTTPS 記錄（只有 `https_record` 的業者）：回傳 `created` / `updated` / `unchanged`
    pub async fn https(&self, name: &str, target: &str, value: &str) -> Result<&'static str> {
        match self {
            Provider::Cloudflare(p) => p.https_upsert(name, target, value).await,
            Provider::Desec(p) => p.https_upsert(name, target, value).await,
            Provider::Dynu(p) => p.https_upsert(name, target, value).await,
            Provider::Duckdns(_) => anyhow::bail!("DuckDNS 不支援 HTTPS 記錄"),
        }
    }
    /// 被限制請求頻率中：還要等多久、到什麼時候（Unix 毫秒）
    pub fn throttled(&self) -> Option<(Duration, u64)> {
        throttled(&each!(self, p => p.throttle_key()))
    }
}

// ---------------- 請求頻率限制（429） ----------------

/// 被業者限制請求頻率：這段期間這個業者的請求全部延後
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Throttled {
    pub secs: u64,
}

impl std::fmt::Display for Throttled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "業者限制請求頻率，{} 秒後再試", self.secs)
    }
}

impl std::error::Error for Throttled {}

/// `Retry-After` 沒給（或給的是日期）時等多久
pub const THROTTLE_DEFAULT: Duration = Duration::from_secs(60);
/// 最多等多久
pub const THROTTLE_MAX: Duration = Duration::from_secs(3600);

/// （業者|API 網址）→（到什麼時候, Unix 毫秒）。DDNS 與 ACME 用同一家、同一個網址時共用
static THROTTLE: Mutex<Option<HashMap<String, (Instant, u64)>>> = Mutex::new(None);

/// 還在限制中的話回傳（剩多久, 到什麼時候的 Unix 毫秒）
pub fn throttled(key: &str) -> Option<(Duration, u64)> {
    let mut g = THROTTLE.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    m.retain(|_, (t, _)| *t > now);
    m.get(key).map(|(t, ms)| (*t - now, *ms))
}

/// `Retry-After` 的秒數（只接受秒數；沒給、看不懂就 60 秒），限制在 1 秒～1 小時
pub fn retry_after(v: Option<&str>) -> Duration {
    v.and_then(|s| s.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(THROTTLE_DEFAULT)
        .clamp(Duration::from_secs(1), THROTTLE_MAX)
}

/// 業者回 429：記下來（同一段期間只寫一行 WARN），回傳要給呼叫端的錯誤
pub fn note_throttle(key: &str, who: &str, retry: Option<&str>) -> anyhow::Error {
    let d = retry_after(retry);
    let fresh = {
        let mut g = THROTTLE.lock().unwrap();
        let m = g.get_or_insert_with(HashMap::new);
        let now = Instant::now();
        let active = m.get(key).is_some_and(|(t, _)| *t > now);
        let until_ms = kuroshio_net::fetch::now_ms() + d.as_millis() as u64;
        m.insert(key.to_string(), (now + d, until_ms));
        !active
    };
    if fresh {
        warn!("{who} 限制請求頻率，{} 秒內不再呼叫它的 API", d.as_secs());
    }
    anyhow::Error::new(Throttled { secs: d.as_secs() })
}

/// 呼叫 API 之前：還在限制中就直接回錯誤（不連線）
pub fn check_throttle(key: &str) -> Result<()> {
    match throttled(key) {
        Some((left, _)) => Err(anyhow::Error::new(Throttled {
            secs: left.as_secs().max(1),
        })),
        None => Ok(()),
    }
}

/// 錯誤是不是「被限制請求頻率」
pub fn is_throttled(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<Throttled>())
}

/// 這個帳號不能用這項功能（例如 Dynu 免費帳號不能新增 HTTPS 記錄）：不是暫時的錯誤，呼叫端改成「略過」、隔一天再試，
/// 不算 DDNS 失敗（不拉長檢查間隔）。內容是給使用者看的說明
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unavailable {}

/// 錯誤是「這個帳號不能用這項功能」的話，回傳說明
pub fn unavailable(e: &anyhow::Error) -> Option<String> {
    e.chain().find_map(|c| c.downcast_ref::<Unavailable>()).map(|u| u.0.clone())
}

/// 錯誤訊息裡不能有 token：萬一出現就遮掉
pub fn scrub(msg: String, token: &str) -> String {
    if token.len() >= 4 && msg.contains(token) {
        msg.replace(token, "***")
    } else {
        msg
    }
}

#[cfg(test)]
mod tests;
