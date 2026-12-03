//! Dynu（3.6.1 P8，規格 12 第 7B 節）：免費的 `<名稱>.freeddns.org` 等子網域（`dynu.net` 只給企業帳號），也可以管自己的網域
//!
//! - 網址 `https://api.dynu.com/v2`（`ddns.api` 可以覆寫，測試用）；欄位照 Dynu 的 OpenAPI 規格（`Dynu.API.OAS`）
//! - 認證：OAuth2 的 Client ID＋Secret，`GET /oauth2/token` 用 Basic 認證拿 bearer（8 小時有效）。bearer 只記在記憶體，
//!   到期前 10 分鐘或收到 401 時重拿一次；重拿也失敗就照共用的錯誤處理（下一輪再試）
//! - 找所屬的網域：`GET /dns/getroot/<名稱>` → 網域 `id`、`domainName`、`node`（子名稱）。找不到時往上一層再找（最多 4 層）
//! - 網域本身有「主要 IP」（網域物件的 `ipv4Address` / `ipv6Address`，開關是 `ipv4` / `ipv6`；`POST /dns/<id>`，只改 IP、
//!   開關與 TTL，其他欄位照讀回來的送回去）。實測：同一個名稱有 A / AAAA 記錄時，Dynu 的名稱伺服器只回記錄、主要 IP 被蓋掉。
//!   所以網域本身只有一個 IP 時寫在主要 IP；多出口（兩個以上）時每個 IP 一筆記錄（子名稱空白），主要 IP 寫第一個 IP
//!   （記錄沒了才生效）。子名稱全部用記錄（`/dns/<id>/record`，一筆一個 IP，每筆有自己的 `id`）
//! - 記錄沒有註解：`ddns.records` 裡的名稱，它的 A / AAAA **整組由黑潮管理**；其他名稱、其他類型一律不碰
//! - 同一個名稱多筆被 Dynu 拒絕時：那一族改成只放一個 IP（同 DuckDNS，寫進 `skipped`），24 小時後再試一次多筆
//! - HTTPS 記錄：`recordType: "HTTPS"`、`svcPriority`、`targetName`、`svcParams`（`[{ "type": "ALPN", "alpnIds": [...] },
//!   { "type": "Port", "port": N }, { "type": "NoDefaultALPN" }]`）。實測：免費帳號新增 HTTPS 記錄回 HTTP 503
//!   `Quota Exception`：當成「這個帳號不能用」（[`super::Unavailable`]），DDNS 寫進「略過」、隔天再試
//! - ACME：TXT 記錄（`textData`）逐筆新增、刪除，同一個名稱可以同時有兩筆（網域本身加萬用字元）
//! - Dynu 的錯誤可能是 HTTP 狀態碼，也可能是 200 加上 `exception: { statusCode, type, message }`：兩種都當錯誤
//! - 錯誤訊息只寫業者名稱、方法、路徑與 Dynu 回的訊息；Client ID、Secret、bearer 不進日誌、錯誤訊息與狀態

use super::{Applied, ApplyError, Caps, DnsProvider, Op, Plan, RType, Rec, TxtHandle};
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use kuroshio_net::fetch::{request_meta, Request};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;

pub const API: &str = "https://api.dynu.com/v2";

/// 網域本身的「主要 IP」在 [`Rec::id`] 的寫法（Dynu 的記錄 id 是數字，不會撞到）
pub const PRIMARY: &str = "@domain";

/// bearer 在到期前多久重拿
pub const TOKEN_MARGIN: Duration = Duration::from_secs(600);
/// Dynu 沒回 `expires_in` 時當成多久（Dynu 的 bearer 是 8 小時）
pub const TOKEN_LIFE: Duration = Duration::from_secs(8 * 3600);
/// 同一個名稱多筆被拒之後，多久再試一次多筆
pub const SINGLE_RETRY: Duration = Duration::from_secs(86400);
/// ACME 驗證記錄的 TTL（同 acme.sh 的 dns_dynu）
pub const TXT_TTL: u32 = 90;
/// HTTPS 記錄的 TTL（同 Cloudflare、deSEC）
pub const HTTPS_TTL: u32 = 300;

/// 網域物件裡唯讀的欄位：寫回去時拿掉（`token` 是 Dynu 給這個網域的更新密碼，也不留在記憶體）
const READ_ONLY: [&str; 8] = [
    "statusCode",
    "exception",
    "id",
    "unicodeName",
    "token",
    "state",
    "createdOn",
    "updatedOn",
];

/// 名稱所屬的網域
#[derive(Debug, Clone, PartialEq, Eq)]
struct Root {
    id: u64,
    /// 網域名稱（小寫、沒有結尾的點）
    domain: String,
    /// 子名稱（網域本身是空字串）
    node: String,
}

/// Dynu 回的錯誤：有效的狀態碼（`exception.statusCode`，沒有就是 HTTP 狀態碼）、種類、訊息
#[derive(Debug, Clone)]
struct ApiErr {
    code: u16,
    kind: String,
    msg: String,
}

pub struct Dynu {
    api: String,
    client_id: String,
    secret: String,
    /// （bearer, 什麼時候重拿）：只在記憶體
    bearer: tokio::sync::Mutex<Option<(String, Instant)>>,
    /// 名稱 → 所屬的網域（只在記憶體；重新載入後重找）
    roots: Mutex<HashMap<String, Root>>,
    /// 網域 id → 上次讀到的網域物件（拿掉唯讀欄位；寫回網域本身的主要 IP 用）
    domains: Mutex<HashMap<u64, Value>>,
    /// 同一個名稱多筆被拒（[A, AAAA]）：到什麼時候以前只放一個 IP
    single: Mutex<[Option<Instant>; 2]>,
}

fn fam(rtype: RType) -> usize {
    usize::from(rtype == RType::Aaaa)
}

/// 主要 IP 的欄位：（開關, 位址）
fn primary_keys(rtype: RType) -> (&'static str, &'static str) {
    match rtype {
        RType::Aaaa => ("ipv6", "ipv6Address"),
        _ => ("ipv4", "ipv4Address"),
    }
}

/// IP 整理成標準寫法（Dynu 讀回來的 IPv6 可能是別的寫法）；不是 IP 就原樣
fn norm_ip(s: &str) -> String {
    s.trim()
        .parse::<IpAddr>()
        .map(|i| i.to_string())
        .unwrap_or_else(|_| s.trim().to_string())
}

/// A / AAAA 記錄的位址（沒有位址欄位時看 `content`）
fn rec_ip(r: &Value, rtype: RType) -> String {
    r[primary_keys(rtype).1]
        .as_str()
        .or(r["content"].as_str())
        .map(norm_ip)
        .unwrap_or_default()
}

fn ttl_of(v: &Value) -> Option<u32> {
    v["ttl"].as_u64().map(|t| t.min(u32::MAX as u64) as u32)
}

/// 讀回來的網域物件只留可以寫回去的欄位
fn writable(mut j: Value) -> Value {
    if let Some(o) = j.as_object_mut() {
        for k in READ_ONLY {
            o.remove(k);
        }
    }
    j
}

/// HTTPS 記錄的參數（`https_record()` 的值，例如 `alpn="h3,h2" port=8443`）→ Dynu 的 `svcParams`
pub fn svc_params(value: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for part in value.split_whitespace() {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let v = v.trim_matches('"');
        match k.to_ascii_lowercase().as_str() {
            "alpn" => out.push(json!({ "type": "ALPN", "alpnIds": v.split(',').filter(|x| !x.is_empty()).collect::<Vec<_>>() })),
            "port" => {
                if let Ok(p) = v.parse::<u16>() {
                    out.push(json!({ "type": "Port", "port": p }));
                }
            }
            "no-default-alpn" => out.push(json!({ "type": "NoDefaultALPN" })),
            _ => {}
        }
    }
    out
}

/// `svcParams` → 比對用的寫法（`alpn=h3,h2 no-default-alpn port=8443`；看不懂的參數原樣列出，一定比不過）
fn svc_canon(params: &[Value]) -> String {
    let (mut alpn, mut nda, mut port, mut other) = (None, false, None, Vec::new());
    for p in params {
        let t = p["type"].as_str().unwrap_or("").to_ascii_lowercase().replace(['-', '_'], "");
        match t.as_str() {
            "alpn" => {
                let ids: Vec<&str> = p["alpnIds"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                alpn = Some(ids.join(","));
            }
            "nodefaultalpn" => nda = true,
            "port" => port = p["port"].as_u64().or_else(|| p["port"].as_str().and_then(|s| s.parse().ok())),
            _ => other.push(p.to_string()),
        }
    }
    let mut s = Vec::new();
    if let Some(a) = alpn {
        s.push(format!("alpn={a}"));
    }
    if nda {
        s.push("no-default-alpn".into());
    }
    if let Some(p) = port {
        s.push(format!("port={p}"));
    }
    s.extend(other);
    s.join(" ")
}

/// target 比對：`.`、空白都是「同一個名稱」；其他去掉結尾的點、小寫
fn norm_target(t: &str) -> String {
    t.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Dynu {
    pub fn new(api: &str, client_id: &str, secret: &str) -> Dynu {
        Dynu {
            api: api.trim_end_matches('/').to_string(),
            client_id: client_id.trim().to_string(),
            secret: secret.trim().to_string(),
            bearer: tokio::sync::Mutex::new(None),
            roots: Mutex::new(HashMap::new()),
            domains: Mutex::new(HashMap::new()),
            single: Mutex::new([None, None]),
        }
    }

    pub(crate) fn throttle_key(&self) -> String {
        format!("dynu|{}", self.api)
    }

    /// 錯誤訊息裡不能有 Client ID、Secret、bearer：萬一出現就遮掉
    fn scrub(&self, msg: String, bearer: &str) -> String {
        let msg = super::scrub(msg, &self.secret);
        let msg = super::scrub(msg, &self.client_id);
        super::scrub(msg, bearer)
    }

    /// 同一個名稱可以放多筆 A（`v6 = false`）/ AAAA 嗎：被拒過的 24 小時內不行
    pub fn multi_ip(&self, v6: bool) -> bool {
        let mut g = self.single.lock().unwrap();
        let slot = &mut g[usize::from(v6)];
        if slot.is_some_and(|t| Instant::now() >= t) {
            *slot = None;
        }
        slot.is_none()
    }

    // ---------------- 認證 ----------------

    /// `GET /oauth2/token`（Basic 認證）→（bearer, 有效多久）
    async fn fetch_token(&self) -> Result<(String, Duration)> {
        if self.client_id.is_empty() {
            bail!("沒有設定 Dynu Client ID");
        }
        if self.secret.is_empty() {
            bail!("沒有設定 Dynu Secret");
        }
        let key = self.throttle_key();
        super::check_throttle(&key)?;
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", self.client_id, self.secret));
        let req = Request {
            method: "GET",
            headers: vec![
                ("Authorization".into(), format!("Basic {basic}")),
                ("Accept".into(), "application/json".into()),
            ],
            body: None,
        };
        let r = request_meta(&format!("{}/oauth2/token", self.api), &req, 65536, Duration::from_secs(15))
            .await
            .map_err(|e| anyhow!(self.scrub(format!("Dynu API GET /oauth2/token：{e:#}"), &basic)))?;
        if r.status == 429 {
            return Err(super::note_throttle(&key, "Dynu API", r.retry_after.as_deref()));
        }
        let j: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        let e = api_err(r.status, &j);
        if let Some(e) = e {
            if matches!(e.code, 400 | 401 | 403) {
                bail!("Dynu 不接受這組 Client ID／Secret（請到 Dynu 控制台的 API Credentials 確認 OAuth2 的 Client ID 與 Secret）");
            }
            bail!(self.scrub(format!("Dynu API GET /oauth2/token：{}", e.text()), &basic));
        }
        let token = j["access_token"].as_str().unwrap_or("").trim().to_string();
        if token.is_empty() || token.len() > 8192 || token.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("Dynu API GET /oauth2/token：回應裡沒有可以用的 access_token");
        }
        let life = j["expires_in"]
            .as_u64()
            .map(Duration::from_secs)
            .unwrap_or(TOKEN_LIFE)
            .clamp(Duration::from_secs(60), Duration::from_secs(86400));
        Ok((token, life))
    }

    /// 目前的 bearer；`failed` = 剛被拒（401）的那一個：還是它就重拿一次（同時被拒的請求只重拿一次）
    async fn bearer(&self, failed: Option<&str>) -> Result<String> {
        let mut g = self.bearer.lock().await;
        if let Some((t, at)) = g.as_ref() {
            let stale = failed == Some(t.as_str());
            if !stale && Instant::now() < *at {
                return Ok(t.clone());
            }
        }
        *g = None;
        let (t, life) = self.fetch_token().await?;
        let refresh = life.saturating_sub(TOKEN_MARGIN).max(Duration::from_secs(60));
        *g = Some((t.clone(), Instant::now() + refresh));
        Ok(t)
    }

    // ---------------- 呼叫 API ----------------

    /// 呼叫 API：`Ok(Ok(內容))` = 成功；`Ok(Err(..))` = Dynu 回錯誤（呼叫端決定怎麼處理）；`Err` = 連不上、被限制請求頻率。
    /// 收到 401 時重拿 bearer 再試一次
    async fn call_raw(&self, method: &str, path: &str, body: Option<&Value>) -> Result<std::result::Result<Value, ApiErr>> {
        let key = self.throttle_key();
        let b = body.map(|v| serde_json::to_vec(v).unwrap());
        let mut failed: Option<String> = None;
        for _ in 0..2 {
            super::check_throttle(&key)?;
            let tok = self.bearer(failed.as_deref()).await?;
            let req = Request {
                method,
                headers: vec![
                    ("Authorization".into(), format!("Bearer {tok}")),
                    ("Accept".into(), "application/json".into()),
                    ("Content-Type".into(), "application/json".into()),
                ],
                body: b.as_deref(),
            };
            let r = request_meta(&format!("{}{path}", self.api), &req, 1 << 20, Duration::from_secs(15))
                .await
                .map_err(|e| anyhow!(self.scrub(format!("Dynu API {method} {}：{e:#}", shown(path)), &tok)))?;
            let j: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            match api_err(r.status, &j) {
                None => return Ok(Ok(j)),
                Some(e) if e.code == 429 => {
                    return Err(super::note_throttle(&key, "Dynu API", r.retry_after.as_deref()));
                }
                Some(e) if e.code == 401 && failed.is_none() => failed = Some(tok),
                Some(mut e) => {
                    e.msg = self.scrub(e.msg, &tok);
                    return Ok(Err(e));
                }
            }
        }
        Ok(Err(ApiErr {
            code: 401,
            kind: String::new(),
            msg: "Dynu 拒絕這個 bearer（重拿之後還是一樣）".into(),
        }))
    }

    /// 同 [`Self::call_raw`]，但 Dynu 回的錯誤也當錯誤
    async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        match self.call_raw(method, path, body).await? {
            Ok(j) => Ok(j),
            Err(e) => bail!("Dynu API {method} {}：{}", shown(path), e.text()),
        }
    }

    /// 名稱所屬的網域（`GET /dns/getroot/<名稱>`）：找不到時往上一層再找（`_acme-challenge.…`、`_8443._https.…` 不一定有記錄）
    async fn root(&self, name: &str) -> Result<Root> {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(r) = self.roots.lock().unwrap().get(&name) {
            return Ok(r.clone());
        }
        let not_found = || anyhow!("這個 Dynu 帳號沒有 {name} 所屬的網域（請確認名稱與 Client ID／Secret）");
        let mut cand = name.clone();
        for _ in 0..5 {
            match self.call_raw("GET", &format!("/dns/getroot/{cand}"), None).await? {
                Ok(j) => {
                    let domain = j["domainName"]
                        .as_str()
                        .unwrap_or("")
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    let id = j["id"].as_u64().unwrap_or(0);
                    if id == 0 || domain.is_empty() || !(name == domain || name.ends_with(&format!(".{domain}"))) {
                        return Err(not_found());
                    }
                    let node = if name == domain {
                        String::new()
                    } else {
                        name[..name.len() - domain.len() - 1].to_string()
                    };
                    let r = Root { id, domain, node };
                    self.roots.lock().unwrap().insert(name, r.clone());
                    return Ok(r);
                }
                Err(e) if matches!(e.code, 404 | 501) => {
                    // 往上一層（至少留兩層）
                    match cand.split_once('.') {
                        Some((_, rest)) if rest.contains('.') => cand = rest.to_string(),
                        _ => return Err(not_found()),
                    }
                }
                Err(e) => bail!("Dynu API GET /dns/getroot：{}", e.text()),
            }
        }
        Err(not_found())
    }

    /// 讀網域物件（`GET /dns/<id>`），記下可以寫回去的欄位
    async fn read_domain(&self, id: u64) -> Result<Value> {
        let j = writable(self.call("GET", &format!("/dns/{id}"), None).await?);
        self.domains.lock().unwrap().insert(id, j.clone());
        Ok(j)
    }

    /// 網域物件：記憶體裡有就用（`read` 每次都重讀，`apply` 接在後面用）
    async fn domain(&self, id: u64) -> Result<Value> {
        let known = self.domains.lock().unwrap().get(&id).cloned();
        match known {
            Some(j) => Ok(j),
            None => self.read_domain(id).await,
        }
    }

    /// 網域的全部記錄（`GET /dns/<id>/record`）
    async fn records(&self, id: u64) -> Result<Vec<Value>> {
        let j = self.call("GET", &format!("/dns/{id}/record"), None).await?;
        Ok(j["dnsRecords"].as_array().cloned().unwrap_or_default())
    }

    /// 這個子名稱、這種類型的記錄
    async fn records_of(&self, root: &Root, rtype: &str) -> Result<Vec<Value>> {
        Ok(self
            .records(root.id)
            .await?
            .into_iter()
            .filter(|r| {
                r["recordType"].as_str().is_some_and(|t| t.eq_ignore_ascii_case(rtype))
                    && r["nodeName"]
                        .as_str()
                        .unwrap_or("")
                        .trim()
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(&root.node)
            })
            .collect())
    }

    /// 改網域本身的主要 IP（`POST /dns/<id>`）：只改 IP、開關與 TTL，其他欄位照讀回來的送回去
    async fn set_primary(&self, id: u64, rtype: RType, ip: Option<&str>, ttl: u32) -> Result<()> {
        let (flag, addr) = primary_keys(rtype);
        let mut d = self.domain(id).await?;
        let o = d.as_object_mut().ok_or_else(|| anyhow!("Dynu 的網域物件看不懂"))?;
        match ip {
            Some(ip) => {
                o.insert(addr.into(), json!(ip));
                o.insert(flag.into(), json!(true));
            }
            // 拿掉：關掉開關（位址留著，Dynu 不一定接受空的位址）
            None => {
                o.insert(flag.into(), json!(false));
            }
        }
        // TTL：`1` 以下（業者自動、清除關掉的那一族）不動網域的 TTL
        if ttl > 1 {
            o.insert("ttl".into(), json!(ttl));
        }
        self.call("POST", &format!("/dns/{id}"), Some(&d)).await?;
        self.domains.lock().unwrap().insert(id, d);
        Ok(())
    }

    fn record_body(root: &Root, rtype: RType, ip: &str, ttl: u32) -> Value {
        let mut m = Map::new();
        m.insert("nodeName".into(), json!(root.node));
        m.insert("recordType".into(), json!(rtype.as_str()));
        if ttl > 1 {
            m.insert("ttl".into(), json!(ttl));
        }
        m.insert("state".into(), json!(true));
        m.insert(primary_keys(rtype).1.into(), json!(ip));
        Value::Object(m)
    }

    /// 新增一筆 A / AAAA 記錄。`count` = 這個名稱、這種類型現在已經有幾筆：有了還被拒（參數錯誤一類）就是 Dynu 不接受
    /// 同一個名稱多筆，這一族改成只放一個 IP，24 小時後再試
    async fn create_record(&self, name: &str, root: &Root, rtype: RType, ip: &str, ttl: u32, count: usize) -> Result<()> {
        let body = Self::record_body(root, rtype, ip, ttl);
        match self.call_raw("POST", &format!("/dns/{}/record", root.id), Some(&body)).await? {
            Ok(_) => Ok(()),
            Err(e) if count >= 1 && e.rejected() => {
                self.single.lock().unwrap()[fam(rtype)] = Some(Instant::now() + SINGLE_RETRY);
                warn!(
                    "DDNS {name} {}：Dynu 不接受同一個名稱多筆記錄，改成只發布一個 IP（{}）",
                    rtype.as_str(),
                    e.text()
                );
                bail!(
                    "Dynu 不接受同一個名稱多筆 {} 記錄，下一輪改成只發布一個 IP（{}）",
                    rtype.as_str(),
                    e.text()
                );
            }
            Err(e) => bail!("Dynu API POST /dns/{}/record：{}", root.id, e.text()),
        }
    }

    /// 網域本身：照計畫執行之後的一整組 IP（`plan.final_set()`）對帳，回傳寫了幾次。
    ///
    /// 實測（3.6.1）：同一個名稱有記錄時，Dynu 的名稱伺服器只回記錄，網域物件上的主要 IP 被蓋掉；兩筆以上的同名記錄會一起回。
    /// 所以：
    /// - 一個 IP：寫在主要 IP，同名記錄全部刪掉；
    /// - 兩個以上：每個 IP 一筆記錄（IP 換了就地改那一筆），主要 IP 開著、寫這一組裡的一個 IP（有記錄時被蓋掉，記錄沒了才生效）；
    /// - 沒有（這一族關掉）：主要 IP 關掉開關，記錄刪掉。
    ///
    /// 順序：先讓要留下的 IP 都發布出去，再刪多的，中間不會整組空掉
    async fn apply_apex(&self, name: &str, rtype: RType, root: &Root, plan: &Plan) -> Result<u32> {
        let ttl = plan.settings.ttl;
        let want = plan.final_set();
        let (flag, addr) = primary_keys(rtype);
        let dom = self.domain(root.id).await?;
        let p_on = dom[flag].as_bool() != Some(false);
        let p_ip = dom[addr].as_str().map(norm_ip).unwrap_or_default();
        let ttl_differs = |t: Option<u32>| ttl > 1 && t != Some(ttl);
        let p_stale = |ip: &str| !p_on || p_ip != ip || ttl_differs(ttl_of(&dom));
        let mut recs: Vec<(u64, String, bool)> = self
            .records_of(root, rtype.as_str())
            .await?
            .iter()
            .filter_map(|r| {
                let ok = r["state"].as_bool() != Some(false) && !ttl_differs(ttl_of(r));
                r["id"].as_u64().map(|id| (id, rec_ip(r, rtype), ok))
            })
            .collect();
        // 要刪的排前面（不在這一組的先刪）
        recs.sort_by_key(|(_, ip, _)| want.contains(ip));
        let mut writes = 0;
        if want.len() <= 1 {
            let wrote = match want.first() {
                Some(ip) if p_stale(ip) => {
                    self.set_primary(root.id, rtype, Some(ip), ttl).await?;
                    true
                }
                None if p_on => {
                    self.set_primary(root.id, rtype, None, ttl).await?;
                    true
                }
                _ => false,
            };
            writes += u32::from(wrote);
            for (id, _, _) in &recs {
                self.call("DELETE", &format!("/dns/{}/record/{id}", root.id), None).await?;
                writes += 1;
            }
            return Ok(writes);
        }
        let mut used: Vec<u64> = Vec::new();
        let mut missing: Vec<&String> = Vec::new();
        for ip in &want {
            match recs.iter().find(|(id, r_ip, _)| r_ip == ip && !used.contains(id)) {
                Some((id, _, ok)) => {
                    used.push(*id);
                    if !ok {
                        let body = Self::record_body(root, rtype, ip, ttl);
                        self.call("POST", &format!("/dns/{}/record/{id}", root.id), Some(&body)).await?;
                        writes += 1;
                    }
                }
                None => missing.push(ip),
            }
        }
        // 這個名稱現在有幾筆（沒有記錄時，開著的主要 IP 算一筆）：判斷「同名第二筆被拒」用
        let mut count = recs.len().max(usize::from(p_on && !p_ip.is_empty()));
        for ip in missing {
            // 不在這一組的舊記錄就地改（IP 換了只改那一筆）；沒有舊記錄才新增
            match recs.iter().find(|(id, _, _)| !used.contains(id)) {
                Some((id, _, _)) => {
                    used.push(*id);
                    let body = Self::record_body(root, rtype, ip, ttl);
                    self.call("POST", &format!("/dns/{}/record/{id}", root.id), Some(&body)).await?;
                }
                None => {
                    self.create_record(name, root, rtype, ip, ttl, count).await?;
                    count += 1;
                }
            }
            writes += 1;
        }
        // 主要 IP：開著、是這一組裡的一個 IP 就不動（有記錄時被蓋掉，只剩一個 IP 時才用得到）
        if !p_on || !want.contains(&p_ip) || ttl_differs(ttl_of(&dom)) {
            self.set_primary(root.id, rtype, Some(&want[0]), ttl).await?;
            writes += 1;
        }
        for (id, _, _) in recs.iter().filter(|(id, _, _)| !used.contains(id)) {
            self.call("DELETE", &format!("/dns/{}/record/{id}", root.id), None).await?;
            writes += 1;
        }
        Ok(writes)
    }

    /// HTTPS 記錄：沒有就建立、不一樣就改第一筆。回傳 `created` / `updated` / `unchanged`
    pub async fn https_upsert(&self, name: &str, target: &str, value: &str) -> Result<&'static str> {
        let root = self.root(name).await?;
        let params = svc_params(value);
        let target = if norm_target(target).is_empty() {
            ".".to_string()
        } else {
            norm_target(target)
        };
        let body = json!({ "nodeName": root.node, "recordType": "HTTPS", "ttl": HTTPS_TTL, "state": true,
                           "svcPriority": 1, "targetName": target, "svcParams": params });
        let recs = self.records_of(&root, "HTTPS").await?;
        let same = |r: &Value| {
            let ps = r["svcParams"].as_array().cloned().unwrap_or_default();
            r["svcPriority"].as_u64() == Some(1)
                && norm_target(r["targetName"].as_str().unwrap_or("")) == norm_target(&target)
                && svc_canon(&ps) == svc_canon(&params)
                && r["state"].as_bool() != Some(false)
        };
        let (path, action) = match recs.first() {
            None => (format!("/dns/{}/record", root.id), "created"),
            Some(r) if same(r) => return Ok("unchanged"),
            Some(r) => {
                let rid = r["id"].as_u64().ok_or_else(|| anyhow!("記錄沒有 id"))?;
                (format!("/dns/{}/record/{rid}", root.id), "updated")
            }
        };
        match self.call_raw("POST", &path, Some(&body)).await? {
            Ok(_) => Ok(action),
            // 免費帳號不能新增 HTTPS 記錄：不是暫時的錯誤，DDNS 改成「略過」、隔一天再試
            Err(e) if e.quota() => Err(anyhow::Error::new(super::Unavailable(https_quota_note(&e)))),
            Err(e) => bail!("Dynu API POST {}：{}", shown(&path), e.text()),
        }
    }
}

/// 帳號不能新增 HTTPS 記錄時給使用者看的說明（寫在 DDNS 狀態的「略過」）
fn https_quota_note(e: &ApiErr) -> String {
    format!(
        "Dynu 不讓這個帳號新增 HTTPS 記錄（{}，免費帳號沒有這個額度）：瀏覽器第一次連線先走 HTTP/2，之後照常換成 HTTP/3；24 小時後再試",
        e.text()
    )
}

/// 錯誤訊息裡的路徑：不含查詢字串
fn shown(path: &str) -> &str {
    path.split('?').next().unwrap_or(path)
}

/// HTTP 狀態碼或 `exception` 不是成功的話回錯誤
fn api_err(status: u16, j: &Value) -> Option<ApiErr> {
    let ok = |c: u16| (200..300).contains(&c);
    let ex = &j["exception"];
    // Dynu 的錯誤碼：`exception.statusCode`，沒有的話看最外層的 `statusCode`
    let body_code = ex["statusCode"]
        .as_u64()
        .or_else(|| j["statusCode"].as_u64())
        .map(|c| c.min(999) as u16)
        .filter(|c| !ok(*c));
    if ok(status) && ex.is_null() && body_code.is_none() {
        return None;
    }
    let code = match body_code {
        // HTTP 成功、內容是錯誤：照內容的；HTTP 失敗：照 HTTP 的（內容說是 401、429 的照內容）
        Some(c) if ok(status) || c == 401 || c == 429 => c,
        _ if !ok(status) => status,
        _ => 500,
    };
    let clean = |s: &str| kuroshio_net::text::clean_text(s, 200);
    Some(ApiErr {
        code,
        // 實際的 Dynu 把種類放在最外層（`{"statusCode":501,"type":"Argument Exception","message":"Invalid."}`）；
        // OpenAPI 規格寫在 `exception` 裡：兩種都認
        kind: clean(ex["type"].as_str().or(j["type"].as_str()).unwrap_or("")),
        msg: clean(ex["message"].as_str().or(j["message"].as_str()).unwrap_or("")),
    })
}

impl ApiErr {
    fn text(&self) -> String {
        match (self.kind.is_empty(), self.msg.is_empty()) {
            (true, true) => format!("HTTP {}", self.code),
            (false, true) => format!("{}（{}）", self.kind, self.code),
            (true, false) => format!("{}（{}）", self.msg, self.code),
            (false, false) => format!("{}：{}（{}）", self.kind, self.msg, self.code),
        }
    }
    /// 「參數不對」一類的錯誤（新增同名的第二筆被拒時，可能回這種）
    fn rejected(&self) -> bool {
        matches!(self.code, 400 | 409 | 422 | 501) || ["Argument", "Validation"].iter().any(|k| self.kind.starts_with(k))
    }
    /// 帳號的額度不夠（實測：免費帳號新增 HTTPS 記錄回 HTTP 503 `Quota Exception`，同一個帳號的 TXT 照常能加）
    fn quota(&self) -> bool {
        self.kind.to_ascii_lowercase().starts_with("quota")
    }
}

impl DnsProvider for Dynu {
    fn id(&self) -> &'static str {
        "dynu"
    }
    fn caps(&self) -> Caps {
        Caps {
            multi_ip: self.multi_ip(false) && self.multi_ip(true),
            https_record: true,
            txt: true,
            owner_mark: false,
            proxied: false,
            read_back: true,
        }
    }

    /// 網域本身：同名記錄有的話就是那些記錄（Dynu 有記錄時只回記錄，主要 IP 被蓋掉），沒有的話是主要 IP（開關開著、有位址時）；
    /// 子名稱：那個子名稱的記錄。停用中的記錄 TTL 寫 0（計畫會把它改回啟用）
    async fn read(&self, name: &str, rtype: RType) -> Result<Option<Vec<Rec>>> {
        let root = self.root(name).await?;
        let dom = self.read_domain(root.id).await?;
        let def_ttl = ttl_of(&dom).unwrap_or(0);
        let mut out = Vec::new();
        for r in self.records_of(&root, rtype.as_str()).await? {
            let Some(rid) = r["id"].as_u64() else { continue };
            let ip = rec_ip(&r, rtype);
            if ip.is_empty() {
                continue;
            }
            let ttl = if r["state"].as_bool() == Some(false) {
                0
            } else {
                ttl_of(&r).unwrap_or(def_ttl)
            };
            out.push(Rec {
                id: Some(rid.to_string()),
                ttl,
                ..Rec::new(&ip)
            });
        }
        if root.node.is_empty() && out.is_empty() {
            let (flag, addr) = primary_keys(rtype);
            let ip = dom[addr].as_str().map(norm_ip).unwrap_or_default();
            if dom[flag].as_bool() != Some(false) && !ip.is_empty() {
                out.push(Rec {
                    id: Some(PRIMARY.into()),
                    ttl: def_ttl,
                    ..Rec::new(&ip)
                });
            }
        }
        Ok(Some(out))
    }

    /// 網域本身照計畫執行之後的一整組 IP 對帳（[`Self::apply_apex`]）；子名稱逐筆呼叫（順序照計畫）
    async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError> {
        let mut out = Applied::default();
        if !plan.has_writes() {
            out.done = plan.ops.len();
            return Ok(out);
        }
        let root = self.root(name).await?;
        if root.node.is_empty() {
            return match self.apply_apex(name, rtype, &root, plan).await {
                Ok(writes) => Ok(Applied {
                    done: plan.ops.len(),
                    writes,
                    action: None,
                }),
                Err(error) => Err(ApplyError { done: 0, error }),
            };
        }
        let ttl = plan.settings.ttl;
        // 這一組現在有幾筆（判斷「同名第二筆被拒」用）
        let mut count = plan
            .ops
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    Op::Keep { .. } | Op::Update { .. } | Op::Kept { .. } | Op::Foreign { .. } | Op::Delete { .. }
                )
            })
            .count();
        let id_of = |r: &Rec| r.id.clone().ok_or_else(|| anyhow!("記錄沒有 id"));
        for (i, op) in plan.ops.iter().enumerate() {
            let r: Result<bool> = async {
                match op {
                    Op::Update { rec, content, .. } => {
                        let body = Self::record_body(&root, rtype, content, ttl);
                        self.call("POST", &format!("/dns/{}/record/{}", root.id, id_of(rec)?), Some(&body))
                            .await?;
                    }
                    Op::Create { content } => {
                        self.create_record(name, &root, rtype, content, ttl, count).await?;
                        count += 1;
                    }
                    Op::Delete { rec, .. } => {
                        self.call("DELETE", &format!("/dns/{}/record/{}", root.id, id_of(rec)?), None)
                            .await?;
                    }
                    _ => return Ok(false),
                }
                Ok(true)
            }
            .await;
            match r {
                Ok(wrote) => out.writes += u32::from(wrote),
                Err(error) => return Err(ApplyError { done: i, error }),
            }
            out.done = i + 1;
        }
        Ok(out)
    }

    /// 新增 TXT 記錄（ACME DNS-01）：同一個名稱可以同時有兩筆
    async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle> {
        let root = self.root(name).await?;
        let body = json!({ "nodeName": root.node, "recordType": "TXT", "textData": value, "ttl": TXT_TTL, "state": true });
        let j = self.call("POST", &format!("/dns/{}/record", root.id), Some(&body)).await?;
        let rid = match j["id"].as_u64() {
            Some(id) => id,
            // 回應沒有 id：讀回來找自己剛加的那一筆
            None => self
                .records_of(&root, "TXT")
                .await?
                .iter()
                .filter(|r| r["textData"].as_str().or(r["content"].as_str()).map(|t| t.trim_matches('"')) == Some(value))
                .find_map(|r| r["id"].as_u64())
                .ok_or_else(|| anyhow!("Dynu 沒有回傳記錄 id"))?,
        };
        Ok(TxtHandle {
            name: name.to_string(),
            value: value.to_string(),
            id: Some(format!("{}/{rid}", root.id)),
        })
    }

    /// `DELETE /dns/<網域 id>/record/<記錄 id>`
    async fn remove_txt(&self, h: &TxtHandle) -> Result<()> {
        let id = h.id.as_deref().ok_or_else(|| anyhow!("記錄沒有 id"))?;
        let (did, rid) = id.split_once('/').ok_or_else(|| anyhow!("記錄 id 看不懂"))?;
        self.call("DELETE", &format!("/dns/{did}/record/{rid}"), None).await?;
        Ok(())
    }

    /// `ddns.ttl = 1` 用網域物件上的 TTL（Dynu 的預設）；有填照填
    async fn effective_ttl(&self, name: &str, ttl: u32) -> Result<u32> {
        if ttl > 1 {
            return Ok(ttl);
        }
        let root = self.root(name).await?;
        Ok(ttl_of(&self.domain(root.id).await?).filter(|t| *t > 0).unwrap_or(ttl))
    }

    /// 這一組要的筆數 + 4（同 Cloudflare：逐筆寫入）
    fn write_limit(&self, want: usize) -> usize {
        want + 4
    }
}
