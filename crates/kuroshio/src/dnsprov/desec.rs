//! deSEC（3.6.0 P2，規格 12 第 3 節）：免費的 `<名稱>.dedyn.io`，也可以管自己的網域
//!
//! - 認證：`Authorization: Token <token>`；網址 `https://desec.io/api/v1`（`ddns.api` 可以覆寫，測試用）
//! - 記錄以 RRset（一個名稱、一種類型的一整組）為單位：計畫算成最後的一整組，一次 `PUT`；空的就 `DELETE`
//! - 沒有記錄註解：`ddns.records` 裡的名稱，它的 A / AAAA **整組由黑潮管理**；其他名稱、其他類型一律不碰
//! - 寫入之間至少隔 600 ms（deSEC 每個網域每秒最多 2 次寫入）
//! - HTTP 呼叫（[`call`]）寫成可以重用的：設定頁直接註冊 deSEC（規格 12 第 7A 節，`desec_signup.rs`）也用它

use super::{Applied, ApplyError, Caps, DnsProvider, Plan, RType, Rec, TxtHandle};
use anyhow::{anyhow, bail, Result};
use kuroshio_net::fetch::{request_meta, Request};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const API: &str = "https://desec.io/api/v1";

/// 兩次寫入之間至少隔多久
pub const WRITE_GAP: Duration = Duration::from_millis(600);

/// DDNS 與 ACME 取 deSEC token 的地方：設定沒填、名稱對得上時，用設定頁註冊拿到、還沒套用的 token
/// （`state/desec-signup.json`，規格 12 第 7A.2 節）；設定填的跟它一樣時刪掉那個檔
pub fn token(cfg: &Value, configured: &str) -> String {
    super::desec_signup::fallback_token(cfg, configured)
}

/// 限制請求頻率的記錄用哪個鍵（同一個網址的 DDNS、ACME、註冊共用）
pub(crate) fn throttle_key(api: &str) -> String {
    format!("desec|{}", api.trim_end_matches('/'))
}

/// 呼叫 deSEC API，任何狀態碼都回傳（狀態碼, JSON 內容；不是 JSON 時是 Null）。
///
/// - `api`：基底網址（可以覆寫）；`token`：None = 不帶認證（註冊、驗證碼）
/// - 被限制請求頻率（429）時記下來並回 [`super::Throttled`] 錯誤；限制期間不連線
/// - 錯誤訊息不含 token、不含查詢字串
pub(crate) async fn call_raw(api: &str, token: Option<&str>, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
    let key = throttle_key(api);
    super::check_throttle(&key)?;
    let b = body.map(|v| serde_json::to_vec(v).unwrap());
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if let Some(t) = token {
        headers.push(("Authorization".into(), format!("Token {t}")));
    }
    let req = Request {
        method,
        headers,
        body: b.as_deref(),
    };
    let shown = path.split('?').next().unwrap_or(path);
    let r = request_meta(
        &format!("{}{path}", api.trim_end_matches('/')),
        &req,
        1 << 20,
        Duration::from_secs(15),
    )
    .await
    .map_err(|e| anyhow!(super::scrub(format!("deSEC API {method} {shown}：{e:#}"), token.unwrap_or(""))))?;
    if r.status == 429 {
        return Err(super::note_throttle(&key, "deSEC API", r.retry_after.as_deref()));
    }
    Ok((r.status, serde_json::from_slice(&r.body).unwrap_or(Value::Null)))
}

/// deSEC 回的錯誤說明（`detail`，或欄位錯誤）
pub(crate) fn detail(status: u16, j: &Value) -> String {
    let msg = match j {
        Value::Object(o) => match o.get("detail").and_then(Value::as_str) {
            Some(d) => d.to_string(),
            None => o
                .iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::Array(a) => a
                            .iter()
                            .map(|x| x.as_str().map(str::to_string).unwrap_or(x.to_string()))
                            .collect::<Vec<_>>()
                            .join(" "),
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    format!("{k}: {v}")
                })
                .collect::<Vec<_>>()
                .join("; "),
        },
        Value::Array(a) => a.iter().map(|x| detail(status, x)).collect::<Vec<_>>().join("; "),
        // 欄位錯誤常是字串陣列（`{"domain": ["…"]}`）：陣列裡的字串本身就是原因
        Value::String(s) => s.clone(),
        _ => String::new(),
    };
    let msg = kuroshio_net::text::clean_text(&msg, 300);
    if msg.is_empty() {
        format!("HTTP {status}")
    } else {
        msg
    }
}

/// 同 [`call_raw`]，但 2xx 以外（`ok404` 時 404 除外）都當錯誤
pub(crate) async fn call(
    api: &str,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&Value>,
    ok404: bool,
) -> Result<(u16, Value)> {
    let (status, j) = call_raw(api, token, method, path, body).await?;
    if (200..300).contains(&status) || (ok404 && status == 404) {
        return Ok((status, j));
    }
    let shown = path.split('?').next().unwrap_or(path);
    bail!(super::scrub(
        format!("deSEC API {method} {shown}：{}", detail(status, &j)),
        token.unwrap_or("")
    ))
}

/// HTTPS 記錄的參數比對：去掉引號與空白（同 Cloudflare）
pub fn norm_svc(v: &str) -> String {
    v.chars().filter(|c| *c != '"' && !c.is_whitespace()).collect()
}

/// TXT 的值寫成 zone 檔的寫法（加雙引號）
fn quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

#[derive(Debug, Clone)]
struct Domain {
    name: String,
    min_ttl: u32,
}

pub struct Desec {
    api: String,
    token: String,
    /// 名稱 → 所屬的網域（只在記憶體；重新載入後重找）
    domains: Mutex<HashMap<String, Domain>>,
    /// 上次寫入的時間（寫入之間至少隔 [`WRITE_GAP`]）
    last_write: tokio::sync::Mutex<Option<Instant>>,
}

impl Desec {
    pub fn new(api: &str, token: &str) -> Desec {
        Desec {
            api: api.trim_end_matches('/').to_string(),
            token: token.to_string(),
            domains: Mutex::new(HashMap::new()),
            last_write: tokio::sync::Mutex::new(None),
        }
    }

    pub(crate) fn throttle_key(&self) -> String {
        throttle_key(&self.api)
    }

    async fn api(&self, method: &str, path: &str, body: Option<&Value>, ok404: bool) -> Result<(u16, Value)> {
        call(&self.api, Some(&self.token), method, path, body, ok404).await
    }

    /// 找出名稱所屬的網域（`GET /domains/?owns_qname=`）
    async fn domain(&self, name: &str) -> Result<Domain> {
        let name = name.trim_end_matches('.').to_lowercase();
        if let Some(d) = self.domains.lock().unwrap().get(&name) {
            return Ok(d.clone());
        }
        let (_, j) = self.api("GET", &format!("/domains/?owns_qname={name}"), None, false).await?;
        let Some(d) = j.as_array().and_then(|a| a.first()) else {
            bail!("這個 deSEC 帳號沒有 {name} 所屬的網域（請確認名稱與 token）");
        };
        let d = Domain {
            name: d["name"].as_str().unwrap_or("").trim_end_matches('.').to_lowercase(),
            min_ttl: d["minimum_ttl"].as_u64().unwrap_or(3600).min(u32::MAX as u64) as u32,
        };
        if d.name.is_empty() || !(name == d.name || name.ends_with(&format!(".{}", d.name))) {
            bail!("這個 deSEC 帳號沒有 {name} 所屬的網域（請確認名稱與 token）");
        }
        self.domains.lock().unwrap().insert(name, d.clone());
        Ok(d)
    }

    /// RRset 的路徑：`/domains/<網域>/rrsets/<子名稱>/<類型>/`（網域本身的子名稱寫 `@`）
    async fn rrset_path(&self, name: &str, rtype: &str) -> Result<(String, Domain)> {
        let d = self.domain(name).await?;
        let name = name.trim_end_matches('.').to_lowercase();
        let sub = if name == d.name {
            "@".to_string()
        } else {
            name[..name.len() - d.name.len() - 1].to_string()
        };
        Ok((format!("/domains/{}/rrsets/{sub}/{rtype}/", d.name), d))
    }

    /// 讀一整組：（內容, TTL）；沒有 = None
    async fn read_set(&self, path: &str) -> Result<Option<(Vec<String>, u32)>> {
        let (status, j) = self.api("GET", path, None, true).await?;
        if status == 404 {
            return Ok(None);
        }
        let recs = j["records"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        Ok(Some((recs, j["ttl"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32)))
    }

    /// 寫一整組（空的 = 刪除）；寫入之間至少隔 600 ms
    async fn write_set(&self, path: &str, records: &[String], ttl: u32) -> Result<()> {
        let mut last = self.last_write.lock().await;
        if let Some(t) = *last {
            let since = t.elapsed();
            if since < WRITE_GAP {
                tokio::time::sleep(WRITE_GAP - since).await;
            }
        }
        let r = if records.is_empty() {
            self.api("DELETE", path, None, true).await.map(|_| ())
        } else {
            let body = json!({ "ttl": ttl, "records": records });
            self.api("PUT", path, Some(&body), false).await.map(|_| ())
        };
        *last = Some(Instant::now());
        r
    }

    /// HTTPS 記錄：`1 . alpn="h3,h2"` 或 `1 <網域>. alpn="h3,h2" port=8443`。回傳 `created` / `updated` / `unchanged`
    pub async fn https_upsert(&self, name: &str, target: &str, value: &str) -> Result<&'static str> {
        let (path, d) = self.rrset_path(name, "HTTPS").await?;
        let want = format!("1 {target} {value}");
        let cur = self.read_set(&path).await?;
        let same = |r: &String| {
            let mut w = r.split_whitespace();
            let (p, t) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
            let rest: String = w.collect::<Vec<_>>().join(" ");
            p == "1" && t.trim_end_matches('.') == target.trim_end_matches('.') && norm_svc(&rest) == norm_svc(value)
        };
        let ttl = 300.max(d.min_ttl);
        match cur {
            Some((recs, t)) if recs.len() == 1 && same(&recs[0]) && t == ttl => Ok("unchanged"),
            cur => {
                self.write_set(&path, &[want], ttl).await?;
                Ok(if cur.is_none() { "created" } else { "updated" })
            }
        }
    }
}

impl DnsProvider for Desec {
    fn id(&self) -> &'static str {
        "desec"
    }
    fn caps(&self) -> Caps {
        Caps {
            multi_ip: true,
            https_record: true,
            txt: true,
            owner_mark: false,
            proxied: false,
            read_back: true,
        }
    }

    async fn read(&self, name: &str, rtype: RType) -> Result<Option<Vec<Rec>>> {
        let (path, _) = self.rrset_path(name, rtype.as_str()).await?;
        let Some((recs, ttl)) = self.read_set(&path).await? else {
            return Ok(Some(Vec::new()));
        };
        Ok(Some(recs.iter().map(|c| Rec { ttl, ..Rec::new(c) }).collect()))
    }

    /// 把計畫算成最後的一整組，一次 `PUT`（空的用 `DELETE`）；跟讀到的一樣時不寫
    async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError> {
        let mut out = Applied::default();
        if plan.has_writes() {
            let (path, _) = self.rrset_path(name, rtype.as_str()).await?;
            self.write_set(&path, &plan.final_set(), plan.settings.ttl).await?;
            out.writes = 1;
        }
        out.done = plan.ops.len();
        Ok(out)
    }

    /// 讀 `_acme-challenge` 的 TXT 組，把新的值加進去再 `PUT`（同一個名稱可能同時有兩個驗證值）
    async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle> {
        let (path, d) = self.rrset_path(name, "TXT").await?;
        let q = quote(value);
        let mut recs = self.read_set(&path).await?.map(|(r, _)| r).unwrap_or_default();
        if !recs.contains(&q) {
            recs.push(q.clone());
            self.write_set(&path, &recs, d.min_ttl).await?;
        }
        Ok(TxtHandle {
            name: name.to_string(),
            value: q,
            id: None,
        })
    }

    /// 讀回來，拿掉自己加的值；剩下空的就 `DELETE`
    async fn remove_txt(&self, h: &TxtHandle) -> Result<()> {
        let (path, d) = self.rrset_path(&h.name, "TXT").await?;
        let Some((recs, ttl)) = self.read_set(&path).await? else {
            return Ok(());
        };
        if !recs.contains(&h.value) {
            return Ok(());
        }
        let rest: Vec<String> = recs.into_iter().filter(|r| *r != h.value).collect();
        self.write_set(&path, &rest, ttl.max(d.min_ttl)).await
    }

    /// `ddns.ttl = 1` 用網域的最小 TTL；有填時取 `max(填的, 最小 TTL)`
    async fn effective_ttl(&self, name: &str, ttl: u32) -> Result<u32> {
        let d = self.domain(name).await?;
        Ok(if ttl <= 1 { d.min_ttl } else { ttl.max(d.min_ttl) })
    }
}
