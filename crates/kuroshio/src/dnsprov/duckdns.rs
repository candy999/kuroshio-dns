//! DuckDNS（3.6.0 P3，規格 12 第 4 節）：免費的 `<名稱>.duckdns.org`
//!
//! - 只有一個網址：`GET /update?domains=<名稱>&token=<token>&…`（`ddns.api` 可以覆寫，測試用）
//! - token 在查詢字串裡：錯誤訊息只寫 `/update`，不寫完整網址
//! - 一個名稱只能放一個 IPv4、一個 IPv6，沒有 HTTPS 記錄、沒有代理；同一個名稱同時只能放一筆 TXT
//! - 沒有讀取的 API：自己記住發布過什麼（`state` 檔，關掉 IPv6 時才知道要不要清）
//! - 更深一層的名稱（`a.<名稱>.duckdns.org`）在 DuckDNS 上跟 `<名稱>.duckdns.org` 是同一個

use super::{Applied, ApplyError, Caps, DnsProvider, Plan, RType, Rec, TxtHandle};
use anyhow::{anyhow, bail, Result};
use kuroshio_net::fetch::{request_meta, Request};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tracing::warn;

pub const API: &str = "https://www.duckdns.org/update";

/// DuckDNS 的網域
pub const ZONE: &str = "duckdns.org";

/// 記錄名稱 → DuckDNS 的名稱（`a.example.duckdns.org` → `example`）
pub fn sub_name(name: &str) -> Result<String> {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    let rest = n.strip_suffix(&format!(".{ZONE}")).unwrap_or("");
    let sub = rest.rsplit('.').next().unwrap_or("");
    if sub.is_empty() || !sub.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("DuckDNS 只能更新 duckdns.org 底下的名稱");
    }
    Ok(sub.to_string())
}

/// 內建 ACME 申請前的檢查：名稱都在 duckdns.org 底下，而且同一個 DuckDNS 名稱只需要一個驗證值
/// （DuckDNS 一個名稱同時只能放一筆 TXT；網域本身加萬用字元要兩個值，申請前就失敗）
pub fn check_acme(domains: &[String]) -> Result<()> {
    let mut seen: HashMap<String, &str> = HashMap::new();
    for d in domains {
        let sub = sub_name(d.trim_start_matches("*."))?;
        if let Some(first) = seen.get(&sub) {
            bail!("DuckDNS 一次只能放一筆驗證記錄，不能同時申請 {first} 與 {d}");
        }
        seen.insert(sub, d);
    }
    Ok(())
}

/// 自己發布過的 IP（DuckDNS 讀不到目前的記錄）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Published {
    v4: Option<String>,
    v6: Option<String>,
}

pub struct DuckDns {
    api: String,
    token: String,
    state: Option<PathBuf>,
    /// DuckDNS 的名稱 → 發布過的 IP
    published: Mutex<HashMap<String, Published>>,
}

impl DuckDns {
    pub fn new(api: &str, token: &str, state: Option<PathBuf>) -> DuckDns {
        let mut published = HashMap::new();
        if let Some(j) = state
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        {
            for (k, v) in j.as_object().into_iter().flatten() {
                let s = |f: &str| v[f].as_str().map(str::to_string);
                published.insert(k.clone(), Published { v4: s("A"), v6: s("AAAA") });
            }
        }
        DuckDns {
            api: api.split('?').next().unwrap_or(api).to_string(),
            token: token.to_string(),
            state,
            published: Mutex::new(published),
        }
    }

    pub(crate) fn throttle_key(&self) -> String {
        format!("duckdns|{}", self.api)
    }

    fn save(&self) {
        let Some(p) = &self.state else { return };
        let m = self.published.lock().unwrap();
        let j: serde_json::Map<String, Value> = m
            .iter()
            .filter(|(_, v)| v.v4.is_some() || v.v6.is_some())
            .map(|(k, v)| (k.clone(), json!({ "A": v.v4, "AAAA": v.v6 })))
            .collect();
        if let Err(e) = crate::persist::write_atomic(p, Value::Object(j).to_string().as_bytes()) {
            warn!("DDNS：寫入 {} 失敗：{e}", p.display());
        }
    }

    fn published(&self, sub: &str) -> Published {
        self.published.lock().unwrap().get(sub).cloned().unwrap_or_default()
    }

    fn set_published(&self, sub: &str, f: impl FnOnce(&mut Published)) {
        let changed = {
            let mut m = self.published.lock().unwrap();
            let e = m.entry(sub.to_string()).or_default();
            let before = e.clone();
            f(e);
            *e != before
        };
        if changed {
            self.save();
        }
    }

    /// 呼叫 `/update`：回 `OK` 才算成功，回傳整個回應
    async fn update(&self, sub: &str, params: &[(&str, &str)]) -> Result<String> {
        let key = self.throttle_key();
        super::check_throttle(&key)?;
        let mut url = format!("{}?domains={sub}&token={}", self.api, self.token);
        for (k, v) in params {
            url.push_str(&format!("&{k}={v}"));
        }
        let req = Request {
            method: "GET",
            ..Default::default()
        };
        let r = request_meta(&url, &req, 65536, Duration::from_secs(15))
            .await
            .map_err(|e| anyhow!(super::scrub(format!("DuckDNS GET /update：{e:#}"), &self.token)))?;
        if r.status == 429 {
            return Err(super::note_throttle(&key, "DuckDNS", r.retry_after.as_deref()));
        }
        if r.status != 200 {
            bail!("DuckDNS GET /update：HTTP {}", r.status);
        }
        let body = String::from_utf8_lossy(&r.body).to_string();
        match body.lines().next().map(str::trim) {
            Some("OK") => Ok(body),
            Some("KO") => bail!("DuckDNS 拒絕更新（名稱或 token 不對）"),
            _ => bail!(
                "DuckDNS GET /update：看不懂的回應「{}」",
                super::scrub(kuroshio_net::text::clean_text(&body, 60), &self.token)
            ),
        }
    }

    /// 關掉一族（DuckDNS 不能只清 AAAA）：上次是黑潮發布的才做——先 `clear=true` 清掉兩筆，緊接著寫回另一族。
    /// 回傳清掉的內容（沒有發布過就不呼叫，回 None）
    pub async fn clear_family(&self, name: &str, rtype: RType) -> Result<Option<String>> {
        let sub = sub_name(name)?;
        let p = self.published(&sub);
        let (old, other) = match rtype {
            RType::Aaaa => (p.v6, p.v4.map(|v| ("ip", v))),
            _ => (p.v4, p.v6.map(|v| ("ipv6", v))),
        };
        let Some(old) = old else { return Ok(None) };
        self.clear_and_restore(&sub, other).await?;
        Ok(Some(old))
    }

    /// 這一族關掉了，DuckDNS 上卻還有這一族的記錄、黑潮又不記得發布過（例如狀態檔不見了、以前手動或別的程式寫的；
    /// 3.6.5 D3）：DuckDNS 的子網域整個屬於持有 token 的人，一樣清掉兩筆、緊接著寫回另一族。
    /// 只有記得另一族發布了什麼（寫得回去）時才清，回 true；不知道另一族要寫回什麼就不動，回 false
    pub async fn clear_stale(&self, name: &str, rtype: RType) -> Result<bool> {
        let sub = sub_name(name)?;
        let p = self.published(&sub);
        let other = match rtype {
            RType::Aaaa => p.v4.map(|v| ("ip", v)),
            _ => p.v6.map(|v| ("ipv6", v)),
        };
        if other.is_none() {
            return Ok(false);
        }
        self.clear_and_restore(&sub, other).await?;
        Ok(true)
    }

    /// `clear=true` 清掉兩筆，有另一族就緊接著寫回
    async fn clear_and_restore(&self, sub: &str, other: Option<(&str, String)>) -> Result<()> {
        self.update(sub, &[("clear", "true"), ("verbose", "true")]).await?;
        self.set_published(sub, |p| *p = Published::default());
        if let Some((k, v)) = other {
            self.update(sub, &[(k, &v), ("verbose", "true")]).await?;
            self.set_published(sub, |p| match k {
                "ip" => p.v4 = Some(v),
                _ => p.v6 = Some(v),
            });
        }
        Ok(())
    }
}

impl DnsProvider for DuckDns {
    fn id(&self) -> &'static str {
        "duckdns"
    }
    fn caps(&self) -> Caps {
        Caps {
            multi_ip: false,
            https_record: false,
            txt: true,
            owner_mark: false,
            proxied: false,
            read_back: false,
        }
    }

    async fn read(&self, name: &str, _rtype: RType) -> Result<Option<Vec<Rec>>> {
        sub_name(name)?;
        Ok(None)
    }

    /// 一次更新：A 寫 `ip=`；AAAA 寫 `ipv6=`，同時帶上這個名稱目前的 IPv4（不讓 DuckDNS 自己猜）
    async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError> {
        let mut out = Applied::default();
        let sub = sub_name(name)?;
        let ip = plan.final_set().into_iter().next();
        if let (true, Some(ip)) = (plan.has_writes(), ip) {
            let v4 = self.published(&sub).v4;
            let mut params: Vec<(&str, &str)> = Vec::new();
            match rtype {
                RType::Aaaa => {
                    if let Some(v4) = v4.as_deref() {
                        params.push(("ip", v4));
                    }
                    params.push(("ipv6", &ip));
                }
                _ => params.push(("ip", &ip)),
            }
            params.push(("verbose", "true"));
            let body = self.update(&sub, &params).await?;
            out.writes = 1;
            out.action = match body.lines().map(str::trim).rfind(|l| !l.is_empty()) {
                Some("NOCHANGE") => Some("unchanged"),
                Some("UPDATED") => Some("updated"),
                _ => None,
            };
            self.set_published(&sub, |p| match rtype {
                RType::Aaaa => p.v6 = Some(ip.clone()),
                _ => p.v4 = Some(ip.clone()),
            });
        }
        out.done = plan.ops.len();
        Ok(out)
    }

    async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle> {
        let sub = sub_name(name)?;
        self.update(&sub, &[("txt", value), ("verbose", "true")]).await?;
        Ok(TxtHandle {
            name: name.to_string(),
            value: value.to_string(),
            id: None,
        })
    }

    async fn remove_txt(&self, h: &TxtHandle) -> Result<()> {
        let sub = sub_name(&h.name)?;
        self.update(&sub, &[("txt", ""), ("clear", "true")]).await?;
        Ok(())
    }
}
