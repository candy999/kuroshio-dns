//! Cloudflare API（DDNS 與內建 ACME 的 DNS-01 驗證共用）：Bearer Token、zone 自動尋找

use super::{Applied, ApplyError, Caps, DnsProvider, Op, Plan, RType, Rec, TxtHandle, MARK};
use anyhow::{anyhow, bail, Result};
use kuroshio_net::fetch::{request_meta, Request};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

pub const API: &str = "https://api.cloudflare.com/client/v4";

pub struct Cloudflare {
    api: String,
    token: String,
    /// 手動指定的 zone（空白 = 從記錄名稱逐層往上找）
    zone: String,
    zone_ids: Mutex<HashMap<String, String>>,
    /// 名稱 → 上次 `read` 找到的 zone id（`apply` 直接用，不再找一次：API 呼叫順序同 3.5）
    read_zone: Mutex<HashMap<String, String>>,
}

impl Cloudflare {
    pub fn new(api: &str, token: &str, zone: &str) -> Cloudflare {
        Cloudflare {
            api: api.trim_end_matches('/').to_string(),
            token: token.to_string(),
            zone: zone.to_string(),
            zone_ids: Mutex::new(HashMap::new()),
            read_zone: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn throttle_key(&self) -> String {
        format!("cloudflare|{}", self.api)
    }

    pub async fn api(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        Ok(self.api_raw(method, path, body).await?["result"].clone())
    }

    /// 同 `api`，但回傳整個回應（含 `result_info`，分頁用）
    pub async fn api_raw(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let key = self.throttle_key();
        super::check_throttle(&key)?;
        let b = body.map(|v| serde_json::to_vec(v).unwrap());
        let req = Request {
            method,
            headers: vec![
                ("Authorization".into(), format!("Bearer {}", self.token)),
                ("Content-Type".into(), "application/json".into()),
            ],
            body: b.as_deref(),
        };
        let r = request_meta(&format!("{}{path}", self.api), &req, 1 << 20, Duration::from_secs(15))
            .await
            .map_err(|e| anyhow!(super::scrub(format!("{e:#}"), &self.token)))?;
        let status = r.status;
        if status == 429 {
            return Err(super::note_throttle(&key, "Cloudflare API", r.retry_after.as_deref()));
        }
        let j: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        if !(200..300).contains(&status) || j.get("success") == Some(&Value::Bool(false)) {
            let msg = j["errors"]
                .as_array()
                .map(|e| {
                    e.iter()
                        .map(|x| format!("{} {}", x["code"], x["message"].as_str().unwrap_or("")))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|m| !m.is_empty())
                .unwrap_or(format!("HTTP {status}"));
            bail!(super::scrub(
                format!("Cloudflare API {method} {}：{msg}", path.split('?').next().unwrap_or(path)),
                &self.token
            ));
        }
        Ok(j)
    }

    /// 列出某個名稱、某種類型的全部記錄（一頁 100 筆，照 `result_info.total_pages` 讀完；最多 20 頁）
    pub async fn list_records(&self, zone_id: &str, rtype: &str, name: &str) -> Result<Vec<Value>> {
        const PER_PAGE: usize = 100;
        const MAX_PAGES: u64 = 20;
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let j = self
                .api_raw(
                    "GET",
                    &format!("/zones/{zone_id}/dns_records?type={rtype}&name={name}&per_page={PER_PAGE}&page={page}"),
                    None,
                )
                .await?;
            let items = j["result"].as_array().cloned().unwrap_or_default();
            let n = items.len();
            out.extend(items);
            // 有 result_info 就照總頁數；沒有（或這一頁沒滿）就是最後一頁
            let more = match j["result_info"]["total_pages"].as_u64() {
                Some(total) => page < total,
                None => n >= PER_PAGE,
            };
            if !more || n == 0 {
                return Ok(out);
            }
        }
        bail!("{name} 的 {rtype} 記錄超過 {} 筆，不處理", PER_PAGE as u64 * MAX_PAGES)
    }

    /// 找出記錄所屬的 zone：有設定 zone 就用它，否則從記錄名稱逐層往上試
    pub async fn zone_id(&self, name: &str) -> Result<String> {
        let labels: Vec<&str> = name.split('.').collect();
        let cands: Vec<String> = if self.zone.is_empty() {
            (0..labels.len())
                .map(|i| labels[i..].join("."))
                .filter(|z| z.contains('.'))
                .collect()
        } else {
            vec![self.zone.clone()]
        };
        for z in cands {
            if let Some(id) = self.zone_ids.lock().unwrap().get(&z) {
                return Ok(id.clone());
            }
            let r = self.api("GET", &format!("/zones?name={z}"), None).await?;
            if let Some(id) = r.get(0).and_then(|x| x["id"].as_str()) {
                self.zone_ids.lock().unwrap().insert(z, id.to_string());
                return Ok(id.to_string());
            }
        }
        bail!("找不到 {name} 所屬的 Cloudflare zone（請確認 API Token 有 Zone:Read 權限，或手動填 zone）")
    }

    /// 刪除記錄（ACME 驗證完成後清掉 TXT）
    pub async fn delete_record(&self, name: &str, id: &str) -> Result<()> {
        let zid = self.zone_id(name).await?;
        self.api("DELETE", &format!("/zones/{zid}/dns_records/{id}"), None).await?;
        Ok(())
    }

    /// HTTPS 記錄：沒有就建立、不一樣就改第一筆。回傳 `created` / `updated` / `unchanged`
    pub async fn https_upsert(&self, name: &str, target: &str, value: &str) -> Result<&'static str> {
        let body = json!({ "type": "HTTPS", "name": name, "ttl": 300, "data": { "priority": 1, "target": target, "value": value } });
        let zid = self.zone_id(name).await?;
        let recs = self
            .api("GET", &format!("/zones/{zid}/dns_records?type=HTTPS&name={name}"), None)
            .await?;
        match recs.get(0) {
            None => {
                self.api("POST", &format!("/zones/{zid}/dns_records"), Some(&body)).await?;
                Ok("created")
            }
            // Cloudflare 可能把參數整理成別的寫法（加引號、空白）：去掉引號與空白再比
            Some(r)
                if r["data"]["value"].as_str().map(super::desec::norm_svc) == Some(super::desec::norm_svc(value))
                    && r["data"]["target"].as_str().map(|t| t.trim_end_matches('.')) == Some(target.trim_end_matches('.')) =>
            {
                Ok("unchanged")
            }
            Some(r) => {
                let id = r["id"].as_str().ok_or_else(|| anyhow!("記錄沒有 id"))?;
                self.api("PATCH", &format!("/zones/{zid}/dns_records/{id}"), Some(&body)).await?;
                Ok("updated")
            }
        }
    }
}

fn rec_of(r: &Value) -> Rec {
    Rec {
        id: r["id"].as_str().map(str::to_string),
        content: r["content"].as_str().unwrap_or("").to_string(),
        // 沒有 ttl 欄位：當成跟設定不同
        ttl: r["ttl"].as_u64().map(|t| t.min(u32::MAX as u64 - 1) as u32).unwrap_or(u32::MAX),
        owned: r["comment"].as_str().is_some_and(|c| c.contains(MARK)),
        extra: json!({ "proxied": r["proxied"].as_bool().unwrap_or(false) }),
    }
}

impl DnsProvider for Cloudflare {
    fn id(&self) -> &'static str {
        "cloudflare"
    }
    fn caps(&self) -> Caps {
        Caps {
            multi_ip: true,
            https_record: true,
            txt: true,
            owner_mark: true,
            proxied: true,
            read_back: true,
        }
    }

    async fn read(&self, name: &str, rtype: RType) -> Result<Option<Vec<Rec>>> {
        let zid = self.zone_id(name).await?;
        self.read_zone.lock().unwrap().insert(name.to_string(), zid.clone());
        let recs = self.list_records(&zid, rtype.as_str(), name).await?;
        Ok(Some(recs.iter().map(rec_of).collect()))
    }

    /// 逐筆呼叫（順序照計畫）：就地更新 `PATCH`、建立 `POST`、刪除 `DELETE`
    async fn apply(&self, name: &str, rtype: RType, plan: &Plan) -> std::result::Result<Applied, ApplyError> {
        let mut out = Applied::default();
        if !plan.has_writes() {
            out.done = plan.ops.len();
            return Ok(out);
        }
        let known = self.read_zone.lock().unwrap().get(name).cloned();
        let zid = match known {
            Some(z) => z,
            None => self.zone_id(name).await?,
        };
        let body = |ip: &str| {
            json!({ "type": rtype.as_str(), "name": name, "content": ip, "ttl": plan.settings.ttl,
                    "proxied": plan.settings.proxied.unwrap_or(false), "comment": MARK })
        };
        let id_of = |r: &Rec| r.id.clone().ok_or_else(|| anyhow!("記錄沒有 id"));
        for (i, op) in plan.ops.iter().enumerate() {
            let r: Result<()> = async {
                match op {
                    Op::Update { rec, content, .. } => {
                        self.api("PATCH", &format!("/zones/{zid}/dns_records/{}", id_of(rec)?), Some(&body(content)))
                            .await?;
                    }
                    Op::Create { content } => {
                        self.api("POST", &format!("/zones/{zid}/dns_records"), Some(&body(content))).await?;
                    }
                    Op::Delete { rec, .. } => {
                        self.api("DELETE", &format!("/zones/{zid}/dns_records/{}", id_of(rec)?), None)
                            .await?;
                    }
                    _ => return Ok(()),
                }
                out.writes += 1;
                Ok(())
            }
            .await;
            if let Err(error) = r {
                return Err(ApplyError { done: i, error });
            }
            out.done = i + 1;
        }
        Ok(out)
    }

    /// 新增 TXT 記錄（ACME DNS-01）
    async fn add_txt(&self, name: &str, value: &str) -> Result<TxtHandle> {
        let zid = self.zone_id(name).await?;
        let body = json!({ "type": "TXT", "name": name, "content": value, "ttl": 60 });
        let r = self.api("POST", &format!("/zones/{zid}/dns_records"), Some(&body)).await?;
        match r["id"].as_str() {
            Some(id) => Ok(TxtHandle {
                name: name.to_string(),
                value: value.to_string(),
                id: Some(id.to_string()),
            }),
            None => bail!("Cloudflare 沒有回傳記錄 id"),
        }
    }

    async fn remove_txt(&self, h: &TxtHandle) -> Result<()> {
        let id = h.id.as_deref().ok_or_else(|| anyhow!("記錄沒有 id"))?;
        self.delete_record(&h.name, id).await
    }

    /// 這一組要的筆數 + 4
    fn write_limit(&self, want: usize) -> usize {
        want + 4
    }
}
