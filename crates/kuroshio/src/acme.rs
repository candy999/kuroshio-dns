//! 內建 ACME（Let's Encrypt，DNS-01，規格 07 第 3 節、規格 12 第 2～4、7 節）
//!
//! - 不用開 80 埠：在 `_acme-challenge.<網域>` 加 TXT 記錄驗證，完成後刪掉
//! - DNS 業者：`acme.provider`（空白 = 跟著 `ddns.provider`）：Cloudflare、deSEC、DuckDNS、Dynu（3.6.1）
//! - 憑證存成 PEM（DoT / DoQ / DoH / DoH3 用），CertStore 10 秒內自動換上，不用重啟
//! - 開機或重新載入後在背景檢查：憑證不存在或快到期就申請，之後每天檢查一次。申請不擋啟動（3.6.1）：管理介面、
//!   DNS 先起來，DoT / DoH 等憑證的監聽在憑證檔出現後 10 秒內自動換上。`acme.renewDays = 0`（預設）= 剩下的天數少於
//!   這張憑證效期的 1/3 就續期（90 天的是 30 天、64 天的是 21 天、45 天的是 15 天）
//! - `acme.server` 是正式環境、手上的憑證卻是 Let's Encrypt 測試環境發的（發行者名稱有 `(STAGING)`、`Fake LE`）：
//!   當成要重新申請（3.6.1）
//! - token 預設跟 DDNS 共用（同一家業者時；Cloudflare 的權限：Zone → DNS → Edit、Zone → Zone → Read）；
//!   Dynu 另外要 Client ID（`acme.apiId`，同一家時沿用 `ddns.apiId`）
//! - OpenWrt 用 acme.sh（`/usr/libexec/kuroshio/acme.sh`）；ACME 用戶端只編進 `acme` 功能（Windows 版）

use crate::dnsprov::{self, Provider, TxtHandle};
use anyhow::{bail, Result};
use kuroshio_config::get;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone)]
pub struct AcmeConfig {
    /// DNS 業者：`cloudflare` / `desec` / `duckdns` / `dynu`
    pub provider: String,
    pub directory: String,
    pub email: String,
    pub domains: Vec<String>,
    /// 剩幾天續期；`0` = 自動（效期的 1/3）
    pub renew_days: i64,
    pub token: String,
    /// 除了 token 還要的 ID（Dynu 的 OAuth2 Client ID）
    pub api_id: String,
    pub api: String,
    pub zone: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// ACME 帳號金鑰（只寫一次）
    pub account: PathBuf,
    /// 加完 TXT 記錄後等多久再通知 CA（`acme.propagationSec = 0` = 業者預設：Cloudflare 15 秒、deSEC / DuckDNS / Dynu 60 秒）
    pub propagation: Duration,
}

/// 內建 ACME 把憑證寫到哪裡：
/// `acme.certFile` → `tls.cert`（共用憑證位置）→ `listen.dot.cert` → `listen.doh.cert` → `<設定目錄>/cert.pem`
///
/// 只有 `acme.enabled` 開著才會寫入；關閉時（自備憑證）這些檔案只會被讀取，絕不會被申請或覆蓋。
pub fn cert_paths(cfg: &Value, base: &Path) -> (PathBuf, PathBuf) {
    let s = |k: &str| get(cfg, k).and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string);
    let rel = |p: String| {
        let p = PathBuf::from(p);
        if p.is_absolute() {
            p
        } else {
            base.join(p)
        }
    };
    let pair = s("acme.certFile")
        .zip(s("acme.keyFile"))
        .or_else(|| s("tls.cert").zip(s("tls.key")))
        .or_else(|| s("listen.dot.cert").zip(s("listen.dot.key")))
        .or_else(|| s("listen.doh.cert").zip(s("listen.doh.key")));
    match pair {
        Some((c, k)) => (rel(c), rel(k)),
        None => (base.join("cert.pem"), base.join("key.pem")),
    }
}

impl AcmeConfig {
    /// `acme.enabled` 關閉時 None
    pub fn from_cfg(cfg: &Value, base: &Path, state_dir: &Path) -> Option<AcmeConfig> {
        if !get(cfg, "acme.enabled").and_then(Value::as_bool).unwrap_or(false) {
            return None;
        }
        let s = |k: &str| get(cfg, k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let mut domains: Vec<String> = get(cfg, "acme.domains")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|d| d.trim().to_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if domains.is_empty() {
            // 沒寫網域：用綁定網域，再來是公開頁的網域，再不然用 DDNS 的第一筆記錄
            let fallback = [kuroshio_config::bound_domain(cfg), s("site.hostname")]
                .into_iter()
                .chain(
                    get(cfg, "ddns.records")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_string),
                )
                .find(|d| !d.is_empty());
            domains.extend(fallback.map(|d| d.to_lowercase()));
        }
        let directory = match s("acme.server").as_str() {
            "" | "letsencrypt" => LETSENCRYPT.to_string(),
            "letsencrypt-staging" | "staging" => LETSENCRYPT_STAGING.to_string(),
            url => url.to_string(),
        };
        // 業者：空白 = 跟著 DDNS；token 與 API 網址只有同一家業者時才沿用 DDNS 的
        let ddns_provider = Some(s("ddns.provider"))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "cloudflare".into());
        let provider = Some(s("acme.provider"))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| ddns_provider.clone());
        let same = provider == ddns_provider;
        let pick = |own: &str, shared: &str| {
            Some(s(own))
                .filter(|t| !t.is_empty())
                .or_else(|| Some(s(shared)).filter(|t| same && !t.is_empty()))
        };
        let token = dnsprov::resolve_token(cfg, &provider, &pick("acme.apiToken", "ddns.apiToken").unwrap_or_default());
        let (cert, key) = cert_paths(cfg, base);
        Some(AcmeConfig {
            directory,
            email: s("acme.email"),
            domains,
            renew_days: get(cfg, "acme.renewDays").and_then(Value::as_i64).unwrap_or(0).max(0),
            token,
            api_id: pick("acme.apiId", "ddns.apiId").unwrap_or_default(),
            api: pick("acme.api", "ddns.api").unwrap_or_else(|| dnsprov::default_api(&provider).into()),
            zone: [s("acme.zone"), s("ddns.zone")]
                .into_iter()
                .find(|t| !t.is_empty())
                .unwrap_or_default(),
            cert,
            key,
            account: state_dir.join("acme-account.json"),
            propagation: match get(cfg, "acme.propagationSec").and_then(Value::as_u64).unwrap_or(0) {
                0 => dnsprov::default_propagation(&provider),
                n => Duration::from_secs(n),
            },
            provider,
        })
    }

    pub fn check(&self) -> Result<()> {
        if self.domains.is_empty() {
            bail!("沒有設定網域（domain，或 acme.domains / site.hostname / ddns.records）");
        }
        if !dnsprov::PROVIDERS.contains(&self.provider.as_str()) {
            bail!(
                "不認識的 DNS 業者「{}」（acme.provider 只支援 cloudflare / desec / duckdns / dynu）",
                kuroshio_net::text::clean_text(&self.provider, 32)
            );
        }
        if let Some(what) = dnsprov::missing_credential(&self.provider, &self.api_id, &self.token) {
            let keys = if self.token.is_empty() {
                "acme.apiToken 或 ddns.apiToken"
            } else {
                "acme.apiId 或 ddns.apiId"
            };
            bail!("沒有設定 {what}（{keys}）");
        }
        if self.provider == "duckdns" {
            dnsprov::duckdns::check_acme(&self.domains)?;
        }
        Ok(())
    }
}

/// 剩幾天就續期：`renew_days` 有填（> 0）照填；`0` = 自動，效期的 1/3（無條件捨去，至少 1 天）。
/// 讀不到效期時用 30 天（3.5 的預設）
pub fn renew_threshold(renew_days: i64, lifetime_days: Option<i64>) -> i64 {
    if renew_days > 0 {
        return renew_days;
    }
    match lifetime_days {
        Some(l) if l > 0 => (l / 3).max(1),
        _ => 30,
    }
}

/// ACME 伺服器是不是測試環境：Let's Encrypt 的測試環境，或網址看得出是測試用的（含 `staging`）。
/// 看不出來的一律當正式環境
pub fn is_staging_directory(directory: &str) -> bool {
    let d = directory.trim().trim_end_matches('/').to_ascii_lowercase();
    d == LETSENCRYPT_STAGING || d.contains("staging")
}

/// 憑證（[`crate::certinfo::read`] 的結果）是不是 Let's Encrypt 測試環境發的：
/// 測試環境的中繼憑證名稱都帶 `(STAGING)`（例如 `(STAGING) Counterfeit Cashew R10`），更早的叫 `Fake LE Intermediate X1`。
/// 只看發行者，主體與網域不算
pub fn staging_issued(info: &Value) -> bool {
    let i = info["issuer"].as_str().unwrap_or("").to_ascii_lowercase();
    i.contains("(staging)") || i.contains("fake le ")
}

/// 同 [`renewal_reason`]，對已經讀出來的憑證資訊（[`crate::certinfo::read`] 的結果）判斷。
/// `production`：設定的 ACME 伺服器是正式環境（見 [`is_staging_directory`]）
pub fn renewal_reason_info(info: &Value, domains: &[String], renew_days: i64, production: bool) -> Option<String> {
    let left = info["daysLeft"].as_i64().unwrap_or(-1);
    let threshold = renew_threshold(renew_days, info["lifetimeDays"].as_i64());
    if left < threshold {
        return Some(format!("剩 {left} 天到期"));
    }
    if let Some(d) = domains.iter().find(|d| !crate::certinfo::covers(info, d)) {
        return Some(format!("憑證沒有涵蓋 {d}"));
    }
    // 測試環境換成正式環境（3.6.1）：測試憑證裝置不信任，不等續期時間，直接重新申請。
    // 申請失敗照一般的 1 小時後再試；拿到正式環境的憑證之後就不再符合，不會一直重來
    if production && staging_issued(info) {
        return Some("憑證是測試環境發的".into());
    }
    None
}

/// 要不要申請：檔案不存在、讀不出來、快到期（見 [`renew_threshold`]）、網域沒涵蓋全部、
/// 或設定是正式環境而憑證是測試環境發的 → 要
pub fn renewal_reason(cert: &Path, domains: &[String], renew_days: i64, production: bool) -> Option<String> {
    match crate::certinfo::read(cert) {
        Err(e) => Some(e),
        Ok(info) => renewal_reason_info(&info, domains, renew_days, production),
    }
}

/// 憑證能不能用：檔案不存在、讀不出來、已經過期、或網域沒涵蓋全部 → 回傳原因（DDR、IIS / HTTP.sys 綁定用；不看續期）
pub fn unusable_reason(cert: &Path, domains: &[String]) -> Option<String> {
    let info = match crate::certinfo::read(cert) {
        Err(e) => return Some(e),
        Ok(v) => v,
    };
    let left = info["daysLeft"].as_i64().unwrap_or(-1);
    if left < 0 {
        return Some(format!("剩 {left} 天到期"));
    }
    if let Some(d) = domains.iter().find(|d| !crate::certinfo::covers(&info, d)) {
        return Some(format!("憑證沒有涵蓋 {d}"));
    }
    None
}

/// DNS-01 的記錄名稱（萬用字元網域驗證的是去掉 `*.` 的名稱）
pub fn challenge_name(domain: &str) -> String {
    format!("_acme-challenge.{}", domain.trim_start_matches("*."))
}

/// 存下來的 ACME 帳號（`acme-account.json`）是不是這個 ACME 伺服器的。
/// 換了伺服器（例如測試環境換成正式環境）還沿用舊帳號，會一直跟原本的伺服器申請；不是同一個就要重新建立帳號。
/// 新格式比 `directory`；舊格式（`urls`）比網址的開頭；都沒有的當成同一個
pub fn account_matches(saved: &Value, directory: &str) -> bool {
    let dir = directory.trim_end_matches('/');
    if let Some(d) = saved.get("directory").and_then(Value::as_str) {
        return d.trim_end_matches('/') == dir;
    }
    if let Some(urls) = saved.get("urls").and_then(Value::as_object) {
        // 伺服器本身：https://<主機>/
        let origin = match dir.find("://").map(|i| i + 3) {
            Some(i) => match dir[i..].find('/') {
                Some(j) => &dir[..i + j + 1],
                None => dir,
            },
            None => dir,
        };
        return urls.values().filter_map(Value::as_str).all(|u| u.starts_with(origin));
    }
    true
}

/// 同一個行程裡最近一次開始申請的時間，以及有沒有做完（成功或失敗都算做完）。
/// 重新載入設定時整個執行環境一起關掉，申請到一半的會被打斷；新的一輪要等到離上一次開始滿 [`RESTART_GAP`]
/// 才再申請，連續重新載入也不會變成一直對 ACME 伺服器與 DNS 業者重送（原則 2、5）
static LAST_START: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// 上一次申請被打斷（還沒做完）時，下一次至少隔多久（一次申請大約 70 秒）
pub const RESTART_GAP: Duration = Duration::from_secs(180);

/// 上一次申請被打斷時還要等多久才能再申請（`None` = 不用等）
fn restart_wait(last: Option<(Instant, bool)>, now: Instant) -> Option<Duration> {
    let (at, finished) = last?;
    if finished {
        return None;
    }
    Some(RESTART_GAP.saturating_sub(now.saturating_duration_since(at))).filter(|d| !d.is_zero())
}

pub struct Acme {
    pub cfg: AcmeConfig,
    /// DNS 業者（不認識的業者：錯誤訊息，申請前就失敗）
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    prov: std::result::Result<Provider, String>,
    status: Mutex<Value>,
    busy: tokio::sync::Mutex<()>,
    /// 申請成功時通知（Windows 的 IIS / HTTP.sys 綁定馬上同步，不等下一輪的 10 分鐘）
    issued: Arc<tokio::sync::Notify>,
}

impl Acme {
    pub fn new(cfg: AcmeConfig) -> Arc<Acme> {
        let prov = Provider::open(&cfg.provider, &cfg.api, &cfg.api_id, &cfg.token, &cfg.zone, None);
        Arc::new(Acme {
            status: Mutex::new(json!({ "enabled": true, "provider": cfg.provider, "domains": cfg.domains, "cert": cfg.cert })),
            cfg,
            prov,
            busy: tokio::sync::Mutex::new(()),
            issued: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// 申請成功時會收到通知（沒人在等時留一次，下次等的時候馬上醒來）
    pub fn issued(&self) -> Arc<tokio::sync::Notify> {
        self.issued.clone()
    }

    /// 設定的 ACME 伺服器是正式環境
    pub fn production(&self) -> bool {
        !is_staging_directory(&self.cfg.directory)
    }

    pub fn status(&self) -> Value {
        let mut v = self.status.lock().unwrap().clone();
        v["certInfo"] = crate::certinfo::read(&self.cfg.cert).unwrap_or(Value::Null);
        v["builtin"] = json!(cfg!(feature = "acme"));
        v
    }

    fn set(&self, k: &str, v: Value) {
        self.status.lock().unwrap()[k] = v;
    }

    /// 需要時申請；force = 不管到期日都重新申請
    pub async fn ensure(self: &Arc<Self>, force: bool) -> Result<bool> {
        let _g = self.busy.lock().await;
        if !crate::clock::synced() {
            // 不記進狀態（不是申請失敗）：對時之後背景會再檢查
            bail!("系統時間還沒對時，延後申請憑證");
        }
        self.cfg.check()?;
        let reason = if force {
            Some("手動要求".to_string())
        } else {
            renewal_reason(&self.cfg.cert, &self.cfg.domains, self.cfg.renew_days, self.production())
        };
        let Some(reason) = reason else { return Ok(false) };
        info!("申請憑證 {}（{reason}）", self.cfg.domains.join(", "));
        *LAST_START.lock().unwrap() = Some((Instant::now(), false));
        self.set("running", json!(true));
        let r = self.issue().await;
        if let Some(last) = LAST_START.lock().unwrap().as_mut() {
            last.1 = true;
        }
        self.set("running", json!(false));
        self.set("lastRun", json!(kuroshio_net::fetch::now_ms()));
        match &r {
            Ok(()) => {
                info!("憑證已更新：{}", self.cfg.cert.display());
                self.set("error", Value::Null);
                self.issued.notify_one();
            }
            Err(e) => {
                warn!("申請憑證失敗：{e:#}");
                self.set("error", json!(format!("{e:#}")));
            }
        }
        r.map(|_| true)
    }

    /// 背景工作：開機或重新載入後馬上檢查一次（要申請就申請，不擋啟動），之後每天檢查一次（失敗時 1 小時後再試）
    pub fn spawn(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            // 上一輪的申請被重新載入打斷：離它開始滿 RESTART_GAP 才再申請
            let last = *LAST_START.lock().unwrap();
            if let Some(w) = restart_wait(last, Instant::now()) {
                if renewal_reason(&me.cfg.cert, &me.cfg.domains, me.cfg.renew_days, me.production()).is_some() {
                    info!("上一次申請憑證還沒做完就重新載入了，{} 秒後再申請", w.as_secs());
                }
                tokio::time::sleep(w).await;
            }
            loop {
                // 系統時間沒對時：到期日算不準、ACME 伺服器的 TLS 也驗不過，等對時之後再檢查（不記成失敗）
                crate::clock::wait_synced().await;
                let wait = match me.ensure(false).await {
                    Err(_) => Duration::from_secs(3600),
                    Ok(_) => Duration::from_secs(86400),
                };
                tokio::time::sleep(wait).await;
            }
        });
    }

    /// 在 DNS 業者加 TXT，回傳之後刪除要用的憑據
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    pub async fn publish(&self, name: &str, value: &str) -> Result<TxtHandle> {
        match &self.prov {
            Ok(p) => p.add_txt(name, value).await,
            Err(e) => bail!("{e}"),
        }
    }

    /// 刪掉驗證記錄（失敗只記 WARN）
    #[cfg_attr(not(feature = "acme"), allow(dead_code))]
    pub async fn cleanup(&self, recs: &[TxtHandle]) {
        let Ok(p) = &self.prov else { return };
        for h in recs {
            if let Err(e) = p.remove_txt(h).await {
                warn!("刪除驗證記錄 {} 失敗：{e:#}", h.name);
            }
        }
    }

    #[cfg(not(feature = "acme"))]
    async fn issue(&self) -> Result<()> {
        bail!("這個版本沒有內建 ACME 用戶端（OpenWrt 請用 acme.sh：設定頁「憑證」）")
    }

    #[cfg(feature = "acme")]
    async fn issue(&self) -> Result<()> {
        use anyhow::Context;
        use instant_acme::{
            Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
        };
        let c = &self.cfg;
        // 帳號：第一次建立並存下金鑰，之後沿用；存下來的是別的 ACME 伺服器的（換了 acme.server）就重新建立
        let saved = std::fs::read(&c.account)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .filter(|v| {
                let same = account_matches(v, &c.directory);
                if !same {
                    info!("ACME 伺服器換成 {}：存下來的帳號是別的伺服器的，建立新帳號", c.directory);
                }
                same
            });
        let account = match saved.and_then(|v| serde_json::from_value::<AccountCredentials>(v).ok()) {
            Some(cred) => Account::builder()?.from_credentials(cred).await.context("讀取 ACME 帳號")?,
            None => {
                let contact = (!c.email.is_empty()).then(|| format!("mailto:{}", c.email));
                let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
                let (acc, cred) = Account::builder()?
                    .create(
                        &NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        c.directory.clone(),
                        None,
                    )
                    .await
                    .context("建立 ACME 帳號")?;
                crate::persist::write_atomic(&c.account, serde_json::to_string(&cred)?.as_bytes())?;
                acc
            }
        };
        let ids: Vec<Identifier> = c.domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
        let mut order = account.new_order(&NewOrder::new(&ids)).await.context("建立訂單")?;
        let mut recs = Vec::new();
        let res: Result<String> = async {
            {
                let mut auths = order.authorizations();
                while let Some(a) = auths.next().await {
                    let mut a = a?;
                    if a.status == AuthorizationStatus::Valid {
                        continue;
                    }
                    if a.status != AuthorizationStatus::Pending {
                        bail!("驗證狀態 {:?}", a.status);
                    }
                    let ch = a
                        .challenge(ChallengeType::Dns01)
                        .ok_or_else(|| anyhow::anyhow!("CA 沒有提供 DNS-01 驗證"))?;
                    let name = challenge_name(&ch.identifier().to_string());
                    recs.push(self.publish(&name, &ch.key_authorization().dns_value()).await?);
                }
            }
            tokio::time::sleep(c.propagation).await;
            {
                let mut auths = order.authorizations();
                while let Some(a) = auths.next().await {
                    let mut a = a?;
                    if a.status != AuthorizationStatus::Pending {
                        continue;
                    }
                    if let Some(mut ch) = a.challenge(ChallengeType::Dns01) {
                        ch.set_ready().await?;
                    }
                }
            }
            let st = order.poll_ready(&RetryPolicy::default()).await?;
            if st != OrderStatus::Ready {
                bail!("訂單狀態 {st:?}（DNS 驗證沒有通過）");
            }
            let key = order.finalize().await?;
            let chain = order.poll_certificate(&RetryPolicy::default()).await?;
            // 先寫金鑰再寫憑證：CertStore 看到憑證變動時金鑰已經是新的
            crate::persist::write_atomic(&c.key, key.as_bytes())?;
            crate::persist::write_atomic(&c.cert, chain.as_bytes())?;
            Ok(chain)
        }
        .await;
        self.cleanup(&recs).await;
        res.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_follows_server() {
        // 測試環境建立的帳號：換成正式環境不能沿用（沿用的話一直拿到測試環境的憑證）
        let staging = json!({ "id": "x", "key_pkcs8": "k", "directory": LETSENCRYPT_STAGING });
        assert!(account_matches(&staging, LETSENCRYPT_STAGING));
        assert!(!account_matches(&staging, LETSENCRYPT));
        let prod = json!({ "id": "x", "key_pkcs8": "k", "directory": format!("{LETSENCRYPT}/") });
        assert!(account_matches(&prod, LETSENCRYPT), "結尾的 / 不算不同");
        assert!(!account_matches(&prod, LETSENCRYPT_STAGING));
        // 舊格式（urls）
        let old = json!({ "id": "x", "key_pkcs8": "k", "urls": {
            "newNonce": "https://acme-staging-v02.api.letsencrypt.org/acme/new-nonce",
            "newAccount": "https://acme-staging-v02.api.letsencrypt.org/acme/new-acct",
            "newOrder": "https://acme-staging-v02.api.letsencrypt.org/acme/new-order" } });
        assert!(account_matches(&old, LETSENCRYPT_STAGING));
        assert!(!account_matches(&old, LETSENCRYPT));
        // 看不出來是哪一個伺服器的：照舊沿用
        assert!(account_matches(&json!({ "id": "x", "key_pkcs8": "k" }), LETSENCRYPT));
    }

    #[test]
    fn config_fallbacks() {
        let base = Path::new("/etc/kuroshio");
        let state = Path::new("/etc/kuroshio/state");
        assert!(AcmeConfig::from_cfg(&json!({}), base, state).is_none());
        let cfg = json!({
            "acme": { "enabled": true, "server": "staging" },
            "ddns": { "apiToken": "t", "records": ["home.example.net"] },
            "listen": { "dot": { "cert": "tls/c.pem", "key": "/abs/k.pem" } }
        });
        let a = AcmeConfig::from_cfg(&cfg, base, state).unwrap();
        assert_eq!(a.domains, vec!["home.example.net"]);
        assert_eq!(a.directory, LETSENCRYPT_STAGING);
        assert_eq!(a.token, "t");
        assert_eq!(a.cert, PathBuf::from("/etc/kuroshio/tls/c.pem"));
        assert_eq!(a.key, PathBuf::from("/abs/k.pem"));
        assert!(a.check().is_ok());
        let a = AcmeConfig::from_cfg(&json!({ "acme": { "enabled": true } }), base, state).unwrap();
        assert_eq!(a.cert, PathBuf::from("/etc/kuroshio/cert.pem"));
        assert!(a.check().is_err(), "沒有網域、沒有 token");
    }

    #[test]
    fn shared_tls_location_and_bound_domain() {
        let base = Path::new("/etc/kuroshio");
        let state = Path::new("/etc/kuroshio/state");
        // 輸出位置：acme.certFile → tls.cert → listen.dot.cert → listen.doh.cert → 設定目錄
        let all = json!({
            "acme": { "certFile": "/a/c.pem", "keyFile": "/a/k.pem" },
            "tls": { "cert": "tls/fullchain.pem", "key": "tls/privkey.pem" },
            "listen": { "dot": { "cert": "/d/c.pem", "key": "/d/k.pem" }, "doh": { "cert": "/h/c.pem", "key": "/h/k.pem" } }
        });
        assert_eq!(cert_paths(&all, base).0, PathBuf::from("/a/c.pem"));
        let mut c = all.clone();
        c["acme"] = json!({});
        assert_eq!(
            cert_paths(&c, base),
            (
                PathBuf::from("/etc/kuroshio/tls/fullchain.pem"),
                PathBuf::from("/etc/kuroshio/tls/privkey.pem")
            ),
            "共用憑證位置優先於各監聽自己的"
        );
        c["tls"] = json!({ "cert": "", "key": "" });
        assert_eq!(cert_paths(&c, base).0, PathBuf::from("/d/c.pem"));
        c["listen"]["dot"] = json!({});
        assert_eq!(cert_paths(&c, base).0, PathBuf::from("/h/c.pem"));
        // 只填綁定網域（固定網域、DDNS 沒開）：ACME 申請的就是它
        let cfg = kuroshio_config::with_overrides(&json!({ "domain": "dns.example.com", "acme": { "enabled": true, "apiToken": "t" } }));
        let a = AcmeConfig::from_cfg(&cfg, base, state).unwrap();
        assert_eq!(a.domains, vec!["dns.example.com"]);
        assert!(a.check().is_ok());
        // 自備憑證（tls.cert 有填、acme.enabled 關閉）：沒有 ACME 物件，就不可能申請或寫檔
        let manual = kuroshio_config::with_overrides(&json!({
            "domain": "dns.example.com",
            "tls": { "cert": "/certs/fullchain.pem", "key": "/certs/privkey.pem" }
        }));
        assert!(AcmeConfig::from_cfg(&manual, base, state).is_none());
    }

    #[test]
    fn challenge_names() {
        assert_eq!(challenge_name("a.example.net"), "_acme-challenge.a.example.net");
        assert_eq!(challenge_name("*.example.net"), "_acme-challenge.example.net");
    }

    /// 規格 12 第 7.3 節：`renewDays = 0` = 效期的 1/3（90 天的 30、64 天的 21、45 天的 15）；有填照填
    #[test]
    fn renewal_follows_lifetime() {
        let info = |left: i64, life: i64| json!({ "daysLeft": left, "lifetimeDays": life, "san": "DNS:a.example.net" });
        let d = ["a.example.net".to_string()];
        for (life, keep, renew) in [(90, 31, 29), (64, 22, 20), (45, 16, 14)] {
            assert!(
                renewal_reason_info(&info(keep, life), &d, 0, true).is_none(),
                "{life} 天的憑證剩 {keep} 天：不續"
            );
            assert_eq!(
                renewal_reason_info(&info(renew, life), &d, 0, true),
                Some(format!("剩 {renew} 天到期")),
                "{life} 天的憑證剩 {renew} 天：續"
            );
        }
        assert_eq!(renew_threshold(0, Some(90)), 30);
        assert_eq!(renew_threshold(0, Some(64)), 21);
        assert_eq!(renew_threshold(0, Some(45)), 15);
        assert_eq!(renew_threshold(0, Some(2)), 1, "至少 1 天");
        assert_eq!(renew_threshold(0, None), 30, "讀不到效期：30 天");
        // 有填照填
        assert!(renewal_reason_info(&info(29, 90), &d, 20, true).is_none());
        assert!(renewal_reason_info(&info(19, 90), &d, 20, true).is_some());
        assert!(renewal_reason_info(&info(40, 45), &d, 50, true).is_some());
        // 網域沒涵蓋
        assert_eq!(
            renewal_reason_info(&info(60, 90), &["b.example.net".into()], 0, true),
            Some("憑證沒有涵蓋 b.example.net".into())
        );
        // 預設是 0（自動）
        let a = AcmeConfig::from_cfg(
            &kuroshio_config::with_overrides(&json!({ "domain": "dns.example.com", "acme": { "enabled": true } })),
            Path::new("/etc/kuroshio"),
            Path::new("/etc/kuroshio/state"),
        )
        .unwrap();
        assert_eq!(a.renew_days, 0);
    }

    /// 用真的憑證：`lifetimeDays` 從開始與到期日算；DDR / IIS 用的「能不能用」不看續期
    #[test]
    fn lifetime_from_real_cert() {
        let dir = std::env::temp_dir().join(format!("kuroshio-acme-life-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let make = |name: &str, days_left: i64, life: i64| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let end = now + days_left * 86400 + 43200;
            let mut p = rcgen::CertificateParams::new(vec!["a.example.net".to_string()]).unwrap();
            p.not_after = rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(end as u64);
            p.not_before = p.not_after - std::time::Duration::from_secs(life as u64 * 86400 - 1);
            let k = rcgen::KeyPair::generate().unwrap();
            let path = dir.join(name);
            std::fs::write(&path, p.self_signed(&k).unwrap().pem()).unwrap();
            path
        };
        let d = ["a.example.net".to_string()];
        let c = make("64.pem", 20, 64);
        let info = crate::certinfo::read(&c).unwrap();
        assert_eq!((info["daysLeft"].as_i64(), info["lifetimeDays"].as_i64()), (Some(20), Some(64)));
        assert!(renewal_reason(&c, &d, 0, true).is_some(), "64 天的憑證剩 20 天：續");
        assert!(unusable_reason(&c, &d).is_none(), "還沒過期：DDR / IIS 照樣能用");
        let c = make("90.pem", 31, 90);
        assert!(renewal_reason(&c, &d, 0, true).is_none(), "90 天的憑證剩 31 天：不續");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `acme.provider` 空白跟著 `ddns.provider`；token 與 API 網址只有同一家才沿用 DDNS 的；`propagationSec = 0` 用業者預設
    #[test]
    fn provider_selection() {
        let base = Path::new("/etc/kuroshio");
        let state = Path::new("/etc/kuroshio/state");
        let a = |v: Value| AcmeConfig::from_cfg(&kuroshio_config::with_overrides(&v), base, state).unwrap();
        let c = a(json!({ "domain": "dns.example.com", "acme": { "enabled": true }, "ddns": { "apiToken": "t" } }));
        assert_eq!(
            (c.provider.as_str(), c.token.as_str(), c.api.as_str()),
            ("cloudflare", "t", dnsprov::cloudflare::API)
        );
        assert_eq!(c.propagation, Duration::from_secs(15));
        let c = a(json!({ "domain": "example.dedyn.io", "acme": { "enabled": true }, "ddns": { "provider": "desec", "apiToken": "t" } }));
        assert_eq!(
            (c.provider.as_str(), c.token.as_str(), c.api.as_str()),
            ("desec", "t", dnsprov::desec::API)
        );
        assert_eq!(c.propagation, Duration::from_secs(60));
        // Dynu（3.6.1）：同一家時 Client ID 與 Secret 都沿用 DDNS 的；預設等 60 秒
        let c = a(
            json!({ "domain": "example.dynu.net", "acme": { "enabled": true }, "ddns": { "provider": "dynu", "apiId": "id", "apiToken": "s" } }),
        );
        assert_eq!(
            (c.provider.as_str(), c.api_id.as_str(), c.token.as_str(), c.api.as_str()),
            ("dynu", "id", "s", dnsprov::dynu::API)
        );
        assert_eq!(c.propagation, Duration::from_secs(60));
        assert!(c.check().is_ok());
        // 憑證另外選 Dynu：Client ID 也要另外填，不沿用別家的 ddns.apiId
        let c = a(
            json!({ "domain": "example.dynu.net", "acme": { "enabled": true, "provider": "dynu", "apiToken": "s" },
                          "ddns": { "provider": "duckdns", "apiId": "x", "apiToken": "d" } }),
        );
        assert_eq!((c.api_id.as_str(), c.token.as_str()), ("", "s"));
        assert_eq!(
            c.check().unwrap_err().to_string(),
            "沒有設定 Dynu Client ID（acme.apiId 或 ddns.apiId）"
        );
        // DDNS 用 DuckDNS、憑證用 Cloudflare 的自己網域：token 要另外填，不沿用 DuckDNS 的
        let mut v = json!({ "domain": "dns.example.com", "acme": { "enabled": true, "provider": "cloudflare" },
                            "ddns": { "provider": "duckdns", "apiToken": "d", "api": "http://192.0.2.1/update" } });
        let c = a(v.clone());
        assert_eq!(
            (c.provider.as_str(), c.token.as_str(), c.api.as_str()),
            ("cloudflare", "", dnsprov::cloudflare::API)
        );
        assert_eq!(
            c.check().unwrap_err().to_string(),
            "沒有設定 Cloudflare API Token（acme.apiToken 或 ddns.apiToken）"
        );
        v["acme"]["apiToken"] = json!("c");
        v["acme"]["propagationSec"] = json!(5);
        let c = a(v);
        assert_eq!(c.token, "c");
        assert_eq!(c.propagation, Duration::from_secs(5), "有填照填");
        // DuckDNS：網域本身加萬用字元提早失敗；不在 duckdns.org 底下也失敗
        let c = a(
            json!({ "acme": { "enabled": true, "domains": ["example.duckdns.org", "*.example.duckdns.org"] },
                           "ddns": { "provider": "duckdns", "apiToken": "d" } }),
        );
        assert_eq!(c.propagation, Duration::from_secs(60));
        assert!(c.check().unwrap_err().to_string().contains("DuckDNS 一次只能放一筆驗證記錄"));
        let c =
            a(json!({ "acme": { "enabled": true, "domains": ["dns.example.com"] }, "ddns": { "provider": "duckdns", "apiToken": "d" } }));
        assert_eq!(c.check().unwrap_err().to_string(), "DuckDNS 只能更新 duckdns.org 底下的名稱");
        let c = a(json!({ "domain": "dns.example.com", "acme": { "enabled": true, "provider": "dynv6", "apiToken": "x" } }));
        assert!(c.check().unwrap_err().to_string().contains("不認識的 DNS 業者"));
        let acme = Acme::new(a(
            json!({ "domain": "example.dedyn.io", "acme": { "enabled": true }, "ddns": { "provider": "desec", "apiToken": "secret-token" } }),
        ));
        let st = acme.status();
        assert_eq!(st["provider"], "desec");
        assert!(!st.to_string().contains("secret-token"), "狀態不含 token");
    }

    #[test]
    fn missing_cert_needs_issue() {
        let r = renewal_reason(Path::new("/nonexistent/cert.pem"), &["a.example.net".into()], 30, true);
        assert!(r.is_some());
    }

    /// 3.6.1：設定是正式環境、手上的憑證是測試環境發的 → 不等續期時間，重新申請；設定還是測試環境的照舊
    #[test]
    fn staging_cert_replaced_in_production() {
        let d = ["a.example.net".to_string()];
        let info = |issuer: &str| json!({ "daysLeft": 80, "lifetimeDays": 90, "san": "DNS:a.example.net", "issuer": issuer });
        for issuer in [
            "C=US, O=(STAGING) Let's Encrypt, CN=(STAGING) Counterfeit Cashew R10",
            "C=US, O=(STAGING) Let's Encrypt, CN=(STAGING) Ersatz Edamame E1",
            "CN=Fake LE Intermediate X1",
        ] {
            assert!(staging_issued(&info(issuer)), "{issuer}");
            assert_eq!(
                renewal_reason_info(&info(issuer), &d, 0, true),
                Some("憑證是測試環境發的".into()),
                "{issuer}"
            );
            assert_eq!(renewal_reason_info(&info(issuer), &d, 0, false), None, "還在測試環境：照舊");
        }
        for issuer in [
            "C=US, O=Let's Encrypt, CN=R10",
            "C=US, O=Let's Encrypt, CN=E5",
            "C=US, O=Example Staging Corp, CN=Example CA",
            "",
        ] {
            assert!(!staging_issued(&info(issuer)), "{issuer}");
            assert_eq!(renewal_reason_info(&info(issuer), &d, 0, true), None, "{issuer}");
        }
        // 快到期、沒涵蓋的原因優先
        let mut near = info("CN=(STAGING) Counterfeit Cashew R10");
        near["daysLeft"] = json!(3);
        assert_eq!(renewal_reason_info(&near, &d, 0, true), Some("剩 3 天到期".into()));
        // 哪些 ACME 伺服器算測試環境
        assert!(is_staging_directory(LETSENCRYPT_STAGING));
        assert!(is_staging_directory(&format!("{LETSENCRYPT_STAGING}/")));
        assert!(is_staging_directory("https://acme.example.com/staging/directory"));
        assert!(!is_staging_directory(LETSENCRYPT));
        assert!(!is_staging_directory("https://acme.example.com/directory"));
        let base = Path::new("/etc/kuroshio");
        let state = Path::new("/etc/kuroshio/state");
        let a = |server: &str| {
            let cfg = kuroshio_config::with_overrides(
                &json!({ "domain": "a.example.net", "acme": { "enabled": true, "server": server, "apiToken": "t" } }),
            );
            Acme::new(AcmeConfig::from_cfg(&cfg, base, state).unwrap())
        };
        assert!(a("").production());
        assert!(a("letsencrypt").production());
        assert!(!a("staging").production());
        assert!(!a("letsencrypt-staging").production());
    }

    /// 真的憑證：發行者名稱從憑證讀得出來（`certinfo` 的 `issuer`），測試環境的中繼憑證名稱判斷得出來
    #[test]
    fn staging_issuer_from_real_cert() {
        let dir = std::env::temp_dir().join(format!("kuroshio-acme-staging-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::OrganizationName, "(STAGING) Let's Encrypt");
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "(STAGING) Counterfeit Cashew R10");
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["a.example.net".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .unwrap();
        let path = dir.join("cert.pem");
        std::fs::write(&path, leaf.pem() + &ca_cert.pem()).unwrap();
        let info = crate::certinfo::read(&path).unwrap();
        assert!(info["issuer"].as_str().unwrap().contains("(STAGING)"), "{info}");
        // rcgen 預設的效期很長：不會因為快到期而續
        let d = ["a.example.net".to_string()];
        assert_eq!(renewal_reason(&path, &d, 0, true), Some("憑證是測試環境發的".into()), "{info}");
        assert_eq!(renewal_reason(&path, &d, 0, false), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 重新載入打斷了申請：離上一次開始滿 RESTART_GAP 才再申請；做完了（成功或失敗）不用等
    #[test]
    fn interrupted_issue_waits_before_retry() {
        let t0 = Instant::now();
        assert_eq!(restart_wait(None, t0), None);
        assert_eq!(restart_wait(Some((t0, true)), t0), None, "做完了");
        assert_eq!(restart_wait(Some((t0, false)), t0), Some(RESTART_GAP));
        let later = t0 + Duration::from_secs(60);
        assert_eq!(restart_wait(Some((t0, false)), later), Some(RESTART_GAP - Duration::from_secs(60)));
        assert_eq!(restart_wait(Some((t0, false)), t0 + RESTART_GAP), None);
    }
}
