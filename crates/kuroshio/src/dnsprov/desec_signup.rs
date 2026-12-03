//! 在設定頁直接註冊 deSEC（3.6.0 P7，規格 12 第 7A 節）
//!
//! 流程：驗證碼（`POST /captcha/`）→ 名稱先檢查（格式、用自己的解析查 NS）→ 註冊（`POST /auth/`，
//! 黑潮產生 32 字元的隨機密碼）→ 等使用者點驗證信裡的連結（`POST /auth/login/`：前 15 分鐘每 1 分鐘、
//! 之後每 10 分鐘，13 小時放棄）→ 登入成功就建 token（`POST /auth/tokens/`，名稱 `kuroshio`）→
//! 登出（`POST /auth/logout/`）→ 丟掉密碼。
//!
//! - 狀態在 `state/desec-signup.json`（0600）：等待中有密碼，完成後只有 token；放棄或取消就刪檔。
//!   重新載入、重新啟動照樣接著等。這個檔不進備份、不進分享檔（`backup.rs` 只收固定的檔案）
//! - 同時只有一個註冊；驗證碼 10 秒最多一張、「馬上檢查」30 秒最多一次；被限制請求頻率（429）照 `Retry-After`
//! - 密碼、登入用的 token、拿到的 token 都不進日誌、錯誤訊息、`GET` 的回應（只有 `apply` 回 token）
//! - 還沒套用前，DDNS 與 ACME 用這個檔裡的 token（[`fallback_token`]）；設定裡的 token 跟它一樣之後刪檔

use super::desec;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// deSEC 免費子網域的上層網域
pub const SUFFIX: &str = "dedyn.io";
/// 狀態檔（狀態目錄裡）
pub const FILE: &str = "desec-signup.json";
/// 註冊後的前 15 分鐘每 1 分鐘試一次登入
pub const FAST_FOR_MS: u64 = 15 * 60_000;
pub const FAST_EVERY_MS: u64 = 60_000;
/// 之後每 10 分鐘
pub const SLOW_EVERY_MS: u64 = 10 * 60_000;
/// 第 13 小時還登入不了就放棄（信裡的連結 12 小時內有效）
pub const GIVE_UP_MS: u64 = 13 * 3_600_000;
/// 「我已經點了驗證連結」30 秒內最多一次
pub const CHECK_GAP: Duration = Duration::from_secs(30);
/// 驗證碼 10 秒內最多一張
pub const CAPTCHA_GAP: Duration = Duration::from_secs(10);
/// 驗證碼圖片（base64）最大多少
pub const CAPTCHA_MAX: usize = 200 * 1024;
/// 建立的 token 叫什麼
pub const TOKEN_NAME: &str = "kuroshio";
/// 黑潮產生的密碼長度
pub const PASSWORD_LEN: usize = 32;
/// 自動檢查之間至少隔多久（狀態檔寫不進去時也不會變成一直登入）
const AUTO_GAP: Duration = Duration::from_secs(55);
/// 沒有等待中的註冊時，背景工作多久醒來看一次（送出註冊時會馬上叫醒）
const IDLE: Duration = Duration::from_secs(3600);
/// 用自己的解析查 NS 最多等多久
const NS_TIMEOUT: Duration = Duration::from_secs(5);

/// 放棄時寫給使用者的可能原因（規格 7A.1 第 6 點）
pub const GIVE_UP_REASONS: [&str; 3] = [
    "沒有點驗證信裡的連結（連結 12 小時內有效，已經過期）",
    "這個 email 已經註冊過 deSEC：請用原本的帳號登入 desec.io 建立 token，再貼到設定裡",
    "名稱已經被用走：deSEC 會刪掉這次的帳號，請換一個名稱重新註冊",
];

// ---------------- 檢查 ----------------

/// 名稱格式：只能小寫英文、數字、`-`，1～63 字元，不能以 `-` 開頭或結尾。
/// 大寫轉小寫、貼上完整的 `<名稱>.dedyn.io` 也接受；回傳整理過的名稱（不含 `.dedyn.io`）
pub fn check_name(raw: &str) -> Result<String, String> {
    let n = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let n = n.strip_suffix(&format!(".{SUFFIX}")).unwrap_or(&n).to_string();
    if n.is_empty() {
        return Err("請填想要的名稱".into());
    }
    if n.len() > 63 {
        return Err("名稱最多 63 個字元".into());
    }
    if !n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err("名稱只能用小寫英文、數字與「-」".into());
    }
    if n.starts_with('-') || n.ends_with('-') {
        return Err("名稱不能以「-」開頭或結尾".into());
    }
    Ok(n)
}

/// email 只做基本的檢查（deSEC 會再檢查一次）
pub fn check_email(raw: &str) -> Result<String, String> {
    let e = raw.trim();
    let ok = e.len() <= 254
        && e.chars()
            .all(|c| c.is_ascii_graphic() || (!c.is_ascii() && !c.is_control() && !c.is_whitespace()))
        && e.split('@').count() == 2
        && e.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'));
    if ok {
        Ok(e.to_string())
    } else {
        Err("email 格式不對".into())
    }
}

/// 驗證碼圖片：只能有 base64 的字元，不超過 200 KB
pub fn valid_image(s: &str) -> bool {
    !s.is_empty() && s.len() <= CAPTCHA_MAX && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

/// deSEC 給的 id（驗證碼、token）：只收英數與 `-`，最多 64 字元
fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// 下一次自動檢查（Unix 毫秒）：前 15 分鐘每 1 分鐘、之後每 10 分鐘，不超過放棄的時間點
pub fn next_check(started: u64, now: u64) -> u64 {
    let deadline = started.saturating_add(GIVE_UP_MS);
    let every = if now.saturating_sub(started) < FAST_FOR_MS {
        FAST_EVERY_MS
    } else {
        SLOW_EVERY_MS
    };
    now.saturating_add(every).min(deadline.max(now))
}

/// 32 字元的隨機密碼（作業系統亂數；英數）
fn password() -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let rng = rustls::crypto::ring::default_provider().secure_random;
    let mut out = String::with_capacity(PASSWORD_LEN);
    let mut buf = [0u8; 64];
    while out.len() < PASSWORD_LEN {
        if rng.fill(&mut buf).is_err() {
            // 不應該發生：退回管理介面的亂數（它自己有備用的做法）
            let h = crate::webui::random_hex(32);
            buf.iter_mut().zip(h.bytes().cycle()).for_each(|(b, x)| *b ^= x);
        }
        // 248 = 62 × 4：大於等於的丟掉，每個字元的機率一樣
        out.extend(buf.iter().filter(|b| **b < 248).map(|b| SET[(*b % 62) as usize] as char));
    }
    out.truncate(PASSWORD_LEN);
    out
}

// ---------------- 狀態 ----------------

/// 拒絕或失敗：HTTP 狀態碼與給使用者看的訊息（不含任何密鑰）
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: u16,
    pub msg: String,
    /// 幾秒後再試（429）
    pub retry_after: Option<u64>,
    /// 驗證碼已經用掉了，要換一張
    pub new_captcha: bool,
}

impl Refusal {
    fn new(code: u16, msg: impl Into<String>) -> Refusal {
        Refusal {
            code,
            msg: msg.into(),
            retry_after: None,
            new_captcha: false,
        }
    }
    fn wait(secs: u64, msg: impl Into<String>) -> Refusal {
        Refusal {
            retry_after: Some(secs.max(1)),
            ..Refusal::new(429, msg)
        }
    }
    fn captcha(mut self) -> Refusal {
        self.new_captcha = true;
        self
    }
    pub fn json(&self) -> Value {
        let mut v = json!({ "error": self.msg });
        if let Some(s) = self.retry_after {
            v["retryAfter"] = json!(s);
        }
        if self.new_captcha {
            v["newCaptcha"] = json!(true);
        }
        v
    }
}

/// 呼叫 deSEC 失敗（連不上、被限制）時的拒絕
fn refusal_of(e: &anyhow::Error, secrets: &[&str]) -> Refusal {
    if let Some(t) = e.chain().find_map(|c| c.downcast_ref::<super::Throttled>()) {
        return Refusal::wait(t.secs, format!("deSEC {t}"));
    }
    Refusal::new(502, scrub_all(format!("{e:#}"), secrets))
}

fn scrub_all(mut msg: String, secrets: &[&str]) -> String {
    for s in secrets {
        msg = super::scrub(msg, s);
    }
    msg
}

/// 一次檢查的結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// 還在等
    Pending,
    /// 拿到 token 了
    Done,
    /// 放棄了
    Failed,
}

/// 每個狀態目錄在記憶體裡的東西（行程層級：重新載入設定時留著，頻率限制才不會因為重新載入就歸零）
#[derive(Default)]
struct Mem {
    /// 註冊、檢查、取消、套用同時只做一個
    lock: Arc<tokio::sync::Mutex<()>>,
    /// 送出註冊時叫醒背景工作
    wake: Arc<tokio::sync::Notify>,
    last_captcha: Option<Instant>,
    last_manual: Option<Instant>,
    last_check: Option<Instant>,
    /// 上次放棄的原因（檔案已經刪掉；只留在記憶體，給設定頁顯示）
    failed: Option<Value>,
}

static MEM: Mutex<Option<HashMap<PathBuf, Mem>>> = Mutex::new(None);

fn mem<R>(dir: &Path, f: impl FnOnce(&mut Mem) -> R) -> R {
    let mut g = MEM.lock().unwrap();
    f(g.get_or_insert_with(HashMap::new).entry(dir.to_path_buf()).or_default())
}

fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// 讀狀態檔；格式不對的刪掉（記一行 WARN）
fn load(dir: &Path) -> Option<Value> {
    let p = path_in(dir);
    let b = std::fs::read(&p).ok()?;
    match serde_json::from_slice::<Value>(&b) {
        Ok(v) if matches!(v["state"].as_str(), Some("pending" | "done")) && v["domain"].is_string() => Some(v),
        _ => {
            warn!("{} 讀不懂，刪掉（deSEC 註冊要重新開始）", p.display());
            let _ = std::fs::remove_file(&p);
            None
        }
    }
}

fn save(dir: &Path, v: &Value) -> std::io::Result<()> {
    let text = serde_json::to_vec_pretty(v).unwrap_or_default();
    // write_atomic 在 Linux 用 0600 建檔；Windows 沿用狀態目錄的權限
    crate::persist::write_atomic(&path_in(dir), &text)
}

fn remove(dir: &Path) {
    let _ = std::fs::remove_file(path_in(dir));
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

/// 註冊用的 deSEC 網址：DDNS 選 deSEC 而且覆寫了 `ddns.api` 時用它（測試用），否則用正式網址
pub fn api_of(cfg: &Value) -> String {
    let g = |k: &str| {
        kuroshio_config::get(cfg, k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    match (g("ddns.provider").as_str(), g("ddns.api")) {
        ("desec", api) if !api.is_empty() => api,
        _ => desec::API.to_string(),
    }
}

/// 設定頁送來的註冊內容
#[derive(Debug, Clone, Default)]
pub struct Form {
    pub email: String,
    pub name: String,
    pub captcha_id: String,
    pub solution: String,
    pub agree: bool,
}

impl Form {
    /// 從參數取（網址參數或 JSON 內容；`agree` 只有 `true`／`1` 才算）
    pub fn from_params(q: &HashMap<String, String>) -> Form {
        let g = |k: &str| q.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
        Form {
            email: g("email"),
            name: g("name"),
            captcha_id: g("captchaId"),
            solution: g("solution"),
            agree: matches!(g("agree").as_str(), "true" | "1"),
        }
    }
}

/// 一個狀態目錄的 deSEC 註冊
pub struct Signup {
    dir: PathBuf,
    api: String,
}

impl Signup {
    pub fn new(dir: &Path, api: &str) -> Signup {
        Signup {
            dir: dir.to_path_buf(),
            api: api.trim_end_matches('/').to_string(),
        }
    }

    pub fn from_cfg(cfg: &Value) -> Signup {
        Signup::new(&crate::app::persist_dir(cfg), &api_of(cfg))
    }

    pub fn file(&self) -> PathBuf {
        path_in(&self.dir)
    }

    fn lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        mem(&self.dir, |m| m.lock.clone())
    }

    /// `GET /api/ddns/desec/signup`：不含密碼與 token
    pub fn status(&self) -> Value {
        let none = || {
            json!({ "state": "none", "domain": null, "email": null, "startedAt": null, "nextCheckAt": null,
                    "tries": 0, "error": null })
        };
        let Some(v) = load(&self.dir) else {
            return mem(&self.dir, |m| m.failed.clone()).unwrap_or_else(none);
        };
        let mut out = json!({
            "state": v["state"], "domain": v["domain"], "email": v["email"], "startedAt": v["startedAt"],
            "nextCheckAt": null, "tries": v["tries"].as_u64().unwrap_or(0), "error": null,
        });
        if v["state"] == "pending" {
            out["nextCheckAt"] = v["nextCheckAt"].clone();
            out["error"] = v["lastError"].clone();
            out["deadlineAt"] = json!(v["startedAt"].as_u64().unwrap_or(0).saturating_add(GIVE_UP_MS));
            // 「我已經點了驗證連結」下一次可以按的時間（Unix 毫秒；現在就可以 = 0）
            let left = mem(&self.dir, |m| m.last_manual.map(|t| CHECK_GAP.saturating_sub(t.elapsed())));
            out["checkAfterMs"] = json!(left.map(|d| d.as_millis() as u64).unwrap_or(0));
        } else {
            out["doneAt"] = v["doneAt"].clone();
        }
        out
    }

    /// `POST /api/ddns/desec/captcha`：跟 deSEC 拿一張驗證碼（10 秒內最多一次），回 `{ id, image }`
    pub async fn captcha(&self) -> Result<Value, Refusal> {
        let left = mem(&self.dir, |m| {
            let left = m
                .last_captcha
                .map(|t| CAPTCHA_GAP.saturating_sub(t.elapsed()))
                .filter(|d| !d.is_zero());
            if left.is_none() {
                m.last_captcha = Some(Instant::now());
            }
            left
        });
        if let Some(d) = left {
            return Err(Refusal::wait(d.as_secs() + 1, "驗證碼 10 秒內最多換一張，請稍後再試"));
        }
        let (_, j) = desec::call(&self.api, None, "POST", "/captcha/", Some(&json!({ "kind": "image" })), false)
            .await
            .map_err(|e| refusal_of(&e, &[]))?;
        let id = j["id"].as_str().unwrap_or("");
        let image = j["challenge"].as_str().unwrap_or("");
        if !valid_id(id) || !valid_image(image) {
            return Err(Refusal::new(502, "deSEC 回的驗證碼格式不對（不是 base64 的圖片，或超過 200 KB）"));
        }
        Ok(json!({ "id": id, "image": image }))
    }

    /// `POST /api/ddns/desec/signup`：送出註冊。`taken` = 用自己的解析查到這個名稱已經有 NS（None = 查不到結果）
    pub async fn start(&self, f: &Form, taken: Option<bool>, now: u64) -> Result<Value, Refusal> {
        if !f.agree {
            return Err(Refusal::new(400, "要先勾選「我同意 deSEC 的使用條款」"));
        }
        let email = check_email(&f.email).map_err(|e| Refusal::new(400, e))?;
        let name = check_name(&f.name).map_err(|e| Refusal::new(400, e))?;
        let domain = format!("{name}.{SUFFIX}");
        if !valid_id(&f.captcha_id) {
            return Err(Refusal::new(400, "沒有驗證碼：請先拿一張驗證碼").captcha());
        }
        if f.solution.is_empty() || f.solution.len() > 64 || f.solution.chars().any(char::is_control) {
            return Err(Refusal::new(400, "請輸入圖片裡的驗證碼"));
        }
        if !crate::clock::synced() {
            return Err(Refusal::new(503, "系統時間還沒對時，等對時之後再註冊"));
        }
        let lock = self.lock();
        let _g = lock.lock().await;
        if let Some(v) = load(&self.dir) {
            return Err(Refusal::new(
                409,
                format!(
                    "已經有一個 deSEC 註冊（{}）{}：要重新註冊請先取消",
                    s(&v, "domain"),
                    if v["state"] == "done" { "已經完成" } else { "在等驗證信" }
                ),
            ));
        }
        if taken == Some(true) {
            return Err(Refusal::new(400, format!("{domain} 已經有人用了，請換一個名稱")));
        }
        let pw = password();
        // 先寫好狀態檔再送出：送出之後才寫失敗的話，deSEC 那邊有帳號、這邊卻沒有密碼
        let pending = json!({
            "state": "pending", "email": email, "domain": domain, "password": pw, "api": self.api,
            "startedAt": now, "nextCheckAt": next_check(now, now), "tries": 0,
        });
        if let Err(e) = save(&self.dir, &pending) {
            return Err(Refusal::new(500, format!("寫入 {} 失敗：{e}", self.file().display())));
        }
        let body = json!({
            "email": email, "password": pw,
            "captcha": { "id": f.captcha_id, "solution": f.solution },
            "domain": domain, "outreach_preference": false,
        });
        let r = desec::call_raw(&self.api, None, "POST", "/auth/", Some(&body)).await;
        let fail = |r: Refusal| {
            remove(&self.dir);
            Err(r)
        };
        match r {
            Ok((200..=299, _)) => {
                mem(&self.dir, |m| {
                    m.failed = None;
                    m.last_manual = None;
                    m.wake.notify_one();
                });
                info!("deSEC 註冊已送出：{domain}，等使用者點驗證信裡的連結（最多等 13 小時）");
                Ok(self.status())
            }
            Ok((400, j)) => fail(Refusal::new(400, signup_error(&j, taken, &[&pw])).captcha()),
            Ok((code, j)) => fail(
                Refusal::new(
                    502,
                    scrub_all(format!("deSEC 註冊失敗（HTTP {code}）：{}", desec::detail(code, &j)), &[&pw]),
                )
                .captcha(),
            ),
            Err(e) => fail(refusal_of(&e, &[&pw]).captcha()),
        }
    }

    /// 背景工作的一次檢查（時間到了才會呼叫）
    pub async fn check(&self, now: u64) -> Result<Outcome, Refusal> {
        self.check_inner(now, false).await
    }

    /// `POST /api/ddns/desec/signup/check`：馬上檢查一次（30 秒內最多一次）
    pub async fn check_now(&self, now: u64) -> Result<Outcome, Refusal> {
        self.check_inner(now, true).await
    }

    async fn check_inner(&self, now: u64, manual: bool) -> Result<Outcome, Refusal> {
        let lock = self.lock();
        let _g = lock.lock().await;
        let Some(mut p) = load(&self.dir).filter(|v| v["state"] == "pending") else {
            return Err(Refusal::new(409, "沒有等待中的 deSEC 註冊"));
        };
        if manual {
            let left = mem(&self.dir, |m| {
                let left = m
                    .last_manual
                    .map(|t| CHECK_GAP.saturating_sub(t.elapsed()))
                    .filter(|d| !d.is_zero());
                if left.is_none() {
                    m.last_manual = Some(Instant::now());
                }
                left
            });
            if let Some(d) = left {
                return Err(Refusal::wait(d.as_secs() + 1, "30 秒內最多檢查一次，請稍後再按"));
            }
        }
        mem(&self.dir, |m| m.last_check = Some(Instant::now()));
        let (email, pw) = (s(&p, "email"), s(&p, "password"));
        let api = Some(s(&p, "api")).filter(|a| !a.is_empty()).unwrap_or_else(|| self.api.clone());
        let started = p["startedAt"].as_u64().unwrap_or(now);
        let login = desec::call_raw(&api, None, "POST", "/auth/login/", Some(&json!({ "email": email, "password": pw }))).await;
        let mut throttled_until = None;
        let mut counted = false;
        let note: Option<String> = match login {
            Ok((200..=299, j)) => match j["token"].as_str().filter(|t| !t.is_empty()) {
                Some(lt) => {
                    p["tries"] = json!(p["tries"].as_u64().unwrap_or(0) + 1);
                    counted = true;
                    match self.finish(&api, lt, &pw, &p, now).await {
                        Ok(()) => return Ok(Outcome::Done),
                        Err(e) => Some(e),
                    }
                }
                None => Some("deSEC 登入的回應沒有 token".into()),
            },
            // 還沒點驗證連結（或 email 已經註冊過、密碼不是這個）：登入不了
            Ok((400 | 401 | 403, _)) => Some("還沒完成信箱驗證（還沒點信裡的連結，或連結還沒生效）".into()),
            Ok((code, j)) => Some(scrub_all(
                format!("deSEC 登入失敗（HTTP {code}）：{}", desec::detail(code, &j)),
                &[&pw],
            )),
            Err(e) => {
                if let Some(t) = e.chain().find_map(|c| c.downcast_ref::<super::Throttled>()) {
                    throttled_until = Some(now.saturating_add(t.secs * 1000));
                }
                Some(scrub_all(format!("{e:#}"), &[&pw]))
            }
        };
        // 被限制請求頻率的不算一次（限制期間根本沒有連線）
        if !counted && throttled_until.is_none() {
            p["tries"] = json!(p["tries"].as_u64().unwrap_or(0) + 1);
        }
        if now >= started.saturating_add(GIVE_UP_MS) {
            self.give_up(&p, now);
            return Ok(Outcome::Failed);
        }
        let mut next = next_check(started, now);
        if let Some(t) = throttled_until {
            next = next.max(t);
        }
        p["nextCheckAt"] = json!(next);
        p["lastError"] = json!(note);
        p["lastCheckAt"] = json!(now);
        if let Err(e) = save(&self.dir, &p) {
            warn!("deSEC 註冊：寫入 {} 失敗：{e}", self.file().display());
        }
        Ok(Outcome::Pending)
    }

    /// 登入成功：建 token → 登出 → 寫完成的狀態（沒有密碼）。回傳的錯誤不含密鑰
    async fn finish(&self, api: &str, login: &str, pw: &str, p: &Value, now: u64) -> Result<(), String> {
        let secrets = [login, pw];
        let made = desec::call_raw(api, Some(login), "POST", "/auth/tokens/", Some(&json!({ "name": TOKEN_NAME }))).await;
        let made = match made {
            Ok((200..=299, j)) => match (j["token"].as_str(), j["id"].as_str()) {
                (Some(t), id) if !t.is_empty() && t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()) => {
                    Ok((t.to_string(), id.unwrap_or("").to_string()))
                }
                _ => Err("deSEC 建立 token 的回應沒有 token".to_string()),
            },
            Ok((code, j)) => Err(scrub_all(
                format!("deSEC 建立 token 失敗（HTTP {code}）：{}", desec::detail(code, &j)),
                &secrets,
            )),
            Err(e) => Err(scrub_all(format!("deSEC 建立 token 失敗：{e:#}"), &secrets)),
        };
        // 登入用的 token 不管成功與否都丟掉（deSEC 的登入 token 本來 1 小時沒用也會失效）
        match desec::call_raw(api, Some(login), "POST", "/auth/logout/", None).await {
            Ok((200..=299, _)) => {}
            Ok((code, _)) => warn!("deSEC 註冊：登出失敗（HTTP {code}），登入用的 token 1 小時沒用就會失效"),
            Err(e) => warn!(
                "deSEC 註冊：登出失敗（{}），登入用的 token 1 小時沒用就會失效",
                scrub_all(format!("{e:#}"), &secrets)
            ),
        }
        let (token, id) = made?;
        let domain = s(p, "domain");
        let done = json!({
            "state": "done", "email": p["email"], "domain": domain, "token": token, "tokenId": id,
            "startedAt": p["startedAt"], "doneAt": now, "tries": p["tries"],
        });
        // 密碼在這裡丟掉：完成的狀態檔沒有密碼
        save(&self.dir, &done).map_err(|e| format!("寫入 {} 失敗：{e}", self.file().display()))?;
        mem(&self.dir, |m| m.failed = None);
        info!("deSEC 註冊完成：{domain}，已經拿到 token（名稱 {TOKEN_NAME}），到設定頁按「套用」");
        Ok(())
    }

    fn give_up(&self, p: &Value, now: u64) {
        let domain = s(p, "domain");
        let error = format!(
            "13 小時內一直登入不了 deSEC，已經放棄這次註冊。可能的原因：{}",
            GIVE_UP_REASONS
                .iter()
                .enumerate()
                .map(|(i, r)| format!("{}. {r}", i + 1))
                .collect::<Vec<_>>()
                .join("；")
        );
        remove(&self.dir);
        let failed = json!({
            "state": "failed", "domain": domain, "email": p["email"], "startedAt": p["startedAt"],
            "nextCheckAt": null, "tries": p["tries"], "error": error, "reasons": GIVE_UP_REASONS, "failedAt": now,
        });
        mem(&self.dir, |m| m.failed = Some(failed));
        warn!("deSEC 註冊放棄：{domain} 13 小時內沒有完成信箱驗證（設定頁有可能的原因）");
    }

    /// `POST /api/ddns/desec/signup/apply`：完成時回 `{ domain, token }`（唯一會回 token 的地方）
    pub async fn apply(&self) -> Result<Value, Refusal> {
        let lock = self.lock();
        let _g = lock.lock().await;
        match load(&self.dir) {
            Some(v) if v["state"] == "done" => Ok(json!({ "domain": v["domain"], "token": v["token"] })),
            Some(_) => Err(Refusal::new(409, "deSEC 註冊還沒完成（還在等驗證信）")),
            None => Err(Refusal::new(409, "沒有完成的 deSEC 註冊")),
        }
    }

    /// `POST /api/ddns/desec/signup/cancel`：取消（刪掉等待中或完成的狀態、清掉放棄的原因）
    pub async fn cancel(&self) -> Value {
        let lock = self.lock();
        let _g = lock.lock().await;
        if let Some(v) = load(&self.dir) {
            info!("deSEC 註冊取消：{}", s(&v, "domain"));
        }
        remove(&self.dir);
        mem(&self.dir, |m| {
            m.failed = None;
            m.last_manual = None;
        });
        self.status()
    }

    /// 背景工作：等待中就照時間檢查；沒有就睡著，送出註冊時被叫醒。
    /// 拿到 token、而且目前的設定正等著用它（[`waiting_for_token`]）時重新載入一次
    pub fn spawn(self, cfg: Arc<Value>, reload: Arc<tokio::sync::Notify>) {
        forget_if_applied(&cfg);
        let wake = mem(&self.dir, |m| m.wake.clone());
        tokio::spawn(async move {
            loop {
                // 登入是 TLS、時間也用牆上時間：對時之後才做
                crate::clock::wait_synced().await;
                let now = kuroshio_net::fetch::now_ms();
                let since = mem(&self.dir, |m| m.last_check.map(|t| t.elapsed()));
                let wait = match load(&self.dir).filter(|v| v["state"] == "pending") {
                    Some(p) => {
                        let due = Duration::from_millis(p["nextCheckAt"].as_u64().unwrap_or(0).saturating_sub(now));
                        // 至少隔 AUTO_GAP（狀態檔寫不進去時 nextCheckAt 不會前進）
                        due.max(since.map(|s| AUTO_GAP.saturating_sub(s)).unwrap_or_default())
                    }
                    None => IDLE,
                };
                if !wait.is_zero() {
                    tokio::select! {
                        _ = tokio::time::sleep(wait.min(SLOW_EVERY_MS_DUR)) => {}
                        _ = wake.notified() => {}
                    }
                    continue;
                }
                if let Ok(Outcome::Done) = self.check(kuroshio_net::fetch::now_ms()).await {
                    if waiting_for_token(&cfg) {
                        info!("設定已經選 deSEC、token 空白：重新載入，讓 DDNS 與憑證用註冊拿到的 token");
                        reload.notify_one();
                    }
                }
            }
        });
    }
}

const SLOW_EVERY_MS_DUR: Duration = Duration::from_millis(SLOW_EVERY_MS);

/// deSEC 對名稱的這個欄位錯誤：名稱跟既有的網域衝突，或被政策擋下。
/// 2026-09-21 起 deSEC 暫停新的 dedyn.io 註冊，任何名稱都回這一句
const NAME_POLICY: &str = "conflicts with an existing domain, or is disallowed by policy";

/// 名稱格式正確、自己的解析也查不到 NS（`taken == Some(false)`）卻被 deSEC 用 [`NAME_POLICY`] 拒絕時給的白話說明。
/// 只在真的收到這個錯誤時才這樣寫：deSEC 恢復註冊之後自然不會出現
pub const PAUSED_HINT: &str = "deSEC 目前暫停新的 dedyn.io 註冊（因為大量濫用註冊，恢復時間未定）。請改用 DuckDNS 或 Dynu（都免費），或已經有 deSEC 帳號、自己的網域放在 deSEC 的，到 desec.io 建 token 貼上。";

/// 註冊被拒（400）時給使用者的訊息。`taken`：送出前用自己的解析查 `<名稱>.dedyn.io` 的 NS 的結果
fn signup_error(j: &Value, taken: Option<bool>, secrets: &[&str]) -> String {
    if j["code"] == "registration_denied" {
        return "deSEC 拒絕這次註冊（防濫用），請稍後再試或到 desec.io 註冊".into();
    }
    if j.get("captcha").is_some() {
        return "驗證碼不對或已經過期，請換一張驗證碼重新輸入".into();
    }
    if j.get("domain").is_some() {
        let why = desec::detail(400, &j["domain"]);
        // 名稱沒人用（NS 查不到）還說衝突：是 deSEC 暫停註冊，不是名稱的問題；查到 NS 的在送出前就擋下了
        if taken == Some(false) && why.to_ascii_lowercase().contains(NAME_POLICY) {
            return scrub_all(format!("{PAUSED_HINT}（deSEC 原文：{why}）"), secrets);
        }
        return scrub_all(format!("deSEC 不接受這個名稱：{why}"), secrets);
    }
    if j.get("email").is_some() {
        return scrub_all(format!("deSEC 不接受這個 email：{}", desec::detail(400, &j["email"])), secrets);
    }
    scrub_all(format!("deSEC 拒絕這次註冊：{}", desec::detail(400, j)), secrets)
}

/// 用黑潮自己的解析查 `<名稱>.dedyn.io` 的 NS：有答案 = 已經被用走；不存在 = 沒有；查不到結果 = None。
/// 只是提早提示（deSEC 在驗證時才真正建立網域）
pub async fn name_taken(resolver: &Arc<crate::resolver::Resolver>, fqdn: &str) -> Option<bool> {
    use kuroshio_proto::message::Message;
    let q = kuroshio_proto::build_query(0, fqdn, 2);
    let ctx = crate::resolver::Ctx {
        proto: "internal",
        client: std::net::IpAddr::from([127, 0, 0, 1]),
    };
    let r = tokio::time::timeout(NS_TIMEOUT, resolver.handle(&q, &ctx)).await.ok()??;
    let m = Message::parse(&r).ok()?;
    match m.rcode {
        0 => Some(m.answers.iter().any(|a| a.rtype == 2)),
        3 => Some(false),
        _ => None,
    }
}

// ---------------- token 的退路 ----------------

/// 設定裡跟 deSEC 名稱有關的地方：`ddns.records`、`acme.domains`、綁定網域
fn config_names(cfg: &Value) -> Vec<String> {
    let list = |k: &str| -> Vec<String> {
        kuroshio_config::get(cfg, k)
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default()
    };
    let mut v = list("ddns.records");
    v.extend(list("acme.domains"));
    v.push(kuroshio_config::bound_domain(cfg));
    v.into_iter()
        .map(|n| n.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect()
}

/// 設定裡有沒有這個名稱（本身或底下的名稱）
pub fn names_match(cfg: &Value, domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    !d.is_empty() && config_names(cfg).iter().any(|n| *n == d || n.ends_with(&format!(".{d}")))
}

/// 完成的註冊拿到的（domain, token）
fn done_token(dir: &Path) -> Option<(String, String)> {
    let v = load(dir).filter(|v| v["state"] == "done")?;
    let t = s(&v, "token");
    (!t.is_empty()).then(|| (s(&v, "domain"), t))
}

/// deSEC 的 token 經過這裡（[`desec::token`]）：設定有填就用設定的（跟註冊拿到的一樣時刪掉狀態檔）；
/// 沒填、而且名稱對得上時，用註冊拿到、還沒套用的 token
pub fn fallback_token(cfg: &Value, configured: &str) -> String {
    let dir = crate::app::persist_dir(cfg);
    if !configured.is_empty() {
        forget_if_same(&dir, configured);
        return configured.to_string();
    }
    match done_token(&dir) {
        Some((domain, token)) if names_match(cfg, &domain) => token,
        _ => String::new(),
    }
}

fn forget_if_same(dir: &Path, configured: &str) {
    if let Some((domain, token)) = done_token(dir) {
        if token == configured {
            remove(dir);
            info!("deSEC 註冊拿到的 token（{domain}）已經填進設定，刪掉 {FILE}");
        }
    }
}

/// 設定（DDNS 或 ACME 的 token）已經是註冊拿到的 token：刪掉狀態檔
pub fn forget_if_applied(cfg: &Value) {
    let dir = crate::app::persist_dir(cfg);
    for k in ["ddns.apiToken", "acme.apiToken"] {
        if let Some(t) = kuroshio_config::get(cfg, k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            forget_if_same(&dir, t);
        }
    }
}

/// 目前的設定正在等註冊的 token：DDNS 或 ACME 選了 deSEC、token 空白、名稱對得上
pub fn waiting_for_token(cfg: &Value) -> bool {
    let g = |k: &str| {
        kuroshio_config::get(cfg, k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let on = |k: &str| kuroshio_config::get(cfg, k).and_then(Value::as_bool).unwrap_or(false);
    let ddns_p = Some(g("ddns.provider"))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "cloudflare".into());
    let acme_p = Some(g("acme.provider")).filter(|p| !p.is_empty()).unwrap_or_else(|| ddns_p.clone());
    let ddns = on("ddns.enabled") && ddns_p == "desec" && g("ddns.apiToken").is_empty();
    let acme =
        on("acme.enabled") && acme_p == "desec" && g("acme.apiToken").is_empty() && (acme_p != ddns_p || g("ddns.apiToken").is_empty());
    (ddns || acme) && done_token(&crate::app::persist_dir(cfg)).is_some_and(|(d, _)| names_match(cfg, &d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(check_name("example").unwrap(), "example");
        assert_eq!(check_name(" Example-1 ").unwrap(), "example-1", "大寫轉小寫");
        assert_eq!(check_name("example.dedyn.io").unwrap(), "example", "貼上完整名稱");
        assert_eq!(check_name("a").unwrap(), "a");
        assert_eq!(check_name(&"a".repeat(63)).unwrap().len(), 63);
        for bad in [
            "",
            "-example",
            "example-",
            "ex_ample",
            "ex.ample",
            "例子",
            "ex ample",
            &"a".repeat(64),
        ] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn emails() {
        assert!(check_email("user@example.com").is_ok());
        for bad in [
            "",
            "user",
            "@example.com",
            "user@",
            "user@example",
            "a@b@example.com",
            "us er@example.com",
            "user@exa\nmple.com",
        ] {
            assert!(check_email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejected_reason_shown() {
        // deSEC 的欄位錯誤是字串陣列：原因要顯示出來，不能只剩「HTTP 400」
        let why = "This domain name is unavailable.";
        assert_eq!(
            signup_error(&json!({ "domain": [why] }), Some(false), &[]),
            format!("deSEC 不接受這個名稱：{why}")
        );
        assert_eq!(
            signup_error(&json!({ "email": ["Enter a valid email address."] }), None, &[]),
            "deSEC 不接受這個 email：Enter a valid email address."
        );
        assert_eq!(desec::detail(400, &json!(["a", "b"])), "a; b");
        assert_eq!(desec::detail(400, &json!([])), "HTTP 400");
        // 原因裡出現密碼要遮掉
        let e = signup_error(&json!({ "domain": ["bad pw-123456"] }), None, &["pw-123456"]);
        assert!(!e.contains("pw-123456"), "{e}");
    }

    /// 2026-09-21 起 deSEC 暫停新的 dedyn.io 註冊：名稱沒人用（自己查 NS 不存在）卻回「衝突或被政策擋下」→ 寫成白話，附原文；
    /// 查 NS 沒有結果（None）、或是別的名稱錯誤時照舊寫 deSEC 的原文
    #[test]
    fn paused_registration_explained() {
        let why = "This domain name conflicts with an existing domain, or is disallowed by policy.";
        let e = signup_error(&json!({ "domain": [why] }), Some(false), &[]);
        assert!(e.starts_with(PAUSED_HINT), "{e}");
        assert!(e.contains("請改用 DuckDNS 或 Dynu"), "暫停時建議改用的兩家免費業者：{e}");
        assert!(e.contains("DuckDNS"), "{e}");
        assert!(e.ends_with(&format!("（deSEC 原文：{why}）")), "{e}");
        assert_eq!(
            signup_error(&json!({ "domain": [why] }), None, &[]),
            format!("deSEC 不接受這個名稱：{why}"),
            "不確定名稱有沒有人用：不猜"
        );
        assert_eq!(
            signup_error(&json!({ "domain": [why] }), Some(true), &[]),
            format!("deSEC 不接受這個名稱：{why}")
        );
        assert_eq!(
            signup_error(&json!({ "domain": ["Invalid value."] }), Some(false), &[]),
            "deSEC 不接受這個名稱：Invalid value."
        );
    }

    #[test]
    fn images() {
        assert!(valid_image("iVBORw0KGgo+/="));
        assert!(!valid_image(""));
        assert!(!valid_image("iVBOR\"><script>"));
        assert!(!valid_image("data:image/png;base64,iVBOR"));
        assert!(valid_image(&"A".repeat(CAPTCHA_MAX)));
        assert!(!valid_image(&"A".repeat(CAPTCHA_MAX + 1)));
        assert!(valid_id("8f1f3c3e-0000-4000-8000-000000000000"));
        assert!(!valid_id("../x"));
    }

    /// 前 15 分鐘每 1 分鐘、之後每 10 分鐘；13 小時的時間點一定試一次；總共約 90 次
    #[test]
    fn schedule() {
        let t0 = 1_800_000_000_000u64;
        assert_eq!(next_check(t0, t0), t0 + 60_000);
        assert_eq!(next_check(t0, t0 + 14 * 60_000), t0 + 15 * 60_000);
        assert_eq!(next_check(t0, t0 + 15 * 60_000), t0 + 25 * 60_000);
        assert_eq!(next_check(t0, t0 + GIVE_UP_MS - 60_000), t0 + GIVE_UP_MS, "不超過放棄的時間點");
        assert_eq!(next_check(t0, t0 + GIVE_UP_MS + 5), t0 + GIVE_UP_MS + 5);
        // 時鐘被調回去（比開始的時間還早）：照「剛開始」算
        assert_eq!(next_check(t0, t0 - 1000), t0 - 1000 + 60_000);
        let (mut now, mut n) = (t0, 0);
        loop {
            now = next_check(t0, now);
            n += 1;
            if now >= t0 + GIVE_UP_MS {
                break;
            }
        }
        assert!((85..=95).contains(&n), "{n}");
    }

    #[test]
    fn passwords() {
        let a = password();
        let b = password();
        assert_eq!(a.len(), PASSWORD_LEN);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, b);
    }

    #[test]
    fn fallback_needs_matching_name() {
        let d = std::env::temp_dir().join(format!("kuroshio-desec-fb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg = |records: Value, token: &str| {
            json!({ "system": { "persistDir": d.to_string_lossy() },
                    "ddns": { "enabled": true, "provider": "desec", "apiToken": token, "records": records } })
        };
        save(
            &d,
            &json!({ "state": "done", "domain": "example.dedyn.io", "token": "tok-123456", "tokenId": "x" }),
        )
        .unwrap();
        assert_eq!(fallback_token(&cfg(json!(["example.dedyn.io"]), ""), ""), "tok-123456");
        assert_eq!(
            fallback_token(&cfg(json!(["home.example.dedyn.io"]), ""), ""),
            "tok-123456",
            "底下的名稱"
        );
        assert_eq!(fallback_token(&cfg(json!(["other.dedyn.io"]), ""), ""), "", "名稱對不上");
        assert_eq!(fallback_token(&cfg(json!(["notexample.dedyn.io"]), ""), ""), "");
        assert!(waiting_for_token(&cfg(json!(["example.dedyn.io"]), "")));
        assert!(!waiting_for_token(&cfg(json!(["example.dedyn.io"]), "other")));
        // 設定填了別的 token：照設定，檔案留著
        assert_eq!(fallback_token(&cfg(json!(["example.dedyn.io"]), "other"), "other"), "other");
        assert!(path_in(&d).exists());
        // 填了一樣的：刪檔
        assert_eq!(
            fallback_token(&cfg(json!(["example.dedyn.io"]), "tok-123456"), "tok-123456"),
            "tok-123456"
        );
        assert!(!path_in(&d).exists());
        // 等待中（沒有 token）不算
        save(&d, &json!({ "state": "pending", "domain": "example.dedyn.io", "password": "p" })).unwrap();
        assert_eq!(fallback_token(&cfg(json!(["example.dedyn.io"]), ""), ""), "");
        // 壞掉的檔案刪掉
        std::fs::write(path_in(&d), b"{not json").unwrap();
        assert!(load(&d).is_none());
        assert!(!path_in(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
