//! 除錯網址（3.6.8）：手機平常存一個帶金鑰的網址（`https://<網域>:<DoH 對外埠號>/debug/<金鑰>/`），
//! 出問題時直接開，查查詢紀錄、過濾檢查、CDN 說明、狀態，按「出問題了」標記，一鍵複製給 AI。
//!
//! - 由 DoH 監聽提供（同一張憑證、不另外開埠）；只能進除錯頁與白名單裡的 API，不能改設定、拿不到 admin token。
//! - 金鑰 128 位元亂數，只在建立時顯示一次；存檔只存 SHA-256（`<狀態目錄>/debug-keys.json`），比對用常數時間。
//! - 每組有名稱、期限（無期限或到某個時間）、權限（唯讀，或可以做一鍵動作：標記、清快取、不換、暫時放行）。
//!   最多 [`MAX_KEYS`] 組；到期的自動失效；後台可以作廢。
//! - 猜錯限速：每個來源（IPv6 以 /64 算一個）每分鐘 [`FAIL_PER_MIN`] 次，超過一律 429（猜對也不給）。
//! - 回應一律 `no-store`、`no-referrer`、`noindex`、只准自己（CSP），金鑰不寫進任何日誌。

use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 網址前綴
pub const PREFIX: &str = "/debug/";
/// 最多幾組
pub const MAX_KEYS: usize = 10;
/// 每個來源每分鐘最多猜錯幾次
pub const FAIL_PER_MIN: u32 = 10;
/// 名稱最多幾個字元
const NAME_MAX: usize = 40;
/// 存檔名稱（在狀態目錄）
pub const FILE: &str = "debug-keys.json";

/// 唯讀就能用的 API（`/debug/<金鑰>/api/...` → 管理 API 的 `/api/...`）
const READ_APIS: &[&str] = &[
    "/api/status",
    "/api/querylog",
    "/api/querylog/marks",
    "/api/querylog/mark",
    "/api/filter/check",
    "/api/filter/allow-temp",
    "/api/cdn/explain",
    "/api/upstreams",
];

/// 要「可以操作」權限的 API（一律 POST）
const ACT_APIS: &[&str] = &[
    "/api/querylog/enable",
    "/api/querylog/mark/add",
    "/api/querylog/mark/update",
    "/api/querylog/mark/delete",
    "/api/cache/flush",
    "/api/cdn/policy",
    "/api/filter/allow-temp",
];

/// 標記類動作只要唯讀權限也可以做（「出問題了」本來就是給唯讀網址按的；不改任何解析行為）
const MARK_APIS: &[&str] = &["/api/querylog/mark/add", "/api/querylog/mark/update", "/api/querylog/mark/delete"];

#[derive(Clone)]
struct Key {
    id: String,
    name: String,
    /// 金鑰的 SHA-256（十六進位）
    hash: String,
    created: u64,
    /// 毫秒；0 = 無期限
    expires: u64,
    /// 可以做一鍵動作
    act: bool,
}

impl Key {
    fn from_json(v: &Value) -> Option<Key> {
        Some(Key {
            id: v["id"].as_str()?.to_string(),
            name: v["name"].as_str().unwrap_or("").to_string(),
            hash: v["hash"].as_str()?.to_string(),
            created: v["created"].as_u64().unwrap_or(0),
            expires: v["expires"].as_u64().unwrap_or(0),
            act: v["act"].as_bool().unwrap_or(false),
        })
    }
    fn to_json(&self) -> Value {
        json!({ "id": self.id, "name": self.name, "hash": self.hash, "created": self.created, "expires": self.expires, "act": self.act })
    }
    fn expired(&self, now_ms: u64) -> bool {
        self.expires != 0 && now_ms >= self.expires
    }
}

/// 最後使用（只在記憶體，重新啟動就沒了；不為了這個寫 Flash）：id → (毫秒, 來源 IP)
fn last_used() -> &'static Mutex<HashMap<String, (u64, String)>> {
    static M: OnceLock<Mutex<HashMap<String, (u64, String)>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// 猜錯的次數：來源 → (次數, 這一分鐘從什麼時候開始)
fn fails() -> &'static Mutex<HashMap<IpAddr, (u32, Instant)>> {
    static M: OnceLock<Mutex<HashMap<IpAddr, (u32, Instant)>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// 存檔的寫入鎖（新增、作廢不要同時寫）
fn write_lock() -> &'static Mutex<()> {
    static M: OnceLock<Mutex<()>> = OnceLock::new();
    M.get_or_init(Default::default)
}

fn now_ms() -> u64 {
    crate::persist::now_secs() * 1000
}

fn sha256_hex(s: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn load(path: &Path) -> Vec<Key> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["keys"].as_array().map(|a| a.iter().filter_map(Key::from_json).collect()))
        .unwrap_or_default()
}

fn save(path: &Path, keys: &[Key]) -> anyhow::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let body = serde_json::to_vec_pretty(&json!({ "version": 1, "keys": keys.iter().map(Key::to_json).collect::<Vec<_>>() }))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// 存檔位置
pub fn path(cfg: &Value) -> PathBuf {
    crate::app::persist_dir(cfg).join(FILE)
}

fn public_json(k: &Key, now: u64) -> Value {
    let lu = last_used().lock().unwrap().get(&k.id).cloned();
    json!({
        "id": k.id, "name": k.name, "created": k.created,
        "expires": if k.expires == 0 { Value::Null } else { json!(k.expires) },
        "expired": k.expired(now), "act": k.act,
        "lastUsed": lu.as_ref().map(|x| x.0), "lastIp": lu.map(|x| x.1),
    })
}

/// 列表（不含雜湊）
pub fn list(path: &Path) -> Value {
    let now = now_ms();
    let keys = load(path);
    json!({ "keys": keys.iter().map(|k| public_json(k, now)).collect::<Vec<_>>(), "max": MAX_KEYS })
}

/// 新增：`expires` 毫秒（0 = 無期限）；回傳只顯示這一次的金鑰
pub fn add(path: &Path, name: &str, expires: u64, act: bool) -> Result<(String, Value), String> {
    let _g = write_lock().lock().unwrap();
    let now = now_ms();
    if expires != 0 && expires <= now {
        return Err("期限已經過了".into());
    }
    let mut keys = load(path);
    keys.retain(|k| !k.expired(now));
    if keys.len() >= MAX_KEYS {
        return Err(format!("除錯網址最多 {MAX_KEYS} 組，請先作廢不要的"));
    }
    let key = crate::webui::random_hex(16);
    if key.len() != 32 {
        return Err("產生金鑰失敗（系統亂數不能用）".into());
    }
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(NAME_MAX).collect();
    let k = Key {
        id: crate::webui::random_hex(4),
        name: if name.is_empty() { "除錯網址".into() } else { name },
        hash: sha256_hex(&key),
        created: now,
        expires,
        act,
    };
    let v = public_json(&k, now);
    keys.push(k);
    save(path, &keys).map_err(|e| format!("存檔失敗：{e:#}"))?;
    tracing::info!(
        "新增除錯網址「{}」（{}）",
        v["name"].as_str().unwrap_or(""),
        if act { "可以操作" } else { "唯讀" }
    );
    Ok((key, v))
}

/// 作廢
pub fn revoke(path: &Path, id: &str) -> Result<(), String> {
    let _g = write_lock().lock().unwrap();
    let mut keys = load(path);
    let n = keys.len();
    keys.retain(|k| k.id != id);
    if keys.len() == n {
        return Err("找不到這組除錯網址".into());
    }
    save(path, &keys).map_err(|e| format!("存檔失敗：{e:#}"))?;
    last_used().lock().unwrap().remove(id);
    tracing::info!("作廢一組除錯網址");
    Ok(())
}

/// 猜錯的紀錄最多記幾個來源
const FAIL_SOURCES: usize = 4096;

/// 猜錯限速：這個來源這一分鐘還能不能試
fn allowed(ip: IpAddr) -> bool {
    let ip = crate::encrypted::source_key(ip);
    let mut m = fails().lock().unwrap();
    let now = Instant::now();
    match m.get_mut(&ip) {
        Some((n, t)) if now.duration_since(*t) < Duration::from_secs(60) => *n < FAIL_PER_MIN,
        Some(e) => {
            *e = (0, now);
            true
        }
        None => true,
    }
}

fn note_fail(ip: IpAddr) {
    let ip = crate::encrypted::source_key(ip);
    let mut m = fails().lock().unwrap();
    let now = Instant::now();
    if m.len() >= FAIL_SOURCES && !m.contains_key(&ip) {
        m.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(60));
        // 一分鐘內就有這麼多來源：不再多記（金鑰是 128 位元，猜不到；記憶體不能一直長）
        if m.len() >= FAIL_SOURCES {
            return;
        }
    }
    let e = m.entry(ip).or_insert((0, now));
    if now.duration_since(e.1) >= Duration::from_secs(60) {
        *e = (0, now);
    }
    e.0 += 1;
}

/// 驗證金鑰：回傳 (id, 可以操作)
fn verify(path: &Path, key: &str) -> Option<(String, bool)> {
    if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let h = sha256_hex(&key.to_ascii_lowercase());
    let now = now_ms();
    let mut hit = None;
    for k in load(path) {
        // 每一組都比，不提早結束
        if crate::webui::ct_eq(&k.hash, &h) && !k.expired(now) {
            hit = Some((k.id, k.act));
        }
    }
    hit
}

/// 回應：(狀態碼, content-type, 內容)
pub struct Reply {
    pub code: u16,
    pub ctype: &'static str,
    pub body: Vec<u8>,
    pub location: Option<String>,
}

impl Reply {
    fn json(code: u16, v: &Value) -> Reply {
        Reply {
            code,
            ctype: "application/json; charset=utf-8",
            body: serde_json::to_vec(v).unwrap_or_default(),
            location: None,
        }
    }
    fn err(code: u16, msg: &str) -> Reply {
        Reply::json(code, &json!({ "error": msg }))
    }
    /// 每個回應都加的安全標頭
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        let mut h = vec![
            ("content-type", self.ctype.to_string()),
            ("cache-control", "no-store".to_string()),
            ("referrer-policy", "no-referrer".to_string()),
            ("x-robots-tag", "noindex, nofollow".to_string()),
            ("x-content-type-options", "nosniff".to_string()),
            (
                "content-security-policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
                    .to_string(),
            ),
        ];
        if let Some(l) = &self.location {
            h.push(("location", l.clone()));
        }
        h
    }
}

/// `/debug/...` 的請求。`app` 是設定頁的狀態（還沒啟動、或已經結束時回 503）
pub async fn handle(app: Option<Arc<crate::app::AppState>>, method: &str, path: &str, query: &str, client: IpAddr) -> Reply {
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return Reply::err(404, "not found");
    };
    if !allowed(client) {
        return Reply::err(429, "嘗試太多次，請一分鐘後再試");
    }
    let Some(st) = app else {
        return Reply::err(503, "黑潮正在重新載入，請稍後再試");
    };
    let (key, sub) = rest.split_once('/').map_or((rest, None), |(k, s)| (k, Some(s)));
    let Some((id, act)) = verify(&path_of(&st), key) else {
        note_fail(client);
        return Reply::err(404, "not found");
    };
    last_used()
        .lock()
        .unwrap()
        .insert(id, (now_ms(), client.to_canonical().to_string()));
    match sub {
        // 沒有結尾的斜線：轉過去，頁面裡的相對路徑（api/…、ui-core.js）才會對
        None => Reply {
            code: 302,
            ctype: "text/plain; charset=utf-8",
            body: Vec::new(),
            location: Some(format!("{PREFIX}{key}/")),
        },
        Some("") => embedded(PAGE, "text/html; charset=utf-8"),
        Some("ui-core.js") => embedded(UI_CORE, "text/javascript; charset=utf-8"),
        Some("debug.js") => embedded(SCRIPT, "text/javascript; charset=utf-8"),
        Some("api/session") => Reply::json(200, &json!({ "act": act, "version": env!("CARGO_PKG_VERSION"), "now": now_ms() })),
        Some("api/log") if method == "GET" => {
            let n = crate::admin::parse_query(query)
                .get("lines")
                .and_then(|n| n.parse().ok())
                .unwrap_or(200usize)
                .min(500);
            Reply::json(200, &json!({ "lines": crate::logring::lines(n) }))
        }
        Some(s) if s.starts_with("api/") => {
            let api = format!("/{s}");
            let q = crate::admin::parse_query(query);
            let action = crate::admin::is_action(&api, &q);
            if action {
                if !ACT_APIS.contains(&api.as_str()) {
                    return Reply::err(403, "除錯網址不能做這個動作");
                }
                if method != "POST" {
                    return Reply::err(405, "這個動作只接受 POST");
                }
                if !act && !MARK_APIS.contains(&api.as_str()) {
                    return Reply::err(403, "這組除錯網址是唯讀的：到後台新增一組「可以操作」的");
                }
            } else if !READ_APIS.contains(&api.as_str()) {
                return Reply::err(403, "除錯網址不能看這個");
            }
            let r = crate::admin::route(&st, &api, &q).await;
            Reply::json(r.code, &r.body)
        }
        _ => Reply::err(404, "not found"),
    }
}

fn path_of(st: &crate::app::AppState) -> PathBuf {
    path(&st.cfg)
}

/// 除錯頁與介面共用邏輯編進執行檔：OpenWrt／padavan 沒有裝設定頁的檔案，也要能用
const PAGE: &str = include_str!("../../../data/admin/debug.html");
const UI_CORE: &str = include_str!("../../../data/shared/ui-core.js");
const SCRIPT: &str = include_str!("../../../data/admin/debug.js");

fn embedded(body: &'static str, ctype: &'static str) -> Reply {
    Reply {
        code: 200,
        ctype,
        body: body.as_bytes().to_vec(),
        location: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("kuroshio-debugurl-{}", crate::webui::random_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        d.join(FILE)
    }

    #[test]
    fn add_verify_revoke_and_expire() {
        let p = tmp();
        let (key, v) = add(&p, "  我的手機\n", 0, false).unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(v["name"], "我的手機");
        assert_eq!(v["expires"], Value::Null);
        let saved = std::fs::read_to_string(&p).unwrap();
        assert!(!saved.contains(&key), "存檔不能有金鑰本身");
        assert!(saved.contains(&sha256_hex(&key)));
        let id = v["id"].as_str().unwrap().to_string();
        assert_eq!(verify(&p, &key), Some((id.clone(), false)));
        assert_eq!(verify(&p, &key.to_ascii_uppercase()), Some((id.clone(), false)), "大小寫都可以");
        assert_eq!(verify(&p, &"0".repeat(32)), None);
        assert_eq!(verify(&p, "short"), None);
        assert!(list(&p)["keys"][0].get("hash").is_none(), "列表不給雜湊");
        // 可以操作、有期限
        let (k2, v2) = add(&p, "", now_ms() + 3_600_000, true).unwrap();
        assert_eq!(v2["name"], "除錯網址");
        assert_eq!(verify(&p, &k2).map(|x| x.1), Some(true));
        assert!(add(&p, "x", 1, false).unwrap_err().contains("已經過了"));
        // 作廢
        revoke(&p, &id).unwrap();
        assert_eq!(verify(&p, &key), None);
        assert!(revoke(&p, &id).is_err());
        // 到期
        let mut keys = load(&p);
        keys[0].expires = 1;
        save(&p, &keys).unwrap();
        assert_eq!(verify(&p, &k2), None, "到期的失效");
        assert_eq!(list(&p)["keys"][0]["expired"], true);
    }

    #[test]
    fn max_keys() {
        let p = tmp();
        for i in 0..MAX_KEYS {
            add(&p, &format!("k{i}"), 0, false).unwrap();
        }
        assert!(add(&p, "x", 0, false).unwrap_err().contains("最多"));
    }

    #[test]
    fn fail_rate_limit() {
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        for _ in 0..FAIL_PER_MIN {
            assert!(allowed(ip));
            note_fail(ip);
        }
        assert!(!allowed(ip), "一分鐘內猜錯太多次");
        assert!(allowed("198.51.100.8".parse().unwrap()), "別的來源不受影響");
        // IPv6：同一個 /64 裡換位址算同一個來源
        for i in 0..FAIL_PER_MIN {
            note_fail(format!("2001:db8:5:6::{i:x}").parse().unwrap());
        }
        assert!(!allowed("2001:db8:5:6:ffff::1".parse().unwrap()));
        assert!(allowed("2001:db8:5:7::1".parse().unwrap()));
    }

    #[test]
    fn api_lists_are_consistent() {
        for p in MARK_APIS {
            assert!(ACT_APIS.contains(p), "{p}");
        }
        // 白名單裡的動作都是 POST 才算動作（is_action），讀取類的都不是
        let none = HashMap::new();
        for p in [
            "/api/querylog/enable",
            "/api/querylog/mark/add",
            "/api/cache/flush",
            "/api/cdn/policy",
        ] {
            assert!(crate::admin::is_action(p, &none), "{p}");
        }
        for p in READ_APIS {
            assert!(!crate::admin::is_action(p, &none), "{p}");
        }
    }
}
