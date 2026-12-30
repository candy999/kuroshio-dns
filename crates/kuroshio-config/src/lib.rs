//! 黑潮 DNS 的設定。
//!
//! - 預設值只定義在 `defaults.json` 一個地方（由 2.x 的 `config.js` 轉出，去除個人網域）。
//! - 使用者設定只寫「跟預設值不同」的欄位，載入時跟預設值深層合併。
//! - 合併規則：物件逐欄合併；陣列與純量整個取代；`null` 表示「用預設值」。
//! - 不認識的欄位保留（新舊版本來回切換不會遺失設定）。
//! - 沒有「硬體等級」：記憶體結構的大小由執行時的記憶體控制動態決定（規格 09），
//!   設定裡的上限只是防濫用的安全上限；並行數之類跟 CPU 有關的值寫 `"auto"`，
//!   載入時依 CPU 核心數換算（[`derive_auto`]，規格 05 第 7 節）。使用者明確填的數字一律優先。
//! - 舊版的 `system.profile` / `system.tier`（硬體等級）、`system.memoryBudgetMB` 照樣接受、不使用（[`legacy_keys`]）。

pub mod chain;
pub mod uci;
pub mod uci_migrate;

use anyhow::{Context, Result};
use serde_json::Value;
use std::path::Path;

/// 內建預設值（JSON 原文）
pub const DEFAULTS_JSON: &str = include_str!("../defaults.json");

/// 執行環境（換算 `"auto"` 用）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Host {
    /// CPU 核心數（可用的執行緒數）
    pub cores: usize,
    /// CPU 有沒有 AES 指令（沒有的話加密上游的握手與解密都慢，`resolver.parallel` 收緊；規格 10 第 5.1 節）
    pub aes: bool,
}

impl Host {
    pub fn detect() -> Host {
        Host {
            cores: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            aes: has_aes(),
        }
    }
}

/// CPU 有沒有 AES 指令。MIPS、ARMv7、RISC-V 等沒有偵測方法的一律當成沒有（保守；可以手動設 `parallel = 0`）
pub fn has_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// `resolver.parallel` 的 `"auto"`（規格 10 第 5.1 節）：
/// 沒有 AES 指令 → 2（不管幾核心）；有 AES：單核心 2、雙核心 3、更多核心 0（＝ 全部一起問）
pub fn auto_parallel(host: &Host) -> u64 {
    if !host.aes {
        return 2;
    }
    match host.cores.max(1) {
        1 => 2,
        2 => 3,
        _ => 0,
    }
}

/// `cdn.verifyPerMin` 的 `"auto"`（3.5.0 F12，規格 11 第 6 節）：CDN 驗證每分鐘上限，定在「這台機器本來就做得到的量」附近。
/// 沒有 AES 指令（MT7621 類）：核心數 × 30（D3 雙核心 60）；有 AES：核心數 × 60，最多 480。
/// `cdn.lite`（依記憶體，主程式換算）的 30 由 CDN 端套用；使用者填的數字照填的（6～1,200，CDN 端夾）
pub fn auto_verify_per_min(host: &Host) -> u64 {
    let c = host.cores.max(1) as u64;
    if host.aes {
        (c * 60).min(480)
    } else {
        c * 30
    }
}

/// `resolver.cacheMax` 的 `"auto"`（3.5.1 H2，規格 05 第 7 節）：DNS 快取的筆數上限依實體記憶體換算——
/// 實體記憶體的 [`CACHE_SHARE_PERCENT`]% ÷ 每筆約 [`CACHE_ENTRY_BYTES`] bytes，夾在 [`CACHE_MIN`]～[`CACHE_MAX`]。
/// 這是上限，實際大小照舊由記憶體控制決定（接近保留量停止長大、吃緊縮小）。量不到實體記憶體時用 10 萬（3.5.0 的固定值）。
///
/// 以前所有機器都是 10 萬：448 MB 的 D3 跟 64 GB 的電腦一樣。大機器用不到它的記憶體，小機器在大量新網域時一路長到保留量才開始讓，
/// 而 musl 的配置器釋放的小塊記憶體不太還給系統，讓出來的效果打折（3.5.0 D3 壓測）
pub fn auto_cache_max(mem_total: Option<u64>) -> u64 {
    match mem_total {
        Some(t) => (t / 100 * CACHE_SHARE_PERCENT / CACHE_ENTRY_BYTES).clamp(CACHE_MIN, CACHE_MAX),
        None => 100_000,
    }
}

/// [`auto_cache_max`]：拿實體記憶體的幾 % 給 DNS 快取
pub const CACHE_SHARE_PERCENT: u64 = 8;
/// [`auto_cache_max`]：每筆快取估計多少記憶體（鍵、答案、雜湊表的一格與配置器的額外開銷）
pub const CACHE_ENTRY_BYTES: u64 = 600;
/// [`auto_cache_max`] 的下限、上限
pub const CACHE_MIN: u64 = 4_000;
pub const CACHE_MAX: u64 = 1_000_000;

/// `resolver.cacheMax`：使用者填的數字照填的；`"auto"`、沒寫 → [`auto_cache_max`]
pub fn cache_max(cfg: &Value, mem_total: Option<u64>) -> u64 {
    match num_or_auto(get(cfg, "resolver.cacheMax")) {
        Some(n) => n,
        None => auto_cache_max(mem_total),
    }
}

/// 依 CPU 核心數換算的設定（`"auto"` 或沒寫時套用；規格 05 第 7 節）。
/// 每一項：（路徑，每個核心多少，下限，上限）；`resolver.parallel`、`cdn.verifyPerMin` 也看 AES，另外處理
pub const PER_CORE: [(&str, u64, u64, u64); 11] = [
    // 開機預熱每秒重問幾個名稱：單核心 5、四核心以上 20
    ("resolver.warmRate", 5, 5, 20),
    // 上游 IP 測速同時幾個連線
    ("iprank.concurrency", 8, 8, 64),
    // CDN 節點驗證同時幾個（每個都是 TLS 握手，吃 CPU）
    ("cdn.verifyConcurrency", 2, 2, 8),
    // 每日評測同時幾個上游
    ("benchmark.concurrency", 8, 8, 50),
    // 網段掃描同時幾個探測
    ("scan.concurrency", 50, 32, 400),
    // 網段掃描每秒最多開始幾個探測（3.5.0；以前沒有上限，Windows 實測每秒 1,832～1,904 條新連線）。
    // 小記憶體減量（cdn.lite）時再砍半
    ("scan.maxPerSec", 50, 50, 200),
    ("pool.latencyConcurrency", 32, 32, 200),
    ("pool.probeConcurrency", 8, 8, 32),
    // 加密連線（每條約 30–60 KB）：核心數決定處理得了多少握手；記憶體由執行時的壓力判斷再收緊
    ("system.maxTlsConnections", 128, 128, 2048),
    ("system.maxQuicConnections", 32, 32, 512),
    // 沒有固定字串、每次查詢都要跑的過濾規則（每 2,000 條約讓每次查詢多 0.5 ms，慢的 CPU 更多）：
    // 核心數少的通常也是慢的 CPU。這是 CPU 時間的上限，不是記憶體上限
    ("filter.maxUnindexed", 250, 200, 2000),
];

/// 數值設定：數字或可以轉成數字的字串（UCI 會給字串）；`"auto"`、空白、沒寫 → None
pub fn num_or_auto(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// 把 `"auto"` 換算成數字（使用者填了數字的不動）
pub fn derive_auto(cfg: &mut Value, host: &Host) {
    let c = host.cores.max(1) as u64;
    let mut set = |path: &str, auto: u64| {
        let parts: Vec<&str> = path.split('.').collect();
        let Some(parent) = parts[..parts.len() - 1].iter().try_fold(&mut *cfg, |v, k| v.get_mut(*k)) else {
            return;
        };
        let Some(m) = parent.as_object_mut() else { return };
        let key = parts[parts.len() - 1];
        let val = num_or_auto(m.get(key)).unwrap_or(auto);
        m.insert(key.to_string(), Value::from(val));
    };
    for (path, per, lo, hi) in PER_CORE {
        set(path, (per * c).clamp(lo, hi));
    }
    // 同時問幾個上游（0 = 全部）：見 auto_parallel
    set("resolver.parallel", auto_parallel(host));
    // CDN 驗證每分鐘上限（3.5.0 F12）：見 auto_verify_per_min
    set("cdn.verifyPerMin", auto_verify_per_min(host));
}

/// 使用者設定裡已經不用的舊欄位（啟動時記一次說明，不算錯誤）
pub fn legacy_keys(user: &Value) -> Vec<String> {
    let mut v = Vec::new();
    for k in ["system.profile", "system.tier", "system.memoryBudgetMB"] {
        match get(user, k) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.trim().is_empty() || s.trim().eq_ignore_ascii_case("auto") => {}
            Some(x) => v.push(format!("{k} = {x}")),
        }
    }
    v
}

/// 3.1.x 的預設過濾清單（`filter.lists`）。設定頁存檔時可能把整份清單寫進使用者設定；
/// 跟這份完全相同（同樣的項目、同樣的順序）就是使用者沒動過，載入時換成新的預設清單（[`old_default_lists`]）
pub const OLD_DEFAULT_LISTS_3_1: &str = r#"[
    {"url": "https://easylist-downloads.adblockplus.org/easylistchina.txt", "category": "ads", "name": "EasyList China"},
    {"url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_21.txt", "category": "ads", "name": "CHN: anti-AD"},
    {"url": "https://filter.futa.gg/hosts_abp.txt", "category": "ads", "name": "FutaGuard LowTechHost（台灣廣告）"},
    {"url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/tracking.txt", "category": "ads", "name": "blocklistproject tracking", "enabled": false},
    {"url": "https://danny0838.github.io/content-farm-terminator/files/blocklist/content-farms.txt", "category": "ads", "name": "內容農場終結者", "enabled": false},
    {"url": "https://raw.githubusercontent.com/ignaciocastro/a-dove-is-dumb/main/list.txt", "category": "telemetry", "name": "a-dove-is-dumb（Adobe 遙測）"},
    {"url": "https://raw.githubusercontent.com/Ruddernation-Designs/Adobe-URL-Block-List/master/hosts", "category": "telemetry", "name": "Ruddernation（Adobe 驗證）"},
    {"url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/smart-tv.txt", "category": "telemetry", "name": "blocklistproject smart-tv（電視遙測）"},
    {"url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/adobe.txt", "category": "telemetry", "name": "blocklistproject adobe（會擋 Adobe 登入）", "enabled": false},
    {"url": "https://filter.futa.gg/TW165_abp.txt", "category": "malware", "name": "FutaGuard TW165（台灣 165 反詐騙）"},
    {"url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_44.txt", "category": "malware", "name": "HaGeZi's Threat Intelligence Feeds", "enabled": false},
    {"url": "https://filter.futa.gg/nrd/past-07day_abp.txt", "category": "malware", "name": "FutaGuard 新註冊網域（7 天，誤擋風險高）", "enabled": false}
]"#;

/// 3.2.x 的預設過濾清單：3.3 在後面加了幾份預設停用的大清單。設定頁存檔時整份寫進使用者設定、之後沒動過的，一樣換成新的預設清單
pub const OLD_DEFAULT_LISTS_3_2: &str = r#"[
    {"url": "https://filter.futa.gg/TW165_abp.txt", "category": "malware", "name": "FutaGuard TW165（台灣 165 反詐騙）"},
    {"url": "https://filter.futa.gg/TWNIC-RPZ_abp.txt", "category": "malware", "name": "FutaGuard TWNIC-RPZ（台灣網路資訊中心停止解析）"},
    {"url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt", "category": "malware", "name": "HaGeZi TIF 精簡版（威脅情資）"},
    {"url": "https://filter.futa.gg/nrd/past-07day_abp.txt", "category": "malware", "name": "FutaGuard 新註冊網域（7 天，誤擋風險高）", "enabled": false},
    {"url": "https://filter.futa.gg/hosts_abp.txt", "category": "ads", "name": "FutaGuard LowTechHost（台灣廣告）"},
    {"url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_21.txt", "category": "ads", "name": "CHN: anti-AD"},
    {"url": "https://easylist-downloads.adblockplus.org/easylistchina.txt", "category": "ads", "name": "EasyList China"},
    {"url": "https://small.oisd.nl/", "category": "ads", "name": "OISD small"},
    {"url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt", "category": "ads", "name": "HaGeZi Light"},
    {"url": "https://danny0838.github.io/content-farm-terminator/files/blocklist/content-farms.txt", "category": "ads", "name": "內容農場終結者", "enabled": false},
    {"url": "https://a.dove.isdumb.one/cdn", "category": "telemetry", "name": "a-dove-is-dumb（Adobe 遙測）"},
    {"url": "https://raw.githubusercontent.com/blocklistproject/Lists/master/smart-tv.txt", "category": "telemetry", "name": "blocklistproject smart-tv（電視遙測）"},
    {"url": "https://raw.githubusercontent.com/Ruddernation-Designs/Adobe-URL-Block-List/master/hosts", "category": "telemetry", "name": "Ruddernation（Adobe 驗證，會擋 Adobe 正版啟用）", "enabled": false}
]"#;

/// 比對用：`enabled` 沒寫等於 `true`（拿掉 `"enabled": true`）；欄位順序本來就不影響比較
fn list_entry_key(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(m) = v.as_object_mut() {
        if m.get("enabled") == Some(&Value::Bool(true)) {
            m.remove("enabled");
        }
    }
    v
}

/// 使用者設定裡的 `filter.lists` 是不是舊版的預設清單原封不動（[`OLD_DEFAULT_LISTS_3_1`]、[`OLD_DEFAULT_LISTS_3_2`]）。
/// 是的話 [`build`] 會換成新的預設清單；啟動時用這個判斷要不要記一行說明
pub fn old_default_lists(user: &Value) -> bool {
    let Some(Value::Array(lists)) = get(user, "filter.lists") else {
        return false;
    };
    [OLD_DEFAULT_LISTS_3_1, OLD_DEFAULT_LISTS_3_2].iter().any(|src| {
        let old: Vec<Value> = serde_json::from_str(src).expect("舊版預設清單格式錯誤");
        lists.len() == old.len() && lists.iter().zip(&old).all(|(a, b)| list_entry_key(a) == list_entry_key(b))
    })
}

/// 內建預設值 → 使用者設定 → 綁定網域補齊（`normalize`）→ `"auto"` 換算（這台機器的核心數）
pub fn build(user: &Value) -> Value {
    build_for(&Host::detect(), user)
}

/// 同 [`build`]，指定執行環境（測試用）
pub fn build_for(host: &Host, user: &Value) -> Value {
    let mut cfg = defaults();
    merge(&mut cfg, user);
    if old_default_lists(user) {
        // 舊版預設清單沒動過：用新的預設清單（設定檔本身不改寫）
        if let (Some(slot), Some(new)) = (
            cfg.get_mut("filter").and_then(|f| f.get_mut("lists")),
            get(&defaults(), "filter.lists").cloned(),
        ) {
            *slot = new;
        }
    }
    normalize(&mut cfg);
    derive_auto(&mut cfg, host);
    cfg
}

/// 綁定網域（頂層 `domain`）：整理成小寫、去掉結尾的點
pub fn bound_domain(cfg: &Value) -> String {
    cfg.get("domain")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// 自己網域的上層網域（分享檔、好友同步不送出這底下的名稱，避免洩漏自己的子網域）。
///
/// 從綁定網域 `domain`，以及 `site.hostname`、`community.domain`、`ddns.records`、`ddns.zone`、
/// `acme.domains` 取名稱：三段以上去掉第一段（`dns.example.net` → `example.net`、
/// `dns.example.com.tw` → `example.com.tw`），剛好兩段就是它本身；一段、IP 位址不算。
/// 回傳不重複的清單（沒設定任何網域時是空的）
pub fn own_base_domains(cfg: &Value) -> Vec<String> {
    let mut names = vec![bound_domain(cfg)];
    for k in ["site.hostname", "community.domain", "ddns.zone"] {
        if let Some(s) = get(cfg, k).and_then(Value::as_str) {
            names.push(s.to_string());
        }
    }
    for k in ["ddns.records", "acme.domains"] {
        for v in get(cfg, k).and_then(Value::as_array).into_iter().flatten() {
            if let Some(s) = v.as_str() {
                names.push(s.to_string());
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let n = n.trim().trim_end_matches('.').to_ascii_lowercase();
        let n = n.strip_prefix("*.").unwrap_or(&n);
        if n.parse::<std::net::IpAddr>().is_ok() || n.starts_with('[') {
            continue;
        }
        let labels: Vec<&str> = n.split('.').collect();
        if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
            continue;
        }
        let base = if labels.len() >= 3 { labels[1..].join(".") } else { n.to_string() };
        if !out.contains(&base) {
            out.push(base);
        }
    }
    out
}

/// `name` 是不是自己的網域（等於某個上層網域，或在它底下）；`bases` 來自 [`own_base_domains`]
pub fn is_own_domain(name: &str, bases: &[String]) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    bases
        .iter()
        .any(|b| n == *b || (n.len() > b.len() && n.ends_with(b.as_str()) && n.as_bytes()[n.len() - b.len() - 1] == b'.'))
}

/// 合併後的整理：只填了綁定網域 `domain`（固定網域或 DDNS 名稱）時，需要網域的地方自動帶入。
///
/// - `site.hostname`、`community.domain` 空白 → `domain`
/// - `acme.domains` 是空的 → `[domain]`
/// - `ddns.records` 是空的而且 `ddns.enabled` → `[domain]`（DDNS 沒開就不動：固定網域不需要更新記錄）
///
/// 有明確填寫的一律不動；`domain` 空白時什麼都不做。
pub fn normalize(cfg: &mut Value) {
    let domain = bound_domain(cfg);
    if domain.is_empty() {
        return;
    }
    let Some(root) = cfg.as_object_mut() else { return };
    root.insert("domain".into(), Value::String(domain.clone()));
    let blank = |v: Option<&Value>| match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(a)) => !a.iter().any(|x| x.as_str().is_some_and(|s| !s.trim().is_empty())),
        _ => false,
    };
    let mut fill = |sec: &str, key: &str, val: Value, only_if: Option<&str>| {
        let entry = root.entry(sec.to_string()).or_insert_with(|| Value::Object(Default::default()));
        let Some(m) = entry.as_object_mut() else { return };
        if let Some(flag) = only_if {
            if m.get(flag).and_then(Value::as_bool) != Some(true) {
                return;
            }
        }
        if blank(m.get(key)) {
            m.insert(key.to_string(), val);
        }
    };
    fill("site", "hostname", Value::String(domain.clone()), None);
    fill("community", "domain", Value::String(domain.clone()), None);
    fill("acme", "domains", Value::Array(vec![Value::String(domain.clone())]), None);
    fill("ddns", "records", Value::Array(vec![Value::String(domain)]), Some("enabled"));
}

/// 讀使用者設定檔（只有使用者寫的欄位）；檔案不存在 → 空物件。
/// 沒有權限看不到檔案時是錯誤，不當成「不存在」（3.7.2：以前會改用預設值，`status`、`url` 顯示錯的埠號）
pub fn read_user_file(path: &Path) -> Result<Value> {
    match path.try_exists() {
        Ok(true) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(no_permission(path)),
        _ => return Ok(Value::Object(Default::default())),
    }
    let text = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(no_permission(path)),
        r => r.with_context(|| format!("讀不到設定檔 {}", path.display()))?,
    };
    let text = text.trim_start_matches('\u{feff}');
    let over: Value = serde_json::from_str(text).with_context(|| format!("設定檔不是有效的 JSON：{}", path.display()))?;
    if !over.is_object() {
        anyhow::bail!("設定檔最外層必須是物件：{}", path.display());
    }
    Ok(over)
}

/// 沒有權限讀設定檔：指令列用它分辨「不能讀」與「不存在、格式錯誤」（3.7.2）
#[derive(Debug)]
pub struct NoPermission(String);

impl std::fmt::Display for NoPermission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = if cfg!(windows) {
            "系統管理員身分"
        } else {
            "root（或 sudo）"
        };
        write!(f, "沒有權限讀設定檔 {}，請用{how}執行", self.0)
    }
}

impl std::error::Error for NoPermission {}

fn no_permission(path: &Path) -> anyhow::Error {
    NoPermission(path.display().to_string()).into()
}

/// 內建預設值
pub fn defaults() -> Value {
    serde_json::from_str(DEFAULTS_JSON).expect("內建 defaults.json 格式錯誤")
}

/// 把 `over` 深層合併進 `base`
pub fn merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (_, Value::Null) => {}
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(slot) => merge(slot, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

/// 預設值 + 使用者設定（同 [`build`]）
pub fn with_overrides(over: &Value) -> Value {
    build(over)
}

/// 讀設定檔（JSON）並跟預設值合併；檔案不存在就只用預設值
pub fn load_file(path: &Path) -> Result<Value> {
    Ok(with_overrides(&read_user_file(path)?))
}

/// 舊的預設台灣網段：其實是 Google 雲端的位址，CDN 多半當成美國（3.7.0 換掉）
pub const OLD_TW_SUBNET: &str = "35.229.0.0/24";
/// 換成台灣大哥大的網段
pub const NEW_TW_SUBNET: &str = "175.96.0.0/24";

/// 台灣網段清單裡舊的預設值換成新的，重複的只留一個，順序不變
pub fn renew_tw_subnets(list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for s in list {
        let s = if s == OLD_TW_SUBNET { NEW_TW_SUBNET.to_string() } else { s };
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// 設定頁要顯示實際使用的網段：`cdn.ecs.twSubnets` 裡舊的預設值換成新的（沒有舊的就不動）
pub fn renew_tw_subnets_in(cfg: &mut Value) {
    let Some(a) = cfg.pointer_mut("/cdn/ecs/twSubnets").and_then(Value::as_array_mut) else {
        return;
    };
    if a.iter().any(|x| x.as_str() == Some(OLD_TW_SUBNET)) {
        let l = a.iter().filter_map(|x| x.as_str().map(String::from)).collect();
        *a = renew_tw_subnets(l).into_iter().map(Value::from).collect();
    }
}

/// 用 `a.b.c` 路徑取值
pub fn get<'a>(cfg: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(cfg, |v, k| v.get(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 沒有權限看不等於不存在：要說清楚，不能默默改用預設值（3.7.2）
    #[cfg(unix)]
    #[test]
    fn unreadable_config_is_not_missing() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("kuroshio-cfg-perm-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("config.json");
        assert_eq!(read_user_file(&f).unwrap(), json!({}), "不存在：空物件");
        std::fs::write(&f, r#"{"admin":{"port":8081}}"#).unwrap();
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        // 資料夾進不去、檔案讀不到，兩種都要說（root 不受限制，照樣讀得到）
        for (p, m, back) in [(&d, 0o000, 0o755), (&f, 0o000, 0o644)] {
            mode(p, m);
            let r = read_user_file(&f);
            mode(p, back);
            match r {
                Ok(v) => assert_eq!(v["admin"]["port"], 8081),
                Err(e) => assert!(format!("{e:#}").contains("沒有權限讀設定檔"), "{e:#}"),
            }
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn old_tw_subnet_is_shown_as_new() {
        let mut v = json!({ "cdn": { "ecs": { "twSubnets": ["192.0.2.0/24", OLD_TW_SUBNET, NEW_TW_SUBNET] } } });
        renew_tw_subnets_in(&mut v);
        assert_eq!(v["cdn"]["ecs"]["twSubnets"], json!(["192.0.2.0/24", NEW_TW_SUBNET]));
        for mut v in [json!({}), json!({ "cdn": { "ecs": { "twSubnets": ["192.0.2.0/24"] } } })] {
            let before = v.clone();
            renew_tw_subnets_in(&mut v);
            assert_eq!(v, before);
        }
    }

    #[test]
    fn defaults_are_valid_and_private() {
        let d = defaults();
        for k in [
            "listen",
            "upstream",
            "resolver",
            "filter",
            "cdn",
            "community",
            "jobs",
            "ddns",
            "acme",
        ] {
            assert!(d.get(k).is_some(), "缺少 {k}");
        }
        // 不帶任何個人網域、憑證、固定上游
        assert_eq!(get(&d, "site.hostname"), Some(&json!("")));
        assert_eq!(get(&d, "listen.doh.cert"), Some(&json!("")));
        assert_eq!(get(&d, "upstream.pinned"), Some(&json!([])));
        assert!(!DEFAULTS_JSON.contains("candy.moe"));
        // 3.0 新增的協議預設關閉
        assert_eq!(get(&d, "listen.doq.enabled"), Some(&json!(false)));
        assert_eq!(get(&d, "listen.doh.http3"), Some(&json!(false)));
    }

    #[test]
    fn merge_rules() {
        let mut b = json!({"a": {"x": 1, "y": [1, 2]}, "b": 2});
        merge(&mut b, &json!({"a": {"y": [3], "z": true}, "b": null, "c": "new"}));
        assert_eq!(b, json!({"a": {"x": 1, "y": [3], "z": true}, "b": 2, "c": "new"}));
    }

    #[test]
    fn auto_parallel_table() {
        let par = |cores: usize, aes: bool, user: Value| {
            let c = build_for(&Host { cores, aes }, &json!({ "resolver": user }));
            get(&c, "resolver.parallel")
                .and_then(Value::as_u64)
                .expect("resolver.parallel 不是數字")
        };
        // 規格 10 第 5.1 節的表
        for cores in [1, 2, 3, 4, 64] {
            assert_eq!(par(cores, false, json!({})), 2, "沒有 AES、{cores} 核心");
            assert_eq!(auto_parallel(&Host { cores, aes: false }), 2);
        }
        assert_eq!(par(1, true, json!({})), 2, "有 AES、單核心（跟 3.3.7 一樣）");
        assert_eq!(par(2, true, json!({})), 3, "有 AES、雙核心（跟 3.3.7 一樣）");
        assert_eq!(par(3, true, json!({})), 0, "有 AES、三核心（跟 3.3.7 一樣）");
        assert_eq!(par(8, true, json!({})), 0, "有 AES、八核心（跟 3.3.7 一樣）");
        assert_eq!(par(0, true, json!({})), 2, "偵測不到核心數當成單核心");
        assert_eq!(par(4, true, json!({ "parallel": "auto" })), 0);
        assert_eq!(par(4, false, json!({ "parallel": "auto" })), 2);
        // 使用者填了數字一律優先（含 0 與 UCI 的字串 "0"）
        for aes in [false, true] {
            assert_eq!(par(1, aes, json!({ "parallel": 0 })), 0);
            assert_eq!(par(1, aes, json!({ "parallel": "0" })), 0);
            assert_eq!(par(8, aes, json!({ "parallel": 5 })), 5);
            assert_eq!(par(8, aes, json!({ "parallel": "1" })), 1);
        }
    }

    #[test]
    fn auto_values_follow_cores_and_user_wins() {
        let one = build_for(&Host { cores: 1, aes: true }, &json!({}));
        let four = build_for(&Host { cores: 4, aes: true }, &json!({}));
        let many = build_for(&Host { cores: 64, aes: true }, &json!({}));
        let n = |c: &Value, k: &str| get(c, k).and_then(Value::as_u64).unwrap_or_else(|| panic!("{k} 不是數字"));
        // 每一項都換算成數字；核心越多越大，而且不超過上限、不低於下限
        for (k, _, lo, hi) in PER_CORE {
            assert!(n(&one, k) >= lo && n(&many, k) <= hi, "{k}");
            assert!(n(&one, k) <= n(&four, k) && n(&four, k) <= n(&many, k), "{k}");
        }
        assert_eq!(n(&one, "resolver.parallel"), 2);
        assert_eq!(n(&build_for(&Host { cores: 2, aes: true }, &json!({})), "resolver.parallel"), 3);
        assert_eq!(n(&four, "resolver.parallel"), 0, "四核心：全部一起問");
        assert_eq!(n(&one, "scan.concurrency"), 50);
        assert_eq!(n(&four, "scan.concurrency"), 200);
        assert_eq!(n(&many, "scan.concurrency"), 400);
        assert_eq!(n(&one, "system.maxTlsConnections"), 128);
        assert_eq!(n(&many, "system.maxTlsConnections"), 2048);
        assert_eq!(n(&one, "system.maxQuicConnections"), 32, "單核心也不關 QUIC（以前 tiny 等級是 0）");
        // 使用者填的數字（UCI 給的字串也算）優先；"auto" 照樣換算
        let u = build_for(
            &Host { cores: 1, aes: true },
            &json!({ "resolver": { "parallel": 0, "warmRate": "7" }, "scan": { "concurrency": 999 }, "iprank": { "concurrency": "auto" } }),
        );
        assert_eq!(n(&u, "resolver.parallel"), 0);
        assert_eq!(n(&u, "resolver.warmRate"), 7);
        assert_eq!(n(&u, "scan.concurrency"), 999, "使用者明確填的不受上限影響");
        assert_eq!(n(&u, "iprank.concurrency"), 8);
        // 記憶體結構的上限不分機器：都是同一個安全上限（實際大小由記憶體控制動態決定）
        for k in [
            "resolver.cacheMax",
            "cdn.maxEntries",
            "filter.maxDomains",
            "system.queryLogRing",
            "community.maxBundleMB",
        ] {
            assert_eq!(get(&one, k), get(&many, k), "{k}");
        }
        assert_eq!(
            get(&one, "jobs.cdn-scan.enabled"),
            Some(&json!(true)),
            "背景工作不再依等級停用：記憶體夠時才跑"
        );
    }

    #[test]
    fn cache_max_follows_physical_memory() {
        // 3.5.1 H2：依實體記憶體換算；使用者填的照填的
        const MB: u64 = 1024 * 1024;
        let a = |mb: u64| auto_cache_max(Some(mb * MB));
        assert_eq!(a(16), CACHE_MIN, "很小的機器有下限");
        assert_eq!(a(64), 8_947);
        assert_eq!(a(128), 17_895);
        assert_eq!(a(448), 62_634, "D3");
        assert_eq!(a(512), 71_582);
        assert_eq!(a(1024), 143_165);
        assert_eq!(a(64 * 1024), CACHE_MAX, "大機器有上限");
        assert_eq!(auto_cache_max(None), 100_000, "量不到：同 3.5.0");
        assert_eq!(get(&defaults(), "resolver.cacheMax"), Some(&json!("auto")));
        assert_eq!(cache_max(&defaults(), Some(448 * MB)), 62_634);
        assert_eq!(cache_max(&json!({ "resolver": { "cacheMax": 9999 } }), Some(448 * MB)), 9999);
        assert_eq!(
            cache_max(&json!({ "resolver": { "cacheMax": "7777" } }), Some(448 * MB)),
            7777,
            "UCI 給字串"
        );
    }

    #[test]
    fn legacy_tier_keys_are_accepted_and_ignored() {
        let user = json!({ "system": { "tier": "tiny", "profile": "small", "memoryBudgetMB": 40 }, "resolver": { "cacheMax": 9999 } });
        let c = build_for(&Host { cores: 4, aes: true }, &user);
        assert_eq!(get(&c, "resolver.cacheMax"), Some(&json!(9999)));
        assert_eq!(
            get(&c, "cdn.maxEntries"),
            get(&build_for(&Host { cores: 4, aes: true }, &json!({})), "cdn.maxEntries"),
            "等級不影響任何值"
        );
        assert_eq!(legacy_keys(&user).len(), 3);
        assert!(legacy_keys(&json!({ "system": { "profile": "auto" } })).is_empty());
        assert!(legacy_keys(&json!({})).is_empty());
        // 預設值裡不再有等級、預算欄位；新的保留量欄位預設 0（自動）
        let d = defaults();
        for k in ["system.profile", "system.tier", "system.memoryBudgetMB"] {
            assert!(get(&d, k).is_none(), "{k}");
        }
        for k in [
            "system.memoryReserveMB",
            "system.memoryReservePercent",
            "system.storageReserveMB",
            "system.storageReservePercent",
        ] {
            assert_eq!(get(&d, k), Some(&json!(0)), "{k}");
        }
        assert_eq!(get(&d, "system.oomScoreAdj"), Some(&json!(-500)));
        // 最久未存上限預設 24 小時（Flash 上最多 24 小時）
        assert_eq!(get(&d, "system.persistMaxAgeHours").and_then(Value::as_u64), Some(24));
    }

    #[test]
    fn merge_order_user_wins() {
        let user = json!({ "resolver": { "cacheMax": 9999 } });
        let c = build(&user);
        assert_eq!(get(&c, "resolver.cacheMax"), Some(&json!(9999)), "使用者設定優先");
        assert!(get(&c, "jobs.cdn-scan.at").is_some());
    }

    #[test]
    fn own_base_domains_from_config() {
        let b = |user: Value| own_base_domains(&build_for(&Host { cores: 1, aes: true }, &user));
        assert!(b(json!({})).is_empty(), "沒設定網域：沒有");
        assert_eq!(b(json!({ "domain": "dns.example.net" })), vec!["example.net"]);
        assert_eq!(b(json!({ "domain": "DNS.Example.com.tw." })), vec!["example.com.tw"]);
        assert_eq!(b(json!({ "domain": "example.net" })), vec!["example.net"], "兩段的網域就是它本身");
        assert_eq!(
            b(json!({
                "domain": "dns.example.net",
                "site": { "hostname": "www.example.net" },
                "ddns": { "enabled": true, "records": ["home.example.com", "192.0.2.1"] },
                "acme": { "domains": ["*.example.org", "localhost"] }
            })),
            vec!["example.net", "example.com", "example.org"],
            "不重複；IP、單段名稱不算"
        );
        let bases = vec!["example.net".to_string()];
        for n in ["example.net", "time.example.net", "a.b.example.net.", "NEXT.Example.NET"] {
            assert!(is_own_domain(n, &bases), "{n}");
        }
        for n in ["notexample.net", "example.network", "example.com", "net"] {
            assert!(!is_own_domain(n, &bases), "{n}");
        }
        assert!(!is_own_domain("example.net", &[]));
    }

    #[test]
    fn bound_domain_fills_empty_fields_only() {
        // 只填 domain、DDNS 沒開（固定網域）：公開頁、社群、ACME 都有網域，DDNS 記錄不動
        let c = build(&json!({ "domain": " DNS.Example.com. " }));
        assert_eq!(get(&c, "domain"), Some(&json!("dns.example.com")));
        assert_eq!(get(&c, "site.hostname"), Some(&json!("dns.example.com")));
        assert_eq!(get(&c, "community.domain"), Some(&json!("dns.example.com")));
        assert_eq!(get(&c, "acme.domains"), Some(&json!(["dns.example.com"])));
        assert_eq!(get(&c, "ddns.records"), Some(&json!([])), "DDNS 沒開：不產生記錄");
        assert_eq!(get(&c, "ddns.enabled"), Some(&json!(false)));
        // DDNS 開了又沒寫記錄：更新綁定網域
        let c = build(&json!({ "domain": "dns.example.com", "ddns": { "enabled": true } }));
        assert_eq!(get(&c, "ddns.records"), Some(&json!(["dns.example.com"])));
        // 有明確填寫的不動
        let c = build(&json!({
            "domain": "dns.example.com",
            "site": { "hostname": "www.example.net" },
            "community": { "domain": "share.example.net" },
            "acme": { "domains": ["a.example.net", "b.example.net"] },
            "ddns": { "enabled": true, "records": ["home.example.net"] }
        }));
        assert_eq!(get(&c, "site.hostname"), Some(&json!("www.example.net")));
        assert_eq!(get(&c, "community.domain"), Some(&json!("share.example.net")));
        assert_eq!(get(&c, "acme.domains"), Some(&json!(["a.example.net", "b.example.net"])));
        assert_eq!(get(&c, "ddns.records"), Some(&json!(["home.example.net"])));
        // 沒有 domain：完全不動（跟以前一樣）
        let c = build(&json!({ "site": { "hostname": "old.example.net" } }));
        assert_eq!(get(&c, "domain"), Some(&json!("")));
        assert!(get(&c, "community.domain").is_none());
        assert_eq!(get(&c, "acme.domains"), Some(&json!([])));
        // with_overrides（測試用）也一樣
        let c = with_overrides(&json!({ "domain": "dns.example.com" }));
        assert_eq!(get(&c, "site.hostname"), Some(&json!("dns.example.com")));
    }

    #[test]
    fn new_keys_have_safe_defaults() {
        let d = defaults();
        assert_eq!(get(&d, "domain"), Some(&json!("")));
        assert_eq!(get(&d, "tls"), Some(&json!({ "cert": "", "key": "" })));
        assert_eq!(get(&d, "listen.doh.tls"), Some(&json!("auto")));
        for k in [
            "listen.dot.binds",
            "listen.doq.binds",
            "listen.doh.binds",
            "listen.doh.http3Binds",
            "ddns.interfaces",
        ] {
            assert_eq!(get(&d, k), Some(&json!([])), "{k}");
        }
        assert_eq!(get(&d, "ddns.ipv4"), Some(&json!(true)));
        // 3.6.0 P1～P3、P6（規格 12 第 2.3、7.1 節）：DNS 業者、續期跟著效期走
        assert_eq!(
            get(&d, "ddns.provider"),
            Some(&json!("cloudflare")),
            "沒寫業者 = Cloudflare（舊設定行為不變）"
        );
        assert_eq!(get(&d, "acme.provider"), Some(&json!("")), "空白 = 跟著 ddns.provider");
        assert_eq!(get(&d, "acme.apiToken"), Some(&json!("")), "空白 = 同一家業者時用 ddns.apiToken");
        // 3.6.1 P8（規格 12 第 7B.1 節）：Dynu 的 OAuth2 Client ID（Secret 放 apiToken）；其他業者不用
        assert_eq!(get(&d, "ddns.apiId"), Some(&json!("")));
        assert_eq!(get(&d, "acme.apiId"), Some(&json!("")), "空白 = 同一家業者時用 ddns.apiId");
        assert_eq!(
            get(&d, "acme.propagationSec"),
            Some(&json!(0)),
            "0 = 業者預設（Cloudflare 15、deSEC / DuckDNS 60 秒）"
        );
        assert_eq!(get(&d, "acme.renewDays"), Some(&json!(0)), "0 = 剩下的天數少於效期的 1/3 就續期");
        assert_eq!(get(&d, "ddns.ipv6"), Some(&json!(false)), "中華電信常擋 IPv6 連入：AAAA 預設不發布");
        assert_eq!(get(&d, "system.testHooks"), Some(&json!(false)), "測試開關預設關（3.5.0 C9）");
        assert_eq!(
            get(&d, "cdn.dbDiskBudgetKB"),
            Some(&json!("auto")),
            "CDN 網域資料的磁碟預算：只在小 Flash 自動啟用（3.5.0 C5）"
        );
        assert_eq!(get(&d, "benchmark.tiers"), Some(&json!("auto")), "分級評測預設依記憶體（3.5.0 A3）");
        assert_eq!(
            get(&d, "benchmark.malwareProbe"),
            Some(&json!(true)),
            "惡意網站探測預設開（3.5.0 A5；F10 起探測網域從已下載的惡意類清單抽樣，probe.txt 可以留空）"
        );
        assert_eq!(get(&d, "cdn.multiCdn"), Some(&json!(true)), "尊重多來源 CDN（3.5.0 B3）");
        assert_eq!(
            get(&d, "cdn.appLayer"),
            Some(&json!(true)),
            "App 自己選節點的服務不改寫（3.5.0 B3）"
        );
        assert_eq!(
            get(&d, "cdn.twFirst"),
            Some(&json!(true)),
            "積極台灣節點預設開（3.5.2；關掉＝3.5.1 的行為）"
        );
        // 3.5.0 E 組（規格 11 第 5 節）：行為改變的四包預設開，關掉＝沒有這一包時的行為
        for (k, why) in [
            ("cdn.popAudit", "機房以本機量到的為準（E4）"),
            ("cdn.popSwitch", "機房層級的健康與切換（E5）"),
            ("cdn.spreadPrefixes", "同機房內的網段分散（E6）"),
            ("cdn.slowerFallback", "台灣節點實測比原本慢就用原本的答案（E7）"),
        ] {
            assert_eq!(get(&d, k), Some(&json!(true)), "{k}：{why}");
        }
        assert_eq!(
            get(&d, "community.shareIspGroup"),
            Some(&json!(false)),
            "ISP 群組預設不分享給好友（3.5.0 E10）"
        );
        // 3.5.0 F 組（規格 11 第 6 節）：行為改變的開關預設開，關掉＝沒有這一包時的行為
        for (k, why) in [
            (
                "upstream.roundAwareFailures",
                "上游成敗的記法：來不及回答的記得到、大家都答不出來的不算（F4）",
            ),
            ("benchmark.probeSample", "惡意網站探測的網域從已下載的清單抽樣（F10）"),
            ("cdn.verifyPacing", "新網域很多時的 CDN 驗證節流（F12）"),
        ] {
            assert_eq!(get(&d, k), Some(&json!(true)), "{k}：{why}");
        }
        assert_eq!(
            get(&d, "cdn.verifyPerMin"),
            Some(&json!("auto")),
            "CDN 驗證每分鐘上限依核心數與 AES 換算（F12）"
        );
    }

    /// 3.5.0 F12：`cdn.verifyPerMin` 的 auto（沒有 AES：核心數 × 30；有 AES：核心數 × 60、最多 480）；使用者填的數字優先
    #[test]
    fn auto_verify_per_min_table() {
        let per_min = |cores: usize, aes: bool, user: Value| {
            let c = build_for(&Host { cores, aes }, &json!({ "cdn": user }));
            get(&c, "cdn.verifyPerMin")
                .and_then(Value::as_u64)
                .expect("cdn.verifyPerMin 不是數字")
        };
        assert_eq!(per_min(2, false, json!({})), 60, "D3（MT7621：雙核心、沒有 AES）");
        assert_eq!(per_min(1, false, json!({})), 30);
        assert_eq!(per_min(4, true, json!({})), 240);
        assert_eq!(per_min(16, true, json!({})), 480, "有 AES 最多 480");
        assert_eq!(per_min(0, true, json!({})), 60, "偵測不到核心數當成單核心");
        assert_eq!(per_min(2, false, json!({ "verifyPerMin": "auto" })), 60);
        assert_eq!(per_min(2, false, json!({ "verifyPerMin": 100 })), 100);
        assert_eq!(per_min(16, true, json!({ "verifyPerMin": "12" })), 12, "UCI 給的字串");
    }

    #[test]
    fn load_missing_file_gives_defaults() {
        let v = load_file(Path::new("/nonexistent/kuroshio.json")).unwrap();
        assert_eq!(v, build(&json!({})));
    }

    fn old_lists() -> Vec<Value> {
        serde_json::from_str(OLD_DEFAULT_LISTS_3_1).unwrap()
    }

    #[test]
    fn default_lists_of_3_2_are_replaced_and_big_lists_are_off() {
        let new = get(&defaults(), "filter.lists").unwrap().as_array().unwrap().clone();
        let old: Vec<Value> = serde_json::from_str(OLD_DEFAULT_LISTS_3_2).unwrap();
        // 3.3：舊的清單原封不動排在前面，後面加的大清單一律預設停用
        // （3.5.0 F10 的 `probe` 標記不算：只影響惡意網站探測從哪幾份抽樣）
        let no_probe = |l: &Value| {
            let mut l = l.clone();
            if let Some(m) = l.as_object_mut() {
                m.remove("probe");
            }
            l
        };
        let new_unmarked: Vec<Value> = new.iter().map(no_probe).collect();
        assert_eq!(&new_unmarked[..old.len()], &old[..]);
        assert!(new.len() > old.len());
        assert!(new[old.len()..].iter().all(|l| l["enabled"] == false), "新加的大清單預設不勾選");
        let user = json!({ "filter": { "lists": old } });
        assert!(old_default_lists(&user));
        assert_eq!(get(&build(&user), "filter.lists"), Some(&Value::Array(new.clone())));
        // 改過一點（停用一份）就不動
        let mut changed: Vec<Value> = serde_json::from_str(OLD_DEFAULT_LISTS_3_2).unwrap();
        changed[0]["enabled"] = json!(false);
        assert!(!old_default_lists(&json!({ "filter": { "lists": changed } })));
        // 新的預設清單本身不算舊版
        assert!(!old_default_lists(&json!({ "filter": { "lists": new } })));
    }

    #[test]
    fn old_default_lists_are_replaced() {
        let new = get(&defaults(), "filter.lists").unwrap().clone();
        assert_ne!(Value::Array(old_lists()), new);
        // 原封不動的舊預設清單 → 新的預設清單；其他過濾設定照樣保留
        let user = json!({ "filter": { "lists": old_lists(), "updateIntervalHours": 12 } });
        assert!(old_default_lists(&user));
        let c = build(&user);
        assert_eq!(get(&c, "filter.lists"), Some(&new));
        assert_eq!(get(&c, "filter.updateIntervalHours"), Some(&json!(12)));
        // 設定頁存檔的寫法：明確寫 "enabled": true、欄位順序不同，一樣算沒動過
        let saved: Vec<Value> = old_lists()
            .into_iter()
            .map(|l| {
                let mut m = serde_json::Map::new();
                m.insert("enabled".into(), l.get("enabled").cloned().unwrap_or(json!(true)));
                for k in ["name", "category", "url"] {
                    m.insert(k.into(), l[k].clone());
                }
                Value::Object(m)
            })
            .collect();
        let user = json!({ "filter": { "lists": saved } });
        assert!(old_default_lists(&user));
        assert_eq!(get(&build(&user), "filter.lists"), Some(&new));
    }

    #[test]
    fn modified_lists_are_kept() {
        let keep = |lists: Vec<Value>| {
            let user = json!({ "filter": { "lists": lists.clone() } });
            assert!(!old_default_lists(&user));
            assert_eq!(get(&build(&user), "filter.lists"), Some(&Value::Array(lists)));
        };
        // 改了一個網址
        let mut a = old_lists();
        a[0]["url"] = json!("https://example.com/my-easylist.txt");
        keep(a);
        // 切換了一個啟用狀態（打開本來關閉的、關掉本來打開的）
        let mut b = old_lists();
        b[3]["enabled"] = json!(true);
        keep(b);
        let mut c = old_lists();
        c[6]["enabled"] = json!(false);
        keep(c);
        // 加了保護旗標、少一份、多一份、換順序
        let mut d = old_lists();
        d[9]["protect"] = json!(true);
        keep(d);
        let mut e = old_lists();
        e.pop();
        keep(e);
        let mut f = old_lists();
        f.push(json!({ "url": "https://example.com/a.txt", "category": "ads", "name": "A" }));
        keep(f);
        let mut g = old_lists();
        g.swap(0, 1);
        keep(g);
        // 沒寫 filter.lists：直接用新的預設清單
        assert!(!old_default_lists(&json!({})));
        assert_eq!(get(&build(&json!({})), "filter.lists"), get(&defaults(), "filter.lists"));
    }
}
