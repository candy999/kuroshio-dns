//! 備份、換機與分享學習資料（`.kuroshio` 檔）
//!
//! 檔案格式：zstd 壓縮的 JSON
//! `{ format: "kuroshio-backup", version: 1, kind: "full" | "share", exportedAt, core, files: { 相對路徑: {json} | {text} | {b64} } }`
//!
//! - `full`（換路由器）：狀態目錄裡學到的全部資料、自訂規則、社群身分與好友。含私鑰，只給自己用。
//! - `share`（分享給朋友）：CDN 網域驗證紀錄（去掉次數、時間、手動設定）、台灣節點池、永久 IPv6 節點。
//!   沒有身分、金鑰、統計、自訂規則，也沒有上游評測結果與汙染 DNS 黑名單（這兩項由每台機器自己判定；
//!   舊版的分享檔還會帶，匯入時略過）。
//!
//! 匯入一律「合併」，不直接覆蓋：本機已有的資料比較新就留著。
//! 服務執行中時，記憶體裡的狀態在關機時會寫回檔案、蓋掉合併結果，所以管理 API 只把檔案放到
//! `import-pending.kuroshio`，再讓服務在程式內重新啟動：舊的一輪先把記憶體寫出，新的一輪在
//! 讀取任何狀態之前（`app::start` 最前面）合併，結果存在 `import-last.json`。
//!
//! 分享檔是別人給的，內容不能直接相信（規格 07 的社群提示也是同一個原則）：
//! - 網域：只留「名稱、業者、哪個家族曾經驗證通過」，驗證結果本身（IP、期限、跨 CDN、ECS）全部丟掉，
//!   寫成「已過期的通過」→ 本機每小時的複驗 / 第一次查詢時自己重新驗證，通過才會改寫答案。本機已有的網域不動。
//! - 節點池、永久 IPv6 節點：只有落在該業者官方範圍內的 IP 會放進候選名單（`cdn/harvest.json`），
//!   由每日節點池工作在本機量測後才進節點池；不會直接寫進 `cdn/pools.json` / `cdn/v6-nodes.json`。
//! - 上游評測結果、黑名單：不匯入。上游 DNS 能決定所有答案，只能由本機自己評測；別人的黑名單可以把好的上游全部排除。

use crate::persist::write_atomic;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use kuroshio_cdn::statefile;
use kuroshio_config::get;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

pub const FORMAT: &str = "kuroshio-backup";
pub const VERSION: u64 = 1;
/// 檔案本身與解壓後的大小上限
pub const MAX_BYTES: usize = 64 << 20;
/// 等服務重新啟動時合併的檔案（狀態目錄裡）
pub const PENDING_FILE: &str = "import-pending.kuroshio";
/// 上一次匯入的結果（狀態目錄裡）
pub const LAST_FILE: &str = "import-last.json";

const DOMAINS: &str = "cdn-domains.json";
const POOLS: &str = "cdn/pools.json";
const V6: &str = "cdn/v6-nodes.json";
const HARVEST: &str = "cdn/harvest.json";
const ZONE: &str = "cdn/ip-zone.json";
const UPSTREAMS: &str = "upstreams.json";
const BLACKLIST: &str = "blacklist.txt";
const STATS: &str = crate::app::STATS_FILE;
const HOT: &str = crate::app::HOT_NAMES;
const CUSTOM: &str = "custom-rules.txt";
const COMMUNITY: &str = "community/";
const KEYS: &str = "community-keys/";
/// 金鑰目錄的檔案：私鑰、身分資料、好友邀請密鑰
const KEY_FILES: [&str; 4] = ["key.pem", "key.old.pem", "identity.json", "invite.json"];

/// 分享檔只能有這些
/// 分享檔只放 CDN 網域與節點；上游評測與黑名單由每台機器自己判定，不放進分享檔
const SHARE_FILES: [&str; 3] = [DOMAINS, POOLS, V6];
/// 舊版分享檔還會帶這兩項：照樣可以匯入，但這兩項略過不用
const SHARE_LEGACY: [&str; 2] = [UPSTREAMS, BLACKLIST];
/// 完整備份的固定檔案（另外還有 community/*、community-keys/*）
const FULL_FILES: [&str; 10] = [DOMAINS, POOLS, V6, HARVEST, ZONE, UPSTREAMS, BLACKLIST, STATS, HOT, CUSTOM];

/// 分享時從每個網域拿掉的欄位（使用習慣、手動設定；`src` 是多來源的來源紀錄，裡面有各家最後回答的時間，3.5.0 B3）
const PRIVATE_DOMAIN_FIELDS: [&str; 5] = ["hits", "firstSeen", "lastSeen", "policy", "src"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 換路由器：全部資料（含社群身分）
    Full,
    /// 分享給朋友：只有公開的學習資料
    Share,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Full => "full",
            Kind::Share => "share",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "full" => Some(Kind::Full),
            "share" => Some(Kind::Share),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Kind::Full => "完整備份",
            Kind::Share => "分享檔",
        }
    }
}

/// 匯入的意圖（3.5.3）：由使用者選的入口決定，不由檔案自己宣告的種類決定。
/// 別人給的檔案可能宣告成完整備份；以前一律照檔案的種類合併，等於讓檔案自己選擇「完整還原」
/// （換掉上游評測結果、加入自訂過濾規則、社群身分）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 匯入分享資料（預設）：只接受分享檔
    Share,
    /// 還原完整備份（換路由器）：只接受完整備份
    Restore,
}

impl Mode {
    /// `share`（預設，沒帶也是）／`restore`；其他回 None
    pub fn parse(s: Option<&str>) -> Option<Mode> {
        match s.map(str::trim).unwrap_or("") {
            "" | "share" => Some(Mode::Share),
            "restore" => Some(Mode::Restore),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Mode::Share => "share",
            Mode::Restore => "restore",
        }
    }
    /// 檔案的種類跟入口不合時的說明
    pub fn check(self, kind: Kind) -> Result<()> {
        match (self, kind) {
            (Mode::Share, Kind::Share) | (Mode::Restore, Kind::Full) => Ok(()),
            (Mode::Share, Kind::Full) => bail!(
                "這是完整備份（含上游評測結果、自訂過濾規則、社群身分），不能用「匯入分享資料」匯入；\
                 確定是你自己的備份，請改用「還原完整備份」（指令列：kuroshio import --restore）"
            ),
            (Mode::Restore, Kind::Share) => bail!("這是分享檔，不是完整備份：請改用「匯入分享資料」"),
        }
    }
}

fn label(key: &str) -> &'static str {
    match key {
        DOMAINS => "CDN 網域驗證紀錄",
        POOLS => "台灣節點池",
        V6 => "永久 IPv6 節點",
        HARVEST => "CDN 候選 IP",
        ZONE => "IP 網段分類",
        UPSTREAMS => "上游評測結果",
        BLACKLIST => "汙染 DNS 黑名單",
        STATS => "統計歷史",
        HOT => "常用網域（開機預熱）",
        CUSTOM => "自訂過濾規則",
        k if k.starts_with(COMMUNITY) || k.starts_with(KEYS) => "社群身分與好友",
        _ => "其他",
    }
}

/// 一個檔案的內容
#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    Json(Value),
    Text(String),
    Bin(Vec<u8>),
}

impl Data {
    fn to_value(&self) -> Value {
        match self {
            Data::Json(v) => json!({ "json": v }),
            Data::Text(t) => json!({ "text": t }),
            Data::Bin(b) => json!({ "b64": base64::engine::general_purpose::STANDARD.encode(b) }),
        }
    }
    fn from_value(v: &Value) -> Option<Data> {
        let o = v.as_object()?;
        if o.len() != 1 {
            return None;
        }
        if let Some(j) = o.get("json") {
            return Some(Data::Json(j.clone()));
        }
        if let Some(t) = o.get("text") {
            return Some(Data::Text(t.as_str()?.to_string()));
        }
        let b = o.get("b64")?.as_str()?;
        base64::engine::general_purpose::STANDARD.decode(b).ok().map(Data::Bin)
    }
    /// 寫到磁碟的位元組
    fn bytes(&self) -> Vec<u8> {
        match self {
            Data::Json(v) => serde_json::to_vec(v).unwrap_or_default(),
            Data::Text(t) => t.as_bytes().to_vec(),
            Data::Bin(b) => b.clone(),
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            Data::Text(t) => Some(t),
            _ => None,
        }
    }
    fn json(&self) -> Option<&Value> {
        match self {
            Data::Json(v) => Some(v),
            _ => None,
        }
    }
}

/// 檔案依副檔名決定存法：.json → json（解析不了就略過）、.txt / .pem → text、其他 → b64
fn read_data(path: &Path, key: &str) -> Option<Data> {
    let b = statefile::read(path)?;
    if key.ends_with(".json") {
        match serde_json::from_slice(&b) {
            Ok(v) => Some(Data::Json(v)),
            Err(e) => {
                warn!("備份略過 {}：JSON 格式錯誤（{e}）", path.display());
                None
            }
        }
    } else if key.ends_with(".txt") || key.ends_with(".pem") {
        Some(Data::Text(String::from_utf8_lossy(&b).into_owned()))
    } else {
        Some(Data::Bin(b))
    }
}

/// 各種資料在這台機器上的位置
#[derive(Debug, Clone)]
pub struct Locations {
    /// 狀態目錄（`system.persistDir`）
    pub state: PathBuf,
    /// 上游評測結果（`upstream.autoStateFile`）
    pub upstreams: PathBuf,
    /// 社群金鑰目錄（`community.dir`）
    pub key_dir: PathBuf,
    /// 自訂規則（`filter.customRules` 的第一個）
    pub custom_rules: Option<PathBuf>,
    /// 程式附帶資料的根目錄（底下的 `cdn/ranges/` 是各家 CDN 的官方範圍；狀態目錄沒有時用）
    pub data: PathBuf,
    /// 自己網域的上層網域（[`kuroshio_config::own_base_domains`]）：分享檔不放這底下的名稱
    pub own_bases: Vec<String>,
}

fn rel(base: &Path, p: &str) -> PathBuf {
    let pp = Path::new(p);
    if pp.is_absolute() {
        pp.to_path_buf()
    } else {
        base.join(pp.strip_prefix("./").unwrap_or(pp))
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let c = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    a == b || c(a) == c(b)
}

impl Locations {
    pub fn from_cfg(cfg: &Value) -> Locations {
        let state = crate::app::persist_dir(cfg);
        let base = state.parent().map(Path::to_path_buf).unwrap_or_else(|| state.clone());
        let s = |k: &str| get(cfg, k).and_then(Value::as_str).filter(|s| !s.is_empty());
        let up = s("upstream.autoStateFile").unwrap_or("./state/upstreams.json");
        Locations {
            upstreams: kuroshio_jobs::resolve_path(&state, &base, up),
            key_dir: s("community.dir").map(|d| rel(&base, d)).unwrap_or_else(|| base.join("community")),
            custom_rules: get(cfg, "filter.customRules")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .map(|p| rel(&base, p)),
            data: crate::app::share_dir(cfg),
            own_bases: kuroshio_config::own_base_domains(cfg),
            state,
        }
    }

    /// 只有狀態目錄（測試用）：其他都放在狀態目錄裡的預設位置
    pub fn in_dir(state: &Path) -> Locations {
        Locations {
            state: state.to_path_buf(),
            upstreams: state.join(UPSTREAMS),
            key_dir: state.join("community"),
            custom_rules: Some(state.join(CUSTOM)),
            data: state.join("data"),
            own_bases: Vec::new(),
        }
    }

    fn community_dir(&self) -> PathBuf {
        self.state.join("community")
    }

    /// 金鑰目錄跟狀態目錄裡的 community/ 是不是不同的地方（同一個時金鑰只放在 community/）
    fn keys_separate(&self) -> bool {
        !same_dir(&self.key_dir, &self.community_dir())
    }

    /// 備份裡的相對路徑 → 這台機器上的檔案
    fn path_of(&self, key: &str) -> Option<PathBuf> {
        match key {
            UPSTREAMS => Some(self.upstreams.clone()),
            CUSTOM => self.custom_rules.clone(),
            k => {
                if let Some(n) = k.strip_prefix(KEYS) {
                    Some(self.key_dir.join(n))
                } else if let Some(n) = k.strip_prefix(COMMUNITY) {
                    Some(self.community_dir().join(n))
                } else {
                    Some(self.state.join(k))
                }
            }
        }
    }

    pub fn pending_file(&self) -> PathBuf {
        self.state.join(PENDING_FILE)
    }

    pub fn last_file(&self) -> PathBuf {
        self.state.join(LAST_FILE)
    }
}

/// 一份備份
#[derive(Debug, Clone)]
pub struct Bundle {
    pub kind: Kind,
    pub exported_at: u64,
    pub core: String,
    pub files: BTreeMap<String, Data>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 檔名裡的一段：只有英數與 `._-`，不是隱藏檔
fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.starts_with('.')
        && !n.ends_with(".tmp")
        && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// 這個相對路徑可不可以出現在這種備份裡（防止寫到狀態目錄以外的地方）
pub fn allowed(kind: Kind, key: &str) -> bool {
    if key.is_empty() || key.contains("..") || key.contains('\\') || key.contains(':') || key.starts_with('/') {
        return false;
    }
    match kind {
        Kind::Share => SHARE_FILES.contains(&key) || SHARE_LEGACY.contains(&key),
        Kind::Full => {
            FULL_FILES.contains(&key)
                || key.strip_prefix(COMMUNITY).is_some_and(safe_name)
                || key.strip_prefix(KEYS).is_some_and(|n| KEY_FILES.contains(&n))
        }
    }
}

/// 分享用：拿掉一個網域的次數、時間、手動設定；自己網域（`own_bases` 底下）的不放（回 false）
fn strip_domain(d: &mut Value, own_bases: &[String]) -> bool {
    if d.get("name")
        .and_then(Value::as_str)
        .is_some_and(|n| kuroshio_config::is_own_domain(n, own_bases))
    {
        return false;
    }
    if let Some(o) = d.as_object_mut() {
        for k in PRIVATE_DOMAIN_FIELDS {
            o.remove(k);
        }
    }
    true
}

/// 從磁碟組出備份檔（服務執行中時，呼叫前先把記憶體裡的狀態寫出）。
///
/// 一個檔案一個檔案讀、邊寫邊壓（3.7.2）：以前全部讀進來組成一整份 JSON 再壓，128 MB 的機器每天備份時多用 20～30 MB，
/// 記憶體控制因此把 CDN 網域資料移出去。JSON 檔檢查過格式就原樣抄，不展開。壓縮等級同狀態檔：
/// 以前的等級 9 光是壓縮器自己就要二十幾 MB
pub fn export(loc: &Locations, kind: Kind) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut z = statefile::encoder(Vec::new())?;
    let head = json!({
        "format": FORMAT, "version": VERSION, "kind": kind.name(),
        "exportedAt": now_ms(), "core": env!("CARGO_PKG_VERSION"),
    });
    let head = serde_json::to_vec(&head)?;
    z.write_all(&head[..head.len() - 1])?;
    z.write_all(b",\"files\":{")?;
    let mut first = true;
    let mut name = |z: &mut dyn Write, key: &str| -> Result<()> {
        if !std::mem::take(&mut first) {
            z.write_all(b",")?;
        }
        serde_json::to_writer(&mut *z, key)?;
        Ok(z.write_all(b":")?)
    };
    let list: &[&str] = match kind {
        Kind::Share => &SHARE_FILES,
        Kind::Full => &FULL_FILES,
    };
    for key in list {
        if *key == DOMAINS {
            // 網域資料庫分成好幾片：寫成 2.x 的單一檔案格式（備份檔格式不變）
            if let Some(db) = kuroshio_cdn::db::StoreJson::open(&loc.state) {
                name(&mut z, key)?;
                z.write_all(b"{\"json\":")?;
                db.write(&mut z, &mut |d| kind == Kind::Full || strip_domain(d, &loc.own_bases))?;
                z.write_all(b"}")?;
            }
        } else if let Some(d) = loc.path_of(key).and_then(|p| read_value(&p, key)) {
            name(&mut z, key)?;
            z.write_all(&d)?;
        }
    }
    if kind == Kind::Full {
        let mut more: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(loc.community_dir()) {
            let mut names: Vec<String> = rd
                .flatten()
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| safe_name(n))
                .collect();
            names.sort();
            more.extend(names.iter().map(|n| (format!("{COMMUNITY}{n}"), loc.community_dir().join(n))));
        }
        if loc.keys_separate() {
            more.extend(KEY_FILES.iter().map(|n| (format!("{KEYS}{n}"), loc.key_dir.join(n))));
        }
        for (key, path) in more {
            if let Some(d) = read_value(&path, &key) {
                name(&mut z, &key)?;
                z.write_all(&d)?;
            }
        }
    }
    z.write_all(b"}}")?;
    Ok(z.finish()?)
}

/// 讀一個檔案，寫成備份檔裡的樣子（`{"json":…}`、`{"text":…}`、`{"b64":…}`）。JSON 檢查過格式就原樣抄
fn read_value(path: &Path, key: &str) -> Option<Vec<u8>> {
    if !key.ends_with(".json") {
        return serde_json::to_vec(&read_data(path, key)?.to_value()).ok();
    }
    let b = statefile::read(path)?;
    if let Err(e) = serde_json::from_slice::<serde::de::IgnoredAny>(&b) {
        warn!("備份略過 {}：JSON 格式錯誤（{e}）", path.display());
        return None;
    }
    let mut out = Vec::with_capacity(b.len() + 10);
    out.extend_from_slice(b"{\"json\":");
    out.extend_from_slice(&b);
    out.push(b'}');
    Some(out)
}

impl Bundle {
    /// 壓縮成 `.kuroshio` 檔
    pub fn encode(&self) -> Vec<u8> {
        let files: Map<String, Value> = self.files.iter().map(|(k, d)| (k.clone(), d.to_value())).collect();
        let v = json!({
            "format": FORMAT, "version": VERSION, "kind": self.kind.name(),
            "exportedAt": self.exported_at, "core": self.core, "files": files,
        });
        let raw = serde_json::to_vec(&v).unwrap_or_default();
        zstd::bulk::compress(&raw, 9).unwrap_or_default()
    }

    /// 讀 `.kuroshio` 檔並檢查（格式、版本、大小、每個路徑）
    pub fn decode(b: &[u8]) -> Result<Bundle> {
        if b.len() > MAX_BYTES {
            bail!("檔案太大（超過 {} MB）", MAX_BYTES >> 20);
        }
        let raw = decompress(b, unpack_limit(crate::sysinfo::mem_bytes().1))?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| anyhow!("不是黑潮 DNS 的備份檔（內容不是 JSON）"))?;
        if v.get("format").and_then(Value::as_str) != Some(FORMAT) {
            bail!("不是黑潮 DNS 的備份檔（format 不對）");
        }
        let ver = v
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("備份檔沒有版本號"))?;
        if ver == 0 || ver > VERSION {
            bail!("備份檔是新版程式產生的（格式版本 {ver}），請先更新黑潮 DNS 再匯入");
        }
        let kind = v
            .get("kind")
            .and_then(Value::as_str)
            .and_then(Kind::parse)
            .ok_or_else(|| anyhow!("備份檔的種類（kind）不對"))?;
        let obj = v
            .get("files")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("備份檔沒有 files"))?;
        let mut files = BTreeMap::new();
        for (k, fv) in obj {
            if !allowed(kind, k) {
                bail!("備份檔裡有不認識或不安全的路徑：{k}");
            }
            let d = Data::from_value(fv).ok_or_else(|| anyhow!("備份檔裡 {k} 的內容格式不對"))?;
            // 各檔案的基本型態
            let ok = match k.as_str() {
                DOMAINS => d.json().is_some_and(|j| j.get("domains").is_some_and(Value::is_array)),
                POOLS | V6 => d.json().is_some_and(|j| j.get("providers").is_some_and(Value::is_object)),
                UPSTREAMS => d.json().is_some_and(Value::is_object),
                BLACKLIST | CUSTOM => d.text().is_some(),
                _ => true,
            };
            if !ok {
                bail!("備份檔裡 {k} 的內容格式不對");
            }
            files.insert(k.clone(), d);
        }
        Ok(Bundle {
            kind,
            exported_at: v.get("exportedAt").and_then(Value::as_u64).unwrap_or(0),
            core: v.get("core").and_then(Value::as_str).unwrap_or("").chars().take(40).collect(),
            files,
        })
    }

    /// 只為了顯示摘要而讀（剛匯出的檔案，3.7.2）：邊解壓邊讀，網域只數有幾筆、不展開
    pub fn decode_light(b: &[u8]) -> Result<Bundle> {
        #[derive(serde::Deserialize)]
        struct Lite {
            kind: String,
            #[serde(rename = "exportedAt")]
            exported_at: u64,
            core: String,
            files: Files,
        }
        #[derive(serde::Deserialize)]
        struct Domains {
            json: List,
        }
        #[derive(serde::Deserialize)]
        struct List {
            domains: Vec<serde::de::IgnoredAny>,
        }
        struct Files(BTreeMap<String, Data>);
        impl<'de> serde::Deserialize<'de> for Files {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Files, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = Files;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("files")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Files, A::Error> {
                        let mut out = BTreeMap::new();
                        while let Some(k) = m.next_key::<String>()? {
                            let d = if k == DOMAINS {
                                let n = m.next_value::<Domains>()?.json.domains.len();
                                Data::Json(json!({ "domains": vec![Value::Null; n] }))
                            } else {
                                Data::from_value(&m.next_value()?).ok_or_else(|| serde::de::Error::custom("格式不對"))?
                            };
                            out.insert(k, d);
                        }
                        Ok(Files(out))
                    }
                }
                d.deserialize_map(V)
            }
        }
        let r = std::io::BufReader::new(zstd::stream::read::Decoder::new(b)?);
        let l: Lite = serde_json::from_reader(r)?;
        Ok(Bundle {
            kind: Kind::parse(&l.kind).ok_or_else(|| anyhow!("備份檔的種類（kind）不對"))?,
            exported_at: l.exported_at,
            core: l.core,
            files: l.files.0,
        })
    }

    /// 內容摘要（匯入前顯示）
    pub fn preview(&self) -> Value {
        let mut groups: Vec<(String, &'static str, u64, &'static str)> = Vec::new();
        let mut community = 0u64;
        for (k, d) in &self.files {
            if k.starts_with(COMMUNITY) || k.starts_with(KEYS) {
                community += 1;
                continue;
            }
            let (n, unit) = count(k, d);
            groups.push((k.clone(), label(k), n, unit));
        }
        if community > 0 {
            groups.push(("community".into(), label(COMMUNITY), community, "個檔案"));
        }
        let mut v = json!({
            "kind": self.kind.name(), "kindLabel": self.kind.label(),
            "exportedAt": self.exported_at, "core": self.core,
            "files": groups.iter().map(|(f, l, n, u)| json!({ "file": f, "label": l, "count": n, "unit": u })).collect::<Vec<_>>(),
        });
        if self.kind == Kind::Full {
            v["restore"] = self.restore_summary();
        }
        v
    }

    /// 完整還原會改到的部分（3.5.3，還原前顯示、回應裡也列出）：上游評測結果、汙染 DNS 黑名單、自訂過濾規則、
    /// 社群身分與好友。`{ count: 幾類, items: [{ file, label, count, unit }], text }`
    pub fn restore_summary(&self) -> Value {
        let mut items = Vec::new();
        for key in [UPSTREAMS, BLACKLIST, CUSTOM] {
            if let Some(d) = self.files.get(key) {
                let (n, unit) = count(key, d);
                items.push(json!({ "file": key, "label": label(key), "count": n, "unit": unit }));
            }
        }
        let comm = self
            .files
            .keys()
            .filter(|k| k.starts_with(COMMUNITY) || k.starts_with(KEYS))
            .count();
        if comm > 0 {
            items.push(json!({ "file": "community", "label": label(COMMUNITY), "count": comm, "unit": "個檔案" }));
        }
        let names: Vec<String> = items
            .iter()
            .map(|i| {
                format!(
                    "{} {} {}",
                    i["label"].as_str().unwrap_or("?"),
                    i["count"],
                    i["unit"].as_str().unwrap_or("")
                )
            })
            .collect();
        json!({
            "count": items.len(),
            "text": if names.is_empty() {
                "這份完整備份不會改到上游、自訂規則與社群身分".to_string()
            } else {
                format!("還原會改到 {} 類：{}（本機比較新的資料保留）", names.len(), names.join("、"))
            },
            "items": items,
        })
    }
}

fn rule_lines(t: &str) -> impl Iterator<Item = &str> {
    t.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
}

fn count(key: &str, d: &Data) -> (u64, &'static str) {
    let arr = |v: Option<&Value>| v.and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0);
    let providers = |j: &Value| -> Vec<Value> {
        j.get("providers")
            .and_then(Value::as_object)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    };
    match (key, d) {
        (DOMAINS, Data::Json(j)) => (arr(j.get("domains")), "個網域"),
        (POOLS, Data::Json(j)) => (providers(j).iter().map(|p| arr(p.get("v4")) + arr(p.get("v6"))).sum(), "個節點"),
        (V6, Data::Json(j)) => (
            providers(j)
                .iter()
                .map(|p| p.as_object().map(|o| o.len() as u64).unwrap_or(0))
                .sum(),
            "個節點",
        ),
        (UPSTREAMS, Data::Json(j)) => (arr(j.get("selected")), "台上游"),
        (BLACKLIST | CUSTOM, Data::Text(t)) => (rule_lines(t).count() as u64, "行"),
        _ => (d.bytes().len() as u64, "bytes"),
    }
}

/// zstd 解壓，超過 `max` 就中止（邊解邊數）
/// 解壓後最多多大（3.7.2）：檢查與合併要整份展開，照可用記憶體算，至少 8 MB。
/// 以前固定 64 MB：很小的檔案解開可以很大，小機器收到就整個服務停掉
fn unpack_limit(avail: Option<u64>) -> usize {
    MAX_BYTES.min(avail.map_or(usize::MAX, |a| (a / 4) as usize).max(8 << 20))
}

fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let dec = zstd::stream::read::Decoder::new(b).map_err(|_| anyhow!("不是黑潮 DNS 的備份檔（無法解壓）"))?;
    let mut out = Vec::new();
    let mut lim = dec.take(max as u64 + 1);
    lim.read_to_end(&mut out)
        .map_err(|_| anyhow!("不是黑潮 DNS 的備份檔（無法解壓）"))?;
    if out.len() > max {
        bail!("備份檔解壓後太大（超過 {} MB）", max >> 20);
    }
    Ok(out)
}

// ---------------------------------------------------------------- 合併

/// 一類資料的合併結果
#[derive(Debug, Clone, Default)]
struct Item {
    file: String,
    label: &'static str,
    added: u64,
    updated: u64,
    kept: u64,
    skipped: u64,
    note: Option<String>,
    error: Option<String>,
}

impl Item {
    fn new(file: &str) -> Item {
        Item {
            file: file.to_string(),
            label: label(file),
            ..Default::default()
        }
    }
    fn json(&self) -> Value {
        json!({
            "file": self.file, "label": self.label, "added": self.added, "updated": self.updated,
            "kept": self.kept, "skipped": self.skipped, "note": self.note, "error": self.error,
        })
    }
}

/// 讀 JSON 狀態檔（一般或 .zst 都可以，兩份都有時用比較新的）
fn read_json(p: &Path) -> Option<Value> {
    statefile::read(p).and_then(|b| serde_json::from_slice(&b).ok())
}

/// 整個 CDN 網域資料庫（舊版單一檔案或分片）
fn read_domains(state: &Path) -> Option<Value> {
    kuroshio_cdn::db::read_store_json(state).and_then(|b| serde_json::from_slice(&b).ok())
}

/// 匯入合併後的網域資料庫寫成單一檔案（服務啟動時再搬進分片）：先拿掉分片清單、寫好再刪分片。
/// 壓縮後再寫（這份可能有好幾 MB，Flash 上省空間也省寫入量）
fn write_domains(state: &Path, v: &Value) -> Result<()> {
    let p = state.join(DOMAINS);
    let z = statefile::compress(&serde_json::to_vec(v)?);
    kuroshio_cdn::db::retire_shards(state);
    write_atomic(&statefile::zst_path(&p), &z).with_context(|| format!("寫入 {} 失敗", p.display()))?;
    let _ = std::fs::remove_file(&p);
    kuroshio_cdn::db::remove_shards(state);
    Ok(())
}

/// 寫成一般 JSON；同名的壓縮檔（內容已經合併進來）刪掉，免得載入時用到舊的那份
fn write_json(p: &Path, v: &Value) -> Result<()> {
    write_atomic(p, &serde_json::to_vec(v)?).with_context(|| format!("寫入 {} 失敗", p.display()))?;
    let _ = std::fs::remove_file(statefile::zst_path(p));
    Ok(())
}

/// 網域最後一次驗證的時間（v4、v6、跨 CDN、ECS、基準）
fn verified_at(d: &Value) -> u64 {
    ["v4", "v6", "cross4", "ecs", "base"]
        .iter()
        .filter_map(|k| d.get(*k)?.get("at")?.as_u64())
        .max()
        .unwrap_or(0)
}

/// 3.0 的網域欄位（其他欄位是不認識的，以本機為準保留）
const DOMAIN_FIELDS: [&str; 16] = [
    "name",
    "provider",
    "via",
    "cname",
    "firstSeen",
    "lastSeen",
    "hits",
    "ips4",
    "ips6",
    "policy",
    "v4",
    "v6",
    "base",
    "ecs",
    "cross4",
    "best",
];

fn merge_domains(local: Option<Value>, mut incoming: Value, now: u64, it: &mut Item) -> Value {
    let inc: Vec<Value> = incoming
        .get_mut("domains")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    let mut base = local.filter(|l| l.get("domains").is_some_and(Value::is_array)).unwrap_or_else(|| {
        // 本機沒有：用匯入的檔案（不含網域，下面加）
        incoming.clone()
    });
    let list = base
        .as_object_mut()
        .map(|o| o.entry("domains").or_insert_with(|| json!([])))
        .and_then(Value::as_array_mut);
    let Some(list) = list else { return base };
    let mut index: HashMap<String, usize> = HashMap::new();
    for (i, d) in list.iter().enumerate() {
        if let Some(n) = d.get("name").and_then(Value::as_str) {
            index.insert(n.to_string(), i);
        }
    }
    for mut d in inc {
        let Some(name) = d.get("name").and_then(Value::as_str).map(str::to_string) else {
            it.skipped += 1;
            continue;
        };
        if !d.is_object() {
            it.skipped += 1;
            continue;
        }
        match index.get(&name) {
            None => {
                // 新網域：分享檔沒有時間，設成現在（每小時的複驗只處理最近出現過的網域）
                let o = d.as_object_mut().unwrap();
                for k in ["firstSeen", "lastSeen"] {
                    if o.get(k).and_then(Value::as_u64).unwrap_or(0) == 0 {
                        o.insert(k.into(), json!(now));
                    }
                }
                index.insert(name, list.len());
                list.push(d);
                it.added += 1;
            }
            Some(&i) => {
                let l = &list[i];
                if verified_at(&d) <= verified_at(l) {
                    it.kept += 1;
                    continue;
                }
                let lo = l.as_object().cloned().unwrap_or_default();
                let o = d.as_object_mut().unwrap();
                // 本機的使用習慣與手動設定不動
                match lo.get("hits") {
                    Some(h) => o.insert("hits".into(), h.clone()),
                    None => o.remove("hits"),
                };
                match lo.get("policy") {
                    Some(p) => o.insert("policy".into(), p.clone()),
                    None => o.remove("policy"),
                };
                let t = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_u64).filter(|x| *x > 0);
                if let Some(f) = [t(&lo, "firstSeen"), t(o, "firstSeen")].into_iter().flatten().min() {
                    o.insert("firstSeen".into(), json!(f));
                }
                if let Some(f) = [t(&lo, "lastSeen"), t(o, "lastSeen")].into_iter().flatten().max() {
                    o.insert("lastSeen".into(), json!(f));
                }
                // 本機有、匯入的沒有的未知欄位（新版程式加的）保留
                for (k, v) in &lo {
                    if !DOMAIN_FIELDS.contains(&k.as_str()) && !o.contains_key(k) {
                        o.insert(k.clone(), v.clone());
                    }
                }
                list[i] = d;
                it.updated += 1;
            }
        }
    }
    base
}

/// 節點池：每家的 v4 / v6 依 IP 聯集，本機的優先
fn merge_pools(local: Option<Value>, incoming: Value, it: &mut Item) -> Value {
    let Some(mut base) = local.filter(|l| l.get("providers").is_some_and(Value::is_object)) else {
        it.added += count(POOLS, &Data::Json(incoming.clone())).0;
        return incoming;
    };
    let lp = base["providers"].as_object_mut().unwrap();
    for (p, ip) in incoming.get("providers").and_then(Value::as_object).cloned().unwrap_or_default() {
        match lp.get_mut(&p).and_then(Value::as_object_mut) {
            None => {
                it.added += count(POOLS, &Data::Json(json!({ "providers": { "x": ip.clone() } }))).0;
                lp.insert(p, ip);
            }
            Some(lo) => {
                for fam in ["v4", "v6"] {
                    let inc = ip.get(fam).and_then(Value::as_array).cloned().unwrap_or_default();
                    if inc.is_empty() {
                        continue;
                    }
                    let arr = lo.entry(fam).or_insert_with(|| json!([]));
                    let Some(arr) = arr.as_array_mut() else { continue };
                    let have: HashSet<String> = arr.iter().filter_map(|n| n.get("ip")?.as_str().map(str::to_string)).collect();
                    for n in inc {
                        match n.get("ip").and_then(Value::as_str) {
                            Some(x) if !have.contains(x) => {
                                arr.push(n);
                                it.added += 1;
                            }
                            Some(_) => it.kept += 1,
                            None => it.skipped += 1,
                        }
                    }
                }
                // 其他欄位：本機沒有的才補
                if let Some(io) = ip.as_object() {
                    for (k, v) in io {
                        if k != "v4" && k != "v6" && !lo.contains_key(k) {
                            lo.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
    }
    base
}

/// 永久 IPv6 節點：providers.{家}.{IP} 聯集，本機的優先
fn merge_v6(local: Option<Value>, incoming: Value, it: &mut Item) -> Value {
    let Some(mut base) = local.filter(|l| l.get("providers").is_some_and(Value::is_object)) else {
        it.added += count(V6, &Data::Json(incoming.clone())).0;
        return incoming;
    };
    let lp = base["providers"].as_object_mut().unwrap();
    for (p, nodes) in incoming.get("providers").and_then(Value::as_object).cloned().unwrap_or_default() {
        let Some(nodes) = nodes.as_object() else { continue };
        let lo = lp.entry(p).or_insert_with(|| json!({}));
        let Some(lo) = lo.as_object_mut() else { continue };
        for (ip, n) in nodes {
            if lo.contains_key(ip) {
                it.kept += 1;
            } else {
                lo.insert(ip.clone(), n.clone());
                it.added += 1;
            }
        }
    }
    base
}

/// `generatedAt`：數字（毫秒）或 ISO 字串
fn generated_at(v: &Value) -> Option<String> {
    match v.get("generatedAt")? {
        Value::Number(n) => n.as_u64().map(kuroshio_jobs::time::iso_string),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn first_token(line: &str) -> Option<&str> {
    let l = line.split('#').next().unwrap_or("").trim();
    l.split_whitespace().next()
}

/// 黑名單：依每行第一個欄位（IP / 網址）聯集，本機的註解保留
fn merge_blacklist(local: Option<String>, incoming: &str, it: &mut Item) -> Option<String> {
    let Some(mut text) = local else {
        it.added += incoming.lines().filter_map(first_token).count() as u64;
        return Some(incoming.to_string());
    };
    let mut have: HashSet<String> = text.lines().filter_map(first_token).map(str::to_string).collect();
    let mut add = Vec::new();
    for line in incoming.lines() {
        let Some(tok) = first_token(line) else { continue };
        if have.insert(tok.to_string()) {
            add.push(line.trim().to_string());
            it.added += 1;
        } else {
            it.kept += 1;
        }
    }
    if add.is_empty() {
        return None;
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&add.join("\n"));
    text.push('\n');
    Some(text)
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// 自訂規則：本機還是預設內容就直接換掉；改過的話只把本機沒有的規則加在最後
fn merge_custom(local: Option<String>, incoming: &str, now: u64, it: &mut Item) -> Option<String> {
    let default = squash(crate::filtering::DEFAULT_CUSTOM_RULES);
    match local {
        None => {
            it.added += rule_lines(incoming).count() as u64;
            Some(incoming.to_string())
        }
        Some(l) if squash(&l) == squash(incoming) => {
            it.kept += rule_lines(&l).count() as u64;
            None
        }
        Some(l) if squash(&l) == default => {
            it.updated += rule_lines(incoming).count() as u64;
            it.note = Some("本機還是預設規則，直接換成備份裡的".into());
            Some(incoming.to_string())
        }
        Some(mut l) => {
            let have: HashSet<&str> = rule_lines(&l).collect();
            let add: Vec<&str> = rule_lines(incoming).filter(|r| !have.contains(r)).collect();
            let mut seen = HashSet::new();
            let add: Vec<&str> = add.into_iter().filter(|r| seen.insert(*r)).collect();
            it.kept += have.len() as u64;
            if add.is_empty() {
                return None;
            }
            it.added += add.len() as u64;
            it.note = Some("本機改過規則：只把沒有的規則加在檔案最後".into());
            if !l.ends_with('\n') {
                l.push('\n');
            }
            let date = kuroshio_jobs::time::local_date_str(now);
            l.push_str(&format!("\n# ── 從備份匯入（{date}）──\n{}\n", add.join("\n")));
            Some(l)
        }
    }
}

// ---------------------------------------------------------------- 分享檔（不信任的來源）

/// 分享檔一次最多帶進幾個新網域（匯出時依查詢次數排序，前面的是常用的）
const SHARE_MAX_DOMAINS: usize = 5000;

/// 正常的網域名稱（小寫、長度、字元）
fn host_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.contains('.')
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

/// 分享檔的一個網域 → 候選：只留名稱、業者，以及「哪個家族曾經通過」。
/// `until: 0` = 已過期，改寫答案前本機一定會重新驗證（`Cdn::vstate` 只認還沒過期的結果）；
/// 不帶 IP，所以驗證通過前不會回任何分享檔指定的位址。
/// `lastSeen: 0` = 這台還沒有人查過：每小時的複驗只處理最近 3 天有人查過的網域，所以匯入的網域
/// 不會在背景被一口氣驗證（最多 5000 個 × 2 個家族），等區網真的有人查到時才驗證
/// （查到時 `lastSeen` 會更新成當時）。`firstSeen` 記匯入的時間
fn share_candidate(d: &Value, now: u64) -> Option<Value> {
    let name = d.get("name")?.as_str()?.trim_end_matches('.').to_ascii_lowercase();
    if !host_ok(&name) {
        return None;
    }
    let provider = d.get("provider")?.as_str()?;
    kuroshio_cdn::providers::get(provider)?;
    let mut o = Map::new();
    for fam in ["v4", "v6"] {
        if d.get(fam).and_then(|v| v.get("verdict")).and_then(Value::as_str) == Some("ok") {
            o.insert(fam.into(), json!({ "verdict": "ok", "until": 0 }));
        }
    }
    if o.is_empty() {
        // 沒有通過的紀錄：沒有東西可以學，本機第一次查到時自己會驗證
        return None;
    }
    o.insert("name".into(), json!(name));
    o.insert("provider".into(), json!(provider));
    o.insert("firstSeen".into(), json!(now));
    o.insert("lastSeen".into(), json!(0));
    Some(Value::Object(o))
}

/// 分享檔的網域：本機已有的一律不動，沒有的加成候選
fn merge_share_domains(local: Option<Value>, incoming: &Value, now: u64, it: &mut Item) -> Value {
    let mut base = local
        .filter(|l| l.get("domains").is_some_and(Value::is_array))
        .unwrap_or_else(|| json!({ "domains": [] }));
    let list = base["domains"].as_array_mut().unwrap();
    let mut have: HashSet<String> = list.iter().filter_map(|d| d.get("name")?.as_str().map(str::to_string)).collect();
    for d in incoming.get("domains").and_then(Value::as_array).into_iter().flatten() {
        let Some(c) = share_candidate(d, now) else {
            it.skipped += 1;
            continue;
        };
        let name = c["name"].as_str().unwrap_or_default().to_string();
        if have.contains(&name) {
            it.kept += 1;
        } else if it.added as usize >= SHARE_MAX_DOMAINS {
            it.skipped += 1;
        } else {
            have.insert(name);
            list.push(c);
            it.added += 1;
        }
    }
    if it.added > 0 {
        it.note = Some("分享檔的驗證結果不直接使用：先記成候選，本機重新驗證通過才會改寫".into());
    }
    base
}

/// 候選名單：狀態檔（CDN 還沒啟動）。節點池與候選名單照磁碟上的格式讀寫
struct FileCandidates<'a> {
    loc: &'a Locations,
    now: u64,
    harvest: Value,
    pools: Option<Value>,
    /// 用到的業者才讀範圍（狀態目錄每週更新的優先，沒有就用程式附帶的；不認識的業者是 None）
    ranges: HashMap<String, Option<kuroshio_cdn::intake::RangeSets>>,
}

fn fam_of(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() {
        "v6"
    } else {
        "v4"
    }
}

impl kuroshio_cdn::intake::CandidateStore for FileCandidates<'_> {
    fn in_ranges(&mut self, p: &str, ip: IpAddr) -> bool {
        let loc = self.loc;
        self.ranges
            .entry(p.to_string())
            .or_insert_with(|| {
                let prov = kuroshio_cdn::providers::get(p).filter(|p| p.alias)?;
                let paths = kuroshio_cdn::Paths::new(loc.state.clone(), &loc.data);
                Some(kuroshio_cdn::intake::read_range_sets(&|rel| paths.read_cdn_text(rel), prov))
            })
            .as_ref()
            .is_some_and(|s| s.contains(ip))
    }

    fn known(&self, p: &str, ip: IpAddr) -> bool {
        let (fam, key) = (fam_of(ip), ip.to_string());
        let in_pool = self
            .pools
            .as_ref()
            .and_then(|v| v.get("providers")?.get(p)?.get(fam)?.as_array())
            .is_some_and(|a| a.iter().any(|n| n.get("ip").and_then(Value::as_str) == Some(&key)));
        in_pool || self.harvest.get(p).and_then(|h| h.get(fam)?.get(&key)).is_some()
    }

    fn add(&mut self, p: &str, ip: IpAddr) -> bool {
        let m = self
            .harvest
            .as_object_mut()
            .and_then(|h| h.entry(p).or_insert_with(|| json!({})).as_object_mut())
            .and_then(|h| h.entry(fam_of(ip)).or_insert_with(|| json!({})).as_object_mut());
        match m {
            Some(m) if m.len() < kuroshio_cdn::db::HARVEST_MAX => {
                m.insert(ip.to_string(), json!(self.now));
                true
            }
            _ => false,
        }
    }
}

/// 分享檔的節點（節點池或永久 IPv6）：在官方範圍內的放進候選名單 `cdn/harvest.json`，其他丟掉。
/// `nodes` 是（業者，IP 字串）；回傳要寫回的 harvest 內容（沒有新增時 None）
fn merge_share_nodes(loc: &Locations, nodes: Vec<(String, String)>, now: u64, it: &mut Item) -> Option<Value> {
    let mut store = FileCandidates {
        loc,
        now,
        harvest: read_json(&loc.state.join(HARVEST))
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({})),
        pools: read_json(&loc.state.join(POOLS)),
        ranges: HashMap::new(),
    };
    let good: Vec<(&str, IpAddr)> = nodes.iter().filter_map(|(p, raw)| Some((p.as_str(), raw.parse().ok()?))).collect();
    let bad = nodes.len() - good.len();
    let r = kuroshio_cdn::intake::admit_candidates(&mut store, good, kuroshio_cdn::intake::CANDIDATE_BATCH_MAX);
    it.added += r.added as u64;
    it.kept += r.known as u64;
    it.skipped += (bad + r.out_of_range + r.over) as u64;
    if it.skipped > 0 || it.added > 0 {
        it.note = Some("分享檔的節點只當候選（限官方範圍內），每日節點池工作在本機測過才會使用".into());
    }
    (it.added > 0).then_some(store.harvest)
}

/// 分享檔裡的節點（業者，IP）
fn share_nodes(key: &str, v: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (p, e) in v.get("providers").and_then(Value::as_object).into_iter().flatten() {
        if key == POOLS {
            for fam in ["v4", "v6"] {
                for n in e.get(fam).and_then(Value::as_array).into_iter().flatten() {
                    if let Some(ip) = n.get("ip").and_then(Value::as_str) {
                        out.push((p.clone(), ip.to_string()));
                    }
                }
            }
        } else if let Some(m) = e.as_object() {
            out.extend(m.keys().map(|ip| (p.clone(), ip.clone())));
        }
    }
    out
}

/// 合併分享檔（不信任的來源）
fn merge_share(loc: &Locations, b: &Bundle, now: u64, items: &mut Vec<Item>) {
    if let Some(Data::Json(inc)) = b.files.get(DOMAINS) {
        let mut it = Item::new(DOMAINS);
        let merged = merge_share_domains(read_domains(&loc.state), inc, now, &mut it);
        if it.added > 0 {
            if let Err(e) = write_domains(&loc.state, &merged) {
                it.error = Some(format!("{e:#}"));
            }
        }
        items.push(it);
    }
    for key in [POOLS, V6] {
        if let Some(Data::Json(inc)) = b.files.get(key) {
            let mut it = Item::new(key);
            if let Some(h) = merge_share_nodes(loc, share_nodes(key, inc), now, &mut it) {
                if let Err(e) = write_json(&loc.state.join(HARVEST), &h) {
                    it.error = Some(format!("{e:#}"));
                }
            }
            items.push(it);
        }
    }
    for (key, note) in [
        (UPSTREAMS, "分享檔的上游評測結果不匯入：上游 DNS 由這台機器自己評測"),
        (BLACKLIST, "分享檔的黑名單不匯入：汙染的 DNS 由這台機器自己評測判定"),
    ] {
        if let Some(d) = b.files.get(key) {
            let mut it = Item::new(key);
            it.skipped = count(key, d).0.max(1);
            it.note = Some(note.into());
            items.push(it);
        }
    }
}

/// 合併到磁碟上的檔案（服務要先停下來，或在啟動最前面呼叫）；回傳結果報告
pub fn merge(loc: &Locations, b: &Bundle) -> Value {
    let now = now_ms();
    let mut items: Vec<Item> = Vec::new();
    if b.kind == Kind::Share {
        merge_share(loc, b, now, &mut items);
        return merge_report(b, now, &items);
    }
    let mut put = |it: Item| items.push(it);
    let path = |k: &str| loc.path_of(k).unwrap_or_else(|| loc.state.join(k));
    let write = |it: &mut Item, p: &Path, bytes: &[u8]| {
        if let Err(e) = write_atomic(p, bytes) {
            it.error = Some(format!("寫入 {} 失敗：{e}", p.display()));
        }
    };

    if let Some(Data::Json(inc)) = b.files.get(DOMAINS) {
        let mut it = Item::new(DOMAINS);
        let merged = merge_domains(read_domains(&loc.state), inc.clone(), now, &mut it);
        if it.added + it.updated > 0 {
            if let Err(e) = write_domains(&loc.state, &merged) {
                it.error = Some(format!("{e:#}"));
            }
        }
        put(it);
    }
    for (key, f) in [(POOLS, merge_pools as fn(Option<Value>, Value, &mut Item) -> Value), (V6, merge_v6)] {
        if let Some(Data::Json(inc)) = b.files.get(key) {
            let mut it = Item::new(key);
            let p = path(key);
            let merged = f(read_json(&p), inc.clone(), &mut it);
            if it.added > 0 {
                if let Err(e) = write_json(&p, &merged) {
                    it.error = Some(format!("{e:#}"));
                }
            }
            put(it);
        }
    }
    if let Some(Data::Json(inc)) = b.files.get(UPSTREAMS) {
        let mut it = Item::new(UPSTREAMS);
        let p = path(UPSTREAMS);
        let local = read_json(&p);
        let newer = match (&local, generated_at(inc)) {
            (None, _) => true,
            (Some(l), Some(i)) => !matches!(generated_at(l), Some(lg) if lg >= i),
            (Some(_), None) => false,
        };
        if newer {
            if local.is_some() {
                it.updated = 1;
            } else {
                it.added = 1;
            }
            if let Err(e) = write_json(&p, inc) {
                it.error = Some(format!("{e:#}"));
            }
        } else {
            it.kept = 1;
            it.note = Some("本機的評測結果比較新".into());
        }
        put(it);
    }
    if let Some(Data::Text(inc)) = b.files.get(BLACKLIST) {
        let mut it = Item::new(BLACKLIST);
        let p = path(BLACKLIST);
        if let Some(t) = merge_blacklist(std::fs::read_to_string(&p).ok(), inc, &mut it) {
            write(&mut it, &p, t.as_bytes());
        }
        put(it);
    }
    // 只有完整備份有：本機沒有才用
    if b.kind == Kind::Full {
        for key in [HARVEST, ZONE, STATS, HOT] {
            let Some(d) = b.files.get(key) else { continue };
            let mut it = Item::new(key);
            let p = path(key);
            // 本機的檔可能是壓縮過的（.zst）：用 statefile::exists 兩種都看
            if statefile::exists(&p) {
                it.kept = 1;
                it.note = Some("本機已經有，沒有覆蓋".into());
            } else {
                it.added = 1;
                write(&mut it, &p, &d.bytes());
            }
            put(it);
        }
        if let Some(Data::Text(inc)) = b.files.get(CUSTOM) {
            let mut it = Item::new(CUSTOM);
            match loc.custom_rules.clone() {
                None => {
                    it.skipped = rule_lines(inc).count() as u64;
                    it.note = Some("設定裡沒有自訂規則檔（filter.customRules）".into());
                }
                Some(p) => {
                    if let Some(t) = merge_custom(std::fs::read_to_string(&p).ok(), inc, now, &mut it) {
                        write(&mut it, &p, t.as_bytes());
                    }
                }
            }
            put(it);
        }
        let comm: Vec<(&String, &Data)> = b
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(COMMUNITY) || k.starts_with(KEYS))
            .collect();
        if !comm.is_empty() {
            let mut it = Item::new(COMMUNITY);
            it.file = "community".into();
            // 換路由器：新機器開了社群會先自己產生金鑰，但還沒有好友 → 用備份的身分（好友認得的那一個）。
            // 已經有好友就不覆蓋（覆蓋會讓現有好友認不出這台）
            let peers = read_json(&loc.community_dir().join("peers.json"));
            let friends = peers
                .as_ref()
                .and_then(|v| v.get("peers"))
                .map(|p| {
                    p.as_object()
                        .map(|o| o.len())
                        .or_else(|| p.as_array().map(|a| a.len()))
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            if friends > 0 {
                it.skipped = comm.len() as u64;
                it.note = Some(format!("這台已經有 {friends} 位好友，社群身分沒有覆蓋"));
            } else {
                let key = loc.key_dir.join("key.pem");
                if key.exists() {
                    // 新機器自己產生的金鑰留一份
                    let _ = std::fs::copy(&key, loc.key_dir.join("key.pem.before-import"));
                }
                for (k, d) in comm {
                    let Some(p) = loc.path_of(k) else { continue };
                    write(&mut it, &p, &d.bytes());
                    it.added += 1;
                }
                it.note = Some("已還原社群身分與好友".into());
            }
            put(it);
        }
    }
    merge_report(b, now, &items)
}

fn merge_report(b: &Bundle, now: u64, items: &[Item]) -> Value {
    let ok = items.iter().all(|i| i.error.is_none());
    json!({
        "ok": ok,
        "kind": b.kind.name(), "kindLabel": b.kind.label(),
        "exportedAt": b.exported_at, "core": b.core,
        "importedAt": now,
        "items": items.iter().map(Item::json).collect::<Vec<_>>(),
    })
}

/// 報告的文字版（指令列、日誌）
pub fn report_text(r: &Value) -> String {
    let mut out = Vec::new();
    if let Some(e) = r.get("error").and_then(Value::as_str) {
        out.push(format!("匯入失敗：{e}"));
    }
    for i in r.get("items").and_then(Value::as_array).into_iter().flatten() {
        let n = |k: &str| i.get(k).and_then(Value::as_u64).unwrap_or(0);
        let mut parts = Vec::new();
        for (k, w) in [("added", "新增"), ("updated", "更新"), ("kept", "保留本機"), ("skipped", "略過")] {
            if n(k) > 0 {
                parts.push(format!("{w} {}", n(k)));
            }
        }
        if parts.is_empty() {
            parts.push("沒有變動".into());
        }
        let mut line = format!("{}：{}", i["label"].as_str().unwrap_or("?"), parts.join("、"));
        if let Some(note) = i.get("note").and_then(Value::as_str) {
            line.push_str(&format!("（{note}）"));
        }
        if let Some(e) = i.get("error").and_then(Value::as_str) {
            line.push_str(&format!("【錯誤：{e}】"));
        }
        out.push(line);
    }
    out.join("\n")
}

/// 預覽的文字版
pub fn preview_text(p: &Value) -> String {
    let mut out = vec![format!(
        "{}（黑潮 DNS {}，{} 匯出）",
        p["kindLabel"].as_str().unwrap_or("?"),
        p["core"].as_str().unwrap_or("?"),
        p["exportedAt"]
            .as_u64()
            .map(kuroshio_jobs::time::fmt_date_time)
            .unwrap_or_else(|| "?".into())
    )];
    for f in p["files"].as_array().into_iter().flatten() {
        out.push(format!(
            "  {}：{} {}",
            f["label"].as_str().unwrap_or("?"),
            f["count"],
            f["unit"].as_str().unwrap_or("")
        ));
    }
    if let Some(t) = p.pointer("/restore/text").and_then(Value::as_str) {
        out.push(t.to_string());
    }
    out.join("\n")
}

/// 管理 API 收到的檔案：檢查後放到 `import-pending.kuroshio`，等服務重新啟動時合併；回傳預覽。
/// 會解壓縮與寫檔：從 async 的處理函式呼叫時要放在 `spawn_blocking` 裡
pub fn stage_pending(loc: &Locations, bytes: &[u8], mode: Mode) -> Result<Value> {
    let b = Bundle::decode(bytes)?;
    // 入口跟檔案的種類要一致（3.5.3）：檔案不能自己選擇完整還原
    mode.check(b.kind)?;
    let p = loc.pending_file();
    // 狀態目錄放得下嗎（暫存檔 + 合併時的單一網域檔，抓兩倍）
    if let Some(free) = crate::space::free_bytes(&loc.state) {
        let need = bytes.len() as u64 * 2 + 256 * 1024;
        if free < need {
            anyhow::bail!(
                "狀態目錄空間不足：剩 {} KB，匯入這個檔案大約需要 {} KB",
                free / 1024,
                need.div_ceil(1024)
            );
        }
    }
    write_atomic(&p, bytes).with_context(|| format!("寫入 {} 失敗", p.display()))?;
    Ok(b.preview())
}

/// 合併失敗時留下的備份檔（下次啟動不會再自動合併，使用者可以拿去重新匯入）
pub fn failed_file(loc: &Locations) -> PathBuf {
    let mut s = loc.pending_file().into_os_string();
    s.push(".failed");
    PathBuf::from(s)
}

/// 啟動最前面：有等著合併的備份就合併。合併完就刪掉（免得每次啟動都重來）；
/// 有項目寫入失敗或檔案壞掉時改名成 `.failed` 留著，這次匯入的內容才不會整個不見
pub fn apply_pending(loc: &Locations) -> Option<Value> {
    let p = loc.pending_file();
    let bytes = std::fs::read(&p).ok()?;
    // 先改名再合併（3.7.2）：合併途中程式被結束（記憶體不夠、斷電）時，下次啟動不會又做一次、又停在同一個地方
    let f = failed_file(loc);
    let moved = std::fs::rename(&p, &f).is_ok();
    if moved {
        let half = json!({ "ok": false, "error": "合併途中程式中斷了，請重新匯入", "importedAt": now_ms(), "items": [] });
        if let Err(e) = write_json(&loc.last_file(), &half) {
            warn!("{e:#}");
        }
    }
    let p = if moved { &f } else { &p };
    let report = match Bundle::decode(&bytes) {
        Ok(b) => {
            let r = merge(loc, &b);
            info!("匯入{}完成：\n{}", b.kind.label(), report_text(&r));
            r
        }
        Err(e) => {
            warn!("匯入失敗：{e:#}");
            json!({ "ok": false, "error": format!("{e:#}"), "importedAt": now_ms(), "items": [] })
        }
    };
    if let Err(e) = write_json(&loc.last_file(), &report) {
        warn!("{e:#}");
    }
    if report["ok"] == false {
        warn!("匯入有項目失敗：備份檔留在 {}，可以修正後重新匯入", p.display());
    } else if let Err(e) = std::fs::remove_file(p) {
        warn!("無法刪除 {}：{e}", p.display());
    }
    Some(report)
}

/// `GET /api/backup/last-import`
pub fn last_import(loc: &Locations) -> Value {
    read_json(&loc.last_file()).unwrap_or(json!({ "none": true }))
}

/// 下載檔名：kuroshio-full-20261111.kuroshio
pub fn file_name(kind: Kind) -> String {
    let date = kuroshio_jobs::time::local_date_str(now_ms()).replace('-', "");
    format!("kuroshio-{}-{date}.kuroshio", kind.name())
}

/// 服務執行中：先把記憶體裡的狀態寫出（使用者自己按的，寫一次 Flash 沒關係），再從磁碟組出備份
pub fn export_running(st: &crate::app::AppState, kind: Kind) -> Result<Vec<u8>> {
    const WHAT: &str = "匯出備份";
    crate::mempeak::begin(WHAT);
    // 3.6.1：空間不夠時先請 CDN 讓位，再刪清單副本；3.6.3：登記之後再看一次（兩次合計最多 1 秒）
    let cdn = st.resolver.cdn();
    let deadline = crate::app::write_yield_deadline(crate::app::WRITE_YIELD_MAX);
    crate::app::yield_cdn_for_write(&st.persister, cdn.as_deref(), deadline);
    crate::app::stage_hot_names(&st.resolver, &st.persister, st.warm_names);
    crate::app::stage_sources(&st.persister, &st.snap_sources);
    crate::app::yield_cdn_for_pending(&st.persister, cdn.as_deref(), &st.snap_sources, deadline, false);
    if let Err(e) = st.persister.lock().unwrap().flush_all(crate::persist::now_secs()) {
        warn!("匯出前寫出快照失敗：{e}");
    }
    let r = export(&st.backup, kind);
    crate::allocator::collect_thread(WHAT);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 匯出再讀回來
    fn export(loc: &Locations, kind: Kind) -> Bundle {
        Bundle::decode(&super::export(loc, kind).unwrap()).unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kuroshio-backup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn wj(p: &Path, v: Value) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, serde_json::to_vec(&v).unwrap()).unwrap();
    }

    fn domain(name: &str, at: u64, hits: u64) -> Value {
        json!({ "name": name, "provider": "cloudflare", "firstSeen": 1000, "lastSeen": 2000, "hits": hits,
                "policy": "always", "v4": { "verdict": "ok", "at": at }, "xFuture": 1,
                "src": { "multiAt": 5, "alt": { "provider": "cloudfront", "last": 7 } } })
    }

    fn fill(dir: &Path) -> Locations {
        let loc = Locations::in_dir(dir);
        wj(
            &dir.join(DOMAINS),
            json!({ "savedAt": "x", "domains": [domain("a.example", 100, 7)] }),
        );
        wj(
            &dir.join(POOLS),
            json!({ "providers": { "cloudflare": { "v4": [{ "ip": "1.1.1.1", "ms": 3 }], "v6": [] } } }),
        );
        wj(&dir.join(V6), json!({ "providers": { "cloudflare": { "2606::1": { "ms": 2 } } } }));
        wj(&dir.join(HARVEST), json!({ "cloudflare": {} }));
        wj(&dir.join(STATS), json!({ "days": [] }));
        wj(
            &dir.join(UPSTREAMS),
            json!({ "generatedAt": "2026-11-10T00:00:00.000Z", "selected": ["udp://1.1.1.1"] }),
        );
        std::fs::write(dir.join(BLACKLIST), "# 註解\n9.9.9.9  # 汙染\n").unwrap();
        std::fs::write(dir.join(CUSTOM), "||ads.example^\n").unwrap();
        let c = dir.join("community");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("key.pem"), "-----BEGIN PRIVATE KEY-----\nabc\n").unwrap();
        wj(&c.join("peers.json"), json!({ "peers": [] }));
        std::fs::write(c.join("share.cbor"), [0xa0, 0xff, 0x00]).unwrap();
        loc
    }

    #[test]
    fn new_state_formats_export_and_import() {
        // 壓縮檔（.zst）與網域分片：匯出組回單一檔案格式；匯入寫成一般 JSON，分片作廢、等啟動時重新搬進去
        let d = tmp("zst");
        let st = d.join("state");
        std::fs::create_dir_all(st.join("cdn/domains")).unwrap();
        let pools = json!({ "providers": { "cloudflare": { "v4": [{ "ip": "104.16.0.1" }] } } });
        std::fs::write(
            statefile::zst_path(&st.join(POOLS)),
            statefile::compress(&serde_json::to_vec(&pools).unwrap()),
        )
        .unwrap();
        std::fs::write(
            st.join(kuroshio_cdn::db::MANIFEST),
            br#"{"format":"kuroshio-cdn-domains","version":1,"shards":2}"#,
        )
        .unwrap();
        for i in 0..2 {
            let names: Vec<&str> = ["a.example", "b.example", "c.example", "d.example"]
                .into_iter()
                .filter(|n| kuroshio_cdn::db::shard_of(n, 2) == i)
                .collect();
            let doms: Vec<Value> = names.iter().map(|n| domain(n, 1, 3)).collect();
            let raw = serde_json::to_vec(&json!({ "shard": i, "of": 2, "domains": doms })).unwrap();
            std::fs::write(
                statefile::zst_path(&st.join(kuroshio_cdn::db::shard_file(2, i))),
                statefile::compress(&raw),
            )
            .unwrap();
        }
        let loc = Locations::in_dir(&st);
        let b = export(&loc, Kind::Full);
        assert_eq!(b.files[POOLS].json().unwrap(), &pools);
        let doms = b.files[DOMAINS].json().unwrap()["domains"].as_array().unwrap().clone();
        assert_eq!(doms.len(), 4);
        assert_eq!(doms[0]["xFuture"], 1, "內容原樣保留");
        // 匯入到另一台已經分片的機器
        let mut inc = b.clone();
        inc.files
            .insert(DOMAINS.into(), Data::Json(json!({ "domains": [domain("e.example", 5, 1)] })));
        let r = merge(&loc, &inc);
        assert_eq!(r["ok"], true, "{r}");
        assert!(!st.join(kuroshio_cdn::db::SHARD_DIR).exists(), "分片作廢");
        let after = read_domains(&st).unwrap();
        assert_eq!(after["domains"].as_array().unwrap().len(), 5, "原本的 4 個 + 新的 1 個");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn share_leaves_out_own_domains() {
        let d = tmp("own");
        let mut loc = fill(&d);
        wj(
            &d.join(DOMAINS),
            json!({ "domains": [
                domain("time.example.net", 100, 1),
                domain("next.example.net", 100, 1),
                domain("example.net", 100, 1),
                domain("a.example", 100, 1),
                domain("www.notexample.net", 100, 1)
            ] }),
        );
        let cfg = kuroshio_config::build(&json!({ "domain": "dns.example.net" }));
        loc.own_bases = Locations::from_cfg(&cfg).own_bases;
        assert_eq!(loc.own_bases, vec!["example.net"]);
        let names = |b: &Bundle| -> Vec<String> {
            b.files[DOMAINS].json().unwrap()["domains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["name"].as_str().unwrap().to_string())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        let share = Bundle::decode(&export(&loc, Kind::Share).encode()).unwrap();
        assert_eq!(
            names(&share),
            vec!["a.example", "www.notexample.net"],
            "分享檔不含自己網域底下的名稱"
        );
        let full = Bundle::decode(&export(&loc, Kind::Full).encode()).unwrap();
        assert_eq!(names(&full).len(), 5, "完整備份全部保留");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// deSEC 註冊的狀態（3.6.0 P7：等待中有密碼、完成後有 token）不進完整備份、不進分享檔，也匯入不了
    #[test]
    fn desec_signup_state_is_never_exported() {
        let d = tmp("desec");
        let loc = fill(&d);
        let f = crate::dnsprov::desec_signup::FILE;
        wj(
            &d.join(f),
            json!({ "state": "done", "domain": "example.dedyn.io", "token": "TOKEN-never-exported" }),
        );
        for kind in [Kind::Full, Kind::Share] {
            let b = export(&loc, kind);
            assert!(!b.files.contains_key(f), "{}", kind.name());
            assert!(!String::from_utf8_lossy(&b.encode()).contains("TOKEN-never-exported"));
            let raw = decompress(&b.encode(), MAX_BYTES).unwrap();
            assert!(!String::from_utf8_lossy(&raw).contains("TOKEN-never-exported"), "{}", kind.name());
            assert!(!allowed(kind, f), "匯入時也不收");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn round_trip_full_and_share() {
        let d = tmp("rt");
        let loc = fill(&d);
        let full = export(&loc, Kind::Full);
        let b = Bundle::decode(&full.encode()).unwrap();
        assert_eq!(b.kind, Kind::Full);
        assert_eq!(b.files, full.files);
        let raw = super::export(&loc, Kind::Full).unwrap();
        let mut light = Bundle::decode_light(&raw).unwrap();
        light.exported_at = b.exported_at;
        assert_eq!(light.preview(), b.preview(), "只讀摘要的結果一樣");
        for k in [
            DOMAINS,
            POOLS,
            V6,
            HARVEST,
            STATS,
            UPSTREAMS,
            BLACKLIST,
            CUSTOM,
            "community/key.pem",
            "community/share.cbor",
        ] {
            assert!(b.files.contains_key(k), "完整備份有 {k}");
        }
        assert!(!b.files.keys().any(|k| k.starts_with(KEYS)), "金鑰目錄跟 community/ 同一個：不重複");
        assert_eq!(b.files["community/share.cbor"], Data::Bin(vec![0xa0, 0xff, 0x00]));
        assert_eq!(b.files[DOMAINS].json().unwrap()["domains"][0]["hits"], 7, "完整備份不去掉次數");

        let share = Bundle::decode(&export(&loc, Kind::Share).encode()).unwrap();
        assert_eq!(share.kind, Kind::Share);
        let keys: Vec<&str> = share.files.keys().map(String::as_str).collect();
        assert_eq!(keys, vec![DOMAINS, POOLS, V6], "分享檔不含上游評測與黑名單");
        assert!(
            allowed(Kind::Share, UPSTREAMS) && allowed(Kind::Share, BLACKLIST),
            "舊版分享檔照樣讀得進來"
        );
        let dom = &share.files[DOMAINS].json().unwrap()["domains"][0];
        for k in PRIVATE_DOMAIN_FIELDS {
            assert!(dom.get(k).is_none(), "分享檔沒有 {k}");
        }
        assert_eq!(dom["v4"]["at"], 100, "驗證結果保留");
        assert_eq!(dom["xFuture"], 1, "不認識的欄位保留");
        let p = share.preview();
        assert_eq!(p["kind"], "share");
        assert!(preview_text(&p).contains("CDN 網域驗證紀錄：1 個網域"));

        // 金鑰目錄在別的地方：放在 community-keys/
        let mut loc2 = loc.clone();
        loc2.key_dir = d.join("keys");
        std::fs::create_dir_all(&loc2.key_dir).unwrap();
        std::fs::write(loc2.key_dir.join("key.pem"), "K").unwrap();
        let f2 = export(&loc2, Kind::Full);
        assert_eq!(f2.files["community-keys/key.pem"], Data::Text("K".into()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rejects_bad_bundles() {
        let enc = |v: Value| zstd::bulk::compress(&serde_json::to_vec(&v).unwrap(), 3).unwrap();
        let base = |files: Value| json!({ "format": FORMAT, "version": 1, "kind": "full", "files": files });
        assert!(Bundle::decode(&enc(base(json!({})))).is_ok());
        assert!(Bundle::decode(b"not zstd").is_err());
        let e = Bundle::decode(&enc(json!({ "format": "other", "version": 1, "kind": "full", "files": {} }))).unwrap_err();
        assert!(e.to_string().contains("format"));
        let e = Bundle::decode(&enc(json!({ "format": FORMAT, "version": 2, "kind": "full", "files": {} }))).unwrap_err();
        assert!(e.to_string().contains("新版"));
        for bad in [
            "../etc/passwd",
            "/etc/passwd",
            "community/../../x",
            "community\\x",
            "C:/x",
            "community/sub/x",
            "community/.hidden",
            "unknown.json",
            "community-keys/other.pem",
        ] {
            let e = Bundle::decode(&enc(base(json!({ bad: { "text": "x" } })))).unwrap_err();
            assert!(e.to_string().contains("路徑"), "{bad}：{e}");
        }
        // 分享檔不能帶私人檔案
        let e = Bundle::decode(&enc(json!({ "format": FORMAT, "version": 1, "kind": "share",
            "files": { "custom-rules.txt": { "text": "x" } } })))
        .unwrap_err();
        assert!(e.to_string().contains("路徑"));
        // 型態不對
        assert!(Bundle::decode(&enc(base(json!({ DOMAINS: { "text": "x" } })))).is_err());
        assert!(Bundle::decode(&enc(base(json!({ "community/x.cbor": { "b64": "!!!" } })))).is_err());
        // 解壓後太大（壓縮炸彈）
        let big = vec![b' '; MAX_BYTES + 10];
        let e = Bundle::decode(&zstd::bulk::compress(&big, 3).unwrap()).unwrap_err();
        assert!(e.to_string().contains("太大"), "{e}");
        // 檔案本身太大
        assert!(Bundle::decode(&vec![0u8; MAX_BYTES + 1]).unwrap_err().to_string().contains("太大"));
    }

    #[test]
    fn merge_rules() {
        let src = tmp("src");
        let dst = tmp("dst");
        let sloc = fill(&src);
        // 來源：a 的驗證比較新、多一個 b；節點池多一個 IP 與一家；黑名單多一行；評測比較新
        wj(
            &src.join(DOMAINS),
            json!({ "domains": [domain("a.example", 500, 1), domain("b.example", 50, 3)] }),
        );
        wj(
            &src.join(POOLS),
            json!({ "providers": {
                "cloudflare": { "v4": [{ "ip": "1.1.1.1", "ms": 99 }, { "ip": "1.0.0.1" }], "v6": [{ "ip": "2606::2" }] },
                "fastly": { "v4": [{ "ip": "151.101.1.1" }] } } }),
        );
        wj(
            &src.join(V6),
            json!({ "providers": { "cloudflare": { "2606::1": { "ms": 99 }, "2606::3": {} } } }),
        );
        wj(
            &src.join(UPSTREAMS),
            json!({ "generatedAt": "2026-11-11T00:00:00.000Z", "selected": ["udp://8.8.8.8"] }),
        );
        std::fs::write(src.join(BLACKLIST), "9.9.9.9\n# 另一個\nhttps://bad.example/dns-query  # x\n").unwrap();
        std::fs::write(src.join(CUSTOM), "||ads.example^\n||track.example^\n").unwrap();
        std::fs::write(src.join(HOT), "[\"1|a.example\"]").unwrap();
        let full = Bundle::decode(&export(&sloc, Kind::Full).encode()).unwrap();

        // 目的地：a 的驗證比較舊（次數 42、policy never）、有自己的 c；自訂規則改過；社群身分已存在
        let dloc = Locations::in_dir(&dst);
        let mut a = domain("a.example", 100, 42);
        a["policy"] = json!("never");
        a["firstSeen"] = json!(500);
        a["lastSeen"] = json!(9000);
        a["xLocal"] = json!(true);
        wj(
            &dst.join(DOMAINS),
            json!({ "savedAt": "keep", "domains": [a, domain("c.example", 1, 1)] }),
        );
        wj(
            &dst.join(POOLS),
            json!({ "providers": { "cloudflare": { "v4": [{ "ip": "1.1.1.1", "ms": 3 }] } }, "savedAt": "L" }),
        );
        wj(&dst.join(V6), json!({ "providers": { "cloudflare": { "2606::1": { "ms": 2 } } } }));
        wj(
            &dst.join(UPSTREAMS),
            json!({ "generatedAt": "2026-11-10T00:00:00.000Z", "selected": [] }),
        );
        std::fs::write(dst.join(BLACKLIST), "# 本機\n9.9.9.9 # 本機註解\n").unwrap();
        std::fs::write(dst.join(CUSTOM), "# 我的\n||mine.example^\n").unwrap();
        wj(&dst.join(STATS), json!({ "local": true }));
        std::fs::create_dir_all(dst.join("community")).unwrap();
        std::fs::write(dst.join("community/key.pem"), "LOCAL").unwrap();

        let r = merge(&dloc, &full);
        assert_eq!(r["ok"], true, "{r}");
        let item = |f: &str| r["items"].as_array().unwrap().iter().find(|i| i["file"] == f).unwrap().clone();

        let doms = read_json(&dst.join(DOMAINS)).unwrap();
        assert_eq!(doms["savedAt"], "keep");
        let list = doms["domains"].as_array().unwrap();
        assert_eq!(list.len(), 3);
        let a = list.iter().find(|d| d["name"] == "a.example").unwrap();
        assert_eq!(a["v4"]["at"], 500, "比較新的驗證結果");
        assert_eq!(a["hits"], 42, "本機的次數");
        assert_eq!(a["policy"], "never", "本機的手動設定");
        assert_eq!((a["firstSeen"].as_u64(), a["lastSeen"].as_u64()), (Some(500), Some(9000)));
        assert_eq!(a["xLocal"], true, "本機的未知欄位保留");
        assert!(list.iter().any(|d| d["name"] == "b.example") && list.iter().any(|d| d["name"] == "c.example"));
        let di = item(DOMAINS);
        assert_eq!((di["added"].as_u64(), di["updated"].as_u64()), (Some(1), Some(1)));

        let pools = read_json(&dst.join(POOLS)).unwrap();
        let cf = &pools["providers"]["cloudflare"];
        assert_eq!(cf["v4"].as_array().unwrap().len(), 2);
        assert_eq!(cf["v4"][0]["ms"], 3, "本機的節點優先");
        assert_eq!(cf["v6"][0]["ip"], "2606::2");
        assert!(pools["providers"]["fastly"].is_object(), "本機沒有的業者加進來");
        assert_eq!(pools["savedAt"], "L");
        assert_eq!(item(POOLS)["added"], 3);

        let v6 = read_json(&dst.join(V6)).unwrap();
        assert_eq!(v6["providers"]["cloudflare"]["2606::1"]["ms"], 2);
        assert!(v6["providers"]["cloudflare"]["2606::3"].is_object());

        assert_eq!(
            read_json(&dst.join(UPSTREAMS)).unwrap()["selected"][0],
            "udp://8.8.8.8",
            "評測比較新"
        );

        let bl = std::fs::read_to_string(dst.join(BLACKLIST)).unwrap();
        assert!(bl.starts_with("# 本機\n9.9.9.9 # 本機註解\n"), "{bl}");
        assert_eq!(bl.matches("9.9.9.9").count(), 1);
        assert!(bl.contains("https://bad.example/dns-query  # x"));

        let cr = std::fs::read_to_string(dst.join(CUSTOM)).unwrap();
        assert!(cr.starts_with("# 我的\n||mine.example^\n"));
        assert!(cr.contains("# ── 從備份匯入（") && cr.contains("||ads.example^\n||track.example^"));
        assert_eq!(read_json(&dst.join(STATS)).unwrap()["local"], true, "統計本機已有，不覆蓋");
        assert!(dst.join(HOT).exists(), "本機沒有的才用");
        // 新機器自己產生了金鑰、但還沒有好友 → 換成備份的身分，原本的留一份
        assert_eq!(item("community")["note"], "已還原社群身分與好友");
        assert_ne!(std::fs::read_to_string(dst.join("community/key.pem")).unwrap(), "LOCAL");
        assert_eq!(
            std::fs::read_to_string(dst.join("community/key.pem.before-import")).unwrap(),
            "LOCAL"
        );
        assert!(report_text(&r).contains("CDN 網域驗證紀錄：新增 1、更新 1"));

        // 再匯入一次：都已經有了
        let r2 = merge(&dloc, &full);
        assert_eq!(item_of(&r2, DOMAINS)["added"], 0);
        assert_eq!(item_of(&r2, BLACKLIST)["added"], 0);
        assert_eq!(std::fs::read_to_string(dst.join(CUSTOM)).unwrap(), cr, "規則不會重複附加");

        // 已經有好友的機器：不覆蓋社群身分
        std::fs::write(dst.join("community/key.pem"), "HAS-FRIENDS").unwrap();
        wj(
            &dst.join("community/peers.json"),
            json!({ "peers": { "friend.example.net": { "rel": "friend" } } }),
        );
        let rf = merge(&dloc, &full);
        assert_eq!(item_of(&rf, "community")["note"], "這台已經有 1 位好友，社群身分沒有覆蓋");
        assert_eq!(std::fs::read_to_string(dst.join("community/key.pem")).unwrap(), "HAS-FRIENDS");

        // 舊的驗證結果不會蓋掉新的
        let mut old = full.clone();
        old.files
            .insert(DOMAINS.into(), Data::Json(json!({ "domains": [domain("a.example", 1, 0)] })));
        let r3 = merge(&dloc, &old);
        assert_eq!(item_of(&r3, DOMAINS)["kept"], 1);
        std::fs::remove_dir_all(&src).unwrap();
        std::fs::remove_dir_all(&dst).unwrap();
    }

    /// 分享檔是別人給的：裡面的驗證結果、節點、上游、黑名單都不能不經本機驗證就生效
    /// 3.7.2：分享檔的節點跟好友給的同一段程式：掃描分類裡的也算在範圍內、IPv4-mapped 轉成 IPv4、每家每家族一批 500
    #[test]
    fn share_nodes_follow_friend_rules() {
        let dst = tmp("sharenodes");
        let loc = Locations::in_dir(&dst);
        for d in ["ranges", "scan"] {
            std::fs::create_dir_all(dst.join("cdn").join(d)).unwrap();
        }
        std::fs::write(dst.join("cdn/ranges/cloudflare-ipv4.txt"), "104.16.0.0/13\n").unwrap();
        std::fs::write(dst.join("cdn/scan/cloudflare-ipv4-TW.txt"), "192.0.2.0/24\n").unwrap();
        // 舊格式的候選名單：原本的留著
        wj(&dst.join(HARVEST), json!({ "cloudflare": { "v4": { "104.16.0.9": 5 } } }));
        let n = |ip: &str| ("cloudflare".to_string(), ip.to_string());
        let mut nodes = vec![n("192.0.2.7"), n("::ffff:104.16.0.8"), n("104.16.0.9"), n("nope")];
        nodes.extend((0..600).map(|i| n(&format!("104.17.{}.{}", i / 250, i % 250))));
        let mut it = Item::new(POOLS);
        let h = merge_share_nodes(&loc, nodes, 77, &mut it).unwrap();
        assert_eq!((it.added, it.kept, it.skipped), (500, 1, 1 + 102));
        let v4 = &h["cloudflare"]["v4"];
        assert_eq!(
            (&v4["104.16.0.9"], &v4["192.0.2.7"], &v4["104.16.0.8"]),
            (&json!(5), &json!(77), &json!(77))
        );
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn share_import_is_untrusted() {
        let dst = tmp("evil");
        let loc = Locations::in_dir(&dst);
        // 本機：a 已驗證、節點池一個節點、自己的評測與黑名單、官方範圍
        let local_a = json!({ "name": "a.example", "provider": "cloudflare", "hits": 9, "lastSeen": 5,
            "v4": { "verdict": "ok", "ip": "104.16.0.1", "until": 9_999_999_999_999u64, "at": 100 } });
        wj(&dst.join(DOMAINS), json!({ "domains": [local_a.clone()] }));
        let local_pools = json!({ "providers": { "cloudflare": { "v4": [{ "ip": "104.16.0.1", "ms": 3 }] } } });
        wj(&dst.join(POOLS), local_pools.clone());
        let local_up = json!({ "generatedAt": "2026-01-01T00:00:00.000Z", "selected": ["udp://192.0.2.53"] });
        wj(&dst.join(UPSTREAMS), local_up.clone());
        std::fs::write(dst.join(BLACKLIST), "198.51.100.1\n").unwrap();
        std::fs::create_dir_all(dst.join("cdn/ranges")).unwrap();
        std::fs::write(dst.join("cdn/ranges/cloudflare-ipv4.txt"), "104.16.0.0/13\n").unwrap();
        std::fs::write(dst.join("cdn/ranges/cloudflare-ipv6.txt"), "2606:4700::/32\n").unwrap();

        let far = 9_999_999_999_999u64;
        let evil = json!({ "domains": [
            // 本機已有：比較「新」也不能蓋掉
            { "name": "a.example", "provider": "cloudflare", "policy": "always",
              "v4": { "verdict": "ok", "ip": "203.0.113.66", "until": far, "at": far } },
            // 新網域：帶了攻擊者的 IP、跨 CDN、ECS、手動策略、best
            { "name": "Bank.Example.", "provider": "cloudflare", "policy": "always", "best": "cross", "hits": 99999,
              "ips4": ["203.0.113.66"],
              "v4": { "verdict": "ok", "ip": "203.0.113.66", "ips": ["203.0.113.67"], "until": far, "at": far },
              "v6": { "verdict": "fail", "until": far },
              "cross4": { "verdict": "ok", "to": "akamai", "ips": ["203.0.113.68"], "until": far, "recheckAt": far },
              "ecs": { "verdict": "ok", "ips4": ["203.0.113.69"], "until": far },
              "base": { "ip": "203.0.113.70", "ok": true } },
            // 沒有通過的紀錄、不認識的業者、不像網域的名稱、不是物件 → 丟掉
            { "name": "nothing.example", "provider": "cloudflare", "v4": { "verdict": "fail", "until": far } },
            { "name": "x.example", "provider": "evil-cdn", "v4": { "verdict": "ok" } },
            { "name": "../../etc/passwd", "provider": "cloudflare", "v4": { "verdict": "ok" } },
            { "name": "localhost", "provider": "cloudflare", "v4": { "verdict": "ok" } },
            "junk", { "provider": "cloudflare" },
        ] });
        let mut files = BTreeMap::new();
        files.insert(DOMAINS.to_string(), Data::Json(evil));
        files.insert(
            POOLS.to_string(),
            Data::Json(json!({ "providers": {
                "cloudflare": { "v4": [{ "ip": "203.0.113.66", "ms": 0.1, "pop": "TPE" }, { "ip": "104.16.0.1" },
                                       { "ip": "104.17.5.5", "ms": 0.1 }, { "ip": "192.168.1.1" }, { "ip": "nope" }, {}],
                                "v6": [{ "ip": "2001:db8::66" }, { "ip": "2606:4700::6810:1" }],
                                "prefixes": { "TPE": ["203.0.113.0"] }, "tw48": ["2001:db8::/48"] },
                "evil-cdn": { "v4": [{ "ip": "104.16.9.9" }] } } })),
        );
        files.insert(
            V6.to_string(),
            Data::Json(json!({ "providers": { "cloudflare": { "2001:db8::67": { "ms": 1, "pop": "TPE" }, "2606:4700::6810:2": {} } } })),
        );
        files.insert(
            UPSTREAMS.to_string(),
            Data::Json(json!({ "generatedAt": "2099-01-01T00:00:00.000Z", "selected": ["https://evil.example/dns-query"] })),
        );
        files.insert(BLACKLIST.to_string(), Data::Text("192.0.2.53\n1.1.1.1\n8.8.8.8\n".into()));
        let b = Bundle {
            kind: Kind::Share,
            exported_at: 1,
            core: "x".into(),
            files,
        };
        let b = Bundle::decode(&b.encode()).unwrap();
        let r = merge(&loc, &b);
        assert_eq!(r["ok"], true, "{r}");

        // 網域：本機的 a 原封不動；新網域只剩名稱、業者與「已過期的通過」
        let doms = read_json(&dst.join(DOMAINS)).unwrap();
        let list = doms["domains"].as_array().unwrap();
        assert_eq!(list.len(), 2, "{doms}");
        assert_eq!(list[0], local_a);
        let bank = list[1].as_object().unwrap();
        assert_eq!(bank["name"], "bank.example");
        assert_eq!(bank["v4"], json!({ "verdict": "ok", "until": 0 }));
        let mut keys: Vec<&str> = bank.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["firstSeen", "lastSeen", "name", "provider", "v4"]);
        assert!(
            !serde_json::to_string(&doms).unwrap().contains("203.0.113."),
            "攻擊者的 IP 不能留下來"
        );
        let di = item_of(&r, DOMAINS);
        assert_eq!(
            (di["added"].as_u64(), di["kept"].as_u64(), di["skipped"].as_u64()),
            (Some(1), Some(1), Some(6))
        );

        // CDN 讀進來之後：這個網域是「還沒驗證」，不是「通過」
        let mut db = kuroshio_cdn::db::Db::new(1000);
        db.load_domains(&statefile::read(&dst.join(DOMAINS)).unwrap(), false).unwrap();
        assert!(
            statefile::zst_path(&dst.join(DOMAINS)).exists() && !dst.join(DOMAINS).exists(),
            "合併後的網域資料庫壓縮後寫入"
        );
        let e = db.get("bank.example").unwrap();
        let v = e.verdict(4).unwrap();
        assert!(v.is("ok") && !v.valid(now_ms()) && v.ip.is_none() && v.ips.is_none());
        assert!(e.verdict(6).is_none() && e.cross4.is_none() && e.ecs.is_none() && e.best.is_none());
        assert_eq!(e.policy(), kuroshio_cdn::db::Policy::Auto);
        assert!(e.ips4.is_empty());

        // 節點：節點池、永久 v6 不動；官方範圍內的才進候選名單
        assert_eq!(read_json(&dst.join(POOLS)).unwrap(), local_pools);
        assert!(!dst.join(V6).exists());
        let h = read_json(&dst.join(HARVEST)).unwrap();
        assert_eq!(
            h,
            json!({ "cloudflare": { "v4": { "104.17.5.5": h["cloudflare"]["v4"]["104.17.5.5"] },
            "v6": { "2606:4700::6810:1": h["cloudflare"]["v6"]["2606:4700::6810:1"],
                    "2606:4700::6810:2": h["cloudflare"]["v6"]["2606:4700::6810:2"] } } })
        );
        let mut db2 = kuroshio_cdn::db::Db::new(10);
        db2.load_harvest(&std::fs::read(dst.join(HARVEST)).unwrap()).unwrap();
        assert_eq!(db2.harvest_of("cloudflare", false).len(), 1);
        assert_eq!(db2.harvest_of("cloudflare", true).len(), 2);
        let pi = item_of(&r, POOLS);
        assert_eq!(
            (pi["added"].as_u64(), pi["kept"].as_u64(), pi["skipped"].as_u64()),
            (Some(2), Some(1), Some(5))
        );
        let vi = item_of(&r, V6);
        assert_eq!((vi["added"].as_u64(), vi["skipped"].as_u64()), (Some(1), Some(1)));

        // 上游與黑名單：完全不動
        assert_eq!(read_json(&dst.join(UPSTREAMS)).unwrap(), local_up);
        assert_eq!(std::fs::read_to_string(dst.join(BLACKLIST)).unwrap(), "198.51.100.1\n");
        assert_eq!(item_of(&r, UPSTREAMS)["added"], 0);
        assert_eq!(item_of(&r, BLACKLIST)["skipped"], 3);
        assert!(report_text(&r).contains("不匯入"));

        // 沒有官方範圍可以對照的機器：節點一個都不收
        let dst2 = tmp("evil2");
        let r2 = merge(&Locations::in_dir(&dst2), &b);
        assert_eq!(item_of(&r2, POOLS)["added"], 0);
        assert!(!dst2.join(HARVEST).exists() && !dst2.join(POOLS).exists());

        // 新網域有上限
        let many: Vec<Value> = (0..SHARE_MAX_DOMAINS + 10)
            .map(|i| json!({ "name": format!("d{i}.example"), "provider": "cloudflare", "v4": { "verdict": "ok" } }))
            .collect();
        let mut b3 = b.clone();
        b3.files = BTreeMap::from([(DOMAINS.to_string(), Data::Json(json!({ "domains": many })))]);
        let r3 = merge(&Locations::in_dir(&dst2), &b3);
        assert_eq!(item_of(&r3, DOMAINS)["added"], SHARE_MAX_DOMAINS as u64);
        assert_eq!(item_of(&r3, DOMAINS)["skipped"], 10);
        for d in [dst, dst2] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    fn item_of(r: &Value, f: &str) -> Value {
        r["items"].as_array().unwrap().iter().find(|i| i["file"] == f).unwrap().clone()
    }

    #[test]
    fn merge_into_empty_and_defaults() {
        let src = tmp("src2");
        let dst = tmp("dst2");
        let sloc = fill(&src);
        let dloc = Locations::in_dir(&dst);
        // 自訂規則還是預設內容 → 直接換成備份的
        std::fs::write(dst.join(CUSTOM), crate::filtering::DEFAULT_CUSTOM_RULES.replace('\n', "\r\n")).unwrap();
        let r = merge(&dloc, &export(&sloc, Kind::Full));
        assert_eq!(r["ok"], true);
        assert_eq!(std::fs::read_to_string(dst.join(CUSTOM)).unwrap(), "||ads.example^\n");
        // 社群：本機沒有身分 → 還原
        assert_eq!(item_of(&r, "community")["note"], "已還原社群身分與好友");
        assert!(dst.join("community/key.pem").exists() && dst.join("community/peers.json").exists());
        assert_eq!(std::fs::read(dst.join("community/share.cbor")).unwrap(), vec![0xa0, 0xff, 0x00]);
        assert!(dst.join(HARVEST).exists() && dst.join(STATS).exists());

        // 分享檔匯入空的機器：匯入時間記在 firstSeen；lastSeen = 0（這台還沒有人查過，
        // 每小時的複驗不會去驗證它，等有人查到才驗證）；沒有私人檔案
        let dst3 = tmp("dst3");
        let r = merge(&Locations::in_dir(&dst3), &export(&sloc, Kind::Share));
        assert_eq!(r["kind"], "share");
        let doms = read_json(&dst3.join(DOMAINS)).unwrap();
        assert!(doms["domains"][0]["firstSeen"].as_u64().unwrap() > 1_000_000_000_000);
        assert_eq!(doms["domains"][0]["lastSeen"].as_u64(), Some(0));
        assert!(doms["domains"][0].get("hits").is_none());
        assert!(!dst3.join(STATS).exists() && !dst3.join("community").exists() && !dst3.join(CUSTOM).exists());
        // 分享檔的節點池、上游、黑名單不會直接變成本機的
        assert!(!dst3.join(POOLS).exists() && !dst3.join(V6).exists());
        assert!(!dst3.join(UPSTREAMS).exists() && !dst3.join(BLACKLIST).exists());

        // 等著合併的檔案：合併後刪掉、結果存起來
        let dst4 = tmp("dst4");
        let l4 = Locations::in_dir(&dst4);
        let p = stage_pending(&l4, &export(&sloc, Kind::Share).encode(), Mode::Share).unwrap();
        assert_eq!(p["kind"], "share");
        assert!(stage_pending(&l4, b"junk", Mode::Share).is_err());
        assert_eq!(last_import(&l4)["none"], true);
        let r = apply_pending(&l4).unwrap();
        assert_eq!(r["ok"], true);
        assert!(!l4.pending_file().exists());
        assert_eq!(last_import(&l4)["importedAt"], r["importedAt"]);
        assert!(apply_pending(&l4).is_none());
        for d in [src, dst, dst3, dst4] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    /// 3.5.3：匯入的入口決定接受哪一種檔案，檔案不能自己選擇完整還原
    #[test]
    fn import_mode_follows_entry_not_file() {
        assert_eq!(Mode::parse(None), Some(Mode::Share), "沒帶參數當成分享");
        assert_eq!(Mode::parse(Some("")), Some(Mode::Share));
        assert_eq!(Mode::parse(Some("share")), Some(Mode::Share));
        assert_eq!(Mode::parse(Some("restore")), Some(Mode::Restore));
        assert_eq!(Mode::parse(Some("full")), None);
        assert_eq!(Mode::parse(Some("x")), None);

        let src = tmp("mode-src");
        let sloc = Locations::in_dir(&src);
        write_json(
            &src.join(UPSTREAMS),
            &json!({ "generatedAt": 5, "selected": [{ "id": "udp://192.0.2.53" }] }),
        )
        .unwrap();
        std::fs::write(src.join(CUSTOM), "||ads.example.com^\n").unwrap();
        let full = export(&sloc, Kind::Full).encode();
        let share = export(&sloc, Kind::Share).encode();

        let dst = tmp("mode-dst");
        let l = Locations::in_dir(&dst);
        let e = stage_pending(&l, &full, Mode::Share).unwrap_err().to_string();
        assert!(e.contains("完整備份") && e.contains("還原"), "{e}");
        assert!(!l.pending_file().exists(), "被拒絕的檔案不留著等合併");
        let e = stage_pending(&l, &share, Mode::Restore).unwrap_err().to_string();
        assert!(e.contains("分享檔"), "{e}");
        assert!(!l.pending_file().exists());

        let p = stage_pending(&l, &full, Mode::Restore).unwrap();
        assert_eq!(p["kind"], "full");
        assert!(l.pending_file().exists(), "還原入口照常");
        let r = &p["restore"];
        assert_eq!(r["count"], 2, "{r}");
        let labels: Vec<&str> = r["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["label"].as_str().unwrap())
            .collect();
        assert_eq!(labels, ["上游評測結果", "自訂過濾規則"]);
        assert!(r["text"].as_str().unwrap().contains("2 類"));
        let p = stage_pending(&l, &share, Mode::Share).unwrap();
        assert!(p.get("restore").is_none(), "分享檔沒有還原摘要");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    /// 3.7.2：合併途中被結束的，下次啟動不會自動再做一次；解壓上限依可用記憶體
    #[test]
    fn interrupted_import_is_not_repeated() {
        let d = tmp("interrupted");
        let loc = Locations::from_cfg(&kuroshio_config::with_overrides(&json!({ "system": { "persistDir": d } })));
        std::fs::write(loc.pending_file(), b"bad").unwrap();
        // 開始合併時就先改名：這時候斷電，留下的是 `.failed`
        assert_eq!(apply_pending(&loc).unwrap()["ok"], false);
        assert!(!loc.pending_file().exists() && failed_file(&loc).exists());
        assert!(apply_pending(&loc).is_none());
        assert_eq!(unpack_limit(None), MAX_BYTES);
        assert_eq!(unpack_limit(Some(10 << 20)), 8 << 20);
        assert_eq!(unpack_limit(Some(100 << 20)), 25 << 20);
        let _ = std::fs::remove_dir_all(&d);
    }
}
