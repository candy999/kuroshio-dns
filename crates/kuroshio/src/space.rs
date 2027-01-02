//! 儲存空間（規格 05 第 5.6 節）：寫快照前看狀態目錄所在的檔案系統還剩多少空間，
//! 掉到保留量 + 遲滯以下時依類別刪掉可以重建的檔案；核心累積的資料絕不自動刪除。
//!
//! | 類別 | 檔案 | 空間不足時 |
//! |---|---|---|
//! | 日誌（`Log`） | 日誌檔、`.log.old`、殘留的暫存檔 | 最先刪 |
//! | 可省略（`Optional`） | 過濾清單的本機副本（`filter-lists/`） | 其次：只是少了「不用重新下載」 |
//! | 可重建（`Rebuildable`） | 候選 IP、IP 網段分類、統計、常用網域、評測報表、下載的 CDN 範圍 | 其次（舊的、大的先刪），之後會重新學習 / 下載 |
//! | 核心（`Core`） | CDN 網域驗證紀錄、節點池、永久 IPv6 節點、社群身分 / 金鑰 / 好友、設定、自訂規則、黑名單、憑證、deSEC 註冊的狀態（`desec-signup.json`，不能重建的小檔）、其他不認識的檔案 | 絕不自動刪除 |
//!
//! 3.6.1：刪可省略、可重建的檔之前，先請 CDN 網域資料讓位（忘掉只問過一次、沒有驗證成功的網域，`Cdn::yield_space`）；
//! 這一輪有讓位、可用空間還在保留量以上時只刪日誌（`Persister::set_cdn_yielding`，規格 05 第 5.6 節）。

use std::path::{Path, PathBuf};
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// 最先刪
    Log = 0,
    /// 空間大方時才留的副本（刪掉只是要重新下載）
    Optional = 1,
    /// 可以重建
    Rebuildable = 2,
    /// 絕不自動刪除
    Core = 3,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Log => "log",
            Tier::Optional => "optional",
            Tier::Rebuildable => "rebuildable",
            Tier::Core => "core",
        }
    }
}

/// 狀態目錄裡的檔案（相對路徑，`/` 分隔）屬於哪一級；不認識的一律算核心（寧可不刪）
pub fn tier_of(rel: &str) -> Tier {
    let rel = rel.replace('\\', "/");
    let base = rel.trim_end_matches(".zst");
    if base.ends_with(".log") || base.ends_with(".log.old") || base.ends_with(".tmp") {
        return Tier::Log;
    }
    if base.starts_with("filter-lists/") {
        return Tier::Optional;
    }
    const REBUILDABLE: [&str; 12] = [
        "cdn/harvest.json",
        "cdn/ip-zone.json",
        // 自己收集的 CDN 節點（3.7.0）：丟了只是重新收集
        "cdn/ecs-nodes.json",
        "cdn/ecs-nodes6.json",
        // 網頁比較慢、先不用的節點（3.8.0）：丟了只是再比一次
        "cdn/web-check.json",
        // 線路與服務觀測的歷史（3.8.0）：丟了功能照常，歷史從零開始
        "cdn/linewatch.json",
        "cdn/linewatch-ext.json",
        "stats.json",
        "hot-names.json",
        "import-last.json",
        // 評測學習資料（3.5.0）：丟了只是重新學
        "benchmark-learn.json",
        // 惡意網站探測的樣本（3.5.1，幾 KB）：丟了下次下載清單時重抽
        "probe-sample.json",
    ];
    const REBUILDABLE_DIRS: [&str; 3] = ["benchmark/", "cdn/ranges/", "cdn/scan/"];
    if REBUILDABLE.contains(&base) || REBUILDABLE_DIRS.iter().any(|d| base.starts_with(d)) {
        return Tier::Rebuildable;
    }
    Tier::Core
}

/// 檔案系統的可用空間（bytes）；查不到時 None（當作空間足夠）
pub fn free_bytes(dir: &Path) -> Option<u64> {
    let mut p = dir.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return None;
        }
    }
    free_impl(&p)
}

/// 檔案系統的總大小（bytes）；查不到時 None
pub fn total_bytes(dir: &Path) -> Option<u64> {
    let mut p = dir.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return None;
        }
    }
    fs_impl(&p).map(|x| x.1)
}

/// 狀態分割區小於這個大小（bytes）才算「小 Flash」：CDN 網域資料的磁碟預算只在這種機器自動啟用
pub const SMALL_FS_BYTES: u64 = 64 << 20;
/// 小 Flash 上 CDN 網域資料最多佔檔案系統的百分之幾（`cdn.dbDiskBudgetKB` = `"auto"`；比例待 D3 實測，規格 11 的 Q3）
pub const CDN_DB_PERCENT: u64 = 30;
/// 磁碟預算的下限（KB）：算出來或填的比這個小就用這個（預算算錯也不會把累積的資料刪光）
pub const CDN_DB_BUDGET_MIN_KB: u64 = 512;

/// CDN 網域資料的磁碟預算（KB；0 = 不限、只受 `cdn.maxEntries`）。規格 05 第 5.7 節（3.5.0 C5）
///
/// - `setting`（`cdn.dbDiskBudgetKB`）是數字：0 = 關掉；其他照填的（下限 512 KB）。
/// - `"auto"`（預設）或沒寫：狀態目錄所在的檔案系統**小於 64 MB** 才啟用，預算＝總容量的 30%（下限 512 KB）；
///   64 MB 以上、或讀不到檔案系統大小（回 0 也算讀不到）＝不限。大磁碟（Windows、Docker、x86）完全不受影響。
pub fn cdn_db_budget_kb(setting: Option<&serde_json::Value>, fs_total: Option<u64>) -> u64 {
    if let Some(n) = kuroshio_config::num_or_auto(setting) {
        return if n == 0 { 0 } else { n.max(CDN_DB_BUDGET_MIN_KB) };
    }
    match fs_total {
        Some(t) if t > 0 && t < SMALL_FS_BYTES => (t / 100 * CDN_DB_PERCENT / 1024).max(CDN_DB_BUDGET_MIN_KB),
        _ => 0,
    }
}

fn free_impl(p: &Path) -> Option<u64> {
    fs_impl(p).map(|x| x.0)
}

/// （可用，總大小）
#[cfg(unix)]
fn fs_impl(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c 是以 NUL 結尾的路徑，s 是可寫的 statvfs 結構
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut s) };
    let f = s.f_frsize as u64;
    (r == 0).then(|| ((s.f_bavail as u64).saturating_mul(f), (s.f_blocks as u64).saturating_mul(f)))
}

#[cfg(windows)]
fn fs_impl(p: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    // SAFETY: w 以 0 結尾；最後一個輸出參數可以是 null
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, std::ptr::null_mut()) };
    (ok != 0).then_some((avail, total))
}

#[cfg(not(any(unix, windows)))]
fn fs_impl(_: &Path) -> Option<(u64, u64)> {
    None
}

/// 一個可以刪的檔案
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub path: PathBuf,
    /// 相對於狀態目錄（外部登記的檔案是完整路徑）
    pub rel: String,
    pub tier: Tier,
    pub size: u64,
    /// 修改時間（Unix 秒）
    pub mtime: u64,
}

static REGISTERED: std::sync::Mutex<Vec<(PathBuf, Tier)>> = std::sync::Mutex::new(Vec::new());

/// 狀態目錄以外、空間不足時可以刪的檔（例如 Windows 的日誌檔；由寫它的模組登記）
pub fn register(path: PathBuf, tier: Tier) {
    let mut r = REGISTERED.lock().unwrap_or_else(|e| e.into_inner());
    if !r.iter().any(|(p, _)| *p == path) {
        r.push((path, tier));
    }
}

/// 清掉上一次被強制結束時留下的暫存檔（3.6.10）；回傳刪了幾個、共幾 bytes。
///
/// 只能在行程剛啟動、還沒有開始寫快照時呼叫。暫存檔還沒改名、從來不會被讀回來，刪掉不會少資料；
/// 不刪也會在下次寫同一份時蓋掉，只是先佔著 Flash。
/// 檔名帶行程編號的（`x.json.1234.tmp`）不碰：可能是同時在跑的指令（例如手動評測）正在寫的
pub fn clean_stale_tmp(dir: &Path) -> (usize, u64) {
    let (mut n, mut bytes) = (0, 0);
    for c in candidates_in(dir, &[]) {
        let Some(base) = c.rel.strip_suffix(".tmp") else { continue };
        let by_pid = base
            .rsplit_once('.')
            .is_some_and(|(_, x)| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()));
        if !by_pid && std::fs::remove_file(&c.path).is_ok() {
            n += 1;
            bytes += c.size;
        }
    }
    (n, bytes)
}

/// 列出狀態目錄（最多往下 4 層）與外部登記的檔案裡可以刪的（日誌、可重建），依刪除順序排好：
/// 先日誌、再可重建；同一級裡舊的先刪，一樣舊的大的先刪
pub fn candidates(dir: &Path, extra: &[(PathBuf, Tier)]) -> Vec<Candidate> {
    let mut all: Vec<(PathBuf, Tier)> = extra.to_vec();
    all.extend(REGISTERED.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned());
    candidates_in(dir, &all)
}

fn candidates_in(dir: &Path, extra: &[(PathBuf, Tier)]) -> Vec<Candidate> {
    fn walk(base: &Path, d: &Path, depth: u32, out: &mut Vec<Candidate>) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                if depth < 4 {
                    walk(base, &p, depth + 1, out);
                }
                continue;
            }
            let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            let tier = tier_of(&rel);
            if tier == Tier::Core {
                continue;
            }
            out.push(Candidate {
                mtime: mtime_secs(&m),
                size: m.len(),
                path: p,
                rel,
                tier,
            });
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, 0, &mut out);
    for (p, tier) in extra {
        if *tier == Tier::Core || out.iter().any(|c| &c.path == p) {
            continue;
        }
        if let Some(m) = std::fs::metadata(p).ok().filter(|m| m.is_file()) {
            out.push(Candidate {
                path: p.clone(),
                rel: p.to_string_lossy().into_owned(),
                tier: *tier,
                size: m.len(),
                mtime: mtime_secs(&m),
            });
        }
    }
    out.sort_by(|a, b| a.tier.cmp(&b.tier).then(a.mtime.cmp(&b.mtime)).then(b.size.cmp(&a.size)));
    out
}

fn mtime_secs(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 依序刪檔，直到 `enough()` 成立或沒有可刪的；回傳刪掉的檔案（相對路徑）與釋出的 bytes
pub fn free_up(list: Vec<Candidate>, mut enough: impl FnMut(u64) -> bool) -> (Vec<String>, u64) {
    let mut freed = 0u64;
    let mut gone = Vec::new();
    for c in list {
        if enough(freed) {
            break;
        }
        debug_assert!(c.tier != Tier::Core);
        match std::fs::remove_file(&c.path) {
            Ok(()) => {
                info!(
                    "儲存空間不足：刪除{}檔案 {}（{} KB）",
                    match c.tier {
                        Tier::Log => "日誌",
                        Tier::Optional => "可省略的",
                        _ => "可重建的",
                    },
                    c.rel,
                    c.size.div_ceil(1024)
                );
                freed += c.size;
                gone.push(c.rel);
            }
            Err(e) => warn!("儲存空間不足，刪除 {} 失敗：{e}", c.rel),
        }
    }
    (gone, freed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.6.10：啟動時清掉強制結束留下的暫存檔；正式的檔、帶行程編號的不碰
    #[test]
    fn stale_tmp_cleaned_at_start() {
        let dir = std::env::temp_dir().join(format!("kuroshio-stale-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("cdn/domains")).unwrap();
        let w = |n: &str| std::fs::write(dir.join(n), b"1234").unwrap();
        let keep = ["cdn/domains/256-000.json.zst", "stats.json", "benchmark-learn.json.1234.tmp"];
        let gone = [
            "cdn/domains/256-000.json.zst.tmp",
            "cdn/domains/256-001.json.zst.tmp",
            "stats.json.tmp",
        ];
        keep.iter().chain(&gone).for_each(|n| w(n));
        assert_eq!(clean_stale_tmp(&dir), (3, 12));
        assert!(keep.iter().all(|n| dir.join(n).exists()), "正式的檔、別的指令正在寫的不碰");
        assert!(gone.iter().all(|n| !dir.join(n).exists()));
        assert_eq!(clean_stale_tmp(&dir), (0, 0));
        assert_eq!(clean_stale_tmp(&dir.join("沒有這個目錄")), (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiers() {
        assert_eq!(tier_of("kuroshio.log"), Tier::Log);
        assert_eq!(tier_of("kuroshio.log.old"), Tier::Log);
        assert_eq!(tier_of("cdn/pools.tmp"), Tier::Log);
        assert_eq!(tier_of("cdn/harvest.json.zst"), Tier::Rebuildable);
        assert_eq!(tier_of("filter-lists/0a1b2c3d.txt.zst"), Tier::Optional);
        assert_eq!(tier_of("filter-lists/index.json"), Tier::Optional);
        assert_eq!(tier_of("cdn/ip-zone.json"), Tier::Rebuildable);
        assert_eq!(tier_of("cdn/ecs-nodes.json.zst"), Tier::Rebuildable);
        assert_eq!(tier_of("cdn/linewatch.json.zst"), Tier::Rebuildable);
        assert_eq!(tier_of("stats.json"), Tier::Rebuildable);
        assert_eq!(tier_of("benchmark/2026-11-11/report.json"), Tier::Rebuildable);
        assert_eq!(tier_of("benchmark-learn.json.zst"), Tier::Rebuildable);
        assert_eq!(tier_of("benchmark-learn.json"), Tier::Rebuildable);
        assert_eq!(tier_of("probe-sample.json"), Tier::Rebuildable, "探測樣本丟了下次下載清單時重抽");
        for core in [
            "cdn-domains.json",
            "cdn/domains/16-003.json.zst",
            "cdn/domains/manifest.json",
            "cdn/pools.json.zst",
            "cdn/v6-nodes.json",
            "community/peers.json",
            "community-keys/key.pem",
            "upstreams.json",
            "blacklist.txt",
            "custom-rules.txt",
            "acme/cert.pem",
            // 3.6.0 P7：等驗證信時的密碼、註冊拿到的 token。刪掉就要重新註冊
            "desec-signup.json",
            "something-new.bin",
        ] {
            assert_eq!(tier_of(core), Tier::Core, "{core}");
        }
        assert!(Tier::Log < Tier::Optional && Tier::Optional < Tier::Rebuildable && Tier::Rebuildable < Tier::Core);
    }

    #[test]
    fn deletion_order_and_core_kept() {
        let d = std::env::temp_dir().join(format!("kuroshio-space-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("cdn/domains")).unwrap();
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let put = |rel: &str, n: usize| {
            std::fs::write(d.join(rel), vec![b'x'; n]).unwrap();
            std::fs::File::options()
                .write(true)
                .open(d.join(rel))
                .unwrap()
                .set_modified(t)
                .unwrap();
        };
        put("cdn/domains/16-000.json.zst", 9000);
        put("cdn/pools.json.zst", 9000);
        put("community-keys.pem", 9000);
        put("stats.json", 3000);
        put("cdn/harvest.json.zst", 5000);
        put("x.log.old", 100);
        let ext = d.join("outside.log");
        std::fs::write(&ext, vec![b'y'; 200]).unwrap();
        let list = candidates(&d, &[(ext.clone(), Tier::Log), (d.join("cdn/pools.json.zst"), Tier::Core)]);
        let tiers: Vec<Tier> = list.iter().map(|c| c.tier).collect();
        assert_eq!(
            tiers,
            vec![Tier::Log, Tier::Log, Tier::Rebuildable, Tier::Rebuildable],
            "日誌先、可重建其次、核心不列"
        );
        // 一樣舊的時候大的先刪
        assert_eq!(list[2].rel, "cdn/harvest.json.zst");
        // 要 250 bytes：刪兩個日誌就夠，不動可重建的
        let (gone, freed) = free_up(list, |f| f >= 250);
        assert_eq!(gone.len(), 2);
        assert_eq!(freed, 300);
        assert!(d.join("stats.json").exists() && d.join("cdn/harvest.json.zst").exists());
        // 要很多：可重建的全刪，核心一個都不刪
        let (gone, _) = free_up(candidates(&d, &[]), |_| false);
        assert_eq!(gone.len(), 2);
        for core in ["cdn/domains/16-000.json.zst", "cdn/pools.json.zst", "community-keys.pem"] {
            assert!(d.join(core).exists(), "核心資料 {core} 不能刪");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// 3.5.0 C5：CDN 網域資料的磁碟預算。只在小 Flash 自動啟用；讀不到大小不啟用；有下限；0 = 關
    #[test]
    fn budget_auto_from_fs_total() {
        use serde_json::json;
        let auto = json!("auto");
        let mb = |x: f64| Some((x * 1024.0 * 1024.0) as u64);
        // D3：7.5 MB → 30% ≈ 2.2 MB
        let kb = cdn_db_budget_kb(Some(&auto), mb(7.5));
        assert!((2200..=2310).contains(&kb), "{kb}");
        assert_eq!(cdn_db_budget_kb(None, mb(7.5)), kb, "沒寫 = auto");
        // 64 MB 以上不限（大磁碟不受影響）
        assert_eq!(cdn_db_budget_kb(Some(&auto), mb(64.0)), 0);
        assert_eq!(cdn_db_budget_kb(Some(&auto), Some(500 << 30)), 0);
        assert!(cdn_db_budget_kb(Some(&auto), mb(63.9)) > 19_000);
        // 讀不到（或回 0）：不啟用
        assert_eq!(cdn_db_budget_kb(Some(&auto), None), 0);
        assert_eq!(cdn_db_budget_kb(Some(&auto), Some(0)), 0);
        // 下限 512 KB：很小的分割區、填太小的數字
        assert_eq!(cdn_db_budget_kb(Some(&auto), mb(1.0)), 512);
        assert_eq!(cdn_db_budget_kb(Some(&json!(100)), mb(7.5)), 512);
        // 填數字：照填的（大磁碟也可以自己設）；UCI 來的字串數字也算
        assert_eq!(cdn_db_budget_kb(Some(&json!(3000)), Some(500 << 30)), 3000);
        assert_eq!(cdn_db_budget_kb(Some(&json!("3000")), None), 3000);
    }

    /// `cdn.dbDiskBudgetKB: 0` 關掉（不管檔案系統多小）
    #[test]
    fn budget_zero_disables() {
        use serde_json::json;
        assert_eq!(cdn_db_budget_kb(Some(&json!(0)), Some(7 << 20)), 0);
        assert_eq!(cdn_db_budget_kb(Some(&json!("0")), Some(7 << 20)), 0);
    }

    #[test]
    fn free_space_probe() {
        let f = free_bytes(&std::env::temp_dir().join("does/not/exist/yet"));
        assert!(f.is_some_and(|b| b > 0), "{f:?}");
    }
}
