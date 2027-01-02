//! 狀態快照寫入（規格 05 第 5 節）：保護 Flash 壽命，但該存的一定存
//!
//! - 資料平常放記憶體，`stage()` 只是登記「這份資料最新的內容」。
//! - `flush()` 依最短間隔與每日寫入量決定要不要真的寫：每日寫入量是「節奏目標」，
//!   超過就延後——但絕不超過「最久未存」上限（`system.persistMaxAgeHours`，Flash 上最多 24 小時）：
//!   有變動的資料從第一次變動起算，放到上限就不管今天寫了多少，一定寫出去。
//! - 最短間隔跟著記憶體走：記憶體越多、留在記憶體裡越久（寫得越少、重複的變動合併）；
//!   記憶體吃緊時提早寫出去，把記憶體裡的待寫內容放掉（`effective_interval`）。
//! - 只有計數變動的檔（`Opts::lazy`，例如 CDN 分片裡的查詢次數）不單獨觸發寫入，只在到了最久未存上限時寫。
//! - 內容沒變不寫；寫入用暫存檔 + fsync + 改名，斷電不會留下半個檔案。
//! - 大檔可以壓縮（`set_compress`）：存成 `名稱.zst`，讀的時候兩種格式都接受，寫出壓縮檔後刪掉舊的一般 JSON。
//! - 儲存空間跟記憶體同一個想法（規格 05 第 5.6 節）：檔案系統留一段**保留空間**（[`StorageReserve`]，
//!   `system.storageReserveMB` / `system.storageReservePercent`，0 = 自動）。空間在「保留 + 遲滯」以上時，
//!   可重建、可省略的資料（統計、候選 IP、過濾清單的本機副本……）大方留在磁碟上，重開機更快、少重新下載；
//!   空間掉到「保留 + 遲滯」以下就依序刪日誌 → 可省略 → 可重建（舊的、大的先刪）；還是不夠就只寫核心資料，
//!   其他的留在記憶體等下次。核心累積的資料絕不自動刪除。
//! - 關機時不管間隔與每日寫入量，在時限內把有變動的寫出去：重要變動先寫（小檔先），只有計數變動的排在後面、
//!   只用時限的一半（3.5.0 C5）；管理介面的「立即儲存」（`flush_all()`）全部寫。
//! - 很大的檔（CDN 網域分片）用串流：登記的只是「怎麼產生內容」，
//!   要寫的那一刻才邊序列化邊寫進暫存檔，整份內容不會放在記憶體裡（等寫入間隔的期間也不會）。

use crate::space::{self, Tier};
use crate::sysinfo::{Pressure, StorageClass};
use kuroshio_cdn::statefile;
use serde_json::{json, Value};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::Hasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// Flash 上「最久未存」的上限（小時）
pub const MAX_AGE_HOURS_CAP: u64 = 24;
/// 記憶體充裕（可用 ≥ 這麼多 MB）：變動留到最久未存上限才寫
pub const MEM_PLENTY_MB: u64 = 256;
/// 記憶體普通（可用 ≥ 這麼多 MB）：間隔拉長到上限的一半
pub const MEM_MEDIUM_MB: u64 = 96;
const MB: u64 = 1 << 20;

/// 儲存空間的保留量（規格 05 第 5.6 節）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageReserve {
    pub bytes: u64,
    pub auto: bool,
    pub how: String,
}

impl StorageReserve {
    /// 遲滯：保留量的一半，至少 1 MB。可省略 / 可重建的資料只在「保留 + 遲滯」以上才寫、以下就刪
    pub fn margin(&self) -> u64 {
        (self.bytes / 2).max(MB)
    }
    /// 可省略 / 可重建的資料要留下的空間（保留 + 遲滯）
    pub fn keep_line(&self) -> u64 {
        self.bytes + self.margin()
    }
}

/// 決定儲存空間的保留量（純函式）。
///
/// 使用者設定：`system.storageReserveMB`、`system.storageReservePercent`（檔案系統大小的百分比，最多 90%）、
/// 舊的 `system.minFreeKB`，有填的取最大。都沒填（0）就自動：
/// - Flash（OpenWrt 的 jffs2 / ubifs overlay、SD 卡、eMMC）：max(1 MB, 檔案系統 10%（最多 64 MB）, 最大一份待寫 × 2)。
///   jffs2 的垃圾回收要有空的抹除區塊才能搬資料（核心預設保留約 5 個區塊給回收，NOR 每塊 64–256 KB），
///   空間太滿時寫入會越來越慢、甚至失敗；ubifs 回報的可用空間是估計值（壓縮率不定）。另外要留給
///   `opkg install`（一般套件 100–500 KB）與改設定檔。
/// - 記憶體（tmpfs）：max(1 MB, 10%（最多 64 MB）, 最大待寫 × 2)——tmpfs 用的是記憶體，記憶體另外由記憶體控制管。
/// - 硬碟、SSD、Windows：max(256 MB, 2%（最多 1 GB）, 最大待寫 × 2)：系統更新、分頁檔、暫存檔都要空間，
///   幾 MB 的狀態檔不該跟它們搶。
/// - 一律不超過檔案系統的一半。
pub fn storage_reserve(
    class: StorageClass,
    total: Option<u64>,
    user_mb: u64,
    user_pct: u64,
    min_free_kb: u64,
    largest_pending: u64,
) -> StorageReserve {
    let pct = user_pct.min(90);
    let user = (user_mb * MB)
        .max(total.map(|t| t / 100 * pct).unwrap_or(0))
        .max(min_free_kb * 1024);
    if user > 0 {
        let mut parts = Vec::new();
        if user_mb > 0 {
            parts.push(format!("{user_mb} MB"));
        }
        if pct > 0 {
            parts.push(format!("{pct}%"));
        }
        if min_free_kb > 0 {
            parts.push(format!("minFreeKB {min_free_kb}"));
        }
        return StorageReserve {
            bytes: user,
            auto: false,
            how: format!("設定：max({})", parts.join(", ")),
        };
    }
    let (floor, pct_of, cap, how) = match class {
        StorageClass::Flash => (MB, 10, 64 * MB, "自動（Flash）：max(1 MB, 10%, 最大待寫 × 2)"),
        StorageClass::Ram => (MB, 10, 64 * MB, "自動（tmpfs）：max(1 MB, 10%, 最大待寫 × 2)"),
        StorageClass::Disk => (256 * MB, 2, 1024 * MB, "自動（硬碟）：max(256 MB, 2%, 最大待寫 × 2)"),
    };
    let by_pct = total.map(|t| (t / 100 * pct_of).min(cap)).unwrap_or(0);
    let mut bytes = floor.max(by_pct).max(largest_pending * 2);
    if let Some(t) = total.filter(|t| *t > 0) {
        bytes = bytes.min(t / 2);
    }
    StorageReserve {
        bytes,
        auto: true,
        how: how.into(),
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub class: StorageClass,
    /// 同一個檔案兩次寫入的最短間隔（秒；記憶體充裕時會再拉長，見 `effective_interval`）
    pub min_interval: u64,
    /// 間隔是自動決定的（`system.persistIntervalMin` = 0）：才會跟著記憶體調整
    pub auto_interval: bool,
    /// 每天寫入 Flash 的節奏目標（bytes，只對 Flash 有效）：超過就延後，但不超過 `max_age`
    pub daily_budget: u64,
    /// 有變動的資料最久放多久一定寫出（秒）
    pub max_age: u64,
    /// 儲存保留量的使用者設定（MB、百分比、舊的 minFreeKB；全 0 = 自動，見 [`storage_reserve`]）
    pub reserve_mb: u64,
    pub reserve_pct: u64,
    pub min_free_kb: u64,
}

impl Policy {
    /// 依設定與儲存類型決定（`interval_min` = 0 表示自動，再依記憶體拉長，見 [`effective_interval`]）。最久未存預設 24 小時
    pub fn new(class: StorageClass, interval_min: u64, budget_kb: u64) -> Policy {
        let auto = match class {
            StorageClass::Flash => 6 * 60,
            StorageClass::Ram | StorageClass::Disk => 10,
        };
        let mut minutes = if interval_min > 0 { interval_min } else { auto };
        if class == StorageClass::Flash {
            minutes = minutes.max(60); // Flash 上至少間隔 1 小時，避免設成每分鐘寫
        }
        Policy {
            class,
            min_interval: minutes * 60,
            auto_interval: interval_min == 0,
            daily_budget: budget_kb * 1024,
            max_age: 0,
            reserve_mb: 0,
            reserve_pct: 0,
            min_free_kb: 0,
        }
        .with_max_age_hours(MAX_AGE_HOURS_CAP)
    }

    /// 最久未存（小時，`system.persistMaxAgeHours`）：Flash 上 1–24 小時；
    /// 硬碟 / 記憶體照舊（最短間隔一到就寫，所以上限就是最短間隔）
    pub fn with_max_age_hours(mut self, hours: u64) -> Policy {
        self.max_age = match self.class {
            StorageClass::Flash => {
                let h = if hours == 0 {
                    MAX_AGE_HOURS_CAP
                } else {
                    hours.clamp(1, MAX_AGE_HOURS_CAP)
                };
                h * 3600
            }
            StorageClass::Ram | StorageClass::Disk => self.min_interval,
        };
        self
    }

    /// 儲存保留量（`system.storageReserveMB`、`system.storageReservePercent`、舊的 `system.minFreeKB`；全 0 = 自動）
    pub fn with_storage_reserve(mut self, mb: u64, pct: u64, min_free_kb: u64) -> Policy {
        self.reserve_mb = mb;
        self.reserve_pct = pct;
        self.min_free_kb = min_free_kb;
        self
    }
}

/// 記憶體狀況（記憶體監看量到的；保留量見規格 09）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mem {
    pub total: Option<u64>,
    pub avail: Option<u64>,
    /// 系統保留量（規格 09）
    pub reserve: u64,
}

impl Mem {
    pub const UNKNOWN: Mem = Mem {
        total: None,
        avail: None,
        reserve: 0,
    };

    /// 跟整個程式的壓力訊號同一條公式；刻意不看 PSI 與「於事無補」（不足時會跳過每日寫入上限，
    /// 別的程式在等記憶體不該讓 Flash 多寫）
    pub fn pressure(&self) -> Pressure {
        self.avail
            .map_or(Pressure::Normal, |a| crate::memgov::pressure_by_avail(a, self.reserve))
    }

    /// 保留量以上還有多少（MB）
    pub fn headroom_mb(&self) -> Option<u64> {
        self.avail.map(|a| a.saturating_sub(self.reserve) >> 20)
    }
}

/// 實際使用的最短間隔（秒）：只看（儲存類型、設定的間隔、最久未存、記憶體）的純函式（規格 05 第 5.3 節）
///
/// - 記憶體不足（`Critical`：可用 < 保留量一半）：0，下一輪就寫，寫完放掉記憶體裡的待寫內容；
///   一直不足時，寫過一次的同一份之後最多每小時一次（3.7.2）
/// - 記憶體偏低（`Low`：保留 + 遲滯以內）：最多 1 小時
/// - Flash、自動間隔：保留量以上還有 ≥ 256 MB → 最久未存上限；≥ 96 MB → 上限的一半（但不短於預設間隔）；其他 → 預設間隔
/// - 使用者自己設定的間隔、硬碟 / 記憶體：照設定
/// - 一律不超過最久未存上限
pub fn effective_interval(p: &Policy, mem: Mem) -> u64 {
    let base = match mem.pressure() {
        Pressure::Critical => return 0,
        Pressure::Low => p.min_interval.min(3600),
        Pressure::Normal if p.class == StorageClass::Flash && p.auto_interval => match mem.headroom_mb() {
            Some(a) if a >= MEM_PLENTY_MB => p.max_age,
            Some(a) if a >= MEM_MEDIUM_MB => p.min_interval.max(p.max_age / 2),
            _ => p.min_interval,
        },
        Pressure::Normal => p.min_interval,
    };
    base.min(p.max_age.max(1))
}

/// 邊產生邊寫出內容（寫進 `Write`；失敗就回傳錯誤，暫存檔會被丟掉）
pub type StreamFn = Arc<dyn Fn(&mut dyn Write) -> std::io::Result<()> + Send + Sync>;

/// 一份快照的內容
#[derive(Clone)]
pub enum Snapshot {
    Bytes(Vec<u8>),
    /// 要寫的時候才產生（大檔用）
    Stream(StreamFn),
}

/// 登記時的選項
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opts {
    /// 只有計數之類不重要的變動：不單獨觸發寫入，到了最久未存上限（或關機）才寫
    pub lazy: bool,
    /// 沒寫到的話很快會再學到的變動（只有新看到的網域、IP）：平常照樣寫，關機時排在其他重要變動之後（3.6.9）
    pub relearn: bool,
    /// 這些檔都寫好（沒有待寫內容）之後才能寫這一份（例如分片清單要等分片）
    pub after: Vec<String>,
    /// 這一份寫好之後要刪掉的舊檔（相對路徑；一般與 .zst 都刪）
    pub retire: Vec<String>,
}

enum Data {
    /// （內容雜湊，內容）
    Bytes(u64, Vec<u8>),
    Stream(StreamFn),
}

struct Pending {
    data: Data,
    /// 第一次出現還沒寫出的變動的時間（Unix 秒）
    since: u64,
    opts: Opts,
}

#[derive(Default)]
struct Entry {
    written_hash: Option<u64>,
    written_at: u64,
    /// 上次寫入在磁碟上的大小（串流的快照寫之前不知道大小，用它估算）
    written_size: u64,
    pending: Option<Pending>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub day: u64,
    pub bytes_today: u64,
    pub writes_today: u64,
    /// 昨天（UTC）寫了多少
    pub bytes_yesterday: u64,
    pub deferred: u64,
    pub pending: usize,
    /// 因為到了最久未存上限而寫（不然會再等）的次數（啟動以來）
    pub forced_by_age: u64,
    /// 可用空間（上次查到的，bytes）
    pub free_bytes: Option<u64>,
    /// 空間不足（上次檢查時）
    pub low_space: bool,
    /// 因為空間不足刪掉的檔案大小合計（啟動以來）
    pub freed_bytes: u64,
    /// 因為空間不足沒寫的次數（啟動以來）
    pub skipped: u64,
}

type FreeProbe = Box<dyn Fn(&Path) -> Option<u64> + Send>;
type CompressFn = Box<dyn Fn(&str) -> bool + Send>;

pub struct Persister {
    dir: PathBuf,
    policy: Policy,
    entries: HashMap<String, Entry>,
    stats: Stats,
    mem: Mem,
    /// 從什麼時候開始記憶體不足（3.7.2）：同一份只在剛開始時馬上寫一次，之後照「偏低」的間隔
    critical_since: Option<u64>,
    compress: CompressFn,
    free_probe: FreeProbe,
    /// 檔案系統大小（bytes；算百分比的保留量用）
    fs_total: Option<u64>,
    /// 狀態目錄以外、空間不足時可以刪的檔（日誌）
    extra_files: Vec<(PathBuf, Tier)>,
    /// 最近因為空間不足刪掉的檔（時間，相對路徑，大小；最多 20 筆）
    deleted: Vec<(u64, String, u64)>,
    /// 關機批次寫入中、還沒改名的暫存檔（空間不夠時不能刪）
    staged_tmp: Vec<PathBuf>,
    /// 關機寫快照開始後過了多久（測試注入；正常是真的時鐘）
    elapsed_probe: Option<ElapsedProbe>,
    /// 最近一次關機寫入的統計（測試、日誌用）
    last_shutdown: Option<ShutdownFlush>,
    /// 最近一次關機寫入花的時間：（寫暫存檔，落地與改名），毫秒（3.6.9）
    last_shutdown_ms: (u32, u32),
    /// 寫的時候空間不夠、沒寫的可省略檔（名稱，內容；合計最多 [`DROPPED_OPTIONAL_MAX`]）：
    /// 過濾清單收回記憶體（[`Persister::take_dropped_optional`]），不必再下載一次
    dropped_optional: Vec<(String, Vec<u8>)>,
    /// 這一輪 CDN 網域資料已經為了空間讓位（3.6.1，[`Persister::set_cdn_yielding`]）：可用空間還在保留量以上時，
    /// 先等 CDN 變小的分片寫出，不刪過濾清單的本機副本與可重建的檔（日誌照刪）
    cdn_yielding: bool,
}

/// 批次寫入（停止、重新載入）一輪最多先改名幾次（3.6.3，`Persister::flush_inner`）
const EARLY_COMMIT_MAX: u32 = 4;

/// 每日寫入額度留幾分之一給 CDN 網域分片以外的檔（3.7.3，`Persister::flush_inner`）
const SMALL_FILES_SHARE: u64 = 8;

/// 待寫的內容整份在記憶體裡、這麼大以上時不等每日寫入額度（3.7.3；分片是寫的時候才產生，不佔記憶體）
const HELD_BYTES_MIN: usize = 64 << 10;

/// 是不是 CDN 網域資料庫的分片
fn is_shard(name: &str) -> bool {
    kuroshio_cdn::db::parse_shard_file(name).is_some()
}

/// 沒寫的可省略檔最多留多少給擁有者收回（合計；超過就丟最舊的）
pub const DROPPED_OPTIONAL_MAX: u64 = 8 << 20;

/// 一次關機寫入：重要變動與只有計數變動的各有幾份待寫、幾份來不及寫
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShutdownFlush {
    pub important: usize,
    pub important_late: usize,
    /// `important_late` 裡有學到東西的（其他只是新看到的網域、IP；3.6.9）
    pub learned_late: usize,
    pub lazy: usize,
    pub lazy_late: usize,
}

/// 關機寫快照開始後過了多久（呼叫一次量一次）
type ElapsedProbe = Box<dyn Fn() -> std::time::Duration + Send>;

/// 內容雜湊：分段餵進去跟整份一次餵結果相同（串流寫入時邊寫邊算）
struct HashWriter<W> {
    inner: W,
    h: DefaultHasher,
    n: u64,
}

impl<W: Write> HashWriter<W> {
    fn new(inner: W) -> HashWriter<W> {
        HashWriter {
            inner,
            h: DefaultHasher::new(),
            n: 0,
        }
    }
    fn finish(&self) -> (u64, u64) {
        let mut h = self.h.clone();
        h.write_u64(self.n);
        (h.finish(), self.n)
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.h.write(&buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn hash(b: &[u8]) -> u64 {
    let mut w = HashWriter::new(std::io::sink());
    let _ = w.write_all(b);
    w.finish().0
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 一份快照上次寫在磁碟上的紀錄（3.6.0 F2：重新載入時 CDN 網域資料庫交給下一輪、下一輪不讀檔，
/// 這些紀錄也跟著交給下一輪的快照寫入器：照舊知道上次什麼時候寫、多大，不會把每一片都當成「從來沒寫過」馬上寫）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Written {
    hash: Option<u64>,
    at: u64,
    size: u64,
}

/// 還沒寫出去的一份（[`Persister::hand_over`]）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unwritten {
    pub name: String,
    /// 只有計數之類不重要的變動
    pub lazy: bool,
    /// 寫好之後要刪掉的舊檔
    pub retire: Vec<String>,
}

/// 為什麼寫
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Normal,
    Age,
    Shutdown,
}

impl Persister {
    pub fn new(dir: impl Into<PathBuf>, policy: Policy) -> Persister {
        Persister {
            dir: dir.into(),
            policy,
            entries: HashMap::new(),
            stats: Stats::default(),
            mem: Mem::UNKNOWN,
            critical_since: None,
            compress: Box::new(|_| false),
            free_probe: Box::new(space::free_bytes),
            elapsed_probe: None,
            last_shutdown: None,
            last_shutdown_ms: (0, 0),
            fs_total: None,
            extra_files: Vec::new(),
            deleted: Vec::new(),
            staged_tmp: Vec::new(),
            dropped_optional: Vec::new(),
            cdn_yielding: false,
        }
        .with_fs_total()
    }

    fn with_fs_total(mut self) -> Persister {
        self.fs_total = space::total_bytes(&self.dir);
        self
    }

    /// 測試用：指定檔案系統大小
    pub fn set_fs_total(&mut self, t: Option<u64>) {
        self.fs_total = t;
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// 哪些檔要壓縮成 `.zst`
    pub fn set_compress(&mut self, f: impl Fn(&str) -> bool + Send + 'static) {
        self.compress = Box::new(f);
    }

    /// 測試用：換掉可用空間的查法
    /// 換掉「關機寫快照開始後過了多久」的量法（測試用：不必真的等）
    pub fn set_elapsed_probe(&mut self, f: impl Fn() -> std::time::Duration + Send + 'static) {
        self.elapsed_probe = Some(Box::new(f));
    }

    pub fn set_free_probe(&mut self, f: impl Fn(&Path) -> Option<u64> + Send + 'static) {
        self.free_probe = Box::new(f);
    }

    /// 登記狀態目錄以外的檔（例如日誌檔），空間不足時依等級可以刪（核心等級不會被刪）
    pub fn register_file(&mut self, path: PathBuf, tier: Tier) {
        if !self.extra_files.iter().any(|(p, _)| *p == path) {
            self.extra_files.push((path, tier));
        }
    }

    /// 記憶體狀況（看門狗每輪更新）
    pub fn set_mem(&mut self, mem: Mem) {
        self.mem = mem;
        if mem.pressure() != Pressure::Critical {
            self.critical_since = None;
        } else if self.critical_since.is_none() {
            self.critical_since = Some(now_secs());
        }
    }

    pub fn stats(&self) -> Stats {
        Stats {
            pending: self.entries.values().filter(|e| e.pending.is_some()).count(),
            ..self.stats.clone()
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// 這一份快照在磁碟上的路徑（壓縮的是 .zst）
    pub fn file_path(&self, name: &str) -> PathBuf {
        self.stored(name)
    }

    /// 實際寫在磁碟上的路徑
    fn stored(&self, name: &str) -> PathBuf {
        let p = self.path(name);
        if (self.compress)(name) {
            statefile::zst_path(&p)
        } else {
            p
        }
    }

    /// 讀取快照（一般 JSON 或 .zst 都可以），並記下內容雜湊（重開機後內容沒變就不會重寫）。
    /// 讀到的格式跟現在要寫的不同（例如舊版的一般 JSON）就不記雜湊：下次登記時寫成新格式、刪掉舊檔
    pub fn load(&mut self, name: &str) -> Option<Vec<u8>> {
        let l = statefile::load(&self.path(name))?;
        let want_zst = (self.compress)(name);
        let e = self.entries.entry(name.to_string()).or_default();
        e.written_hash = (l.compressed == want_zst).then(|| hash(&l.data));
        e.written_at = l
            .mtime
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        e.written_size = l.disk_size;
        Some(l.data)
    }

    /// 重新載入時（3.6.0 F2）：`pick` 選中的那幾份，上次寫在磁碟上的紀錄，與還沒寫出去的（內容不交：
    /// 串流的快照抓著這一輪的資料，由資料的擁有者把它們重新標成要寫，交給下一輪寫）
    pub fn hand_over(&self, pick: impl Fn(&str) -> bool) -> (Vec<(String, Written)>, Vec<Unwritten>) {
        let mut written = Vec::new();
        let mut unwritten = Vec::new();
        for (name, e) in self.entries.iter().filter(|(n, _)| pick(n)) {
            if e.written_hash.is_some() || e.written_at > 0 || e.written_size > 0 {
                written.push((
                    name.clone(),
                    Written {
                        hash: e.written_hash,
                        at: e.written_at,
                        size: e.written_size,
                    },
                ));
            }
            if let Some(p) = &e.pending {
                unwritten.push(Unwritten {
                    name: name.clone(),
                    lazy: p.opts.lazy,
                    retire: p.opts.retire.clone(),
                });
            }
        }
        (written, unwritten)
    }

    /// 下一輪接手上一輪的紀錄（[`Persister::hand_over`]）：這一輪已經讀過或寫過的不蓋掉
    pub fn adopt_written(&mut self, files: Vec<(String, Written)>) {
        for (name, w) in files {
            let e = self.entries.entry(name).or_default();
            if e.written_hash.is_none() && e.written_at == 0 && e.written_size == 0 {
                e.written_hash = w.hash;
                e.written_at = w.at;
                e.written_size = w.size;
            }
        }
    }

    /// 這一份還有沒寫出去的內容（記憶體控制移出 CDN 冷資料之前確認分片已經在磁碟上）
    pub fn is_pending(&self, name: &str) -> bool {
        self.entries.get(name).is_some_and(|e| e.pending.is_some())
    }

    /// 還在等寫出的內容（`stage` 登記的；串流的快照回傳 None）。讀的人不必等下一輪寫出：
    /// 過濾清單的副本登記之後最多 5 分鐘（Flash 上可能好幾小時）才寫到磁碟，這段時間重建要讀得到
    pub fn pending_bytes(&self, name: &str) -> Option<Vec<u8>> {
        match &self.entries.get(name)?.pending.as_ref()?.data {
            Data::Bytes(_, d) => Some(d.clone()),
            Data::Stream(_) => None,
        }
    }

    /// 不再需要的快照（3.5.1：已經不在設定裡的過濾清單副本）：丟掉還沒寫出的內容、刪掉磁碟上的檔
    /// （一般與 .zst 兩種格式都刪）。回傳刪掉的 bytes
    pub fn discard(&mut self, name: &str) -> u64 {
        self.entries.remove(name);
        self.dropped_optional.retain(|(n, _)| n != name);
        let p = self.path(name);
        let mut freed = 0;
        for f in [statefile::zst_path(&p), p] {
            if let Ok(m) = std::fs::metadata(&f) {
                if std::fs::remove_file(&f).is_ok() {
                    freed += m.len();
                }
            }
        }
        freed
    }

    /// 寫的時候空間不夠、沒寫的可省略檔（[`Persister::room_for`]）交還給擁有者：過濾清單把內容收回記憶體，
    /// 不必再從網路下載一次。拿走之後這裡就不留
    pub fn take_dropped_optional(&mut self) -> Vec<(String, Vec<u8>)> {
        std::mem::take(&mut self.dropped_optional)
    }

    /// 登記最新內容（還不寫）；內容跟已寫入的一樣就什麼都不做
    pub fn stage(&mut self, name: &str, data: Vec<u8>) {
        self.stage_with(name, Snapshot::Bytes(data), Opts::default(), now_secs());
    }

    /// 登記「有變動、要寫的時候這樣產生內容」（大檔用）：只記住產生的方法，不先序列化。
    /// 內容在真的寫入那一刻才產生，所以寫出去的是當時最新的狀態
    pub fn stage_stream(&mut self, name: &str, f: StreamFn) {
        self.stage_with(name, Snapshot::Stream(f), Opts::default(), now_secs());
    }

    /// 依內容種類登記
    pub fn stage_snapshot(&mut self, name: &str, s: Snapshot) {
        self.stage_with(name, s, Opts::default(), now_secs());
    }

    /// 登記（`now` = 變動發生的時間，用來算最久未存）。已經有待寫的內容時，「從什麼時候開始沒存」保留比較早的；
    /// 一般的變動蓋過「只有計數」
    pub fn stage_with(&mut self, name: &str, s: Snapshot, mut opts: Opts, now: u64) {
        let has_retire = opts.retire.iter().any(|r| statefile::exists(&self.dir.join(r)));
        let e = self.entries.entry(name.to_string()).or_default();
        let data = match s {
            Snapshot::Bytes(b) => {
                let h = hash(&b);
                if e.written_hash == Some(h) && !has_retire {
                    e.pending = None;
                    return;
                }
                Data::Bytes(h, b)
            }
            Snapshot::Stream(f) => Data::Stream(f),
        };
        let since = match &e.pending {
            Some(p) => {
                // 兩次登記合起來：任一次有學到東西就算有（`lazy` 的那一次不算數）
                opts.relearn = match (opts.lazy, p.opts.lazy) {
                    (false, true) => opts.relearn,
                    (true, false) => p.opts.relearn,
                    _ => opts.relearn && p.opts.relearn,
                };
                opts.lazy &= p.opts.lazy;
                for r in &p.opts.retire {
                    if !opts.retire.contains(r) {
                        opts.retire.push(r.clone());
                    }
                }
                p.since.min(now)
            }
            None => now,
        };
        e.pending = Some(Pending { data, since, opts });
    }

    /// 定時呼叫：到了間隔、而且今天的寫入量還沒超過節奏目標的才寫；到了最久未存上限的一定寫
    pub fn flush(&mut self, now: u64) -> std::io::Result<usize> {
        self.flush_inner(now, false, false, None, None, None).map(|x| x.0)
    }

    /// 同 [`flush`](Self::flush)，每寫完一份問一次 `stop`：回 true 就先停，沒寫的留到下一輪（3.6.8）。
    /// 平常 5 分鐘一輪的寫入用：記憶體控制要移出 CDN 冷資料時不必等整輪寫完（CR6608 一輪可能幾十秒）
    pub fn flush_yielding(&mut self, now: u64, stop: &dyn Fn() -> bool) -> std::io::Result<usize> {
        self.flush_inner(now, false, false, None, None, Some(stop)).map(|x| x.0)
    }

    /// 只把 `only` 裡有變動的檔寫出（不管間隔與每日額度），回傳寫了幾份。其他檔照平常的節奏寫。
    /// 記憶體控制移出 CDN 冷資料用（3.6.7）：只寫這一次要移出的分片，不必等所有有變動的檔都寫完
    pub fn flush_only(&mut self, now: u64, only: &std::collections::HashSet<String>) -> std::io::Result<usize> {
        self.flush_inner(now, true, false, None, Some(only), None).map(|x| x.0)
    }

    /// 關機時：有變動的全部寫出
    pub fn flush_all(&mut self, now: u64) -> std::io::Result<usize> {
        self.flush_inner(now, true, false, None, None, None).map(|x| x.0)
    }

    /// 關機：有變動的全部寫出，回傳（寫了幾份, 磁碟上一共幾 bytes）。
    /// 先把每份寫成暫存檔（不各自 fsync），寫了時限的 1/4 就整個檔案系統 sync 一次，再依序改名、每個資料夾 fsync 一次
    /// （3.6.9：以前全部留到最後，而且不算在時限裡）。
    /// 斷電時的保證跟一份一份寫一樣（內容落地之後才改名），但 fsync 次數從「每份兩次」變成幾次（3.4.2：
    /// D3 的 USB 隨身碟上幾百份 CDN 分片一份一份寫，30 秒內寫不完被強制停止，排程紀錄也沒寫到）
    pub fn flush_for_shutdown(&mut self, now: u64) -> std::io::Result<(usize, u64)> {
        self.flush_for_shutdown_within(now, SHUTDOWN_BUDGET)
    }

    /// 同 [`flush_for_shutdown`](Self::flush_for_shutdown)，時間上限是 `budget`（3.5.0 C1：Windows 主控台關閉／登出／關機時
    /// 系統大約 5 秒後就強制結束行程，用 [`CONSOLE_SHUTDOWN_BUDGET`]）。小檔先寫；寫不完的下次啟動用上一次存的
    pub fn flush_for_shutdown_within(&mut self, now: u64, budget: std::time::Duration) -> std::io::Result<(usize, u64)> {
        // 先寫暫存檔、最後一起落地（batch）只在 Unix：Windows 沒有 syncfs，暫存檔要各自 FlushFileBuffers。
        // 小檔先寫與時間上限兩邊都要（3.4.2 Windows 實測：以前只有 Unix 有，Windows 照名稱一份一份寫、沒有上限）
        self.flush_inner(now, true, cfg!(unix), Some(budget), None, None)
    }

    /// 有變動的全部寫出，回傳（寫了幾份, 磁碟上一共幾 bytes）：管理介面的「立即儲存學習資料」
    pub fn flush_all_counted(&mut self, now: u64) -> std::io::Result<(usize, u64)> {
        self.flush_inner(now, true, false, None, None, None)
    }

    /// 估計大小（磁碟上）
    fn size_of(e: &Entry) -> u64 {
        match e.pending.as_ref().map(|p| &p.data) {
            Some(Data::Bytes(_, d)) => d.len() as u64,
            _ => e.written_size,
        }
    }

    /// 儲存空間的保留量（依設定、檔案系統大小、最大一份待寫內容）
    pub fn reserve(&self) -> StorageReserve {
        // 可省略的檔（清單副本）不算：寫不下就算了，不該為了它把保留量撐大
        let largest = self
            .entries
            .iter()
            .filter(|(k, e)| e.pending.is_some() && space::tier_of(k) != Tier::Optional)
            .map(|(_, e)| Self::size_of(e))
            .max()
            .unwrap_or(0);
        let p = &self.policy;
        storage_reserve(p.class, self.fs_total, p.reserve_mb, p.reserve_pct, p.min_free_kb, largest)
    }

    /// 可省略的檔（過濾清單的本機副本）`name` 現在放得下 `size` bytes 嗎：不刪別的檔，寫完還要在保留 + 遲滯以上。
    /// 換掉同名的舊副本時只算淨增加的量（3.6.4，[`Persister::required`]）
    pub fn has_room_for_optional(&self, name: &str, size: u64) -> bool {
        match (self.free_probe)(&self.dir) {
            Some(free) => free >= self.replace_need(name, size + 64 * 1024),
            None => true,
        }
    }

    /// 目前留在磁碟上的可省略 / 可重建資料（狀態頁用）：（檔數，bytes）
    pub fn optional_on_disk(&self) -> (usize, u64) {
        let c = space::candidates(&self.dir, &[]);
        let v: Vec<_> = c.iter().filter(|c| c.tier != Tier::Log).collect();
        (v.len(), v.iter().map(|c| c.size).sum())
    }

    /// `/api/status.persist.space`：總量、可用、保留量（怎麼來的）、保留量以上還有多少、留著的可省略資料、刪掉的
    pub fn storage_json(&self) -> Value {
        let r = self.reserve();
        let free = (self.free_probe)(&self.dir).or(self.stats.free_bytes);
        let (n, bytes) = self.optional_on_disk();
        json!({
            "totalBytes": self.fs_total,
            "freeBytes": free,
            "reserveBytes": r.bytes,
            "reserveAuto": r.auto,
            "reserveHow": r.how,
            "marginBytes": r.margin(),
            "headroomBytes": free.map(|f| f.saturating_sub(r.bytes)),
            "optionalFiles": n,
            "optionalBytes": bytes,
            "keepingOptional": free.is_none_or(|f| f >= r.keep_line()),
            "deleted": self.deleted.iter().rev().map(|(at, rel, size)| json!({ "at": at * 1000, "file": rel, "bytes": size })).collect::<Vec<_>>(),
        })
    }

    fn roll_day(&mut self, now: u64) {
        let day = now / 86400;
        if self.stats.day != day {
            let yesterday = if self.stats.day + 1 == day { self.stats.bytes_today } else { 0 };
            self.stats.day = day;
            self.stats.bytes_today = 0;
            self.stats.writes_today = 0;
            self.stats.deferred = 0;
            self.stats.bytes_yesterday = yesterday;
        }
    }

    /// 可用空間比「保留 + 遲滯」＋「最大一份可重建檔要的空間」少多少（bytes；夠的時候、量不到是 0）。
    /// 寫快照之前問一次（定時寫、停止、重新載入、手動儲存、匯出備份、移出 CDN 冷資料；`app::yield_cdn_for_write`），
    /// 不夠時先請 CDN 網域資料讓位（`Cdn::yield_space`，3.6.1），過濾清單的本機副本排在後面。
    ///
    /// 可重建檔（統計、常用網域……）寫的時候要「寫完還在保留 + 遲滯以上」（[`Persister::room_for`]）：
    /// 只看「保留 + 遲滯」的話，可用空間在線上一點點時不會讓位，寫統計時就先刪了清單副本（3.5.3 D3 停止時）。
    /// 每份的大小用待寫的內容，沒有待寫的用上次寫的大小（之後很可能再寫一份差不多大的）
    pub fn space_shortfall(&mut self) -> u64 {
        if let Some(t) = space::total_bytes(&self.dir) {
            self.fs_total = Some(t);
        }
        let line = self.reserve().keep_line();
        let largest = self
            .entries
            .iter()
            .filter(|(k, _)| self.tier_of_name(k) == Tier::Rebuildable)
            .map(|(_, e)| Self::size_of(e))
            .max()
            .unwrap_or(0);
        // 同 room_for：暫存檔寫好才改名，寫的期間新舊兩份並存
        let write = if largest > 0 { largest.max(4096) + 64 * 1024 } else { 0 };
        (self.free_probe)(&self.dir).map_or(0, |free| (line + write).saturating_sub(free))
    }

    /// 登記完、寫之前再問一次還差多少（3.6.3）：[`Persister::space_shortfall`] 在登記之前問，只看得到最大一份可重建檔；
    /// 這裡看得到這一輪真的要寫的。可省略的檔（清單副本）不算（放不下就不寫，本來就不為它讓位）。
    ///
    /// - `batch`（停止、重新載入）：新的暫存檔跟舊檔並存到最後才改名，用全部待寫的大小估（上限；
    ///   寫的時候空間不夠會先把已經寫好的改名，見 `flush_inner`）。3.6.2 D3：停止時寫 262 份、1.5 MB，
    ///   登記前估「不缺」沒讓位，寫到一半空間不夠就刪了 4 份清單副本。
    /// - 一份一份寫（手動儲存、定時、匯出備份）：變大的部分＋最大一份的暫存檔。
    ///
    /// 串流的內容（CDN 分片）寫之前不知道新的大小，用上次寫的大小估。都要加「保留 + 遲滯」與 64 KB（同 [`Persister::room_for`]）
    pub fn pending_shortfall(&mut self, batch: bool) -> u64 {
        if let Some(t) = space::total_bytes(&self.dir) {
            self.fs_total = Some(t);
        }
        let (mut sum, mut grow, mut largest) = (0u64, 0u64, 0u64);
        for (k, e) in &self.entries {
            if e.pending.is_none() || space::tier_of(k) == Tier::Optional {
                continue;
            }
            let size = self.size_estimate(k, e).max(4096);
            sum = sum.saturating_add(size);
            grow = grow.saturating_add(size.saturating_sub(e.written_size));
            largest = largest.max(size);
        }
        if sum == 0 {
            return 0;
        }
        let need = if batch { sum } else { grow.saturating_add(largest) } + 64 * 1024;
        let line = self.reserve().keep_line();
        (self.free_probe)(&self.dir).map_or(0, |free| (line + need).saturating_sub(free))
    }

    /// 這一份快照屬於哪一級（看磁碟上的名稱，[`space::tier_of`]）
    fn tier_of_name(&self, name: &str) -> Tier {
        let stored = self.stored(name);
        let rel = stored
            .strip_prefix(&self.dir)
            .unwrap_or(&stored)
            .to_string_lossy()
            .replace('\\', "/");
        space::tier_of(&rel)
    }

    /// 這一輪 CDN 網域資料有沒有為了空間讓位（忘掉了一些網域，變小的分片跟著這一輪寫出）。
    /// 有的時候、可用空間還在保留量以上：這一輪不刪過濾清單的本機副本與可重建的檔，只刪日誌（[`Persister::check_space`]）。
    /// 每一輪重新設定；CDN 沒東西可以讓的那一輪就照原本的順序刪
    pub fn set_cdn_yielding(&mut self, on: bool) {
        self.cdn_yielding = on;
    }

    /// 現在要讓位的話最多刪到哪一級（不含）：CDN 正在讓位、可用空間還在保留量以上時只刪日誌（3.6.1）；
    /// 其他時候照原本的順序（日誌、可省略、可重建）
    fn yield_limit(&self, free: u64) -> Tier {
        if self.cdn_yielding && free >= self.reserve().bytes {
            Tier::Optional
        } else {
            Tier::Core
        }
    }

    /// 定時檢查可用空間（不寫檔也會檢查）：掉到「保留 + 遲滯」以下就依序刪日誌、可省略、可重建的檔，
    /// 直到回到線上（核心資料不刪）。這一輪 CDN 網域資料已經在讓位、可用空間還在保留量以上時只刪日誌（3.6.1）
    pub fn check_space(&mut self) {
        if let Some(t) = space::total_bytes(&self.dir) {
            self.fs_total = Some(t);
        }
        let line = self.reserve().keep_line();
        let free = (self.free_probe)(&self.dir);
        self.stats.free_bytes = free;
        let Some(free) = free else {
            self.stats.low_space = false;
            return;
        };
        if free < line {
            let below = self.yield_limit(free);
            let freed = self.make_room_below(line - free, None, below);
            self.stats.free_bytes = (self.free_probe)(&self.dir);
            self.stats.low_space = free + freed < line;
        } else {
            self.stats.low_space = false;
        }
    }

    /// 依序刪日誌、可省略、可重建的檔（只刪比 `below` 低的級），直到多出 `need` bytes（`keep` = 正要寫的那一份，不刪）；
    /// 回傳釋出多少。`below` = [`Tier::Core`] 是全部可刪的都可以刪
    fn make_room_below(&mut self, need: u64, keep: Option<&Path>, below: Tier) -> u64 {
        let staged = std::mem::take(&mut self.staged_tmp);
        let list: Vec<_> = space::candidates(&self.dir, &self.extra_files)
            .into_iter()
            .filter(|c| keep.is_none_or(|k| c.path != k) && c.tier < below)
            // 關機批次寫入中、還沒改名的暫存檔不能刪（3.4.2：被當成可刪的 .tmp 刪掉，改名時 No such file or directory）
            .filter(|c| !staged.contains(&c.path))
            .collect();
        self.staged_tmp = staged;
        let sizes: HashMap<String, u64> = list.iter().map(|c| (c.rel.clone(), c.size)).collect();
        let (gone, freed) = space::free_up(list, |f| f >= need);
        let now = now_secs();
        for rel in &gone {
            if self.deleted.len() >= 20 {
                self.deleted.remove(0);
            }
            self.deleted.push((now, rel.clone(), sizes.get(rel).copied().unwrap_or(0)));
        }
        for rel in gone {
            // 這份快照被刪掉了：下次登記時就算內容沒變也要重寫。登記的名稱是「磁碟上的名稱」或「壓縮的再去掉 .zst」：
            // 過濾清單副本的名稱本身就以 .zst 結尾、不再壓縮。以前一律去掉結尾所有的 .zst，對不到副本的登記，
            // 副本被刪掉之後同樣內容再登記會被當成「已經寫過」而不寫
            let name = match rel.strip_suffix(".zst") {
                Some(base) if !self.entries.contains_key(rel.as_str()) && (self.compress)(base) => base.to_string(),
                _ => rel,
            };
            if let Some(e) = self.entries.get_mut(&name) {
                e.written_hash = None;
                e.written_size = 0;
            }
        }
        self.stats.freed_bytes += freed;
        freed
    }

    /// 寫這一份要多少可用空間：（級別，bytes）。核心資料只要放得下（暫存檔寫好才改名，寫的期間新舊兩份並存，加 64 KB），
    /// 其他的寫完還要在「保留 + 遲滯」以上。
    ///
    /// 換掉磁碟上同名的舊檔時（3.6.4）：改名之後舊檔就放掉了，寫完之後要在線上的是**淨增加**的量（新的減舊的）；
    /// 寫的期間新舊並存，那時候至少不能吃到保留量。以前一律當成多一整份：D3（狀態目錄剩約 2.5 MB）更新過的 4 份
    /// 過濾清單換不掉舊副本，每次重新啟動都回到更新前的內容，要等下次檢查更新才換上
    fn required(&self, name: &str, size: u64) -> (Tier, u64) {
        let tier = self.tier_of_name(name);
        let need = size.max(4096) + 64 * 1024;
        if tier == Tier::Core {
            return (tier, need);
        }
        (tier, self.replace_need(name, need))
    }

    /// 可省略 / 可重建的一份（`need` = 大小加 64 KB）寫完還在「保留 + 遲滯」以上、寫的期間不吃到保留量，
    /// 要多少可用空間（同名的舊檔改名之後會放掉，算回來）
    fn replace_need(&self, name: &str, need: u64) -> u64 {
        let r = self.reserve();
        let old = std::fs::metadata(self.stored(name)).map_or(0, |m| m.len());
        (need + r.bytes).max((need + r.keep_line()).saturating_sub(old))
    }

    /// 現在放不放得下這一份（不刪任何檔；量不到可用空間當放得下）
    fn fits(&self, name: &str, size: u64) -> bool {
        (self.free_probe)(&self.dir).is_none_or(|free| free >= self.required(name, size).1)
    }

    /// 寫這一份之前確認空間：核心資料只要放得下（可以用掉保留空間），其他的寫完還要在「保留 + 遲滯」以上。
    /// 不夠就先刪日誌、可重建的檔；還是不夠就不寫（留在記憶體，下次再試），不會寫到一半才失敗
    fn room_for(&mut self, name: &str, size: u64) -> bool {
        let Some(free) = (self.free_probe)(&self.dir) else { return true };
        let stored = self.stored(name);
        let (tier, required) = self.required(name, size);
        if free >= required {
            self.stats.free_bytes = Some(free);
            return true;
        }
        // 可省略的檔（清單副本）：只刪日誌讓位，不刪別的副本（不然小 Flash 上每天寫一份刪一份）
        if tier == Tier::Optional {
            let freed = self.make_room_below(required - free, Some(&stored), Tier::Optional);
            let free = (self.free_probe)(&self.dir).unwrap_or(free + freed);
            self.stats.free_bytes = Some(free);
            if free >= required {
                return true;
            }
            // 放不下就不留在這裡：待寫內容交還給擁有者（過濾清單收回記憶體，[`Persister::take_dropped_optional`]），
            // 只是少了本機副本
            if let Some(Pending {
                data: Data::Bytes(_, d), ..
            }) = self.entries.remove(name).and_then(|e| e.pending)
            {
                self.dropped_optional.retain(|(n, _)| n != name);
                self.dropped_optional.push((name.to_string(), d));
                let mut total: u64 = self.dropped_optional.iter().map(|(_, d)| d.len() as u64).sum();
                while total > DROPPED_OPTIONAL_MAX && !self.dropped_optional.is_empty() {
                    total -= self.dropped_optional.remove(0).1.len() as u64;
                }
            }
            self.stats.skipped += 1;
            info!(
                "儲存空間不夠留清單副本（剩 {} KB、需要 {} KB）：{name} 不存，內容交回過濾清單留在記憶體（不必重新下載）",
                free / 1024,
                required.div_ceil(1024)
            );
            return false;
        }
        // 只刪到夠用為止（核心資料只要放得下）。可重建的檔：這一輪 CDN 網域資料正在讓位、可用空間還在保留量以上時
        // 只刪日誌（3.6.1：不為了寫統計、常用網域刪掉過濾清單的本機副本；放不下就這次先不寫）
        let below = if tier == Tier::Core { Tier::Core } else { self.yield_limit(free) };
        let freed = self.make_room_below(required - free, Some(&stored), below);
        let free = (self.free_probe)(&self.dir).unwrap_or(free + freed);
        self.stats.free_bytes = Some(free);
        if free >= required {
            return true;
        }
        self.stats.low_space = true;
        self.stats.skipped += 1;
        warn!(
            "儲存空間不足（剩 {} KB、需要 {} KB）：{} 先不寫，留在記憶體{}",
            free / 1024,
            required.div_ceil(1024),
            name,
            if tier == Tier::Core { "" } else { "（只寫核心資料）" }
        );
        false
    }

    /// `shutdown` = 關機（小檔先寫，寫到這個時間上限就停）
    fn flush_inner(
        &mut self,
        now: u64,
        force: bool,
        batch: bool,
        shutdown: Option<std::time::Duration>,
        only: Option<&std::collections::HashSet<String>>,
        stop: Option<&dyn Fn() -> bool>,
    ) -> std::io::Result<(usize, u64)> {
        self.roll_day(now);
        let interval = effective_interval(&self.policy, self.mem);
        let critical = self.mem.pressure() == Pressure::Critical;
        // （有沒有先後順序，先後，同一級裡的先後，名稱）
        // 關機時：0 有學到東西的、1 再問一次就有的、2 只有計數；同一級小的先
        // 平常（3.7.3）：0 CDN 網域分片以外的檔、1 有學到東西的分片、2 再問一次就有的分片；同一級放最久的先
        let mut names: Vec<(bool, u8, u64, String)> = self
            .entries
            .iter()
            .filter(|(k, _)| only.is_none_or(|o| o.contains(k.as_str())))
            .filter_map(|(k, e)| {
                let p = e.pending.as_ref()?;
                let (rank, key) = if shutdown.is_some() {
                    let rank = match (p.opts.lazy, p.opts.relearn) {
                        (false, false) => 0,
                        (false, true) => 1,
                        (true, _) => 2,
                    };
                    (rank, self.size_estimate(k, e))
                } else {
                    let rank = match (is_shard(k), p.opts.relearn) {
                        (false, _) => 0,
                        (true, false) => 1,
                        (true, true) => 2,
                    };
                    (rank, p.since)
                };
                Some((!p.opts.after.is_empty(), rank, key, k.clone()))
            })
            .collect();
        // 有先後順序的（分片清單）放最後。關機時重要變動先寫、其中小檔先寫：排程紀錄這類小檔不會排在幾百份 CDN 分片後面；
        // 只有計數變動的（`lazy`）排在所有重要變動之後（3.5.0 C5）；重要變動裡沒有驗證結果的（`relearn`）
        // 排在有的後面（3.6.9：CR6608 洪水後 10 秒寫不完 250 份，沒寫到的要是最不可惜的）。
        // 平常以前照名稱：`cdn/domains/` 的幾百片排最前面，一次就把每天的額度用完，排程紀錄、節點池與清單副本都延後到
        // 最久未存上限，而且每天寫到的都是編號小的那幾片（3.7.2 CR6608 長測，10.5 萬個網域）
        names.sort();
        // 批次模式（關機）：先寫暫存檔，最後一起落地、改名
        let mut staged: Vec<Staged> = Vec::new();
        // 空間不夠時先改名的次數（3.6.3）
        let mut early = 0u32;
        let t0 = std::time::Instant::now();
        // 關機時來不及寫的：（重要變動，只有計數變動）；以及這兩種各有幾份待寫
        let (mut late_important, mut late_lazy) = (0usize, 0usize);
        // `late_important` 裡有學到東西的（不是再問一次就有的）
        let mut late_learned = 0usize;
        // 落地分批做、算進時限（3.6.9）
        let mut landing = Landing::default();
        let mut commit_ms = 0u32;
        let (mut all_important, mut all_lazy) = (0usize, 0usize);
        let (mut n, mut bytes) = (0, 0u64);
        // 一份寫失敗：放回待寫、繼續寫下一份（不讓後面的檔整輪都寫不到），最後回報第一個錯誤
        let mut first_err: Option<std::io::Error> = None;
        for (_, rank, _, name) in names {
            let lazy_late = shutdown.is_some() && rank == 2;
            // 有人在等這把鎖（記憶體控制移出 CDN 冷資料）：先停，沒寫的下一輪寫（3.6.8）
            if stop.is_some_and(|f| f()) {
                debug!("寫快照：讓位給移出 CDN 冷資料，已寫 {n} 份，其他的下一輪寫");
                break;
            }
            if shutdown.is_some() {
                if lazy_late {
                    all_lazy += 1;
                } else {
                    all_important += 1;
                }
            }
            // 關機有時間限制（整合方通常等 15～30 秒就強制結束）：寫到 SHUTDOWN_BUDGET 就停，剩下的（排在後面的大檔，
            // 通常是 CDN 分片）下次啟動用上一次存的。小檔先寫，排程紀錄這類小檔一定寫得到（3.4.2）。
            // 只有計數變動的檔（CDN 分片的查詢次數、最後出現時間）只用時限的一半（3.5.0 C5）：它們平常就要等到
            // 「最久未存」上限才寫，關機少寫的只是這段期間的計數；不該讓關機每次都拖到時限、在 Flash 上多寫幾百 KB
            let mut elapsed = match &self.elapsed_probe {
                Some(f) if shutdown.is_some() => f(),
                _ => t0.elapsed(),
            };
            // 落地（sync、改名）也算在時限裡（3.6.9）：每寫一段就先落地一次，被強制結束時前面幾批已經算數；
            // 剩下的時間不夠讓已經寫好的落地時就不再寫新的。以前全部留到最後：CR6608 上 10 秒之後還要 2～3.4 秒，
            // 這時被強制結束，整批都等於沒寫
            if let Some(b) = shutdown.filter(|_| batch) {
                if !staged.is_empty() && landing.due(elapsed, b) {
                    let t = std::time::Instant::now();
                    self.commit_staged(std::mem::take(&mut staged), &mut first_err);
                    let cost = t.elapsed();
                    commit_ms += cost.as_millis() as u32;
                    landing.landed(elapsed, cost);
                    elapsed += cost;
                }
            }
            let reserve = if staged.is_empty() {
                Default::default()
            } else {
                landing.reserve(elapsed)
            };
            if shutdown.is_some_and(|b| elapsed + reserve >= if lazy_late { b / 2 } else { b }) {
                if lazy_late {
                    late_lazy += 1;
                } else {
                    late_important += 1;
                    late_learned += usize::from(rank == 0);
                }
                continue;
            }
            let (why, size, age) = {
                let e = &self.entries[&name];
                let Some(p) = e.pending.as_ref() else { continue };
                let deps_ok = p.opts.after.iter().all(|d| self.entries.get(d).is_none_or(|x| x.pending.is_none()));
                if !deps_ok {
                    continue;
                }
                let size = self.size_estimate(&name, e);
                let age = now.saturating_sub(p.since);
                let aged = age >= self.policy.max_age;
                // 一直處在記憶體不足時（小機器可以好幾天），以前每一輪都重寫，Flash 會磨損
                let wait = match self.critical_since {
                    Some(t) if critical && e.written_at >= t => self.policy.min_interval.min(3600),
                    _ => interval,
                };
                let due = e.written_at == 0 || now.saturating_sub(e.written_at) >= wait;
                // 分片最多用到額度的 7/8，留一點給當天稍後才有變動的小檔（3.7.3）
                let budget = match is_shard(&name) {
                    true => self.policy.daily_budget - self.policy.daily_budget / SMALL_FILES_SHARE,
                    false => self.policy.daily_budget,
                };
                // 過濾清單副本等著寫的時候整份佔著記憶體：不等額度（3.7.3；3.8.0 起只有它，其他大檔照舊等）。
                // 清單每天更新就每天多寫一次（約 3.6 MB），是額度以外加上去的；離上次寫不到上限的一半時照舊等，
                // 改得很勤也不會一直寫
                let holds_memory = name.starts_with("filter-lists/")
                    && matches!(&p.data, Data::Bytes(_, b) if b.len() >= HELD_BYTES_MIN)
                    && (e.written_at == 0 || now.saturating_sub(e.written_at) >= self.policy.max_age / 2);
                let over = self.policy.class == StorageClass::Flash && !holds_memory && self.stats.bytes_today + size > budget;
                let why = if force {
                    Some(Why::Shutdown)
                } else if p.opts.lazy {
                    aged.then_some(Why::Age)
                } else if due && (!over || critical) {
                    Some(Why::Normal)
                } else if aged {
                    Some(Why::Age)
                } else {
                    if due && over {
                        self.stats.deferred += 1;
                    }
                    None
                };
                (why, size, age)
            };
            let Some(why) = why else { continue };
            // 3.6.3：批次寫入的暫存檔跟舊檔並存到最後才改名，空間被暫時多佔一份（3.6.2 D3 停止時寫 1.5 MB，
            // 寫到一半掉到線以下就刪了清單副本）。放不下的時候先把已經寫好的落地、改名（舊檔跟著放掉），再照平常檢查
            // 每次都要多落地一次（sync），一輪最多 [`EARLY_COMMIT_MAX`] 次：磁碟真的滿了時不會每一份都落地一次
            if batch && early < EARLY_COMMIT_MAX && !staged.is_empty() && !self.fits(&name, size) {
                early += 1;
                debug!("批次寫入：空間不夠寫 {name}，先把已經寫好的 {} 份改名", staged.len());
                self.commit_staged(std::mem::take(&mut staged), &mut first_err);
            }
            if !self.room_for(&name, size) {
                continue;
            }
            let compress = (self.compress)(&name);
            let stored = self.stored(&name);
            let plain = self.path(&name);
            let pending = self.entries.get_mut(&name).unwrap().pending.take().unwrap();
            let r = if batch {
                let r = match &pending.data {
                    Data::Bytes(h, data) => write_tmp(&stored, compress, &mut |w| w.write_all(data), false).map(|(t, _, d)| (t, *h, d)),
                    Data::Stream(f) => write_tmp(&stored, compress, &mut |w| f(w), false),
                };
                r.map(|(tmp, h, disk)| {
                    self.staged_tmp.push(tmp.clone());
                    staged.push(Staged {
                        tmp,
                        path: stored.clone(),
                        other: if compress { plain.clone() } else { statefile::zst_path(&plain) },
                        retire: pending
                            .opts
                            .retire
                            .iter()
                            .filter(|r| *r != &name)
                            .map(|r| self.dir.join(r))
                            .collect(),
                    });
                    (h, disk)
                })
            } else {
                match &pending.data {
                    Data::Bytes(h, data) => write_file(&stored, compress, &mut |w| w.write_all(data)).map(|(_, disk)| (*h, disk)),
                    Data::Stream(f) => write_file(&stored, compress, &mut |w| f(w)),
                }
            };
            let (h, disk) = match r {
                Ok(x) => x,
                Err(e) => {
                    warn!("寫入 {name} 失敗：{e}（留在記憶體，下次再試）");
                    self.entries.get_mut(&name).unwrap().pending = Some(pending);
                    first_err.get_or_insert(e);
                    continue;
                }
            };
            // 另一種格式的舊檔（例如壓縮前的一般 JSON）：只遷移一次（批次模式在改名之後才刪）
            if !batch {
                let other = if compress { plain } else { statefile::zst_path(&plain) };
                if other.exists() {
                    let _ = std::fs::remove_file(&other);
                }
            }
            for r in &pending.opts.retire {
                if !batch {
                    statefile::remove(&self.dir.join(r));
                }
                if r != &name {
                    self.entries.remove(r);
                }
            }
            if why == Why::Age {
                self.stats.forced_by_age += 1;
                // 硬碟的上限是 10 分鐘：以前印成「已經 0.2 小時沒存（上限 0 小時）」
                info!(
                    "{name} 已經 {} 沒存（上限 {}）：不管今天的寫入量，直接寫入 {disk} bytes",
                    fmt_age(age),
                    fmt_age(self.policy.max_age)
                );
            }
            let e = self.entries.get_mut(&name).unwrap();
            e.written_hash = Some(h);
            e.written_at = now;
            e.written_size = disk;
            self.stats.bytes_today += disk;
            self.stats.writes_today += 1;
            n += 1;
            bytes += disk;
        }
        self.staged_tmp.clear();
        if late_important + late_lazy > 0 {
            let secs = shutdown.unwrap_or(SHUTDOWN_BUDGET).as_secs_f32();
            let msg = format!(
                "關機時間有限（{secs:.1} 秒）：重要變動 {all_important} 份寫了 {} 份{}、只有計數變動的 {all_lazy} 份有 {late_lazy} 份沒寫\
                 （計數只用時限的一半；少的只是這段期間的查詢次數與最後出現時間），沒寫的下次啟動用上一次存的",
                all_important - late_important,
                if late_important > 0 {
                    format!(
                        "（沒寫的裡面 {late_learned} 份有驗證結果之類學到的資料，{} 份只是新看到的網域與 IP，再問一次就有）",
                        late_important - late_learned
                    )
                } else {
                    String::new()
                }
            );
            if late_important > 0 {
                warn!("{msg}");
            } else {
                info!("{msg}");
            }
        }
        if shutdown.is_some() {
            self.last_shutdown = Some(ShutdownFlush {
                important: all_important,
                important_late: late_important,
                learned_late: late_learned,
                lazy: all_lazy,
                lazy_late: late_lazy,
            });
        }
        let write_ms = (t0.elapsed().as_millis() as u32).saturating_sub(commit_ms);
        self.commit_staged(staged, &mut first_err);
        if shutdown.is_some() {
            self.last_shutdown_ms = (write_ms, (t0.elapsed().as_millis() as u32).saturating_sub(write_ms));
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok((n, bytes)),
        }
    }

    /// 批次寫入寫好的暫存檔：內容先落地，再依寫的順序改名（分片清單在分片之後），每個資料夾 fsync 一次。
    /// 改名之後不再算「寫好、還沒改名」（空間不夠時可以照常刪）
    fn commit_staged(&mut self, staged: Vec<Staged>, first_err: &mut Option<std::io::Error>) {
        if staged.is_empty() {
            return;
        }
        sync_filesystem(&self.dir);
        let mut dirs: Vec<PathBuf> = Vec::new();
        for s in staged {
            self.staged_tmp.retain(|t| t != &s.tmp);
            if let Err(e) = commit(&s.tmp, &s.path) {
                warn!("改名 {} 失敗：{e}", s.path.display());
                first_err.get_or_insert(e);
                continue;
            }
            if s.other.exists() {
                let _ = std::fs::remove_file(&s.other);
            }
            for r in &s.retire {
                statefile::remove(r);
            }
            if let Some(d) = s.path.parent() {
                if !dirs.iter().any(|x| x == d) {
                    dirs.push(d.to_path_buf());
                }
            }
        }
        for d in dirs {
            sync_dir(&d.join("x"));
        }
    }

    /// 寫入前估計磁碟上的大小：串流內容第一次寫時還不知道大小，用同一個資料夾裡已寫過的檔
    /// （例如其他網域分片）最大的那份估，都沒有就估 256 KB（不然空間檢查擋不住大檔）
    fn size_estimate(&self, name: &str, e: &Entry) -> u64 {
        let known = Self::size_of(e);
        if known > 0 || !matches!(e.pending.as_ref().map(|p| &p.data), Some(Data::Stream(_))) {
            return known;
        }
        let dir = name.rsplit_once('/').map_or("", |x| x.0);
        self.entries
            .iter()
            .filter(|(k, _)| k.rsplit_once('/').map_or("", |x| x.0) == dir)
            .map(|(_, x)| x.written_size)
            .max()
            .filter(|&x| x > 0)
            .unwrap_or(256 * 1024)
    }

    /// 最近一次關機寫入花的時間：（寫暫存檔，落地與改名），毫秒（各批加起來）
    pub fn last_shutdown_ms(&self) -> (u32, u32) {
        self.last_shutdown_ms
    }

    /// 最近一次關機寫入的統計（還沒關過機是 None）
    pub fn last_shutdown(&self) -> Option<ShutdownFlush> {
        self.last_shutdown
    }

    /// 待寫的份數：（重要變動，只有計數變動）
    pub fn pending_kinds(&self) -> (usize, usize) {
        let mut out = (0, 0);
        for p in self.entries.values().filter_map(|e| e.pending.as_ref()) {
            if p.opts.lazy {
                out.1 += 1;
            } else {
                out.0 += 1;
            }
        }
        out
    }

    /// 最久的未存變動（秒）
    pub fn oldest_unsaved(&self, now: u64) -> u64 {
        self.entries
            .values()
            .filter_map(|e| e.pending.as_ref())
            .map(|p| now.saturating_sub(p.since))
            .max()
            .unwrap_or(0)
    }

    /// 預估每天的寫入量（bytes）：昨天的量，或今天到目前為止的量換算成一整天（取大的）
    pub fn estimated_daily(&self, now: u64) -> u64 {
        let elapsed = (now % 86400).max(3600);
        let today = if self.stats.day == now / 86400 { self.stats.bytes_today } else { 0 };
        self.stats.bytes_yesterday.max(today.saturating_mul(86400) / elapsed)
    }

    /// `/api/status` 的 `persist`
    pub fn status_json(&self, now: u64) -> Value {
        let st = self.stats();
        let mut names: Vec<&String> = self.entries.keys().collect();
        names.sort();
        let files: serde_json::Map<String, Value> = names
            .into_iter()
            .map(|k| {
                let e = &self.entries[k];
                (
                    k.clone(),
                    json!({
                        "lastWrite": (e.written_at > 0).then_some(e.written_at * 1000),
                        "pendingSince": e.pending.as_ref().map(|p| p.since * 1000),
                        "countersOnly": e.pending.as_ref().map(|p| p.opts.lazy),
                        "size": e.written_size,
                        "compressed": (self.compress)(k),
                    }),
                )
            })
            .collect();
        json!({
            "class": self.policy.class.name(),
            "storage": self.policy.class.name(),
            "intervalMin": self.policy.min_interval / 60,
            "effectiveIntervalMin": effective_interval(&self.policy, self.mem) / 60,
            "maxAgeHours": self.policy.max_age as f64 / 3600.0,
            "dailyBudgetKB": self.policy.daily_budget / 1024,
            "bytesToday": st.bytes_today,
            "writesToday": st.writes_today,
            "bytesYesterday": st.bytes_yesterday,
            "estimatedDailyBytes": self.estimated_daily(now),
            "deferred": st.deferred,
            "pending": st.pending,
            "pendingImportant": self.pending_kinds().0,
            "pendingCountersOnly": self.pending_kinds().1,
            "oldestUnsavedSec": self.oldest_unsaved(now),
            "forcedByAge": st.forced_by_age,
            "freeBytes": st.free_bytes,
            "minFreeBytes": self.reserve().bytes,
            "space": self.storage_json(),
            "lowSpace": st.low_space,
            "freedBytes": st.freed_bytes,
            "skipped": st.skipped,
            "files": files,
            "filesSummary": self.files_summary(),
        })
    }

    /// 快照檔的加總（3.5.0 F2）：`/api/status?lite=1` 不帶每個檔一筆的 `files`（D3 上 37 KB，CDN 網域資料就有 256 片），
    /// 改帶這一份。`count` 檔數、`bytes` 上次寫入的大小合計、`compressed` 壓縮的檔數、`pending` 有變動還沒寫的檔數、
    /// `oldestWriteAt` 最久沒寫的那個檔上次寫入的時間（毫秒；都還沒寫過是 null）
    pub fn files_summary(&self) -> Value {
        let mut bytes = 0u64;
        let mut compressed = 0usize;
        let mut pending = 0usize;
        let mut oldest: Option<u64> = None;
        for (k, e) in &self.entries {
            bytes = bytes.saturating_add(e.written_size);
            if (self.compress)(k) {
                compressed += 1;
            }
            if e.pending.is_some() {
                pending += 1;
            }
            if e.written_at > 0 {
                oldest = Some(oldest.map_or(e.written_at, |o| o.min(e.written_at)));
            }
        }
        json!({
            "count": self.entries.len(),
            "bytes": bytes,
            "compressed": compressed,
            "pending": pending,
            "oldestWriteAt": oldest.map(|t| t * 1000),
        })
    }
}

/// 暫存檔 + fsync + 改名。
///
/// Unix 上檔案一律只有擁有者能讀寫（0600）：狀態目錄裡有 ACME 帳號金鑰、憑證私鑰、設定頁 token、
/// 社群私鑰、含私鑰的備份暫存檔，其餘的快照（查過的網域、統計）也不該讓同一台機器的其他帳號讀到。
/// 暫存檔一開始就用 0600 建立（不是寫完才改權限），所以私鑰不會有短暫可讀的空窗。
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, &mut |w| w.write_all(data)).map(|_| ())
}

/// 同 `write_atomic`，內容由 `f` 邊產生邊寫進暫存檔（經過緩衝）。回傳（內容雜湊，大小）
pub fn write_atomic_with(path: &Path, gen: &mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>) -> std::io::Result<(u64, u64)> {
    write_file(path, false, gen)
}

/// 「多久沒存」的文字：一小時以上用小時（一位小數），以下用分鐘
fn fmt_age(secs: u64) -> String {
    if secs >= 3600 {
        format!("{:.1} 小時", secs as f64 / 3600.0)
    } else {
        format!("{} 分鐘", secs.div_ceil(60))
    }
}

/// 寫檔（`compress` = 邊寫邊 zstd 壓縮）。回傳（壓縮前內容的雜湊，磁碟上的大小）
/// 關機時寫快照最多花這麼久（之後的不寫）：padavan 等 30 秒、Docker 預設等 10 秒（文件建議 15 秒）就強制結束
pub const SHUTDOWN_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
/// Windows 主控台關閉視窗／登出／關機時（3.5.0 C1）：系統在事件發生後大約 5 秒就強制結束行程，
/// 寫快照最多 3 秒（其他準備與結束各留 1 秒）
pub const CONSOLE_SHUTDOWN_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// 關機時落地（sync、改名）要留多少時間（3.6.9）：量到的「落地 ÷ 寫」比例 × 上次落地之後寫了多久
#[derive(Debug)]
struct Landing {
    /// 上次落地完的時間點
    at: std::time::Duration,
    /// 落地時間 ÷ 寫的時間
    ratio: f32,
}

impl Default for Landing {
    /// 還沒量過：先當 0.5（CR6608 的 UBIFS 實測約 0.3）
    fn default() -> Landing {
        Landing {
            at: std::time::Duration::ZERO,
            ratio: 0.5,
        }
    }
}

impl Landing {
    /// 寫了時限的 1/4 就落地一次：10 秒最多約 4 次，不會每一份都 sync
    fn due(&self, elapsed: std::time::Duration, budget: std::time::Duration) -> bool {
        elapsed.saturating_sub(self.at) >= budget / 4
    }
    fn reserve(&self, elapsed: std::time::Duration) -> std::time::Duration {
        elapsed.saturating_sub(self.at).mul_f32(self.ratio)
    }
    /// 在 `elapsed` 開始落地、花了 `cost`。儲存裝置忽快忽慢：比例留在 0.1～2 之間
    fn landed(&mut self, elapsed: std::time::Duration, cost: std::time::Duration) {
        let wrote = elapsed.saturating_sub(self.at).as_secs_f32().max(0.001);
        self.ratio = (cost.as_secs_f32() / wrote).clamp(0.1, 2.0);
        self.at = elapsed + cost;
    }
}

/// 批次寫入（關機）時寫好、還沒改名的一份
struct Staged {
    tmp: PathBuf,
    path: PathBuf,
    /// 另一種格式的舊檔：改名之後刪
    other: PathBuf,
    /// 這份取代的舊檔：改名之後刪
    retire: Vec<PathBuf>,
}

fn write_file(path: &Path, compress: bool, gen: &mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>) -> std::io::Result<(u64, u64)> {
    let (tmp, h, size) = write_tmp(path, compress, gen, true)?;
    commit(&tmp, path)?;
    sync_dir(path);
    Ok((h, size))
}

/// 寫到暫存檔（`sync` = 寫完立刻 fsync）；失敗時暫存檔刪掉。回傳（暫存檔，內容雜湊，磁碟上的大小）
fn write_tmp(
    path: &Path,
    compress: bool,
    gen: &mut dyn FnMut(&mut dyn Write) -> std::io::Result<()>,
    sync: bool,
) -> std::io::Result<(PathBuf, u64, u64)> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // 暫存檔：主檔名後面加 .tmp（a.json → a.json.tmp）。不用 with_extension：a.json 和 a.txt 會共用同一個暫存檔
    let tmp = tmp_path(path);
    let r = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let f = o.open(&tmp)?;
        // 上次留下來的暫存檔可能是舊版用 0644 建的：mode() 只在新建時有效，這裡再收緊一次
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let buf = std::io::BufWriter::with_capacity(64 * 1024, f);
        let (h, buf) = if compress {
            let mut w = HashWriter::new(statefile::encoder(buf)?);
            gen(&mut w)?;
            w.flush()?;
            let h = w.finish().0;
            (h, w.inner.finish()?)
        } else {
            let mut w = HashWriter::new(buf);
            gen(&mut w)?;
            w.flush()?;
            (w.finish().0, w.inner)
        };
        let f = buf.into_inner().map_err(|e| e.into_error())?;
        if sync {
            f.sync_all()?;
        }
        let size = f.metadata()?.len();
        Ok((h, size))
    })();
    match r {
        Ok((h, size)) => Ok((tmp, h, size)),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// 暫存檔改名成正式檔名（呼叫端負責之後 fsync 資料夾）；設定目錄裡的檔案排一次 KUROSHIO_ON_CONFIG_WRITE
fn commit(tmp: &Path, path: &Path) -> std::io::Result<()> {
    if let Err(e) = std::fs::rename(tmp, path) {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    crate::confhook::touched(path);
    Ok(())
}

/// 整個檔案系統的資料寫進儲存裝置（關機時一次做，取代每個檔案各自 fsync）。
/// Linux 用 syncfs（只同步快照目錄所在的檔案系統），其他 Unix 用 sync；Windows 每個檔案已經各自 sync
fn sync_filesystem(dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Ok(d) = std::fs::File::open(dir) {
            // SAFETY：d 在這段期間有效
            if unsafe { libc::syncfs(d.as_raw_fd()) } == 0 {
                return;
            }
        }
        unsafe { libc::sync() };
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = dir;
        unsafe { libc::sync() };
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// 寫入用的暫存檔名
pub fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// 改名之後 fsync 所在資料夾（Unix；Windows 不支援開資料夾來 sync，改名本身已經寫進日誌）
pub fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kuroshio-persist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("mode");
        let f = dir.join("acme-account.json");
        // 舊版留下、所有人可讀的檔案與暫存檔：重寫之後都收緊成 0600
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&f, b"old").unwrap();
        std::fs::write(tmp_path(&f), b"junk").unwrap();
        for p in [&f, &tmp_path(&f)] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_atomic(&f, b"secret").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"secret");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!tmp_path(&f).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn policy_intervals() {
        assert_eq!(Policy::new(StorageClass::Flash, 0, 4096).min_interval, 6 * 3600);
        assert_eq!(Policy::new(StorageClass::Flash, 0, 4096).min_interval, 6 * 3600, "不分硬體等級");
        assert_eq!(Policy::new(StorageClass::Flash, 1, 4096).min_interval, 3600, "Flash 最短 1 小時");
        assert_eq!(Policy::new(StorageClass::Disk, 0, 4096).min_interval, 600);
        // 最久未存：Flash 1–24 小時；硬碟照舊（間隔一到就寫）
        let f = |h| Policy::new(StorageClass::Flash, 0, 4096).with_max_age_hours(h).max_age;
        assert_eq!(f(0), 24 * 3600);
        assert_eq!(f(6), 6 * 3600);
        assert_eq!(f(100), 24 * 3600, "Flash 上最多 24 小時");
        assert_eq!(Policy::new(StorageClass::Disk, 0, 4096).with_max_age_hours(24).max_age, 600);
    }

    #[test]
    fn interval_follows_memory() {
        // 保留 16 MB（遲滯 8 MB）
        let mem = |t: u64, a: u64| Mem {
            total: Some(t << 20),
            avail: Some(a << 20),
            reserve: 16 << 20,
        };
        let flash = Policy::new(StorageClass::Flash, 0, 4096);
        let h = 3600;
        assert_eq!(
            effective_interval(&flash, mem(1024, 700)),
            24 * h,
            "保留量以上很多：留到最久未存上限"
        );
        assert_eq!(effective_interval(&flash, mem(256, 150)), 12 * h, "普通：上限的一半");
        assert_eq!(effective_interval(&flash, mem(128, 60)), 6 * h, "不多：預設間隔（不分硬體等級）");
        assert_eq!(effective_interval(&flash, Mem::UNKNOWN), 6 * h, "量不到：預設間隔");
        assert_eq!(effective_interval(&flash, mem(128, 20)), h, "保留 + 遲滯以內：最多 1 小時");
        assert_eq!(effective_interval(&flash, mem(1024, 7)), 0, "低於保留量一半：馬上寫");
        // 保留量大的機器（使用者設 512 MB）：同樣的可用量，間隔短一些
        // 用 bytes 比（3.7.2）：以前先捨去成 MB，保留量 15 MB、可用 7.99 MB 會說成不足、跳過每日寫入上限
        let near = Mem {
            total: Some(128 << 20),
            avail: Some((8 << 20) - 10_000),
            reserve: 15 << 20,
        };
        assert_eq!(near.pressure(), Pressure::Low);
        let big = |a: u64| Mem {
            total: Some(4096 << 20),
            avail: Some(a << 20),
            reserve: 512 << 20,
        };
        assert_eq!(effective_interval(&flash, big(700)), h, "可用 700 MB 還在保留 + 遲滯（768 MB）以內");
        // 一律不超過最久未存上限
        let short = Policy::new(StorageClass::Flash, 0, 4096).with_max_age_hours(4);
        assert_eq!(effective_interval(&short, mem(1024, 700)), 4 * h);
        assert_eq!(effective_interval(&short, mem(128, 60)), 4 * h);
        // 使用者自己設的間隔不跟著記憶體拉長
        let fixed = Policy::new(StorageClass::Flash, 120, 4096);
        assert_eq!(effective_interval(&fixed, mem(1024, 700)), 2 * h);
        // 硬碟：照舊 10 分鐘
        assert_eq!(effective_interval(&Policy::new(StorageClass::Disk, 0, 4096), mem(4096, 3000)), 600);
    }

    #[test]
    fn interval_unchanged_and_shutdown() {
        let dir = tmpdir("a");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        let t0 = 1_000_000;
        p.stage("pools.json", b"v1".to_vec());
        assert_eq!(p.flush(t0).unwrap(), 1, "第一次直接寫");
        assert_eq!(std::fs::read(dir.join("pools.json")).unwrap(), b"v1");

        p.stage("pools.json", b"v1".to_vec());
        assert_eq!(p.stats().pending, 0, "內容沒變不排入");

        p.stage("pools.json", b"v2".to_vec());
        assert_eq!(p.flush(t0 + 3600).unwrap(), 0, "未滿 6 小時不寫");
        assert_eq!(p.flush(t0 + 6 * 3600).unwrap(), 1);
        assert_eq!(std::fs::read(dir.join("pools.json")).unwrap(), b"v2");

        p.stage("pools.json", b"v3".to_vec());
        assert_eq!(p.flush_all(t0 + 6 * 3600 + 5).unwrap(), 1, "關機時不管間隔");
        assert_eq!(p.stats().writes_today, 3);
        assert!(!dir.join("pools.tmp").exists(), "沒有留下暫存檔");

        // 重開機：讀回快照後，內容沒變就不會重寫
        let mut q = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        assert_eq!(q.load("pools.json").unwrap(), b"v3");
        q.stage("pools.json", b"v3".to_vec());
        assert_eq!(q.flush(t0 + 100 * 86400).unwrap(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn daily_budget_defers() {
        let dir = tmpdir("b");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1)); // 每天 1 KB
        let t = 2_000_000 * 86400 / 86400;
        p.stage_with("a", Snapshot::Bytes(vec![1; 800]), Opts::default(), t);
        p.stage_with("b", Snapshot::Bytes(vec![2; 800]), Opts::default(), t);
        assert_eq!(p.flush(t).unwrap(), 1, "第二份超過今天的節奏目標");
        assert_eq!(p.stats().deferred, 1);
        assert_eq!(p.stats().pending, 1);
        assert_eq!(p.flush(t + 86400).unwrap(), 1, "隔天額度重算");
        // Disk 不受每日上限限制
        let mut d = Persister::new(dir.join("disk"), Policy::new(StorageClass::Disk, 0, 1));
        d.stage("a", vec![1; 4096]);
        d.stage("b", vec![2; 4096]);
        assert_eq!(d.flush(t).unwrap(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.7.3：分片再多也不會把排程紀錄這類小檔擠到最久未存上限；額度先給有學到東西的、放最久的分片
    #[test]
    fn shards_do_not_starve_small_files() {
        let dir = tmpdir("share");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 8)); // 每天 8 KB：分片最多 7 KB
        let t = 5_000 * 86400;
        let shard = |i: usize| format!("cdn/domains/16-{i:03}.json");
        let kb = |b: u8| Snapshot::Bytes(vec![b; 1000]);
        for i in 0..10 {
            let opts = Opts {
                relearn: i < 2, // 編號最小的兩片只是新看到的網域
                ..Opts::default()
            };
            p.stage_with(&shard(i), kb(i as u8), opts, t + 100 - i as u64); // 編號大的放比較久
        }
        p.stage_with("jobs.json", kb(99), Opts::default(), t + 100);
        p.flush(t + 200).unwrap();
        assert!(!p.is_pending("jobs.json"), "小檔先寫");
        let left: Vec<usize> = (0..10).filter(|i| p.is_pending(&shard(*i))).collect();
        assert_eq!(left, [0, 1, 2, 3], "先寫放最久的；再問一次就有的排最後");
        // 當天稍後才變動的小檔還有額度，分片沒有
        p.stage_with("pools.json", kb(98), Opts::default(), t + 7 * 3600);
        assert_eq!(p.flush(t + 7 * 3600).unwrap(), 1);
        assert!(!p.is_pending("pools.json"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.7.3：額度用完時，佔著記憶體的大份內容（過濾清單副本）照樣寫出；改得很勤時照舊等額度
    #[test]
    fn large_held_content_does_not_wait_for_budget() {
        let dir = tmpdir("held");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1)); // 每天 1 KB
        let t = 6_000 * 86400;
        let list = |b: u8| Snapshot::Bytes(vec![b; HELD_BYTES_MIN]);
        p.stage_with("a", Snapshot::Bytes(vec![1; 1000]), Opts::default(), t);
        p.flush(t).unwrap();
        p.stage_with("filter-lists/x.zst", list(1), Opts::default(), t);
        p.stage_with("z", list(9), Opts::default(), t);
        assert_eq!(p.flush(t + 300).unwrap(), 1, "清單副本寫出，別的大檔照舊等額度（3.8.0）");
        assert!(p.is_pending("z"));
        p.stage_with("filter-lists/x.zst", list(2), Opts::default(), t + 7 * 3600);
        assert_eq!(p.flush(t + 7 * 3600).unwrap(), 0, "7 小時前才寫過：等額度");
        assert_eq!(p.flush(t + 13 * 3600).unwrap(), 1, "過了上限的一半就寫");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn age_text_uses_minutes_below_an_hour() {
        assert_eq!(fmt_age(600), "10 分鐘");
        assert_eq!(fmt_age(720), "12 分鐘");
        assert_eq!(fmt_age(86400), "24.0 小時");
    }

    #[test]
    fn max_age_forces_write_over_budget() {
        // (i) 超過每日寫入量也一樣：變動放到最久未存上限就一定寫出
        let dir = tmpdir("age");
        let pol = Policy::new(StorageClass::Flash, 0, 1).with_max_age_hours(24); // 每天 1 KB
        let mut p = Persister::new(&dir, pol);
        let t0 = 3_000 * 86400 + 3600;
        p.stage_with("big", Snapshot::Bytes(vec![7; 900]), Opts::default(), t0);
        assert_eq!(p.flush(t0).unwrap(), 1);
        p.stage_with("other", Snapshot::Bytes(vec![8; 900]), Opts::default(), t0);
        assert_eq!(p.flush(t0 + 7 * 3600).unwrap(), 0, "超過今天的量：延後");
        // 同一天稍後再變動：「從什麼時候開始沒存」還是第一次的時間
        p.stage_with("other", Snapshot::Bytes(vec![9; 900]), Opts::default(), t0 + 10 * 3600);
        assert_eq!(p.flush(t0 + 20 * 3600).unwrap(), 0);
        assert_eq!(p.oldest_unsaved(t0 + 20 * 3600), 20 * 3600);
        // 隔天額度又被別的檔用掉
        p.stage_with("big", Snapshot::Bytes(vec![1; 1000]), Opts::default(), t0 + 22 * 3600);
        let big = std::collections::HashSet::from(["big".to_string()]);
        assert_eq!(p.flush_only(t0 + 23 * 3600 + 1, &big).unwrap(), 1, "big 先用掉隔天的額度");
        assert_eq!(p.flush(t0 + 23 * 3600 + 2).unwrap(), 0, "other 還沒滿 24 小時");
        assert_eq!(p.flush(t0 + 24 * 3600).unwrap(), 1, "滿 24 小時：不管額度直接寫");
        assert_eq!(std::fs::read(dir.join("other")).unwrap(), vec![9; 900]);
        assert_eq!(p.stats().forced_by_age, 1);
        assert_eq!(p.oldest_unsaved(t0 + 24 * 3600), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn counters_only_wait_for_max_age() {
        let dir = tmpdir("lazy");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_max_age_hours(24));
        let t0 = 4_000 * 86400;
        let lazy = Opts {
            lazy: true,
            ..Opts::default()
        };
        p.stage_with("s1", Snapshot::Bytes(b"x".to_vec()), lazy.clone(), t0);
        assert_eq!(p.flush(t0).unwrap(), 0, "只有計數：不單獨寫");
        assert_eq!(p.flush(t0 + 23 * 3600).unwrap(), 0);
        assert_eq!(p.flush(t0 + 24 * 3600).unwrap(), 1, "到了最久未存上限才寫");
        // 計數之後又有重要變動：照一般的間隔寫，「沒存的時間」從計數變動時算
        p.stage_with("s1", Snapshot::Bytes(b"y".to_vec()), lazy, t0 + 25 * 3600);
        p.stage_with("s1", Snapshot::Bytes(b"z".to_vec()), Opts::default(), t0 + 31 * 3600);
        assert_eq!(p.flush(t0 + 31 * 3600).unwrap(), 1);
        assert_eq!(std::fs::read(dir.join("s1")).unwrap(), b"z");
        // 關機：只有計數的也寫
        p.stage_with(
            "s1",
            Snapshot::Bytes(b"w".to_vec()),
            Opts {
                lazy: true,
                ..Opts::default()
            },
            t0 + 32 * 3600,
        );
        assert_eq!(p.flush_all(t0 + 32 * 3600).unwrap(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn compressed_and_migrated() {
        let dir = tmpdir("zst");
        std::fs::create_dir_all(dir.join("cdn")).unwrap();
        // 舊版留下的一般 JSON
        let body = br#"{"providers":{"cloudflare":{"v4":[{"ip":"104.16.0.1"}]}}}"#.repeat(50);
        std::fs::write(dir.join("cdn/pools.json"), &body).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        p.set_compress(|n| n.starts_with("cdn/"));
        assert_eq!(p.load("cdn/pools.json").unwrap(), body);
        // 內容沒變也要寫一次新格式（只遷移一次）
        p.stage("cdn/pools.json", body.clone());
        assert_eq!(p.flush(now_secs() + 7 * 3600).unwrap(), 1);
        assert!(!dir.join("cdn/pools.json").exists(), "寫出壓縮檔後刪掉一般 JSON");
        let z = std::fs::read(dir.join("cdn/pools.json.zst")).unwrap();
        assert!(z.len() * 10 < body.len(), "壓縮後 {} / {}", z.len(), body.len());
        assert_eq!(p.stats().bytes_today, z.len() as u64, "寫入量算磁碟上的大小");
        // 重開機：讀得回來、內容沒變不重寫
        let mut q = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        q.set_compress(|n| n.starts_with("cdn/"));
        assert_eq!(q.load("cdn/pools.json").unwrap(), body);
        q.stage("cdn/pools.json", body.clone());
        assert_eq!(q.stats().pending, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.4.2：關機的批次寫入。全部寫好、沒有留下暫存檔；舊格式與被取代的舊檔改名之後才刪；
    /// 小檔排在大檔前面、分片清單在分片之後
    /// 3.6.7：記憶體控制移出 CDN 冷資料只寫要移出的分片，其他有變動的檔留著照平常寫
    #[test]
    fn flush_only_writes_just_the_named_files() {
        let dir = tmpdir("only");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1)); // 每天 1 KB：照樣寫
        let t = 6_000 * 86400;
        for n in ["cdn/d1.json", "cdn/d2.json", "jobs.json"] {
            p.stage_with(n, Snapshot::Bytes(vec![b'a'; 2000]), Opts::default(), t);
        }
        let only: std::collections::HashSet<String> = ["cdn/d2.json".to_string(), "cdn/d9.json".to_string()].into();
        assert_eq!(p.flush_only(t, &only).unwrap(), 1, "沒有登記的名稱不算");
        assert!(dir.join("cdn/d2.json").exists());
        assert!(!dir.join("cdn/d1.json").exists() && !dir.join("jobs.json").exists());
        assert!(!p.is_pending("cdn/d2.json"));
        assert!(p.is_pending("cdn/d1.json") && p.is_pending("jobs.json"), "其他的還在等寫");
        assert_eq!(p.flush_all(t).unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_yielding_stops_and_keeps_the_rest() {
        let dir = tmpdir("yield");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Disk, 0, 0));
        let t = 6_000 * 86400;
        for n in ["a.json", "b.json", "c.json"] {
            p.stage_with(n, Snapshot::Bytes(vec![b'x'; 100]), Opts::default(), t);
        }
        // 寫完第一份之後有人在等
        let calls = std::cell::Cell::new(0);
        let stop = || {
            calls.set(calls.get() + 1);
            calls.get() > 1
        };
        assert_eq!(p.flush_yielding(t, &stop).unwrap(), 1);
        assert!(dir.join("a.json").exists() && !p.is_pending("a.json"));
        assert!(p.is_pending("b.json") && p.is_pending("c.json"), "沒寫的留到下一輪");
        assert_eq!(p.flush_yielding(t + 600, &|| false).unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_batch_flush() {
        let dir = tmpdir("batch");
        std::fs::create_dir_all(dir.join("cdn")).unwrap();
        std::fs::write(dir.join("old.json"), b"legacy").unwrap();
        std::fs::write(dir.join("cdn/d1.json"), b"plain-old").unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1)); // 每天 1 KB：關機照樣全部寫
        p.set_compress(|n| n.starts_with("cdn/"));
        let t = 6_000 * 86400;
        p.stage_with("cdn/d1.json", Snapshot::Bytes(vec![b'a'; 4000]), Opts::default(), t);
        p.stage_with("cdn/d2.json", Snapshot::Bytes(vec![b'b'; 4000]), Opts::default(), t);
        p.stage_with("jobs.json", Snapshot::Bytes(b"{}".to_vec()), Opts::default(), t);
        let m = Opts {
            after: vec!["cdn/d1.json".into(), "cdn/d2.json".into()],
            retire: vec!["old.json".into()],
            ..Opts::default()
        };
        p.stage_with("cdn/index.json", Snapshot::Bytes(b"i".to_vec()), m, t);
        let (n, _) = p.flush_for_shutdown(t).unwrap();
        assert_eq!(n, 4);
        assert_eq!(std::fs::read(dir.join("jobs.json")).unwrap(), b"{}");
        assert!(dir.join("cdn/d1.json.zst").exists() && dir.join("cdn/d2.json.zst").exists());
        assert!(dir.join("cdn/index.json.zst").exists());
        assert!(!dir.join("cdn/d1.json").exists(), "舊格式改名之後刪掉");
        assert!(!dir.join("old.json").exists(), "被取代的舊檔改名之後刪掉");
        let left: Vec<_> = walk(&dir).into_iter().filter(|f| f.to_string_lossy().ends_with(".tmp")).collect();
        assert!(left.is_empty(), "沒有留下暫存檔：{left:?}");
        assert_eq!(p.stats().pending, 0);
        // 讀得回來
        let mut q = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        q.set_compress(|n| n.starts_with("cdn/"));
        assert_eq!(q.load("cdn/d2.json").unwrap(), vec![b'b'; 4000]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.5.0 C1：關機寫快照的時間上限可以指定（注入的時鐘：每量一次過 1 秒）。小檔先寫；
    /// 3 秒的上限寫 3 份就停，剩下的留在記憶體；10 秒的上限全部寫完
    #[test]
    fn flush_for_shutdown_respects_custom_budget() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;
        let stage = |p: &mut Persister, t: u64| {
            for (i, n) in ["e.json", "d.json", "c.json", "b.json", "a.json"].iter().enumerate() {
                // e 最小、a 最大：小檔先寫
                p.stage_with(n, Snapshot::Bytes(vec![b'x'; 100 * (i + 1)]), Opts::default(), t);
            }
        };
        let t = 6_000 * 86400;
        for (budget, want) in [(Duration::from_secs(3), 3usize), (Duration::from_secs(10), 5)] {
            let dir = tmpdir(&format!("budget{}", budget.as_secs()));
            std::fs::create_dir_all(&dir).unwrap();
            let mut p = Persister::new(&dir, Policy::new(StorageClass::Disk, 0, 4096));
            let ticks = std::sync::Arc::new(AtomicU32::new(0));
            let t2 = ticks.clone();
            p.set_elapsed_probe(move || Duration::from_secs(t2.fetch_add(1, Ordering::Relaxed) as u64));
            stage(&mut p, t);
            let (n, _) = p.flush_for_shutdown_within(t, budget).unwrap();
            assert_eq!(n, want, "{budget:?}");
            assert_eq!(p.stats().pending, 5 - want, "寫不完的留著（下次啟動用上一次存的）");
            assert!(dir.join("e.json").exists() && dir.join("d.json").exists(), "小檔先寫");
            assert_eq!(dir.join("a.json").exists(), want == 5, "大檔排最後");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// 3.5.0 C5：關機時重要變動先寫（小檔先），只有計數變動的（CDN 分片的查詢次數）排在所有重要變動之後、
    /// 只用時限的一半；來不及寫的留著。注入的時鐘：每量一次過 1 秒
    #[test]
    fn shutdown_skips_lazy_and_writes_small_files_first() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;
        let dir = tmpdir("lazyshut");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1));
        let ticks = std::sync::Arc::new(AtomicU32::new(0));
        let t2 = ticks.clone();
        p.set_elapsed_probe(move || Duration::from_secs(t2.fetch_add(1, Ordering::Relaxed) as u64));
        let t = 6_000 * 86400;
        let lazy = Opts {
            lazy: true,
            ..Opts::default()
        };
        // 只有計數變動的分片比重要的檔小：照樣排在重要變動後面
        for (i, n) in ["s1", "s2", "s3", "s4"].iter().enumerate() {
            p.stage_with(n, Snapshot::Bytes(vec![b'c'; 10 * (i + 1)]), lazy.clone(), t);
        }
        for (n, size) in [("big", 3000), ("jobs", 100), ("pools", 2000)] {
            p.stage_with(n, Snapshot::Bytes(vec![b'i'; size]), Opts::default(), t);
        }
        assert_eq!(p.pending_kinds(), (3, 4));
        let st = p.status_json(t);
        assert_eq!(
            (st["pendingImportant"].as_u64(), st["pendingCountersOnly"].as_u64()),
            (Some(3), Some(4))
        );
        // 時限 10 秒：第 0、1、2 秒寫 3 份重要的；只有計數的只用到第 5 秒 → 第 3、4 秒寫 2 份（小的先），另外 2 份不寫
        let (n, _) = p.flush_for_shutdown_within(t, Duration::from_secs(10)).unwrap();
        assert_eq!(n, 5);
        for f in ["big", "jobs", "pools", "s1", "s2"] {
            assert!(dir.join(f).exists(), "{f}");
        }
        assert!(!dir.join("s3").exists() && !dir.join("s4").exists(), "只有計數變動的來不及就不寫");
        assert_eq!(p.pending_kinds(), (0, 2), "沒寫的留著");
        assert_eq!(
            p.last_shutdown(),
            Some(ShutdownFlush {
                important: 3,
                important_late: 0,
                learned_late: 0,
                lazy: 4,
                lazy_late: 2
            })
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.5.0 C5：時限很短（主控台關閉的 3 秒）時，只有計數變動的不佔重要變動的時間；統計分開算
    /// （日誌的「重要變動 N 份寫了 M 份、只有計數變動的 K 份沒寫」用的就是這組數字）
    #[test]
    fn shutdown_log_reports_skipped_lazy() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;
        let dir = tmpdir("lazyshut2");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Disk, 0, 4096));
        let ticks = std::sync::Arc::new(AtomicU32::new(0));
        let t2 = ticks.clone();
        p.set_elapsed_probe(move || Duration::from_secs(t2.fetch_add(1, Ordering::Relaxed) as u64));
        let t = 6_000 * 86400;
        for i in 0..4usize {
            p.stage_with(&format!("i{i}"), Snapshot::Bytes(vec![b'i'; 100 * (i + 1)]), Opts::default(), t);
        }
        for i in 0..3usize {
            let lazy = Opts {
                lazy: true,
                ..Opts::default()
            };
            p.stage_with(&format!("c{i}"), Snapshot::Bytes(vec![b'c'; 10]), lazy, t);
        }
        let (n, _) = p.flush_for_shutdown_within(t, Duration::from_secs(3)).unwrap();
        assert_eq!(n, 3, "3 秒寫 3 份重要的（小的先）");
        assert!(dir.join("i0").exists() && dir.join("i2").exists() && !dir.join("i3").exists());
        assert!(!dir.join("c0").exists(), "只有計數變動的一份都沒佔到時間");
        assert_eq!(
            p.last_shutdown(),
            Some(ShutdownFlush {
                important: 4,
                important_late: 1,
                learned_late: 1,
                lazy: 3,
                lazy_late: 3
            })
        );
        // 管理介面的「立即儲存」沒有時限：全部寫
        assert_eq!(p.flush_all(t).unwrap(), 4);
        assert_eq!(p.pending_kinds(), (0, 0));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.6.9：落地算進時限。模擬 CR6608（一份 40 毫秒、落地是寫的 0.3 倍或突然變慢）：總時間不超過 10 秒，
    /// 而且落地分成幾次、不是每一份一次
    #[test]
    fn shutdown_landing_stays_within_budget() {
        use std::time::Duration;
        let budget = Duration::from_secs(10);
        for (ratio, min_files) in [(0.05f32, 200), (0.3, 170), (0.5, 140), (1.0, 100)] {
            let (mut l, mut t, mut staged, mut n, mut lands) = (Landing::default(), Duration::ZERO, Duration::ZERO, 0, 0);
            let file = Duration::from_millis(40);
            for _ in 0..1000 {
                if !staged.is_zero() && l.due(t, budget) {
                    let cost = staged.mul_f32(ratio);
                    l.landed(t, cost);
                    t += cost;
                    staged = Duration::ZERO;
                    lands += 1;
                }
                let reserve = if staged.is_zero() { Duration::ZERO } else { l.reserve(t) };
                if t + reserve >= budget {
                    break;
                }
                t += file;
                staged += file;
                n += 1;
            }
            t += staged.mul_f32(ratio);
            assert!(t <= budget + 2 * file, "比例 {ratio}：{t:?}");
            assert!(n >= min_files, "比例 {ratio}：寫了 {n} 份");
            assert!(lands <= 4, "比例 {ratio}：落地 {lands} 次");
        }
    }

    /// 3.6.9：關機寫到一半，前面幾批已經改名（被強制結束也算數）；沒有驗證結果的排在有的後面，就算它比較小
    #[cfg(unix)]
    #[test]
    fn shutdown_lands_in_batches_and_writes_learned_first() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;
        let dir = tmpdir("landing");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        let ticks = std::sync::Arc::new(AtomicU32::new(0));
        let t2 = ticks.clone();
        p.set_elapsed_probe(move || Duration::from_secs(t2.fetch_add(1, Ordering::Relaxed) as u64));
        let t = 6_000 * 86400;
        let relearn = Opts {
            relearn: true,
            ..Opts::default()
        };
        for i in 0..6usize {
            p.stage_with(&format!("seen{i}"), Snapshot::Bytes(vec![b's'; 10 + i]), relearn.clone(), t);
        }
        for i in 0..3usize {
            p.stage_with(&format!("ok{i}"), Snapshot::Bytes(vec![b'o'; 1000 + i]), Opts::default(), t);
        }
        // 時限 8 秒：寫了 2 秒落地一次，第 4 份開始寫的時候前 2 份已經改名
        let landed = std::sync::Arc::new(AtomicU32::new(99));
        let (l2, d2) = (landed.clone(), dir.clone());
        p.stage_with(
            "mid",
            Snapshot::Stream(Arc::new(move |w| {
                let n = (0..3).filter(|i| d2.join(format!("ok{i}")).exists()).count();
                l2.store(n as u32, Ordering::Relaxed);
                w.write_all(&[b'm'; 2000])
            })),
            Opts::default(),
            t,
        );
        p.flush_for_shutdown_within(t, Duration::from_secs(8)).unwrap();
        assert_eq!(landed.load(Ordering::Relaxed), 2, "前面幾份已經改名");
        assert!(dir.join("mid").exists() && dir.join("seen0").exists());
        let s = p.last_shutdown().unwrap();
        assert!(s.important_late > 0 && s.learned_late == 0, "來不及的都是再問一次就有的：{s:?}");
        // 同一片先後登記兩次：任一次有學到東西就算有；只有計數的那一次不影響
        let lazy = Opts {
            lazy: true,
            ..Opts::default()
        };
        for (a, b, want) in [
            (&relearn, &Opts::default(), (false, false)),
            (&Opts::default(), &relearn, (false, false)),
            (&relearn, &lazy, (false, true)),
            (&lazy, &relearn, (false, true)),
            (&lazy, &Opts::default(), (false, false)),
        ] {
            let mut q = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
            q.stage_with("x", Snapshot::Bytes(b"1".to_vec()), a.clone(), t);
            q.stage_with("x", Snapshot::Bytes(b"2".to_vec()), b.clone(), t);
            let o = &q.entries["x"].pending.as_ref().unwrap().opts;
            assert_eq!((o.lazy, o.relearn), want, "{a:?} 再 {b:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.4.2：關機批次寫入時空間吃緊，「先刪可刪的檔」不能刪到前面已寫好、還沒改名的暫存檔
    #[test]
    fn shutdown_batch_keeps_staged_tmp_when_space_is_low() {
        let dir = tmpdir("batchlow");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        // 每一份先回報空間不夠（會先刪可刪的檔，.tmp 是最先被刪的那一級），刪完再回報夠了
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c2 = calls.clone();
        p.set_free_probe(move |_| {
            let n = c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(if n.is_multiple_of(2) { 1024 } else { 1 << 30 })
        });
        let t = 6_000 * 86400;
        p.stage_with("a.json", Snapshot::Bytes(vec![b'a'; 100]), Opts::default(), t);
        p.stage_with("b.json", Snapshot::Bytes(vec![b'b'; 200]), Opts::default(), t);
        p.stage_with("c.json", Snapshot::Bytes(vec![b'c'; 300]), Opts::default(), t);
        p.flush_for_shutdown(t).unwrap();
        assert_eq!(std::fs::read(dir.join("a.json")).unwrap(), vec![b'a'; 100]);
        assert_eq!(std::fs::read(dir.join("b.json")).unwrap(), vec![b'b'; 200]);
        assert_eq!(std::fs::read(dir.join("c.json")).unwrap(), vec![b'c'; 300]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn walk(d: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    /// 3.6.3（3.6.2 D3 停止時刪了 4 份清單副本）：批次寫入的暫存檔跟舊檔並存到最後才改名，寫到一半可用空間掉到線以下。
    /// 放不下的時候先把寫好的改名（舊檔放掉），不刪清單副本；登記之後問得到這一輪要寫多少
    #[test]
    fn shutdown_batch_commits_before_deleting_list_copies() {
        let dir = tmpdir("batch-room");
        std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
        let copy = dir.join("filter-lists/0a1b2c3d.txt.zst");
        std::fs::write(&copy, vec![0; 600_000]).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(0, 0, 1024));
        let now = 7_000 * 86_400;
        let shards: Vec<String> = (0..50).map(|i| format!("cdn/domains/64-{i:03}.json")).collect();
        for s in &shards {
            p.stage_with(s, Snapshot::Bytes(vec![1; 8_000]), Opts::default(), now);
        }
        p.flush_all(now).unwrap();
        // 檔案系統：容量固定，可用 = 容量 − 目錄裡所有的檔（含還沒改名的暫存檔）
        let used = |d: &Path| walk(d).iter().map(|f| f.metadata().map_or(0, |m| m.len())).sum::<u64>();
        for s in &shards {
            p.stage_with(s, Snapshot::Bytes(vec![2; 8_000]), Opts::default(), now);
        }
        p.stage_with("stats.json", Snapshot::Bytes(vec![3; 20_000]), Opts::default(), now);
        let line = p.reserve().keep_line();
        let cap = used(&dir) + line + 150_000;
        let d2 = dir.clone();
        p.set_free_probe(move |_| Some(cap.saturating_sub(used(&d2))));
        assert_eq!(p.space_shortfall(), 0, "只看最大一份可重建檔：估「不缺」（同 3.6.2 D3 停止前）");
        assert!(p.pending_shortfall(true) > 0, "登記之後看得到批次要寫 420 KB");
        assert_eq!(p.pending_shortfall(false), 0, "一份一份寫只多最大一份暫存檔：夠");
        p.flush_for_shutdown_within(now, std::time::Duration::from_secs(10)).unwrap();
        let files = walk(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(files.contains(&copy), "先把寫好的改名，不刪清單副本");
        assert!(files.iter().any(|f| f.ends_with("stats.json")), "改名之後放得下，統計照寫");
        assert!(!files.iter().any(|f| f.to_string_lossy().ends_with(".tmp")), "暫存檔都改名了");
    }

    /// 3.6.4（3.6.3 D3：狀態目錄剩約 2.5 MB，更新過的 4 份過濾清單一直換不掉舊副本，每次重新啟動都回到更新前的內容）：
    /// 換掉同名的舊檔只算淨增加的量；寫的期間新舊並存，那時候不吃到保留量。新的一份（沒有舊檔）照舊要整份的空間
    #[test]
    fn replacing_a_copy_counts_only_the_growth() {
        let dir = tmpdir("replace-room");
        std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
        let copy = dir.join("filter-lists/0a1b2c3d.txt.zst");
        std::fs::write(&copy, vec![0; 700_000]).unwrap();
        std::fs::write(dir.join("stats.json"), vec![0; 300_000]).unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(1, 0, 0));
        let now = 7_000 * 86_400;
        let used = |d: &Path| walk(d).iter().map(|f| f.metadata().map_or(0, |m| m.len())).sum::<u64>();
        let line = p.reserve().keep_line();
        assert!(line > 1 << 20);
        // 可用 = 容量 − 目錄裡所有的檔：現在比「保留 + 遲滯」多 200 KB
        let cap = used(&dir) + line + 200_000;
        let d2 = dir.clone();
        p.set_free_probe(move |_| Some(cap.saturating_sub(used(&d2))));
        assert!(
            p.has_room_for_optional("filter-lists/0a1b2c3d.txt.zst", 720_000),
            "換掉舊副本：只多 20 KB"
        );
        assert!(
            !p.has_room_for_optional("filter-lists/0e0f1011.txt.zst", 720_000),
            "新的一份：要整份的空間"
        );

        // 更新過的清單換掉舊副本（以前：需要「保留 + 遲滯」再加 784 KB，放不下，交回記憶體）
        p.stage_with(
            "filter-lists/0a1b2c3d.txt.zst",
            Snapshot::Bytes(vec![1; 720_000]),
            Opts::default(),
            now,
        );
        // 可重建的檔也一樣：統計從 300 KB 長到 310 KB
        p.stage_with("stats.json", Snapshot::Bytes(vec![2; 310_000]), Opts::default(), now);
        // 新的一份副本：沒有舊檔可以換，放不下
        p.stage_with(
            "filter-lists/0e0f1011.txt.zst",
            Snapshot::Bytes(vec![3; 720_000]),
            Opts::default(),
            now,
        );
        p.flush_all(now).unwrap();
        let dropped: Vec<String> = p.take_dropped_optional().into_iter().map(|d| d.0).collect();
        let copy_len = std::fs::metadata(&copy).map_or(0, |m| m.len());
        let stats_len = std::fs::metadata(dir.join("stats.json")).map_or(0, |m| m.len());
        let new_exists = dir.join("filter-lists/0e0f1011.txt.zst").exists();
        let free_after = cap.saturating_sub(used(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(copy_len, 720_000, "舊副本換成更新後的內容");
        assert_eq!(stats_len, 310_000, "統計照寫");
        assert!(!new_exists, "新的一份照舊放不下");
        assert_eq!(dropped, vec!["filter-lists/0e0f1011.txt.zst".to_string()], "放不下的交回記憶體");
        assert!(free_after >= line, "寫完還在「保留 + 遲滯」以上（{free_after} / {line}）");
    }

    #[test]
    fn ordered_writes_and_retire() {
        // 分片清單要等分片都寫好才寫；寫好之後刪掉舊檔
        let dir = tmpdir("order");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old.json"), b"legacy").unwrap();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 1)); // 每天 1 KB
        let t = 6_000 * 86400;
        p.stage_with("s0", Snapshot::Bytes(vec![1; 600]), Opts::default(), t);
        p.stage_with("s1", Snapshot::Bytes(vec![2; 600]), Opts::default(), t);
        let m = Opts {
            after: vec!["s0".into(), "s1".into()],
            retire: vec!["old.json".into()],
            ..Opts::default()
        };
        p.stage_with("manifest", Snapshot::Bytes(b"m".to_vec()), m, t);
        assert_eq!(p.flush(t).unwrap(), 1, "s1 超過今天的量");
        assert!(!dir.join("manifest").exists() && dir.join("old.json").exists());
        assert_eq!(p.flush(t + 86400).unwrap(), 2, "s1 寫好之後清單才寫");
        assert!(dir.join("manifest").exists() && !dir.join("old.json").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[allow(clippy::disallowed_types)] // 測試只在 64 位元的 CI 上跑；正式程式碼不能用（32 位元 MIPS 沒有 64 位元原子操作）
    fn low_space_deletes_rebuildable_and_skips_non_core() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = tmpdir("space");
        std::fs::create_dir_all(dir.join("cdn")).unwrap();
        std::fs::write(dir.join("stats.json"), vec![0; 300_000]).unwrap();
        std::fs::write(dir.join("cdn/v6-nodes.json"), vec![0; 300_000]).unwrap();
        let log = std::env::temp_dir().join(format!("kuroshio-space-test-{}.log", std::process::id()));
        std::fs::write(&log, vec![0; 100_000]).unwrap();
        // 檔案系統假裝只剩 base + 被刪掉的檔案大小
        let base = Arc::new(AtomicU64::new(100_000));
        let d2 = dir.clone();
        let l2 = log.clone();
        let b2 = base.clone();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(0, 0, 1024));
        p.set_free_probe(move |_| {
            let gone = |p: &Path, n: u64| if p.exists() { 0 } else { n };
            Some(b2.load(Ordering::SeqCst) + gone(&d2.join("stats.json"), 300_000) + gone(&l2, 100_000))
        });
        p.register_file(log.clone(), Tier::Log);
        let t = 7_000 * 86400;
        // 核心資料（節點）：放得下就寫，不必留下保留空間；先刪日誌就夠
        p.stage_with("cdn/v6-nodes.json", Snapshot::Bytes(vec![1; 100_000]), Opts::default(), t);
        assert_eq!(p.flush(t).unwrap(), 1);
        assert!(!log.exists(), "先刪日誌");
        assert!(dir.join("stats.json").exists(), "日誌刪完就夠了，可重建的留著");
        // 可重建的資料（統計）要留下 1 MB 保留空間：刪光可重建的還是不夠 → 不寫、留在記憶體
        p.stage_with("cdn/harvest.json", Snapshot::Bytes(vec![2; 50_000]), Opts::default(), t);
        assert_eq!(p.flush(t + 1).unwrap(), 0);
        assert!(!dir.join("stats.json").exists(), "可重建的被刪掉");
        assert!(dir.join("cdn/v6-nodes.json").exists(), "核心資料不刪");
        let s = p.stats();
        assert!(s.low_space && s.skipped == 1 && s.pending == 1);
        assert_eq!(s.freed_bytes, 400_000);
        let j = p.status_json(t + 1);
        assert_eq!(j["lowSpace"], true);
        assert_eq!(j["skipped"], 1);
        // 空間回來了：照常寫
        base.store(10 << 20, Ordering::SeqCst);
        p.check_space();
        assert!(!p.stats().low_space);
        assert_eq!(p.flush(t + 2).unwrap(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.6.1 D3：洪水期間空間不夠時，CDN 網域資料先讓位（`set_cdn_yielding`），可用空間還在保留量以上就只刪日誌，
    /// 過濾清單的本機副本、可重建的檔留著；CDN 沒東西可以讓、或掉到保留量以下時照原本的順序（日誌 → 清單副本 → 可重建）
    #[test]
    #[allow(clippy::disallowed_types)] // 測試只在 64 位元的 CI 上跑；正式程式碼不能用（32 位元 MIPS 沒有 64 位元原子操作）
    fn cdn_yield_keeps_list_copies_above_reserve() {
        use std::sync::atomic::{AtomicU64, Ordering};
        // 回傳（狀態目錄、日誌、persister、可用空間的底數）：檔案系統假裝只剩「底數 + 被刪掉的檔案大小」
        let setup = |tag: &str| {
            let dir = tmpdir(tag);
            std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
            std::fs::create_dir_all(dir.join("cdn/domains")).unwrap();
            let copy = dir.join("filter-lists/0a1b2c3d.txt.zst");
            std::fs::write(&copy, vec![0; 600_000]).unwrap();
            std::fs::write(dir.join("stats.json"), vec![0; 100_000]).unwrap();
            std::fs::write(dir.join("cdn/domains/256-000.json.zst"), vec![0; 50_000]).unwrap();
            let log = std::env::temp_dir().join(format!("kuroshio-yield-{tag}-{}.log", std::process::id()));
            std::fs::write(&log, vec![0; 50_000]).unwrap();
            let base = Arc::new(AtomicU64::new(0));
            let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(0, 0, 1024));
            let (d2, l2, b2) = (dir.clone(), log.clone(), base.clone());
            p.set_free_probe(move |_| {
                let gone = |p: &Path, n: u64| if p.exists() { 0 } else { n };
                Some(
                    b2.load(Ordering::SeqCst)
                        + gone(&d2.join("filter-lists/0a1b2c3d.txt.zst"), 600_000)
                        + gone(&d2.join("stats.json"), 100_000)
                        + gone(&l2, 50_000),
                )
            });
            p.register_file(log.clone(), Tier::Log);
            (dir, log, p, base)
        };
        let copy = |d: &Path| d.join("filter-lists/0a1b2c3d.txt.zst").exists();
        let stats = |d: &Path| d.join("stats.json").exists();

        // 保留量與線之間（只吃掉遲滯）、CDN 這一輪讓位了：只刪日誌，清單副本與可重建的都留著
        let (dir, log, mut p, base) = setup("yield");
        let r = p.reserve();
        let (reserve, line) = (r.bytes, r.keep_line());
        let mid = reserve + (line - reserve) / 2;
        base.store(mid, Ordering::SeqCst);
        assert_eq!(p.space_shortfall(), line - mid, "還差多少給 CDN 讓位");
        p.set_cdn_yielding(true);
        p.check_space();
        assert!(!log.exists(), "日誌照刪");
        assert!(copy(&dir) && stats(&dir), "CDN 正在讓位：清單副本、可重建的都不刪");
        assert!(dir.join("cdn/domains/256-000.json.zst").exists(), "核心資料不刪");
        assert!(p.stats().low_space, "還在線以下");
        // 寫可重建的檔（統計）也不為了它刪清單副本：這次先不寫、留在記憶體
        let t = 7_000 * 86400;
        p.stage_with("hot-names.json", Snapshot::Bytes(vec![1; 20_000]), Opts::default(), t);
        assert_eq!(p.flush(t).unwrap(), 0);
        assert!(copy(&dir) && stats(&dir));
        // 下一輪 CDN 沒東西可以讓了：照原本的順序，先刪清單副本（夠了就停，可重建的留著）
        p.set_cdn_yielding(false);
        p.check_space();
        assert!(!copy(&dir), "CDN 讓不出來：刪清單副本");
        assert!(stats(&dir), "清單副本刪掉就夠了，可重建的留著");
        std::fs::remove_dir_all(&dir).unwrap();

        // 沒有讓位：照原本的順序（日誌 → 清單副本），同 3.6.0
        let (dir, _log, mut p, base) = setup("noyield");
        base.store(mid, Ordering::SeqCst);
        p.check_space();
        assert!(!copy(&dir) && stats(&dir), "日誌、清單副本先刪");
        std::fs::remove_dir_all(&dir).unwrap();

        // CDN 讓位中但已經掉到保留量以下：不等，照原本的順序刪（保留量是給 Flash 的垃圾回收與核心資料的）
        let (dir, _log, mut p, base) = setup("below");
        base.store(reserve - 10_000, Ordering::SeqCst);
        p.set_cdn_yielding(true);
        p.check_space();
        assert!(!copy(&dir), "保留量以下：清單副本照刪");
        assert!(dir.join("cdn/domains/256-000.json.zst").exists(), "核心資料不刪");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hash_is_chunk_independent() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut w = HashWriter::new(std::io::sink());
        for c in data.chunks(997) {
            w.write_all(c).unwrap();
        }
        assert_eq!(w.finish(), (hash(&data), data.len() as u64));
        assert_ne!(hash(b"ab"), hash(b"abc"));
    }

    #[test]
    fn stream_generates_at_write_time() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let dir = tmpdir("s");
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096));
        let calls = Arc::new(AtomicU32::new(0));
        let ver = Arc::new(AtomicU32::new(1));
        let gen = |calls: &Arc<AtomicU32>, ver: &Arc<AtomicU32>| -> StreamFn {
            let (calls, ver) = (calls.clone(), ver.clone());
            Arc::new(move |w: &mut dyn Write| {
                calls.fetch_add(1, Ordering::SeqCst);
                for _ in 0..1000 {
                    write!(w, "v{};", ver.load(Ordering::SeqCst))?;
                }
                Ok(())
            })
        };
        let t0 = 1_000_000;
        p.stage_stream("cdn-domains.json", gen(&calls, &ver));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "登記時不產生內容");
        assert_eq!(p.stats().pending, 1);
        assert_eq!(p.flush(t0).unwrap(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(dir.join("cdn-domains.json")).unwrap(), b"v1;".repeat(1000));
        assert_eq!(p.stats().bytes_today, 3000);

        // 等間隔的期間內容又變了：寫出去的是寫入那一刻的內容
        p.stage_stream("cdn-domains.json", gen(&calls, &ver));
        ver.store(2, Ordering::SeqCst);
        assert_eq!(p.flush(t0 + 3600).unwrap(), 0, "未滿 6 小時不寫");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "沒寫就不產生");
        assert_eq!(p.flush(t0 + 6 * 3600).unwrap(), 1);
        assert_eq!(std::fs::read(dir.join("cdn-domains.json")).unwrap(), b"v2;".repeat(1000));

        // 產生到一半失敗：舊檔不動、不留暫存檔，下次再寫
        p.stage_stream(
            "cdn-domains.json",
            Arc::new(|w: &mut dyn Write| {
                w.write_all(b"half")?;
                Err(std::io::Error::other("中斷"))
            }),
        );
        assert!(p.flush_all(t0 + 7 * 3600).is_err());
        assert_eq!(std::fs::read(dir.join("cdn-domains.json")).unwrap(), b"v2;".repeat(1000));
        assert!(!dir.join("cdn-domains.tmp").exists());
        assert_eq!(p.stats().pending, 1);

        // 每日上限用上次寫入的大小估算
        let mut q = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4)); // 每天 4 KB
        assert!(q.load("cdn-domains.json").is_some());
        let now = now_secs() + 7 * 3600;
        q.stage_with("a", Snapshot::Bytes(vec![1; 2000]), Opts::default(), now);
        q.stage_with("cdn-domains.json", Snapshot::Stream(gen(&calls, &ver)), Opts::default(), now);
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(q.flush(now).unwrap(), 1, "a 先寫，資料庫（約 3 KB）超過今天的上限");
        assert_eq!(calls.load(Ordering::SeqCst), before, "延後的不產生內容");
        assert_eq!(q.stats().deferred, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn storage_reserve_derivation() {
        let g = 1u64 << 30;
        // Flash 自動：max(1 MB, 10%（最多 64 MB）, 最大待寫 × 2)，不超過一半
        let f = |total, largest| storage_reserve(StorageClass::Flash, total, 0, 0, 0, largest);
        assert_eq!(f(Some(4 * MB), 0).bytes, MB, "4 MB overlay：1 MB");
        assert_eq!(f(Some(32 * MB), 0).bytes, 32 * MB / 100 * 10);
        assert_eq!(f(Some(8 * g), 0).bytes, 64 * MB, "大的 eMMC：最多 64 MB");
        assert_eq!(f(Some(32 * MB), 3 * MB).bytes, 6 * MB, "最大待寫 × 2");
        assert_eq!(f(Some(MB), 0).bytes, MB / 2, "不超過一半");
        assert!(f(None, 0).auto);
        // 硬碟：max(256 MB, 2%（最多 1 GB）)
        let d = |total| storage_reserve(StorageClass::Disk, total, 0, 0, 0, 0).bytes;
        assert_eq!(d(Some(25 * g)), 25 * g / 100 * 2);
        assert_eq!(d(Some(100 * g)), g, "2% 最多 1 GB");
        assert_eq!(d(Some(5 * g)), 256 * MB);

        // 使用者：MB、百分比、舊的 minFreeKB，取最大
        let u = storage_reserve(StorageClass::Flash, Some(100 * MB), 3, 0, 0, 0);
        assert_eq!((u.bytes, u.auto), (3 * MB, false));
        assert_eq!(
            storage_reserve(StorageClass::Flash, Some(100 * MB), 3, 5, 0, 0).bytes,
            5 * MB,
            "取大的"
        );
        assert_eq!(
            storage_reserve(StorageClass::Flash, Some(100 * MB), 3, 5, 8192, 0).bytes,
            8 * MB,
            "minFreeKB 照樣接受"
        );
        assert_eq!(
            storage_reserve(StorageClass::Flash, Some(100 * MB), 0, 99, 0, 0).bytes,
            90 * MB,
            "百分比最多 90%"
        );
        // 遲滯：一半，至少 1 MB
        assert_eq!(u.margin(), 1536 * 1024);
        assert_eq!(u.keep_line(), 3 * MB + 1536 * 1024);
    }

    #[test]
    #[allow(clippy::disallowed_types)] // 測試只在 64 位元的 CI 上跑；正式程式碼不能用（32 位元 MIPS 沒有 64 位元原子操作）
    fn optional_kept_above_reserve_and_pruned_below_core_never() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = tmpdir("optional");
        std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
        std::fs::create_dir_all(dir.join("cdn")).unwrap();
        // 保留 2 MB（遲滯 1 MB → 線在 3 MB）
        let free = Arc::new(AtomicU64::new(10 * MB));
        let f2 = free.clone();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(2, 0, 0));
        p.set_fs_total(Some(100 * MB));
        let d2 = dir.clone();
        p.set_free_probe(move |_| {
            // 刪掉的檔案大小加回可用空間
            let back: u64 = ["filter-lists/a.txt.zst", "stats.json"]
                .iter()
                .filter(|f| !d2.join(f).exists())
                .map(|_| 500_000)
                .sum();
            Some(f2.load(Ordering::SeqCst) + back)
        });
        let t = 9_000 * 86400;
        // 空間大方：可省略的副本照寫
        assert!(p.has_room_for_optional("filter-lists/a.txt.zst", 500_000));
        p.stage_with("filter-lists/a.txt.zst", Snapshot::Bytes(vec![1; 500_000]), Opts::default(), t);
        p.stage_with("stats.json", Snapshot::Bytes(vec![2; 500_000]), Opts::default(), t);
        p.stage_with("cdn/pools.json", Snapshot::Bytes(vec![3; 500_000]), Opts::default(), t);
        assert_eq!(p.flush(t).unwrap(), 3);
        let st = p.storage_json();
        assert_eq!(st["reserveBytes"], 2 * MB);
        assert_eq!(st["reserveAuto"], false);
        assert_eq!(st["optionalFiles"], 2, "副本與統計都留著");
        assert_eq!(st["keepingOptional"], true);
        // 別的程式用掉空間：掉到線（3 MB）以下 → 先刪可省略的（副本），還不夠再刪可重建的；核心不刪
        free.store(2_800_000, Ordering::SeqCst);
        assert!(
            !p.has_room_for_optional("filter-lists/b.txt.zst", 100_000),
            "接近保留量：不再留副本"
        );
        p.check_space();
        assert!(!dir.join("filter-lists/a.txt.zst").exists(), "可省略的最先刪");
        assert!(dir.join("stats.json").exists(), "刪副本就回到線上：可重建的留著");
        assert!(dir.join("cdn/pools.json").exists());
        free.store(MB, Ordering::SeqCst);
        p.check_space();
        assert!(!dir.join("stats.json").exists(), "再不夠：刪可重建的");
        assert!(dir.join("cdn/pools.json").exists(), "核心資料絕不自動刪除");
        assert!(p.stats().low_space, "還是不夠：回報、只寫核心");
        let st = p.storage_json();
        assert_eq!(st["deleted"].as_array().unwrap().len(), 2);
        // 只寫核心：可重建的留在記憶體
        p.stage_with("stats.json", Snapshot::Bytes(vec![4; 1000]), Opts::default(), t + 7 * 3600);
        p.stage_with("cdn/pools.json", Snapshot::Bytes(vec![5; 1000]), Opts::default(), t + 7 * 3600);
        assert_eq!(p.flush(t + 7 * 3600).unwrap(), 1);
        assert!(p.is_pending("stats.json") && !p.is_pending("cdn/pools.json"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.5.1 D3：過濾清單的副本（名稱本身就以 .zst 結尾、不再壓縮）被空間不足刪掉之後，同樣的內容再登記要重寫
    /// （以前對不到登記，被當成「已經寫過」）；寫的時候放不下的副本內容交還給擁有者，不是直接丟掉
    #[test]
    #[allow(clippy::disallowed_types)] // 測試只在 64 位元的 CI 上跑；正式程式碼不能用（32 位元 MIPS 沒有 64 位元原子操作）
    fn optional_copy_rewritten_after_delete_and_dropped_content_returned() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = tmpdir("optional-back");
        std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
        // 保留 2 MB（遲滯 1 MB → 線在 3 MB）
        let free = Arc::new(AtomicU64::new(10 * MB));
        let f2 = free.clone();
        let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(2, 0, 0));
        p.set_fs_total(Some(100 * MB));
        p.set_free_probe(move |_| Some(f2.load(Ordering::SeqCst)));
        let t = 9_100 * 86400;
        let a = "filter-lists/a.txt.zst";
        p.stage_with(a, Snapshot::Bytes(vec![1; 1000]), Opts::default(), t);
        assert_eq!(p.flush(t).unwrap(), 1);
        assert!(dir.join(a).exists());
        // 空間不足：副本被刪掉
        free.store(2_800_000, Ordering::SeqCst);
        p.check_space();
        assert!(!dir.join(a).exists());
        // 空間回來，同樣的內容再登記：要重寫
        free.store(10 * MB, Ordering::SeqCst);
        p.stage_with(a, Snapshot::Bytes(vec![1; 1000]), Opts::default(), t + 7 * 3600);
        assert!(p.is_pending(a), "被刪掉之後同樣內容也要重寫");
        assert_eq!(p.flush(t + 7 * 3600).unwrap(), 1);
        assert!(dir.join(a).exists());
        // 寫的時候放不下（登記之後空間被別的用掉）：不寫，內容交還
        let b = "filter-lists/b.txt.zst";
        p.stage_with(b, Snapshot::Bytes(vec![2; 200_000]), Opts::default(), t + 8 * 3600);
        free.store(3 * MB + 100_000, Ordering::SeqCst);
        assert_eq!(p.flush(t + 8 * 3600).unwrap(), 0);
        assert!(!p.is_pending(b) && !dir.join(b).exists());
        assert!(dir.join(a).exists(), "不刪別的副本讓位");
        assert_eq!(p.take_dropped_optional(), vec![(b.to_string(), vec![2; 200_000])]);
        assert!(p.take_dropped_optional().is_empty(), "拿走之後不留");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 3.7.2：一直記憶體不足時，同一份剛開始馬上寫一次，之後最多每小時一次
    #[test]
    fn long_shortage_does_not_rewrite_every_round() {
        let dir = std::env::temp_dir().join(format!("kuroshio-crit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut p = Persister::new(dir.clone(), Policy::new(StorageClass::Flash, 0, 64));
        p.set_free_probe(|_| Some(10 << 30));
        p.set_mem(Mem {
            total: Some(128 << 20),
            avail: Some(1 << 20),
            reserve: 40 << 20,
        });
        let t = now_secs() + 10;
        let mut round = |now: u64, n: u32| {
            p.stage("a.json", format!("{{\"n\":{n}}}").into_bytes());
            p.flush(now).unwrap()
        };
        assert_eq!(round(t, 1), 1);
        assert_eq!(round(t + 300, 2), 0);
        assert_eq!(round(t + 3000, 3), 0);
        assert_eq!(round(t + 3700, 4), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
