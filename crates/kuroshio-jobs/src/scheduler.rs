//! 背景工作排程器（對齊 2.x `lib/scheduler.js`）
//!
//! - 每天 / 每週定時（台北時間，`jobs.<name>.at`、`weekdays`），時間到就排入佇列。
//! - 啟動補跑：缺少 `runIfMissing` 指定的檔案，或上次成功已超過週期（伺服器在排定時間沒開著），
//!   延遲 `startDelaySec` 秒後先跑一次。
//! - 同一時間只跑一個工作；超過 `timeoutMin` 分鐘強制結束。
//! - 2.x 用子程序跑工作，3.0 改成同一個程序裡的 tokio task：工作自己要切小段、呼叫
//!   `JobCtx::checkpoint()` 讓出 CPU（規格 05 第 4 節），強制結束就是把 future 丟掉。
//! - 狀態（`jobs.json`）不自己寫檔：`snapshot()` 交給呼叫者排進快照（規格 05 第 5 節）。
//! - `should_defer`（例如記憶體不足）回 true 時不啟動新工作，執行中的工作在 checkpoint 暫停。
//! - 每月（`monthDays`，1–31）與每台裝置錯開（`jitterDays` / `jitterMin`：依這台裝置的亂數種子往後挪，
//!   種子存在 `jobs.json` 裡，重開機後不變）：大家不會在同一時間去打同一個公開資料來源。
//! - 很久的工作可以分段跑：`JobCtx::request_later` 讓自己稍後再排進佇列，`others_waiting` 看有沒有別的工作在等。
//! - 手動觸發的工作（3.5.0）用 `request_priority` 排到佇列最前面；長工作用 `JobCtx::priority_waiting` 決定要不要讓出。

use crate::lock::JobLock;
use crate::time::{self, Clock, SystemClock, DAY_MS, MIN_MS};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{error, info, warn};

/// 快照裡的檔名（同 2.x 的 `state/jobs.json`）
pub const JOBS_STATE_FILE: &str = "jobs.json";

/// 工作逾時時的結束碼（同指令列 `timeout`）
pub const CODE_TIMEOUT: i64 = 124;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;
pub type DeferFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// 一個背景工作。閉包 `Fn(JobCtx) -> impl Future<Output = anyhow::Result<()>>` 也可以直接註冊。
pub trait Job: Send + Sync + 'static {
    fn run(&self, ctx: JobCtx) -> BoxFuture<anyhow::Result<()>>;

    /// 工作自己的進度與狀態（`/api/jobs` 的 `detail.<名稱>`）；沒有就不顯示
    fn detail(&self) -> Option<Value> {
        None
    }
}

impl<F, Fut> Job for F
where
    F: Fn(JobCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    fn run(&self, ctx: JobCtx) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(self(ctx))
    }
}

/// 交給工作的環境：目前的完整設定、時鐘、讓出 CPU / 暫停的 checkpoint
#[derive(Clone)]
pub struct JobCtx {
    pub name: String,
    pub reason: String,
    /// 工作開始時的完整設定（含等級預設值）
    pub cfg: Arc<Value>,
    pub clock: Arc<dyn Clock>,
    defer: Option<DeferFn>,
    defer_poll: Duration,
    /// 系統吃緊而暫停的時間（毫秒）：不算進執行時間上限（3.7.2）
    paused_ms: Arc<AtomicU32>,
    sched: Option<std::sync::Weak<Inner>>,
}

impl JobCtx {
    /// 單獨執行（指令列、測試）：系統時鐘、不會暫停
    pub fn new(name: &str, reason: &str, cfg: Arc<Value>) -> JobCtx {
        JobCtx {
            name: name.to_string(),
            reason: reason.to_string(),
            cfg,
            clock: Arc::new(SystemClock),
            defer: None,
            defer_poll: Duration::from_secs(5),
            paused_ms: Arc::default(),
            sched: None,
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> JobCtx {
        self.clock = clock;
        self
    }

    pub fn with_defer(mut self, f: DeferFn, poll: Duration) -> JobCtx {
        self.defer = Some(f);
        self.defer_poll = poll;
        self
    }

    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// 由排程器啟動的（可以 `request_later`）；指令列、測試直接執行的不是
    pub fn can_requeue(&self) -> bool {
        self.sched.as_ref().map(|w| w.strong_count() > 0).unwrap_or(false)
    }

    /// 佇列裡有別的工作在等（很久的工作可以先讓出來，稍後再續跑）
    pub fn others_waiting(&self) -> bool {
        self.sched
            .as_ref()
            .and_then(|w| w.upgrade())
            .map(|i| !i.st.lock().unwrap().queue.is_empty())
            .unwrap_or(false)
    }

    /// 佇列裡有優先的工作（手動觸發的，[`Scheduler::request_priority`]）在等（3.5.0）
    pub fn priority_waiting(&self) -> bool {
        self.sched
            .as_ref()
            .and_then(|w| w.upgrade())
            .map(|i| {
                let st = i.st.lock().unwrap();
                st.queue.iter().any(|(n, _)| st.priority.contains(n))
            })
            .unwrap_or(false)
    }

    /// `delay` 之後把這個工作再排進佇列（原因 `reason`）。不是排程器啟動的就什麼都不做
    pub fn request_later(&self, delay: Duration, reason: &str) {
        let Some(w) = self.sched.clone() else { return };
        let (name, reason) = (self.name.clone(), reason.to_string());
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(inner) = w.upgrade() {
                Scheduler { inner }.request(&name, &reason);
            }
        });
    }

    /// 同 [`JobCtx::request_later`]，但記在工作紀錄（`jobs.json`）裡：等的時候設定重新載入、重新啟動也不會忘記（3.8.0）。
    /// 做到一半讓出的掃描用：紀錄上這一次是成功的，忘了續跑就要等到下週
    pub fn resume_later(&self, delay: Duration, reason: &str) {
        let Some(i) = self.sched.as_ref().and_then(|w| w.upgrade()) else {
            return;
        };
        let at = self.now_ms() + delay.as_millis() as u64;
        let mut st = i.st.lock().unwrap();
        let e = st.state.entry(self.name.clone()).or_insert_with(|| json!({}));
        if let Some(o) = e.as_object_mut() {
            o.insert("resumeAt".into(), Value::from(at));
            o.insert("resumeReason".into(), Value::String(reason.to_string()));
        }
    }

    pub fn should_defer(&self) -> bool {
        self.defer.as_ref().map(|f| f()).unwrap_or(false)
    }

    /// 系統吃緊時等到恢復（不記日誌；很多個並行的小段落各自等，由呼叫者統一記錄）。有等待就回 true
    pub async fn wait_while_deferred(&self) -> bool {
        let mut waited = false;
        while self.should_defer() {
            waited = true;
            self.pause_once().await;
        }
        waited
    }

    /// 每做完一小段就呼叫：讓出 CPU 給 DNS；系統吃緊時在這裡等到恢復
    pub async fn checkpoint(&self) {
        tokio::task::yield_now().await;
        if self.should_defer() {
            info!("[{}] 系統資源吃緊，工作暫停", self.name);
            while self.should_defer() {
                self.pause_once().await;
            }
            info!("[{}] 恢復執行", self.name);
        }
    }

    async fn pause_once(&self) {
        // 好幾段並行的工作會同時在等：先記下開始等的時間點再加，不重複算
        let t0 = tokio::time::Instant::now();
        let before = self.paused_ms.load(Ordering::Relaxed);
        tokio::time::sleep(self.defer_poll).await;
        let add = t0.elapsed().as_millis() as u32;
        let _ = self.paused_ms.fetch_max(before.saturating_add(add), Ordering::Relaxed);
    }

    /// 跑 `fut`，最多 `limit`；系統吃緊而暫停的時間另外算（最多再給一倍，不會無限等）
    async fn run_limited<T>(paused: Arc<AtomicU32>, limit: Duration, fut: impl Future<Output = T>) -> Result<T, ()> {
        tokio::pin!(fut);
        let start = tokio::time::Instant::now();
        let mut end = start + limit;
        loop {
            if let Ok(r) = tokio::time::timeout_at(end, &mut fut).await {
                return Ok(r);
            }
            let more = start + limit + Duration::from_millis(paused.load(Ordering::Relaxed) as u64).min(limit);
            if more <= end {
                return Err(());
            }
            end = more;
        }
    }
}

/// 2.x 的相對路徑（`state/xxx`、`./data/xxx`）換成實際路徑：`state/` 開頭的放到 state 目錄，其他相對於 `base_dir`
pub fn resolve_path(state_dir: &Path, base_dir: &Path, rel: &str) -> PathBuf {
    let p = Path::new(rel);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let r = rel.trim_start_matches("./");
    match r.strip_prefix("state/") {
        Some(rest) => state_dir.join(rest),
        None if r == "state" => state_dir.to_path_buf(),
        None => base_dir.join(r),
    }
}

/// 狀態檔在不在：大檔寫成 zstd 壓縮（`名稱.zst`，例如 `cdn/pools.json.zst`），兩種都算。
/// 只看原檔名的話，壓縮存檔之後 `runIfMissing` 永遠判定缺檔，每次重新啟動都會補跑（例如節點池每次開機都重建）
pub fn state_file_exists(p: &Path) -> bool {
    if p.exists() {
        return true;
    }
    let mut z = p.as_os_str().to_os_string();
    z.push(".zst");
    Path::new(&z).exists()
}

pub type ExistsFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// 工作的結果現在由別處提供（串接中由上游黑潮提供）
pub type ProvidedFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// 工作開始（true）與結束（false）；參數是工作名稱
pub type RunFn = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// 工作做完、逾時、異常、整個排程器被停掉時都會叫到結束
struct RunGuard(Option<RunFn>, String);

impl Drop for RunGuard {
    fn drop(&mut self) {
        if let Some(f) = &self.0 {
            f(&self.1, false);
        }
    }
}

pub struct Options {
    pub clock: Arc<dyn Clock>,
    /// 回 true 時不啟動新工作；執行中的工作在 checkpoint 暫停（例如記憶體不足）
    pub should_defer: Option<DeferFn>,
    /// `runIfMissing` 的檔案在不在（參數是設定裡的原始字串，例如 `state/upstreams.json`）
    pub file_exists: ExistsFn,
    /// 鎖檔目錄（與指令列互斥）；None 不用鎖檔
    pub lock_dir: Option<PathBuf>,
    /// 狀態有變（工作開始 / 結束）時呼叫，讓呼叫者把 `snapshot()` 排進快照
    pub on_state_change: Option<Arc<dyn Fn() + Send + Sync>>,
    /// 工作開始（true）與結束（false，包含逾時、異常、重新載入時中斷）時呼叫：記憶體最高值變高時說得出當時在做什麼（3.7.2）
    pub on_run: Option<RunFn>,
    /// 多久檢查一次排程（2.x 是 30 秒）
    pub tick_interval: Duration,
    /// 暫停中的工作多久檢查一次能不能繼續
    pub defer_poll: Duration,
    /// 排定時間過了多久內還算數（檢查被延誤時不會錯過）
    pub slot_grace_ms: u64,
    /// 這個工作的結果現在由別處提供（串接中由上游黑潮提供，3.4.2）：補跑不排隊、不跑，
    /// 狀態列在 `catchUpProvided`；之後不再提供（串接解除）時照補跑時段補跑
    pub provided: Option<ProvidedFn>,
    /// 還不知道結果會不會由別處提供（串接中、還沒跟上游黑潮同步過，3.4.2）：補跑先等，最多 [`PROVIDED_WAIT_MS`]。
    /// 以前第一次同步（串接後 30 秒，上游還在建置時再晚 30 秒）之前，cdn-ranges（30 秒）與 cdn-scan（60 秒）的補跑就開跑了
    pub provided_pending: Option<DeferFn>,
    /// 這個工作要補跑時排在 [`CATCH_UP_YIELDS`] 這些長工作前面（3.5.0：自動上游還沒評測過時的 dns-benchmark——
    /// 初始上游的品質影響每一筆查詢，網段掃描晚幾分鐘沒差）。只改補跑的先後，不改 `startDelaySec`
    pub catch_up_first: Option<ProvidedFn>,
}

/// 補跑時讓 [`Options::catch_up_first`] 的工作先跑的長工作
pub const CATCH_UP_YIELDS: [&str; 1] = ["cdn-scan"];

/// 補跑等「是不是由別處提供」的上限（跟過濾清單等第一次同步一樣是 10 分鐘）
pub const PROVIDED_WAIT_MS: u64 = 10 * MIN_MS;

impl Options {
    pub fn new(state_dir: impl Into<PathBuf>, base_dir: impl Into<PathBuf>) -> Options {
        let (state_dir, base_dir) = (state_dir.into(), base_dir.into());
        Options {
            clock: Arc::new(SystemClock),
            should_defer: None,
            file_exists: Arc::new(move |rel: &str| state_file_exists(&resolve_path(&state_dir, &base_dir, rel))),
            lock_dir: None,
            on_state_change: None,
            on_run: None,
            tick_interval: Duration::from_secs(30),
            defer_poll: Duration::from_secs(5),
            slot_grace_ms: 5 * MIN_MS,
            provided: None,
            provided_pending: None,
            catch_up_first: None,
        }
    }
}

// ---------------- 時間計算（純函式） ----------------

/// `at`（"HH:MM" 字串或陣列）→ 當天第幾分鐘，排序、去重
pub fn at_minutes(c: &Value) -> Vec<u32> {
    let list: Vec<&Value> = match c.get("at") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::String(_)) => vec![v],
        _ => Vec::new(),
    };
    let mut out: Vec<u32> = list
        .into_iter()
        .filter_map(Value::as_str)
        .filter_map(|s| {
            let (h, m) = s.trim().split_once(':')?;
            let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
            (h < 24 && m < 60).then_some(h * 60 + m)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// 補跑時段（`system.catchUpWindow`，例如 "01:00-06:00"，台北時間）：（開始分鐘, 結束分鐘）。
/// 可以跨午夜（"23:00-05:00"）。空白、格式錯誤、開始等於結束 → None（不限制，跟以前一樣）
pub fn parse_window(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.trim().split_once('-')?;
    let hm = |x: &str| -> Option<u32> {
        let (h, m) = x.trim().split_once(':')?;
        let (h, m): (u32, u32) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    let (a, b) = (hm(a)?, hm(b)?);
    (a != b).then_some((a, b))
}

/// 這個時間（台北）在不在補跑時段裡
pub fn in_window(ms: u64, w: (u32, u32)) -> bool {
    let p = time::taipei_parts(ms);
    let m = p.h * 60 + p.mi;
    if w.0 < w.1 {
        m >= w.0 && m < w.1
    } else {
        m >= w.0 || m < w.1
    }
}

/// 設定裡的補跑時段
fn catch_up_window(cfg: &Value) -> Option<(u32, u32)> {
    cfg.get("system")
        .and_then(|s| s.get("catchUpWindow"))
        .and_then(Value::as_str)
        .and_then(parse_window)
}

fn fmt_window(w: (u32, u32)) -> String {
    format!("{:02}:{:02}-{:02}:{:02}", w.0 / 60, w.0 % 60, w.1 / 60, w.1 % 60)
}

/// `weekdays`（0 = 星期日）；不是陣列就是每天
pub fn weekdays(c: &Value) -> Option<Vec<u32>> {
    c.get("weekdays")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_u64).map(|d| d as u32).collect())
}

/// `monthDays`（每月的哪幾天，1–31）；不是陣列就不限
pub fn month_days(c: &Value) -> Option<Vec<u32>> {
    c.get("monthDays")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_u64).map(|d| d as u32).collect())
}

fn num_u64(c: &Value, k: &str) -> u64 {
    c.get(k).and_then(Value::as_f64).filter(|v| *v > 0.0).map(|v| v as u64).unwrap_or(0)
}

/// 有沒有設定每台裝置錯開（`jitterDays` / `jitterMin`）
pub fn has_jitter(c: &Value) -> bool {
    num_u64(c, "jitterDays") > 0 || num_u64(c, "jitterMin") > 0
}

/// 這台裝置的錯開量（毫秒）：`seed` 決定往後挪幾天（0..=jitterDays）、幾分鐘（0..=jitterMin）
pub fn jitter_ms(c: &Value, seed: u64) -> u64 {
    let (d, m) = (num_u64(c, "jitterDays"), num_u64(c, "jitterMin"));
    (seed % (d + 1)) * DAY_MS + ((seed / 1009) % (m + 1)) * MIN_MS
}

/// 排程的時間範圍要看多遠（天）：每週 7 天、每月 32 天，再加上錯開的天數
fn span_days(c: &Value) -> i64 {
    let base = if month_days(c).is_some() { 32 } else { 7 };
    base + num_u64(c, "jitterDays") as i64 + num_u64(c, "jitterMin").div_ceil(24 * 60) as i64
}

fn enabled(c: &Value) -> bool {
    c.get("enabled") != Some(&Value::Bool(false))
}

/// 排程時間點（Unix 毫秒，已加上錯開量 `offset`），依時間遞增；`from_day` 到 `to_day` 是相對今天（台北）的天數
fn slots(c: &Value, now: u64, from_day: i64, to_day: i64, offset: u64) -> Vec<u64> {
    let times = at_minutes(c);
    let wd = weekdays(c);
    let md = month_days(c);
    let today = time::taipei_midnight(now) as i64;
    let mut out = Vec::new();
    for off in from_day..=to_day {
        let start = today + off * DAY_MS as i64;
        if start < 0 {
            continue;
        }
        let p = time::taipei_parts(start as u64);
        if wd.as_ref().map(|l| !l.contains(&p.weekday)).unwrap_or(false) {
            continue;
        }
        if md.as_ref().map(|l| !l.contains(&p.d)).unwrap_or(false) {
            continue;
        }
        out.extend(times.iter().map(|m| start as u64 + *m as u64 * MIN_MS + offset));
    }
    out
}

/// 下次排定的時間（嚴格晚於 now）；停用或沒有 `at` 回 None
pub fn next_run(c: &Value, now: u64) -> Option<u64> {
    next_run_seeded(c, now, 0)
}

/// 同 `next_run`，錯開量依這台裝置的種子
pub fn next_run_seeded(c: &Value, now: u64, seed: u64) -> Option<u64> {
    if !enabled(c) {
        return None;
    }
    let off = jitter_ms(c, seed);
    let back = (off / DAY_MS) as i64 + 1;
    slots(c, now, -back, span_days(c), off).into_iter().find(|s| *s > now)
}

/// 最近一次已經到的排定時間（≤ now）
pub fn last_slot(c: &Value, now: u64) -> Option<u64> {
    last_slot_seeded(c, now, 0)
}

/// 同 `last_slot`，錯開量依這台裝置的種子
pub fn last_slot_seeded(c: &Value, now: u64, seed: u64) -> Option<u64> {
    let off = jitter_ms(c, seed);
    slots(c, now, -span_days(c), 0, off).into_iter().rev().find(|s| *s <= now)
}

/// 新的亂數種子（每台裝置錯開排程用）
fn new_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.write_u32(std::process::id());
    h.finish() >> 1
}

fn seed_in(state: &Map<String, Value>, name: &str) -> u64 {
    state.get(name).and_then(|s| s.get("seed")).and_then(Value::as_u64).unwrap_or(0)
}

/// 排程戳記（同 2.x 的 lastSlot：`YYYY-MM-DD HH:MM`，台北）
pub fn slot_stamp(ms: u64) -> String {
    let p = time::taipei_parts(ms);
    format!("{} {:02}:{:02}", time::local_date_str(ms), p.h, p.mi)
}

fn start_delay_sec(c: &Value) -> u64 {
    match c.get("startDelaySec").and_then(Value::as_f64) {
        Some(s) if s > 0.0 => s as u64,
        _ => 60, // 同 2.x 的 `|| 60`
    }
}

fn timeout_min(c: &Value) -> f64 {
    match c.get("timeoutMin").and_then(Value::as_f64) {
        Some(m) if m > 0.0 => m,
        _ => 180.0,
    }
}

/// `failStreak` 的上限（3.5.0 E1）
pub const FAIL_STREAK_MAX: u32 = 9_999;

/// 一個工作的連續失敗次數（3.5.0 E1，排程狀態的 `failStreak`）。舊的狀態檔沒有這個欄位：
/// `lastCode == 0`（或從來沒跑過）當 0，否則當 1
pub fn fail_streak(st: &Value) -> u32 {
    if let Some(n) = st.get("failStreak").and_then(Value::as_u64) {
        return n.min(FAIL_STREAK_MAX as u64) as u32;
    }
    match st.get("lastCode").and_then(Value::as_i64) {
        None | Some(0) => 0,
        Some(_) => 1,
    }
}

/// 失敗之後隔多久重試（分鐘，3.7.2；設定 `jobs.*.retryMin`）。只有設了的工作才重試：每週一次的工作碰到開機時網路還沒通，
/// 不重試就要等到下一週。次數就是清單的長度，用完等下次排定時間；最多 5 次、每次 1 分鐘～1 天
fn retry_min(c: &Value) -> Vec<u64> {
    c.get("retryMin")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_f64)
        .filter(|m| *m > 0.0)
        .map(|m| (m as u64).clamp(1, 1440))
        .take(5)
        .collect()
}

/// 重試的原因（排程狀態的 `reason`）
pub const RETRY_REASON: &str = "上次失敗，重試";

/// 續跑最多等多久；比這還久就是時鐘往回跳了
const RESUME_MAX_MS: u64 = 60 * MIN_MS;

/// 一個排程工作的新鮮度（3.5.0 E1，`/api/status.freshness` 用）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobFreshness {
    /// 上次成功跑完（Unix 毫秒）；從來沒成功過是 `None`
    pub last_ok: Option<u64>,
    /// 上一次是失敗的
    pub failing: bool,
    /// 連續失敗次數（[`fail_streak`]）
    pub fails: u32,
    /// 下次排定（Unix 毫秒）
    pub next: Option<u64>,
    /// 排程的週期（毫秒）：下次排定 − 最近一次已經到的排定時間
    pub period: Option<u64>,
    /// 現在由上游黑潮提供（`catchUpProvided`）
    pub provided: bool,
}

fn ms_field(st: Option<&Value>, k: &str) -> Option<u64> {
    st.and_then(|s| s.get(k))
        .and_then(Value::as_f64)
        .filter(|v| *v > 0.0)
        .map(|v| v as u64)
}

// ---------------- 排程器 ----------------

struct Running {
    name: String,
    reason: String,
    started_at: u64,
}

struct St {
    cfg: Arc<Value>,
    state: Map<String, Value>,
    queue: VecDeque<(String, String)>,
    running: Option<Running>,
    defer_logged: bool,
    unknown_warned: HashSet<String>,
    started_ms: Option<u64>,
    /// 上次 `tick` 的時間：兩次檢查之間跨過了排定時間（系統休眠、時鐘往前跳）就知道是錯過了
    last_tick: Option<u64>,
    /// 等補跑時段的工作（`/api/jobs` 的 `catchUpWaiting`）
    waiting: HashSet<String>,
    /// 要補跑、但結果現在由上游黑潮提供而暫不補跑的工作（`catchUpProvided`，3.4.2）
    provided: HashSet<String>,
    /// 佇列裡優先的工作（手動觸發的，3.5.0）：開始執行時拿掉
    priority: HashSet<String>,
    /// 因為重新載入被中斷、排回來重跑的工作：已經連續中斷幾次（3.5.0 F14；跑完拿掉）
    reload_interrupts: HashMap<String, u32>,
}

/// 重新載入設定時交給下一輪排程器的工作（3.5.0 F14；比照 DNS 快取的交接）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobHandoff {
    /// 排隊中的：（名稱、原因、是不是手動優先），照佇列的順序
    pub queued: Vec<(String, String, bool)>,
    /// 執行中、這一輪結束時被中斷的：（名稱、已經因為重新載入連續中斷幾次（含這一次）、原本的原因）。
    /// 原本的原因交給重跑的那一次（工作自己用它判斷「手動」，例如 tw-ip 手動時不看清單幾天）
    pub running: Option<(String, u32, String)>,
}

/// 被重新載入中斷、排回去重跑的那一次的原因：保留原本的原因在前面（「手動 (管理介面)；重新載入時中斷，重新執行」），
/// 工作用原因開頭判斷手動的照樣成立；原本沒有原因的只寫「重新載入時中斷，重新執行」
pub fn interrupted_reason(orig: &str) -> String {
    const TAIL: &str = "重新載入時中斷，重新執行";
    let orig = orig.trim();
    if orig.is_empty() {
        TAIL.to_string()
    } else if orig.ends_with(TAIL) {
        // 已經是重跑的那一次（照理連續中斷 2 次就不再排回，到不了這裡）：不重複加
        orig.to_string()
    } else {
        format!("{orig}；{TAIL}")
    }
}

/// 交接多久之內有效（跟 DNS 快取一樣 60 秒）
pub const HANDOFF_TTL: Duration = Duration::from_secs(60);
/// 同一個工作連續因為重新載入被中斷這麼多次就不再自動排回（避免「工作 → 觸發重新載入 → 重排」的迴圈）
pub const RELOAD_INTERRUPT_MAX: u32 = 2;

struct Inner {
    opts: Options,
    jobs: Mutex<HashMap<String, Arc<dyn Job>>>,
    st: Mutex<St>,
    notify: Notify,
}

#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// `cfg` 是完整設定（讀 `jobs.*`，並原樣交給工作）；`saved` 是上次的 `jobs.json` 內容
    pub fn new(cfg: Value, saved: Option<&[u8]>, opts: Options) -> Scheduler {
        let parsed = saved
            .and_then(|b| serde_json::from_slice::<Value>(b.strip_prefix("\u{feff}".as_bytes()).unwrap_or(b)).ok())
            .and_then(|v| match v {
                Value::Object(m) => Some(m),
                _ => None,
            });
        if let (Some(b), None) = (saved, &parsed) {
            // 檔案壞了（斷電、磁碟錯誤）：以前不寫任何紀錄，每個工作都默默當成沒跑過
            warn!(
                "{JOBS_STATE_FILE} 讀不懂（{} bytes）：排程紀錄從頭開始，每個工作照第一次執行的規則排",
                b.len()
            );
        }
        let state = parsed.unwrap_or_default();
        Scheduler {
            inner: Arc::new(Inner {
                opts,
                jobs: Mutex::new(HashMap::new()),
                st: Mutex::new(St {
                    cfg: Arc::new(cfg),
                    state,
                    queue: VecDeque::new(),
                    running: None,
                    defer_logged: false,
                    unknown_warned: HashSet::new(),
                    started_ms: None,
                    last_tick: None,
                    waiting: HashSet::new(),
                    provided: HashSet::new(),
                    priority: HashSet::new(),
                    reload_interrupts: HashMap::new(),
                }),
                notify: Notify::new(),
            }),
        }
    }

    /// 註冊工作（其他 crate 的工作也一樣，例如 CDN 的 cdn-ranges / cdn-scan / cdn-pool）
    pub fn register(&self, name: &str, job: impl Job) {
        self.inner.jobs.lock().unwrap().insert(name.to_string(), Arc::new(job));
    }

    pub fn register_arc(&self, name: &str, job: Arc<dyn Job>) {
        self.inner.jobs.lock().unwrap().insert(name.to_string(), job);
    }

    pub fn is_registered(&self, name: &str) -> bool {
        self.inner.jobs.lock().unwrap().contains_key(name)
    }

    /// 設定重新載入
    pub fn set_config(&self, cfg: Value) {
        self.inner.st.lock().unwrap().cfg = Arc::new(cfg);
        self.inner.notify.notify_one();
    }

    fn jobs_cfg(cfg: &Value) -> Map<String, Value> {
        cfg.get("jobs").and_then(Value::as_object).cloned().unwrap_or_default()
    }

    /// 啟動：排好補跑、開始定時檢查。要在 tokio runtime 裡呼叫。
    pub fn start(&self) -> tokio::task::JoinHandle<()> {
        let now = self.inner.opts.clock.now_ms();
        self.inner.st.lock().unwrap().started_ms = Some(now);
        let window = catch_up_window(&self.inner.st.lock().unwrap().cfg);
        for (name, delay, why) in self.catch_up_plan() {
            let me = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                let planned = me.inner.opts.clock.now_ms();
                // 補跑時段（3.4.0）：只有補跑（首次執行、上次成功太久）要等；排定時間與手動不受影響。
                // 每次 tick 重新看一次時鐘，不先算好要等多久：開機時還沒對時的話，算出來的會是錯的。
                // 結果由上游黑潮提供時（串接中，3.4.2）不排隊也不跑：到時段才跑只會被略過，狀態也會誤導；
                // 串接解除、不再提供之後，照時段補跑
                let mut logged = false;
                let mut pending_since: Option<tokio::time::Instant> = None;
                loop {
                    if me.is_provided(&name) {
                        me.set_catch_up(&name, false, true);
                        tokio::time::sleep(me.inner.opts.tick_interval).await;
                        continue;
                    }
                    if me.provided_pending() {
                        let since = *pending_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() < Duration::from_millis(PROVIDED_WAIT_MS) {
                            tokio::time::sleep(me.inner.opts.defer_poll).await;
                            continue;
                        }
                    }
                    match window {
                        Some(w) if !in_window(me.inner.opts.clock.now_ms(), w) => {
                            if !logged {
                                info!("工作 {name} 要{why}，等到補跑時段 {}（system.catchUpWindow）", fmt_window(w));
                                logged = true;
                            }
                            me.set_catch_up(&name, true, false);
                            tokio::time::sleep(me.inner.opts.tick_interval).await;
                        }
                        _ => break,
                    }
                }
                me.set_catch_up(&name, false, false);
                // 等的這段期間已經照排定時間（或手動）成功跑過：不必再補
                if me.last_ok_after(&name, planned) {
                    return;
                }
                me.request(&name, &why);
            });
        }
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                me.tick();
                me.try_start_next();
                tokio::select! {
                    _ = me.inner.notify.notified() => {}
                    _ = tokio::time::sleep(me.inner.opts.tick_interval) => {}
                }
            }
        })
    }

    fn is_provided(&self, name: &str) -> bool {
        self.inner.opts.provided.as_ref().is_some_and(|f| f(name))
    }

    fn provided_pending(&self) -> bool {
        self.inner.opts.provided_pending.as_ref().is_some_and(|f| f())
    }

    /// 補跑的狀態：等時段（`catchUpWaiting`）、由上游提供（`catchUpProvided`）
    fn set_catch_up(&self, name: &str, waiting: bool, provided: bool) {
        let mut st = self.inner.st.lock().unwrap();
        if waiting {
            st.waiting.insert(name.to_string());
        } else {
            st.waiting.remove(name);
        }
        if provided {
            st.provided.insert(name.to_string());
        } else {
            st.provided.remove(name);
        }
    }

    /// `t`（含）之後有沒有成功跑完過
    fn last_ok_after(&self, name: &str, t: u64) -> bool {
        let st = self.inner.st.lock().unwrap();
        let s = st.state.get(name);
        let ok_code = s.and_then(|s| s.get("lastCode")).and_then(Value::as_i64) == Some(0);
        let last_ok = if ok_code {
            ms_field(s, "lastEnd")
        } else {
            ms_field(s, "lastOkEnd")
        };
        last_ok.is_some_and(|e| e >= t)
    }

    /// 啟動補跑的計畫：（工作、延遲秒數、原因），依延遲排序
    pub fn catch_up_plan(&self) -> Vec<(String, u64, String)> {
        let now = self.inner.opts.clock.now_ms();
        let (cfg, state) = {
            let st = self.inner.st.lock().unwrap();
            (Self::jobs_cfg(&st.cfg), st.state.clone())
        };
        let mut list: Vec<(&String, &Value)> = cfg.iter().filter(|(n, c)| enabled(c) && self.is_registered(n)).collect();
        list.sort_by_key(|(_, c)| start_delay_sec(c));
        let mut out = Vec::new();
        for (name, c) in list {
            let st = state.get(name.as_str());
            let period = if month_days(c).is_some() {
                31
            } else if weekdays(c).is_some() {
                7
            } else {
                1
            } * DAY_MS;
            let rim = c.get("runIfMissing").and_then(Value::as_str).filter(|s| !s.is_empty());
            let missing = rim.map(|p| !(self.inner.opts.file_exists)(p)).unwrap_or(false);
            let ok_code = st.and_then(|s| s.get("lastCode")).and_then(Value::as_i64) == Some(0);
            let last_ok = if ok_code {
                ms_field(st, "lastEnd")
            } else {
                ms_field(st, "lastOkEnd")
            };
            let stale = c.get("catchUp") != Some(&Value::Bool(false))
                && last_ok.map(|t| now.saturating_sub(t) as f64 > period as f64 * 1.05).unwrap_or(true);
            if !missing && !stale {
                continue;
            }
            let why = if missing {
                format!("首次執行（缺少 {}）", rim.unwrap_or_default())
            } else {
                format!(
                    "補跑（上次成功 {}）",
                    last_ok.map(time::fmt_date_time).unwrap_or_else(|| "無紀錄".into())
                )
            };
            out.push((name.clone(), start_delay_sec(c), why));
        }
        // 補跑的先後（3.5.0）：要排前面的工作（自動上游還沒評測過的 dns-benchmark）比 cdn-scan 早的話，
        // cdn-scan 的補跑延到它之後 1 秒（各自計時，延遲就是先後）
        if let Some(first) = &self.inner.opts.catch_up_first {
            if let Some(d) = out.iter().filter(|(n, _, _)| first(n)).map(|(_, d, _)| *d).max() {
                for e in out.iter_mut() {
                    if CATCH_UP_YIELDS.contains(&e.0.as_str()) && !first(&e.0) && e.1 <= d {
                        info!("補跑：{} 排在要先跑的工作之後（{} 秒 → {} 秒）", e.0, e.1, d + 1);
                        e.1 = d + 1;
                    }
                }
                out.sort_by_key(|(_, d, _)| *d);
            }
        }
        out
    }

    /// 檢查排定時間；回傳這次排入的工作。
    ///
    /// 排定時間過了寬限（`slot_grace_ms`）才檢查到的：程式一直在跑、只是兩次檢查之間跨過了排定時間
    /// （系統休眠、時鐘往前跳）就補跑一次——錯過好幾次也只跑一次，排定時間之後已經跑過的不再跑。
    /// 程式剛啟動（還沒檢查過）時錯過的交給 `catch_up_plan`
    pub fn tick(&self) -> Vec<String> {
        let now = self.inner.opts.clock.now_ms();
        let mut due = Vec::new();
        let mut seeded = false;
        {
            let mut st = self.inner.st.lock().unwrap();
            // 開機時時鐘比現在晚（沒電池的路由器、對時往回調）：以現在為準，不然排程要等時間追上才動（3.7.2）
            let started = st.started_ms.map_or(0, |t| t.min(now));
            st.started_ms = st.started_ms.map(|t| t.min(now));
            let prev = st.last_tick.replace(now);
            for (name, c) in Self::jobs_cfg(&st.cfg) {
                if !enabled(&c) {
                    continue;
                }
                if has_jitter(&c) && seed_in(&st.state, &name) == 0 {
                    // 第一次：這台裝置的錯開種子（存進 jobs.json，之後固定）
                    let e = st.state.entry(name.clone()).or_insert_with(|| json!({}));
                    if !e.is_object() {
                        *e = json!({});
                    }
                    e.as_object_mut().unwrap().insert("seed".into(), Value::from(new_seed().max(1)));
                    seeded = true;
                }
                let Some(s) = last_slot_seeded(&c, now, seed_in(&st.state, &name)) else {
                    continue;
                };
                if s < started {
                    continue;
                }
                let late = now - s > self.inner.opts.slot_grace_ms;
                // 上次檢查時還沒到這個時間點 = 執行期間錯過的（不是啟動前錯過的）
                if late && !prev.map(|p| p < s).unwrap_or(false) {
                    continue;
                }
                let stamp = slot_stamp(s);
                let entry = st.state.entry(name.clone()).or_insert_with(|| json!({}));
                if entry.get("lastSlot").and_then(Value::as_str) == Some(stamp.as_str()) {
                    continue;
                }
                // 補跑：排定時間之後已經開始跑過（手動、其他模組觸發）就不必再跑
                let ran_since = late && ms_field(Some(&*entry), "lastStart").map(|t| t >= s).unwrap_or(false);
                if let Some(o) = entry.as_object_mut() {
                    o.insert("lastSlot".into(), Value::String(stamp.clone()));
                } else {
                    *entry = json!({ "lastSlot": stamp });
                }
                if ran_since {
                    continue;
                }
                if late {
                    info!("工作 {name} 錯過排定時間 {stamp}（系統休眠或時鐘跳動），補跑一次");
                }
                due.push((name, late));
            }
        }
        if seeded {
            self.changed();
        }
        let retry = self.due_retries(now);
        let mut queued = Vec::new();
        for (name, late) in due {
            if !self.is_registered(&name) {
                let mut st = self.inner.st.lock().unwrap();
                if st.unknown_warned.insert(name.clone()) {
                    warn!("排程工作 {name} 在這個版本沒有實作，略過");
                }
                continue;
            }
            if self.request(&name, if late { "排程（補跑錯過的）" } else { "排程" })["ok"] == json!(true) {
                queued.push(name);
            }
        }
        for name in retry {
            if self.request_retry(&name)["ok"] == json!(true) {
                queued.push(name);
            }
        }
        for (name, why) in self.due_resumes(now) {
            if self.request(&name, &why)["ok"] == json!(true) {
                queued.push(name);
            }
        }
        queued
    }

    /// 剛啟動時網路還沒通（3.8.0）：時間早就到了的也照補跑的延遲等一下，不然白白用掉一次重試
    fn just_started(st: &St, c: &Value, now: u64) -> bool {
        st.started_ms.is_some_and(|t| now.saturating_sub(t) < start_delay_sec(c) * 1000)
    }

    /// 該續跑的工作（[`JobCtx::resume_later`]）：（工作，原因）。時鐘往回跳時不必等時間追上
    fn due_resumes(&self, now: u64) -> Vec<(String, String)> {
        let mut st = self.inner.st.lock().unwrap();
        let mut out = Vec::new();
        for (name, c) in Self::jobs_cfg(&st.cfg) {
            let Some(at) = ms_field(st.state.get(&name), "resumeAt") else {
                continue;
            };
            if (now < at && at - now <= RESUME_MAX_MS) || Self::just_started(&st, &c, now) {
                continue;
            }
            let Some(o) = st.state.get_mut(&name).and_then(Value::as_object_mut) else {
                continue;
            };
            o.remove("resumeAt");
            let why = o
                .remove("resumeReason")
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            if enabled(&c) {
                out.push((name, why));
            }
        }
        out
    }

    /// 該重試的工作（`retryAt` 到了）。時鐘往回跳時不必等時間追上
    fn due_retries(&self, now: u64) -> Vec<String> {
        let mut st = self.inner.st.lock().unwrap();
        let mut out = Vec::new();
        for (name, c) in Self::jobs_cfg(&st.cfg) {
            let Some(at) = ms_field(st.state.get(&name), "retryAt") else {
                continue;
            };
            let list = retry_min(&c);
            let max = list.iter().max().copied().unwrap_or(0) * MIN_MS;
            if (now < at && at - now <= max) || Self::just_started(&st, &c, now) {
                continue;
            }
            if let Some(o) = st.state.get_mut(&name).and_then(Value::as_object_mut) {
                o.remove("retryAt");
            }
            if enabled(&c) && !list.is_empty() {
                out.push(name);
            }
        }
        out
    }

    /// 排入工作（手動、補跑、其他模組觸發）
    pub fn request(&self, name: &str, reason: &str) -> Value {
        self.request_with_gap(name, reason, 0.0)
    }

    /// 同 `request`，但 `min_gap_min` 分鐘內跑過的就忽略（2.x 的 `{ minGapMin }`）
    pub fn request_with_gap(&self, name: &str, reason: &str, min_gap_min: f64) -> Value {
        if !self.is_registered(name) {
            return json!({ "ok": false, "error": "未知的工作" });
        }
        let now = self.inner.opts.clock.now_ms();
        {
            let mut st = self.inner.st.lock().unwrap();
            if st.running.as_ref().map(|r| r.name == name).unwrap_or(false) {
                return json!({ "ok": false, "error": "執行中" });
            }
            if st.queue.iter().any(|(n, _)| n == name) {
                return json!({ "ok": false, "error": "已在佇列" });
            }
            if min_gap_min > 0.0 {
                if let Some(last) = ms_field(st.state.get(name), "lastEnd") {
                    if last <= now + MIN_MS && (now.saturating_sub(last) as f64) < min_gap_min * MIN_MS as f64 {
                        return json!({ "ok": false, "error": "剛執行過" });
                    }
                }
            }
            st.queue.push_back((name.to_string(), reason.to_string()));
        }
        info!("排入工作 {name}（{reason}）");
        self.inner.notify.notify_one();
        json!({ "ok": true })
    }

    /// 手動觸發（管理介面、指令列）的工作：排到佇列最前面（已經在佇列裡的移到最前面），不必等補跑的長工作。
    /// 仍然一次只跑一個：正在跑的不會被中斷（cdn-scan 會在一家 CDN 掃完時讓出，見 [`JobCtx::priority_waiting`]）。
    /// 排程、補跑照舊用 [`request`](Self::request) 排在後面（3.5.0）
    pub fn request_priority(&self, name: &str, reason: &str) -> Value {
        self.enqueue_front(name, reason, false)
    }

    /// 失敗後的重試（3.7.3）：排在手動觸發的後面、其他全部的前面。以前排在最後，單核心的機器開機補跑
    /// 掃描、節點池、評測要約 2 小時，「10 分鐘後重試」等於沒有；而且掃描就用舊的範圍跑完了
    fn request_retry(&self, name: &str) -> Value {
        self.enqueue_front(name, RETRY_REASON, true)
    }

    /// `after_manual`：排在已經在前面的優先工作之後
    fn enqueue_front(&self, name: &str, reason: &str, after_manual: bool) -> Value {
        if !self.is_registered(name) {
            return json!({ "ok": false, "error": "未知的工作" });
        }
        let moved = {
            let mut st = self.inner.st.lock().unwrap();
            if st.running.as_ref().map(|r| r.name == name).unwrap_or(false) {
                return json!({ "ok": false, "error": "執行中" });
            }
            if after_manual && st.priority.contains(name) {
                return json!({ "ok": false, "error": "已在佇列" });
            }
            let moved = match st.queue.iter().position(|(n, _)| n == name) {
                Some(i) => {
                    st.queue.remove(i);
                    true
                }
                None => false,
            };
            let at = if after_manual {
                st.queue.iter().take_while(|(n, _)| st.priority.contains(n)).count()
            } else {
                0
            };
            st.queue.insert(at, (name.to_string(), reason.to_string()));
            st.priority.insert(name.to_string());
            moved
        };
        if moved {
            info!("排入工作 {name}（{reason}），已在佇列，移到最前面");
        } else {
            info!("排入工作 {name}（{reason}），排在最前面");
        }
        self.inner.notify.notify_one();
        json!({ "ok": true })
    }

    /// 重新載入設定、這一輪結束時（3.5.0 F14）：排隊中的工作（名稱、原因、手動優先）與執行中的工作，交給下一輪
    pub fn handoff(&self) -> JobHandoff {
        let st = self.inner.st.lock().unwrap();
        JobHandoff {
            queued: st
                .queue
                .iter()
                .map(|(n, r)| (n.clone(), r.clone(), st.priority.contains(n)))
                .collect(),
            running: st.running.as_ref().map(|r| {
                (
                    r.name.clone(),
                    st.reload_interrupts.get(&r.name).copied().unwrap_or(0) + 1,
                    r.reason.clone(),
                )
            }),
        }
    }

    /// 新的一輪接手上一輪交出的工作（3.5.0 F14）。`age` 是交出到現在多久。
    /// - 排隊中的：工作還在、沒有停用 → 照原本的順序排回去（排在這一輪自己排的前面；手動的維持優先）。
    /// - 執行中被中斷的：排回佇列最前面，原因「<原本的原因>；重新載入時中斷，重新執行」（原本是手動的，工作照樣看得出是手動；
    ///   不標手動優先）；連續中斷 [`RELOAD_INTERRUPT_MAX`] 次就不再排回（WARN）。
    /// - 保留不了的（工作停用、不存在、交接超過 60 秒）：每一個寫一行 INFO。沒有任何一個工作會無聲消失。
    ///
    /// 回傳寫了哪些日誌（測試用）
    pub fn adopt(&self, h: JobHandoff, age: Duration) -> Vec<String> {
        let mut lines: Vec<(bool, String)> = Vec::new();
        {
            let mut st = self.inner.st.lock().unwrap();
            let cfg = Self::jobs_cfg(&st.cfg);
            let jobs = self.inner.jobs.lock().unwrap();
            let why_not = |name: &str| -> Option<&'static str> {
                if age > HANDOFF_TTL {
                    Some("交接超過 60 秒")
                } else if !jobs.contains_key(name) {
                    Some("工作不存在")
                } else if !enabled(cfg.get(name).unwrap_or(&Value::Null)) {
                    Some("工作已停用")
                } else {
                    None
                }
            };
            let busy = |st: &St, name: &str| st.running.as_ref().is_some_and(|r| r.name == name) || st.queue.iter().any(|(n, _)| n == name);
            let mut kept = Vec::new();
            for (name, reason, prio) in &h.queued {
                match why_not(name) {
                    Some(w) => lines.push((false, format!("重新載入：取消排隊中的 {name}（{w}）"))),
                    None if busy(&st, name) => {}
                    None => kept.push((name.clone(), reason.clone(), *prio)),
                }
            }
            // 照原本的順序排在這一輪自己排的前面（交出來的本來就等得比較久）
            for (name, reason, prio) in kept.iter().rev() {
                st.queue.push_front((name.clone(), reason.clone()));
                if *prio {
                    st.priority.insert(name.clone());
                }
            }
            if !kept.is_empty() {
                let names: Vec<&str> = kept.iter().map(|k| k.0.as_str()).collect();
                lines.push((
                    false,
                    format!("重新載入：保留排隊中的工作 {} 個（{}）", kept.len(), names.join("、")),
                ));
            }
            if let Some((name, n, orig)) = h.running {
                match why_not(&name) {
                    Some(w) => lines.push((false, format!("重新載入：取消重跑被中斷的 {name}（{w}）"))),
                    None if n >= RELOAD_INTERRUPT_MAX => {
                        lines.push((true, format!("{name} 已經因為重新載入中斷 {n} 次，不再自動重排；要跑請手動執行")))
                    }
                    None if busy(&st, &name) => {}
                    None => {
                        // 原因保留原本的（「手動 (管理介面)；重新載入時中斷，重新執行」）：工作自己判斷手動用得到。
                        // 但不標手動優先：重排不多給讓出的優先權（A9 的排序照舊，它本來就排在最前面）
                        st.queue.push_front((name.clone(), interrupted_reason(&orig)));
                        st.reload_interrupts.insert(name.clone(), n);
                        lines.push((false, format!("重新載入：{name} 執行到一半被中斷，排回佇列最前面重新執行")));
                    }
                }
            }
        }
        for (w, l) in &lines {
            if *w {
                warn!("{l}");
            } else {
                info!("{l}");
            }
        }
        self.inner.notify.notify_one();
        lines.into_iter().map(|x| x.1).collect()
    }

    /// 佇列裡有工作、目前沒在跑、系統不吃緊 → 啟動下一個。回傳有沒有啟動。
    pub fn try_start_next(&self) -> bool {
        let defer = self.inner.opts.should_defer.as_ref().map(|f| f()).unwrap_or(false);
        let picked = {
            let mut st = self.inner.st.lock().unwrap();
            if st.running.is_some() || st.queue.is_empty() {
                return false;
            }
            if defer {
                if !st.defer_logged {
                    st.defer_logged = true;
                    info!("系統資源吃緊，背景工作延後（佇列 {} 個）", st.queue.len());
                }
                return false;
            }
            st.defer_logged = false;
            let mut picked = None;
            while let Some((name, reason)) = st.queue.pop_front() {
                st.priority.remove(&name);
                let Some(job) = self.inner.jobs.lock().unwrap().get(&name).cloned() else {
                    continue;
                };
                let lock = match &self.inner.opts.lock_dir {
                    Some(dir) => match JobLock::acquire(dir, &name) {
                        Ok(l) => Some(l),
                        Err(pid) => {
                            info!("{name} 已在另一個程序執行中（PID {pid}），略過");
                            continue;
                        }
                    },
                    None => None,
                };
                let now = self.inner.opts.clock.now_ms();
                st.running = Some(Running {
                    name: name.clone(),
                    reason: reason.clone(),
                    started_at: now,
                });
                let entry = st.state.entry(name.clone()).or_insert_with(|| json!({}));
                if !entry.is_object() {
                    *entry = json!({});
                }
                let o = entry.as_object_mut().unwrap();
                o.insert("lastStart".into(), Value::from(now));
                o.insert("reason".into(), Value::String(reason.clone()));
                // 要續跑的，現在就在跑了
                o.remove("resumeAt");
                o.remove("resumeReason");
                let c = Self::jobs_cfg(&st.cfg).get(&name).cloned().unwrap_or(Value::Null);
                let mut ctx = JobCtx::new(&name, &reason, st.cfg.clone()).with_clock(self.inner.opts.clock.clone());
                ctx.sched = Some(Arc::downgrade(&self.inner));
                if let Some(f) = &self.inner.opts.should_defer {
                    ctx = ctx.with_defer(f.clone(), self.inner.opts.defer_poll);
                }
                picked = Some((job, ctx, timeout_min(&c), lock));
                break;
            }
            picked
        };
        let Some((job, ctx, tmin, lock)) = picked else {
            return false;
        };
        self.changed();
        info!("開始工作 {}（{}）", ctx.name, ctx.reason);
        let me = self.clone();
        let run = RunGuard(self.inner.opts.on_run.clone(), ctx.name.clone());
        if let Some(f) = &run.0 {
            f(&run.1, true);
        }
        tokio::spawn(async move {
            let run = run;
            let name = ctx.name.clone();
            let paused = ctx.paused_ms.clone();
            let fut = job.run(ctx);
            let limit = Duration::from_secs_f64(tmin * 60.0);
            // 另開 task：工作 panic 時排程器不會跟著停
            let res = tokio::spawn(JobCtx::run_limited(paused, limit, fut)).await;
            let (code, err) = match res {
                Ok(Ok(Ok(()))) => (0, None),
                Ok(Ok(Err(e))) => {
                    error!("[{name}] 失敗：{e:#}");
                    (1, Some(format!("{e:#}")))
                }
                Ok(Err(_)) => {
                    warn!("{name} 執行超過 {tmin} 分鐘，強制結束");
                    (CODE_TIMEOUT, Some(format!("執行超過 {tmin} 分鐘，強制結束")))
                }
                Err(e) => {
                    error!("[{name}] 異常結束：{e}");
                    (1, Some(format!("異常結束：{e}")))
                }
            };
            drop(lock);
            drop(run);
            me.finish(&name, code, err);
        });
        true
    }

    fn finish(&self, name: &str, code: i64, err: Option<String>) {
        let now = self.inner.opts.clock.now_ms();
        {
            let mut st = self.inner.st.lock().unwrap();
            let started = st.running.as_ref().map(|r| r.started_at).unwrap_or(now);
            let retry = Self::jobs_cfg(&st.cfg).get(name).map(retry_min).unwrap_or_default();
            let entry = st.state.entry(name.to_string()).or_insert_with(|| json!({}));
            if !entry.is_object() {
                *entry = json!({});
            }
            let o = entry.as_object_mut().unwrap();
            // 3.5.0 E1：連續失敗次數（成功拿掉、失敗加 1，飽和到 9,999）；先用舊的 lastCode 推算舊檔沒有的欄位
            let streak = fail_streak(&Value::Object(o.clone()));
            o.insert("lastEnd".into(), Value::from(now));
            o.insert("lastCode".into(), Value::from(code));
            if code == 0 {
                o.insert("lastOkEnd".into(), Value::from(now));
                o.remove("lastError");
                o.remove("failStreak");
                o.remove("retries");
                o.remove("retryAt");
            } else {
                // 3.7.2：重試。這一次不是重試就從頭算
                // （重試到一半被重新載入中斷、重排的，原因後面多了一段，也算重試，3.8.0）
                let n = if o.get("reason").and_then(Value::as_str).is_some_and(|r| r.starts_with(RETRY_REASON)) {
                    o.get("retries").and_then(Value::as_u64).unwrap_or(0)
                } else {
                    0
                };
                match retry.get(n as usize) {
                    Some(m) => {
                        info!("{name} 失敗，{m} 分鐘後重試");
                        o.insert("retries".into(), Value::from(n + 1));
                        o.insert("retryAt".into(), Value::from(now + m * MIN_MS));
                    }
                    None => {
                        o.remove("retries");
                        o.remove("retryAt");
                    }
                }
                o.insert("failStreak".into(), Value::from((streak + 1).min(FAIL_STREAK_MAX)));
                if let Some(e) = err {
                    o.insert("lastError".into(), Value::String(e));
                }
            }
            st.running = None;
            st.reload_interrupts.remove(name);
            info!("{name} 完成 (code {code})，耗時 {} 秒", (now.saturating_sub(started) + 500) / 1000);
        }
        self.changed();
        self.inner.notify.notify_one();
    }

    fn changed(&self) {
        if let Some(f) = &self.inner.opts.on_state_change {
            f();
        }
    }

    /// 給 `/api/jobs`：`{ running, queue, state, config }`（同 2.x），另外多一個 `nextRun`（各工作下次排定時間，Unix 毫秒）
    /// 與 `detail`（有自己進度的工作，例如 `tw-ip`）
    pub fn status(&self) -> Value {
        let now = self.inner.opts.clock.now_ms();
        let st = self.inner.st.lock().unwrap();
        let cfg = Self::jobs_cfg(&st.cfg);
        let next: Map<String, Value> = cfg
            .iter()
            .map(|(n, c)| {
                let t = next_run_seeded(c, now, seed_in(&st.state, n));
                // 失敗之後的重試比排定時間早
                let soon = |k| ms_field(st.state.get(n), k).unwrap_or(u64::MAX);
                let t = t.map(|t| t.min(soon("retryAt")).min(soon("resumeAt")));
                // 重試已經在排隊（3.7.3）：馬上就輪到，不要顯示成下一週
                let waiting = st.queue.iter().any(|(q, why)| q == n && why.starts_with(RETRY_REASON));
                let t = if waiting { Some(now) } else { t };
                (n.clone(), t.map(Value::from).unwrap_or(Value::Null))
            })
            .collect();
        let detail: Map<String, Value> = self
            .inner
            .jobs
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(n, j)| j.detail().map(|d| (n.clone(), d)))
            .collect();
        let mut waiting: Vec<&String> = st.waiting.iter().collect();
        waiting.sort();
        let mut provided: Vec<&String> = st.provided.iter().collect();
        provided.sort();
        json!({
            "detail": Value::Object(detail),
            "running": st.running.as_ref().map(|r| json!({
                "name": r.name, "pid": std::process::id(), "startedAt": r.started_at, "reason": r.reason
            })),
            // 3.5.0：priority = 排在最前面的（手動觸發、3.7.3 起失敗後的重試）
            "queue": st.queue.iter().map(|(n, r)| json!({ "name": n, "reason": r, "priority": st.priority.contains(n) })).collect::<Vec<_>>(),
            "state": Value::Object(st.state.clone()),
            "config": Value::Object(cfg),
            "nextRun": Value::Object(next),
            // 補跑時段（3.4.0）：設定的時段與正在等的補跑
            "catchUpWindow": catch_up_window(&st.cfg).map(fmt_window),
            "catchUpWaiting": waiting,
            // 3.4.2：要補跑、但現在由上游黑潮提供（串接中）而暫不補跑的工作
            "catchUpProvided": provided,
        })
    }

    /// 資料新鮮度（3.5.0 E1）：`names` 裡有設定、沒停用、已經註冊的工作各一筆（順序同 `names`）。
    /// 排程器的鎖只拿一次
    pub fn freshness(&self, names: &[&str]) -> Vec<(String, JobFreshness)> {
        let now = self.inner.opts.clock.now_ms();
        let registered: HashSet<String> = {
            let jobs = self.inner.jobs.lock().unwrap();
            names.iter().filter(|n| jobs.contains_key(**n)).map(|n| n.to_string()).collect()
        };
        let st = self.inner.st.lock().unwrap();
        let cfg = Self::jobs_cfg(&st.cfg);
        names
            .iter()
            .filter(|n| registered.contains(**n))
            .filter_map(|n| {
                let c = cfg.get(*n).filter(|c| enabled(c))?;
                let s = st.state.get(*n);
                let code = s.and_then(|s| s.get("lastCode")).and_then(Value::as_i64);
                let last_ok = if code == Some(0) {
                    ms_field(s, "lastEnd")
                } else {
                    ms_field(s, "lastOkEnd")
                };
                let seed = seed_in(&st.state, n);
                let next = next_run_seeded(c, now, seed);
                let period = next
                    .zip(last_slot_seeded(c, now, seed))
                    .map(|(a, b)| a.saturating_sub(b))
                    .filter(|p| *p > 0);
                Some((
                    n.to_string(),
                    JobFreshness {
                        last_ok,
                        failing: code.is_some_and(|c| c != 0),
                        fails: s.map(fail_streak).unwrap_or(0),
                        next,
                        period,
                        provided: st.provided.contains(*n),
                    },
                ))
            })
            .collect()
    }

    /// 排程狀態快照：（state 目錄裡的檔名, 內容），交給快照寫入器
    pub fn snapshot(&self) -> (&'static str, Vec<u8>) {
        let st = self.inner.st.lock().unwrap();
        let b = serde_json::to_vec_pretty(&Value::Object(st.state.clone())).unwrap_or_default();
        (JOBS_STATE_FILE, b)
    }

    /// 某個工作下次排定的時間
    pub fn next_run(&self, name: &str) -> Option<u64> {
        let now = self.inner.opts.clock.now_ms();
        let st = self.inner.st.lock().unwrap();
        Self::jobs_cfg(&st.cfg)
            .get(name)
            .and_then(|c| next_run_seeded(c, now, seed_in(&st.state, name)))
    }

    /// 有工作在跑或在排隊
    pub fn is_busy(&self) -> bool {
        let st = self.inner.st.lock().unwrap();
        st.running.is_some() || !st.queue.is_empty()
    }

    pub fn running(&self) -> Option<String> {
        self.inner.st.lock().unwrap().running.as_ref().map(|r| r.name.clone())
    }

    /// 指令列 `kuroshio job <name>`：不經佇列直接跑（仍然用鎖檔跟服務互斥、仍有逾時），不改排程狀態
    pub async fn run_direct(&self, name: &str, reason: &str) -> anyhow::Result<()> {
        let job = self
            .inner
            .jobs
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("找不到工作 {name}"))?;
        let _lock = match &self.inner.opts.lock_dir {
            Some(dir) => Some(JobLock::acquire(dir, name).map_err(|pid| anyhow::anyhow!("[{name}] 已經有一份在執行中（PID {pid}）"))?),
            None => None,
        };
        let cfg = self.inner.st.lock().unwrap().cfg.clone();
        let tmin = timeout_min(Self::jobs_cfg(&cfg).get(name).unwrap_or(&Value::Null));
        let ctx = JobCtx::new(name, reason, cfg).with_clock(self.inner.opts.clock.clone());
        let t0 = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs_f64(tmin * 60.0), job.run(ctx))
            .await
            .map_err(|_| anyhow::anyhow!("執行超過 {tmin} 分鐘，強制結束"))?;
        if r.is_ok() {
            info!("[{name}] 完成，耗時 {:.1} 秒", t0.elapsed().as_secs_f64());
        }
        r
    }
}
