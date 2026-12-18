//! 工作執行緒延遲（3.6.7）：每 250 毫秒排一次計時器，晚到 1 秒以上就記一次、寫進日誌（每分鐘最多一行）。
//!
//! 計時器晚到，表示 tokio 的工作執行緒全都忙著、或卡在不該等的地方，那段期間連快取裡的名稱都回不了。
//! CR6608 第五輪有一次 13 秒的劣化，從外面分不出是工作執行緒被佔住、還是查詢卡在別的地方；
//! 有了這個紀錄，日誌就看得出那段期間工作執行緒有沒有卡住、卡了多久。
//!
//! 開銷：每秒 4 次計時器，不配置記憶體；計數都是 32 位元原子操作（MT7621 沒有 64 位元原子操作）

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::warn;

/// 多久量一次
const TICK: Duration = Duration::from_millis(250);
/// 晚到多少算一次延遲
pub const STALL_MS: u32 = 1000;
/// 日誌最少隔多久寫一行（期間的次數照算）
const LOG_EVERY: Duration = Duration::from_secs(60);
/// `workerLag.recent` 留最近幾次（3.6.7 CR6608 第六輪：併成一行的那幾次對不上 DNS 劣化的時段）
const RECENT: usize = 8;

static STARTED: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicU32 = AtomicU32::new(0);
static MAX_MS: AtomicU32 = AtomicU32::new(0);
static LAST_MS: AtomicU32 = AtomicU32::new(0);
/// 最近一次的時間（Unix 秒；0 = 還沒有）
static LAST_AT: AtomicU32 = AtomicU32::new(0);

type Context = Box<dyn Fn() -> String + Send + Sync>;

/// 最近幾次：（Unix 秒，毫秒）。只在延遲發生時鎖，平常不碰
fn recent_slot() -> &'static Mutex<VecDeque<(u32, u32)>> {
    static R: OnceLock<Mutex<VecDeque<(u32, u32)>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(VecDeque::with_capacity(RECENT)))
}

/// Unix 秒 → `HH:MM:SS`（UTC，跟日誌的時間一樣）
fn hms(at: u32) -> String {
    let d = at % 86400;
    format!("{:02}:{:02}:{:02}", d / 3600, d / 60 % 60, d % 60)
}

fn context_slot() -> &'static Mutex<Option<Context>> {
    static C: OnceLock<Mutex<Option<Context>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

/// 延遲發生時日誌附帶的狀況（正在問上游的工作數之類）；重新載入時換成新一輪的
pub fn set_context(f: impl Fn() -> String + Send + Sync + 'static) {
    *context_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(f));
}

/// 開始量（整個程式只開一次；重新載入不重開）
pub fn spawn() {
    if STARTED.swap(true, Ordering::Relaxed) {
        return;
    }
    tokio::spawn(async {
        let mut last_log: Option<Instant> = None;
        // 上一行日誌之後、還沒寫出的幾次：（Unix 秒，毫秒），最多留 RECENT 次
        let mut held: Vec<(u32, u32)> = Vec::new();
        let mut since_log = 0u32;
        loop {
            let t = Instant::now();
            tokio::time::sleep(TICK).await;
            let late = t.elapsed().saturating_sub(TICK);
            let ms = u32::try_from(late.as_millis()).unwrap_or(u32::MAX);
            if ms < STALL_MS {
                continue;
            }
            let at = record(ms);
            since_log += 1;
            if held.len() < RECENT {
                held.push((at, ms));
            }
            if last_log.is_none_or(|l| l.elapsed() >= LOG_EVERY) {
                let ctx = context_slot()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_default();
                // 併成一行的時候列出各次的時間與長度（3.6.7 第六輪：只寫「共 n 次」對不上劣化的時段）
                let more = if since_log > 1 {
                    let each: Vec<String> = held
                        .iter()
                        .map(|(a, m)| format!("{} {:.1} 秒", hms(*a), *m as f64 / 1000.0))
                        .collect();
                    let cut = if since_log as usize > held.len() { "…" } else { "" };
                    format!("（上一行之後共 {since_log} 次：{}{cut}）", each.join("、"))
                } else {
                    String::new()
                };
                warn!("工作執行緒延遲 {:.1} 秒{more}：這段期間查詢都要等{ctx}", ms as f64 / 1000.0);
                last_log = Some(Instant::now());
                since_log = 0;
                held.clear();
            }
        }
    });
}

fn record(ms: u32) -> u32 {
    let at = crate::persist::now_secs() as u32;
    COUNT.fetch_add(1, Ordering::Relaxed);
    MAX_MS.fetch_max(ms, Ordering::Relaxed);
    LAST_MS.store(ms, Ordering::Relaxed);
    LAST_AT.store(at, Ordering::Relaxed);
    let mut r = recent_slot().lock().unwrap_or_else(|e| e.into_inner());
    if r.len() >= RECENT {
        r.pop_front();
    }
    r.push_back((at, ms));
    at
}

/// `/api/status` 的 `system.workerLag`：延遲 1 秒以上的次數、最長、最近一次、最近幾次
pub fn json() -> Value {
    let at = LAST_AT.load(Ordering::Relaxed);
    let recent: Vec<Value> = recent_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(a, m)| json!({ "at": a, "ms": m }))
        .collect();
    json!({
        "recent": recent,
        "stalls": COUNT.load(Ordering::Relaxed),
        "maxMs": MAX_MS.load(Ordering::Relaxed),
        "lastMs": (at > 0).then(|| LAST_MS.load(Ordering::Relaxed)),
        "lastAt": (at > 0).then_some(at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hms_is_utc_time_of_day() {
        assert_eq!(hms(0), "00:00:00");
        assert_eq!(hms(86400 + 4 * 3600 + 45 * 60 + 5), "04:45:05");
    }

    /// 工作執行緒被卡住（這裡用 `std::thread::sleep` 佔住唯一的一條）時記得到；沒卡住時不記
    #[test]
    fn a_blocked_worker_is_recorded() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            spawn();
            tokio::time::sleep(Duration::from_millis(600)).await;
            let before = COUNT.load(Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(1300));
            tokio::time::sleep(Duration::from_millis(300)).await;
            let v = json();
            assert!(COUNT.load(Ordering::Relaxed) > before, "{v}");
            assert!(v["maxMs"].as_u64().unwrap() >= STALL_MS as u64, "{v}");
            assert!(v["lastAt"].as_u64().is_some());
            let r = v["recent"].as_array().unwrap();
            assert!(!r.is_empty() && r.len() <= RECENT, "{v}");
            assert_eq!(r.last().unwrap()["at"], v["lastAt"]);
        });
    }
}
