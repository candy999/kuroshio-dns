//! 工作執行緒延遲（3.6.7）：每 250 毫秒排一次計時器，晚到 1 秒以上就記一次、寫進日誌（每分鐘最多一行）。
//!
//! 計時器晚到，表示 tokio 的工作執行緒全都忙著、或卡在不該等的地方，那段期間連快取裡的名稱都回不了。
//! CR6608 第五輪有一次 13 秒的劣化，從外面分不出是工作執行緒被佔住、還是查詢卡在別的地方；
//! 有了這個紀錄，日誌就看得出那段期間工作執行緒有沒有卡住、卡了多久。
//!
//! 3.6.9：Linux 上另外記那段期間黑潮用了多少 CPU、整台閒置多少、從磁碟讀回幾頁，日誌就分得出是黑潮自己在算、
//! 搶不到 CPU，還是在等磁碟或鎖（CR6608 第七～十一輪都有約 1 秒的停頓，外面的取樣太疏，對不到原因）。
//!
//! 開銷：每秒 4 次計時器、各讀兩個很小的 /proc 檔（檔案開著重複讀），不配置記憶體；
//! 計數都是 32 位元原子操作（MT7621 沒有 64 位元原子操作）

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
/// 重新載入時，新的一輪多久看一次舊的結束了沒
const HANDOVER: Duration = Duration::from_secs(5);
static COUNT: AtomicU32 = AtomicU32::new(0);
static MAX_MS: AtomicU32 = AtomicU32::new(0);
static LAST_MS: AtomicU32 = AtomicU32::new(0);
/// 最近一次的時間（Unix 秒；0 = 還沒有）
static LAST_AT: AtomicU32 = AtomicU32::new(0);

type Context = Box<dyn Fn() -> String + Send + Sync>;

/// 一個時間點的累計用量（單位是時脈，1/100 秒；量不到的是 0）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Usage {
    /// 黑潮所有執行緒的 utime + stime
    cpu: u64,
    /// 從磁碟讀回的頁數（majflt）
    majflt: u64,
    /// 整台閒置的時間（各核心加起來）
    idle: u64,
}

/// 停頓那段期間的用量
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Spent {
    cpu_ms: u32,
    idle_ms: u32,
    majflt: u32,
}

impl Spent {
    /// `hz` = 每秒幾個時脈；/proc/uptime 固定是 1/100 秒
    fn between(a: Usage, b: Usage, hz: u64) -> Spent {
        let d = |x: u64, y: u64, per: u64| u32::try_from(y.saturating_sub(x) * 1000 / per.max(1)).unwrap_or(u32::MAX);
        Spent {
            cpu_ms: d(a.cpu, b.cpu, hz),
            idle_ms: d(a.idle, b.idle, 100),
            majflt: u32::try_from(b.majflt.saturating_sub(a.majflt)).unwrap_or(u32::MAX),
        }
    }
    fn text(&self) -> String {
        format!(
            "；這段期間黑潮用了 {:.1} 秒 CPU、整台閒置 {:.1} 秒（各核心合計）、從磁碟讀回 {} 頁",
            self.cpu_ms as f64 / 1000.0,
            self.idle_ms as f64 / 1000.0,
            self.majflt
        )
    }
}

/// /proc/self/stat → （utime + stime，majflt）。程式名稱可能有空白與括號，從最後一個 `)` 之後算
#[cfg(any(target_os = "linux", test))]
fn parse_stat(t: &str) -> Option<(u64, u64)> {
    let mut f = t.get(t.rfind(')')? + 1..)?.split_ascii_whitespace();
    let majflt = f.nth(9)?.parse().ok()?;
    let utime: u64 = f.nth(1)?.parse().ok()?;
    let stime: u64 = f.next()?.parse().ok()?;
    Some((utime + stime, majflt))
}

/// /proc/uptime 的第二個數字（秒，兩位小數）→ 1/100 秒
#[cfg(any(target_os = "linux", test))]
fn parse_idle(t: &str) -> Option<u64> {
    let (s, c) = t.split_ascii_whitespace().nth(1)?.split_once('.')?;
    Some(s.parse::<u64>().ok()? * 100 + c.get(..2)?.parse::<u64>().ok()?)
}

/// 開著重複讀的兩個 /proc 檔；不是 Linux、或打不開時不量
#[cfg(target_os = "linux")]
struct Meter {
    stat: std::fs::File,
    uptime: std::fs::File,
    hz: u64,
}

#[cfg(target_os = "linux")]
impl Meter {
    fn open() -> Option<Meter> {
        // SAFETY: sysconf 只讀系統設定
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Some(Meter {
            stat: std::fs::File::open("/proc/self/stat").ok()?,
            uptime: std::fs::File::open("/proc/uptime").ok()?,
            hz: if hz > 0 { hz as u64 } else { 100 },
        })
    }
    fn read(&self) -> Option<Usage> {
        use std::os::unix::fs::FileExt;
        let mut b = [0u8; 512];
        let n = self.stat.read_at(&mut b, 0).ok()?;
        let (cpu, majflt) = parse_stat(std::str::from_utf8(&b[..n]).ok()?)?;
        let n = self.uptime.read_at(&mut b, 0).ok()?;
        let idle = parse_idle(std::str::from_utf8(&b[..n]).ok()?)?;
        Some(Usage { cpu, majflt, idle })
    }
}

#[cfg(not(target_os = "linux"))]
struct Meter {
    hz: u64,
}

#[cfg(not(target_os = "linux"))]
impl Meter {
    fn open() -> Option<Meter> {
        None
    }
    fn read(&self) -> Option<Usage> {
        None
    }
}

/// 一次延遲
#[derive(Debug, Clone, Copy)]
struct Stall {
    at: u32,
    ms: u32,
    spent: Option<Spent>,
}

/// 最近幾次。只在延遲發生時鎖，平常不碰
fn recent_slot() -> &'static Mutex<VecDeque<Stall>> {
    static R: OnceLock<Mutex<VecDeque<Stall>>> = OnceLock::new();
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

/// 正在量的記號；工作結束（重新載入時跟著舊的執行環境一起結束）就放掉
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        STARTED.store(false, Ordering::Relaxed);
    }
}

/// 開始量（同時只有一個在量）。每次重新載入都要呼叫：新的一輪等舊的結束再接手。3.7.0 以前只開一次，
/// 重新載入之後就沒有人在量了
pub fn spawn() {
    tokio::spawn(async {
        while STARTED.swap(true, Ordering::Relaxed) {
            tokio::time::sleep(HANDOVER).await;
        }
        let _running = Running;
        let mut last_log: Option<Instant> = None;
        // 上一行日誌之後、還沒寫出的幾次：（Unix 秒，毫秒），最多留 RECENT 次
        let mut held: Vec<(u32, u32)> = Vec::new();
        let mut since_log = 0u32;
        let meter = Meter::open();
        let mut prev = meter.as_ref().and_then(Meter::read);
        loop {
            let t = Instant::now();
            tokio::time::sleep(TICK).await;
            let late = t.elapsed().saturating_sub(TICK);
            let ms = u32::try_from(late.as_millis()).unwrap_or(u32::MAX);
            let now = meter.as_ref().and_then(Meter::read);
            let base = std::mem::replace(&mut prev, now);
            if ms < STALL_MS {
                continue;
            }
            let spent = match (&meter, base, now) {
                (Some(m), Some(a), Some(b)) => Some(Spent::between(a, b, m.hz)),
                _ => None,
            };
            let at = record(ms, spent);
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
                let used = spent.map(|s| s.text()).unwrap_or_default();
                warn!("工作執行緒延遲 {:.1} 秒{more}：這段期間查詢都要等{ctx}{used}", ms as f64 / 1000.0);
                last_log = Some(Instant::now());
                since_log = 0;
                held.clear();
            }
        }
    });
}

fn record(ms: u32, spent: Option<Spent>) -> u32 {
    let at = crate::persist::now_secs() as u32;
    COUNT.fetch_add(1, Ordering::Relaxed);
    MAX_MS.fetch_max(ms, Ordering::Relaxed);
    LAST_MS.store(ms, Ordering::Relaxed);
    LAST_AT.store(at, Ordering::Relaxed);
    let mut r = recent_slot().lock().unwrap_or_else(|e| e.into_inner());
    if r.len() >= RECENT {
        r.pop_front();
    }
    r.push_back(Stall { at, ms, spent });
    at
}

/// `/api/status` 的 `system.workerLag`：延遲 1 秒以上的次數、最長、最近一次、最近幾次
pub fn json() -> Value {
    let at = LAST_AT.load(Ordering::Relaxed);
    let recent: Vec<Value> = recent_slot()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|s| {
            let mut v = json!({ "at": s.at, "ms": s.ms });
            if let Some(u) = s.spent {
                v["cpuMs"] = json!(u.cpu_ms);
                v["idleMs"] = json!(u.idle_ms);
                v["majorFaults"] = json!(u.majflt);
            }
            v
        })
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

    #[test]
    fn usage_is_parsed_from_proc() {
        // 程式名稱有空白與括號也不會錯位
        let t = "123 (kuro (x) y) S 1 123 123 0 -1 4194560 900 0 7 0 250 50 0 0 20 0 9 0 100 0 0";
        assert_eq!(parse_stat(t), Some((300, 7)));
        assert_eq!(parse_stat("123 (x) S 1"), None);
        assert_eq!(parse_idle("350735.47 234388.90\n"), Some(23_438_890));
        assert_eq!(parse_idle("1"), None);
        let a = Usage {
            cpu: 300,
            majflt: 7,
            idle: 1000,
        };
        let b = Usage {
            cpu: 420,
            majflt: 19,
            idle: 1030,
        };
        let s = Spent::between(a, b, 100);
        assert_eq!((s.cpu_ms, s.idle_ms, s.majflt), (1200, 300, 12));
        assert!(s.text().contains("用了 1.2 秒 CPU、整台閒置 0.3 秒"), "{}", s.text());
        // 計數倒退（不該發生）當 0
        assert_eq!(Spent::between(b, a, 100).cpu_ms, 0);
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
            // Linux 上附那段期間的用量
            #[cfg(target_os = "linux")]
            assert!(r.last().unwrap()["cpuMs"].as_u64().is_some(), "{v}");
        });
    }
}
