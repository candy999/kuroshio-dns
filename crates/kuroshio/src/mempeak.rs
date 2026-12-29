//! 記憶體最高值變高時，記下當時在做什麼（3.7.1）。
//!
//! 更新過濾清單、載入網域資料庫這類工作會暫時多用十幾 MB，做完就還。以前只看得到「最高值變高了」，
//! 日誌不在就查不出原因。現在最高值比上次記的多 [`STEP_KB`] 以上時記一行日誌，`memory.peak` 也留著最後一次。
//!
//! 只在記憶體監看的那一輪（10～30 秒）讀一次 `/proc/self/status`；最高值只升不降，所以記的次數自然有上限。
//! Linux 以外讀不到最高值，什麼都不做。

use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 比上次記的多這麼多才記（KB）
const STEP_KB: u64 = 8 * 1024;
/// 啟動後這麼久之內還在載入資料，最高值本來就一直升：只跟著走，不記
const SETTLE: Duration = Duration::from_secs(600);
/// 多久以前做完的工作還算「剛做完」
const RECENT: Duration = Duration::from_secs(90);
/// 最多留幾件
const KEEP: usize = 4;

/// 大工作：（名稱，開始或做完的時間，還在做嗎）
struct Task {
    what: String,
    at: Instant,
    running: bool,
}

static TASKS: Mutex<Vec<Task>> = Mutex::new(Vec::new());
static LAST: Mutex<Option<Value>> = Mutex::new(None);

fn put(l: &mut Vec<Task>, what: &str, at: Instant, running: bool) {
    l.retain(|t| t.what != what);
    if l.len() >= KEEP {
        l.remove(0);
    }
    l.push(Task {
        what: what.to_string(),
        at,
        running,
    });
}

/// 一件大工作開始了
pub fn begin(what: &str) {
    put(&mut TASKS.lock().unwrap_or_else(|e| e.into_inner()), what, Instant::now(), true);
}

/// 一件大工作做完了（[`crate::allocator::collect_thread`] 每次都會叫，不必另外呼叫）
pub fn done(what: &str) {
    put(&mut TASKS.lock().unwrap_or_else(|e| e.into_inner()), what, Instant::now(), false);
}

/// 正在做與剛做完的
fn doing(l: &[Task], now: Instant) -> String {
    let v: Vec<String> = l
        .iter()
        .filter_map(|t| {
            let ago = now.saturating_duration_since(t.at);
            if t.running {
                Some(format!("正在{}", t.what))
            } else {
                (ago <= RECENT).then(|| format!("{} 秒前做完{}", ago.as_secs(), t.what))
            }
        })
        .collect();
    if v.is_empty() {
        "當時沒有在做大工作".into()
    } else {
        v.join("、")
    }
}

/// 上次記的最高值
#[derive(Default)]
pub struct Meter {
    start: Option<Instant>,
    base_kb: u64,
}

impl Meter {
    /// 看一次。回傳（上次記的，這次的）：要記的時候才有
    fn step(&mut self, peak_kb: u64, now: Instant) -> Option<(u64, u64)> {
        let start = *self.start.get_or_insert(now);
        if now.saturating_duration_since(start) < SETTLE {
            self.base_kb = self.base_kb.max(peak_kb);
            return None;
        }
        if peak_kb < self.base_kb.saturating_add(STEP_KB) {
            return None;
        }
        Some((std::mem::replace(&mut self.base_kb, peak_kb), peak_kb))
    }

    /// 記憶體監看每一輪呼叫一次
    pub fn tick(&mut self) {
        let Some((rss, peak)) = crate::sysinfo::rss_peak_kb() else { return };
        let now = Instant::now();
        let Some((from, to)) = self.step(peak, now) else { return };
        let what = doing(&TASKS.lock().unwrap_or_else(|e| e.into_inner()), now);
        tracing::info!(
            "記憶體最高值從 {} 升到 {} MB（現在 {} MB）：{what}",
            from.div_ceil(1024),
            to.div_ceil(1024),
            rss.div_ceil(1024)
        );
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(json!({ "at": crate::backup::now_ms(), "fromKB": from, "peakKB": to, "during": what }));
    }
}

/// `memory.peak`：最後一次變高的紀錄；還沒有就是 null
pub fn status() -> Value {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_jumps_after_startup_are_noted() {
        let mut m = Meter::default();
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let mb = |n: u64| n * 1024;
        assert_eq!(m.step(mb(30), at(0)), None);
        assert_eq!(m.step(mb(62), at(599)), None, "啟動時只跟著走");
        assert_eq!(m.step(mb(69), at(700)), None, "多一點不記");
        assert_eq!(m.step(mb(75), at(3200)), Some((mb(62), mb(75))));
        assert_eq!(m.step(mb(75), at(3210)), None, "同一次只記一行");
        assert_eq!(m.step(mb(83), at(9999)), Some((mb(75), mb(83))));
    }

    #[test]
    fn tells_what_was_going_on() {
        let t = Instant::now();
        let mut l = Vec::new();
        assert_eq!(doing(&l, t), "當時沒有在做大工作");
        put(&mut l, "建置過濾清單", t, true);
        assert_eq!(doing(&l, t), "正在建置過濾清單");
        put(&mut l, "建置過濾清單", t, false);
        assert_eq!(doing(&l, t + Duration::from_secs(12)), "12 秒前做完建置過濾清單");
        assert_eq!(doing(&l, t + Duration::from_secs(91)), "當時沒有在做大工作", "太久以前的不算");
        for i in 0..9 {
            put(&mut l, &format!("工作{i}"), t, false);
        }
        assert_eq!(l.len(), KEEP);
    }
}
