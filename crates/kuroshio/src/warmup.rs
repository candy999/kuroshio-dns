//! 開機預熱（3.7.0 重寫）：重新查詢上次最常用的網域，照每台上游的狀況自動調整速度（[`crate::bgpace`]）。
//!
//! 以前固定每秒幾個、每個網域同時問好幾台、失敗就放著：上游有限速時大量丟包，還可能把上游推進連續失敗暫停。現在：
//! - 每個網域只問 1 台，分散到各台；失敗的排到最後，換一台補查一次。
//! - 使用者的查詢先走：有人在等上游回答時先讓（一次最多讓 0.5 秒，不會永遠輪不到）。
//! - 一次開機只有一個工作在派發：同時還沒回來的、總時間、連續多久沒有任何一台回答，都有上限。
//! - 短時間內連續重啟（OpenWrt 改設定就是整個重啟）：先等穩定再開始，不會每重啟一次就把整份名單從頭問一次。
//! - 串接中只問上游黑潮：慢、而且只問最常用的一部分。上游黑潮多半已經有答案，壓力不該全丟給它。

use crate::bgpace::Why;
use crate::resolver::{Resolver, Warmed};
use crate::upstreams::{Role, Up};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tracing::info;

/// 使用者自訂的速度最多每秒幾個
pub const RATE_MAX: u32 = 200;
/// 同時還沒回來的最多幾個
const INFLIGHT_MAX: usize = 32;
/// 使用者的查詢在等上游時，每一筆最多讓多久
const YIELD_MAX: Duration = Duration::from_millis(500);
/// 這麼久沒有任何一台上游回答就停手
const SILENT_MAX: Duration = Duration::from_secs(300);
/// 整體時間上限：15 分鐘；自訂的速度慢、名單長時照比例放寬，最多 1 小時
const TOTAL: Duration = Duration::from_secs(900);
const TOTAL_MAX: Duration = Duration::from_secs(3600);
/// 還不知道會不會串接時最多等多久
const CHAIN_WAIT: Duration = Duration::from_secs(60);
/// 串接中最多問幾個
const CHAIN_NAMES: u32 = 500;
/// 多久以內重啟過算「連續重啟」
const RESTART_WINDOW: u64 = 300;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    /// 關掉、或沒有名單
    #[default]
    Off,
    /// 接手了上一輪的快取，不用預熱
    Skipped,
    /// 等穩定
    Waiting,
    Running,
    Done,
    /// 提早停手
    Stopped,
}

#[derive(Debug, Default)]
struct Progress {
    state: State,
    total: u32,
    /// 有結果的（放進快取、不用問、不採用、失敗）
    done: u32,
    stored: u32,
    failed: u32,
    retried: u32,
    /// 最近每秒送出幾個
    per_sec: f32,
    max_per_sec: u32,
    starts_at: Option<Instant>,
    /// 為什麼停手
    why: Option<&'static str>,
}

/// 進度（狀態 API、狀態頁）
#[derive(Debug, Default)]
pub struct Warm(Mutex<Progress>);

impl Warm {
    fn with(&self, f: impl FnOnce(&mut Progress)) {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub fn set_skipped(&self) {
        self.with(|p| p.state = State::Skipped);
    }

    /// `slowed` = 放慢過的上游（`Manager::slowed_json()`）
    pub fn json(&self, slowed: Value) -> Value {
        let p = self.0.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "state": match p.state {
                State::Off => "off",
                State::Skipped => "skipped",
                State::Waiting => "waiting",
                State::Running => "running",
                State::Done => "done",
                State::Stopped => "stopped",
            },
            "total": p.total, "done": p.done, "stored": p.stored, "failed": p.failed, "retried": p.retried,
            "perSec": if p.state == State::Running { (f64::from(p.per_sec) * 10.0).round() / 10.0 } else { 0.0 },
            "maxPerSec": p.max_per_sec,
            "startsInSec": match (p.state, p.starts_at) {
                (State::Waiting, Some(t)) => t.saturating_duration_since(Instant::now()).as_secs_f64().ceil() as u64,
                _ => 0,
            },
            "why": p.why,
            "slowed": slowed,
        })
    }
}

/// 要預熱的一個名稱；`tried` = 已經失敗過、問的是哪一台
struct Item {
    qtype: u16,
    name: String,
    key: String,
    tried: Option<Arc<Up>>,
}

/// 記下這次啟動，回傳開始預熱前要等多久：5 分鐘內第一次 3 秒、第二次 15 秒、再多 45 秒。
/// `file` 放在記憶體（執行期暫存資料夾）：重開機就重新算，不寫 Flash；寫不進去就當成第一次
pub fn restart_delay(file: &Path, now: u64) -> Duration {
    let mut v: Vec<u64> = std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    v.retain(|t| *t <= now && now - *t < RESTART_WINDOW);
    let before = v.len();
    v.push(now);
    let from = v.len().saturating_sub(8);
    if let Some(d) = file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(file, json!(v[from..]).to_string());
    Duration::from_secs(match before {
        0 => 3,
        1 => 15,
        _ => 45,
    })
}

fn total_limit(names: usize, rate: u32) -> Duration {
    Duration::from_secs(names as u64 * 2 / u64::from(rate.max(1))).clamp(TOTAL, TOTAL_MAX)
}

/// 串接中的速度上限：平常的四分之一，每秒 2～5 個
fn chain_rate(rate: u32) -> u32 {
    (rate / 4).clamp(2, 5).min(rate.max(1))
}

/// 開始預熱（`keys` 是「類型|名稱」，常用的在前）。`rate` = 每秒最多幾個，`delay` = 先等多久。
/// 這一輪交棒（重新載入、結束）之後自己停
pub async fn run(r: Arc<Resolver>, keys: Vec<String>, rate: u32, delay: Duration) {
    let mut queue: VecDeque<Item> = keys
        .into_iter()
        .filter_map(|key| {
            let (t, name) = key.split_once('|')?;
            let (qtype, name) = (t.parse().ok()?, name.to_string());
            Some(Item {
                qtype,
                name,
                key,
                tried: None,
            })
        })
        .collect();
    let rate = rate.clamp(1, RATE_MAX);
    let total = queue.len() as u32;
    if total == 0 {
        return;
    }
    r.warm.with(|p| {
        *p = Progress {
            state: State::Waiting,
            total,
            max_per_sec: rate,
            starts_at: Some(Instant::now() + delay),
            ..Default::default()
        }
    });
    tokio::time::sleep(delay).await;
    let t0 = Instant::now();
    while crate::chain::deciding() && t0.elapsed() < CHAIN_WAIT && !r.serving.retired() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    info!("開機預熱：重新查詢上次最常用的 {total} 個網域");
    r.warm.with(|p| p.state = State::Running);
    let limit = total_limit(queue.len(), rate);
    let t0 = Instant::now();
    let mut last_ok = t0;
    let mut next = t0;
    let mut set: JoinSet<(Item, Arc<Up>, Instant, u32, Warmed, f64)> = JoinSet::new();
    let (mut sent, mut stored, mut failed, mut retried, mut done) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut gone = HashSet::new();
    let mut win = (t0, 0u32);
    let why = loop {
        // 收回來的
        while let Some(x) = set.try_join_next() {
            let Ok((mut item, up, at, cap, res, ms)) = x else {
                // 工作 panic：當成失敗，其他的照常
                (failed, done) = (failed + 1, done + 1);
                continue;
            };
            up.bg_done();
            let bad = match res {
                Warmed::Failed(w) => Some(w),
                _ => None,
            };
            up.bg_result(at, bad, ms, cap);
            if bad.is_none() {
                last_ok = Instant::now();
            }
            match res {
                Warmed::Stored => (stored, done) = (stored + 1, done + 1),
                Warmed::Cached | Warmed::Skipped => done += 1,
                Warmed::Gone => {
                    done += 1;
                    gone.insert(item.key);
                }
                Warmed::Failed(Why::Lost | Why::Slow | Why::Refused) | Warmed::Unfit => {
                    if bad != Some(Why::Refused) && r.upstreams.background().iter().all(|u| u.bg_probing()) {
                        // 每一台都不通：不是這個名稱的問題，放回去等恢復（整體有時間上限）。
                        // 有回答、只是回失敗（SERVFAIL、REFUSED）的不算（3.7.1）：那多半是這個網域自己壞了，
                        // 一直放回去就永遠只問它，預熱做不完、上游也一直被當成很忙
                        queue.push_back(item);
                    } else if item.tried.is_none() {
                        retried += 1;
                        item.tried = Some(up);
                        queue.push_back(item);
                    } else {
                        (failed, done) = (failed + 1, done + 1);
                    }
                }
            }
        }
        let now = Instant::now();
        if now.duration_since(win.0) >= Duration::from_secs(3) {
            let v = win.1 as f32 / now.duration_since(win.0).as_secs_f32();
            r.warm.with(|p| p.per_sec = v);
            win = (now, 0);
        }
        r.warm
            .with(|p| (p.done, p.stored, p.failed, p.retried) = (done, stored, failed, retried));
        if r.serving.retired() {
            break Some("reload");
        }
        if crate::app::pressure() == crate::sysinfo::Pressure::Critical {
            break Some("memory");
        }
        if now.duration_since(t0) >= limit {
            break Some("timeLimit");
        }
        if now.duration_since(last_ok) >= SILENT_MAX {
            break Some("noAnswer");
        }
        if queue.is_empty() && set.is_empty() {
            break None;
        }
        // 有人查過了：不用問
        while queue.front().is_some_and(|i| r.warm_skip(&i.key)) {
            queue.pop_front();
            done += 1;
        }
        let ups = r.upstreams.background();
        let chained = ups.first().is_some_and(|u| u.role == Role::Chain);
        if chained && sent >= CHAIN_NAMES && !queue.is_empty() {
            // 其餘的等有人查再問
            done += queue.len() as u32;
            queue.clear();
        }
        let cap = if chained { chain_rate(rate) } else { rate };
        // 輪到誰：換過的不再問同一台（只有一台時除外），可以送的裡面挑送過最少的；都不行就等最快的那一台
        let mut wait = Duration::from_millis(500);
        let mut pick: Option<(u32, &Arc<Up>)> = None;
        if let Some(item) = queue.front().filter(|_| set.len() < INFLIGHT_MAX) {
            if next > now {
                wait = next - now;
            } else {
                for u in &ups {
                    if ups.len() > 1 && item.tried.as_ref().is_some_and(|t| Arc::ptr_eq(t, u)) {
                        continue;
                    }
                    match u.bg_ready(now) {
                        (Some(d), n) if d.is_zero() => {
                            if pick.is_none_or(|(m, _)| n < m) {
                                pick = Some((n, u));
                            }
                        }
                        (Some(d), _) => wait = wait.min(d),
                        (None, _) => {}
                    }
                }
            }
        }
        let Some((_, up)) = pick else {
            // 有結果回來就提早醒（結果留在下一圈一起收）
            tokio::time::sleep(wait.clamp(Duration::from_millis(5), Duration::from_millis(50))).await;
            continue;
        };
        // 使用者的查詢先走
        let y = Instant::now();
        while r.jobs_running() > 0 && y.elapsed() < YIELD_MAX {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let Some(item) = queue.pop_front() else { continue };
        let now = Instant::now();
        let cap_milli = cap * 1000;
        up.bg_take(now, cap_milli);
        next = now + Duration::from_micros(1_000_000 / u64::from(cap));
        (sent, win.1) = (sent + 1, win.1 + 1);
        let (r, up) = (r.clone(), up.clone());
        set.spawn(async move {
            let (res, ms) = r.warm_query(&item.name, item.qtype, &up).await;
            (item, up, now, cap_milli, res, ms)
        });
    };
    if !gone.is_empty() {
        r.hot_prev.lock().unwrap().retain(|(k, _)| !gone.contains(k));
    }
    r.warm.with(|p| {
        p.state = if why.is_some() { State::Stopped } else { State::Done };
        p.why = why;
    });
    let secs = t0.elapsed().as_secs();
    let text = format!("{done}/{total} 個，放進快取 {stored}、失敗 {failed}、換一台補查 {retried}，花了 {secs} 秒");
    match why {
        None => info!("開機預熱完成：{text}"),
        Some(w) => info!("開機預熱提早停手（{w}）：{text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 連續重啟：等的時間變長；過了 5 分鐘、或時間往回跳就重新算
    #[test]
    fn restarts_wait_for_things_to_settle() {
        let dir = std::env::temp_dir().join(format!("kuroshio-warmstart-{}", std::process::id()));
        let f = dir.join("run").join("starts");
        let secs = |now| restart_delay(&f, now).as_secs();
        assert_eq!([secs(1000), secs(1010), secs(1020), secs(1030)], [3, 15, 45, 45]);
        assert_eq!(secs(1400), 3, "5 分鐘以後重新算");
        assert_eq!(secs(500), 3, "系統時間往回跳");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(restart_delay(Path::new("/proc/nope/starts"), 1).as_secs(), 3, "寫不進去");
    }

    #[test]
    fn limits() {
        assert_eq!(total_limit(2000, 20), TOTAL);
        assert_eq!(total_limit(2000, 2).as_secs(), 2000);
        assert_eq!(total_limit(100_000, 1), TOTAL_MAX);
        assert_eq!([1, 5, 10, 20, 200].map(chain_rate), [1, 2, 2, 5, 5]);
    }
}
