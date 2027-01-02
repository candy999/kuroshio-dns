//! 背景量測的線路守門（3.7.3）：網段分類、節點池這類一次要連幾千到幾萬條的工作，不要拖慢家裡正在用的網路。
//!
//! 以前只限制「每秒最多開始幾個」，兩件事看不到：
//! - **路由器的連線追蹤表**：連線結束後還會留一陣子（沒回應的與正常關閉的約 2 分鐘、直接中斷的約 10 秒）。
//!   每秒 200 個、大半沒回應時會累積到兩萬筆以上，超過不少家用路由器的上限（常見 16,384）。
//!   這裡估算自己佔了幾筆（[`MAX_ENTRIES`]），滿了就等。
//! - **線路的延遲**：工作期間每秒連一個平常就很穩的台灣節點（最多 3 個輪流），比開始時慢很多就把速率減半，
//!   穩定之後再慢慢加回來；下載測速前先等線路回穩。沒有節點可以量時只有上面那一條。
//!
//! 只調快慢，要量的東西一樣不少。速率最低留 [`MIN_PCT`]、而且每秒至少 [`MIN_RATE`] 條，線路一直很忙時也做得完。
//! 參考的節點自己壞了（別的都正常）就不看它，不然會一直當成線路慢、整個工作停在最低速（3.8.0）。

use crate::net::Net;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use tracing::info;

/// 估算的連線追蹤表佔用最多幾筆（進行中的也算）
pub const MAX_ENTRIES: u32 = 2_000;
/// 沒回應的連線在路由器裡留多久（Linux 的 `SYN_SENT` 是 120 秒）
const DEAD_SEC: u64 = 120;
/// 量完直接中斷的連線留多久（`CLOSE` 是 10 秒）
const LIVE_SEC: u64 = 10;
/// 速率最低降到幾 %
pub const MIN_PCT: u32 = 10;
/// 每秒至少幾條（3.8.0）：小機器每秒只有 25 條，一成是 2 條，網段分類要 6 小時以上，超過工作時限（4 小時）就被中斷
const MIN_RATE: u32 = 5;
/// 參考的節點連續幾次連不上、而別的地方連得上，就是它自己壞了：不再看它
const GONE_RUN: u8 = 5;
/// 比平常慢這麼多才算變慢（毫秒；平常就慢的線路另外要慢一半以上）
const SLOW_MS: f64 = 15.0;
/// 多久量一次
const SAMPLE_GAP: Duration = Duration::from_secs(1);
/// 「平常」是最近這段時間裡最低的（分兩段輪替）：線路真的變了，最多兩段之後就照新的算
const BASE_SPAN: Duration = Duration::from_secs(300);
/// 下載測速前等線路回穩：一次、整個工作最多等多久
const QUIET_ONCE: Duration = Duration::from_secs(10);
const QUIET_TOTAL: Duration = Duration::from_secs(120);

/// 測完一個節點最多讓出多久
const REST_MAX: Duration = Duration::from_secs(3);

struct Target {
    ip: IpAddr,
    /// 這一段、上一段的最低延遲
    low: [f64; 2],
    /// 連續幾次連不上、從什麼時候開始
    fails: u8,
    since: std::time::Instant,
}

struct St {
    /// 每秒最多幾條新連線（100% 時）
    per_sec: u32,
    pct: u32,
    next: Instant,
    inflight: u32,
    /// 還留在連線追蹤表裡的：（到期時間，筆數）；兩種留的時間不同，分開放才會照順序到期
    dead: VecDeque<(Instant, u32)>,
    live: VecDeque<(Instant, u32)>,
    held: u32,
    /// 最近幾次量到的是不是變慢
    recent: VecDeque<bool>,
    good_run: u32,
    quiet_left: Duration,
    /// 放慢過幾次、最低到幾 %（工作結束時寫日誌）
    slowed: u32,
    lowest: u32,
    /// 下載測速中：線路本來就會滿，這時量到的不算
    muted: bool,
}

impl St {
    fn expire(&mut self, now: Instant) {
        for q in [&mut self.dead, &mut self.live] {
            while q.front().is_some_and(|(t, _)| *t <= now) {
                self.held -= q.pop_front().unwrap().1;
            }
        }
    }

    fn hold(&mut self, n: u32, now: Instant, dead: bool) {
        if n == 0 {
            return;
        }
        let (q, sec) = if dead {
            (&mut self.dead, DEAD_SEC)
        } else {
            (&mut self.live, LIVE_SEC)
        };
        // 同一秒的併成一筆
        let at = now + Duration::from_secs(sec);
        match q.back_mut() {
            Some((t, c)) if at.saturating_duration_since(*t) < Duration::from_secs(1) => *c += n,
            _ => q.push_back((at, n)),
        }
        self.held += n;
    }

    /// 記一次量測：最近 3 次有 2 次變慢就減半，連續 5 次正常就加四分之一
    fn sample(&mut self, slow: bool) {
        self.recent.push_back(slow);
        if self.recent.len() > 3 {
            self.recent.pop_front();
        }
        if slow {
            self.good_run = 0;
            if self.recent.iter().filter(|x| **x).count() >= 2 {
                self.recent.clear();
                if self.pct > MIN_PCT {
                    self.pct = (self.pct / 2).max(MIN_PCT);
                    self.slowed += 1;
                    self.lowest = self.lowest.min(self.pct);
                }
            }
        } else {
            self.good_run += 1;
            if self.good_run >= 5 {
                self.good_run = 0;
                self.pct = (self.pct + self.pct / 4).min(100);
            }
        }
    }
}

/// 各工作最近一次的結果（`/api/status` 的 `cdn.line`，3.8.0）：日誌等級調高的機器看不到那行 INFO。行程層級，重新載入不歸零
static LAST: Mutex<BTreeMap<&'static str, Value>> = Mutex::new(BTreeMap::new());

pub fn status() -> Value {
    json!(*LAST.lock().unwrap())
}

pub struct LineGate {
    net: Arc<dyn Net>,
    st: Mutex<St>,
}

#[cfg(not(test))]
static ACTIVE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
// 測試是好幾個一起跑的：各算各的
#[cfg(test)]
thread_local!(static ACTIVE: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });

/// 有沒有背景量測（節點池、網段分類）正在跑（3.8.0）：那段時間的延遲與速度不能拿來判斷節點好壞
pub fn active() -> bool {
    #[cfg(not(test))]
    return ACTIVE.load(std::sync::atomic::Ordering::Relaxed) != 0;
    #[cfg(test)]
    ACTIVE.with(|a| a.get() != 0)
}

fn note_active(start: bool) {
    #[cfg(not(test))]
    if start {
        ACTIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(test)]
    ACTIVE.with(|a| a.set(if start { a.get() + 1 } else { a.get().saturating_sub(1) }));
}

/// 量延遲的背景工作：放掉就停
pub struct Watching {
    job: &'static str,
    task: Option<tokio::task::JoinHandle<()>>,
    gate: Arc<LineGate>,
}

impl Drop for Watching {
    fn drop(&mut self) {
        note_active(false);
        if let Some(t) = &self.task {
            t.abort();
        }
        let st = self.gate.st.lock().unwrap();
        // `watched`：有沒有節點可以量延遲（沒有就不會放慢）
        LAST.lock().unwrap().insert(
            self.job,
            json!({ "at": crate::util::now_ms(), "watched": self.task.is_some(), "slowed": st.slowed, "lowestPct": st.lowest }),
        );
        if st.slowed > 0 {
            info!(
                "背景量測期間線路延遲升高，放慢了 {} 次（最低到平常的 {}%）；要量的一樣都有量",
                st.slowed, st.lowest
            );
        }
    }
}

impl LineGate {
    pub fn new(net: Arc<dyn Net>) -> Arc<LineGate> {
        Arc::new(LineGate {
            net,
            st: Mutex::new(St {
                per_sec: 200,
                pct: 100,
                next: Instant::now(),
                inflight: 0,
                dead: VecDeque::new(),
                live: VecDeque::new(),
                held: 0,
                recent: VecDeque::new(),
                good_run: 0,
                quiet_left: QUIET_TOTAL,
                slowed: 0,
                lowest: 100,
                muted: false,
            }),
        })
    }

    /// 開始一個工作：每秒最多 `per_sec` 條新連線；`targets` 是（節點，節點池上次量到的延遲），先各量一次，再邊做邊量
    pub async fn watch(self: &Arc<Self>, job: &'static str, per_sec: u32, targets: Vec<(IpAddr, f64)>) -> Watching {
        self.st.lock().unwrap().per_sec = per_sec.max(1);
        let mut ts: Vec<Target> = Vec::new();
        for (ip, usual) in targets {
            // 量 2 次取低的；連不上的不拿來當標準
            let l = self.net.tcp_ping(ip, Duration::from_secs(1), 2).await;
            if l.ok {
                ts.push(Target {
                    ip,
                    // 開始時線路可能正忙：節點池上次量到的也算「平常」，最多用一段時間（別台的種子資料差很多時會自己修正）
                    low: [l.ms, if usual > 0.0 { usual } else { f64::INFINITY }],
                    fails: 0,
                    since: std::time::Instant::now(),
                });
            }
        }
        let me = self.clone();
        let task = (!ts.is_empty()).then(|| tokio::spawn(async move { me.sample_loop(ts).await }));
        note_active(true);
        Watching {
            job,
            task,
            gate: self.clone(),
        }
    }

    async fn sample_loop(&self, mut ts: Vec<Target>) {
        let mut turn = Instant::now();
        let mut i = 0usize;
        loop {
            tokio::time::sleep(SAMPLE_GAP).await;
            if turn.elapsed() >= BASE_SPAN {
                turn = Instant::now();
                ts.iter_mut().for_each(|t| t.low = [f64::INFINITY, t.low[0]]);
            }
            if self.st.lock().unwrap().muted {
                continue;
            }
            i = (i + 1) % ts.len();
            let t = &mut ts[i];
            if t.fails == 0 {
                t.since = std::time::Instant::now();
            }
            let l = self.net.tcp_ping(t.ip, Duration::from_secs(1), 1).await;
            let base = t.low[0].min(t.low[1]);
            if l.ok {
                t.low[0] = t.low[0].min(l.ms);
                t.fails = 0;
            } else {
                t.fails = t.fails.saturating_add(1);
                // 別的參考節點都連得上；只有這一個時看這段時間有沒有別的連線成功過
                let (run, since, v6) = (t.fails, t.since, t.ip.is_ipv6());
                let others_ok = if ts.len() > 1 {
                    ts.iter().enumerate().any(|(k, x)| k != i && x.fails == 0)
                } else {
                    self.net.uplink().ok_since(v6, since)
                };
                if run >= GONE_RUN && others_ok {
                    ts.remove(i);
                    if ts.is_empty() {
                        // 沒有節點可以量：跟一開始就沒有一樣，只照連線追蹤表的上限做
                        self.st.lock().unwrap().pct = 100;
                        return;
                    }
                    continue;
                }
            }
            let slow = !l.ok || (base.is_finite() && l.ms > base + SLOW_MS.max(base * 0.5));
            let mut st = self.st.lock().unwrap();
            if !st.muted {
                st.sample(slow);
            }
        }
    }

    /// 要開 `n` 條連線之前等輪到自己；做完一定要呼叫 [`LineGate::done`]
    pub async fn admit(&self, n: u32) {
        loop {
            let at = {
                let mut st = self.st.lock().unwrap();
                let now = Instant::now();
                st.expire(now);
                // 一個都沒有時一定放行（`n` 比上限大也不會卡死）
                if st.held + st.inflight == 0 || st.held + st.inflight + n <= MAX_ENTRIES {
                    st.inflight += n;
                    let at = st.next.max(now);
                    let rate = u64::from((st.per_sec * st.pct / 100).max(MIN_RATE.min(st.per_sec)).max(1));
                    st.next = at + Duration::from_micros(1_000_000 * u64::from(n) / rate);
                    Some(at)
                } else {
                    None
                }
            };
            match at {
                Some(at) => return tokio::time::sleep_until(at).await,
                None => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
    }

    /// `n` 條連線做完了，其中 `dead` 條沒有回應
    pub fn done(&self, n: u32, dead: u32) {
        let mut st = self.st.lock().unwrap();
        let now = Instant::now();
        st.expire(now);
        st.inflight = st.inflight.saturating_sub(n);
        let dead = dead.min(n);
        st.hold(dead, now, true);
        st.hold(n - dead, now, false);
    }

    /// 下載測速之前：等最近一次量到的延遲正常（一次最多 10 秒、整個工作最多 2 分鐘）。
    /// 拿著回傳的東西測，測速期間量到的延遲不算；放掉之後才繼續看
    pub async fn quiet(self: &Arc<Self>) -> Muted {
        let t0 = Instant::now();
        loop {
            {
                let mut st = self.st.lock().unwrap();
                let busy = st.recent.back().copied().unwrap_or(false);
                if !busy || t0.elapsed() >= QUIET_ONCE.min(st.quiet_left) {
                    st.quiet_left = st.quiet_left.saturating_sub(t0.elapsed());
                    st.muted = true;
                    return Muted {
                        gate: self.clone(),
                        t0: Instant::now(),
                    };
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    #[cfg(test)]
    fn level(&self) -> (u32, u32) {
        let mut st = self.st.lock().unwrap();
        st.expire(Instant::now());
        (st.pct, st.held + st.inflight)
    }
}

/// 下載測速中（見 [`LineGate::quiet`]）
pub struct Muted {
    gate: Arc<LineGate>,
    t0: Instant,
}

impl Muted {
    /// 測完：線路用了多久就讓出兩倍的時間（最多 3 秒），不要一個接一個把線路塞滿好幾秒
    pub async fn rest(self) {
        let used = self.t0.elapsed();
        drop(self);
        tokio::time::sleep((used * 2).min(REST_MAX)).await;
    }
}

impl Drop for Muted {
    fn drop(&mut self) {
        self.gate.st.lock().unwrap().muted = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::MockNet;

    fn gate() -> Arc<LineGate> {
        LineGate::new(MockNet::new())
    }

    #[tokio::test(start_paused = true)]
    async fn dead_probes_never_fill_the_router_table() {
        // 每秒 200 個、全部沒回應：估算的佔用不超過上限，做的數量跟著「2 分鐘放掉多少」走
        let g = gate();
        let t0 = Instant::now();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let g = g.clone();
            set.spawn(async move {
                let mut n = 0;
                while t0.elapsed() < Duration::from_secs(360) {
                    g.admit(1).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    g.done(1, 1);
                    n += 1;
                    assert!(g.level().1 <= MAX_ENTRIES);
                }
                n
            });
        }
        let mut total = 0;
        while let Some(n) = set.join_next().await {
            total += n.unwrap();
        }
        assert!((5_000..=8_200).contains(&total), "每 2 分鐘約 {MAX_ENTRIES} 個：{total}");
    }

    #[tokio::test(start_paused = true)]
    async fn live_probes_keep_the_old_speed() {
        // 有回應的 10 秒就放掉：每秒 190 個不會被擋
        let g = gate();
        g.st.lock().unwrap().per_sec = 190;
        let t0 = Instant::now();
        for _ in 0..5_700 {
            g.admit(1).await;
            g.done(1, 0);
        }
        let s = t0.elapsed().as_secs_f64();
        assert!((29.0..33.0).contains(&s), "{s}");
    }

    #[tokio::test(start_paused = true)]
    async fn slower_when_latency_rises_and_back_when_calm() {
        let g = gate();
        for _ in 0..3 {
            g.st.lock().unwrap().sample(false);
        }
        g.st.lock().unwrap().sample(true);
        assert_eq!(g.level().0, 100, "只有一次變慢不算");
        g.st.lock().unwrap().sample(true);
        assert_eq!(g.level().0, 50);
        for _ in 0..20 {
            g.st.lock().unwrap().sample(true);
        }
        assert_eq!(g.level().0, MIN_PCT, "有下限，做得完");
        for _ in 0..200 {
            g.st.lock().unwrap().sample(false);
        }
        assert_eq!(g.level().0, 100, "會自己恢復");
    }

    /// 開始的時候線路就很忙：看得出比節點池上次量到的慢，會放慢；一直是這個延遲（線路真的變了）就恢復
    #[tokio::test(start_paused = true)]
    async fn busy_line_at_start_is_noticed_and_a_changed_line_is_accepted() {
        let net = MockNet::new();
        *net.ping.lock().unwrap() = Box::new(|_| crate::tests::lat(150.0));
        let g = LineGate::new(net);
        let w = g.watch("test-busy", 200, vec![("192.0.2.1".parse().unwrap(), 5.0)]).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(g.level().0, MIN_PCT);
        tokio::time::sleep(BASE_SPAN * 2).await;
        assert_eq!(g.level().0, 100);
        drop(w);
        let s = &status()["test-busy"];
        assert_eq!(
            (s["watched"].as_bool(), s["lowestPct"].as_u64()),
            (Some(true), Some(u64::from(MIN_PCT)))
        );
        assert!(s["slowed"].as_u64() >= Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn speed_test_waits_for_calm_but_not_forever() {
        let g = gate();
        let t0 = Instant::now();
        drop(g.quiet().await);
        assert!(t0.elapsed() < Duration::from_millis(10), "線路正常：不等");
        g.st.lock().unwrap().recent.push_back(true);
        for _ in 0..30 {
            drop(g.quiet().await);
        }
        let s = t0.elapsed().as_secs();
        assert!((118..=125).contains(&s), "一次 10 秒、總共 2 分鐘：{s}");
    }

    /// 3.8.0：參考的節點自己壞了、別的都正常，不能一直當成線路慢；全部都連不上才是線路的問題
    #[tokio::test(start_paused = true)]
    async fn a_dead_reference_node_does_not_keep_the_job_slow() {
        for (ips, alive) in [(2u8, true), (1, true), (2, false)] {
            let net = MockNet::new();
            net.on_ping(|_| crate::tests::lat(5.0));
            let g = LineGate::new(net.clone());
            let targets = (1..=ips).map(|n| (IpAddr::from([192, 0, 2, n]), 5.0)).collect();
            let _w = g.watch("test-dead", 200, targets).await;
            let dead = kuroshio_net::iprank::Latency {
                ok: false,
                ms: f64::INFINITY,
            };
            net.on_ping(move |ip| match alive && ip != IpAddr::from([192, 0, 2, 1]) {
                true => crate::tests::lat(5.0),
                false => dead,
            });
            // 掃描還在做，別的連線都成功
            for _ in 0..240 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if alive {
                    net.uplink.note_ok("1.1.1.1".parse().unwrap());
                    std::thread::sleep(Duration::from_millis(1)); // 線路的紀錄用真的時間
                }
            }
            assert_eq!(g.level().0, if alive { 100 } else { MIN_PCT }, "{ips} 個參考節點、線路正常 {alive}");
        }
    }

    /// 3.8.0：小機器（每秒 25 條）線路一直忙也有 5 條，不會慢到超過工作時限
    #[tokio::test(start_paused = true)]
    async fn small_machine_keeps_a_useful_rate_on_a_busy_line() {
        let g = gate();
        {
            let mut st = g.st.lock().unwrap();
            st.per_sec = 25;
            st.pct = MIN_PCT;
        }
        let t0 = Instant::now();
        for _ in 0..500 {
            g.admit(1).await;
            g.done(1, 0);
        }
        let s = t0.elapsed().as_secs_f64();
        assert!((95.0..106.0).contains(&s), "{s}");
    }
}
