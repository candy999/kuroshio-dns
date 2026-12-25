//! 每台上游各自的背景節流（3.7.0）：開機預熱照上游的狀況加快、放慢；預取與背景補問看同一個「這台很忙」的記號。
//! 純邏輯，時間由呼叫端給（測試不用真的等）。只在背景工作裡用，查詢路徑不碰。
//!
//! - 從每秒 [`START_MILLI`] 開始，每秒加快一次（每次加一半），最高是呼叫端給的上限；上次出事的速度的 3/4 以上改成慢慢加。
//! - 逾時、拒絕（REFUSED／SERVFAIL）變多，或延遲突然變長：速度減半、休息 3 秒。是限速還是線路不穩分不出來，
//!   但兩種都該放慢，所以不影響。
//! - 休息完還是失敗：每次只放 1 筆試探，休息時間加倍（最長 60 秒）；成功一筆就恢復。上游全部不通時，每一台幾秒內就停手。
//! - 速度減半之前送出去的查詢，結果不再算一次（同一波丟包只減半一次）。

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// 一開始每秒幾筆（千分之一筆為單位）
pub const START_MILLI: u32 = 2_000;
/// 最慢每秒幾筆（千分之一筆為單位）
pub const MIN_MILLI: u32 = 500;
/// 第一次放慢時休息多久；之後沒有成功過就每次加倍，最長 [`REST_MAX`]
pub const REST: Duration = Duration::from_secs(3);
pub const REST_MAX: Duration = Duration::from_secs(60);
/// 有一筆失敗之後，這段時間不加快
const HOLD: Duration = Duration::from_secs(2);
/// 多久加快一次
const GROW_EVERY: Duration = Duration::from_secs(1);
/// 一台上游同時最多幾筆還沒回來
const INFLIGHT_MAX: u32 = 32;

/// 為什麼放慢
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// 沒有回應（丟包、逾時、連不上）
    Lost,
    /// 回 REFUSED、SERVFAIL
    Refused,
    /// 延遲突然變長
    Slow,
}

impl Why {
    pub fn code(self) -> &'static str {
        match self {
            Why::Lost => "timeout",
            Why::Refused => "refused",
            Why::Slow => "slow",
        }
    }
}

#[derive(Debug)]
pub struct Pace {
    /// 目前的速度（千分之一筆／秒）
    rate: u32,
    /// 上次出事的速度的 3/4：超過之後慢慢加
    soft: u32,
    /// 下一筆最早什麼時候送
    next: Option<Instant>,
    rest_until: Option<Instant>,
    last_cut: Option<Instant>,
    last_bad: Option<Instant>,
    last_grow: Option<Instant>,
    /// 上次加快之後送了幾筆：沒有真的用到這個速度就不加快
    taken: u32,
    inflight: u32,
    /// 最近 16 筆（1 = 失敗），最新的在最低位
    hist: u16,
    /// 最近一次成功之後放慢了幾次；大於 0 時一次只放 1 筆試探
    dry: u8,
    /// 平常的延遲（毫秒）與連續幾筆比平常慢很多
    base_ms: Option<f32>,
    slow_run: u8,
    /// 送出、放慢的累計，與最近一次放慢的原因
    pub sent: u32,
    pub cuts: u32,
    pub why: Option<Why>,
}

impl Default for Pace {
    fn default() -> Pace {
        Pace {
            rate: START_MILLI,
            soft: u32::MAX,
            next: None,
            rest_until: None,
            last_cut: None,
            last_bad: None,
            last_grow: None,
            taken: 0,
            inflight: 0,
            hist: 0,
            dry: 0,
            base_ms: None,
            slow_run: 0,
            sent: 0,
            cuts: 0,
            why: None,
        }
    }
}

impl Pace {
    /// 還要多久可以送下一筆（0 = 現在）；None = 要等前面的回來
    pub fn ready_in(&self, now: Instant) -> Option<Duration> {
        let rest = self.rest_left(now);
        if !rest.is_zero() {
            return Some(rest);
        }
        if self.inflight >= if self.dry > 0 { 1 } else { INFLIGHT_MAX } {
            return None;
        }
        Some(self.next.map_or(Duration::ZERO, |t| t.saturating_duration_since(now)))
    }

    /// 送出一筆；`cap` = 速度上限（千分之一筆／秒）
    pub fn take(&mut self, now: Instant, cap: u32) {
        self.rate = self.rate.min(cap.max(1));
        // 之前沒用到的額度不累積：不會一次送出一串
        let from = self.next.map_or(now, |t| t.max(now));
        self.next = Some(from + Duration::from_micros(1_000_000_000 / u64::from(self.rate.max(1))));
        self.inflight += 1;
        self.taken = self.taken.saturating_add(1);
        self.sent = self.sent.saturating_add(1);
        self.last_grow.get_or_insert(now);
    }

    /// [`Pace::take`] 送出的那一筆回來了（或放棄了）
    pub fn done(&mut self) {
        self.inflight = self.inflight.saturating_sub(1);
    }

    /// 一筆的結果：`sent` = 什麼時候送的、`bad` = 失敗的原因（None = 有回答）、`ms` = 花了多久。
    /// 這次要放慢時回傳休息多久
    pub fn result(&mut self, sent: Instant, now: Instant, bad: Option<Why>, ms: f64, cap: u32) -> Option<Duration> {
        if bad.is_none() {
            self.dry = 0;
        }
        if self.last_cut.is_some_and(|t| sent < t) {
            return None;
        }
        let mut why = bad;
        self.hist = self.hist << 1 | u16::from(bad.is_some());
        if bad.is_some() {
            self.last_bad = Some(now);
            self.slow_run = 0;
        } else {
            let ms = ms as f32;
            let base = *self.base_ms.get_or_insert(ms);
            let slow = ms > base * 4.0 + 150.0;
            self.slow_run = if slow { self.slow_run + 1 } else { 0 };
            // 突然變慢的那幾筆慢慢算進「平常」：馬上算進去就看不出來變慢；一直都慢的話過一陣子就當成平常
            self.base_ms = Some(base + (ms - base) / if slow { 32.0 } else { 8.0 });
            if self.slow_run >= 4 {
                why = Some(Why::Slow);
            }
        }
        let lossy = bad.is_some() && (self.dry > 0 || (self.hist & 0xf).count_ones() >= 2 || self.hist.count_ones() >= 3);
        if lossy || self.slow_run >= 4 {
            return Some(self.cut(now, why));
        }
        self.grow(now, cap);
        None
    }

    fn cut(&mut self, now: Instant, why: Option<Why>) -> Duration {
        let rest = REST.saturating_mul(1 << self.dry.min(5)).min(REST_MAX);
        self.soft = (self.rate / 4 * 3).max(MIN_MILLI);
        self.rate = (self.rate / 2).max(MIN_MILLI);
        self.rest_until = Some(now + rest);
        self.next = None;
        self.last_cut = Some(now);
        self.last_grow = Some(now + rest);
        self.taken = 0;
        self.hist = 0;
        self.slow_run = 0;
        self.dry = self.dry.saturating_add(1);
        self.cuts = self.cuts.saturating_add(1);
        self.why = why;
        rest
    }

    fn grow(&mut self, now: Instant, cap: u32) {
        let Some(at) = self.last_grow else { return };
        let past = now.saturating_duration_since(at);
        if past < GROW_EVERY || self.last_bad.is_some_and(|t| now.saturating_duration_since(t) < HOLD) {
            return;
        }
        // 這段時間照目前的速度該送幾筆；實際送的不到一半（上游多、分散開）就先不加快
        let due = u64::from(self.rate) * past.as_millis() as u64 / 1_000_000;
        if u64::from(self.taken) * 2 >= due {
            let step = if self.rate < self.soft {
                (self.rate / 2).min(self.soft - self.rate)
            } else {
                self.rate / 32
            };
            self.rate = self.rate.saturating_add(step.max(100)).min(cap.max(1));
        }
        self.taken = 0;
        self.last_grow = Some(now);
    }

    /// 還要休息多久
    pub fn rest_left(&self, now: Instant) -> Duration {
        self.rest_until.map_or(Duration::ZERO, |t| t.saturating_duration_since(now))
    }

    /// 放慢之後還沒有成功過（只放試探）
    pub fn probing(&self) -> bool {
        self.dry > 0
    }

    /// 目前每秒幾筆
    pub fn per_sec(&self) -> f64 {
        f64::from(self.rate) / 1000.0
    }
}

/// 單調時間（0.1 秒為單位，從 1 開始；0 留給「沒有」）。32 位元 MIPS 沒有 64 位元原子操作
fn mono_ds(now: Instant) -> u32 {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(Instant::now);
    (now.saturating_duration_since(base).as_millis() / 100).min(u32::MAX as u128 - 1) as u32 + 1
}

/// 所有上游裡最晚的「忙到什麼時候」：平常是 0，背景工作先看這個就知道不用逐台檢查
static ANY_BUSY: AtomicU32 = AtomicU32::new(0);

/// 「這台很忙」的記號：到什麼時候為止，背景工作先避開它
#[derive(Debug, Default)]
pub struct Busy(AtomicU32);

impl Busy {
    pub fn set(&self, now: Instant, rest: Duration) {
        let t = mono_ds(now + rest);
        self.0.store(t, Ordering::Relaxed);
        ANY_BUSY.fetch_max(t, Ordering::Relaxed);
    }

    /// 有成功的回答：不忙了
    pub fn clear(&self) {
        if self.0.load(Ordering::Relaxed) != 0 {
            self.0.store(0, Ordering::Relaxed);
        }
    }

    pub fn is(&self, now: Instant) -> bool {
        let t = self.0.load(Ordering::Relaxed);
        t != 0 && t > mono_ds(now)
    }
}

/// 有沒有任何一台可能還在忙
pub fn any_busy(now: Instant) -> bool {
    let t = ANY_BUSY.load(Ordering::Relaxed);
    t != 0 && t > mono_ds(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: u32 = 20_000;

    /// 模擬一台上游（虛擬時間，不用真的等）：每秒最多 `limit` 筆（權杖桶，存量一秒），超過就丟掉（1.5 秒後才知道）
    /// 或馬上回拒絕。回傳（花幾秒，送出，被限速，每秒送出的最大值）
    fn simulate(limit: Option<f64>, refuse: bool, n: u32) -> (f64, u32, u32, u32) {
        let t0 = Instant::now();
        let ms = |t: Instant| t.duration_since(t0).as_millis() as u64;
        let mut p = Pace::default();
        let mut now = t0;
        let mut wait: Vec<(Instant, Instant, bool)> = Vec::new();
        let (mut tokens, mut last) = (limit.unwrap_or(0.0), t0);
        let (mut sent, mut over) = (0, 0);
        let mut per = std::collections::HashMap::<u64, u32>::new();
        while sent < n || !wait.is_empty() {
            let back: Vec<_> = wait.iter().copied().filter(|x| x.0 <= now).collect();
            wait.retain(|x| x.0 > now);
            for (_, at, bad) in back {
                p.done();
                let why = if refuse { Why::Refused } else { Why::Lost };
                p.result(at, now, bad.then_some(why), 20.0, CAP);
            }
            if sent < n && p.ready_in(now) == Some(Duration::ZERO) {
                p.take(now, CAP);
                sent += 1;
                *per.entry(ms(now) / 1000).or_default() += 1;
                let mut bad = false;
                if let Some(l) = limit {
                    tokens = (tokens + now.duration_since(last).as_secs_f64() * l).min(l);
                    last = now;
                    bad = tokens < 1.0;
                    if bad {
                        over += 1;
                    } else {
                        tokens -= 1.0;
                    }
                }
                let after = if bad && !refuse { 1500 } else { 20 };
                wait.push((now + Duration::from_millis(after), now, bad));
            }
            now += Duration::from_millis(5);
            assert!(ms(now) < 3_600_000, "一小時內要結束");
        }
        (ms(now) as f64 / 1000.0, sent, over, per.values().copied().max().unwrap_or(0))
    }

    /// 沒有限速：從每秒 2 筆開始，幾秒內加快到上限、不超過上限
    #[test]
    fn grows_to_the_cap() {
        let (secs, sent, _, peak) = simulate(None, false, 400);
        assert_eq!(sent, 400);
        assert!(
            (20.0..32.0).contains(&secs),
            "400 筆、每秒 20 筆要 20 秒，加上一開始慢慢加快：{secs}"
        );
        assert!(peak <= 21, "不超過上限：{peak}");
    }

    /// 上游限速：丟包、回拒絕都會放慢，被限速的只占一小部分（固定每秒 20 筆時是 60～75%）
    #[test]
    fn slows_down_when_limited() {
        for (limit, refuse) in [(5.0, false), (5.0, true), (8.0, false), (8.0, true)] {
            let (secs, sent, over, _) = simulate(Some(limit), refuse, 400);
            println!("limit {limit} refuse {refuse}: {secs} 秒 {over}/{sent}");
            assert!(over * 100 / sent <= 15, "每秒 {limit} 筆、拒絕 {refuse}：{over}/{sent} 被限速");
            assert!(secs < 400.0 / limit * 2.5, "也不會慢到不合理：{secs} 秒");
        }
    }

    /// 完全不通：幾秒內停手，之後只有試探，間隔越來越長；通了就恢復
    #[test]
    fn dead_upstream_is_probed_less_and_less() {
        let t0 = Instant::now();
        let mut p = Pace::default();
        let mut wait: Vec<(Instant, Instant)> = Vec::new();
        let mut at = Vec::new();
        let mut now = t0;
        while now < t0 + Duration::from_secs(300) {
            let back: Vec<_> = wait.iter().copied().filter(|x| x.0 <= now).collect();
            wait.retain(|x| x.0 > now);
            for (_, s) in back {
                p.done();
                p.result(s, now, Some(Why::Lost), 1500.0, CAP);
            }
            if p.ready_in(now) == Some(Duration::ZERO) {
                p.take(now, CAP);
                at.push(now.duration_since(t0).as_secs());
                wait.push((now + Duration::from_millis(1500), now));
            }
            now += Duration::from_millis(10);
        }
        assert!(at.iter().filter(|s| **s < 10).count() <= 8, "前 10 秒：{at:?}");
        assert!(at.iter().filter(|s| **s >= 60).count() <= 6, "一分鐘之後大約每分鐘一筆：{at:?}");
        assert!(p.probing());
        let now = now + Duration::from_secs(60);
        assert_eq!(p.ready_in(now), Some(Duration::ZERO));
        p.take(now, CAP);
        assert_eq!(p.ready_in(now), None, "試探一次只放一筆");
        p.done();
        p.result(now, now, None, 20.0, CAP);
        assert!(!p.probing(), "成功一筆就恢復");
    }

    /// 偶爾掉一兩筆（一般線路）不減速；同一波丟包只減半一次；延遲突然變長也放慢
    #[test]
    fn single_loss_is_tolerated_and_one_burst_cuts_once() {
        let t = Instant::now();
        let mut p = Pace::default();
        let s = |n: u64| t + Duration::from_millis(n * 100);
        for i in 0..60 {
            let bad = (i % 20 == 7).then_some(Why::Lost);
            assert_eq!(p.result(s(i), s(i), bad, 20.0, CAP), None, "第 {i} 筆");
        }
        assert_eq!(p.result(s(61), s(61), Some(Why::Lost), 20.0, CAP), None);
        assert_eq!(p.result(s(61), s(61), Some(Why::Lost), 20.0, CAP), Some(REST));
        for _ in 0..10 {
            assert_eq!(p.result(s(60), s(62), Some(Why::Lost), 20.0, CAP), None, "減半之前送的不再算");
        }
        assert_eq!(p.cuts, 1);
        let mut p = Pace::default();
        for i in 0..10 {
            p.result(s(i), s(i), None, 20.0, CAP);
        }
        let cut = (10..20).find(|i| p.result(s(*i), s(*i), None, 900.0, CAP).is_some());
        assert_eq!((cut, p.why), (Some(13), Some(Why::Slow)));
    }

    #[test]
    fn busy_mark_expires() {
        let t = Instant::now();
        let b = Busy::default();
        assert!(!b.is(t));
        b.set(t, Duration::from_secs(3));
        assert!(b.is(t) && any_busy(t));
        assert!(!b.is(t + Duration::from_secs(4)), "到期自己恢復");
        b.clear();
        assert!(!b.is(t));
    }
}
