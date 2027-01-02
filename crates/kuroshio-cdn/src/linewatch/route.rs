//! 路線（同一個 /24、/48 的節點）的延遲樣本與「平常」。只有算術，不碰網路

use super::alert::{Alert, K};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;

/// 路線的鍵（[`crate::pools::net_key`]：IPv4 是 /24、IPv6 是 /48）
pub(crate) type NetKey = u128;

/// 慢 50% 而且多 30 毫秒以上（30 天試算）
pub const SLOW_RATIO: f64 = 1.5;
pub const SLOW_ABS_MS: f64 = 30.0;
/// 嚴重：三倍而且多 150 毫秒以上（初值）
pub const SEVERE_RATIO: f64 = 3.0;
pub const SEVERE_ABS_MS: f64 = 150.0;
/// 至少幾個時段才有「平常」
pub const BASE_MIN_SLOTS: usize = 6;
/// 視窗最多留幾輪（30 秒一輪，最長看 5 分鐘）
const WIN: usize = 12;
/// 隔太久沒有樣本：之前的「不慢」不能接著算
const GAP_SECS: u64 = 180;
/// 一個時段最多留幾個樣本
const CUR_MAX: usize = 32;
/// 環裡的記號：這個時段是慢的，不算進平常
const SLOW_BIT: u16 = 0x8000;

/// 毫秒 → 0.1 毫秒（0 = 沒有；最多 3276.7 毫秒）
pub(crate) fn enc(ms: f64) -> u16 {
    if !ms.is_finite() || ms <= 0.0 {
        return 0;
    }
    (ms * 10.0).round().clamp(1.0, 32_767.0) as u16
}

pub(crate) fn dec(v: u16) -> Option<f64> {
    let v = v & !SLOW_BIT;
    (v != 0).then(|| f64::from(v) / 10.0)
}

pub fn is_slow(ms: f64, usual: f64) -> bool {
    ms >= usual * SLOW_RATIO && ms - usual >= SLOW_ABS_MS
}

fn is_severe(ms: f64, usual: f64) -> bool {
    ms >= usual * SEVERE_RATIO && ms - usual >= SEVERE_ABS_MS
}

/// 第 25 百分位
pub(crate) fn p25(v: &mut [u16]) -> Option<u16> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[(v.len() - 1) / 4])
}

pub(crate) fn median16(v: &mut [u16]) -> Option<u16> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

/// 依絕對編號（第幾個時段、第幾小時、第幾天）存的環：沒有寫過的是預設值，跳過的自動清掉
#[derive(Debug, Clone)]
pub(crate) struct Ring<T> {
    v: Box<[T]>,
    at: u32,
}

impl<T: Copy + Default> Ring<T> {
    pub fn new(len: usize) -> Ring<T> {
        Ring {
            v: vec![T::default(); len.max(1)].into_boxed_slice(),
            at: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.v.len()
    }

    /// 走到第 `to` 格；中間沒有寫的是預設值。時鐘往回走：全部清掉
    pub fn advance(&mut self, to: u32) {
        let n = self.v.len() as u32;
        if to == self.at {
            return;
        }
        if to < self.at || to - self.at >= n {
            self.v.fill(T::default());
        } else {
            for i in self.at + 1..=to {
                self.v[(i % n) as usize] = T::default();
            }
        }
        self.at = to;
    }

    /// 往回走到第 `to` 格：之後的清掉，之前還留著的照留
    pub fn rewind(&mut self, to: u32) {
        let n = self.v.len() as u32;
        if to >= self.at {
            return;
        }
        for i in (to + 1..=self.at).take(n as usize) {
            self.v[(i % n) as usize] = T::default();
        }
        self.at = to;
    }

    pub fn set(&mut self, at: u32, x: T) {
        if at > self.at {
            self.advance(at);
        }
        if self.at - at < self.v.len() as u32 {
            let n = self.v.len() as u32;
            self.v[(at % n) as usize] = x;
        }
    }

    pub fn get(&self, at: u32) -> T {
        if at > self.at || self.at - at >= self.v.len() as u32 {
            return T::default();
        }
        self.v[(at % self.v.len() as u32) as usize]
    }

    /// 還留著的第一格與最後一格
    pub fn span(&self) -> (u32, u32) {
        ((self.at + 1).saturating_sub(self.v.len() as u32), self.at)
    }

    pub fn bytes(&self) -> usize {
        std::mem::size_of_val(&*self.v)
    }
}

/// 一輪的樣本。同一條路線同一輪有好幾個節點時取最快的（路線本身沒有比最快的那個慢）
#[derive(Debug, Clone, Copy)]
struct Tick {
    t: u32,
    ms: u16,
    retried: bool,
    slow: bool,
    severe: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Route {
    pub net: NetKey,
    pub provider: &'static str,
    /// 機房代碼（三碼；不知道是 0）
    pub place: [u8; 3],
    /// 節點在台灣
    pub tw: bool,
    /// 最近用的節點、最近用它的網站
    pub node: IpAddr,
    pub site: Option<Arc<str>>,
    slots: Ring<u16>,
    cur: Vec<u16>,
    cur_slow: u8,
    win: VecDeque<Tick>,
    usual: u16,
    last: u16,
    pub last_at: u64,
    /// 從什麼時候開始一直不慢（0 = 剛剛還慢）
    clear_since: u64,
    pub a: Alert,
    /// 停著的節點最早什麼時候可以恢復（秒）；只有輸出 JSON 的那一份才填
    pub held_until: u64,
}

impl Route {
    pub fn new(net: NetKey, node: IpAddr, slots: usize) -> Route {
        Route {
            net,
            provider: crate::providers::OTHER,
            place: [0; 3],
            tw: false,
            node,
            site: None,
            slots: Ring::new(slots),
            cur: Vec::new(),
            cur_slow: 0,
            win: VecDeque::with_capacity(WIN),
            usual: 0,
            last: 0,
            last_at: 0,
            clear_since: 0,
            a: Alert::default(),
            held_until: 0,
        }
    }

    pub fn v6(&self) -> bool {
        self.node.is_ipv6()
    }

    pub fn usual(&self) -> Option<f64> {
        dec(self.usual)
    }

    pub fn last(&self) -> Option<f64> {
        dec(self.last)
    }

    /// 最近一輪連不上
    pub fn is_dead(&self) -> bool {
        self.win.back().is_some_and(|x| x.ms == 0)
    }

    /// 最近一輪是慢的
    pub fn slow_now(&self) -> bool {
        self.win.back().is_some_and(|x| x.slow)
    }

    fn flags(&self, ms: u16, retried: bool) -> (bool, bool) {
        let Some(usual) = self.usual() else { return (false, false) };
        // 兩次都連不上：當成嚴重（真的連不上由 `watch` 處理，這裡只影響「恢復了沒」）
        let Some(ms) = dec(ms) else { return (true, true) };
        (is_slow(ms, usual) || retried, is_severe(ms, usual) || retried)
    }

    /// 一個節點這一輪的延遲（連不上是無限大）。`retried`：第一次沒連上、重試才上
    pub fn push(&mut self, ms: f64, retried: bool, now: u64) {
        let ms = enc(ms);
        let old = self.win.back().copied().filter(|x| u64::from(x.t) == now);
        let (ms, retried) = match old {
            Some(o) => {
                self.win.pop_back();
                let best = match (o.ms, ms) {
                    (0, x) | (x, 0) => x,
                    (a, b) => a.min(b),
                };
                (best, o.retried && retried)
            }
            None => (ms, retried),
        };
        let (slow, severe) = self.flags(ms, retried);
        if self.win.len() >= WIN {
            self.win.pop_front();
        }
        self.win.push_back(Tick {
            t: now as u32,
            ms,
            retried,
            slow,
            severe,
        });
        if old.is_none() {
            if slow {
                self.clear_since = 0;
            } else if self.clear_since == 0 || now.saturating_sub(self.last_at) > GAP_SECS {
                self.clear_since = now;
            }
            self.last_at = now;
        } else if slow {
            self.clear_since = 0;
        } else if self.clear_since == 0 {
            self.clear_since = now;
        }
        if ms != 0 {
            self.last = ms;
            if self.cur.len() < CUR_MAX {
                self.cur.push(ms);
                self.cur_slow = self.cur_slow.saturating_add(u8::from(slow));
            }
        }
    }

    /// 最近 `secs` 秒是不是一直慢：至少兩輪、涵蓋整段時間，三分之二以上慢（`severe`：全部都嚴重）
    pub fn slow_for(&self, secs: u64, tick: u64, now: u64, severe: bool) -> bool {
        let from = now.saturating_sub(secs);
        let w = || self.win.iter().filter(move |x| u64::from(x.t) >= from);
        let n = w().count();
        if n < 2 || w().next().is_none_or(|x| u64::from(x.t) > from + tick) {
            return false;
        }
        if severe {
            w().all(|x| x.severe)
        } else {
            w().filter(|x| x.slow).count() * 3 >= n * 2
        }
    }

    /// 最近 `secs` 秒裡第一個慢的樣本
    pub fn first_slow(&self, secs: u64, now: u64) -> Option<u64> {
        let from = now.saturating_sub(secs);
        self.win.iter().find(|x| u64::from(x.t) >= from && x.slow).map(|x| u64::from(x.t))
    }

    /// 已經連續多久不慢（秒）；最近沒有樣本是 0
    pub fn clear_for(&self, now: u64) -> u64 {
        if self.clear_since == 0 || now.saturating_sub(self.last_at) > GAP_SECS {
            return 0;
        }
        now.saturating_sub(self.clear_since)
    }

    /// 結算一個時段：中位數寫進環，重算平常。異常期間的不算進平常
    pub fn close_slot(&mut self, slot: u32) {
        let slow = self.a.abnormal() || usize::from(self.cur_slow) * 2 > self.cur.len();
        let m = median16(&mut self.cur).unwrap_or(0);
        self.slots.set(slot, if slow && m != 0 { m | SLOW_BIT } else { m });
        self.cur.clear();
        self.cur_slow = 0;
        self.rebase(slot);
    }

    fn rebase(&mut self, slot: u32) {
        let n = self.slots.len() as u32;
        let mut v: Vec<u16> = (slot.saturating_sub(n - 1)..=slot)
            .map(|i| self.slots.get(i))
            .filter(|x| *x != 0 && x & SLOW_BIT == 0)
            .collect();
        self.usual = if v.len() < BASE_MIN_SLOTS { 0 } else { p25(&mut v).unwrap_or(0) };
    }

    /// 慢了很久：把最近 `slots` 個時段當成新的平常（路由長期改變，不是故障），更早的不要了
    pub fn new_normal(&mut self, slot: u32, slots: u32) {
        let n = self.slots.len() as u32;
        for i in slot.saturating_sub(n - 1)..=slot {
            let v = if i + slots > slot { self.slots.get(i) & !SLOW_BIT } else { 0 };
            self.slots.set(i, v);
        }
        self.rebase(slot);
        self.win.clear();
        self.clear_since = 0;
    }

    /// 時鐘往回跳：比現在晚的樣本與時間不算；平常留著
    pub fn clock_back(&mut self, now: u64, slot: u32) {
        self.slots.rewind(slot);
        self.win.clear();
        self.cur.clear();
        self.cur_slow = 0;
        self.clear_since = 0;
        self.last_at = self.last_at.min(now);
        let mut switches = self.a.switches;
        switches.iter_mut().filter(|t| **t > now).for_each(|t| *t = 0);
        self.a = Alert {
            switches,
            ..Default::default()
        };
    }

    pub fn bytes(&self) -> usize {
        std::mem::size_of::<Route>() + self.slots.bytes() + self.cur.capacity() * 2 + self.win.capacity() * std::mem::size_of::<Tick>()
    }

    /// 平常有了、而且最近兩輪內有樣本
    pub fn known(&self, k: &K, now: u64) -> bool {
        self.usual != 0 && now.saturating_sub(self.last_at) <= k.tick * 2 + k.tick / 2
    }

    #[cfg(test)]
    pub fn set_usual(&mut self, ms: f64) {
        self.usual = enc(ms);
    }
}
