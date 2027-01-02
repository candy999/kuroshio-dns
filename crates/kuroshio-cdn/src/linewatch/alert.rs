//! 預警的狀態機（純函式）、名額與測速的判斷。不碰網路，輸入都由呼叫端給
//!
//! ```text
//! Ok ─持續變慢─▶ Suspect ─確認、有更好的─▶ Held（換走）
//!  ▲               │ └─確認、沒有更好的──▶ Degraded（留著，只縮短有效時間）
//!  │               └─確認不成立／整條線都慢─▶ Ok（5 分鐘內不再懷疑）
//!  └──────── 恢復、或慢了 3 小時當成新的平常 ◀── Held／Degraded
//! ```

use super::{route::NetKey, RouteState};
use crate::config::{LineWatchCfg, SpeedMode};
use kuroshio_net::probe::SpeedSample;
use serde_json::{json, Value};
use std::net::IpAddr;

/// 節點停用的原因（`watch` 的 `why`）
pub(crate) const WHY_SLOW: u8 = 1;
pub(crate) const WHY_SPEED: u8 = 2;

/// 不慢要持續多久才算恢復
pub const CLEAR_SECS: u64 = 300;
/// 一直慢多久就當成新的平常
pub const NEW_NORMAL_SECS: u64 = 10_800;
/// 懷疑期間的有效時間（秒）；不低於 `cdn.trialTtl`
pub const ALERT_TTL: u32 = 20;
/// 一次事件最多縮短多久、外部提示最多縮短多久、一天合計多久
pub const TTL_EPISODE_MAX_SECS: u64 = 1_800;
pub const TTL_GLOBAL_MAX_SECS: u64 = 1_200;
pub const TTL_GLOBAL_DAY_SECS: u32 = 10_800;
/// 同一條路線 24 小時內最多因為變慢換走幾次
pub const SWITCH_ROUTE_DAY: usize = 4;
/// 每一輪最多做幾個換走的決定、最多幾條路線新進入懷疑
pub const SWITCH_PER_TICK: usize = 1;
pub const SUSPECT_PER_TICK: usize = 4;
/// 六成以上（至少 3 條）同時慢：線路整體變慢
pub const ALL_SLOW_FRAC: f64 = 0.6;
pub const ALL_SLOW_MIN: usize = 3;
/// 確認不成立之後多久內不再懷疑（不然每一輪都會再確認一次）
pub const MUTE_SECS: u64 = 300;
/// 停著的節點確認過正常之後，這個結果用多久
const HELD_OK_SECS: u64 = 150;

/// 測速：一次收多少、收內容最多幾毫秒
pub const SPEED_BYTES: u64 = 524_288;
pub const SPEED_MAX_MS: u64 = 2_000;
/// 慢到不能用（MB/s）；候選要快幾倍、至少多快
pub const SPEED_POOR_MBPS: f64 = 0.25;
pub const SPEED_BETTER_X: f64 = 3.0;
pub const SPEED_BETTER_MIN: f64 = 0.5;
/// 候選沒辦法測速時：這麼少才算收不到資料
pub const SPEED_DEAD_BYTES: u64 = 65_536;
/// 比自己平常慢（初值，`linewatch.speed = "switch"` 才換）
pub const SPEED_SLOW_RATIO: f64 = 0.3;
pub const SPEED_SLOW_MBPS: f64 = 1.0;
/// 第一次不能用之後多久再測一次
pub const SPEED_RETEST_SECS: u64 = 60;
pub const SPEED_BAD_EVERY_SECS: u64 = 300;
/// 因為下載慢停著的：再測一次的間隔每次加倍，最多幾次（5、10、20、40 分鐘）。每測一次 512 KB，一直測同一個是浪費
const SPEED_HELD_DOUBLE: u16 = 3;

/// 完整檢查：平常多久一次（一般、小機器）；時段只確認連線。這些都是初值，要用實機資料修正
pub const FULL_SECS: [u64; 2] = [900, 1_800];
/// 這麼久沒有人查的網站：完整檢查再拉長到一小時一次
pub const FULL_IDLE_AFTER: u64 = 1_800;
pub const FULL_IDLE_SECS: u64 = 3_600;
/// 完整檢查的接收緩衝區：大約是對方第一次送出來的量（10 個封包），不影響開始回應的時間，關掉前多收的最少
pub const RCVBUF: u32 = 16 * 1024;
/// 剛開始追蹤、剛換節點、上一次不正常：每個時段都完整檢查，直到連續正常幾次
pub const FULL_NEED: u8 = 3;
/// 一直不正常（例如原本的節點本來就打不開）：這麼多個時段之後回到平常的間隔，不一直重複做
pub const FULL_BAD_MAX: u8 = 12;
/// 例行測速多久一次（一般、小機器）；尖峰時段裡至少一次，離上一次至少多久
pub const SPEED_EVERY: [u64; 2] = [14_400, 28_800];
pub const SPEED_PEAK_GAP: u64 = 3_600;
/// 今天用到上限的幾成就停例行的測速與外部資料（剩下的留給異常時的檢查）
pub const SAVE_FRAC: [u32; 2] = [4, 5];

/// 今天的流量用到哪裡了（`linewatch.dailyMB`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Save {
    No,
    /// 八成：停例行的測速與外部資料，例行的完整檢查拉長到一小時一次
    Slow,
    /// 用完：只確認連線
    Limit,
}

impl Save {
    pub fn name(self) -> &'static str {
        match self {
            Save::No => "none",
            Save::Slow => "slow",
            Save::Limit => "limit",
        }
    }
}

/// 一般與小機器不同的常數
#[derive(Debug, Clone, Copy)]
pub(crate) struct K {
    /// 一輪幾秒（跟主程式呼叫 `watch_tick` 的間隔一樣）
    pub tick: u64,
    pub suspect: u64,
    pub confirm: u64,
    pub severe_suspect: u64,
    pub severe_confirm: u64,
    /// 異常期間多久完整檢查一次、一次事件最多幾次
    pub fast: u64,
    pub fast_max: u16,
    pub recheck: [u16; 3],
    pub switch_day: u16,
    pub ext_day: u16,
    pub speed_every: u64,
    pub slot: u64,
    pub full: u64,
}

impl K {
    /// `watch_lite` 是 `cdn.lite`（決定一輪幾秒），跟 `linewatch.lite` 可以不一樣
    pub fn new(c: &LineWatchCfg, watch_lite: bool) -> K {
        let tick = crate::watch::TICK * if watch_lite { 2 } else { 1 };
        let slow_tick = watch_lite || c.lite;
        K {
            tick,
            suspect: 120,
            confirm: 240,
            severe_suspect: if slow_tick { 120 } else { 60 },
            severe_confirm: if slow_tick { 180 } else { 120 },
            fast: if slow_tick { 120 } else { 60 },
            fast_max: if c.lite { 10 } else { 30 },
            recheck: if c.lite { [3, 6, 24] } else { [8, 24, 96] },
            switch_day: if c.lite { 12 } else { 24 },
            ext_day: if c.lite { 3 } else { 6 },
            speed_every: SPEED_EVERY[usize::from(c.lite)],
            slot: u64::from(c.slot_secs),
            full: FULL_SECS[usize::from(c.lite)],
        }
    }
}

/// 一次確認的結論
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Confirm {
    pub at: u64,
    /// 目前的節點真的不好
    pub cur_bad: bool,
    /// 對照節點也慢：家裡或整條線路
    pub control_slow: bool,
    /// 有明顯比較好的可以換
    pub better: bool,
    pub why: u8,
    pub alt: Option<IpAddr>,
}

/// 一條路線的預警狀態
#[derive(Debug, Clone, Default)]
pub(crate) struct Alert {
    pub state: RouteState,
    pub why: u8,
    pub severe: bool,
    pub since: u64,
    pub ttl_until: u64,
    pub mute_until: u64,
    pub confirm: Option<Confirm>,
    /// 等著做確認、上次排確認的時間、這次事件做了幾次
    pub want: bool,
    pub asked: u64,
    pub rounds: u16,
    /// 測速第一次不能用的時間（0 = 沒有）
    pub speed_bad: u64,
    /// 停著的節點：等著檢查、上次排檢查、上次檢查正常
    pub want_held: bool,
    pub held_asked: u64,
    pub held_ok: u64,
    pub held_tries: u16,
    /// 換過去的那條路線（一起縮短，才能很快換回來）
    pub alt: Option<NetKey>,
    pub switches: [u64; SWITCH_ROUTE_DAY],
    /// 時好時壞（24 小時內換走 [`SWITCH_ROUTE_DAY`] 次）：固定用換過去的節點，次數降下來之前不放回來
    pub flapping: bool,
}

impl Alert {
    pub fn abnormal(&self) -> bool {
        self.state != RouteState::Ok
    }

    /// 最近 24 小時換走幾次
    pub fn switches_24h(&self, now: u64) -> usize {
        self.switches
            .iter()
            .filter(|t| **t != 0 && now.saturating_sub(**t) < 86_400)
            .count()
    }

    fn back_to_ok(&mut self) {
        let (switches, mute) = (self.switches, self.mute_until);
        *self = Alert {
            switches,
            mute_until: mute,
            ..Default::default()
        };
    }

    fn ask(&mut self, now: u64) {
        self.want = true;
        self.asked = now;
        self.rounds = self.rounds.saturating_add(1);
    }
}

/// 換走的名額
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Can {
    Yes,
    /// 這一輪已經換過別條：下一輪再看
    Later,
    /// 這條路線今天換太多次
    RouteMax,
    /// 今天的總數用完了
    DayMax,
}

/// 一輪的輸入
#[derive(Debug, Clone, Copy)]
pub(crate) struct In {
    pub alert: bool,
    /// 持續變慢、持續嚴重、第一個慢的樣本
    pub slow: bool,
    pub severe: bool,
    pub first_slow: Option<u64>,
    /// 已經連續多久不慢（秒）
    pub clear_for: u64,
    /// 有節點正在用（沒有停著）
    pub used: bool,
    /// 有節點因為變慢停著
    pub held: bool,
    /// 換過去的那條路線也停著了
    pub alt_dead: bool,
    pub can: Can,
    /// 這一輪還可以有新的路線進入懷疑
    pub room: bool,
}

/// 要做的事（確認、檢查停著的節點記在 [`Alert::want`]、[`Alert::want_held`]）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    Log(&'static str),
    Hold(u8),
    /// 當成新的平常、放掉因為變慢停著的節點
    NewNormal,
}

/// 一條路線走一步
pub(crate) fn step(a: &mut Alert, i: &In, k: &K, now: u64) -> Vec<Act> {
    let mut out = Vec::new();
    let latency = i.slow || i.severe;
    match a.state {
        RouteState::Ok => {
            if !i.alert || !i.used || !i.room || now < a.mute_until || !(latency || a.speed_bad != 0) {
                return out;
            }
            a.state = RouteState::Suspect;
            a.severe = i.severe;
            a.why = if latency { WHY_SLOW } else { WHY_SPEED };
            a.since = if latency { i.first_slow.unwrap_or(now) } else { a.speed_bad };
            a.ttl_until = now + TTL_EPISODE_MAX_SECS;
            a.confirm = None;
            a.rounds = 0;
            if latency {
                a.ask(now);
            }
            out.push(Act::Log("suspect"));
        }
        RouteState::Suspect => {
            if !i.alert || !i.used || !(latency || a.speed_bad != 0) {
                a.back_to_ok();
                out.push(Act::Log("cleared"));
                return out;
            }
            a.severe |= i.severe;
            let need = match (latency, a.severe) {
                (false, _) => SPEED_RETEST_SECS,
                (true, true) => k.severe_confirm,
                (true, false) => k.confirm,
            };
            let every = if a.rounds < k.fast_max { k.fast } else { k.slot };
            let may_ask = now >= a.asked + every && (latency || now >= a.speed_bad + SPEED_RETEST_SECS);
            let c = a.confirm.filter(|c| now.saturating_sub(c.at) <= k.fast + k.tick);
            // 測速那一種：要等第二次測速的結果才算
            let c = c.filter(|c| latency || c.at >= a.speed_bad + SPEED_RETEST_SECS);
            let Some(c) = c.filter(|_| now.saturating_sub(a.since) >= need) else {
                if may_ask {
                    a.ask(now);
                }
                return out;
            };
            if c.control_slow || !c.cur_bad {
                a.back_to_ok();
                a.mute_until = now + MUTE_SECS;
                out.push(Act::Log(if c.control_slow { "line-busy" } else { "not-confirmed" }));
                return out;
            }
            if c.better && i.can == Can::Yes {
                hold(a, &c, now, &mut out);
            } else if !(c.better && i.can == Can::Later) {
                a.state = RouteState::Degraded;
                a.why = c.why;
                a.rounds = 0;
                out.push(Act::Log("degraded"));
            }
        }
        RouteState::Degraded => {
            if !i.alert || (i.clear_for >= CLEAR_SECS && a.speed_bad == 0) {
                a.back_to_ok();
                out.push(Act::Log("recovered"));
                return out;
            }
            if now.saturating_sub(a.since) >= NEW_NORMAL_SECS {
                a.back_to_ok();
                out.extend([Act::NewNormal, Act::Log("new-normal")]);
                return out;
            }
            let c = a.confirm.filter(|c| now.saturating_sub(c.at) <= k.fast + k.tick);
            if let Some(c) = c.filter(|c| c.cur_bad && c.better && !c.control_slow && i.used) {
                if i.can == Can::Yes {
                    hold(a, &c, now, &mut out);
                    return out;
                }
            }
            let every = if a.rounds < k.fast_max && a.why != WHY_SPEED {
                k.fast
            } else {
                k.slot
            };
            if i.used && now >= a.asked + every {
                a.ask(now);
            }
        }
        RouteState::Held => {
            if !i.held {
                a.back_to_ok();
                out.push(Act::Log("recovered"));
                return out;
            }
            // 時好時壞：固定用換過去的。換過去的也壞了就不再固定，照一般的條件放回來；結束固定時重新計時
            let fixed = a.switches_24h(now) >= SWITCH_ROUTE_DAY && !i.alt_dead;
            if a.flapping && !fixed {
                a.since = now;
            }
            a.flapping = fixed;
            if !fixed && now.saturating_sub(a.since) >= NEW_NORMAL_SECS {
                a.back_to_ok();
                out.extend([Act::NewNormal, Act::Log("new-normal")]);
                return out;
            }
            // 換走一分鐘後再比一次：換得對不對（只記次數）
            if a.rounds == 0 && now >= a.asked + k.fast {
                a.ask(now);
            }
            if fixed {
                return out;
            }
            // 快要可以恢復：先確認網站（與速度）真的正常
            let every = match a.why {
                _ if a.held_ok >= a.held_asked => k.fast,
                WHY_SPEED => SPEED_BAD_EVERY_SECS << a.held_tries.saturating_sub(1).min(SPEED_HELD_DOUBLE),
                _ => SPEED_BAD_EVERY_SECS,
            };
            let soon = CLEAR_SECS - (k.fast + k.tick).min(CLEAR_SECS);
            if i.clear_for >= soon && !a.want_held && now >= a.held_asked + every {
                a.want_held = true;
                a.held_asked = now;
                a.held_tries = a.held_tries.saturating_add(1);
            }
        }
    }
    out
}

fn hold(a: &mut Alert, c: &Confirm, now: u64, out: &mut Vec<Act>) {
    a.state = RouteState::Held;
    a.why = c.why;
    a.rounds = 0;
    a.asked = now;
    a.want = false;
    a.held_asked = 0;
    a.held_ok = 0;
    a.held_tries = 0;
    a.alt = c.alt.and_then(crate::pools::net_key);
    if let Some(x) = a.switches.iter_mut().min() {
        *x = now;
    }
    out.extend([Act::Hold(c.why), Act::Log("switch")]);
    a.flapping = a.switches_24h(now) >= SWITCH_ROUTE_DAY;
    if a.flapping {
        out.push(Act::Log("flapping"));
    }
}

impl Alert {
    /// 因為變慢停著的節點可以恢復了嗎（連得上之外的條件）
    pub fn clear(&self, clear_for: u64, now: u64) -> bool {
        self.state != RouteState::Held
            || (!self.flapping && clear_for >= CLEAR_SECS && self.held_ok != 0 && now.saturating_sub(self.held_ok) <= HELD_OK_SECS)
    }
}

// ============================================================ 名額

/// 各種名額，UTC 0 點歸零
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Quota {
    pub day: u32,
    hour: u32,
    pub switches: u16,
    recheck_hour: u16,
    pub recheck_day: u16,
    pub ext: u16,
    /// 外部提示縮短了幾秒
    pub ttl_global: u32,
    /// 測速用掉的（KiB）：例行、懷疑時的加測
    pub speed_routine: u32,
    pub speed_extra: u32,
    /// 完整檢查（HTTPS）的次數、用掉的（KiB）；只確認連線的次數
    pub https: u32,
    pub https_kb: u32,
    pub conns: u32,
    /// 外部資料用掉的（KiB，主程式給）
    pub ext_kb: u32,
}

impl Quota {
    pub fn roll(&mut self, now: u64) {
        let (day, hour) = ((now / 86_400) as u32, (now / 3600) as u32);
        if day != self.day {
            *self = Quota { day, ..Default::default() };
        }
        if hour != self.hour {
            self.hour = hour;
            self.recheck_hour = 0;
        }
    }

    pub fn can_switch(&self, a: &Alert, k: &K, this_tick: usize, now: u64) -> Can {
        if a.switches_24h(now) >= SWITCH_ROUTE_DAY {
            Can::RouteMax
        } else if self.switches >= k.switch_day {
            Can::DayMax
        } else if this_tick >= SWITCH_PER_TICK {
            Can::Later
        } else {
            Can::Yes
        }
    }

    /// 這次事件還可以重新找幾個網站的節點
    pub fn recheck_left(&self, k: &K) -> usize {
        let left = |max: u16, used: u16| usize::from(max.saturating_sub(used));
        usize::from(k.recheck[0])
            .min(left(k.recheck[1], self.recheck_hour))
            .min(left(k.recheck[2], self.recheck_day))
    }

    pub fn use_recheck(&mut self, n: usize) {
        let n = n as u16;
        self.recheck_hour = self.recheck_hour.saturating_add(n);
        self.recheck_day = self.recheck_day.saturating_add(n);
    }

    pub fn use_ext(&mut self, k: &K) -> bool {
        let ok = self.ext < k.ext_day;
        self.ext += u16::from(ok);
        ok
    }

    /// 可不可以再測一次速（`n` 次）。例行只能用前三分之二，而且照一天的時間平均分配；
    /// 剩下的三分之一留給懷疑時，台灣晚上 8 點（UTC 12 點）以前最多用掉一半，晚上尖峰一定還有
    pub fn speed_ok(&self, routine: bool, n: u32, daily_mb: u32, now: u64) -> bool {
        let daily = daily_mb.saturating_mul(1024);
        let need = (SPEED_BYTES / 1024) as u32 * n;
        let base = daily / 3 * 2;
        let secs = (now % 86_400) as u32;
        if routine {
            let by_now = (u64::from(base) * u64::from(secs) / 86_400) as u32 + (base / 8).max(need);
            self.speed_routine + need <= by_now.min(base) && self.speed_kb() + need <= daily
        } else if secs < 12 * 3600 {
            self.speed_extra + need <= (daily - base) / 2
        } else {
            self.speed_routine + self.speed_extra + need <= daily
        }
    }

    pub fn use_speed(&mut self, routine: bool, bytes: u64) {
        let kb = bytes.div_ceil(1024).min(u64::from(u32::MAX)) as u32;
        let x = if routine { &mut self.speed_routine } else { &mut self.speed_extra };
        *x = x.saturating_add(kb);
    }

    /// 算進每日上限的：完整檢查、測速、外部資料（只確認連線的一次不到 0.4 KB，不算）
    pub fn total_kb(&self) -> u32 {
        self.https_kb.saturating_add(self.speed_kb()).saturating_add(self.ext_kb)
    }

    pub fn save(&self, daily_mb: u32) -> Save {
        let max = daily_mb.saturating_mul(1024);
        match self.total_kb() {
            _ if max == 0 => Save::No,
            x if x >= max => Save::Limit,
            x if x >= max / SAVE_FRAC[1] * SAVE_FRAC[0] => Save::Slow,
            _ => Save::No,
        }
    }

    pub fn speed_kb(&self) -> u32 {
        self.speed_routine.saturating_add(self.speed_extra)
    }

    pub fn json(&self, k: &K, daily_mb: u32) -> Value {
        json!({
            "switches": { "used": self.switches, "max": k.switch_day },
            "recheckHour": { "used": self.recheck_hour, "max": k.recheck[1] },
            "recheckDay": { "used": self.recheck_day, "max": k.recheck[2] },
            "external": { "used": self.ext, "max": k.ext_day },
            "ttlGlobalSec": { "used": self.ttl_global, "max": TTL_GLOBAL_DAY_SECS },
            "speedRoutineBytes": { "used": u64::from(self.speed_routine) * 1024, "max": u64::from(daily_mb) * 1024 * 1024 / 3 * 2 },
            "speedExtraBytes": { "used": u64::from(self.speed_extra) * 1024, "max": u64::from(daily_mb) * 1024 * 1024 / 3 },
        })
    }
}

// ============================================================ 測速

/// 測速的結論
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpeedVerdict {
    /// 沒有速度資料（沒有連上、不是 2xx、檔案太小）：不算通過也不算失敗
    Unknown,
    Fine,
    /// 對照節點也慢：家裡或整條線路
    Busy,
    /// 慢到不能用，沒有更好的（或沒有對照可以比）
    Poor,
    /// 慢到不能用，候選明顯比較快
    Better,
}

/// 有沒有量到（2xx，而且不是一下子就斷線的小檔案）
pub(crate) fn measured(s: &SpeedSample) -> bool {
    (200..300).contains(&s.status) && (s.mbps > 0.0 || s.secs > 0.2)
}

/// 這次測速用的門檻：慢到不能用；`switch` 時「不到平常三成而且低於 1 MB/s」也算
pub(crate) fn speed_floor(mode: SpeedMode, usual: Option<f64>) -> f64 {
    match usual {
        Some(u) if mode == SpeedMode::Switch => (u * SPEED_SLOW_RATIO).clamp(SPEED_POOR_MBPS, SPEED_SLOW_MBPS),
        _ => SPEED_POOR_MBPS,
    }
}

/// 比自己平常慢很多（`observe` 也會進入懷疑、顯示成變慢）
pub(crate) fn speed_relative_slow(mbps: f64, usual: Option<f64>) -> bool {
    mbps < SPEED_SLOW_MBPS && usual.is_some_and(|u| mbps < u * SPEED_SLOW_RATIO)
}

/// 當場比較：目前的、候選、對照節點。`alt_ok`：候選對這個網站的 HTTPS 正常
pub(crate) fn speed_judge(
    cur: &SpeedSample,
    alt: Option<&SpeedSample>,
    alt_ok: bool,
    ctl: Option<&SpeedSample>,
    floor: f64,
) -> SpeedVerdict {
    if !measured(cur) {
        return SpeedVerdict::Unknown;
    }
    if cur.mbps >= floor {
        return SpeedVerdict::Fine;
    }
    let faster = |x: &SpeedSample| x.mbps >= cur.mbps * SPEED_BETTER_X && x.mbps >= SPEED_POOR_MBPS;
    let Some(ctl) = ctl.filter(|s| measured(s)) else {
        return SpeedVerdict::Poor;
    };
    if !faster(ctl) {
        return SpeedVerdict::Busy;
    }
    let better = match alt.filter(|s| measured(s)) {
        Some(a) => faster(a) && a.mbps >= SPEED_BETTER_MIN,
        None => alt_ok && cur.bytes < SPEED_DEAD_BYTES,
    };
    if better {
        SpeedVerdict::Better
    } else {
        SpeedVerdict::Poor
    }
}
