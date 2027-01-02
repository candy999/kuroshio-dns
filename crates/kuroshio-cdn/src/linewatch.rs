//! 線路與服務觀測（3.8.0，規格 13）：「原本的節點」與「黑潮給的節點」在同一條線路、同一個時段各量一次，
//! 線路不穩時提早檢查、縮短答案的有效時間，確認有更好的才換。
//!
//! 好壞一律由自己量的決定；外部公開資料只會叫這裡提早檢查（[`ExtHint`]），不直接換節點。
//!
//! - 搭在 [`crate::watch`] 的每一輪上，不另外開計時器：`watch` 本來就每 30 秒連一次正在用的節點，這裡把延遲留下來
//!   （[`route`]），照狀態機（[`alert`]）決定要不要確認、縮短有效時間、換走；網路的部分在 [`work`]，JSON 與存檔在 `json`。
//! - **查詢路徑**平常只多讀一個布林（`Cdn::any_alert`）；誰在用、現在給哪個節點都在背景用既有的判斷（`plan.rs`）算。
//! - **uptime 只算實際量到的**：量不到、家裡斷線、重新啟動的那段都是「沒有資料」，不推算。
//! - **有上限**：路線、網站、每天的測速流量、換走次數、縮短有效時間的長度都有（見 [`alert`] 的常數）。

pub(crate) mod alert;
pub(crate) mod json;
pub(crate) mod route;
mod work;

use crate::config::LineWatchCfg;
use alert::{Act, Alert, In, Quota, K};
use kuroshio_net::probe::{ProbeResult, SpeedSample};
use route::{dec, enc, median16, p25, NetKey, Ring, Route};
use serde_json::Value;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;

/// 外部資料給的提示：只會排一次自己的確認，不改狀態
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtHint {
    /// 同一家電信有好幾台公開探測點同時出國變慢；`until` 是 Unix 秒
    IspSlow { until: u64 },
    /// 這一家的官方狀態從正常變差（`providers.rs` 的代號）
    ProviderStatus { provider: String },
}

/// 狀態檔（相對於狀態目錄；主程式讀寫，內容由 [`Cdn::linewatch_snapshot`] 給）
pub const FILE: &str = "cdn/linewatch.json";

/// 一條線在一個時段的狀態（`strip` 的字元就是這個數字）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Slot {
    /// 沒有量到：不算可用也不算不可用
    #[default]
    NoData = 0,
    Up = 1,
    Slow = 2,
    Down = 3,
}

/// 一條路線（同一個 /24、/48 的節點）的狀態
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteState {
    #[default]
    Ok,
    /// 持續變慢，確認中（有效時間先縮短）
    Suspect,
    /// 確認變慢，但沒有更好的：留著
    Degraded,
    /// 已經換走，等它恢復
    Held,
}

/// 顯示的期間
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Day,
    Week,
    Month,
}

impl Range {
    /// `24h`、`7d`、`30d`；其他是 `None`
    pub fn parse(s: &str) -> Option<Range> {
        match s {
            "24h" => Some(Range::Day),
            "7d" => Some(Range::Week),
            "30d" => Some(Range::Month),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
        }
    }
}

/// 內建的常用服務（主程式從 `data/linewatch/sources.json` 讀進來）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineService {
    pub id: String,
    pub name: String,
    /// 主要網域；第一個是檢查用的首頁主機
    pub hosts: Vec<String>,
}

/// 最近有人用的內建服務（主程式定時給，見 [`Cdn::note_services_used`]）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUse {
    pub id: String,
    /// 最近一次有人查的時間（Unix 秒）
    pub last_used: u64,
    /// 最近一次答案裡的第一個位址（知道的話給；沒有就由這裡解析，一小時最多一次）
    pub ip: Option<IpAddr>,
}

/// 比不出來：不到一天份的時段、`down` 相差不到這麼多個時段
const VERDICT_DIFF: u32 = 3;
/// 歷史：最多幾個網站、幾天（跟統計的保留天數一樣）
const HIST_SITES: usize = 32;
const HIST_DAYS: usize = 31;
/// 選上之後至少固定多久、多久沒有人用就放掉、不再被改寫多久就放掉（換回原本的答案時還要繼續比）
const STICKY_SECS: u64 = 86_400;
/// 有人用的網站比名額多時輪流：一個網站至少追蹤多久才換下一個
const TURN_MIN_SECS: u64 = 3_600;
/// 記得最近一天追蹤過哪些網站（只記雜湊）；讓出名額的網站，24 小時的格子最多留幾個（一般、小機器）
const TURNS_MAX: usize = 256;
const PARKED_MAX: [usize; 2] = [24, 9];
const IDLE_SECS: u64 = 6 * 3600;
const UNSWITCHED_SECS: u64 = 3600;
/// 每條線各自的「平常」看最近幾個時段、至少幾個才算
const LINE_BASE: usize = 16;
const LINE_BASE_MIN: usize = 6;
/// 首頁的第一個位元組比自己平常慢 3 倍而且多 500 毫秒（初值，只影響顯示）
const TTFB_RATIO: f64 = 3.0;
const TTFB_ABS_MS: f64 = 500.0;
/// 測速：最多記幾個節點、每個幾筆、幾筆以上才有平常
const SPEED_NODES: usize = 16;
const SPEED_KEEP: usize = 24;
const SPEED_BASE_MIN: usize = 4;
/// 三條線：原本、第一次選的、黑潮給的
pub(crate) const ORIG: usize = 0;
pub(crate) const PINNED: usize = 1;
pub(crate) const SERVED: usize = 2;

/// 一段期間的時段數
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub up: u32,
    pub slow: u32,
    pub down: u32,
}

impl Counts {
    pub fn n(&self) -> u32 {
        self.up + self.slow + self.down
    }
    /// 可用率
    pub fn avail(&self) -> Option<f64> {
        (self.n() > 0).then(|| f64::from(self.up + self.slow) / f64::from(self.n()))
    }
    /// 良好率
    pub fn good(&self) -> Option<f64> {
        (self.n() > 0).then(|| f64::from(self.up) / f64::from(self.n()))
    }
    fn add(&mut self, s: Slot) {
        match s {
            Slot::NoData => {}
            Slot::Up => self.up += 1,
            Slot::Slow => self.slow += 1,
            Slot::Down => self.down += 1,
        }
    }
    fn merge(&mut self, o: Counts) {
        self.up += o.up;
        self.slow += o.slow;
        self.down += o.down;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Insufficient,
    Same,
    Better,
    Worse,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Insufficient => "insufficient",
            Verdict::Same => "same",
            Verdict::Better => "better",
            Verdict::Worse => "worse",
        }
    }
}

/// 黑潮給的跟原本的比：只看不可用的時段數。比較差也照實說
pub fn verdict(orig: Counts, served: Counts, lite: bool) -> Verdict {
    let day = if lite { 96 } else { 288 };
    if orig.n().min(served.n()) < day {
        Verdict::Insufficient
    } else if orig.down.abs_diff(served.down) < VERDICT_DIFF {
        Verdict::Same
    } else if served.down < orig.down {
        Verdict::Better
    } else {
        Verdict::Worse
    }
}

impl Slot {
    fn of(v: u8) -> Slot {
        match v & 3 {
            1 => Slot::Up,
            2 => Slot::Slow,
            3 => Slot::Down,
            _ => Slot::NoData,
        }
    }
}

/// 內容檢查的結果
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Content {
    /// 沒有收到回應、或 5xx
    #[default]
    Error,
    Ok,
    /// 跟原本的不是同一個網站
    Mismatch,
    /// 節點自己的拒絕頁
    Refused,
}

/// 一條線一次完整檢查的結果
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Meas {
    pub state: Slot,
    /// 連線、握手、第一個位元組（0.1 毫秒；0 = 沒有）
    pub ms: [u16; 3],
    /// 內容（憑證、狀態碼、跟原本的是不是同一個網站）
    pub content: Content,
    /// 連線、第一個位元組變慢
    pub slow: [bool; 2],
    /// 沒有收到 HTTP 回應，而且不是憑證的問題：像是路線的問題
    pub net_fail: bool,
    /// 只確認了連線（沒有做 TLS 與網頁）
    pub conn: bool,
}

/// 一條線
#[derive(Debug, Clone, Default)]
struct Line {
    ip: Option<IpAddr>,
    /// 這個時段最差的一次
    cur: Option<Meas>,
    /// 這個時段的速度：不可用、變慢（沒有判斷出來就沒有）
    speed: Option<Slot>,
    /// 最近一次完整檢查；最近一次（不管是完整檢查還是只確認連線）
    last: Option<Meas>,
    now: Option<Meas>,
    /// 上面兩個各是量哪個位址、在哪個時段量的。同一個時段裡會換節點：上一個節點的結果不能拿來判斷這一個
    last_of: (Option<IpAddr>, u32),
    now_of: (Option<IpAddr>, u32),
    /// 這個時段量過幾個位址
    tries: u8,
    /// 最近正常的幾個時段：連線、第一個位元組（後者只有完整檢查的時段有）
    base: [VecDeque<u16>; 2],
    slow_run: u16,
}

impl Line {
    /// 換了節點。同一個網段裡換位址（答案輪替）不算換線，平常照用
    fn set_ip(&mut self, ip: Option<IpAddr>) {
        if self.ip == ip {
            return;
        }
        let net = |ip: Option<IpAddr>| ip.and_then(crate::pools::net_key);
        if net(self.ip) != net(ip) {
            self.clear_base();
            self.slow_run = 0;
            // 上一個節點內容不對，不代表這一個也是
            self.last = self.last.filter(|m| m.content == Content::Ok);
        }
        self.ip = ip;
    }

    /// 這個時段量到的、現在這個位址的結果
    fn fresh(&self, slot: u32) -> Option<Meas> {
        self.now.filter(|_| self.ip.is_some() && self.now_of == (self.ip, slot))
    }

    fn clear_base(&mut self) {
        self.base.iter_mut().for_each(VecDeque::clear);
    }

    fn usual(&self, ttfb: bool) -> Option<f64> {
        let mut v: Vec<u16> = self.base[usize::from(ttfb)].iter().copied().collect();
        if v.len() < LINE_BASE_MIN {
            return None;
        }
        p25(&mut v).and_then(dec)
    }

    /// 這個時段的結論
    fn state(&self) -> Slot {
        let Some(m) = self.cur else { return Slot::NoData };
        m.state.max(self.speed.unwrap_or(Slot::NoData))
    }

    fn close(&mut self, new_normal_slots: u32) {
        let st = self.state();
        if self.cur.take().is_some() {
            self.slow_run = if st == Slot::Slow { self.slow_run.saturating_add(1) } else { 0 };
            if u32::from(self.slow_run) >= new_normal_slots {
                self.clear_base();
                self.slow_run = 0;
            }
            // 平常只收現在這個位址的
            if let Some(m) = self.now.filter(|_| st == Slot::Up && self.now_of.0 == self.ip) {
                for (b, x) in self.base.iter_mut().zip([m.ms[0], m.ms[2]]).filter(|x| x.1 != 0) {
                    if b.len() >= LINE_BASE {
                        b.pop_front();
                    }
                    b.push_back(x);
                }
            }
        }
        self.speed = None;
        self.tries = 0;
    }
}

/// 追蹤中的網站
#[derive(Debug, Clone)]
pub(crate) struct Tracked {
    pub site: Arc<str>,
    /// 內建服務（[`LineWatch::services`] 的代號）
    pub service: Option<Arc<str>>,
    /// 黑潮沒有換這個服務的節點：兩條線是同一個，只量一次
    pub same: bool,
    pub provider: &'static str,
    /// 黑潮給的節點在台灣
    tw: bool,
    since: u64,
    last_used: u64,
    /// 從什麼時候開始沒有被改寫（0 = 有）
    off_since: u64,
    lines: [Line; 3],
    /// 最近一次完整檢查的時段；還要連續正常幾次才改成平常的間隔；已經連續幾個時段不正常
    full_slot: u32,
    need: u8,
    bad: u8,
    /// 最近一次量到的「網頁開始回應」（0.1 毫秒）：第幾格、原本、黑潮
    web: (u32, [u16; 2]),
    /// 換過節點（第一次選的那條線記下來了）是哪一天
    pinned_day: u32,
    /// 24 小時的時段狀態：每條線 2 個位元；[`CONN_ONLY`]＝這個時段只確認了連線
    slots: Ring<u8>,
    /// 24 小時每個時段的連線毫秒：原本、黑潮（後台的圖）。內建服務不留；記憶體吃緊時放掉
    detail: Vec<Ring<u16>>,
}

impl Tracked {
    fn bytes(&self) -> usize {
        std::mem::size_of::<Tracked>()
            + self.slots.bytes()
            + self.detail.iter().map(Ring::bytes).sum::<usize>()
            + self.lines.iter().flat_map(|l| &l.base).map(|b| b.capacity() * 2).sum::<usize>()
            + self.site.len()
    }

    pub fn ip(&self, line: usize) -> Option<IpAddr> {
        self.lines[line].ip
    }

    /// 黑潮給的節點換了網段：接下來幾個時段都完整檢查
    fn set_served(&mut self, ip: IpAddr) {
        let net = |ip: Option<IpAddr>| ip.and_then(crate::pools::net_key);
        if net(self.ip(SERVED)) != net(Some(ip)) {
            self.need = alert::FULL_NEED;
            self.bad = 0;
        }
        self.lines[SERVED].set_ip(Some(ip));
    }

    /// 這個時段要不要做完整檢查（不做的只確認連線）
    fn due_full(&self, k: &K, slot: u32, save: alert::Save, now: u64) -> bool {
        if save == alert::Save::Limit {
            return false;
        }
        // 這個時段已經做過一部分（節點換了位址）：同一個時段用同樣的方法
        if self.full_slot == slot || (self.need > 0 && self.bad < alert::FULL_BAD_MAX) {
            return true;
        }
        let idle = now.saturating_sub(self.last_used) > alert::FULL_IDLE_AFTER;
        let every = if idle || save == alert::Save::Slow {
            alert::FULL_IDLE_SECS
        } else {
            k.full
        };
        u64::from(slot.saturating_sub(self.full_slot)) * k.slot >= every
    }

    /// 時段結束：完整檢查正常就放寬一次，不正常就接下來每個時段都做
    fn note_slot(&mut self, slot: u32) {
        let full = self.full_slot == slot;
        let l = self.lines.iter().filter_map(|l| l.cur);
        if l.clone().next().is_none() {
            return;
        }
        if !l.clone().all(|m| m.state == Slot::Up) {
            self.need = alert::FULL_NEED;
            self.bad = self.bad.saturating_add(u8::from(full)).min(alert::FULL_BAD_MAX);
        } else if full {
            self.need = self.need.saturating_sub(1);
            self.bad = 0;
        }
    }
}

/// [`Tracked::slots`] 的記號：這個時段只確認了連線
const CONN_ONLY: u8 = 0x40;

/// 一個網站一天的時段數。`o`、`s`：原本與黑潮都量到的時段；`p`、`ps`：第一次選的與黑潮都量到的時段
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SiteDay {
    day: u16,
    n: u16,
    /// 變慢、不可用
    o: [u16; 2],
    s: [u16; 2],
    pn: u16,
    p: [u16; 2],
    ps: [u16; 2],
    /// 每 6 小時最差的狀態（每條線 2 個位元 × 4 段）：原本、黑潮
    worst: [u8; 2],
    /// 黑潮沒有換節點
    same: bool,
    /// 只確認了連線的時段數
    c: u16,
}

fn counts(n: u16, x: [u16; 2]) -> Counts {
    Counts {
        up: u32::from(n.saturating_sub(x[0]).saturating_sub(x[1])),
        slow: u32::from(x[0]),
        down: u32::from(x[1]),
    }
}

fn bump(x: &mut [u16; 2], s: Slot) {
    match s {
        Slot::Slow => x[0] = x[0].saturating_add(1),
        Slot::Down => x[1] = x[1].saturating_add(1),
        _ => {}
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Hist {
    site: Arc<str>,
    days: Vec<SiteDay>,
}

#[derive(Debug, Clone)]
struct Svc {
    def: LineService,
    /// 最近有人用的時間（秒；0 = 沒有）
    used: u64,
    ip: Option<IpAddr>,
    /// 上次解析、上次因為連不上而重新解析（秒）
    asked: u64,
}

/// 一個節點的測速紀錄
#[derive(Debug, Clone)]
struct SpeedNode {
    ip: IpAddr,
    /// 原本的節點（沒有路線的狀態機）
    orig: bool,
    /// 上次測、要再測一次的時間（0 = 沒有）
    at: u64,
    retest: u64,
    /// （時間（分鐘）、0.01 MB/s、KiB）
    ring: VecDeque<(u32, u16, u16)>,
}

impl SpeedNode {
    fn usual(&self) -> Option<f64> {
        // 慢到不能用的不算進平常
        let poor = (alert::SPEED_POOR_MBPS * 100.0) as u16;
        let mut v: Vec<u16> = self.ring.iter().map(|x| x.1).filter(|x| *x >= poor).collect();
        if v.len() < SPEED_BASE_MIN {
            return None;
        }
        median16(&mut v).map(|x| f64::from(x) / 100.0)
    }
    fn last(&self) -> Option<(u32, f64)> {
        self.ring.back().map(|x| (x.0, f64::from(x.1) / 100.0))
    }
}

/// 事件紀錄的一筆（固定句型在 `json` 產生）
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Event {
    at: u64,
    kind: &'static str,
    reason: &'static str,
    provider: &'static str,
    place: [u8; 3],
    to_place: [u8; 3],
    before: u16,
    during: u16,
    /// 後台才有
    site: Option<Arc<str>>,
    node: Option<IpAddr>,
    to: Option<IpAddr>,
}

/// 全域等級
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    #[default]
    Calm,
    Watch,
    Busy,
}

/// 每一種結論的次數（兩週實機之後用來修正初值）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    pub suspect: u32,
    pub severe: u32,
    pub cleared: u32,
    /// 嚴重通道進來、2 分鐘內就自己恢復的
    pub severe_false: u32,
    pub line_busy: u32,
    pub not_confirmed: u32,
    pub degraded: u32,
    pub switched: u32,
    /// 換走一分鐘後再比，真的比較好
    pub improved: u32,
    /// 5 分鐘內又換走一次
    pub back_soon: u32,
    pub recovered: u32,
    pub new_normal: u32,
    pub hints: u32,
}

/// 挑追蹤網站用的候選
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Cand {
    pub site: Arc<str>,
    pub provider: &'static str,
    pub last_used: u64,
    /// 先放（內建服務裡黑潮換過節點的）
    pub first: bool,
    /// 最近一天還沒輪到過
    pub waiting: bool,
}

/// 已經在追蹤的
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Kept {
    pub site: Arc<str>,
    pub provider: &'static str,
    pub since: u64,
    pub last_used: u64,
    /// 沒有被改寫多久了（秒）
    pub off: u64,
    /// 現在不正常：不讓出名額
    pub odd: bool,
}

/// 挑追蹤網站：選上之後固定 24 小時（線才連得起來），之後跟其他候選一起排：`first` 的先放，
/// 再每家業者各一個、依最近使用。有人用的網站比名額多時改成輪流：固定的時間照比例縮短（最短一小時），
/// 讓每個網站一天至少輪到一次；正在出問題的不讓出。超過 `idle` 秒沒有人用、或一小時沒有被改寫的放掉。
/// 一般網站的 `cands` 只放換過節點的
pub(crate) fn pick_tracked(kept: &[Kept], cands: &[Cand], max: usize, idle: u64, now: u64) -> Vec<Arc<str>> {
    let mut out: Vec<(&Arc<str>, &'static str)> = Vec::with_capacity(max);
    let alive = |k: &&Kept| now.saturating_sub(k.last_used) <= idle && k.off < UNSWITCHED_SECS;
    // 正在追蹤的（還在候選裡）就是輪到了，不算等待中
    let held = |s: &Arc<str>| kept.iter().any(|k| k.site == *s);
    let turn = if cands.iter().any(|c| c.waiting && !held(&c.site)) {
        let all = kept.iter().filter(alive).count() + cands.iter().filter(|c| !held(&c.site)).count();
        (STICKY_SECS / all.div_ceil(max.max(1)) as u64).max(TURN_MIN_SECS)
    } else {
        STICKY_SECS
    };
    for k in kept.iter().filter(alive).filter(|k| k.odd || now.saturating_sub(k.since) < turn) {
        if out.len() < max {
            out.push((&k.site, k.provider));
        }
    }
    // 一樣的話留原來的
    let mut rest: Vec<(&Arc<str>, &'static str, u64, bool, bool)> = kept
        .iter()
        .filter(alive)
        .map(|k| (&k.site, k.provider, k.last_used, false, false))
        .collect();
    rest.extend(
        cands
            .iter()
            .map(|c| (&c.site, c.provider, c.last_used, c.first, c.waiting && !held(&c.site))),
    );
    rest.sort_by_key(|x| std::cmp::Reverse(x.2));
    // 還沒輪到的先，各自再分：先放的、每家業者各一個、其他
    for pass in 0..5 {
        for r in &rest {
            let skip = match pass {
                0 => !r.3,
                1 => !r.4 || out.iter().any(|x| x.1 == r.1),
                2 => !r.4,
                3 => out.iter().any(|x| x.1 == r.1),
                _ => false,
            };
            if out.len() < max && !skip && !out.iter().any(|x| x.0 == r.0) {
                out.push((r.0, r.1));
            }
        }
    }
    out.into_iter().map(|x| x.0.clone()).collect()
}

/// 一次 HTTPS 結果算什麼狀態。`base`：原本節點的結果（有量才給）；`usual`：（連線、第一個位元組）的平常。
/// `service`：內建服務的首頁常常轉址、擋機器人，3xx、401、403、404 都算有回應，不比內容
pub(crate) fn judge(r: &ProbeResult, base: Option<&ProbeResult>, service: bool, usual: (Option<f64>, Option<f64>)) -> Meas {
    let t = &r.timing;
    let broken = |s: u16| s >= 500 && !crate::providers::any_challenge(s);
    let base_ok = base.filter(|b| b.ok && !broken(b.status));
    // 403、429 多半是擋機器人：不能說是不同的網站
    let guard = |s: u16| s == 403 || s == 429;
    let differs = || !service && base_ok.is_some_and(|b| !guard(b.status) && !guard(r.status) && crate::cross::same_site(b, r).is_some());
    let content = if !r.ok || broken(r.status) {
        Content::Error
    } else if crate::verifier::edge_refused_only(base, r) {
        Content::Refused
    } else if differs() {
        Content::Mismatch
    } else {
        Content::Ok
    };
    let slow = [
        usual.0.is_some_and(|u| route::is_slow(t.connect_ms, u)),
        usual.1.is_some_and(|u| t.ttfb_ms >= u * TTFB_RATIO && t.ttfb_ms - u >= TTFB_ABS_MS),
    ];
    Meas {
        state: match content {
            Content::Ok if slow != [false; 2] => Slot::Slow,
            Content::Ok => Slot::Up,
            _ => Slot::Down,
        },
        ms: [enc(t.connect_ms), enc(t.tls_ms), if r.ok { enc(t.ttfb_ms) } else { 0 }],
        content,
        slow,
        net_fail: !r.ok && !r.tls_error,
        conn: false,
    }
}

/// 只確認連線的結果算什麼狀態。`last` 是這條線最近一次完整檢查：那時候打不開、內容不對的，連得上也還是不對
pub(crate) fn judge_conn(ok: bool, ms: f64, last: Option<Meas>, usual: Option<f64>) -> Meas {
    let slow = ok && usual.is_some_and(|u| route::is_slow(ms, u));
    let broken = last.filter(|m| ok && m.content != Content::Ok).map(|m| m.content);
    Meas {
        state: match () {
            _ if !ok || broken.is_some() => Slot::Down,
            _ if slow => Slot::Slow,
            _ => Slot::Up,
        },
        ms: [if ok { enc(ms) } else { 0 }, 0, 0],
        content: broken.unwrap_or(if ok { Content::Ok } else { Content::Error }),
        slow: [slow, false],
        net_fail: !ok,
        conn: true,
    }
}

#[derive(Debug, Clone)]
pub struct LineWatch {
    cfg: LineWatchCfg,
    k: K,
    ttl: u32,
    routes: Vec<Route>,
    tracked: Vec<Tracked>,
    hist: Vec<Hist>,
    services: Vec<Svc>,
    speeds: Vec<SpeedNode>,
    /// 延遲的中位數（原本、黑潮在台灣、黑潮在鄰近國家）：每個時段、每小時、每天
    lat: [Ring<[u16; 3]>; 3],
    /// 網頁開始回應（連線＋握手＋第一個位元組）的中位數，同樣三條：每個完整檢查的間隔、每小時、每天
    web: [Ring<[u16; 3]>; 3],
    /// `watch` 這一輪連線的結果（節點、連上了嗎、毫秒）與時間：只確認連線的時段直接沿用，不再連一次
    seen: (u64, Vec<(IpAddr, bool, f64)>),
    /// 最近一天追蹤過的網站（雜湊、什麼時候放掉的）；輪流讓出名額的網站 24 小時的格子（網站、兩條線一樣、格子）
    turns: VecDeque<(u32, u64)>,
    parked: VecDeque<(Arc<str>, bool, Ring<u8>)>,
    /// 公開頁上「網站 N」的號碼：哪一天、第幾個是哪個網站
    numbers: (u32, Vec<Arc<str>>),
    /// 每天：家裡斷線的時段、換走的次數
    days: Ring<[u16; 2]>,
    events: VecDeque<Event>,
    /// 目前的時段；0 = 還沒開始。啟動後第一個時段不完整，不記
    slot: u32,
    first_slot: u32,
    /// 這個時段家裡斷線過；最近 24 小時哪些時段斷線
    line_down: bool,
    down: Ring<u8>,
    /// 上次挑追蹤網站的時段、開始量的時間（秒）
    picked: u32,
    started: u64,
    level: Level,
    pub(crate) quota: Quota,
    tally: Tally,
    /// 正在縮短有效時間的網段（排好序），與最久到什麼時候（沒有人更新時自己失效）
    short: Vec<NetKey>,
    short_until: u64,
    /// 外部提示：到什麼時候、從什麼時候開始縮短
    hint_until: u64,
    hint_from: u64,
    stepped: u64,
    /// 時鐘剛往回跳：停著的節點也要重算（[`crate::watch::Watch::clock_back`]）
    rewound: bool,
}

impl LineWatch {
    pub fn new(cfg: &LineWatchCfg, watch_lite: bool, trial_ttl: u32) -> LineWatch {
        let n = (86_400 / cfg.slot_secs.max(60)) as usize;
        let on = cfg.enabled;
        let len = |x: usize| if on { x } else { 1 };
        LineWatch {
            cfg: cfg.clone(),
            k: K::new(cfg, watch_lite),
            ttl: alert::ALERT_TTL.max(trial_ttl).min(crate::watch::SWITCH_TTL),
            routes: Vec::new(),
            tracked: Vec::new(),
            hist: Vec::new(),
            services: Vec::new(),
            speeds: Vec::new(),
            lat: [Ring::new(len(n)), Ring::new(len(168)), Ring::new(len(HIST_DAYS))],
            web: [
                Ring::new(len((86_400 / alert::FULL_SECS[usize::from(cfg.lite)]) as usize)),
                Ring::new(len(168)),
                Ring::new(len(HIST_DAYS)),
            ],
            seen: (0, Vec::new()),
            turns: VecDeque::new(),
            parked: VecDeque::new(),
            numbers: (0, Vec::new()),
            days: Ring::new(len(HIST_DAYS)),
            events: VecDeque::new(),
            slot: 0,
            first_slot: 0,
            line_down: false,
            down: Ring::new(len(n)),
            picked: 0,
            started: 0,
            level: Level::Calm,
            quota: Quota::default(),
            tally: Tally::default(),
            short: Vec::new(),
            short_until: 0,
            hint_until: 0,
            hint_from: 0,
            stepped: 0,
            rewound: false,
        }
    }

    pub(crate) fn on(&self) -> bool {
        self.cfg.enabled
    }

    fn slots_per_day(&self) -> u32 {
        self.lat[0].len() as u32
    }

    /// 這個節點的答案最多讓裝置記多久（正在縮短的才有值；查詢路徑用，[`crate::Cdn`] 的 `any_alert` 是真的才問）
    pub(crate) fn ttl_cap(&self, ip: IpAddr, now: u64) -> Option<u32> {
        if now > self.short_until {
            return None;
        }
        let k = crate::pools::net_key(ip)?;
        self.short.binary_search(&k).is_ok().then_some(self.ttl)
    }

    /// 因為變慢停著的節點可以恢復了嗎（連得上之外的條件；不是因為變慢停著的一律是）
    pub(crate) fn clear(&self, ip: IpAddr, now: u64) -> bool {
        self.route(ip).is_none_or(|r| r.a.clear(r.clear_for(now), now))
    }

    fn route(&self, ip: IpAddr) -> Option<&Route> {
        let k = crate::pools::net_key(ip)?;
        self.routes.iter().find(|r| r.net == k)
    }

    pub(crate) fn route_mut(&mut self, ip: IpAddr) -> Option<&mut Route> {
        let k = crate::pools::net_key(ip)?;
        self.routes.iter_mut().find(|r| r.net == k)
    }

    /// 這個節點的路線：沒有就新增（滿了換掉閒置的，都在用就不收）。回傳是不是新的
    fn open_route(&mut self, ip: IpAddr, now: u64) -> Option<(&mut Route, bool)> {
        let k = crate::pools::net_key(ip)?;
        if let Some(i) = self.routes.iter().position(|r| r.net == k) {
            return Some((&mut self.routes[i], false));
        }
        if self.routes.len() >= self.cfg.route_max {
            let old = self
                .routes
                .iter()
                .enumerate()
                .filter(|(_, r)| !r.a.abnormal() && now.saturating_sub(r.last_at) > 600)
                .min_by_key(|(_, r)| r.last_at)?;
            self.routes.swap_remove(old.0);
        }
        self.routes.push(Route::new(k, ip, self.slots_per_day() as usize));
        self.routes.last_mut().map(|r| (r, true))
    }

    /// WAN 變動：以前的平常、懷疑、換走都是舊線路的。歷史留著
    pub(crate) fn wan_changed(&mut self) {
        self.routes.clear();
        self.speeds.clear();
        self.short.clear();
        self.hint_until = 0;
        for t in &mut self.tracked {
            for l in &mut t.lines {
                l.clear_base();
                l.cur = None;
                l.speed = None;
            }
        }
        self.level = Level::Calm;
    }

    /// 家裡斷線：這個時段每條線都不算
    pub(crate) fn note_line_down(&mut self) {
        self.line_down = true;
    }

    /// 走到目前的時段：前一個時段結束就結算
    fn roll(&mut self, now: u64) {
        let slot = (now / self.k.slot) as u32;
        // 時鐘往回調一點點（校時）：留在目前的時段，等它走到
        if slot + 1 == self.slot {
            return;
        }
        if slot < self.slot {
            self.clock_back(now, slot);
        }
        self.quota.roll(now);
        if slot == self.slot {
            return;
        }
        if self.slot != 0 && slot > self.slot {
            self.close_slot(self.slot);
        }
        if self.slot == 0 {
            self.started = now;
        }
        if self.slot == 0 || slot < self.slot {
            self.first_slot = slot;
            for t in &mut self.tracked {
                for l in &mut t.lines {
                    l.cur = None;
                    l.speed = None;
                }
            }
        }
        self.slot = slot;
        self.line_down = false;
        self.routes.retain(|r| r.a.abnormal() || now.saturating_sub(r.last_at) < 86_400);
    }

    /// 時鐘往回跳（以前的時間不對，現在校正了）：比現在晚的都不算。不處理的話，圖要等到時鐘追上才會再寫，
    /// 預警會以為「剛剛才做過」一直不動。歷史與平常留著，進行中的事件重新判斷
    fn clock_back(&mut self, now: u64, slot: u32) {
        let (hour, day, bin) = ((now / 3600) as u32, (now / 86_400) as u32, (now / self.k.full) as u32);
        for (r, to) in self.lat.iter_mut().zip([slot, hour, day]) {
            r.rewind(to);
        }
        for (r, to) in self.web.iter_mut().zip([bin, hour, day]) {
            r.rewind(to);
        }
        self.days.rewind(day);
        self.down.rewind(slot);
        for h in &mut self.hist {
            h.days.retain(|d| u32::from(d.day) <= day);
        }
        self.hist.retain(|h| !h.days.is_empty());
        self.events.retain(|e| e.at <= now);
        self.parked.iter_mut().for_each(|p| p.2.rewind(slot));
        self.turns.iter_mut().for_each(|t| t.1 = t.1.min(now));
        for t in &mut self.tracked {
            t.slots.rewind(slot);
            t.detail.iter_mut().for_each(|d| d.rewind(slot));
            t.since = t.since.min(now);
            t.last_used = t.last_used.min(now);
            t.off_since = t.off_since.min(now);
            t.full_slot = 0;
            t.web.0 = 0;
            for l in &mut t.lines {
                (l.last_of, l.now_of) = Default::default();
                l.tries = 0;
            }
        }
        for s in &mut self.services {
            (s.used, s.asked) = (s.used.min(now), s.asked.min(now));
        }
        self.speeds.retain(|s| s.at <= now && s.retest <= now + alert::SPEED_RETEST_SECS);
        self.routes.iter_mut().for_each(|r| r.clock_back(now, slot));
        self.short.clear();
        (self.hint_until, self.hint_from) = (0, 0);
        self.seen.0 = 0;
        self.started = self.started.min(now);
        self.stepped = self.stepped.min(now);
        self.rewound = true;
    }

    fn close_slot(&mut self, slot: u32) {
        let start = u64::from(slot) * self.k.slot;
        let day = (start / 86_400) as u32;
        for r in &mut self.routes {
            r.close_slot(slot);
        }
        let whole = slot != self.first_slot;
        if self.line_down && whole {
            let mut d = self.days.get(day);
            d[0] = d[0].saturating_add(1);
            self.days.set(day, d);
            self.down.set(slot, 1);
        }
        let (mut orig, mut tw, mut near) = (vec![], vec![], vec![]);
        let long = (alert::NEW_NORMAL_SECS / self.k.slot) as u32;
        let quarter = ((start % 86_400) / 21_600) as u32;
        let mut done: Vec<(Arc<str>, bool, [Slot; 3], bool)> = Vec::new();
        let bin = (start / self.k.full) as u32;
        for t in &mut self.tracked {
            let mut st = [t.lines[0].state(), t.lines[1].state(), t.lines[2].state()];
            // 原本的與黑潮的都量到才算；家裡斷線的都不算
            if self.line_down || !whole || st[ORIG] == Slot::NoData || st[SERVED] == Slot::NoData {
                st = [Slot::NoData; 3];
            }
            if st[SERVED] != Slot::NoData {
                let bits = st.iter().enumerate().fold(0u8, |b, (i, s)| b | (*s as u8) << (i * 2));
                let conn = t.lines[SERVED].cur.is_some_and(|m| m.conn);
                t.slots.set(slot, bits | if conn { CONN_ONLY } else { 0 });
                let w = [ORIG, SERVED].map(|i| t.lines[i].cur.map_or(0, |m| m.web()));
                if !w.contains(&0) {
                    t.web = (bin, w);
                }
                let c = |i: usize| t.lines[i].cur.map_or(0, |m| m.ms[0]);
                for (d, line) in t.detail.iter_mut().zip([ORIG, SERVED]) {
                    d.set(slot, c(line));
                }
                if !t.same {
                    if c(ORIG) != 0 {
                        orig.push(c(ORIG));
                    }
                    if c(SERVED) != 0 {
                        if t.tw { &mut tw } else { &mut near }.push(c(SERVED));
                    }
                }
                done.push((t.site.clone(), t.same, st, conn));
            }
            if !self.line_down {
                t.note_slot(slot);
            }
            for l in &mut t.lines {
                l.close(long);
            }
        }
        let m = |v: &mut Vec<u16>| median16(v).unwrap_or(0);
        let v = [m(&mut orig), m(&mut tw), m(&mut near)];
        self.lat[0].set(slot, v);
        roll_up(&mut self.lat, self.k.slot, slot);
        // 一格一個網站一個數字：每個網站在同一格裡各量一次，中位數才不會跟著「這次輪到誰」跳
        let mut w = [vec![], vec![], vec![]];
        for t in self.tracked.iter().filter(|t| !t.same && t.web.0 == bin && t.web.1[0] != 0) {
            w[0].push(t.web.1[0]);
            w[if t.tw { 1 } else { 2 }].push(t.web.1[1]);
        }
        if !w[0].is_empty() {
            self.web[0].set(bin, w.each_mut().map(m));
            roll_up(&mut self.web, self.k.full, bin);
        }
        for (site, same, st, conn) in done {
            self.add_hist(&site, same, st, conn, day as u16, quarter);
        }
    }

    fn add_hist(&mut self, site: &Arc<str>, same: bool, st: [Slot; 3], conn: bool, day: u16, quarter: u32) {
        let i = match self.hist.iter().position(|h| h.site == *site) {
            Some(i) => i,
            None => {
                if self.hist.len() >= HIST_SITES {
                    // 換掉最久沒有資料的
                    let old = (0..self.hist.len()).min_by_key(|i| self.hist[*i].days.last().map_or(0, |d| d.day));
                    self.hist.swap_remove(old.unwrap_or(0));
                }
                self.hist.push(Hist {
                    site: site.clone(),
                    days: Vec::new(),
                });
                self.hist.len() - 1
            }
        };
        let days = &mut self.hist[i].days;
        if days.last().is_none_or(|d| d.day != day) {
            days.retain(|d| d.day < day && usize::from(day - d.day) < HIST_DAYS);
            days.push(SiteDay {
                day,
                same,
                ..Default::default()
            });
        }
        let Some(d) = days.last_mut() else { return };
        // 一天裡有換過就不算「一樣」
        d.same &= same;
        d.n = d.n.saturating_add(1);
        d.c = d.c.saturating_add(u16::from(conn));
        bump(&mut d.o, st[ORIG]);
        bump(&mut d.s, st[SERVED]);
        if st[PINNED] != Slot::NoData {
            d.pn = d.pn.saturating_add(1);
            bump(&mut d.p, st[PINNED]);
            bump(&mut d.ps, st[SERVED]);
        }
        for (w, s) in d.worst.iter_mut().zip([st[ORIG], st[SERVED]]) {
            let sh = quarter * 2;
            let v = Slot::of(*w >> sh).max(s) as u8;
            *w = *w & !(3 << sh) | v << sh;
        }
    }

    // ------------------------------------------------------------ 樣本

    /// 一次檢查的結果：這個網站用到這個節點的每一條線都記（同一個時段留最差的；一樣的話留完整檢查的）
    pub(crate) fn note_https(&mut self, site: &str, ip: IpAddr, m: Meas) {
        let slot = self.slot;
        let Some(t) = self.tracked.iter_mut().find(|t| &*t.site == site) else {
            return;
        };
        if !m.conn {
            t.full_slot = slot;
        }
        for l in t.lines.iter_mut().filter(|l| l.ip == Some(ip)) {
            if l.cur
                .is_none_or(|c| m.state > c.state || (m.state == c.state && (!m.conn || c.conn)))
            {
                l.cur = Some(m);
            }
            if l.now_of != (Some(ip), slot) {
                l.tries = l.tries.saturating_add(1);
            }
            (l.now, l.now_of) = (Some(m), (Some(ip), slot));
            if !m.conn {
                (l.last, l.last_of) = (Some(m), (Some(ip), slot));
            }
        }
    }

    /// （連線、第一個位元組）的平常：路線有量到的用路線的，其他用這條線自己的
    fn usual_of(&self, site: &str, ip: IpAddr) -> (Option<f64>, Option<f64>) {
        let line = self
            .tracked
            .iter()
            .find(|t| &*t.site == site)
            .and_then(|t| t.lines.iter().find(|l| l.ip == Some(ip)));
        let conn = self.route(ip).and_then(Route::usual).or_else(|| line.and_then(|l| l.usual(false)));
        (conn, line.and_then(|l| l.usual(true)))
    }

    /// 記一次測速。速度的好壞由 [`LineWatch::note_speed_state`] 記
    pub(crate) fn note_speed(&mut self, ip: IpAddr, orig: bool, s: &SpeedSample, now: u64) {
        let i = match self.speeds.iter().position(|x| x.ip == ip) {
            Some(i) => i,
            None => {
                if self.speeds.len() >= SPEED_NODES {
                    let old = (0..self.speeds.len()).min_by_key(|i| self.speeds[*i].at).unwrap_or(0);
                    self.speeds.swap_remove(old);
                }
                self.speeds.push(SpeedNode {
                    ip,
                    orig,
                    at: 0,
                    retest: 0,
                    ring: VecDeque::new(),
                });
                self.speeds.len() - 1
            }
        };
        let x = &mut self.speeds[i];
        x.at = now;
        x.orig = orig;
        x.retest = 0;
        // 沒有量到（不是 2xx、檔案太小）就沒有資料，不記成 0
        if alert::measured(s) {
            if x.ring.len() >= SPEED_KEEP {
                x.ring.pop_front();
            }
            let v = (s.mbps * 100.0).round().clamp(0.0, 65_535.0) as u16;
            x.ring.push_back(((now / 60) as u32, v, (s.bytes / 1024).min(65_535) as u16));
        }
    }

    /// 這個節點這個時段的速度算什麼（用到它的每一條線）。對照也慢、沒有對照的不呼叫：不列入
    pub(crate) fn note_speed_state(&mut self, ip: IpAddr, s: Slot) {
        for l in self.tracked.iter_mut().flat_map(|t| &mut t.lines).filter(|l| l.ip == Some(ip)) {
            l.speed = Some(l.speed.map_or(s, |o| o.max(s)));
        }
    }

    fn speed_of(&self, ip: IpAddr) -> Option<&SpeedNode> {
        self.speeds.iter().find(|x| x.ip == ip)
    }

    fn event_max(&self) -> usize {
        if self.cfg.lite {
            24
        } else {
            64
        }
    }

    fn log(&mut self, e: Event) {
        while self.events.len() >= self.event_max() {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    // ------------------------------------------------------------ 每一輪的狀態機

    /// 走一步。`used(網段)`、`held(網段)`：這條路線有沒有正在用的節點、有沒有因為變慢停著的。
    /// 回傳要換走的、要放掉的路線。`frozen`：這個家族的線路剛斷，不動
    pub(crate) fn step(
        &mut self,
        now: u64,
        used: &dyn Fn(NetKey) -> bool,
        held: &dyn Fn(NetKey) -> bool,
        dead: &dyn Fn(NetKey) -> bool,
        frozen: [bool; 2],
    ) -> Steps {
        let mut out = Steps::default();
        let dt = now.saturating_sub(self.stepped).min(120) as u32;
        self.stepped = now;
        let k = self.k;
        // 1. 線路整體變慢嗎
        let known: Vec<bool> = self
            .routes
            .iter()
            .filter(|r| r.known(&k, now) && used(r.net))
            .map(|r| r.slow_for(k.suspect, k.tick, now, false) || r.slow_for(k.severe_suspect, k.tick, now, true))
            .collect();
        let slow = known.iter().filter(|x| **x).count();
        let busy = known.len() >= alert::ALL_SLOW_MIN && slow as f64 >= alert::ALL_SLOW_FRAC * known.len() as f64;
        if busy && self.level != Level::Busy {
            self.log(Event::simple(now, "busy", "line-busy"));
        }
        // 2. 逐條
        let mut switched = 0;
        let mut entered = self
            .routes
            .iter()
            .filter(|r| r.a.state == RouteState::Suspect && now.saturating_sub(r.a.since) < k.tick)
            .count();
        for i in 0..self.routes.len() {
            let r = &self.routes[i];
            if frozen[usize::from(r.v6())] {
                continue;
            }
            if busy && matches!(r.a.state, RouteState::Ok | RouteState::Suspect) {
                if r.a.state == RouteState::Suspect {
                    self.close_suspect(i, "line-busy", now);
                }
                continue;
            }
            let input = In {
                alert: self.cfg.alert,
                slow: r.slow_for(k.suspect, k.tick, now, false),
                severe: r.slow_for(k.severe_suspect, k.tick, now, true),
                first_slow: r.first_slow(k.suspect, now),
                clear_for: r.clear_for(now),
                used: used(r.net),
                held: held(r.net),
                alt_dead: r.a.alt.is_some_and(dead),
                can: self.quota.can_switch(&r.a, &k, switched, now),
                room: entered < alert::SUSPECT_PER_TICK,
            };
            let before = self.routes[i].a.clone();
            let acts = alert::step(&mut self.routes[i].a, &input, &k, now);
            for act in acts {
                match act {
                    Act::Hold(why) => {
                        switched += 1;
                        self.quota.switches = self.quota.switches.saturating_add(1);
                        let day = (now / 86_400) as u32;
                        let mut d = self.days.get(day);
                        d[1] = d[1].saturating_add(1);
                        self.days.set(day, d);
                        self.tally.switched += 1;
                        if before.switches.iter().any(|t| *t != 0 && now.saturating_sub(*t) < 600) {
                            self.tally.back_soon += 1;
                        }
                        out.hold.push((self.routes[i].net, why));
                    }
                    Act::NewNormal => {
                        let n = (alert::NEW_NORMAL_SECS / k.slot) as u32;
                        let slot = self.slot;
                        self.routes[i].new_normal(slot, n);
                        out.release.push(self.routes[i].net);
                    }
                    Act::Log(what) => {
                        entered += usize::from(what == "suspect");
                        self.note_act(i, what, &before, now);
                    }
                }
            }
        }
        // 3. 等級與縮短有效時間的名單
        let odd = self.routes.iter().filter(|r| r.a.abnormal()).count();
        let hinted = now < self.hint_until;
        self.level = match (busy, hinted || odd >= 2) {
            (true, _) => Level::Busy,
            (_, true) => Level::Watch,
            _ => Level::Calm,
        };
        self.short.clear();
        if self.cfg.alert && !busy {
            for i in 0..self.routes.len() {
                let r = &self.routes[i];
                if r.a.abnormal() && now < r.a.ttl_until {
                    self.short.push(r.net);
                    self.short.extend(r.a.alt);
                }
            }
            let global = hinted
                && now.saturating_sub(self.hint_from) < alert::TTL_GLOBAL_MAX_SECS
                && self.quota.ttl_global < alert::TTL_GLOBAL_DAY_SECS;
            if global {
                self.quota.ttl_global += dt;
                self.short.extend(self.routes.iter().filter(|r| !r.tw).map(|r| r.net));
            }
            self.short.sort_unstable();
            self.short.dedup();
        }
        self.short_until = now + k.tick * 4;
        out
    }

    fn close_suspect(&mut self, i: usize, why: &'static str, now: u64) {
        let before = std::mem::take(&mut self.routes[i].a);
        self.routes[i].a = Alert {
            switches: before.switches,
            mute_until: now + alert::MUTE_SECS,
            ..Default::default()
        };
        self.note_act(i, why, &before, now);
    }

    /// 狀態轉移：次數與事件紀錄
    fn note_act(&mut self, i: usize, what: &'static str, before: &Alert, now: u64) {
        let t = &mut self.tally;
        let n = match what {
            "suspect" => &mut t.suspect,
            "cleared" => &mut t.cleared,
            "line-busy" => &mut t.line_busy,
            "not-confirmed" => &mut t.not_confirmed,
            "degraded" => &mut t.degraded,
            "recovered" => &mut t.recovered,
            "new-normal" => &mut t.new_normal,
            _ => &mut t.hints,
        };
        if !matches!(what, "switch" | "flapping") {
            *n += 1;
        }
        let a = &self.routes[i].a;
        if what == "suspect" && a.severe {
            self.tally.severe += 1;
        }
        if what == "cleared" && before.severe && now.saturating_sub(before.since) < 180 {
            self.tally.severe_false += 1;
        }
        let r = &self.routes[i];
        let why = if what == "suspect" || what == "switch" || what == "degraded" || what == "flapping" {
            a.why
        } else {
            before.why
        };
        let reason = match (what, why) {
            ("line-busy" | "not-confirmed" | "cleared", _) => what,
            (_, alert::WHY_SPEED) => "speed",
            _ => "slow",
        };
        let to = a.confirm.and_then(|c| c.alt).filter(|_| what == "switch");
        let to_place = to.and_then(|ip| self.route(ip)).map_or([0; 3], |x| x.place);
        let e = Event {
            at: now,
            kind: match what {
                "cleared" | "not-confirmed" | "recovered" => "recover",
                "line-busy" => "busy",
                w => w,
            },
            reason,
            provider: r.provider,
            place: r.place,
            to_place,
            before: r.usual().map_or(0, enc),
            during: r.last().map_or(0, enc),
            site: r.site.clone(),
            node: Some(r.node),
            to,
        };
        self.log(e);
    }

    /// 收到外部提示：不改任何路線的狀態，只縮短鄰近國家節點的有效時間、各排一次確認
    pub(crate) fn ext_hint(&mut self, h: &ExtHint, now: u64) {
        if !self.on() || !self.cfg.alert {
            return;
        }
        self.quota.roll(now);
        let hit: Vec<usize> = match h {
            ExtHint::IspSlow { until } => {
                // 已經在留意中：只延長，不再排一次
                let active = now < self.hint_until;
                let until = (*until).min(now + 2 * alert::TTL_GLOBAL_MAX_SECS);
                if active {
                    self.hint_until = self.hint_until.max(until);
                    return;
                }
                if until <= now || !self.quota.use_ext(&self.k) {
                    return;
                }
                self.hint_until = until;
                self.hint_from = now;
                (0..self.routes.len()).filter(|i| !self.routes[*i].tw).collect()
            }
            ExtHint::ProviderStatus { provider } => {
                let l: Vec<usize> = (0..self.routes.len()).filter(|i| self.routes[*i].provider == provider).collect();
                if l.is_empty() || !self.quota.use_ext(&self.k) {
                    return;
                }
                l
            }
        };
        self.tally.hints += 1;
        let fresh = |r: &Route| now.saturating_sub(r.last_at) < 300;
        let hit: Vec<usize> = hit.into_iter().filter(|i| fresh(&self.routes[*i])).take(4).collect();
        for i in hit {
            self.routes[i].a.want = true;
        }
        let mut e = Event::simple(now, "ext", "isp");
        if let ExtHint::ProviderStatus { provider } = h {
            e.reason = "official";
            e.provider = crate::providers::get(provider).map_or(crate::providers::OTHER, |p| p.name);
        }
        self.log(e);
    }

    /// 大約用了多少記憶體（bytes）
    pub(crate) fn approx_bytes(&self) -> usize {
        std::mem::size_of::<LineWatch>()
            + self.routes.iter().map(Route::bytes).sum::<usize>()
            + self.tracked.iter().map(Tracked::bytes).sum::<usize>()
            + self
                .hist
                .iter()
                .map(|h| h.site.len() + 48 + h.days.capacity() * std::mem::size_of::<SiteDay>())
                .sum::<usize>()
            + self
                .speeds
                .iter()
                .map(|s| std::mem::size_of::<SpeedNode>() + s.ring.capacity() * 8)
                .sum::<usize>()
            + self.lat.iter().chain(&self.web).map(Ring::bytes).sum::<usize>()
            + self.parked.iter().map(|p| 48 + p.0.len() + p.2.bytes()).sum::<usize>()
            + self.turns.capacity() * 16
            + self.seen.1.capacity() * std::mem::size_of::<(IpAddr, bool, f64)>()
            + self.days.bytes()
            + self.down.bytes()
            + self.events.capacity() * std::mem::size_of::<Event>()
    }

    pub(crate) fn release_memory(&mut self) {
        for t in &mut self.tracked {
            t.detail = Vec::new();
        }
        self.parked = VecDeque::new();
    }
}

impl Meas {
    /// 網頁開始回應：連線＋握手＋第一個位元組（0.1 毫秒）；沒有量到、不正常的是 0
    fn web(&self) -> u16 {
        if self.conn || self.ms[2] == 0 || self.content != Content::Ok {
            return 0;
        }
        self.ms.iter().map(|x| u32::from(*x)).sum::<u32>().min(32_767) as u16
    }
}

/// 每小時、每天的中位數（由底下那一層算）。`step` 是最底下一格幾秒，剛寫進去的是第 `at` 格
fn roll_up(l: &mut [Ring<[u16; 3]>; 3], step: u64, at: u32) {
    let hour = (u64::from(at) * step / 3600) as u32;
    let per = (3600 / step) as u32;
    let mid = |r: &Ring<[u16; 3]>, from: u32, n: u32| {
        let mut out = [0u16; 3];
        for (i, o) in out.iter_mut().enumerate() {
            let mut v: Vec<u16> = (from..from + n).map(|x| r.get(x)[i]).filter(|x| *x != 0).collect();
            *o = median16(&mut v).unwrap_or(0);
        }
        out
    };
    let h = mid(&l[0], hour * per, per);
    l[1].set(hour, h);
    let d = mid(&l[1], hour / 24 * 24, 24);
    l[2].set(hour / 24, d);
}

impl Event {
    fn simple(at: u64, kind: &'static str, reason: &'static str) -> Event {
        Event {
            at,
            kind,
            reason,
            provider: "",
            place: [0; 3],
            to_place: [0; 3],
            before: 0,
            during: 0,
            site: None,
            node: None,
            to: None,
        }
    }
}

/// [`LineWatch::step`] 之後要做的
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Steps {
    /// 換走的路線與原因
    pub hold: Vec<(NetKey, u8)>,
    /// 當成新的平常：放掉因為變慢停著的
    pub release: Vec<NetKey>,
}
