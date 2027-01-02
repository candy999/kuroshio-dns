//! 外部公開資料：各家的官方狀態頁與 RIPE Atlas。
//!
//! 只讀公開、免金鑰的內容；一次只抓一個，每個來源有固定間隔、失敗逐次拉長、每天的總數有上限。
//! 這裡的資料只拿來顯示與提早檢查（[`ExtHint`]），要不要換節點由黑潮自己量的決定。
//!
//! 用法：主程式每 [`TICK_SECS`] 秒呼叫一次 [`ExtState::tick`]；大多數時候沒有到期的來源，馬上就回來。
//! 時間一律是 Unix 秒，輸出的 JSON 照其他 API 用毫秒

mod atlas;
pub mod formats;
pub(crate) mod scan;
mod sched;
pub mod sources;
#[cfg(test)]
mod tests;

pub use scan::Flow;
pub use sched::Fail;
pub use sources::{Kind, Source};

use atlas::{Atlas, Job};
use formats::{Incident, Out, Parse, Pop, Reading, State};
use kuroshio_cdn::linewatch::ExtHint;
use kuroshio_net::fetch::{self, Validators};
use sched::{Big, Rng, Sched};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tracing::{debug, info};

/// 狀態檔（相對於狀態目錄）：歷史、各來源的排程與 Atlas 的校準結果
pub const FILE: &str = "cdn/linewatch-ext.json";
/// 主程式多久呼叫一次 [`ExtState::tick`]。一次只抓一個，尖峰時一小時約 100 個請求，60 秒一次不夠用
pub const TICK_SECS: u64 = 20;

/// 一般機器、小機器多久讀一次狀態頁（秒）
const EVERY_CDN: [u64; 2] = [1800, 3600];
const EVERY_SVC: [u64; 2] = [3600, 7200];
/// Atlas：尖峰、其他時間
const EVERY_PEAK: [u64; 2] = [600, 900];
const EVERY_OFF: [u64; 2] = [1800, 3600];
/// 第一次讀取錯開在這段時間裡
const FIRST_SPREAD: u64 = 900;
/// 超過幾倍間隔沒有成功就是「不知道」
const STALE: u64 = 3;
/// 一天最多幾個請求（安全上限；照間隔算出來的正常量在這以下，見測試 `daily_request_count_within_table`）
const DAY_MAX: [u32; 2] = [2000, 1000];
/// 自己進入「懷疑」時補抓：一天最多幾輪
const ALERT_DAY: [u32; 2] = [6, 3];
/// 剛讀過的不補抓
const ALERT_FRESH: u64 = 120;
/// 連續幾個來源都連不上就當成自己的線路斷了，每 5 分鐘只試一個
const OFFLINE_STREAK: u32 = 3;
const OFFLINE_HOLD: u64 = 300;
/// WAN 變動後重新開始：一小時最多一次（PPPoE 一直重撥時不會每次都全部重抓）
const WAN_RESET_GAP: u64 = 3600;
/// 同一家業者的提示至少隔多久
const HINT_GAP: u64 = 3600;
/// 每日彙總保留幾天
const DAYS: usize = 31;
/// 一次讀取總共最多多久、每一步最多多久
const TOTAL_TIMEOUT: Duration = Duration::from_secs(40);
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const BLOCKED_NOTE: &str = "這條線路讀不到這個來源，一天試一次";
/// 大檔與 Atlas 的大小上限
const COMPONENTS_MAX: u64 = 256 * 1024;
const INCIDENTS_MAX_BYTES: u64 = 64 * 1024;
const ATLAS_MAX: u64 = 32 * 1024;
/// 每個請求的 TLS 握手＋標頭大約多少（估計值；標頭實測 0.3～2.8 KB）
const OVERHEAD: u64 = 6 * 1024;

/// 設定（`linewatch.*`）。`lite` 的 `"auto"` 由主程式換算好
#[derive(Debug, Clone, Default)]
pub struct ExtConfig {
    pub enabled: bool,
    pub lite: bool,
    pub status: bool,
    pub atlas: bool,
    /// 不讀的來源代號
    pub skip: Vec<String>,
    /// 尖峰時段（台灣時間的小時），沿用 `cdn.peak`
    pub peak: (u32, u32),
}

impl ExtConfig {
    /// `cfg` 是整份設定；沒寫的用預設
    pub fn from_config(cfg: &Value, lite: bool) -> ExtConfig {
        let on = |p: &str| cfg.pointer(p).and_then(Value::as_bool).unwrap_or(true);
        let hour = |p: &str, d: u64| cfg.pointer(p).and_then(Value::as_u64).filter(|h| *h <= 24).unwrap_or(d) as u32;
        let skip = cfg.pointer("/linewatch/external/skip").and_then(Value::as_array);
        ExtConfig {
            enabled: on("/linewatch/enabled"),
            lite,
            status: on("/linewatch/external/status"),
            atlas: on("/linewatch/external/atlas"),
            skip: skip.into_iter().flatten().filter_map(|s| s.as_str().map(str::to_string)).collect(),
            peak: (hour("/cdn/peak/startHour", 20), hour("/cdn/peak/endHour", 23)),
        }
    }

    fn is_peak(&self, now: u64) -> bool {
        let h = kuroshio_cdn::util::taipei_hour(now * 1000);
        let (a, b) = self.peak;
        if a <= b {
            (a..b).contains(&h)
        } else {
            h >= a || h < b
        }
    }
}

/// 折線圖的格子：`t0` 起（Unix 秒）、每格 `step` 秒、共 `n` 格
#[derive(Debug, Clone, Copy, Default)]
pub struct Grid {
    pub t0: u64,
    pub step: u64,
    pub n: usize,
}

/// 一個內建的網路服務（給 CDN 那一邊挑要量的網站）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub id: String,
    pub name: String,
    /// 網域（自己或子網域）；第一個是檢查用的首頁主機
    pub hosts: Vec<String>,
}

// ---- 抓取 ----

pub struct Req<'a> {
    pub url: &'a str,
    pub validators: &'a Validators,
    /// 大小上限（位元組）
    pub max: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Got {
    /// 收完，或收的那一端說夠了
    Done(Validators),
    NotModified,
    Failed(Fail, String),
}

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Sink<'a> = &'a mut (dyn FnMut(&[u8]) -> Flow + Send);

/// 對外抓取；測試換成假的
pub trait Fetcher: Send + Sync {
    /// 每收到一段就交給 `sink`，回 [`Flow::Stop`] 就不再下載
    fn fetch<'a>(&'a self, req: Req<'a>, sink: Sink<'a>) -> BoxFut<'a, Got>;
}

struct NetFetcher;

impl Fetcher for NetFetcher {
    fn fetch<'a>(&'a self, req: Req<'a>, sink: Sink<'a>) -> BoxFut<'a, Got> {
        Box::pin(async move {
            let mut enough = false;
            let get = fetch::get(req.url, req.validators, req.max, STEP_TIMEOUT, |c| {
                if sink(c) == Flow::Stop {
                    enough = true;
                    anyhow::bail!("不必再下載");
                }
                Ok(())
            });
            let r = tokio::time::timeout(TOTAL_TIMEOUT, get).await;
            match r {
                _ if enough => Got::Done(Validators::default()),
                Err(_) => Got::Failed(Fail::Net, "逾時".into()),
                Ok(Ok(fetch::Outcome::NotModified)) => Got::NotModified,
                Ok(Ok(fetch::Outcome::Done { validators, .. })) => Got::Done(validators),
                Ok(Err(e)) => {
                    let e = e.to_string();
                    // `fetch::get` 不是 200 時的錯誤是「HTTP 403」
                    let status = e.strip_prefix("HTTP ").and_then(|s| s.trim().parse().ok());
                    let f = match status {
                        Some(status) => Fail::Http { status, retry_after: None },
                        None => Fail::Net,
                    };
                    Got::Failed(f, e)
                }
            }
        })
    }
}

// ---- 狀態 ----

/// 每天各種狀態的分鐘數：正常、部分異常、嚴重、維護、不知道
type DayMin = [u16; 5];

fn bucket(s: State) -> usize {
    match s {
        State::Ok => 0,
        State::Minor => 1,
        State::Major | State::Critical => 2,
        State::Maint => 3,
        State::Unknown => 4,
    }
}

/// 從 1970-01-01（台灣時間）起的天數；每日彙總照台灣的日期分
fn day_of(now: u64) -> u32 {
    ((now + 8 * 3600) / 86400) as u32
}

fn day_start(day: u32) -> u64 {
    (day as u64 * 86400).saturating_sub(8 * 3600)
}

#[derive(Debug, Clone, Default)]
struct Days(VecDeque<(u32, DayMin)>);

impl Days {
    /// 把 `from`～`to` 記成 `s`，跨過半夜就分開記
    fn add(&mut self, from: u64, to: u64, s: State) {
        // 最多補 31 天（時鐘亂跳時不會跑很多圈）
        let mut t = from.max(to.saturating_sub(DAYS as u64 * 86400));
        while t < to {
            let d = day_of(t);
            let end = day_start(d + 1).min(to);
            // 用整點分鐘的差，每次的零頭不會一直丟掉
            let m = (end / 60 - t / 60) as u16;
            if self.0.back().is_none_or(|x| x.0 < d) {
                self.0.push_back((d, [0; 5]));
                while self.0.len() > DAYS {
                    self.0.pop_front();
                }
            }
            if let Some((_, v)) = self.0.iter_mut().rev().find(|x| x.0 == d) {
                v[bucket(s)] = (v[bucket(s)] + m).min(1440);
            }
            t = end;
        }
    }

    /// `first` 那天起 `n` 天，每天正常（含維護）的比例；分母不含「不知道」，沒有資料是 null
    fn ratios(&self, first: u32, n: usize) -> Vec<Option<f64>> {
        (0..n as u32)
            .map(|i| {
                let (_, v) = self.0.iter().find(|x| x.0 == first + i)?;
                let known: u32 = v[..4].iter().map(|&m| m as u32).sum();
                (known > 0).then(|| round4((v[0] + v[3]) as f64 / known as f64))
            })
            .collect()
    }

    fn to_json(&self) -> Value {
        self.0
            .iter()
            .map(|(d, v)| json!([d, v[0], v[1], v[2], v[3], v[4]]))
            .collect::<Vec<_>>()
            .into()
    }

    fn from_json(v: &Value, today: u32) -> Days {
        let mut out = VecDeque::new();
        for r in v.as_array().map(Vec::as_slice).unwrap_or_default() {
            let n: Vec<u64> = r.as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
            let [d, rest @ ..] = n.as_slice() else { continue };
            let Ok(m) = <[u64; 5]>::try_from(rest) else { continue };
            let d = *d as u32;
            // 依日期排好、不收未來的
            if d > today || out.back().is_some_and(|x: &(u32, DayMin)| x.0 >= d) {
                continue;
            }
            out.push_back((d, m.map(|x| x.min(1440) as u16)));
        }
        while out.len() > DAYS {
            out.pop_front();
        }
        Days(out)
    }
}

struct PopState {
    code: String,
    state: State,
    since: u64,
    days: Days,
}

struct Src {
    def: Source,
    /// 這個來源有在讀（設定開著、沒有被略過、有網址）
    on: bool,
    url: String,
    s: Sched,
    big: Big,
    state: State,
    since: u64,
    text: String,
    updated_at: String,
    pops: Vec<PopState>,
    incidents: Vec<Incident>,
    days: Days,
    hint_at: u64,
    error: String,
}

impl Src {
    fn every(&self, lite: bool) -> u64 {
        let min = if lite { self.def.every_min_lite } else { self.def.every_min };
        let d = match self.def.kind {
            Kind::Cdn => EVERY_CDN,
            Kind::Svc => EVERY_SVC,
        };
        min.map_or(d[lite as usize], |m| (m as u64).clamp(5, 1440) * 60)
    }

    fn stale(&self, now: u64, lite: bool) -> bool {
        self.s.last_ok == 0 || now > self.s.last_ok + STALE * self.every(lite)
    }

    /// 給人看的狀態：太久沒讀到就是「不知道」
    fn shown(&self, now: u64, lite: bool) -> State {
        if self.stale(now, lite) {
            State::Unknown
        } else {
            self.state
        }
    }

    /// 讀取的狀況
    fn health(&self, now: u64, lite: bool) -> &'static str {
        if !self.on {
            "off"
        } else if self.s.blocked() {
            "failing"
        } else if self.s.last_ok == 0 && self.s.fails < 3 {
            "pending"
        } else if self.s.fails >= 3 || self.stale(now, lite) {
            "failing"
        } else {
            "ok"
        }
    }

    /// 讀成功一次（含 304）：上次到這次的時間記在上次的狀態上
    fn account(&mut self, now: u64, lite: bool) {
        let from = self.s.last_ok;
        if from == 0 || now <= from {
            return;
        }
        let lost = self.stale(now, lite);
        let at = |s: State| if lost { State::Unknown } else { s };
        self.days.add(from, now, at(self.state));
        for p in &mut self.pops {
            p.days.add(from, now, at(p.state));
        }
    }

    /// 回傳：有沒有機房從正常變成不正常
    fn set_pops(&mut self, now: u64, new: Vec<Pop>) -> bool {
        let mut worse = false;
        for p in new {
            let since = p.since.filter(|&t| t <= now).unwrap_or(now);
            match self.pops.iter_mut().find(|x| x.code == p.code) {
                Some(x) if x.state != p.state => {
                    worse |= x.state == State::Ok && p.state > State::Ok;
                    (x.state, x.since) = (p.state, since);
                }
                Some(_) => {}
                None => self.pops.push(PopState {
                    code: p.code,
                    state: p.state,
                    since,
                    days: Days::default(),
                }),
            }
        }
        worse
    }

    /// 狀態從正常變差時給一個提示（同一家一小時最多一次）
    fn hint(&mut self, now: u64, worse: bool) -> Option<ExtHint> {
        let provider = self.def.provider.clone().filter(|_| self.def.kind == Kind::Cdn && worse)?;
        if self.hint_at != 0 && now < self.hint_at + HINT_GAP {
            return None;
        }
        self.hint_at = now;
        Some(ExtHint::ProviderStatus { provider })
    }
}

struct AtlasSrc {
    a: Atlas,
    s: Sched,
}

struct Inner {
    cfg: ExtConfig,
    chained: bool,
    /// 今天全部的流量用到八成了：先不讀
    saving: bool,
    srcs: Vec<Src>,
    atlas: AtlasSrc,
    /// 補抓：先抓這些
    urgent: VecDeque<usize>,
    day: u32,
    reqs: u32,
    bytes: u64,
    alerts: u32,
    streak: u32,
    hold_until: u64,
    wan_reset: u64,
    rng: Rng,
    busy: bool,
}

/// 外部資料的現況。可以放在 `Arc` 裡從任何地方讀；鎖只在算東西時拿，抓取時不拿
pub struct ExtState {
    fetcher: Arc<dyn Fetcher>,
    g: Mutex<Inner>,
}

/// 這一次要抓什麼
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Status(usize),
    Components(usize),
    Incidents(usize),
    Atlas(Job),
}

struct Plan {
    what: What,
    url: String,
    validators: Validators,
    max: u64,
    parser: Box<dyn Parse>,
    /// Atlas 換電信時，路上的那一個不算
    isp: Option<String>,
}

/// 被取消也會放掉「正在抓」
struct Busy<'a>(&'a ExtState);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.lock().busy = false;
    }
}

impl ExtState {
    /// `state`：[`FILE`] 上次存的內容
    pub fn new(cfg: ExtConfig, sources: Vec<Source>, state: Option<&Value>, now: u64) -> ExtState {
        use std::hash::{BuildHasher, Hasher};
        let seed = std::collections::hash_map::RandomState::new().build_hasher().finish();
        ExtState::with_fetcher(cfg, sources, state, now, Arc::new(NetFetcher), seed)
    }

    /// 指定抓取的實作與亂數種子（測試）
    pub fn with_fetcher(
        cfg: ExtConfig,
        sources: Vec<Source>,
        state: Option<&Value>,
        now: u64,
        fetcher: Arc<dyn Fetcher>,
        seed: u64,
    ) -> ExtState {
        let srcs = sources
            .into_iter()
            .map(|def| {
                let url = def.status_url();
                Src {
                    on: cfg.enabled && cfg.status && url.is_some() && !cfg.skip.contains(&def.id),
                    url: url.unwrap_or_default(),
                    def,
                    s: Sched::default(),
                    big: Big::default(),
                    state: State::Unknown,
                    since: 0,
                    text: String::new(),
                    updated_at: String::new(),
                    pops: Vec::new(),
                    incidents: Vec::new(),
                    days: Days::default(),
                    hint_at: 0,
                    error: String::new(),
                }
            })
            .collect();
        let mut g = Inner {
            cfg,
            chained: false,
            saving: false,
            srcs,
            atlas: AtlasSrc {
                a: Atlas::default(),
                s: Sched::default(),
            },
            urgent: VecDeque::new(),
            day: day_of(now),
            reqs: 0,
            bytes: 0,
            alerts: 0,
            streak: 0,
            hold_until: 0,
            wan_reset: 0,
            rng: Rng(seed),
            busy: false,
        };
        if let Some(v) = state {
            g.restore(v, now);
        }
        // 第一次錯開：上次排好的時間還沒到就照舊（一直重新啟動時不會每次都全部重抓）
        for i in 0..g.srcs.len() {
            if g.srcs[i].s.next <= now {
                g.srcs[i].s.next = now + g.rng.below(FIRST_SPREAD);
            }
        }
        if g.atlas.s.next <= now {
            g.atlas.s.next = now + g.rng.below(60);
        }
        ExtState { fetcher, g: Mutex::new(g) }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.g.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 每 [`TICK_SECS`] 秒呼叫一次：到期的挑一個抓（一次最多一個請求）。記憶體不足、還沒對時的時候不要呼叫
    #[allow(clippy::let_and_return)]
    pub async fn tick(&self, now: u64) -> Vec<ExtHint> {
        let plan = {
            let mut g = self.lock();
            if g.busy {
                return Vec::new();
            }
            let Some(p) = g.plan(now) else { return Vec::new() };
            g.busy = true;
            p
        };
        let _busy = Busy(self);
        let Plan {
            what,
            url,
            validators,
            max,
            mut parser,
            isp,
        } = plan;
        let (mut bytes, mut bad) = (0u64, None::<String>);
        let mut sink = |c: &[u8]| {
            bytes += c.len() as u64;
            if bytes > max {
                bad = Some("超過大小上限".into());
                return Flow::Stop;
            }
            parser.feed(c).unwrap_or_else(|e| {
                bad = Some(e.to_string());
                Flow::Stop
            })
        };
        let req = Req {
            url: &url,
            validators: &validators,
            max,
        };
        let got = self.fetcher.fetch(req, &mut sink).await;
        let r = match (got, bad) {
            (_, Some(e)) => Err((Fail::Body, e)),
            (Got::Failed(f, e), _) => Err((f, e)),
            (Got::NotModified, _) => Ok(None),
            (Got::Done(v), _) => parser.finish().map(|o| Some((o, v))).map_err(|e| (Fail::Body, e.to_string())),
        };
        // 先放掉鎖再放掉 `_busy`（它也要拿鎖），所以不能直接當成最後的值
        let hints = self.lock().apply(now, what, isp, bytes, r);
        hints
    }

    /// 自己量到變慢、進入「懷疑」時呼叫：補抓一輪 Atlas 與那一家的官方狀態，拿來說明原因。
    /// 抓取還是由之後的 [`tick`](Self::tick) 一個一個做；一天最多 6 輪（小機器 3 輪）
    pub fn note_alert(&self, now: u64, provider: Option<&str>) {
        let mut g = self.lock();
        g.roll(now);
        if g.alerts >= ALERT_DAY[g.lite() as usize] {
            return;
        }
        let mut any = false;
        let hit = g
            .srcs
            .iter()
            .position(|s| s.on && provider.is_some() && s.def.provider.as_deref() == provider);
        if let Some(i) = hit {
            let s = &g.srcs[i].s;
            // 正在退避的不插隊
            if s.fails == 0 && now >= s.last_try + ALERT_FRESH && !g.urgent.contains(&i) {
                g.urgent.push_back(i);
                any = true;
            }
        }
        if g.atlas_on() && g.atlas.a.ready() && g.atlas.s.fails == 0 && now >= g.atlas.a.last_round + ALERT_FRESH {
            any |= g.atlas.s.next > now;
            g.atlas.s.next = g.atlas.s.next.min(now);
        }
        g.alerts += any as u32;
    }

    /// 這台的電信群組（`observe::isp_group()`）與它的 ASN（`tw-ip.json` 的 `asns`，只用第一個）；`None` 就不用 Atlas。
    /// 一樣的話不做事，可以放心重複呼叫
    pub fn set_isp(&self, group: Option<&str>, asns: &[u32]) {
        let mut g = self.lock();
        if g.atlas.a.set_isp(group, asns.first().copied()) {
            g.atlas.s = Sched {
                reqs: g.atlas.s.reqs,
                bytes: g.atlas.s.bytes,
                ..Default::default()
            };
        }
    }

    /// 接在另一台黑潮後面：自己照讀，間隔改用小機器的
    pub fn set_chained(&self, on: bool) {
        self.lock().chained = on;
    }

    /// 今天全部的流量（`linewatch.dailyMB`）用到八成了：先不讀，換日之後再開始
    pub fn set_saving(&self, on: bool) {
        self.lock().saving = on;
    }

    /// 今天用了多少（位元組，含握手與標頭的估計）
    pub fn bytes_today(&self, now: u64) -> u64 {
        let mut g = self.lock();
        g.roll(now);
        g.bytes + g.reqs as u64 * OVERHEAD
    }

    /// WAN 變動：之前因為線路斷掉或被擋而拉長的等待重新開始（一小時最多一次）。電信有沒有換由 [`set_isp`](Self::set_isp) 告訴這裡
    pub fn wan_changed(&self, now: u64) {
        let mut g = self.lock();
        (g.streak, g.hold_until) = (0, 0);
        if g.wan_reset != 0 && now < g.wan_reset + WAN_RESET_GAP {
            return;
        }
        g.wan_reset = now;
        for i in 0..g.srcs.len() {
            let wait = g.rng.below(FIRST_SPREAD);
            let s = &mut g.srcs[i].s;
            if s.fails > 0 {
                (s.fails, s.forbidden, s.first_fail) = (0, 0, 0);
                s.next = s.next.min(now + wait);
            }
        }
        let s = &mut g.atlas.s;
        if s.fails > 0 {
            (s.fails, s.forbidden, s.first_fail) = (0, 0, 0);
            s.next = s.next.min(now + 60);
        }
    }

    /// 內建的網路服務清單（含沒有官方狀態頁、只由黑潮自己量的）
    pub fn services(&self) -> Vec<Service> {
        let g = self.lock();
        let svc = g.srcs.iter().filter(|s| s.def.kind == Kind::Svc);
        svc.map(|s| Service {
            id: s.def.id.clone(),
            name: s.def.name.clone(),
            hosts: s.def.hosts.clone(),
        })
        .collect()
    }

    /// 連續失敗超過一天的來源名稱（發現清單 `linewatch-source-failing`）
    pub fn failing_over_a_day(&self, now: u64) -> Vec<String> {
        let g = self.lock();
        let long = |s: &Sched| s.fails > 0 && now >= s.first_fail + 86400;
        let mut v: Vec<String> = g.srcs.iter().filter(|s| s.on && long(&s.s)).map(|s| s.def.name.clone()).collect();
        if g.atlas_on() && long(&g.atlas.s) {
            v.push("RIPE Atlas".into());
        }
        v
    }

    /// 公開頁的部分（規格 13 第 6.1 節）：從頭組出來，只放可以公開的欄位。
    ///
    /// - `grid`：`latency` 用的格子，`isp`（同電信到境外的延遲）照這個對齊；只有最近 24 小時有資料
    /// - `days`：另外附上最近幾天每天官方正常的比例（0＝不附）
    pub fn public_json(&self, now: u64, grid: Grid, days: usize) -> Value {
        let g = self.lock();
        if !g.cfg.enabled {
            return json!({ "enabled": false });
        }
        let lite = g.lite();
        let days = days.min(DAYS);
        let first = day_of(now) + 1 - days as u32;
        let hist = |o: &mut Value, d: &Days| {
            if days > 0 {
                o["days"] = json!({ "t0": ms(day_start(first)), "stepSec": 86400, "ok": d.ratios(first, days) });
            }
        };
        let official = |s: &Src| -> Value {
            if !s.on {
                return Value::Null;
            }
            let st = s.shown(now, lite);
            let known = st != State::Unknown;
            let mut o = json!({ "state": st.as_str(), "url": s.def.base });
            if known {
                o["since"] = json!(ms(s.since));
                o["text"] = json!(s.text);
            }
            // 從來沒讀到就沒有這個欄位：畫面分得出「還沒讀」與「太舊」
            if s.s.last_ok > 0 {
                o["ageSec"] = json!(now.saturating_sub(s.s.last_ok));
            }
            hist(&mut o, &s.days);
            o
        };
        let (mut services, mut cdn) = (Vec::new(), Vec::new());
        for s in &g.srcs {
            let mut o = json!({ "id": s.def.id, "name": s.def.name, "official": official(s) });
            if s.def.kind == Kind::Svc {
                services.push(o);
                continue;
            }
            let fresh = s.on && !s.stale(now, lite);
            let pop = |p: &PopState| {
                let st = if fresh { p.state } else { State::Unknown };
                let mut v = json!({ "code": p.code, "official": st.as_str() });
                if st > State::Ok {
                    v["officialDays"] = json!(now.saturating_sub(p.since) / 86400);
                }
                hist(&mut v, &p.days);
                v
            };
            let inc = |i: &Incident| json!({ "title": i.title, "since": i.since.map(ms) });
            // 跟 CDN 那一邊用同一個代號（`aws` 是 `cloudfront`），合併時對得起來
            if let Some(p) = &s.def.provider {
                o["id"] = json!(p);
            }
            o["pops"] = if s.on { s.pops.iter().map(pop).collect() } else { json!([]) };
            o["incidents"] = if fresh { s.incidents.iter().map(inc).collect() } else { json!([]) };
            cdn.push(o);
        }
        let row = |id: String, kind: &str, name: String, url: &str, every: u64, sc: &Sched, state: &str, note: &str| {
            let next = some_ms(sc.next).filter(|_| state != "off");
            json!({ "id": id, "kind": kind, "name": name, "url": url, "everySec": every, "lastOk": some_ms(sc.last_ok),
                    "nextTry": next, "state": state, "note": note })
        };
        let mut list = vec![row(
            "atlas".into(),
            "line",
            "RIPE Atlas".into(),
            "https://atlas.ripe.net/",
            g.atlas_every(now),
            &g.atlas.s,
            g.atlas_health(),
            g.atlas_note(),
        )];
        list.extend(g.srcs.iter().filter(|s| !s.url.is_empty()).map(|s| {
            row(
                format!("status:{}", s.def.id),
                if s.def.kind == Kind::Cdn { "cdn" } else { "svc" },
                format!("{} 狀態頁", s.def.name),
                s.def.base.as_deref().unwrap_or(""),
                s.every(lite),
                &s.s,
                s.health(now, lite),
                if s.on && s.s.blocked() { BLOCKED_NOTE } else { "" },
            )
        }));
        let n = g.atlas.a.probe_count();
        let note = g.atlas_on() && g.atlas.a.ready();
        let hold = EVERY_OFF[lite as usize];
        let isp = g.atlas.a.series(grid.t0, grid.step, grid.n.min(1000), hold);
        let isp: Vec<Option<f64>> = isp.into_iter().map(|v| v.map(one)).collect();
        json!({
            "enabled": true,
            "ispGroup": g.atlas.a.isp(),
            "isp": isp,
            "ispNote": note.then(|| format!(
                "同電信其他人到境外根伺服器的延遲（RIPE Atlas，{n} 台的中位數，兩個目的地取比較慢的）；不是同一個目的地，只看走勢")),
            "services": services,
            "cdn": cdn,
            "sources": list,
        })
    }

    /// `/api/linewatch` 與公開的那一份的 `ext`：每個來源的排程、失敗與流量。公開的（`admin` 是假的）不含錯誤原文
    /// （可能帶位址）與 RIPE Atlas 探測點的編號
    pub fn report_json(&self, now: u64, admin: bool) -> Value {
        let g = self.lock();
        let lite = g.lite();
        let row = |id: &str, name: &str, every: u64, s: &Sched, state: &str, error: &str| {
            json!({ "id": id, "name": name, "everySec": every, "state": state, "lastOk": some_ms(s.last_ok),
                    "lastTry": some_ms(s.last_try), "next": some_ms(s.next), "fails": s.fails,
                    "error": if admin { error } else { "" },
                    "etag": s.validators.etag.is_some(), "requestsToday": s.reqs,
                    "bytesToday": s.bytes as u64 + s.reqs as u64 * OVERHEAD })
        };
        let atlas = row("atlas", "RIPE Atlas", g.atlas_every(now), &g.atlas.s, g.atlas_health(), "");
        let srcs = g.srcs.iter().filter(|s| !s.url.is_empty()).map(|s| {
            let mut v = row(
                &format!("status:{}", s.def.id),
                &s.def.name,
                s.every(lite),
                &s.s,
                s.health(now, lite),
                &s.error,
            );
            if s.def.components {
                v["big"] = json!({ "today": s.big.today, "max": sched::BIG_DAY[lite as usize], "pending": s.big.pending,
                                   "lastOk": some_ms(s.big.last_ok), "fails": s.big.fails });
            }
            v
        });
        json!({
            "enabled": g.cfg.enabled, "lite": lite, "chained": g.chained,
            "offline": g.streak >= OFFLINE_STREAK, "saving": g.saving,
            "requestsToday": g.reqs, "requestsMax": DAY_MAX[lite as usize],
            "bytesToday": g.bytes + g.reqs as u64 * OVERHEAD,
            "alertsToday": g.alerts, "alertsMax": ALERT_DAY[lite as usize],
            "sources": std::iter::once(atlas).chain(srcs).collect::<Vec<_>>(),
            "atlas": if admin { g.atlas.a.admin(now) } else { Value::Null },
        })
    }

    /// `/api/status` 的 `linewatch.ext`
    pub fn status_json(&self, now: u64) -> Value {
        let g = self.lock();
        let lite = g.lite();
        let health = g.srcs.iter().map(|s| s.health(now, lite)).chain([g.atlas_health()]);
        let (mut ok, mut failing) = (0, 0);
        for h in health {
            ok += (h == "ok") as u32;
            failing += (h == "failing") as u32;
        }
        json!({ "enabled": g.cfg.enabled && (g.cfg.status || g.cfg.atlas), "ok": ok, "failing": failing })
    }

    /// 存檔的內容（[`FILE`]）
    pub fn snapshot(&self) -> Value {
        let g = self.lock();
        let v = |v: &Validators| json!([v.etag, v.last_modified]);
        let src = |s: &Src| {
            let pops: Vec<Value> = s
                .pops
                .iter()
                .map(|p| json!({ "code": p.code, "state": p.state.as_str(), "since": p.since, "days": p.days.to_json() }))
                .collect();
            let inc: Vec<Value> = s.incidents.iter().map(|i| json!([i.title, i.since])).collect();
            json!({ "id": s.def.id, "state": s.state.as_str(), "since": s.since, "text": s.text, "updatedAt": s.updated_at,
                    "lastOk": s.s.last_ok, "next": s.s.next, "fails": s.s.fails, "forbidden": s.s.forbidden,
                    "firstFail": s.s.first_fail, "v": v(&s.s.validators),
                    "big": { "last": s.big.last, "lastOk": s.big.last_ok, "today": s.big.today, "pending": s.big.pending,
                             "v": [v(&s.big.v[0]), v(&s.big.v[1])] },
                    "pops": pops, "incidents": inc, "days": s.days.to_json() })
        };
        // 沒讀過的不存
        let list: Vec<Value> = g.srcs.iter().filter(|s| s.s.last_ok > 0 || s.s.fails > 0).map(src).collect();
        json!({ "version": 1, "day": g.day, "requests": g.reqs, "bytes": g.bytes, "alerts": g.alerts, "sources": list, "atlas": g.atlas.a.snapshot() })
    }

    /// 讀回 [`snapshot`](Self::snapshot) 的內容（`new` 已經會做；備份還原時用）
    pub fn restore(&self, v: &Value, now: u64) {
        self.lock().restore(v, now);
    }
}

impl Inner {
    fn lite(&self) -> bool {
        self.cfg.lite || self.chained
    }

    fn atlas_on(&self) -> bool {
        self.cfg.enabled && self.cfg.atlas
    }

    fn atlas_every(&self, now: u64) -> u64 {
        let t = if self.cfg.is_peak(now) { EVERY_PEAK } else { EVERY_OFF };
        t[self.lite() as usize]
    }

    fn atlas_health(&self) -> &'static str {
        if !self.atlas_on() {
            "off"
        } else if self.atlas.s.fails >= 3 || self.atlas.s.blocked() {
            "failing"
        } else if self.atlas.s.last_ok == 0 && !self.atlas.a.ready() {
            "pending"
        } else {
            // 讀得到、但這家電信不適用也在這裡，原因寫在 `atlas_note`
            "ok"
        }
    }

    fn atlas_note(&self) -> &'static str {
        match self.atlas.a.state() {
            _ if !self.atlas_on() => "",
            _ if self.atlas.s.blocked() => BLOCKED_NOTE,
            "no-isp" => "還不知道這台是哪一家電信，先不讀",
            "too-few" => "這家電信的公開探測點不到 3 台，沒有外部對照",
            "no-route" => "找不到適合的出國量測，沒有外部對照",
            _ => "",
        }
    }

    /// 換日：每日計數歸零
    fn roll(&mut self, now: u64) {
        let d = day_of(now);
        if d == self.day {
            return;
        }
        self.day = d;
        (self.reqs, self.bytes, self.alerts) = (0, 0, 0);
        for s in &mut self.srcs {
            (s.s.reqs, s.s.bytes, s.big.today) = (0, 0, 0);
        }
        (self.atlas.s.reqs, self.atlas.s.bytes) = (0, 0);
    }

    /// 挑一個到期的。順序：Atlas 抓到一半的（同一輪要在同一段時間）→ 補抓的 → 到期最久的
    fn plan(&mut self, now: u64) -> Option<Plan> {
        self.roll(now);
        let lite = self.lite();
        if !self.cfg.enabled || self.saving || now < self.hold_until || self.reqs >= DAY_MAX[lite as usize] {
            return None;
        }
        if self.atlas_on() {
            if self.atlas.a.queue.is_empty() && now >= self.atlas.s.next {
                self.atlas.a.enqueue(now);
                // 沒有事要做（不知道電信、台數不夠）就晚一點再看；這一輪的間隔從排出來的時候算
                let idle = self.atlas.a.idle_until().filter(|_| self.atlas.a.queue.is_empty());
                let every = self.atlas_every(now);
                self.atlas.s.next = idle.unwrap_or(0).clamp(now + every, now + atlas::CALIBRATE_SECS);
                if !self.atlas.a.usable() {
                    self.atlas.s.next = now; // 知道電信之後馬上開始
                }
            }
            if let Some(j) = self.atlas.a.queue.pop_front() {
                return Some(self.start(now, What::Atlas(j)));
            }
        }
        if let Some(i) = self.urgent.pop_front() {
            return Some(self.start(now, What::Status(i)));
        }
        let left = day_start(self.day + 1).saturating_sub(now);
        let mut best: Option<(u64, What)> = None;
        for (i, s) in self.srcs.iter().enumerate().filter(|(_, s)| s.on) {
            let big = if s.big.second { What::Incidents(i) } else { What::Components(i) };
            let b = s.big.due_at(lite, left, now).map(|t| (t, big));
            for c in [Some((s.s.next, What::Status(i))), b].into_iter().flatten() {
                if c.0 <= now && best.is_none_or(|x| c.0 < x.0) {
                    best = Some(c);
                }
            }
        }
        best.map(|(_, w)| self.start(now, w))
    }

    fn start(&mut self, now: u64, what: What) -> Plan {
        self.reqs += 1;
        let sub = |s: &Src, p: &str| format!("{}/api/v2/{p}.json", s.def.base.as_deref().unwrap_or(""));
        let (url, validators, max, parser) = match what {
            What::Status(i) => {
                let s = &mut self.srcs[i];
                (s.s.last_try, s.s.reqs) = (now, s.s.reqs + 1);
                (
                    s.url.clone(),
                    s.s.validators.clone(),
                    s.def.max_bytes(),
                    formats::status_parser(&s.def, now),
                )
            }
            What::Components(i) => {
                let s = &mut self.srcs[i];
                s.big.begin(now);
                s.s.reqs += 1;
                let want = s.def.pop_list();
                (sub(s, "components"), s.big.v[0].clone(), COMPONENTS_MAX, formats::components(want))
            }
            What::Incidents(i) => {
                let s = &mut self.srcs[i];
                s.s.reqs += 1;
                let u = sub(s, "incidents/unresolved");
                (u, s.big.v[1].clone(), INCIDENTS_MAX_BYTES, formats::incidents())
            }
            What::Atlas(j) => {
                let s = &mut self.atlas.s;
                (s.last_try, s.reqs) = (now, s.reqs + 1);
                let p = if j == Job::List { formats::probes() } else { formats::latest() };
                (self.atlas.a.url(j), Validators::default(), ATLAS_MAX, p)
            }
        };
        Plan {
            what,
            url,
            validators,
            max,
            parser,
            isp: self.atlas.a.isp().map(str::to_string),
        }
    }

    fn apply(
        &mut self,
        now: u64,
        what: What,
        isp: Option<String>,
        bytes: u64,
        r: Result<Option<(Out, Validators)>, (Fail, String)>,
    ) -> Vec<ExtHint> {
        self.bytes += bytes;
        // 連續幾個來源都連不上＝自己斷線
        match &r {
            Err((Fail::Net, _)) => {
                self.streak += 1;
                if self.streak >= OFFLINE_STREAK {
                    if self.streak == OFFLINE_STREAK {
                        info!("線路與服務觀測：外部來源都連不上，先當成自己的線路斷了，每 5 分鐘試一個");
                    }
                    self.hold_until = now + OFFLINE_HOLD;
                }
            }
            _ => (self.streak, self.hold_until) = (0, 0),
        }
        let offline = self.streak >= OFFLINE_STREAK;
        let hint = match what {
            What::Atlas(job) => self.apply_atlas(now, job, isp, bytes, r, offline),
            What::Status(i) => self.apply_status(now, i, bytes, r, offline),
            What::Components(i) | What::Incidents(i) => self.apply_big(now, i, matches!(what, What::Incidents(_)), bytes, r),
        };
        hint.into_iter().collect()
    }

    fn apply_status(
        &mut self,
        now: u64,
        i: usize,
        bytes: u64,
        r: Result<Option<(Out, Validators)>, (Fail, String)>,
        offline: bool,
    ) -> Option<ExtHint> {
        let lite = self.lite();
        let s = &mut self.srcs[i];
        let every = s.every(lite);
        s.s.bytes = s.s.bytes.saturating_add(bytes as u32);
        let r = match r {
            // 手上沒有資料卻回「沒變」：下次不帶驗證資訊
            Ok(None) if s.state == State::Unknown => {
                s.s.validators = Validators::default();
                Err((Fail::Body, "沒有之前的內容".to_string()))
            }
            Ok(Some((Out::Status(r), v))) => Ok(Some((r, v))),
            Ok(Some(_)) => Err((Fail::Body, "內容不對".to_string())),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        match r {
            Err((f, e)) => {
                debug!("線路與服務觀測：{} 讀取失敗：{e}", s.def.name);
                s.error = formats::clean(&e);
                s.s.fail(now, every, f, offline);
                None
            }
            Ok(new) => {
                s.account(now, lite);
                let first = s.s.last_ok == 0;
                s.s.ok(now, every);
                if first {
                    // 第一次都擠在開頭 15 分鐘，第二次起錯開
                    s.s.next = now + every / 2 + self.rng.below(every / 2);
                }
                s.error.clear();
                let mut worse = false;
                if let Some((r, v)) = new {
                    s.s.validators = tidy(v);
                    worse = s.take_reading(now, r);
                } else if s.def.components {
                    s.big.changed(now, false, false);
                }
                s.hint(now, worse)
            }
        }
    }

    fn apply_big(
        &mut self,
        now: u64,
        i: usize,
        second: bool,
        bytes: u64,
        r: Result<Option<(Out, Validators)>, (Fail, String)>,
    ) -> Option<ExtHint> {
        let s = &mut self.srcs[i];
        s.s.bytes = s.s.bytes.saturating_add(bytes as u32);
        let mut worse = false;
        match r {
            Ok(Some((Out::Pops(p), v))) if !second => {
                s.big.v[0] = tidy(v);
                worse = s.set_pops(now, p);
            }
            Ok(Some((Out::Incidents(x), v))) if second => {
                s.big.v[1] = tidy(v);
                s.incidents = x;
            }
            Ok(None) => {}
            r => {
                let e = r.err().map_or("內容不對".into(), |e| e.1);
                debug!("線路與服務觀測：{} 的組件或事件讀取失敗：{e}", s.def.name);
                s.error = formats::clean(&e);
                s.big.failed();
                return None;
            }
        }
        if second {
            s.big.done(now);
        } else {
            s.big.second = true;
        }
        s.hint(now, worse)
    }

    fn apply_atlas(
        &mut self,
        now: u64,
        job: Job,
        isp: Option<String>,
        bytes: u64,
        r: Result<Option<(Out, Validators)>, (Fail, String)>,
        offline: bool,
    ) -> Option<ExtHint> {
        let every = self.atlas_every(now);
        let s = &mut self.atlas;
        s.s.bytes = s.s.bytes.saturating_add(bytes as u32);
        if s.a.isp() != isp.as_deref() {
            return None;
        }
        let next = s.s.next;
        match r {
            Ok(Some((Out::Probes(ids), _))) => {
                s.s.ok(now, every);
                s.a.on_list(now, ids);
                None
            }
            Ok(Some((Out::Latest(v), _))) => {
                s.s.ok(now, every);
                // 間隔從這一輪開始的時候算，不是從最後一個請求
                s.s.next = next;
                s.a.on_samples(now, job, &v)
            }
            r => {
                let f = r.err().map_or(Fail::Body, |e| e.0);
                // 校準時少一個候選沒關係，其他照做；被限制用量就不要再問
                let limited = matches!(f, Fail::Http { status: 403 | 429, .. });
                if matches!(job, Job::Calibrate(_)) && f != Fail::Net && !limited {
                    s.a.on_calibrate_failed(now);
                    return None;
                }
                if matches!(job, Job::Calibrate(_)) {
                    s.a.restart_calibration();
                }
                s.a.queue.clear();
                s.s.fail(now, every, f, offline);
                None
            }
        }
    }

    fn restore(&mut self, v: &Value, now: u64) {
        if v["version"].as_u64() != Some(1) {
            return;
        }
        let today = day_of(now);
        let same_day = v["day"].as_u64() == Some(today as u64);
        let count = |x: &Value| if same_day { x.as_u64().unwrap_or(0) as u32 } else { 0 };
        (self.day, self.reqs, self.alerts) = (today, count(&v["requests"]), count(&v["alerts"]));
        self.bytes = if same_day { v["bytes"].as_u64().unwrap_or(0) } else { 0 };
        // 存檔的時間如果在未來（時鐘調過），一律當成現在以前
        let past = |x: &Value| x.as_u64().unwrap_or(0).min(now);
        let text = |x: &Value| formats::clean(x.as_str().unwrap_or(""));
        let val = |x: &Value| {
            let s = |i: usize| x[i].as_str().map(str::to_string);
            tidy(Validators {
                etag: s(0),
                last_modified: s(1),
            })
        };
        for r in v["sources"].as_array().into_iter().flatten() {
            let Some(s) = self.srcs.iter_mut().find(|s| r["id"].as_str() == Some(&s.def.id)) else {
                continue;
            };
            s.state = State::parse(r["state"].as_str().unwrap_or(""));
            s.since = past(&r["since"]);
            s.text = text(&r["text"]);
            s.updated_at = r["updatedAt"].as_str().unwrap_or("").chars().take(40).collect();
            s.s = Sched {
                last_ok: past(&r["lastOk"]),
                // 一天以上的等待不會是這裡排的
                next: r["next"].as_u64().filter(|&t| t <= now + 86400).unwrap_or(0),
                fails: r["fails"].as_u64().unwrap_or(0).min(100) as u32,
                forbidden: r["forbidden"].as_u64().unwrap_or(0).min(100) as u32,
                first_fail: past(&r["firstFail"]),
                validators: val(&r["v"]),
                ..Default::default()
            };
            let b = &r["big"];
            s.big = Big {
                last: past(&b["last"]),
                last_ok: past(&b["lastOk"]),
                today: count(&b["today"]),
                pending: b["pending"].as_bool().unwrap_or(false),
                v: [val(&b["v"][0]), val(&b["v"][1])],
                ..Default::default()
            };
            s.days = Days::from_json(&r["days"], today);
            s.incidents = r["incidents"]
                .as_array()
                .into_iter()
                .flatten()
                .take(formats::INCIDENTS_MAX)
                .map(|i| Incident {
                    title: text(&i[0]),
                    since: i[1].as_u64(),
                })
                .collect();
            s.pops.clear();
            for p in r["pops"].as_array().into_iter().flatten().take(formats::POPS_MAX) {
                let code = p["code"].as_str().unwrap_or("");
                if s.def.pops.contains_key(code) {
                    s.pops.push(PopState {
                        code: code.to_string(),
                        state: State::parse(p["state"].as_str().unwrap_or("")),
                        since: past(&p["since"]),
                        days: Days::from_json(&p["days"], today),
                    });
                }
            }
        }
        self.atlas.a.restore(&v["atlas"], now);
    }
}

impl Src {
    /// 收下新的狀態；回傳整體或機房有沒有從正常變差
    fn take_reading(&mut self, now: u64, r: Reading) -> bool {
        let known = self.state != State::Unknown;
        // 維護本來就排好的，不算變差
        let mut worse = known && self.state < State::Minor && r.state >= State::Minor;
        if self.def.components {
            let changed = r.updated_at != self.updated_at || r.state != self.state;
            self.big.changed(now, changed, worse);
        }
        if r.state != self.state {
            // 第一次就看到不正常：用事件開始的時間
            let begin = r.incidents.iter().filter_map(|i| i.since).max().filter(|&t| t <= now && !known);
            (self.state, self.since) = (r.state, begin.unwrap_or(now));
        }
        self.text = r.text;
        self.updated_at = r.updated_at;
        if !self.def.components {
            worse |= self.set_pops(now, r.pops);
            self.incidents = r.incidents;
        }
        worse
    }
}

/// ETag 與日期會放回請求標頭：太長或有奇怪字元的不留
fn tidy(v: Validators) -> Validators {
    let ok = |s: &String| s.len() <= 256 && s.bytes().all(|b| (0x20..0x7F).contains(&b));
    Validators {
        etag: v.etag.filter(ok),
        last_modified: v.last_modified.filter(ok),
    }
}

fn ms(t: u64) -> u64 {
    t * 1000
}

fn some_ms(t: u64) -> Option<u64> {
    (t > 0).then(|| ms(t))
}

/// 小數一位
fn one(v: f32) -> f64 {
    (v as f64 * 10.0).round() / 10.0
}

fn round4(v: f64) -> f64 {
    (v * 10000.0).round() / 10000.0
}
