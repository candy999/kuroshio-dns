//! 網頁回應檢查（3.8.0，規格 13 第 9 節）：延遲變短，網頁有沒有跟著變快。
//!
//! 只用來**擋掉**「延遲低、但節點回主機很慢」的節點，不用來排名。全部是純邏輯：不連網路、時間由呼叫端傳入。
//!
//! 接法（`ecs.rs` 驗證候選之後）：
//!
//! ```text
//! 1. 選候選：[`WebCheck::blocked`] 為真的先排到後面；都被擋就照 [`choose`]（不會變成沒有答案）。
//! 2. 驗證時既有的兩次 HTTPS（原本、候選）各做成一個 [`Shot`]，不用另外連線。
//! 3. let mut c = Check::new(原本, 候選, 候選在不在台灣級距, static_path(..).is_some());
//! 4. while let Some(s) = c.next() {
//!        if 第一次進來 && !web.start(lite, now) { c.stop(); break }   // 今天的名額用完：當成沒比過
//!        等 s.wait_ms；依 s.order 先後各量一次 s.page（只收標頭），c.add(..)；web.spend(收到的位元組)
//!    }
//! 5. match c.outcome().verdict
//!      Pass    → web.passed(網站, 節點)，採用
//!      Veto    → web.slow(..) 回 true 就不採用（換過去之後的複查要連續兩次才算）
//!      Unknown → 照只看延遲的方式採用，標成「還沒比過網頁回應」
//! ```
//!
//! 換回原本節點的三種理由（握手比較慢、路線變慢、網頁變慢）由 [`hold`] 一起決定，各自的到期時間不互相取消。

use crate::pools::net_key;
use kuroshio_net::probe::{ProbeResult, Timing};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;

// ============================================================ 門檻（都是起始值，等補測的後續資料定案）

/// 慢多少才否決：比例與毫秒都要超過
pub const SLOW_RATIO: f64 = 1.25;
pub const SLOW_ABS_MS: f64 = 60.0;
/// 第一次（驗證時的兩次連線）慢多少就要重量。比否決寬：這裡放過的就沒有機會再看了
pub const FIRST_RATIO: f64 = 1.15;
pub const FIRST_ABS_MS: f64 = 30.0;
/// 連線超過這麼久：第一個封包掉了、系統 1 秒後重送，不是節點慢，這一次不算
pub const RESEND_MS: f64 = 900.0;
/// 看起來慢之後：每一輪前等多久、量幾輪、兩邊各至少幾次有效
pub const WAIT_MS: u64 = 2_000;
pub const ROUNDS: u8 = 3;
pub const MIN_VALID: usize = 2;

/// 每天最多幾個網站要重量、最多用多少流量（KiB）；[0]＝一般、[1]＝小機器
pub const DAY_SITES: [u16; 2] = [200, 30];
pub const DAY_KB: [u32; 2] = [20 * 1024, 5 * 1024];

/// 否決記多久：第一次 1 天，連續否決加倍，最長 7 天
pub const VETO_SECS: u32 = 86_400;
pub const VETO_MAX_SECS: u32 = 7 * 86_400;
/// 換過去之後的複查：第一次慢隔多久以上的第二次才算、多久沒有第二次就作廢
pub const CONFIRM_GAP_SECS: u32 = 600;
pub const CONFIRM_TTL_SECS: u32 = 2 * 86_400;
/// 最多記幾筆（網站＋節點網段）；[0]＝一般、[1]＝小機器
pub const ROWS: [usize; 2] = [512, 128];
/// 存檔的大小上限與版本
const SNAPSHOT_MAX: usize = 128 * 1024;
const VERSION: u64 = 1;

// ============================================================ 一次量測

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Orig,
    Cand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    /// 首頁裡的一個靜態檔
    Static,
}

/// 一次請求：分段時間與狀態碼（沒有收到回應是 0）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Shot {
    pub t: Timing,
    pub status: u16,
}

impl From<&ProbeResult> for Shot {
    fn from(r: &ProbeResult) -> Shot {
        Shot {
            t: r.timing,
            status: if r.ok { r.status } else { 0 },
        }
    }
}

impl Shot {
    /// 可以拿來比時間的數字：（合計，開始回應）
    fn times(&self) -> Option<(f64, f64)> {
        let t = self.t;
        let sane = [t.connect_ms, t.tls_ms, t.ttfb_ms].iter().all(|x| x.is_finite() && *x >= 0.0);
        let status = (200..500).contains(&self.status) && !matches!(self.status, 403 | 429);
        (sane && status && t.connect_ms <= RESEND_MS).then_some(())?;
        Some((t.request_ms()?, t.ttfb_ms))
    }
}

/// 一邊的代表數字：（合計，開始回應）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pace {
    pub total_ms: f64,
    pub ttfb_ms: f64,
}

impl Pace {
    /// 合計或開始回應，有一個慢這麼多
    fn slower_by(&self, orig: &Pace, ratio: f64, abs_ms: f64) -> bool {
        let slow = |c: f64, o: f64| c > o * ratio && c - o > abs_ms;
        slow(self.total_ms, orig.total_ms) || slow(self.ttfb_ms, orig.ttfb_ms)
    }

    fn slower_than(&self, orig: &Pace) -> bool {
        self.slower_by(orig, SLOW_RATIO, SLOW_ABS_MS)
    }
}

/// 幾輪的量測：（原本的中位數，候選最快的一次）。
/// 用最快的比中位數：同一個節點自己比自己，3 次中位數的誤判是這個做法的好幾倍（見測試）。
/// 只算跟原本第一個有效的狀態碼一樣的
fn paces(orig: &[Shot], cand: &[Shot]) -> Option<(Pace, Pace)> {
    let status = orig.iter().find(|s| s.times().is_some())?.status;
    let pick = |v: &[Shot]| -> Option<Vec<(f64, f64)>> {
        let v: Vec<_> = v.iter().filter(|s| s.status == status).filter_map(Shot::times).collect();
        (v.len() >= MIN_VALID).then_some(v)
    };
    let (o, c) = (pick(orig)?, pick(cand)?);
    let col = |v: &[(f64, f64)], ttfb: bool| -> Vec<f64> { v.iter().map(|x| if ttfb { x.1 } else { x.0 }).collect() };
    let min = |v: Vec<f64>| v.into_iter().fold(f64::INFINITY, f64::min);
    Some((
        Pace {
            total_ms: median(col(&o, false)),
            ttfb_ms: median(col(&o, true)),
        },
        Pace {
            total_ms: min(col(&c, false)),
            ttfb_ms: min(col(&c, true)),
        },
    ))
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    let n = v.len();
    match n {
        0 => f64::NAN,
        _ if n % 2 == 1 => v[n / 2],
        _ => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

// ============================================================ 一次檢查

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Veto,
    /// 沒比過：照只看延遲的方式處理，不可以當成不通過
    Unknown,
}

/// 為什麼是這個結論（後台顯示用）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// 第一次就不慢
    First,
    /// 重量之後不慢
    Retested,
    /// 首頁慢、靜態檔不慢
    StaticFine,
    /// 首頁慢，但候選在台灣、沒有靜態檔可以比
    Taiwan,
    /// 比原本慢
    Slow,
    /// 兩邊的狀態碼不同、被擋、或沒有時間
    NotComparable,
    /// 有效的次數不夠
    TooFew,
    /// 今天的名額用完，或中途停掉
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Outcome {
    pub verdict: Verdict,
    pub why: Why,
    /// 首頁的（原本，候選）；沒比過是 None
    pub home: Pair,
}

/// 接下來要量的一輪
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub page: Page,
    /// 這一輪先量誰（輪流，避免固定誰先誰後）
    pub order: [Side; 2],
    pub wait_ms: u64,
}

/// 一個候選的檢查。大部分的網站用驗證時的那兩次連線就有結論，不多連線
#[derive(Debug, Clone)]
pub struct Check {
    taiwan: bool,
    has_static: bool,
    first: Pair,
    /// [首頁, 靜態檔] × [原本, 候選]
    shots: [[Vec<Shot>; 2]; 2],
    /// 各量了幾輪
    rounds: [u8; 2],
    done: Option<Outcome>,
}

/// （原本，候選）
type Pair = Option<(Pace, Pace)>;

impl Check {
    /// `taiwan`：候選的延遲在台灣級距。`has_static`：找得到可以比的靜態檔
    pub fn new(orig: Shot, cand: Shot, taiwan: bool, has_static: bool) -> Check {
        let mut c = Check {
            taiwan,
            has_static,
            first: None,
            shots: Default::default(),
            rounds: [0, 0],
            done: None,
        };
        // 掉包重送是偶發的，值得再量；其他比不了的（被擋、狀態碼不同、沒有時間）再量也一樣
        let resend = |s: &Shot| s.t.connect_ms > RESEND_MS;
        match (orig.times(), cand.times()) {
            (Some(o), Some(k)) if orig.status == cand.status => {
                let p = |x: (f64, f64)| Pace {
                    total_ms: x.0,
                    ttfb_ms: x.1,
                };
                c.first = Some((p(o), p(k)));
                if !p(k).slower_by(&p(o), FIRST_RATIO, FIRST_ABS_MS) {
                    c.end(Verdict::Pass, Why::First, c.first);
                }
            }
            _ if resend(&orig) || resend(&cand) => {}
            _ => c.end(Verdict::Unknown, Why::NotComparable, None),
        }
        c
    }

    fn end(&mut self, verdict: Verdict, why: Why, home: Pair) {
        self.done = Some(Outcome { verdict, why, home });
    }

    /// 下一輪要量什麼；有結論了回 None
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Step> {
        if self.done.is_some() {
            return None;
        }
        let page = if self.rounds[0] < ROUNDS { Page::Home } else { Page::Static };
        let n = &mut self.rounds[page as usize];
        // 驗證時先量原本的，所以重量從候選開始
        let order = if n.is_multiple_of(2) {
            [Side::Cand, Side::Orig]
        } else {
            [Side::Orig, Side::Cand]
        };
        *n += 1;
        Some(Step {
            page,
            order,
            wait_ms: WAIT_MS,
        })
    }

    /// 記一次量測。一輪的兩次都記完才會下結論
    pub fn add(&mut self, page: Page, side: Side, shot: Shot) {
        if self.done.is_some() {
            return;
        }
        let p = page as usize;
        self.shots[p][side as usize].push(shot);
        let full = self.shots[p].iter().all(|v| v.len() >= usize::from(ROUNDS));
        if !full {
            return;
        }
        let got = paces(&self.shots[p][0], &self.shots[p][1]);
        match page {
            Page::Home => match got {
                None => self.end(Verdict::Unknown, Why::TooFew, None),
                Some((o, c)) if !c.slower_than(&o) => self.end(Verdict::Pass, Why::Retested, got),
                // 網頁大部分是圖片與程式檔：首頁慢、靜態檔不慢的不否決
                Some(_) if self.has_static => {}
                Some(_) if self.taiwan => self.end(Verdict::Pass, Why::Taiwan, got),
                Some(_) => self.end(Verdict::Veto, Why::Slow, got),
            },
            Page::Static => {
                let home = paces(&self.shots[0][0], &self.shots[0][1]);
                match got {
                    Some((o, c)) if !c.slower_than(&o) => self.end(Verdict::Pass, Why::StaticFine, home),
                    // 靜態檔比不出來：跟沒有靜態檔一樣
                    None if self.taiwan => self.end(Verdict::Pass, Why::Taiwan, home),
                    _ => self.end(Verdict::Veto, Why::Slow, home),
                }
            }
        }
    }

    /// 不量了（名額用完、正在忙、關機）：當成沒比過
    pub fn stop(&mut self) {
        if self.done.is_none() {
            self.end(Verdict::Unknown, Why::Stopped, self.first);
        }
    }

    /// 結論；還沒量完就是沒比過
    pub fn outcome(&self) -> Outcome {
        self.done.unwrap_or(Outcome {
            verdict: Verdict::Unknown,
            why: Why::Stopped,
            home: self.first,
        })
    }
}

/// 從首頁開頭找一個同網站的靜態檔路徑（沒有就 None）。內容不可信：只收同主機、不帶參數、字元單純的路徑
pub fn static_path(host: &str, body: &str) -> Option<String> {
    const EXT: [&str; 8] = [".css", ".js", ".png", ".jpg", ".svg", ".webp", ".ico", ".woff2"];
    body.split(['"', '\'']).find_map(|s| {
        let p = match s.strip_prefix("https:").unwrap_or(s).strip_prefix("//") {
            Some(r) => {
                let (h, p) = r.split_at(r.find('/')?);
                h.eq_ignore_ascii_case(host).then_some(p)?
            }
            None => s,
        };
        let ok = p.starts_with('/')
            && !p.starts_with("//")
            && p.len() <= 200
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
            && !p.contains("..")
            && EXT.iter().any(|e| p.ends_with(e));
        ok.then(|| p.to_string())
    })
}

// ============================================================ 換不換的優先順序

/// 一個節點現在被哪些理由停用（Unix 秒；0＝沒有）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Holds {
    /// 連不上、憑證不符、回錯誤
    pub broken: bool,
    /// 握手比原本慢（`reach::slower_than`）
    pub handshake: u64,
    /// 路線狀態機換走了（線路觀測）；沒有固定期限、由它自己恢復的填 `u64::MAX`
    pub route: u64,
    /// 網頁比原本慢（[`WebCheck::until`]）
    pub web: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldWhy {
    Broken,
    Handshake,
    Route,
    Web,
}

/// 能不能用。節點壞掉最優先；其他的取最晚到期的那一個，所以一個理由先到期不會讓節點提早回來
pub fn hold(h: &Holds, now: u64) -> Option<(HoldWhy, u64)> {
    if h.broken {
        return Some((HoldWhy::Broken, u64::MAX));
    }
    [(HoldWhy::Route, h.route), (HoldWhy::Web, h.web), (HoldWhy::Handshake, h.handshake)]
        .into_iter()
        .filter(|x| x.1 > now)
        .reduce(|a, b| if b.1 > a.1 { b } else { a })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// 第幾個候選
    Cand(usize),
    /// 用原本的答案
    Orig,
}

/// 選一個給裝置。`cands` 照偏好排好。
/// 沒被停用的 → 原本的（沒壞的話）→ 停用中但沒壞的（最早到期的）→ 原本的。一定有答案
pub fn choose(cands: &[Holds], orig_broken: bool, now: u64) -> Choice {
    let held: Vec<_> = cands.iter().map(|h| hold(h, now)).collect();
    if let Some(i) = held.iter().position(Option::is_none) {
        return Choice::Cand(i);
    }
    if !orig_broken {
        return Choice::Orig;
    }
    held.iter()
        .enumerate()
        .filter_map(|(i, h)| h.filter(|x| x.0 != HoldWhy::Broken).map(|x| (i, x.1)))
        .min_by_key(|x| x.1)
        .map_or(Choice::Orig, |x| Choice::Cand(x.0))
}

// ============================================================ 名額與否決紀錄（要存檔）

/// 一筆否決：網站＋節點的網段
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    site: Arc<str>,
    v6: bool,
    net: u128,
    /// 最近一次慢的時間
    at: u32,
    /// 停用到什麼時候（0＝複查第一次慢，還沒確認）
    until: u32,
    /// 連續否決幾次
    n: u8,
}

/// 每天的名額、否決過的節點。在狀態鎖裡用
#[derive(Debug, Clone, Default)]
pub struct WebCheck {
    day: u32,
    sites: u16,
    kb: u32,
    rows: Vec<Row>,
}

fn secs(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}

fn length(n: u8) -> u32 {
    VETO_SECS.saturating_mul(1 << u32::from(n.clamp(1, 4) - 1)).min(VETO_MAX_SECS)
}

impl Row {
    fn is(&self, site: &str, ip: IpAddr) -> bool {
        &*self.site == site && self.v6 == ip.is_ipv6() && net_key(ip) == Some(self.net)
    }

    /// 停用中。剩下的時間比最長的還長＝系統時間被往回調過，那一筆不算
    fn active(&self, now: u32) -> bool {
        self.until > now && self.until - now <= VETO_MAX_SECS
    }

    /// 還有用：停用中，或剛到期（下一次否決要知道是不是連續的）、還在等第二次
    fn alive(&self, now: u32) -> bool {
        if self.at > now.saturating_add(CONFIRM_GAP_SECS) {
            return false;
        }
        let keep = if self.until == 0 { CONFIRM_TTL_SECS } else { VETO_MAX_SECS };
        self.active(now) || now.saturating_sub(self.at.max(self.until)) < keep
    }
}

impl WebCheck {
    /// 換日歸零。系統時間小幅往回（跨過午夜又校正回來）不重給名額；差超過一天才重新算
    fn roll(&mut self, now: u64) {
        let day = (now / 86_400) as u32;
        if day > self.day || self.day - day > 1 {
            *self = WebCheck {
                day,
                rows: std::mem::take(&mut self.rows),
                ..Default::default()
            };
        }
    }

    /// 要開始重量一個網站：還有名額就用掉一個
    pub fn start(&mut self, lite: bool, now: u64) -> bool {
        self.roll(now);
        let i = usize::from(lite);
        let ok = self.sites < DAY_SITES[i] && self.kb < DAY_KB[i];
        self.sites += u16::from(ok);
        ok
    }

    /// 重量用掉的流量（含握手）
    pub fn spend(&mut self, bytes: u64, now: u64) {
        self.roll(now);
        self.kb = self.kb.saturating_add(u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX));
    }

    /// 這個網站不用這個節點（同網段）到什麼時候；沒有回 0
    pub fn until(&self, site: &str, ip: IpAddr, now: u64) -> u64 {
        let now = secs(now);
        self.rows
            .iter()
            .find(|r| r.is(site, ip) && r.active(now))
            .map_or(0, |r| u64::from(r.until))
    }

    pub fn blocked(&self, site: &str, ip: IpAddr, now: u64) -> bool {
        self.until(site, ip, now) != 0
    }

    /// 比過、沒有比較慢：連續次數重新算。停用中的不提早解除
    pub fn passed(&mut self, site: &str, ip: IpAddr, now: u64) {
        let now = secs(now);
        self.rows.retain(|r| !r.is(site, ip) || r.active(now));
    }

    /// 比過、比較慢。回 true＝不要用這個節點。
    /// `serving`：已經換過去了（複查）。這時要連續兩次、隔 10 分鐘以上才算，避免來回切換
    pub fn slow(&mut self, site: &str, ip: IpAddr, serving: bool, lite: bool, now: u64) -> bool {
        let Some(net) = net_key(ip) else { return false };
        let now = secs(now);
        self.rows.retain(|r| r.alive(now));
        let i = self.rows.iter().position(|r| r.is(site, ip));
        if let Some(r) = i.map(|i| &mut self.rows[i]) {
            if r.active(now) {
                return true;
            }
            let waiting = r.until == 0;
            if serving && waiting && now.saturating_sub(r.at) < CONFIRM_GAP_SECS {
                return false;
            }
            if !serving || waiting {
                r.n = r.n.saturating_add(1);
                r.until = now.saturating_add(length(r.n));
                r.at = now;
                return true;
            }
            // 停用到期後又換過去、第一次慢：留著次數，等第二次
            (r.at, r.until) = (now, 0);
            return false;
        }
        while self.rows.len() >= ROWS[usize::from(lite)] {
            let Some(old) = self
                .rows
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| (r.active(now), r.until.max(r.at)))
                .map(|x| x.0)
            else {
                break;
            };
            self.rows.swap_remove(old);
        }
        self.rows.push(Row {
            site: site.into(),
            v6: ip.is_ipv6(),
            net,
            at: now,
            until: if serving { 0 } else { now.saturating_add(length(1)) },
            n: u8::from(!serving),
        });
        !serving
    }

    /// 後台：今天用了幾個網站、多少流量、停用中幾個
    pub fn status(&self, lite: bool, now: u64) -> Value {
        let i = usize::from(lite);
        let mut c = WebCheck {
            day: self.day,
            sites: self.sites,
            kb: self.kb,
            rows: Vec::new(),
        };
        c.roll(now);
        json!({ "sitesToday": c.sites, "sitesMax": DAY_SITES[i], "kbToday": c.kb, "kbMax": DAY_KB[i],
                "vetoed": self.rows.iter().filter(|r| r.active(secs(now))).count() })
    }

    pub fn snapshot(&self, now: u64) -> Vec<u8> {
        let n = secs(now);
        let rows: Vec<Value> = self
            .rows
            .iter()
            .filter(|r| r.alive(n))
            .map(|r| json!([&*r.site, if r.v6 { 6 } else { 4 }, format!("{:x}", r.net), r.at, r.until, r.n]))
            .collect();
        serde_json::to_vec(&json!({ "v": VERSION, "day": self.day, "sites": self.sites, "kb": self.kb, "rows": rows })).unwrap_or_default()
    }

    /// 讀存檔。整份看不懂、太大、版本比較新就從空的開始；壞掉的一筆只略過那一筆
    pub fn restore(bytes: &[u8], lite: bool, now: u64) -> WebCheck {
        let mut w = WebCheck::default();
        if bytes.len() > SNAPSHOT_MAX {
            return w;
        }
        let Ok(v) = serde_json::from_slice::<Value>(bytes) else { return w };
        if v["v"].as_u64() != Some(VERSION) {
            return w;
        }
        let int = |x: &Value| x.as_u64().and_then(|x| u32::try_from(x).ok());
        w.day = int(&v["day"]).unwrap_or(0);
        w.sites = int(&v["sites"]).and_then(|x| u16::try_from(x).ok()).unwrap_or(0);
        w.kb = int(&v["kb"]).unwrap_or(0);
        let n = secs(now);
        for r in v["rows"].as_array().into_iter().flatten() {
            let row = (|| {
                let site = r[0].as_str().filter(|s| !s.is_empty() && s.len() <= 253)?;
                let v6 = match r[1].as_u64()? {
                    4 => false,
                    6 => true,
                    _ => return None,
                };
                Some(Row {
                    site: site.into(),
                    v6,
                    net: u128::from_str_radix(r[2].as_str()?, 16).ok()?,
                    at: int(&r[3])?,
                    until: int(&r[4])?,
                    n: u8::try_from(r[5].as_u64()?).ok()?,
                })
            })();
            let Some(row) = row.filter(|r| r.alive(n) && (r.until <= n || r.active(n))) else {
                continue;
            };
            let dup = w.rows.iter().any(|x| x.site == row.site && x.v6 == row.v6 && x.net == row.net);
            if !dup && w.rows.len() < ROWS[usize::from(lite)] {
                w.rows.push(row);
            }
        }
        w
    }
}
