//! 各家官方狀態的格式。每一種都只讀需要的欄位，邊收邊讀（[`scan`](super::scan)）
//!
//! 外部文字（事件標題、說明）一律當不可信的內容：[`clean`] 去掉控制字元、遮掉 IP、截到 120 個字

use super::atlas::Sample;
use super::scan::{Flow, Path, Scanner, Utf16, Val, Visit};
use super::sources::{Format, Source};
use anyhow::{bail, Result};
use std::net::IpAddr;

pub const TEXT_MAX: usize = 120;
/// 一個來源最多留幾個機房、幾件事件
pub const POPS_MAX: usize = 16;
pub const INCIDENTS_MAX: usize = 8;
/// Google 的事件清單新的在前：看到開始超過這麼久的就不用再往下讀
const GOOGLE_DAYS: u64 = 30;
/// Azure 的 RSS 要整份收（平常 577 個位元組）
const RSS_MAX: usize = 64 * 1024;

/// 官方狀態，後面的比較嚴重（`Unknown` 是抓不到或太久沒更新）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum State {
    #[default]
    Unknown,
    Ok,
    Maint,
    Minor,
    Major,
    Critical,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Unknown => "unknown",
            State::Ok => "ok",
            State::Maint => "maint",
            State::Minor => "minor",
            State::Major => "major",
            State::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> State {
        match s {
            "ok" => State::Ok,
            "maint" => State::Maint,
            "minor" => State::Minor,
            "major" => State::Major,
            "critical" => State::Critical,
            _ => State::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pop {
    /// 本頁用的地點代號（`TPE` 等）
    pub code: String,
    pub state: State,
    /// 官方寫的更新時間（Unix 秒）；沒有就由呼叫端用看到的時間
    pub since: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub title: String,
    pub since: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    pub state: State,
    pub text: String,
    /// Statuspage 的 `page.updated_at`：沒變就不必抓大檔
    pub updated_at: String,
    pub pops: Vec<Pop>,
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    Status(Reading),
    Pops(Vec<Pop>),
    Incidents(Vec<Incident>),
    Probes(Vec<u32>),
    Latest(Vec<Sample>),
}

/// 邊收邊讀；`feed` 回 `Stop` 表示後面的不必下載
pub trait Parse: Send {
    fn feed(&mut self, d: &[u8]) -> Result<Flow>;
    fn finish(self: Box<Self>) -> Result<Out>;
}

/// 整份在手上時用（測試）
pub fn parse_bytes(mut p: Box<dyn Parse>, d: &[u8]) -> Result<Out> {
    p.feed(d)?;
    p.finish()
}

trait Collect: Visit + Send {
    fn out(self) -> Result<Out>;
}

/// JSON 格式共用的外殼
struct Json<V> {
    scan: Scanner,
    utf16: Option<Utf16>,
    stopped: bool,
    v: V,
}

impl<V: Collect + 'static> Json<V> {
    fn boxed(v: V) -> Box<dyn Parse> {
        Box::new(Json {
            scan: Scanner::default(),
            utf16: None,
            stopped: false,
            v,
        })
    }
}

impl<V: Collect> Parse for Json<V> {
    fn feed(&mut self, d: &[u8]) -> Result<Flow> {
        if self.stopped {
            return Ok(Flow::Stop);
        }
        let (scan, v) = (&mut self.scan, &mut self.v);
        let f = match &mut self.utf16 {
            Some(u) => u.feed(d, &mut |x| scan.feed(x, v))?,
            None => scan.feed(d, v)?,
        };
        self.stopped = f == Flow::Stop;
        Ok(f)
    }

    fn finish(self: Box<Self>) -> Result<Out> {
        if !self.stopped {
            self.scan.finish()?;
        }
        self.v.out()
    }
}

/// 這個來源的狀態檔用哪一個解析器
pub fn status_parser(s: &Source, now: u64) -> Box<dyn Parse> {
    match s.format {
        Format::Statuspage => status(),
        Format::Aws => {
            let mut p = Json {
                scan: Scanner::default(),
                utf16: Some(Utf16::default()),
                stopped: false,
                v: Aws {
                    want: s.pop_list(),
                    service: s.products.first().cloned().unwrap_or_default(),
                    ..Default::default()
                },
            };
            p.v.r.state = State::Ok;
            Box::new(p)
        }
        Format::Google => Json::boxed(Google {
            products: s.products.clone(),
            oldest: now.saturating_sub(GOOGLE_DAYS * 86400),
            ..Default::default()
        }),
        Format::Rss => Box::new(Rss(Vec::new())),
        Format::Instatus => Json::boxed(Instatus::default()),
        Format::Apple => Json::boxed(Apple { now, ..Default::default() }),
    }
}

/// Statuspage 的 `status.json`
pub fn status() -> Box<dyn Parse> {
    Json::boxed(StatusPage::default())
}

/// Statuspage 的 `components.json`：只留 `want`（代號、名稱裡要有的字串）
pub fn components(want: Vec<(String, String)>) -> Box<dyn Parse> {
    Json::boxed(Components {
        want,
        ..Default::default()
    })
}

/// Statuspage 的 `incidents/unresolved.json`
pub fn incidents() -> Box<dyn Parse> {
    Json::boxed(Unresolved::default())
}

/// RIPE Atlas 的探測點名單：只留編號
pub fn probes() -> Box<dyn Parse> {
    Json::boxed(Probes::default())
}

/// RIPE Atlas 的 `latest`：探測點編號、三次 ping 的最低值、時間。回應裡有探測點的公網位址（`from`、`src_addr`），
/// 走過就丟，不讀也不存
pub fn latest() -> Box<dyn Parse> {
    Json::boxed(Latest::default())
}

// ---- Statuspage ----

#[derive(Default)]
struct StatusPage {
    r: Reading,
    seen: bool,
}

impl Visit for StatusPage {
    fn value(&mut self, p: &Path, v: Val) -> Flow {
        let Some(s) = v.str() else { return Flow::More };
        if p.is(&["page", "updated_at"]) {
            self.r.updated_at = s.chars().take(40).collect();
        } else if p.is(&["status", "description"]) {
            self.r.text = clean(s);
        } else if p.is(&["status", "indicator"]) {
            self.seen = true;
            self.r.state = match s {
                "none" => State::Ok,
                "minor" => State::Minor,
                "major" => State::Major,
                "critical" => State::Critical,
                "maintenance" => State::Maint,
                _ => State::Unknown,
            };
        }
        Flow::More
    }
}

impl Collect for StatusPage {
    fn out(self) -> Result<Out> {
        if !self.seen || self.r.state == State::Unknown {
            bail!("狀態頁沒有看得懂的狀態");
        }
        Ok(Out::Status(self.r))
    }
}

#[derive(Default)]
struct Components {
    want: Vec<(String, String)>,
    seen: bool,
    name: String,
    status: String,
    updated: Option<u64>,
    out: Vec<Pop>,
}

const COMPONENT: [&str; 2] = ["components", "*"];

impl Visit for Components {
    fn open(&mut self, p: &Path) {
        if p.is(&COMPONENT) {
            self.name.clear();
            self.status.clear();
            self.updated = None;
        } else if p.is(&["components"]) {
            self.seen = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        if p.key(0) != "components" {
            return Flow::More;
        }
        let Some(s) = v.str() else { return Flow::More };
        if p.is(&["components", "*", "name"]) {
            self.name.push_str(s);
        } else if p.is(&["components", "*", "status"]) {
            self.status.push_str(s);
        } else if p.is(&["components", "*", "updated_at"]) {
            self.updated = parse_iso(s);
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&COMPONENT) {
            if let Some((code, _)) = self.want.iter().find(|(_, pat)| self.name.contains(pat.as_str())) {
                let state = match self.status.as_str() {
                    "operational" => State::Ok,
                    "under_maintenance" => State::Maint,
                    "degraded_performance" => State::Minor,
                    "partial_outage" => State::Major,
                    "major_outage" => State::Critical,
                    _ => State::Unknown,
                };
                add_pop(&mut self.out, code, state, self.updated);
            }
        }
        Flow::More
    }
}

impl Collect for Components {
    fn out(self) -> Result<Out> {
        if !self.seen {
            bail!("沒有組件清單");
        }
        Ok(Out::Pops(self.out))
    }
}

/// 同一個地點出現好幾次時取最嚴重的
fn add_pop(out: &mut Vec<Pop>, code: &str, state: State, since: Option<u64>) {
    if let Some(x) = out.iter_mut().find(|x| x.code == code) {
        if state > x.state {
            (x.state, x.since) = (state, since);
        }
    } else if out.len() < POPS_MAX {
        out.push(Pop {
            code: code.to_string(),
            state,
            since,
        });
    }
}

#[derive(Default)]
struct Unresolved {
    seen: bool,
    cur: Option<Incident>,
    out: Vec<Incident>,
}

impl Visit for Unresolved {
    fn open(&mut self, p: &Path) {
        if p.is(&["incidents", "*"]) {
            self.cur = Some(Incident {
                title: String::new(),
                since: None,
            });
        } else if p.is(&["incidents"]) {
            self.seen = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        let (Some(s), Some(c)) = (v.str(), self.cur.as_mut()) else {
            return Flow::More;
        };
        if p.is(&["incidents", "*", "name"]) {
            c.title = clean(s);
        } else if p.is(&["incidents", "*", "started_at"]) || (p.is(&["incidents", "*", "created_at"]) && c.since.is_none()) {
            c.since = parse_iso(s).or(c.since);
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&["incidents", "*"]) {
            push_incident(&mut self.out, self.cur.take());
        }
        Flow::More
    }
}

impl Collect for Unresolved {
    fn out(self) -> Result<Out> {
        if !self.seen {
            bail!("沒有事件清單");
        }
        Ok(Out::Incidents(self.out))
    }
}

fn push_incident(out: &mut Vec<Incident>, i: Option<Incident>) {
    out.extend(i.filter(|i| !i.title.is_empty() && out.len() < INCIDENTS_MAX));
}

// ---- AWS ----

/// `health.aws.amazon.com/public/currentevents`：進行中的事件，空陣列就是正常。舊的在前，要讀完
#[derive(Default)]
struct Aws {
    /// 地點代號、區域代號（`ap-east-2` 等）
    want: Vec<(String, String)>,
    /// 服務代號裡要有的字（`cloudfront`）
    service: String,
    region: String,
    /// 事件本身的程度
    code: State,
    /// 事件本身就是這個服務的
    own: bool,
    /// 大範圍事件牽連到這個服務時，這個服務自己的程度（已經恢復是正常）
    linked: State,
    title: String,
    since: Option<u64>,
    any: bool,
    r: Reading,
}

/// 事件的嚴重程度。官方沒有公布這個數字的意思，是從實際事件的處理紀錄看出來的：0 是恢復，1 → 2 → 3 逐次變嚴重
fn aws_state(v: Val) -> State {
    match v.num().map(|n| n as i64) {
        Some(0) => State::Ok,
        Some(3) => State::Major,
        _ => State::Minor,
    }
}

impl Visit for Aws {
    fn open(&mut self, p: &Path) {
        if p.is(&["*"]) {
            self.region.clear();
            self.title.clear();
            (self.code, self.own, self.linked, self.since) = (State::Minor, false, State::Unknown, None);
        } else if p.is(&[]) {
            self.any = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        if p.is(&["*", "arn"]) {
            // arn:aws:health:<區域>::event/…
            self.region = v.str().and_then(|s| s.split(':').nth(3)).unwrap_or("").chars().take(32).collect();
        } else if p.is(&["*", "status"]) {
            self.code = aws_state(v);
        } else if p.is(&["*", "date"]) {
            self.since = v.num().map(|n| n as u64);
        } else if p.is(&["*", "summary"]) {
            self.title = v.str().map(clean).unwrap_or_default();
        } else if p.is(&["*", "service"]) {
            if v.str().is_some_and(|s| s.contains(&self.service)) {
                self.own = true;
            }
        } else if p.is(&["*", "impacted_services", "?", "current"]) && p.key(2).contains(&self.service) {
            self.linked = self.linked.max(aws_state(v));
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if !p.is(&["*"]) {
            return Flow::More;
        }
        for (code, region) in &self.want {
            if *region == self.region {
                add_pop(&mut self.r.pops, code, self.code, self.since);
            }
        }
        let st = if self.own { self.code } else { self.linked };
        if st > State::Ok {
            self.r.state = self.r.state.max(st);
            push_incident(
                &mut self.r.incidents,
                Some(Incident {
                    title: std::mem::take(&mut self.title),
                    since: self.since,
                }),
            );
        }
        Flow::More
    }
}

impl Collect for Aws {
    fn out(mut self) -> Result<Out> {
        if !self.any {
            bail!("沒有事件清單");
        }
        for (code, _) in &self.want {
            add_pop(&mut self.r.pops, code, State::Ok, None);
        }
        with_text(self.r)
    }
}

/// 說明文字用第一件事件的標題
fn with_text(mut r: Reading) -> Result<Out> {
    if r.state != State::Ok && r.text.is_empty() {
        r.text = r.incidents.first().map(|i| i.title.clone()).unwrap_or_default();
    }
    Ok(Out::Status(r))
}

// ---- Google Cloud、Google Workspace ----

/// `incidents.json`：所有事件、新的在前，沒有 `end` 的才是進行中。一件事件可以有 100 KB 的處理紀錄，
/// 所以一看到 30 天以前開始的就停，平常只需要前面一小段
#[derive(Default)]
struct Google {
    /// 只看這些產品（名稱裡有這幾個字）；空的是全部
    products: Vec<String>,
    oldest: u64,
    any: bool,
    begin: Option<u64>,
    ended: bool,
    hit: bool,
    impact: State,
    title: String,
    r: Reading,
}

impl Google {
    fn product(&mut self, v: Val) {
        let s = v.str().unwrap_or("");
        self.hit |= self.products.iter().any(|p| s.contains(p.as_str()));
    }
}

impl Visit for Google {
    fn open(&mut self, p: &Path) {
        if p.is(&["*"]) {
            self.title.clear();
            (self.begin, self.ended, self.hit, self.impact) = (None, false, self.products.is_empty(), State::Minor);
        } else if p.is(&[]) {
            self.any = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        if p.is(&["*", "begin"]) {
            self.begin = v.str().and_then(parse_iso);
            if self.begin.is_some_and(|b| b < self.oldest) {
                return Flow::Stop;
            }
        } else if p.is(&["*", "end"]) {
            self.ended = v.str().is_some_and(|s| !s.is_empty());
        } else if p.is(&["*", "external_desc"]) {
            self.title = v.str().map(google_title).unwrap_or_default();
        } else if p.is(&["*", "status_impact"]) {
            self.impact = match v.str().unwrap_or("") {
                "SERVICE_OUTAGE" => State::Major,
                // 只是說明，服務照常
                "SERVICE_INFORMATION" | "AVAILABLE" => State::Ok,
                _ => State::Minor,
            };
        } else if p.is(&["*", "service_name"]) || p.is(&["*", "affected_products", "*", "title"]) {
            self.product(v);
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&["*"]) && self.hit && !self.ended {
            self.r.state = self.r.state.max(self.impact);
            push_incident(
                &mut self.r.incidents,
                Some(Incident {
                    title: std::mem::take(&mut self.title),
                    since: self.begin,
                }),
            );
        }
        Flow::More
    }
}

impl Collect for Google {
    fn out(mut self) -> Result<Out> {
        if !self.any {
            bail!("沒有事件清單");
        }
        self.r.state = self.r.state.max(State::Ok);
        with_text(self.r)
    }
}

/// Google Workspace 的說明是 `**Title:**\n標題\n**Description:**\n…`：只留標題
fn google_title(s: &str) -> String {
    let s = s.trim_start();
    let t = match s.strip_prefix("**Title:**").or_else(|| s.strip_prefix("**Title**")) {
        Some(r) => r.split("**").next().unwrap_or(r),
        None => s,
    };
    clean(t)
}

// ---- Gcore（Instatus） ----

#[derive(Default)]
struct Instatus {
    page: String,
    worst: State,
    cur: Option<Incident>,
    r: Reading,
}

impl Visit for Instatus {
    fn open(&mut self, p: &Path) {
        if p.is(&["activeIncidents", "*"]) {
            self.cur = Some(Incident {
                title: String::new(),
                since: None,
            });
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        let Some(s) = v.str() else { return Flow::More };
        if p.is(&["page", "status"]) {
            self.page = s.chars().take(40).collect();
        } else if let Some(c) = self.cur.as_mut() {
            if p.is(&["activeIncidents", "*", "name"]) {
                c.title = clean(s);
            } else if p.is(&["activeIncidents", "*", "started"]) {
                c.since = parse_iso(s);
            } else if p.is(&["activeIncidents", "*", "impact"]) {
                let st = if s.contains("MAJOR") { State::Major } else { State::Minor };
                self.worst = self.worst.max(st);
            }
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&["activeIncidents", "*"]) {
            push_incident(&mut self.r.incidents, self.cur.take());
        }
        Flow::More
    }
}

impl Collect for Instatus {
    fn out(mut self) -> Result<Out> {
        self.r.state = match self.page.as_str() {
            "" => bail!("狀態頁沒有狀態"),
            "UP" => State::Ok,
            "UNDERMAINTENANCE" => State::Maint,
            // 官方沒有列出全部的值；不是 UP 就是有事
            _ => self.worst.max(State::Minor),
        };
        with_text(self.r)
    }
}

// ---- Apple ----

#[derive(Default)]
struct Apple {
    now: u64,
    seen: bool,
    service: String,
    message: String,
    kind: String,
    status: String,
    all: bool,
    start: Option<u64>,
    end: Option<u64>,
    /// 這個服務進行中的事件（服務名稱可能寫在事件後面，所以讀完這個服務才組標題）
    cur: Vec<Incident>,
    r: Reading,
}

const APPLE_EVENT: [&str; 4] = ["services", "*", "events", "*"];

impl Visit for Apple {
    fn open(&mut self, p: &Path) {
        if p.is(&APPLE_EVENT) {
            self.message.clear();
            self.kind.clear();
            self.status.clear();
            (self.all, self.start, self.end) = (false, None, None);
        } else if p.is(&["services", "*"]) {
            self.service.clear();
            self.cur.clear();
        } else if p.is(&["services"]) {
            self.seen = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        let s = v.str().unwrap_or("");
        let short = || s.chars().take(40).collect::<String>();
        if p.is(&["services", "*", "serviceName"]) {
            self.service = clean(s);
        } else if p.in_obj(&APPLE_EVENT) {
            match p.key(4) {
                "message" => self.message = clean(s),
                "statusType" => self.kind = short(),
                "eventStatus" => self.status = short(),
                "usersAffected" => self.all = s.starts_with("All "),
                "epochStartDate" => self.start = v.num().map(|n| n as u64 / 1000),
                "epochEndDate" => self.end = v.num().map(|n| n as u64 / 1000),
                _ => {}
            }
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&APPLE_EVENT)
            && !matches!(self.status.as_str(), "resolved" | "completed" | "upcoming")
            && self.start.is_none_or(|t| t <= self.now)
            && self.end.is_none_or(|t| t > self.now)
        {
            // 官方有幾十個服務，一個服務的部分使用者受影響不算「Apple 大範圍中斷」
            let st = match self.kind.as_str() {
                "Maintenance" => State::Maint,
                "Outage" if self.all => State::Major,
                _ => State::Minor,
            };
            self.r.state = self.r.state.max(st);
            let title = std::mem::take(&mut self.message);
            push_incident(&mut self.cur, Some(Incident { title, since: self.start }));
        } else if p.is(&["services", "*"]) {
            for mut i in self.cur.drain(..) {
                i.title = clean(&format!("{}：{}", self.service, i.title));
                push_incident(&mut self.r.incidents, Some(i));
            }
        }
        Flow::More
    }
}

impl Collect for Apple {
    fn out(mut self) -> Result<Out> {
        if !self.seen {
            bail!("沒有服務清單");
        }
        self.r.state = self.r.state.max(State::Ok);
        with_text(self.r)
    }
}

// ---- Azure（RSS） ----

/// 沒有 `<item>` 就是正常
struct Rss(Vec<u8>);

impl Parse for Rss {
    fn feed(&mut self, d: &[u8]) -> Result<Flow> {
        if self.0.len() + d.len() > RSS_MAX {
            bail!("RSS 太大");
        }
        self.0.extend_from_slice(d);
        Ok(Flow::More)
    }

    fn finish(self: Box<Self>) -> Result<Out> {
        let t = String::from_utf8_lossy(&self.0);
        if !t.contains("<rss") || !t.contains("</channel>") {
            bail!("不是完整的 RSS");
        }
        let mut r = Reading {
            state: State::Ok,
            ..Default::default()
        };
        for it in t.split("<item").skip(1) {
            let it = it.split("</item>").next().unwrap_or(it);
            // RSS 沒有嚴重程度：有公告就當「部分異常」
            r.state = State::Minor;
            let title = between(it, "<title>", "</title>").map(unxml).unwrap_or_default();
            let since = between(it, "<pubDate>", "</pubDate>").and_then(parse_rfc822);
            let title = if title.is_empty() { "Azure".into() } else { title };
            push_incident(&mut r.incidents, Some(Incident { title, since }));
        }
        with_text(r)
    }
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let r = &s[s.find(a)? + a.len()..];
    Some(&r[..r.find(b)?])
}

fn unxml(s: &str) -> String {
    let s = s.trim();
    if let Some(c) = s.strip_prefix("<![CDATA[").and_then(|c| c.strip_suffix("]]>")) {
        return clean(c);
    }
    clean(
        &s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
    )
}

// ---- RIPE Atlas ----

#[derive(Default)]
struct Probes {
    seen: bool,
    id: Option<u32>,
    up: bool,
    out: Vec<u32>,
}

impl Visit for Probes {
    fn open(&mut self, p: &Path) {
        if p.is(&["results", "*"]) {
            (self.id, self.up) = (None, false);
        } else if p.is(&["results"]) {
            self.seen = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        if p.is(&["results", "*", "id"]) {
            self.id = v.num().map(|n| n as u32);
        } else if p.is(&["results", "*", "status", "id"]) {
            self.up = v.num() == Some(1.0);
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&["results", "*"]) && self.up && self.out.len() < 100 {
            self.out.extend(self.id);
        }
        Flow::More
    }
}

impl Collect for Probes {
    fn out(mut self) -> Result<Out> {
        if !self.seen {
            bail!("沒有探測點名單");
        }
        self.out.sort_unstable();
        Ok(Out::Probes(self.out))
    }
}

#[derive(Default)]
struct Latest {
    seen: bool,
    probe: u32,
    min: f32,
    at: u64,
    out: Vec<Sample>,
}

impl Visit for Latest {
    fn open(&mut self, p: &Path) {
        if p.is(&["*"]) {
            (self.probe, self.min, self.at) = (0, -1.0, 0);
        } else if p.is(&[]) {
            self.seen = true;
        }
    }

    fn value(&mut self, p: &Path, v: Val) -> Flow {
        let n = v.num();
        if p.is(&["*", "prb_id"]) {
            self.probe = n.unwrap_or(0.0) as u32;
        } else if p.is(&["*", "min"]) {
            self.min = n.unwrap_or(-1.0) as f32;
        } else if p.is(&["*", "timestamp"]) {
            self.at = n.unwrap_or(0.0) as u64;
        }
        Flow::More
    }

    fn close(&mut self, p: &Path) -> Flow {
        if p.is(&["*"]) && self.probe != 0 && self.out.len() < 16 {
            self.out.push(Sample {
                probe: self.probe,
                ms: (self.min > 0.0).then_some(self.min),
                at: self.at,
            });
        }
        Flow::More
    }
}

impl Collect for Latest {
    fn out(self) -> Result<Out> {
        if !self.seen {
            bail!("沒有量測結果");
        }
        Ok(Out::Latest(self.out))
    }
}

// ---- 文字與時間 ----

/// 外部文字：控制字元與會改變顯示方向的字元換成空白、連續空白併成一個、IP 換成「（位址）」、最多 120 個字
pub fn clean(s: &str) -> String {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
    };
    let t: String = s.chars().map(|c| if odd(c) { ' ' } else { c }).collect();
    let mut out = String::new();
    for w in t.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        mask_ip(w, &mut out);
        if out.len() > TEXT_MAX * 4 {
            break;
        }
    }
    if out.chars().count() > TEXT_MAX {
        out = out.chars().take(TEXT_MAX - 1).collect();
        out.push('…');
    }
    out
}

fn mask_ip(w: &str, out: &mut String) {
    let part = |c: char| c.is_ascii_hexdigit() || c == '.' || c == ':';
    let mut rest = w;
    while !rest.is_empty() {
        let n = rest.find(|c| !part(c)).unwrap_or(rest.len());
        let (tok, tail) = rest.split_at(n);
        let core = tok.trim_matches('.');
        let core = if core.parse::<IpAddr>().is_ok() {
            core
        } else {
            core.trim_end_matches(':')
        };
        // `192.0.2.1:53` 這種帶埠號的也算
        let host = core.rsplit_once(':').map_or(core, |(h, _)| h);
        if core.parse::<IpAddr>().is_ok() || host.parse::<std::net::Ipv4Addr>().is_ok() {
            out.push_str("（位址）");
        } else {
            out.push_str(tok);
        }
        let n = tail.find(part).unwrap_or(tail.len());
        out.push_str(&tail[..n]);
        rest = &tail[n..];
    }
}

/// 西元年月日 → 1970-01-01 起的天數
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn unix(y: i64, mo: i64, d: i64, hms: &str, off: i64) -> Option<u64> {
    let mut t = hms.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (h, mi, s) = (t.next()??, t.next()??, t.next().unwrap_or(Some(0))?);
    let ok = (1970..2200).contains(&y) && (1..=12).contains(&mo) && (1..=31).contains(&d) && h < 24 && mi < 60 && s <= 60;
    if !ok || h < 0 || mi < 0 || s < 0 {
        return None;
    }
    u64::try_from(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - off).ok()
}

/// `2027-01-01T09:04:28.773-08:00` → Unix 秒
pub fn parse_iso(s: &str) -> Option<u64> {
    let (date, time) = s.trim().split_once('T')?;
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let (time, off) = match time.find(['Z', '+', '-']) {
        Some(i) => (&time[..i], offset(&time[i..])?),
        None => (time, 0),
    };
    unix(y, m, day, time.split('.').next()?, off)
}

/// `Fri, 01 Jan 2027 17:42:00 Z` → Unix 秒
fn parse_rfc822(s: &str) -> Option<u64> {
    let s = s.split_once(',').map_or(s, |(_, r)| r);
    let w: Vec<&str> = s.split_whitespace().collect();
    let [d, mon, y, t, rest @ ..] = w.as_slice() else { return None };
    let names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let m = names.iter().position(|n| n == mon)? as i64 + 1;
    let off = rest.first().and_then(|o| offset(o)).unwrap_or(0);
    unix(y.parse().ok()?, m, d.parse().ok()?, t, off)
}

/// `Z`、`+08:00`、`-0800` → 秒
fn offset(s: &str) -> Option<i64> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return Some(0),
    };
    let n: String = s[1..].chars().filter(|c| *c != ':').collect();
    let v: i64 = n.get(..4)?.parse().ok()?;
    Some(sign * (v / 100 * 3600 + v % 100 * 60))
}
