//! 給頁面的 JSON 與存檔。
//!
//! 公開的那一份**從頭組**（[`LineWatch::public_json`]），只放規格列出來的欄位；不是拿後台的再刪，漏刪一個就外洩

use super::alert::{SPEED_BAD_EVERY_SECS, WHY_SPEED};
use super::*;
use crate::providers;
use crate::util::round;
use serde_json::{json, Map};

/// 存檔的版本與大小上限
const VERSION: u64 = 1;
const SNAPSHOT_MAX: usize = 64 * 1024;
/// 量到的數字多久以前的還算「現在」
const FRESH_SECS: u64 = 600;
/// 頁面上的機房（台灣與鄰近）；別的代碼不列
const POPS: [&str; 10] = ["TPE", "KHH", "HKG", "NRT", "KIX", "FUK", "OKA", "ICN", "SIN", "MNL"];

/// 台灣機房的健檢結果（`reach.rs`）
pub(crate) struct Pop {
    pub provider: &'static str,
    pub place: [u8; 3],
    pub slot: Slot,
    pub ms: Option<f64>,
}

/// 這一份給誰看：後台全部都有；公開的照匿名門檻
#[derive(Clone, Copy)]
struct Who<'a> {
    admin: bool,
    /// 常用服務達到門檻
    shown: &'a dyn Fn(&str) -> bool,
    /// 網站達到門檻時用的名稱
    named: &'a dyn Fn(&str) -> Option<String>,
}

impl Who<'_> {
    /// 節點的位址。沒有達到門檻的網站不寫（網段也可能就看得出是哪一個網站）；區網裡的位址（分割 DNS）不公開
    fn node(&self, ip: Option<IpAddr>, named: bool) -> Value {
        match ip {
            Some(ip) if self.admin || (named && public_ip(&ip)) => json!(ip),
            _ => Value::Null,
        }
    }

    /// 時間（毫秒）：沒有達到門檻的只到小時，看不出家裡幾點幾分有人上網
    fn at(&self, secs: u64, named: bool) -> Value {
        match secs {
            0 => Value::Null,
            t if named => json!(t * 1000),
            t => json!(t / 3600 * 3_600_000),
        }
    }
}

fn public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => crate::ecs::is_public4(ip),
        IpAddr::V6(x) => x.segments()[0] & 0xe000 == 0x2000,
    }
}

/// 一段期間合計：原本、黑潮；第一次選的、同一批時段的黑潮
#[derive(Default, Clone, Copy)]
struct Total {
    o: Counts,
    s: Counts,
    p: Counts,
    ps: Counts,
    /// 只確認了連線的時段
    conn: u32,
}

impl Total {
    fn add(&mut self, bits: u8) {
        let st = [0, 2, 4].map(|sh| Slot::of(bits >> sh));
        if st[SERVED] == Slot::NoData {
            return;
        }
        self.conn += u32::from(bits & CONN_ONLY != 0);
        self.o.add(st[ORIG]);
        self.s.add(st[SERVED]);
        if st[PINNED] != Slot::NoData {
            self.p.add(st[PINNED]);
            self.ps.add(st[SERVED]);
        }
    }
    fn merge(&mut self, x: &Total) {
        self.o.merge(x.o);
        self.s.merge(x.s);
        self.p.merge(x.p);
        self.ps.merge(x.ps);
        self.conn += x.conn;
    }
    fn of_day(d: &SiteDay) -> Total {
        Total {
            o: counts(d.n, d.o),
            s: counts(d.n, d.s),
            p: counts(d.pn, d.p),
            ps: counts(d.pn, d.ps),
            conn: u32::from(d.c),
        }
    }
}

fn avail(c: Counts) -> Value {
    match (c.avail(), c.good()) {
        (Some(a), Some(g)) => json!({ "avail": round(a, 4), "good": round(g, 4) }),
        _ => Value::Null,
    }
}

/// 相差幾個百分點
fn pp(a: Counts, b: Counts) -> Value {
    match (a.avail(), b.avail()) {
        (Some(a), Some(b)) => json!(round((a - b) * 100.0, 2)),
        _ => Value::Null,
    }
}

fn place_str(p: &[u8; 3]) -> Option<&str> {
    std::str::from_utf8(p).ok().filter(|_| p[0] != 0)
}

/// 同一個城市的機場代號併成頁面用的那一個
fn page_pop(p: &[u8; 3]) -> Option<&'static str> {
    let p = match place_str(p)? {
        "TSA" => "TPE",
        "HND" => "NRT",
        "ITM" => "KIX",
        "GMP" => "ICN",
        p => p,
    };
    POPS.iter().find(|x| **x == p).copied()
}

fn city(p: &[u8; 3]) -> Option<&str> {
    let p = place_str(p)?;
    Some(match page_pop(&[p.as_bytes()[0], p.as_bytes()[1], p.as_bytes()[2]]).unwrap_or(p) {
        "TPE" => "台北",
        "KHH" => "高雄",
        "RMQ" | "TXG" => "台中",
        "TNN" => "台南",
        "HKG" => "香港",
        "NRT" => "東京",
        "KIX" => "大阪",
        "FUK" => "福岡",
        "OKA" => "沖繩",
        "ICN" => "首爾",
        "SIN" => "新加坡",
        "MNL" => "馬尼拉",
        "LAX" => "洛杉磯",
        "SJC" => "聖荷西",
        "SEA" => "西雅圖",
        "SFO" => "舊金山",
        _ => p,
    })
}

fn label(p: &str) -> &str {
    providers::get(p).map_or("其他業者", |x| x.label)
}

fn slot_name(s: Slot) -> &'static str {
    match s {
        Slot::NoData => "nodata",
        Slot::Up => "ok",
        Slot::Slow => "slow",
        Slot::Down => "down",
    }
}

fn state_name(s: RouteState) -> &'static str {
    match s {
        RouteState::Ok => "ok",
        RouteState::Suspect => "suspect",
        RouteState::Degraded => "degraded",
        RouteState::Held => "held",
    }
}

fn content_name(c: Content) -> &'static str {
    match c {
        Content::Ok => "ok",
        Content::Mismatch => "mismatch",
        Content::Refused => "refused",
        Content::Error => "error",
    }
}

/// 固定句型；不含網站名稱、位址
fn text(e: &Event) -> String {
    let at = match city(&e.place) {
        Some(c) => format!("往{c}的節點"),
        None => format!("{} 的節點", label(e.provider)),
    };
    let ms = match (dec(e.before), dec(e.during)) {
        (Some(a), Some(b)) if (b - a).abs() >= 1.0 => format!("（{a:.0} → {b:.0} 毫秒）"),
        _ => String::new(),
    };
    let what = if e.reason == "speed" {
        "反應正常但下載很慢".to_string()
    } else {
        format!("變慢{ms}")
    };
    match (e.kind, e.reason) {
        ("suspect", _) => format!("{at}{what}：答案的有效時間先縮短，開始完整檢查"),
        ("switch", _) => match city(&e.to_place) {
            Some(c) => format!("{at}{what}，改用{c}的節點"),
            None => format!("{at}{what}，改用別的節點"),
        },
        ("degraded", _) => format!("{at}{what}，沒有更好的節點可以換，維持不動"),
        ("flapping", _) => format!(
            "{at}時好時壞，24 小時內已經換走 {} 次：固定用換過去的節點，次數降下來之後再重新判斷",
            alert::SWITCH_ROUTE_DAY
        ),
        ("recover", "not-confirmed") => format!("{at}確認之後正常，不用換"),
        ("recover", "cleared") => format!("{at}自己恢復正常，不用換"),
        ("recover", _) => format!("{at}連續 {} 分鐘正常，恢復使用", alert::CLEAR_SECS / 60),
        ("new-normal", _) => format!("{at}已經持續 {} 小時這麼慢，當成新的平常{ms}", alert::NEW_NORMAL_SECS / 3600),
        ("busy", _) if !e.provider.is_empty() => format!("{at}變慢，但是對照的節點也慢：家裡正在大量使用或整條線路忙，不換節點"),
        ("busy", _) => "大部分的路線同時變慢，判斷是整條線路變慢：不換節點，也不縮短答案的有效時間".into(),
        ("ext", "official") => format!("{} 的官方狀態變差，檢查正在用的節點", label(e.provider)),
        ("ext", _) => "同電信的國際線路有變化，檢查鄰近國家的節點，答案的有效時間先縮短".into(),
        _ => at,
    }
}

fn event_json(e: &Event) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("at".into(), json!(e.at * 1000));
    m.insert("kind".into(), json!(e.kind));
    m.insert("reason".into(), json!(e.reason));
    if !e.provider.is_empty() {
        m.insert("provider".into(), json!(e.provider));
    }
    for (k, v) in [("place", &e.place), ("toPlace", &e.to_place)] {
        if let Some(p) = place_str(v) {
            m.insert(k.into(), json!(page_pop(v).unwrap_or(p)));
        }
    }
    for (k, v) in [("beforeMs", e.before), ("duringMs", e.during)] {
        if let Some(x) = dec(v) {
            m.insert(k.into(), json!(x));
        }
    }
    m.insert("text".into(), json!(text(e)));
    m
}

/// 一條線最近一次的結果：完整檢查、速度（MB/s）、速度的好壞
type Stage = (Meas, Option<f64>, Option<Slot>);

/// 五項檢查的數字與每一項的好壞
fn stages_json(l: &[Stage]) -> Value {
    if l.is_empty() {
        return Value::Null;
    }
    let mid = |i: usize| {
        let mut v: Vec<u16> = l.iter().map(|x| x.0.ms[i]).filter(|x| *x != 0).collect();
        median16(&mut v).and_then(dec)
    };
    let mut speed: Vec<f64> = l.iter().filter_map(|x| x.1).collect();
    speed.sort_by(f64::total_cmp);
    // 每一項：多數網站的樣子（一個網站壞掉不代表整體），同票取差的
    let most = |f: &dyn Fn(&Stage) -> Slot| {
        let mut n = [0u32; 4];
        l.iter().for_each(|x| n[f(x) as usize] += 1);
        let i = (1..4).max_by_key(|i| (n[*i], *i)).filter(|i| n[*i] > 0);
        slot_name(i.map_or(Slot::NoData, |i| Slot::of(i as u8)))
    };
    let step = |i: usize| {
        move |x: &Stage| {
            let m = &x.0;
            let slow = [m.slow[0], false, m.slow[1]][i];
            match (m.ms[i], m.content) {
                (0, _) if m.net_fail || m.content == Content::Error => Slot::Down,
                (0, _) => Slot::NoData,
                _ if slow => Slot::Slow,
                _ => Slot::Up,
            }
        }
    };
    let worst = l.iter().map(|x| x.0.content).find(|c| *c != Content::Ok);
    let content = if l.len() == 1 {
        worst
    } else {
        worst.filter(|_| most(&|x| slot_of(x.0.content)) != "ok")
    };
    json!({
        "connectMs": mid(0), "tlsMs": mid(1), "ttfbMs": mid(2), "mbps": speed.get(speed.len() / 2),
        "content": content_name(content.unwrap_or(Content::Ok)),
        "states": {
            "connect": most(&step(0)), "tls": most(&step(1)), "ttfb": most(&step(2)),
            "speed": most(&|x| x.2.unwrap_or(Slot::NoData)), "content": most(&|x| slot_of(x.0.content)),
        }
    })
}

fn slot_of(c: Content) -> Slot {
    if c == Content::Ok {
        Slot::Up
    } else {
        Slot::Down
    }
}

fn net_text(net: NetKey, v6: bool) -> String {
    if v6 {
        format!("{}/48", std::net::Ipv6Addr::from(net << 80))
    } else {
        format!("{}/24", std::net::Ipv4Addr::from((net as u32) << 8))
    }
}

impl LineWatch {
    /// 24 小時是 `[from, to)` 的時段；其他是天
    fn day_span(&self, range: Range, now: u64) -> std::ops::RangeInclusive<u32> {
        let today = (now / 86_400) as u32;
        let n = if range == Range::Week { 7 } else { 30 };
        today.saturating_sub(n - 1)..=today
    }

    fn slot_span(&self) -> std::ops::Range<u32> {
        self.slot.saturating_sub(self.slots_per_day())..self.slot
    }

    /// 24 小時的格子：追蹤中的、剛輪流讓出名額的
    fn day_slots(&self, site: &str) -> Option<&Ring<u8>> {
        let t = self.tracked.iter().find(|t| &*t.site == site).map(|t| &t.slots);
        t.or_else(|| self.parked.iter().find(|p| &*p.0 == site).map(|p| &p.2))
    }

    /// 一個網站在這段期間的合計
    fn total_of(&self, site: &str, range: Range, now: u64) -> Total {
        let mut t = Total::default();
        if range == Range::Day {
            if let Some(x) = self.day_slots(site) {
                self.slot_span().for_each(|i| t.add(x.get(i)));
            }
        } else if let Some(h) = self.hist.iter().find(|h| &*h.site == site) {
            let span = self.day_span(range, now);
            h.days
                .iter()
                .filter(|d| span.contains(&u32::from(d.day)))
                .for_each(|d| t.merge(&Total::of_day(d)));
        }
        t
    }

    /// 這段期間有資料的網站（名稱、是不是內建服務、黑潮有沒有換過）
    fn sites(&self, range: Range, now: u64) -> Vec<(Arc<str>, bool, bool)> {
        let svc = |site: &str| self.services.iter().any(|s| s.def.hosts.first().is_some_and(|h| h == site));
        let l: Vec<(Arc<str>, bool, bool)> = if range == Range::Day {
            let parked = self.parked.iter().filter(|p| !self.tracked.iter().any(|t| t.site == p.0));
            let now = self.tracked.iter().map(|t| (t.site.clone(), t.service.is_some(), t.same));
            now.chain(parked.map(|p| (p.0.clone(), svc(&p.0), p.1))).collect()
        } else {
            let span = self.day_span(range, now);
            self.hist
                .iter()
                .map(|h| {
                    let mut d = h.days.iter().filter(|d| span.contains(&u32::from(d.day)));
                    (h.site.clone(), svc(&h.site), d.all(|d| d.same))
                })
                .collect()
        };
        l.into_iter().filter(|x| self.total_of(&x.0, range, now).s.n() > 0).collect()
    }

    /// 一排格子：每一格是那段時間裡最差的狀態
    /// 24 小時每半小時一格；`hourly`＝每小時一格（公開頁上沒有達到門檻的網站）
    fn strip(&self, sites: &[&str], range: Range, now: u64, hourly: bool) -> Value {
        let worst = |get: &dyn Fn(&str, u32, usize) -> Slot, from: u32, n: u32| -> [String; 3] {
            [ORIG, SERVED, PINNED].map(|line| {
                (from..from + n)
                    .map(|i| {
                        let s = sites.iter().map(|s| get(s, i, line)).max().unwrap_or(Slot::NoData);
                        char::from(b'0' + s as u8)
                    })
                    .collect()
            })
        };
        let (t0, step, [o, s, p]) = match range {
            Range::Day => {
                // 對齊整點與半點，最後一格是現在這半小時
                let step = if hourly { 3600 } else { 1800 };
                let n = (86_400 / step) as u32;
                let per = (step / self.k.slot).max(1) as u32;
                let from = (now / step + 1) as u32 - n;
                let get = |site: &str, i: u32, line: usize| {
                    let Some(t) = self.day_slots(site) else {
                        return Slot::NoData;
                    };
                    let at = (i * per..(i + 1) * per).filter(|x| *x < self.slot);
                    at.map(|x| Slot::of(t.get(x) >> (line * 2))).max().unwrap_or(Slot::NoData)
                };
                (u64::from(from) * step, step, worst(&get, from, n))
            }
            Range::Week => {
                let from = (now / 21_600 + 1) as u32 - 28;
                let get = |site: &str, i: u32, line: usize| self.day_worst(site, i / 4, line, Some(i % 4));
                (u64::from(from) * 21_600, 21_600, worst(&get, from, 28))
            }
            Range::Month => {
                let from = (now / 86_400 + 1) as u32 - 30;
                let get = |site: &str, i: u32, line: usize| self.day_worst(site, i, line, None);
                (u64::from(from) * 86_400, 86_400, worst(&get, from, 30))
            }
        };
        // 第一次選的那條線只有 24 小時有細格（每天的合計另外有可用率）
        let p = if range == Range::Day { json!(p) } else { Value::Null };
        json!({ "t0": t0 * 1000, "stepSec": step, "orig": o, "served": s, "pinned": p })
    }

    fn day_worst(&self, site: &str, day: u32, line: usize, quarter: Option<u32>) -> Slot {
        let h = self.hist.iter().find(|h| &*h.site == site);
        let Some(d) = h.and_then(|h| h.days.iter().find(|d| u32::from(d.day) == day)) else {
            return Slot::NoData;
        };
        if line == PINNED {
            return Slot::NoData;
        }
        let w = d.worst[usize::from(line == SERVED)];
        match quarter {
            Some(q) => Slot::of(w >> (q * 2)),
            None => (0..4).map(|q| Slot::of(w >> (q * 2))).max().unwrap_or(Slot::NoData),
        }
    }

    fn summary_json(&self, range: Range, now: u64) -> Value {
        // 沒有換節點的服務兩條線一樣，放進合計只會把差別稀釋掉
        let sites: Vec<Arc<str>> = self.sites(range, now).into_iter().filter(|x| !x.2).map(|x| x.0).collect();
        let mut t = Total::default();
        sites.iter().for_each(|s| t.merge(&self.total_of(s, range, now)));
        let v = verdict(t.o, t.s, self.slots_per_day() < 288);
        let enough = v != Verdict::Insufficient;
        let (down, switches) = if range == Range::Day {
            let down: u32 = self.slot_span().map(|i| u32::from(self.down.get(i))).sum();
            let n = self
                .events
                .iter()
                .filter(|e| e.kind == "switch" && now.saturating_sub(e.at) < 86_400)
                .count();
            (down, n as u32)
        } else {
            self.day_span(range, now).fold((0, 0), |a, d| {
                let x = self.days.get(d);
                (a.0 + u32::from(x[0]), a.1 + u32::from(x[1]))
            })
        };
        let minutes = (i64::from(t.o.down) - i64::from(t.s.down)) * (self.k.slot / 60) as i64;
        let switch_pp = pp(t.ps, t.p);
        json!({
            "sites": sites.len(), "slots": t.s.n(), "connSlots": t.conn, "lineDownSlots": down,
            "orig": avail(t.o), "pinned": avail(t.p), "served": avail(t.s),
            "verdict": v.name(),
            "deltaPp": if enough { pp(t.s, t.o) } else { Value::Null },
            "deltaMinutes": if enough { json!(minutes) } else { Value::Null },
            "switchDeltaPp": if enough { switch_pp } else { Value::Null },
            "switches": switches,
        })
    }

    /// 延遲（`web` 是假的）或網頁開始回應的三條線
    fn series_json(&self, web: bool, range: Range, now: u64) -> Value {
        let rings = if web { &self.web } else { &self.lat };
        let upto = |step: u64, n: u32| {
            let to = (now / step + 1) as u32;
            to.saturating_sub(n)..to
        };
        let (ring, step, span) = match range {
            Range::Day if web => (&rings[0], self.k.full, upto(self.k.full, rings[0].len() as u32)),
            Range::Day => (&rings[0], self.k.slot, self.slot_span()),
            Range::Week => (&rings[1], 3600, upto(3600, 168)),
            Range::Month => (&rings[2], 86_400, upto(86_400, 30)),
        };
        // 一條都沒有資料：整條是 null，頁面不畫
        let line = |i: usize| {
            let v: Vec<Option<f64>> = span.clone().map(|x| dec(ring.get(x)[i])).collect();
            if v.iter().all(Option::is_none) {
                Value::Null
            } else {
                json!(v)
            }
        };
        json!({
            "t0": u64::from(span.start) * step * 1000, "stepSec": step,
            "orig": line(0), "servedTw": line(1), "servedNear": line(2),
        })
    }

    fn services_json(&self, range: Range, now: u64, shown: &dyn Fn(&str) -> bool) -> Value {
        let one = |s: &Svc| {
            let d = &s.def;
            let host = d.hosts.first().map_or("", String::as_str);
            let t = self.total_of(host, range, now);
            if t.s.n() == 0 || !shown(&d.id) {
                return json!({ "id": d.id, "name": d.name, "measured": false });
            }
            let same = self.sites(range, now).iter().any(|x| &*x.0 == host && x.2);
            let mut v = json!({
                "id": d.id, "name": d.name, "measured": true, "slots": t.s.n(),
                "orig": avail(t.o), "served": avail(t.s),
                "verdict": verdict(t.o, t.s, self.slots_per_day() < 288).name(),
                "strip": self.strip(&[host], range, now, false),
            });
            if same {
                v["same"] = json!(true);
            }
            v
        };
        self.services.iter().map(one).collect::<Vec<_>>().into()
    }

    /// 其他追蹤中的網站合計（不列名稱）
    fn others_json(&self, range: Range, now: u64) -> Value {
        let l = self.sites(range, now);
        let sites: Vec<&str> = l.iter().filter(|x| !x.1).map(|x| &*x.0).collect();
        if sites.is_empty() {
            return Value::Null;
        }
        let mut t = Total::default();
        sites.iter().for_each(|s| t.merge(&self.total_of(s, range, now)));
        json!({ "sites": sites.len(), "slots": t.s.n(), "orig": avail(t.o), "served": avail(t.s), "strip": self.strip(&sites, range, now, false) })
    }

    /// 每家 CDN 這台量到的：正在用的節點（路線）與台灣機房的健檢
    fn cdn_json(&self, now: u64, pops: &[Pop]) -> Value {
        // （業者、機房、在台灣、狀態、毫秒、現在會給）
        type Node = (&'static str, [u8; 3], bool, Slot, Option<f64>, bool);
        let mut l: Vec<Node> = Vec::new();
        for r in self.routes.iter().filter(|r| now.saturating_sub(r.last_at) <= FRESH_SECS) {
            let s = match r.a.state {
                _ if r.is_dead() => Slot::Down,
                RouteState::Ok if !r.slow_now() => Slot::Up,
                _ => Slot::Slow,
            };
            l.push((r.provider, r.place, r.tw, s, r.last(), r.a.state != RouteState::Held));
        }
        l.extend(pops.iter().map(|p| (p.provider, p.place, true, p.slot, p.ms, true)));
        let list = providers::PROVIDERS.iter().filter_map(|p| {
            let mine: Vec<_> = l.iter().filter(|x| x.0 == p.name).collect();
            if mine.is_empty() {
                return None;
            }
            // 已經換走的不代表現在給的
            let own = mine.iter().filter(|x| x.5).map(|x| x.3).max().unwrap_or(Slot::NoData);
            let list: Vec<Value> = POPS
                .iter()
                .filter_map(|code| {
                    let at = || mine.iter().filter(|x| page_pop(&x.1) == Some(code));
                    let s = at().map(|x| x.3).max()?;
                    let mut ms: Vec<u16> = at().filter(|x| x.3 == s).filter_map(|x| x.4).map(enc).collect();
                    let mut v = json!({ "code": code, "own": slot_name(s) });
                    if let Some(m) = median16(&mut ms).and_then(dec) {
                        v["ownMs"] = json!(m);
                    }
                    Some(v)
                })
                .collect();
            let tw = mine.iter().any(|x| x.5 && x.2 && x.3 != Slot::NoData);
            Some(json!({ "id": p.name, "name": p.label, "own": { "state": slot_name(own), "tw": tw }, "pops": list }))
        });
        list.collect::<Vec<_>>().into()
    }

    fn line_stage(&self, t: &Tracked, line: usize, now: u64) -> Option<Stage> {
        let l = &t.lines[line];
        let speed = l.ip.and_then(|ip| self.speed_of(ip)).and_then(SpeedNode::last);
        let mbps = speed.filter(|x| now.saturating_sub(u64::from(x.0) * 60) < 86_400).map(|x| x.1);
        let slot = mbps.map(|m| match l.speed {
            Some(s) => s,
            None if m < alert::SPEED_POOR_MBPS => Slot::NoData,
            None => Slot::Up,
        });
        // 握手、第一個位元組、內容是最近一次完整檢查的；連線用最近一次的（可能是只確認連線的那一次）
        let mut m = l.last.or(l.now)?;
        if let Some(n) = l.now.filter(|n| n.conn) {
            (m.ms[0], m.slow[0], m.net_fail) = (n.ms[0], n.slow[0], n.net_fail);
        }
        Some((m, mbps, slot))
    }

    fn stages(&self, list: &[&Tracked], now: u64) -> Value {
        let of = |line: usize| {
            let l: Vec<_> = list.iter().filter_map(|t| self.line_stage(t, line, now)).collect();
            stages_json(&l)
        };
        json!({ "site": null, "orig": of(ORIG), "served": of(SERVED) })
    }

    fn events_json(&self, range: Range, now: u64, who: Who) -> Value {
        let secs = match range {
            Range::Day => 86_400,
            Range::Week => 7 * 86_400,
            Range::Month => 30 * 86_400,
        };
        let l = self.events.iter().rev().filter(|e| now.saturating_sub(e.at) < secs);
        l.map(|e| {
            let mut m = event_json(e);
            let name = e.site.as_ref().and_then(|s| (who.named)(s));
            let named = name.is_some();
            if !named && e.site.is_some() {
                m.insert("at".into(), who.at(e.at, false));
            }
            let shown = name.or_else(|| self.number_of(e.site.as_ref()?).map(|n| format!("網站 {n}")));
            if let Some(s) = shown {
                m.insert("site".into(), json!(s));
            }
            for (k, ip) in [("from", e.node), ("to", e.to)] {
                let v = who.node(ip, named);
                if !v.is_null() {
                    m.insert(k.into(), v);
                }
            }
            Value::Object(m)
        })
        .collect::<Vec<_>>()
        .into()
    }

    fn level_text(&self, now: u64) -> &'static str {
        match self.level {
            Level::Busy => "線路整體變慢，可能是家裡正在大量使用或電信端壅塞，不是個別節點",
            Level::Watch if now < self.hint_until => "國際線路有變化，正在留意",
            Level::Watch => "有幾條路線變慢，正在留意",
            Level::Calm if self.routes.iter().any(|r| r.a.state == RouteState::Held) => "有節點變慢，已經換成別的",
            Level::Calm => "線路平穩",
        }
    }

    fn level_name(&self) -> &'static str {
        match self.level {
            Level::Calm => "calm",
            Level::Watch => "watch",
            Level::Busy => "busy",
        }
    }

    /// 公開的那一份。`shown(服務代號)`＝最近 24 小時的人數達到匿名門檻；`named(網站)`＝達到門檻時公開用的名稱
    pub(crate) fn public_json(
        &self,
        range: Range,
        now: u64,
        shown: &dyn Fn(&str) -> bool,
        named: &dyn Fn(&str) -> Option<String>,
        pops: &[Pop],
    ) -> Value {
        let who = Who {
            admin: false,
            shown,
            named,
        };
        self.page_json(range, now, who, pops)
    }

    /// 兩份共用：每個欄位都在這裡列出來，跟名稱、位址有關的一律經過 [`Who`]
    fn page_json(&self, range: Range, now: u64, who: Who, pops: &[Pop]) -> Value {
        if !self.on() {
            return json!({ "enabled": false });
        }
        // 沒有換節點的服務兩條線一樣，不放進中位數
        let list: Vec<&Tracked> = self.tracked.iter().filter(|t| !t.same).collect();
        let mut v = json!({
            "enabled": true, "generatedAt": now * 1000, "range": range.name(), "slotSec": self.k.slot,
            "level": self.level_name(), "levelText": self.level_text(now),
            "summary": self.summary_json(range, now),
            "latency": self.series_json(false, range, now),
            "web": self.series_json(true, range, now),
            "services": self.services_json(range, now, who.shown),
            "cdn": self.cdn_json(now, pops),
            "stages": self.stages(&list, now),
            "events": self.events_json(range, now, who),
            "tracked": self.tracked_json(range, now, who),
            "routes": self.routes_json(now, who),
            "speeds": self.speeds_json(who),
            "alert": self.alert_json(),
            "budget": self.budget_json(),
        });
        if self.started != 0 {
            v["startedAt"] = json!(self.started * 1000);
        }
        let others = self.others_json(range, now);
        if !others.is_null() {
            v["others"] = others;
        }
        v
    }

    /// 後台的那一份：同樣的內容，網站寫完整名稱、節點寫完整位址
    pub(crate) fn admin_json(&self, range: Range, now: u64, pops: &[Pop]) -> Value {
        let who = Who {
            admin: true,
            shown: &|_| true,
            named: &|s| Some(s.to_string()),
        };
        self.page_json(range, now, who, pops)
    }

    /// 追蹤中的網站：三條線、五項檢查、可用率、格子與這一天的連線時間
    fn tracked_json(&self, range: Range, now: u64, who: Who) -> Value {
        let route = |ip: Option<IpAddr>| ip.and_then(|ip| self.route(ip));
        let mut names: Vec<String> = Vec::new();
        let mut l: Vec<(u32, &Tracked, String, bool)> = (self.tracked.iter())
            .map(|t| {
                let Some(mut s) = (who.named)(&t.site) else {
                    let n = self.number_of(&t.site).unwrap_or(0);
                    return (n as u32 + 1, t, format!("網站 {n}"), false);
                };
                // 公開的只寫主網域：同一個主網域有兩個網址時加上編號分開
                names.push(s.clone());
                let n = names.iter().filter(|x| **x == s).count();
                if n > 1 {
                    s = format!("{s}（{n}）");
                }
                (0, t, s, true)
            })
            .collect();
        // 沒有名稱的照編號排，順序不透露什麼
        l.sort_by_key(|x| x.0);
        l.into_iter()
            .map(|(_, t, name, named)| {
                let r = route(t.ip(SERVED));
                let t24 = self.total_of(&t.site, range, now);
                let last = t.lines[SERVED].now.map_or(Slot::NoData, |m| m.state);
                let state = match r.map(|r| r.a.state) {
                    Some(s) if s != RouteState::Ok => state_name(s),
                    _ => slot_name(last),
                };
                let mut stages = self.stages(&[t], now);
                stages["site"] = json!(name);
                // 沒有達到門檻的：每小時一格（那一小時的中位數）
                let per = if named { 1 } else { (3600 / self.k.slot) as u32 };
                let n = if named {
                    self.slot_span()
                } else {
                    let to = (now / 3600 + 1) as u32;
                    (to - 24) * per..to * per
                };
                let line = |i: usize| {
                    let d = t.detail.get(i)?;
                    let one = |x: u32| {
                        let mut v: Vec<u16> = (x..x + per).map(|x| d.get(x)).filter(|x| *x != 0).collect();
                        median16(&mut v).and_then(dec)
                    };
                    Some(n.clone().step_by(per as usize).map(one).collect::<Vec<_>>())
                };
                let full_at = u64::from(t.full_slot) * self.k.slot;
                json!({
                    "site": name, "named": named, "service": t.service.as_deref().filter(|_| named), "same": t.same,
                    "provider": t.provider, "place": r.and_then(|r| place_str(&r.place)), "tw": t.tw,
                    "orig": who.node(t.ip(ORIG), named), "pinned": who.node(t.ip(PINNED), named), "served": who.node(t.ip(SERVED), named),
                    "route": r.filter(|r| who.admin || (named && public_ip(&r.node))).map(|r| format!("{} {}", r.provider, net_text(r.net, r.v6()))),
                    "state": state, "slots": t24.s.n(), "connSlots": t24.conn, "stages": stages,
                    "avail": { "orig": avail(t24.o), "pinned": avail(t24.p), "served": avail(t24.s) },
                    "verdict": verdict(t24.o, t24.s, self.slots_per_day() < 288).name(),
                    "fullAt": who.at(full_at, named),
                    "fullNow": t.need > 0 && t.bad < alert::FULL_BAD_MAX,
                    "strip": self.strip(&[&t.site], range, now, !named),
                    "connectMs": if range == Range::Day && t.detail.len() == 2 {
                        json!({ "t0": u64::from(n.start) * self.k.slot * 1000, "stepSec": self.k.slot * u64::from(per), "orig": line(0), "served": line(1) })
                    } else {
                        Value::Null
                    },
                })
            })
            .collect::<Vec<_>>()
            .into()
    }

    /// 這條路線上有沒有達到門檻的網站：都沒有的話，網段與節點不寫
    fn route_named(&self, r: &Route, who: Who) -> bool {
        let on = |t: &&Tracked| t.lines.iter().any(|l| l.ip.and_then(crate::pools::net_key) == Some(r.net));
        let used = self.tracked.iter().filter(on).map(|t| &t.site).chain(&r.site);
        who.admin || used.into_iter().any(|s| (who.named)(s).is_some())
    }

    fn routes_json(&self, now: u64, who: Who) -> Value {
        let l = self.routes.iter().map(|r| {
            let odd = r.a.abnormal();
            let named = self.route_named(r, who);
            let net = (who.admin || (named && public_ip(&r.node))).then(|| net_text(r.net, r.v6()));
            let when = |t: u64| who.at(if odd { t } else { 0 }, named);
            json!({
                "node": who.node(Some(r.node), named), "provider": r.provider, "net": net, "place": place_str(&r.place), "tw": r.tw,
                "state": state_name(r.a.state), "why": if odd { json!(r.a.why) } else { Value::Null },
                "usualMs": r.usual(), "lastMs": r.last(), "lastAt": who.at(r.last_at, named),
                "since": when(r.a.since), "ttlUntil": when(r.a.ttl_until),
                "heldUntil": who.at(r.held_until, named), "switches24h": r.a.switches_24h(now), "flapping": r.a.flapping,
            })
        });
        l.collect::<Vec<_>>().into()
    }

    fn speeds_json(&self, who: Who) -> Value {
        let l = self.speeds.iter().map(|s| {
            let last = s.last();
            // 有達到門檻的網站用它，才寫位址
            let of: Vec<&Tracked> = self.tracked.iter().filter(|t| t.lines.iter().any(|l| l.ip == Some(s.ip))).collect();
            let named = who.admin || of.iter().any(|t| (who.named)(&t.site).is_some());
            let provider = self.route(s.ip).map(|r| r.provider).or_else(|| of.first().map(|t| t.provider));
            json!({
                "ip": who.node(Some(s.ip), named), "provider": provider, "orig": s.orig, "mbps": last.map(|x| x.1),
                "usualMbps": s.usual(), "at": who.at(last.map_or(0, |x| u64::from(x.0) * 60), named),
            })
        });
        l.collect::<Vec<_>>().into()
    }

    fn alert_json(&self) -> Value {
        let t = &self.tally;
        json!({
            "stats": {
                "suspect": t.suspect, "severe": t.severe, "severeFalse": t.severe_false, "cleared": t.cleared,
                "dismissed": t.not_confirmed + t.cleared, "notConfirmed": t.not_confirmed, "lineBusy": t.line_busy,
                "degraded": t.degraded, "switched": t.switched, "improved": t.improved, "bounced": t.back_soon,
                "recovered": t.recovered, "newNormal": t.new_normal, "hints": t.hints,
            },
            "quota": self.quota.json(&self.k, self.cfg.speed_daily_mb),
        })
    }

    /// 今天用掉的流量與現在的間隔
    fn budget_json(&self) -> Value {
        let (q, mb) = (&self.quota, self.cfg.daily_mb);
        let save = q.save(mb);
        let why = match save {
            alert::Save::No => "",
            alert::Save::Slow => "今天的流量用到八成了：先停例行的測速與外部資料，剩下的留給異常時的檢查",
            alert::Save::Limit => "今天的流量用完了：只確認連線，台灣時間早上 8 點重新計算",
        };
        json!({
            "dailyMB": mb, "totalBytesToday": u64::from(q.total_kb()) * 1024, "httpsBytesToday": u64::from(q.https_kb) * 1024,
            "extBytesToday": u64::from(q.ext_kb) * 1024, "saving": save.name(), "savingText": why,
            "httpsToday": q.https, "connsToday": q.conns, "speedBytesToday": u64::from(q.speed_kb()) * 1024,
            "slotSec": self.k.slot, "fullEverySec": self.k.full, "fullIdleSec": alert::FULL_IDLE_SECS,
            "speedDailyMB": self.cfg.speed_daily_mb, "speedEverySec": self.k.speed_every, "speedBadEverySec": SPEED_BAD_EVERY_SECS,
            "memoryBytes": self.approx_bytes(),
        })
    }

    /// `/api/status` 的 `linewatch`（主程式再補 `ext`）
    pub(crate) fn status_json(&self) -> Value {
        let n = |s: RouteState| self.routes.iter().filter(|r| r.a.state == s).count();
        json!({
            "enabled": self.on(), "lite": self.cfg.lite, "alert": self.cfg.alert, "level": self.level_name(),
            "routes": self.routes.len(), "suspect": n(RouteState::Suspect), "degraded": n(RouteState::Degraded), "held": n(RouteState::Held),
            "slowSpeed": self.routes.iter().filter(|r| r.a.abnormal() && r.a.why == WHY_SPEED).count(),
            "flapping": self.routes.iter().filter(|r| r.a.flapping).count(),
            "tracked": self.tracked.len(), "switchesToday": self.quota.switches, "ttlShortened": !self.short.is_empty(),
            "speed": self.cfg.speed.name(), "speedBytesToday": u64::from(self.quota.speed_kb()) * 1024,
        })
    }

    // ------------------------------------------------------------ 存檔

    /// 歷史、延遲的每小時與每天、事件紀錄、今天的用量。不存 24 小時的細格與路線的平常（重新啟動後重新量）
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        let mut keep = HIST_DAYS;
        loop {
            let v = self.snapshot_json(keep).to_string().into_bytes();
            if v.len() <= SNAPSHOT_MAX || keep == 0 {
                return v;
            }
            // 太大：先放掉最舊的
            keep -= 1;
        }
    }

    fn snapshot_json(&self, keep: usize) -> Value {
        let today = self.hist.iter().filter_map(|h| h.days.last()).map(|d| d.day).max().unwrap_or(0);
        // 一天 13 個數字，全部排成一列（32 個網站 × 31 天，多一層括號就多好幾 KB）。第一個＝幾天以前 × 2＋兩條線一樣；
        // 第一次選的那條線記「少幾個時段」，平常是 0
        let day = |d: &SiteDay| {
            [
                (today - d.day.min(today)) * 2 + u16::from(d.same),
                d.n,
                d.o[0],
                d.o[1],
                d.s[0],
                d.s[1],
                d.n.saturating_sub(d.pn),
                d.p[0],
                d.p[1],
                d.ps[0],
                d.ps[1],
                u16::from_le_bytes(d.worst),
                d.c,
            ]
        };
        let hist: Vec<Value> = self
            .hist
            .iter()
            .map(|h| {
                let days = h.days.iter().filter(|d| usize::from(today - d.day.min(today)) < keep);
                json!([&*h.site, days.flat_map(day).collect::<Vec<u16>>()])
            })
            .collect();
        let events: Vec<Value> = self
            .events
            .iter()
            .map(|e| {
                json!([
                    e.at,
                    e.kind,
                    e.reason,
                    e.provider,
                    place_str(&e.place),
                    place_str(&e.to_place),
                    e.before,
                    e.during,
                    e.site.as_deref(),
                    e.node,
                    e.to
                ])
            })
            .collect();
        let q = &self.quota;
        json!({
            "v": VERSION, "slotSec": self.k.slot, "histDay": today, "hist": hist,
            "hour": ring_json(&self.lat[1]), "day": ring_json(&self.lat[2]), "days": ring_json(&self.days),
            "webHour": ring_json(&self.web[1]), "webDay": ring_json(&self.web[2]),
            "events": events,
            "quota": [q.day, q.switches, q.recheck_day, q.ext, q.ttl_global, q.speed_routine, q.speed_extra, q.https, q.https_kb, q.conns, q.ext_kb],
        })
    }

    pub(crate) fn restore(&mut self, bytes: &[u8], now: u64) {
        if !self.on() || bytes.len() > SNAPSHOT_MAX * 4 {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(bytes) else { return };
        // 時段長度換過（改了減量）：時段數不能混在一起算
        if v["v"] != json!(VERSION) || v["slotSec"] != json!(self.k.slot) {
            return;
        }
        let today = (now / 86_400) as u32;
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let n = |v: &Value| v.as_u64().unwrap_or(0);
        let n16 = |v: &Value| n(v).min(65_535) as u16;
        let n32 = |v: &Value| n(v).min(u64::from(u32::MAX)) as u32;
        let last = n16(&v["histDay"]);
        self.hist = list(&v["hist"])
            .iter()
            .filter_map(|h| {
                let site = h[0].as_str().filter(|s| !s.is_empty() && s.len() <= 253)?;
                let all: Vec<u16> = list(&h[1]).iter().map(n16).collect();
                let mut days: Vec<SiteDay> = all
                    .as_chunks::<13>()
                    .0
                    .iter()
                    .map(|d| SiteDay {
                        day: last.saturating_sub(d[0] / 2),
                        n: d[1],
                        o: [d[2], d[3]],
                        s: [d[4], d[5]],
                        pn: d[1].saturating_sub(d[6]),
                        p: [d[7], d[8]],
                        ps: [d[9], d[10]],
                        worst: d[11].to_le_bytes(),
                        same: d[0] % 2 == 1,
                        c: d[12],
                    })
                    .filter(|d| u32::from(d.day) <= today && today - u32::from(d.day) < HIST_DAYS as u32)
                    .collect();
                days.sort_by_key(|d| d.day);
                days.dedup_by_key(|d| d.day);
                (!days.is_empty()).then(|| Hist {
                    site: Arc::from(site),
                    days,
                })
            })
            .take(HIST_SITES)
            .collect();
        ring_restore(&mut self.lat[1], &v["hour"], (now / 3600) as u32);
        ring_restore(&mut self.lat[2], &v["day"], today);
        ring_restore(&mut self.web[1], &v["webHour"], (now / 3600) as u32);
        ring_restore(&mut self.web[2], &v["webDay"], today);
        ring_restore(&mut self.days, &v["days"], today);
        let max = self.event_max();
        let mut events: Vec<Event> = list(&v["events"]).iter().filter_map(|e| event_of(e, now)).collect();
        events.drain(..events.len().saturating_sub(max));
        self.events = events.into();
        let q = &v["quota"];
        if n(&q[0]) == u64::from(today) {
            self.quota.day = today;
            self.quota.switches = n16(&q[1]);
            self.quota.recheck_day = n16(&q[2]);
            self.quota.ext = n16(&q[3]);
            self.quota.ttl_global = n32(&q[4]);
            self.quota.speed_routine = n32(&q[5]);
            self.quota.speed_extra = n32(&q[6]);
            self.quota.https = n32(&q[7]);
            self.quota.https_kb = n32(&q[8]);
            self.quota.conns = n32(&q[9]);
            self.quota.ext_kb = n32(&q[10]);
        }
    }
}

fn ring_json<const N: usize>(r: &Ring<[u16; N]>) -> Value
where
    [u16; N]: Copy + Default,
{
    let (from, to) = r.span();
    json!([from, (from..=to).flat_map(|i| r.get(i)).collect::<Vec<u16>>()])
}

fn ring_restore<const N: usize>(r: &mut Ring<[u16; N]>, v: &Value, now: u32)
where
    [u16; N]: Copy + Default,
{
    let (Some(from), Some(l)) = (v[0].as_u64(), v[1].as_array()) else {
        return;
    };
    for (i, c) in l.as_chunks::<N>().0.iter().enumerate() {
        let at = from + i as u64;
        // 比現在還晚的（時鐘曾經不對）不收
        if at <= u64::from(now) {
            let mut x = <[u16; N]>::default();
            x.iter_mut()
                .zip(c)
                .for_each(|(a, b)| *a = b.as_u64().unwrap_or(0).min(65_535) as u16);
            r.set(at as u32, x);
        }
    }
}

/// 存檔裡的事件：代號只收認得的
fn event_of(e: &Value, now: u64) -> Option<Event> {
    const KINDS: [&str; 8] = ["suspect", "switch", "degraded", "recover", "flapping", "new-normal", "busy", "ext"];
    const REASONS: [&str; 7] = ["slow", "speed", "line-busy", "not-confirmed", "cleared", "isp", "official"];
    let known = |l: &[&'static str], v: &Value| v.as_str().and_then(|s| l.iter().find(|x| **x == s).copied());
    let ip = |v: &Value| v.as_str().and_then(|s| s.parse().ok());
    let n16 = |v: &Value| v.as_u64().unwrap_or(0).min(32_767) as u16;
    let place = |v: &Value| super::work::place_of(v.as_str().unwrap_or(""));
    Some(Event {
        at: e[0].as_u64().filter(|t| *t <= now + 60)?,
        kind: known(&KINDS, &e[1])?,
        reason: known(&REASONS, &e[2])?,
        provider: match e[3].as_str()? {
            "" => "",
            p => providers::get(p).map_or(providers::OTHER, |x| x.name),
        },
        place: place(&e[4]),
        to_place: place(&e[5]),
        before: n16(&e[6]),
        during: n16(&e[7]),
        site: e[8].as_str().filter(|s| s.len() <= 253).map(Arc::from),
        node: ip(&e[9]),
        to: ip(&e[10]),
    })
}
