//! 自己收集的 CDN 節點（3.7.0，`cdn.ecs.learn`）：`state/cdn/ecs-nodes.json`
//!
//! 依查詢來源分流的 CDN 多半沒有公布 IP 範圍。黑潮帶台灣與鄰近國家的網段去問時，順手把量得到、距離不差的節點
//! 記在「這一家」底下；同一家的其他網站比較慢時，拿來當候選。節點只是候選：每個網站都要自己用 HTTPS 驗證過
//! （憑證相符、跟原本是同一個網站）才會用，所以不需要 IP 範圍把關。
//!
//! - 盡量多留，**沒有時間到就丟**：用之前一定重新量、重新驗證，舊的留著沒有壞處。
//! - 只淘汰品質不好的：間隔開來連續 3 次連不上，或連續 3 次明顯比同一家當時最快的慢。
//! - 有上限（每家 [`MAX_PER_PROVIDER`]、總共 [`MAX_TOTAL`]）：滿了換掉最慢的。
//!
//! 另外記每一家「試了有沒有用」：只認得的 CDN 連續試很多個網站都沒有更近的節點，就停一週再試（不重複做沒有用的查詢）。

use crate::nodelib::tune;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const FILE: &str = "cdn/ecs-nodes.json";
/// IPv6 的（3.8.1）
pub const FILE6: &str = "cdn/ecs-nodes6.json";
/// 每家最多留幾個
pub const MAX_PER_PROVIDER: usize = 2000;
/// 全部最多留幾個（一個約 50 bytes，滿了約 400 KB）
pub const MAX_TOTAL: usize = 8000;
/// 連續幾次不好就淘汰
const STRIKES: u8 = 3;
/// 連不上：至少隔幾分鐘才算下一次（同一次斷線不會連算三次）
const FAIL_GAP_MIN: u32 = 30;
/// 太慢：至少隔幾分鐘才算下一次（一個晚上的尖峰不會連算三次）
const SLOW_GAP_MIN: u32 = 360;
/// 還沒有成功過的，連續試幾個網站沒有用就先停
const TRIAL_FAILS: u16 = 12;
/// 不太可能換得到的（沒收錄的 `other:…`、調查時問哪裡都一樣的）：連續幾個沒有用就停
const RARE_FAILS: u16 = 4;
/// 沒收錄的最多記幾家、每小時最多試幾個網站
const OTHER_MAX: usize = 200;
const OTHER_PER_HOUR: u8 = 20;
/// 品質（中位數＋抖動＋掉包）量過之後多久內不重量（分鐘）、最多記幾個
const QUALITY_MIN: u32 = 60;
const QUALITY_MAX: usize = 256;
/// 成功過的，連續幾個沒有用才停
const PROVEN_FAILS: u16 = 60;
/// 同一個主網域連續幾次沒有用，這個主網域就先停（3.8.0；沒收錄的用比較小的 [`RARE_FAILS`]）
const ZONE_FAILS: u8 = 12;
/// 每家最多記幾個沒有用的主網域（要比 [`PROVEN_FAILS`] 多）
const ZONES_MAX: usize = 64;
/// 停多久（分鐘）
const PAUSE_MIN: u32 = 7 * 24 * 60;
/// 鄰近網段成功幾次之後，只問有用過的那幾個
const NEAR_LEARNED: u32 = 6;
/// 連續問了幾次都沒有用，也改成只問幾個
const NEAR_IDLE: u16 = 12;
/// 每家最多記幾種 CNAME 類型（3.8.0）
const KINDS_MAX: usize = 64;
/// 尖峰量到的延遲用多久、多久重量一次（分鐘）
const PEAK_KEEP_MIN: u32 = 14 * 24 * 60;
const PEAK_AGAIN_MIN: u32 = 3 * 24 * 60;

/// 一個節點：（延遲毫秒，上次量的時間（分鐘），連續連不上，連續太慢）
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Node(pub f32, pub u32, pub u8, pub u8);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Prov {
    pub nodes: IndexMap<IpAddr, Node>,
    /// 找到更近節點的次數
    pub wins: u32,
    /// 連續幾個網站沒有用（同一個主網域的只算一個，3.8.0）
    fails: u16,
    /// 最近沒有用的主網域（3.8.0）
    #[serde(skip_serializing_if = "Vec::is_empty")]
    zones: Vec<Miss>,
    /// 停到什麼時候（分鐘；0 = 沒有停）
    pause_until: u32,
    /// 鄰近網段各成功幾次
    pub near: IndexMap<String, u32>,
    /// 上次鄰近網段成功之後，又問了幾次鄰近網段
    near_idle: u16,
    /// 輪流用的計數
    turn: u16,
    /// 節點服務過哪一種 CNAME 類型（3.8.0，[`crate::nodelib::kind_of`]）：（類型 → 節點）。沒有列的是不明
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    kinds: IndexMap<String, Vec<IpAddr>>,
    /// 晚上尖峰量到的（3.8.1，`jobs/recheck.rs`）：（毫秒，量的時間（分鐘））。排快慢時跟平常的比，用比較差的那個
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    peak: IndexMap<IpAddr, (f32, u32)>,
    /// 台灣沒有節點的業者（3.8.0）：上次把台灣網段全部問一遍的時間（分鐘）；自己問到過台灣的節點
    #[serde(skip_serializing_if = "is_zero")]
    tw_full: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tw_found: bool,
    /// 拿已知的節點（自己收的、節點庫的）給別的網站，哪一種類型連續幾次不行：（次數，輪流的計數）。
    /// 分類型記（3.8.0）：一種類型的憑證不通用，不影響同一家的其他類型
    #[serde(skip)]
    borrow: IndexMap<String, (u16, u16)>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// 一個主網域試了沒有用：（主網域的雜湊，連續幾次，停到什麼時候（分鐘；0 = 沒有停），有沒有算進這一家的 `fails`）。
/// 影音這類一個主網域有很多網址，只算一次才不會一個網站就讓整家停掉；它自己試太多次也要停，不要一直重問
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Miss(u32, u8, u32, bool);

/// 主網域的 FNV-1a 雜湊（不分大小寫、不配置）。撞到的機率很低，撞到也只是兩個主網域一起算
fn zone_hash(name: &str) -> u32 {
    fnv(crate::providers::zone_of(name))
}

pub(crate) fn fnv(s: &str) -> u32 {
    s.bytes().fold(0x811C_9DC5, |h, b| {
        (h ^ u32::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0193)
    })
}

/// 離峰重新驗證的一輪：從什麼時候開始（分鐘），每一種（`業者|類型`）的節點庫試到第幾個
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Round {
    pub start: u32,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub pos: IndexMap<String, u16>,
}

impl Round {
    fn is_empty(&self) -> bool {
        self.start == 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Nodes {
    #[serde(default)]
    pub providers: IndexMap<String, Prov>,
    /// 離峰重新驗證這一輪的進度（3.8.1，`jobs/recheck.rs`）
    #[serde(default, skip_serializing_if = "Round::is_empty")]
    pub round: Round,
    #[serde(skip)]
    pub dirty: bool,
    /// 沒收錄的這一小時試了幾個：（第幾個小時，次數）
    #[serde(skip)]
    other_hour: (u32, u8),
    /// 附帶的節點庫跟這條線路合不合（3.8.0，`nodelib.rs`）
    #[serde(skip)]
    pub fit: crate::nodelib::LibFit,
    /// 節點的品質分數（越低越好）與量的時間（分鐘）
    #[serde(skip)]
    quality: std::collections::HashMap<IpAddr, (f64, u32)>,
}

impl Prov {
    fn forget_kind(&mut self, ip: IpAddr) {
        self.kinds.values_mut().for_each(|l| l.retain(|x| *x != ip));
        self.kinds.retain(|_, l| !l.is_empty());
    }

    fn remove(&mut self, ip: IpAddr) {
        self.nodes.swap_remove(&ip);
        self.peak.swap_remove(&ip);
        self.forget_kind(ip);
    }

    /// 排快慢用的延遲：平常的、尖峰的（[`PEAK_KEEP_MIN`] 以內量的）取比較差的
    fn score(&self, ip: &IpAddr, x: &Node) -> f32 {
        let now = (crate::util::now_ms() / 60_000) as u32;
        let peak = self.peak.get(ip).filter(|p| now.saturating_sub(p.1) < PEAK_KEEP_MIN);
        peak.map_or(x.0, |p| p.0.max(x.0))
    }

    /// 這種類型可以用的：同一種的、類型不明的
    fn of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = (&'a IpAddr, &'a Node)> {
        let other: std::collections::HashSet<IpAddr> = self
            .kinds
            .iter()
            .filter(|(k, _)| !kind.is_empty() && *k != kind)
            .flat_map(|(_, l)| l.iter().copied())
            .collect();
        self.nodes.iter().filter(move |(ip, _)| !other.contains(*ip))
    }
}

/// 節點少、試幾個就知道有沒有用的
fn is_rare(provider: &str) -> bool {
    provider.starts_with(crate::providers::OTHER_KEY) || crate::providers::get(provider).is_some_and(|p| p.rare)
}

/// 記錄一次量測的結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noted {
    New,
    Kept,
    /// 品質不好，淘汰
    Dropped,
    /// 沒有收（太慢、滿了、或連不上的新節點）
    Skipped,
}

/// 比當時同一家最快的慢多少算「明顯慢」：3 倍而且多 40 毫秒以上
fn slow_limit(best: f64) -> f64 {
    (best * 3.0).max(best + 40.0)
}

impl Nodes {
    pub fn from_json(b: &[u8]) -> anyhow::Result<Nodes> {
        let mut n: Nodes = serde_json::from_slice(b)?;
        // 已經不收錄的業者（3.8.0：停止營運的）略過
        n.providers
            .retain(|k, _| k.starts_with(crate::providers::OTHER_KEY) || crate::providers::get(k).is_some());
        for p in n.providers.values_mut() {
            p.nodes.retain(|_, x| x.0.is_finite() && x.0 >= 0.0);
            p.nodes.truncate(MAX_PER_PROVIDER);
            p.zones.truncate(ZONES_MAX);
            let nodes = &p.nodes;
            p.peak.retain(|ip, x| x.0.is_finite() && nodes.contains_key(ip));
            p.kinds.truncate(KINDS_MAX);
            let nodes = &p.nodes;
            p.kinds.values_mut().for_each(|l| {
                l.retain(|ip| nodes.contains_key(ip));
                l.truncate(MAX_PER_PROVIDER);
            });
        }
        Ok(n)
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn total(&self) -> usize {
        self.providers.values().map(|p| p.nodes.len()).sum()
    }

    fn prov(&mut self, provider: &str) -> &mut Prov {
        if !self.providers.contains_key(provider) {
            self.providers.insert(provider.to_string(), Prov::default());
        }
        self.providers.get_mut(provider).unwrap()
    }

    /// 量到一個節點（`ms` 是 `None` = 連不上）。`best`：這一輪同一家最快的延遲（毫秒）；`now`：分鐘
    pub fn note(&mut self, provider: &str, ip: IpAddr, ms: Option<f64>, best: f64, now: u32) -> Noted {
        let total = self.total();
        let known = self.providers.get(provider).and_then(|p| p.nodes.get(&ip)).copied();
        let Some(Node(old, at, fails, slow)) = known else {
            // 新節點：連不上的、明顯慢的不收
            let Some(ms) = ms.filter(|m| m.is_finite() && *m <= slow_limit(best)) else {
                return Noted::Skipped;
            };
            let p = self.prov(provider);
            if p.nodes.len() >= MAX_PER_PROVIDER || total >= MAX_TOTAL {
                // 滿了：換掉這一家最慢的（新的要比較快才換）
                let worst = p.nodes.iter().max_by(|a, b| a.1 .0.total_cmp(&b.1 .0)).map(|(k, v)| (*k, v.0));
                match worst {
                    Some((k, w)) if w > ms as f32 => p.remove(k),
                    _ => return Noted::Skipped,
                };
            }
            p.nodes.insert(ip, Node(ms as f32, now, 0, 0));
            self.dirty = true;
            return Noted::New;
        };
        let since = now.saturating_sub(at);
        let next = match ms.filter(|m| m.is_finite()) {
            None if fails == 0 || since >= FAIL_GAP_MIN => Node(old, now, fails + 1, slow),
            None => return Noted::Kept,
            Some(m) if m > slow_limit(best) => {
                if slow != 0 && since < SLOW_GAP_MIN {
                    return Noted::Kept;
                }
                Node(m as f32, now, 0, slow + 1)
            }
            Some(m) => Node(m as f32, now, 0, 0),
        };
        let p = self.prov(provider);
        if next.2 >= STRIKES || next.3 >= STRIKES {
            p.remove(ip);
            self.dirty = true;
            return Noted::Dropped;
        }
        p.nodes.insert(ip, next);
        // 只有延遲小幅變動時不必寫檔（少寫 Flash）
        if next.2 != fails || next.3 != slow || (next.0 - old).abs() > (old * 0.3).max(5.0) {
            self.dirty = true;
        }
        Noted::Kept
    }

    /// 這些節點服務過 `kind` 這種類型的網站（3.8.0）。一個節點只記最近的一種；還沒收的不記
    pub fn set_kind(&mut self, provider: &str, kind: &str, ips: &[IpAddr]) {
        let Some(p) = self.providers.get_mut(provider).filter(|_| !kind.is_empty()) else {
            return;
        };
        for ip in ips {
            if !p.nodes.contains_key(ip) || p.kinds.get(kind).is_some_and(|l| l.contains(ip)) {
                continue;
            }
            p.forget_kind(*ip);
            if p.kinds.len() >= KINDS_MAX && !p.kinds.contains_key(kind) {
                p.kinds.shift_remove_index(0);
            }
            p.kinds.entry(kind.to_string()).or_default().push(*ip);
            self.dirty = true;
        }
    }

    /// 現在要不要拿已知的節點給這種類型的網站試：連續很多次都不行就每 8 次試一次
    pub fn borrow_ready(&mut self, provider: &str, kind: &str) -> bool {
        let Some(x) = self.providers.get_mut(provider).and_then(|p| p.borrow.get_mut(kind)) else {
            return true;
        };
        if x.0 < tune::BORROW_FAILS {
            return true;
        }
        x.1 = x.1.wrapping_add(1);
        x.1.is_multiple_of(8)
    }

    /// 挑幾個候選給這個網站試：上次用的 → 同一種類型最快的 → 類型不明的 → 最久沒量的一個（輪流重新量，全部都會輪到）。
    /// 只服務過別種類型的不試（3.8.0：憑證多半不通用）；`kind` 是空的 = 不分類型
    pub fn pick(&mut self, provider: &str, kind: &str, used: &[IpAddr], skip: &[IpAddr], n: usize) -> Vec<IpAddr> {
        let Some(p) = self.providers.get(provider).filter(|p| !p.nodes.is_empty()) else {
            return vec![];
        };
        // 0 = 同一種、1 = 不明、2 = 別種
        let group: std::collections::HashMap<IpAddr, u8> = p
            .kinds
            .iter()
            .filter(|_| !kind.is_empty())
            .flat_map(|(k, l)| l.iter().map(move |ip| (*ip, if k == kind { 0 } else { 2 })))
            .collect();
        let of = |ip: &IpAddr| group.get(ip).copied().unwrap_or(1);
        let mut out: Vec<IpAddr> = used
            .iter()
            .copied()
            .filter(|ip| p.nodes.contains_key(ip) && !skip.contains(ip))
            .collect();
        out.truncate(2);
        let mut rest: Vec<(IpAddr, Node)> = p
            .nodes
            .iter()
            .filter(|(ip, _)| !skip.contains(ip) && !out.contains(ip) && of(ip) < 2)
            .map(|(ip, x)| (*ip, *x))
            .collect();
        let score: std::collections::HashMap<IpAddr, f32> = rest.iter().map(|(ip, x)| (*ip, p.score(ip, x))).collect();
        let key = |x: &(IpAddr, Node)| (x.1 .2, of(&x.0), score[&x.0]);
        rest.sort_by(|a, b| key(a).partial_cmp(&key(b)).unwrap_or(std::cmp::Ordering::Equal));
        let fast = n.saturating_sub(out.len() + 1);
        out.extend(rest.iter().take(fast).map(|x| x.0));
        if let Some(x) = rest.iter().skip(fast).min_by_key(|x| x.1 .1) {
            out.push(x.0);
        }
        out.truncate(n);
        out
    }

    /// 離峰重新驗證：這種類型裡這一輪還沒量過的，最久沒量的在前
    pub fn due(&self, provider: &str, kind: &str) -> Vec<IpAddr> {
        let Some(p) = self.providers.get(provider) else { return vec![] };
        let mut l: Vec<_> = p
            .of_kind(kind)
            .filter(|x| x.1 .1 < self.round.start)
            .map(|x| (x.1 .1, *x.0))
            .collect();
        l.sort_by_key(|x| x.0);
        l.into_iter().map(|x| x.1).collect()
    }

    /// 這種類型現在連得上的有幾個、最快的多快
    pub fn usable(&self, provider: &str, kind: &str) -> (usize, f64) {
        let ok = self
            .providers
            .get(provider)
            .into_iter()
            .flat_map(|p| p.of_kind(kind))
            .filter(|x| x.1 .2 == 0);
        ok.fold((0, f64::INFINITY), |(n, m), x| (n + 1, m.min(x.1 .0 as f64)))
    }

    /// 尖峰要量的：這種類型最快的 `n` 個裡，最近沒有在尖峰量過的
    pub fn peak_due(&self, provider: &str, kind: &str, n: usize, now: u32) -> Vec<IpAddr> {
        let Some(p) = self.providers.get(provider) else { return vec![] };
        let mut l: Vec<_> = p
            .of_kind(kind)
            .filter(|x| x.1 .2 == 0)
            .map(|(ip, x)| (p.score(ip, x), *ip))
            .collect();
        l.sort_by(|a, b| a.0.total_cmp(&b.0));
        let fresh = |ip: &IpAddr| p.peak.get(ip).is_some_and(|x| now.saturating_sub(x.1) < PEAK_AGAIN_MIN);
        l.into_iter().take(n).map(|x| x.1).filter(|ip| !fresh(ip)).collect()
    }

    pub fn set_peak(&mut self, provider: &str, ip: IpAddr, ms: f64, now: u32) {
        if let Some(p) = self.providers.get_mut(provider).filter(|p| p.nodes.contains_key(&ip)) {
            p.peak.insert(ip, (ms as f32, now));
            self.dirty = true;
        }
    }

    /// 已知的節點給這個網站試（3.8.0）：自己收過的，加上附帶的節點庫裡同類的，合起來最多 [`tune::KNOWN_TRY`] 個。
    /// 回（IP，節點庫裡的毫秒；自己的是 `None`）。自己量過的優先，節點庫只補自己不知道的；
    /// 自己最快的比節點庫的明顯慢時，位子讓給節點庫的（不然自己只收過日本的，就永遠不會試到台灣的）。
    /// `good`：這個延遲比原本的明顯快
    pub fn known(
        &mut self,
        provider: &str,
        kind: &str,
        used: &[IpAddr],
        skip: &[IpAddr],
        lib: Option<&crate::nodelib::Picked>,
        good: impl Fn(f64) -> bool,
    ) -> Vec<(IpAddr, Option<u16>)> {
        let own = self.pick(provider, kind, used, skip, tune::KNOWN_TRY);
        let nodes = self.providers.get(provider).map(|p| &p.nodes);
        let fastest = own
            .iter()
            .filter_map(|ip| nodes?.get(ip))
            .map(|n| n.0 as f64)
            .fold(f64::INFINITY, f64::min);
        let list: Vec<_> = lib
            .iter()
            .flat_map(|l| &l.list)
            .filter(|c| !skip.contains(&c.ip) && !nodes.is_some_and(|n| n.contains_key(&c.ip)))
            .copied()
            .collect();
        let tries = lib.map_or(0, |l| l.share.tries());
        let slower = list.first().is_some_and(|c| fastest > (c.ms + tune::GRADE_MS) as f64);
        let keep = if slower && self.fit.trusted() {
            tune::KNOWN_TRY - tries.min(tune::KNOWN_TRY - 1)
        } else {
            tune::KNOWN_TRY
        };
        let mut out: Vec<_> = own.into_iter().take(keep).map(|ip| (ip, None)).collect();
        let n = tries.min(tune::KNOWN_TRY - out.len());
        out.extend(self.fit.choose(&list, n, good).iter().map(|c| (c.ip, Some(c.ms))));
        out
    }

    /// 沒收錄的 CDN 現在能不能再試一個網站：沒有停著、這一小時的次數與家數都還沒滿（只看，不算次數）
    pub fn other_ready(&self, key: &str, now: u32) -> bool {
        if self.paused(key, now) || (self.other_hour.0 == now / 60 && self.other_hour.1 >= OTHER_PER_HOUR) {
            return false;
        }
        self.providers.contains_key(key) || self.others().count() < OTHER_MAX || self.useless_other(now).is_some()
    }

    fn others(&self) -> impl Iterator<Item = (&String, &Prov)> {
        self.providers.iter().filter(|(k, _)| k.starts_with(crate::providers::OTHER_KEY))
    }

    fn useless_other(&self, now: u32) -> Option<String> {
        self.others()
            .find(|(_, p)| p.wins == 0 && p.pause_until <= now)
            .map(|(k, _)| k.clone())
    }

    /// 開始試一個沒收錄的：算一次；家數滿了換掉沒有用的那家
    pub fn other_start(&mut self, key: &str, now: u32) {
        if self.other_hour.0 != now / 60 {
            self.other_hour = (now / 60, 0);
        }
        self.other_hour.1 = self.other_hour.1.saturating_add(1);
        if !self.providers.contains_key(key) && self.others().count() >= OTHER_MAX {
            if let Some(old) = self.useless_other(now) {
                self.providers.shift_remove(&old);
            }
        }
    }

    /// 這個節點最近量過的品質
    pub fn quality(&self, ip: IpAddr, now: u32) -> Option<f64> {
        self.quality.get(&ip).filter(|x| now.saturating_sub(x.1) < QUALITY_MIN).map(|x| x.0)
    }

    pub fn set_quality(&mut self, ip: IpAddr, score: f64, now: u32) {
        if self.quality.len() >= QUALITY_MAX {
            self.quality.clear();
        }
        self.quality.insert(ip, (score, now));
    }

    /// 拿已知的節點來試的結果。只記「這種類型借不借得到」：憑證不符是節點不服務這個網站，不是節點壞了，
    /// 不動節點、也不影響同一家的其他類型
    pub fn borrowed(&mut self, provider: &str, kind: &str, ok: bool) {
        let p = self.prov(provider);
        if ok {
            p.borrow.swap_remove(kind);
            return;
        }
        if p.borrow.len() >= KINDS_MAX && !p.borrow.contains_key(kind) {
            p.borrow.shift_remove_index(0);
        }
        let x = p.borrow.entry(kind.to_string()).or_default();
        x.0 = x.0.saturating_add(1);
    }

    /// 台灣沒有節點的業者（3.8.0）：這次要不要把台灣網段全部問一遍。一週一次；自己問到過台灣節點的一律要
    pub fn tw_full(&mut self, provider: &str, now: u32) -> bool {
        let p = self.prov(provider);
        if p.tw_found {
            return true;
        }
        if p.tw_full != 0 && now.saturating_sub(p.tw_full) < tune::TW_FULL_MIN {
            return false;
        }
        p.tw_full = now;
        self.dirty = true;
        true
    }

    /// 帶台灣網段問到了台灣的節點
    pub fn tw_seen(&mut self, provider: &str) {
        let p = self.prov(provider);
        if !p.tw_found {
            p.tw_found = true;
            self.dirty = true;
        }
    }

    /// 這一家現在停著嗎（連續試了很多個網站都沒有用）
    pub fn paused(&self, provider: &str, now: u32) -> bool {
        self.providers.get(provider).is_some_and(|p| p.pause_until > now)
    }

    /// 這個網站的主網域現在停著嗎（同一個主網域連續試了很多次都沒有用）。查詢路徑用：最多比 [`ZONES_MAX`] 個整數
    pub fn zone_paused(&self, provider: &str, site: &str, now: u32) -> bool {
        self.providers.get(provider).is_some_and(|p| {
            p.zones.iter().any(|z| z.2 > now) && {
                let h = zone_hash(site);
                p.zones.iter().any(|z| z.0 == h && z.2 > now)
            }
        })
    }

    /// 一個網站試完了：有沒有找到更近的節點、是哪個鄰近網段的。
    /// 「連續幾個網站沒有用」同一個主網域只算一個（3.8.0，所有 CDN 一樣）
    pub fn tried(&mut self, provider: &str, site: &str, ok: bool, near: Option<&str>, now: u32) {
        let zone = zone_hash(site);
        let p = self.prov(provider);
        if ok {
            p.wins = p.wins.saturating_add(1);
            p.fails = 0;
            // 這個主網域有用：重新算。其他主網域自己連續幾次照記，只是不再算進這一家的「連續」
            p.zones.retain(|z| z.0 != zone);
            p.zones.iter_mut().for_each(|z| z.3 = false);
            if let Some(s) = near {
                *p.near.entry(s.to_string()).or_default() += 1;
                p.near_idle = 0;
            }
            self.dirty = true;
        } else {
            self.missed(provider, site, true, now);
        }
    }

    /// 一個網站試完沒有找到更近的。`whole`：算不算進這一家的「連續沒有用」；不算的只記這個主網域
    pub fn missed(&mut self, provider: &str, site: &str, whole: bool, now: u32) {
        let rare = is_rare(provider);
        let zone = zone_hash(site);
        let p = self.prov(provider);
        {
            let at = match p.zones.iter().position(|z| z.0 == zone) {
                Some(i) => i,
                None => {
                    if p.zones.len() >= ZONES_MAX {
                        // 滿了：換掉沒有算進去、也沒有停著的；都沒有就換最舊的
                        let old = p.zones.iter().position(|z| !z.3 && z.2 <= now).unwrap_or(0);
                        p.zones.remove(old);
                    }
                    p.zones.push(Miss(zone, 0, 0, false));
                    p.zones.len() - 1
                }
            };
            let z = &mut p.zones[at];
            z.1 = z.1.saturating_add(1);
            z.3 |= whole;
            let stop_zone = z.1 >= if rare { RARE_FAILS as u8 } else { ZONE_FAILS };
            if stop_zone {
                *z = Miss(zone, 0, now + PAUSE_MIN, z.3);
            }
            p.fails = p.zones.iter().filter(|z| z.3).count() as u16;
            let limit = match (p.wins, rare) {
                (0, true) => RARE_FAILS,
                (0, false) => TRIAL_FAILS,
                _ => PROVEN_FAILS,
            };
            if p.fails >= limit {
                p.fails = 0;
                p.zones.clear();
                p.pause_until = now + PAUSE_MIN;
            }
            if stop_zone || p.pause_until > now {
                self.dirty = true; // 平常的「沒有用」不必寫檔（少寫 Flash）
            }
        }
    }

    /// 這一家要問哪些鄰近網段：累積夠了就只問最常成功的 3 個，再輪流加問 1 個（路由會變，其他的還有機會）
    pub fn near_order(&mut self, provider: &str, list: &[String]) -> Vec<String> {
        let p = self.prov(provider);
        p.near_idle = p.near_idle.saturating_add(1);
        let won = |s: &String| p.near.get(s).copied().unwrap_or(0);
        if list.iter().map(won).sum::<u32>() < NEAR_LEARNED && p.near_idle <= NEAR_IDLE {
            return list.to_vec();
        }
        let mut by: Vec<&String> = list.iter().collect();
        by.sort_by_key(|s| std::cmp::Reverse(won(s)));
        let top = by.iter().take(3).filter(|s| won(s) > 0).count();
        let mut out: Vec<String> = by[..top].iter().map(|s| s.to_string()).collect();
        let rest = &by[top..];
        if !rest.is_empty() {
            p.turn = p.turn.wrapping_add(1);
            out.push(rest[p.turn as usize % rest.len()].to_string());
        }
        out
    }

    /// 換了線路：「試了沒用」要重來，節點與有用過的鄰近網段留著（用之前本來就會重新量）
    pub fn wan_changed(&mut self) {
        self.quality.clear();
        self.fit.reset();
        self.round = Round::default();
        for p in self.providers.values_mut() {
            p.fails = 0;
            p.zones.clear();
            p.pause_until = 0;
            p.borrow.clear();
            p.peak.clear();
            (p.tw_full, p.tw_found) = (0, false);
        }
        self.dirty = true;
    }

    /// 狀態輸出：每家（節點數、找到更近節點的次數、是不是停著；`nodes6`、`best6Ms` = IPv6 的）
    pub fn status(&self, six: &Nodes, now: u32) -> serde_json::Value {
        let none = Prov::default();
        let only6 = six
            .providers
            .keys()
            .filter(|k| !self.providers.contains_key(*k))
            .map(|k| (k, &none));
        self.providers
            .iter()
            .chain(only6)
            .map(|(k, p)| {
                let best = p.nodes.values().filter(|x| x.2 == 0).map(|x| x.0).fold(f32::INFINITY, f32::min);
                let label = match k.strip_prefix(crate::providers::OTHER_KEY) {
                    Some(z) => z,
                    None => crate::providers::label(k),
                };
                let mut v = serde_json::json!({ "label": label, "nodes": p.nodes.len(), "wins": p.wins, "paused": p.pause_until > now });
                if best.is_finite() {
                    v["bestMs"] = crate::util::round(best as f64, 1).into();
                }
                if let Some(s) = six.providers.get(k).filter(|s| !s.nodes.is_empty()) {
                    v["nodes6"] = s.nodes.len().into();
                    let best = s.nodes.values().filter(|x| x.2 == 0).map(|x| x.0).fold(f32::INFINITY, f32::min);
                    if best.is_finite() {
                        v["best6Ms"] = crate::util::round(best as f64, 1).into();
                    }
                }
                (k.clone(), v)
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0xC633_6400u32 + n))
    }

    /// 每個號碼一個不同的主網域（`com.tw` 這類取三段）
    fn site(i: u16) -> String {
        format!("www.z{i}.com.tw")
    }

    #[test]
    fn keeps_old_nodes_and_only_drops_bad_ones() {
        let mut n = Nodes::default();
        assert_eq!(n.note("x", ip(1), Some(5.0), 5.0, 100), Noted::New);
        assert_eq!(n.note("x", ip(2), None, 5.0, 100), Noted::Skipped, "連不上的新節點不收");
        assert_eq!(n.note("x", ip(2), Some(180.0), 5.0, 100), Noted::Skipped, "明顯慢的新節點不收");
        assert_eq!(n.note("x", ip(2), Some(40.0), 5.0, 100), Noted::New, "鄰近國家的照收");
        // 時間過很久不丟
        assert_eq!(n.note("x", ip(1), Some(6.0), 5.0, 10_000_000), Noted::Kept);
        // 同一次斷線只算一次；隔開來連續 3 次才淘汰
        for (t, want) in [
            (0, Noted::Kept),
            (1, Noted::Kept),
            (2, Noted::Kept),
            (31, Noted::Kept),
            (62, Noted::Dropped),
        ] {
            assert_eq!(n.note("x", ip(1), None, 5.0, 10_000_000 + t), want, "{t}");
        }
        // 中間好了就重算
        n.note("x", ip(2), None, 5.0, 1000);
        n.note("x", ip(2), None, 5.0, 1040);
        n.note("x", ip(2), Some(30.0), 5.0, 1041);
        assert_eq!(n.note("x", ip(2), None, 5.0, 1100), Noted::Kept);
        // 太慢：一個晚上的尖峰不會連算三次
        n.note("x", ip(2), Some(200.0), 5.0, 2000);
        assert_eq!(n.note("x", ip(2), Some(200.0), 5.0, 2100), Noted::Kept);
        assert_eq!(n.note("x", ip(2), Some(200.0), 5.0, 2400), Noted::Kept);
        assert_eq!(n.note("x", ip(2), Some(200.0), 5.0, 2800), Noted::Dropped);
        assert_eq!(n.total(), 0);
    }

    #[test]
    fn full_store_replaces_the_slowest() {
        let mut n = Nodes::default();
        for i in 0..MAX_PER_PROVIDER as u32 {
            n.note("x", ip(i), Some(10.0 + i as f64 / 100.0), 10.0, 1);
        }
        assert_eq!(n.note("x", ip(9000), Some(45.0), 10.0, 2), Noted::Skipped);
        assert_eq!(n.note("x", ip(9001), Some(9.0), 9.0, 2), Noted::New);
        assert_eq!(n.total(), MAX_PER_PROVIDER);
        assert!(!n.providers["x"].nodes.contains_key(&ip(MAX_PER_PROVIDER as u32 - 1)), "最慢的換掉");
    }

    #[test]
    fn pick_uses_previous_fastest_and_rotates() {
        let mut n = Nodes::default();
        for i in 0..6 {
            n.note("x", ip(i), Some(10.0 + i as f64), 10.0, 100 - i);
        }
        assert_eq!(
            n.pick("x", "", &[ip(4)], &[ip(0)], 4),
            [ip(4), ip(1), ip(2), ip(5)],
            "上次用的、最快的、最久沒量的"
        );
        assert!(n.pick("y", "", &[], &[], 4).is_empty());
        // 一直不行：改成偶爾試
        for _ in 0..tune::BORROW_FAILS {
            assert!(n.borrow_ready("x", "a.example.net"));
            n.borrowed("x", "a.example.net", false);
        }
        assert_eq!((0..16).filter(|_| n.borrow_ready("x", "a.example.net")).count(), 2);
        assert!(n.borrow_ready("x", "b.example.net"), "同一家的其他類型不受影響");
        assert!(!n.paused("x", 100), "也不讓整家停掉");
        n.borrowed("x", "a.example.net", true);
        assert!(n.borrow_ready("x", "a.example.net"));
    }

    /// 3.8.0：同一種 CNAME 類型的先試，類型不明的其次，只服務過別種的不試
    #[test]
    fn same_kind_goes_first_and_other_kinds_are_left_out() {
        let mut n = Nodes::default();
        for i in 0..4 {
            n.note("x", ip(i), Some(10.0 + i as f64), 10.0, 100);
        }
        n.set_kind("x", "b.example.net", &[ip(0), ip(9)]);
        n.set_kind("x", "a.example.net", &[ip(3)]);
        assert_eq!(n.pick("x", "a.example.net", &[], &[], 3), [ip(3), ip(1), ip(2)]);
        assert_eq!(n.pick("x", "b.example.net", &[], &[], 3), [ip(0), ip(1), ip(2)]);
        assert_eq!(n.pick("x", "", &[], &[], 9).len(), 4, "不知道類型：全部都可以");
        assert_eq!(n.pick("x", "a.example.net", &[ip(0)], &[], 3)[0], ip(0), "這個網站自己用過的照試");
        // 改記最近的一種；存檔、讀回一樣；節點淘汰時一起拿掉；舊檔沒有這一欄照讀
        n.set_kind("x", "a.example.net", &[ip(0)]);
        assert_eq!(n.providers["x"].kinds.len(), 1);
        n.providers.insert("cdn77".into(), n.providers["x"].clone());
        assert_eq!(Nodes::from_json(&n.to_json()).unwrap().providers["cdn77"], n.providers["cdn77"]);
        for k in 1..=3 {
            n.note("x", ip(0), None, 10.0, 100 + k * 60);
        }
        assert_eq!(n.providers["x"].kinds["a.example.net"], [ip(3)]);
    }

    /// 3.8.0：台灣沒有節點的業者一週全部問一次；問到過台灣的節點就照常問
    #[test]
    fn taiwan_is_asked_in_full_once_a_week_until_found() {
        let mut n = Nodes::default();
        assert!(n.tw_full("x", 1000));
        assert!(!n.tw_full("x", 1001) && !n.tw_full("x", 999 + tune::TW_FULL_MIN));
        assert!(n.tw_full("x", 1000 + tune::TW_FULL_MIN));
        n.tw_seen("x");
        assert!(n.tw_full("x", 1001 + tune::TW_FULL_MIN) && n.tw_full("x", 1002 + tune::TW_FULL_MIN));
    }

    #[test]
    fn useless_provider_pauses_and_comes_back() {
        let mut n = Nodes::default();
        for i in 0..TRIAL_FAILS {
            assert!(!n.paused("x", 10));
            n.tried("x", &site(i), false, None, 10);
        }
        assert!(n.paused("x", 10) && n.paused("x", 10 + PAUSE_MIN - 1));
        assert!(!n.paused("x", 10 + PAUSE_MIN), "一週後自己恢復");
        n.wan_changed();
        assert!(!n.paused("x", 10), "換線路馬上重來");
    }

    #[test]
    fn unlisted_cdns_are_bounded() {
        let mut n = Nodes::default();
        let key = |i: usize| format!("other:z{i}.example.net");
        for i in 0..OTHER_PER_HOUR as usize {
            assert!(n.other_ready(&key(i), 60));
            n.other_start(&key(i), 60);
        }
        assert!(!n.other_ready(&key(99), 60), "每小時有上限");
        assert!(n.other_ready(&key(99), 120), "下一個小時恢復");
        for i in 0..RARE_FAILS {
            n.tried(&key(0), &site(i), false, None, 120);
        }
        assert!(n.paused(&key(0), 121));
        for i in 1..OTHER_MAX {
            n.tried(&key(i), "www.example.com", true, None, 120);
        }
        assert!(!n.other_ready("other:new.example.net", 180), "滿了，而且都有用或停著");
        assert!(n.other_ready("other:new.example.net", 121 + PAUSE_MIN));
        n.other_start("other:new.example.net", 121 + PAUSE_MIN);
        assert!(!n.providers.contains_key(&key(0)), "停完還是沒有用的換掉");
        n.set_quality(ip(1), 12.0, 100);
        assert_eq!((n.quality(ip(1), 159), n.quality(ip(1), 160)), (Some(12.0), None));
    }

    #[test]
    fn near_subnets_narrow_down_to_what_worked() {
        let l: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|s| s.to_string()).collect();
        let mut n = Nodes::default();
        assert_eq!(n.near_order("x", &l), l);
        for s in ["c", "c", "c", "a", "a"] {
            n.tried("x", "www.example.com", true, Some(s), 1);
        }
        assert_eq!(n.near_order("x", &l), l, "還不夠多");
        n.tried("x", "www.example.com", true, Some("c"), 1);
        let mut extra = std::collections::HashSet::new();
        for _ in 0..6 {
            let o = n.near_order("x", &l);
            assert_eq!((o.len(), &o[..2]), (3, &["c".to_string(), "a".to_string()][..]));
            extra.insert(o[2].clone());
        }
        assert_eq!(extra.len(), 3, "其他的輪流問");
    }

    #[test]
    fn near_subnets_that_never_help_are_asked_less() {
        let l: Vec<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();
        let mut n = Nodes::default();
        for _ in 0..NEAR_IDLE {
            assert_eq!(n.near_order("x", &l).len(), 4);
        }
        assert_eq!(n.near_order("x", &l).len(), 1, "一次輪流問一個");
        n.tried("x", "www.example.com", true, Some("b"), 1);
        assert_eq!(n.near_order("x", &l).len(), 4, "有用了就恢復");
    }

    #[test]
    fn json_round_trip() {
        let mut n = Nodes::default();
        n.note("cdn77", ip(1), Some(5.5), 5.0, 100);
        n.tried("cdn77", "www.example.com", true, Some("192.0.2.0/24"), 100);
        n.tried("other:example.net", "www.example.com", false, None, 100);
        let m = Nodes::from_json(&n.to_json()).unwrap();
        assert_eq!(m.providers, n.providers);
        assert!(Nodes::from_json(b"{}").unwrap().providers.is_empty());
        assert!(Nodes::from_json(b"[").is_err());
        // 舊檔沒有 `zones`；停止營運、不再收錄的業者略過（3.8.0）
        let old = br#"{"providers":{"edgio":{"nodes":{"192.0.2.9":[5.0,1,0,0]},"wins":3,"fails":2},
            "cdn77":{"nodes":{"192.0.2.8":[5.0,1,0,0]},"wins":1,"fails":2,"pauseUntil":0}}}"#;
        let o = Nodes::from_json(old).unwrap();
        assert_eq!(o.providers.keys().collect::<Vec<_>>(), ["cdn77"]);
        assert_eq!(o.providers["cdn77"].nodes.len(), 1);
    }

    /// 3.8.0：同一個主網域的很多個網址，「連續幾個網站沒有用」只算一個；它自己試太多次就只停它
    #[test]
    fn same_zone_counts_once_and_pauses_alone() {
        let mut n = Nodes::default();
        for i in 0..ZONE_FAILS {
            assert!(!n.zone_paused("x", "new.media.example.com", 10));
            n.tried("x", &format!("n{i}.media.example.com"), false, None, 10);
        }
        assert!(!n.paused("x", 10), "一個主網域不會讓整家停掉");
        assert_eq!(n.providers["x"].fails, 1);
        assert!(n.zone_paused("x", "New.Example.COM", 10) && !n.zone_paused("x", "www.example.net", 10));
        assert!(!n.zone_paused("y", "www.example.com", 10));
        assert!(!n.zone_paused("x", "www.example.com", 10 + PAUSE_MIN), "一週後自己恢復");
        // 別的主網域成功了：這一家重新算，停著的主網域照停
        n.tried("x", "www.example.net", true, None, 11);
        assert_eq!(n.providers["x"].fails, 0);
        assert!(n.zone_paused("x", "a.example.com", 11));
        // 不同主網域照舊：成功過的要 60 個才停
        for i in 0..PROVEN_FAILS {
            assert!(!n.paused("x", 12), "{i}");
            n.tried("x", &site(i), false, None, 12);
        }
        assert!(n.paused("x", 12));
        assert!(n.providers["x"].zones.is_empty());
        // 記的數量有上限
        n.wan_changed();
        for i in 0..500u16 {
            n.tried("y", &site(i), i % 3 == 0, None, 13);
        }
        assert!(n.providers["y"].zones.len() <= ZONES_MAX);
    }
}
