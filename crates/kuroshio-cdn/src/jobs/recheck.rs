//! 離峰重新驗證 CDN 節點（3.8.1，規格 06 第 3.18 節；工作 `cdn-recheck`）
//!
//! 附帶的節點庫是別條線路量的，只是起點；自己收過的也會變。每天凌晨挑最近 7 天**真的有在用**的 CDN，
//! 把自己收集的與節點庫裡同一種類型的，用這條線路重新量：
//!
//! - 自己的：更新延遲；連續連不上、一直明顯慢的照 [`crate::nodes`] 的規則淘汰。
//! - 節點庫的：比自己手上的明顯快（或自己手上太少）才拿一個正在用的網站驗證，通過才收成自己的。
//!
//! 一晚有上限，沒做完的隔天接著做；全部輪過一遍才開始下一輪，兩輪至少隔 7 天（不重複做同一件事）。
//! 晚上尖峰另外量每一種最快的前 3 個：凌晨很快、晚上塞車的不會排在最前面。
//!
//! 只改「已知的節點」的快慢順序，不動正在用的網站：每個網站結果到期時自己照新的順序挑、自己驗證。

use super::JobCtx;
use crate::cdn::{Cdn, State};
use crate::config::EcsMode;
use crate::ecs::{ecs_opts, node_key};
use crate::nodelib::{kind_of, resent, Cand, NodeLib};
use crate::nodes::{Nodes, Noted, Round};
use crate::util::{now_ms, DAY_MS, HOUR_MS};
use kuroshio_net::probe::ProbeResult;
use kuroshio_proto::message::rtype;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;
use tracing::info;

/// 一晚最多量幾個節點（一般、小機器）
const NIGHT: [usize; 2] = [300, 100];
/// 尖峰最多量幾個
const PEAK: [usize; 2] = [90, 30];
/// 每一種尖峰量前幾個
const PEAK_TOP: usize = 3;
/// 一次最多處理幾種（業者＋CNAME 類型），最常用的先
const KINDS: [usize; 2] = [60, 20];
/// 多久沒用的不算「有在用」
const USED_MS: u64 = 7 * DAY_MS;
/// 兩輪至少隔幾分鐘
const ROUND_MIN: u32 = 7 * 24 * 60;
/// 一次量幾個、每秒最多幾條新連線
const BATCH: usize = 4;
const PER_SEC: u32 = 10;
/// 每一種一晚最多驗證幾個；自己手上少於這麼多個時，節點庫的不必明顯比較快也收
const VERIFY: u32 = 3;
const ENOUGH: usize = 3;
/// 驗證時最多換幾個網站當對照
const SITES: usize = 2;
const TIMEOUT: Duration = Duration::from_millis(1200);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    /// 什麼時候做的（毫秒）、是不是尖峰那一次
    pub at: u64,
    pub peak: bool,
    /// 幾種（業者＋類型）、量了幾個、收進幾個、淘汰幾個、這一輪還剩幾個
    pub kinds: usize,
    pub measured: usize,
    pub adopted: usize,
    pub dropped: usize,
    pub left: usize,
    /// 線路不通，做到一半就停
    pub offline: bool,
}

impl Report {
    pub fn json(&self) -> Value {
        json!({ "at": self.at, "peak": self.peak, "kinds": self.kinds, "measured": self.measured, "adopted": self.adopted,
            "dropped": self.dropped, "left": self.left, "offline": self.offline })
    }
}

/// 一種（業者＋CNAME 類型）要做的
struct Target {
    six: bool,
    provider: String,
    key: String,
    kind: String,
    hits: u64,
    /// 正在用的網站與它原本的節點，最常用的在前
    sites: Vec<(String, IpAddr)>,
    own: VecDeque<IpAddr>,
    lib: VecDeque<Cand>,
    /// 節點庫試到第幾個
    pos: u16,
    /// 對照用的回應
    base: Option<(String, ProbeResult)>,
    tries: u32,
}

impl Target {
    fn id(&self) -> String {
        format!("{}|{}", self.key, self.kind)
    }
    fn left(&self) -> usize {
        self.own.len() + self.lib.len()
    }
}

fn nodes(st: &mut State, six: bool) -> &mut Nodes {
    if six {
        &mut st.nodes6
    } else {
        &mut st.nodes
    }
}

/// 晚上尖峰（台灣時間 19 點到 23 點）
fn is_peak(ms: u64) -> bool {
    (19..24).contains(&((ms / HOUR_MS + 8) % 24))
}

pub async fn run(ctx: &JobCtx) -> Report {
    run_at(ctx, is_peak(now_ms())).await
}

pub(crate) async fn run_at(ctx: &JobCtx, peak: bool) -> Report {
    let cdn = &ctx.cdn;
    let mut r = Report {
        at: now_ms(),
        peak,
        ..Default::default()
    };
    // 由上游黑潮換 CDN 的，這台沒有在用
    if !cdn.cfg.enabled || !cdn.cfg.ecs.learn || cdn.line_env().chained {
        return r;
    }
    let lite = cdn.cfg.lite as usize;
    let mut list = targets(cdn, KINDS[lite]);
    r.kinds = list.len();
    if !list.is_empty() {
        let _watching = ctx.watch_line("cdn-recheck", PER_SEC).await;
        if peak {
            peak_run(ctx, &list, PEAK[lite], &mut r).await;
        } else {
            plan(cdn, &mut list);
            night_run(ctx, list, NIGHT[lite], &mut r).await;
        }
    }
    cdn.with_state(|st| st.recheck = Some(r.clone()));
    r
}

/// 最近有在用、而且真的找過節點的：依業者、CNAME 類型、IPv4／IPv6 分
fn targets(cdn: &Cdn, max: usize) -> Vec<Target> {
    let now = now_ms();
    let v6 = cdn.net().v6_usable() != Some(false);
    let st = cdn.state();
    let mut by: HashMap<(bool, String, String), Target> = HashMap::new();
    for e in st.db.domains.values() {
        let Some(p) = e
            .provider()
            .filter(|_| e.ecs.is_some() && now.saturating_sub(e.last_seen) < USED_MS)
        else {
            continue;
        };
        if cdn.cfg.ecs_mode(p) == EcsMode::Off
            || crate::providers::get(p).is_some_and(|p| p.own_ip)
            || cdn.uses_pool(&st.pools, p, rtype::A)
        {
            continue;
        }
        let Some(c) = e.cname.val() else { continue };
        let (key, kind) = (node_key(&e.name, p, c).unwrap_or_else(|| p.to_string()), kind_of(c));
        for (six, ip) in [(false, e.ips4.first()), (true, e.ips6.first().filter(|_| v6))] {
            let Some(ip) = ip else { continue };
            let t = by.entry((six, key.clone(), kind.clone())).or_insert_with(|| Target {
                six,
                provider: p.to_string(),
                key: key.clone(),
                kind: kind.clone(),
                hits: 0,
                sites: vec![],
                own: VecDeque::new(),
                lib: VecDeque::new(),
                pos: 0,
                base: None,
                tries: 0,
            });
            t.hits += u64::from(e.hits);
            // 只留最常用的幾個
            let at = t
                .sites
                .iter()
                .position(|s| st.db.get(&s.0).map_or(0, |x| x.hits) < e.hits)
                .unwrap_or(t.sites.len());
            if at < SITES {
                t.sites.insert(at, (e.name.to_string(), *ip));
                t.sites.truncate(SITES);
            }
        }
    }
    let mut l: Vec<Target> = by.into_values().collect();
    l.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| (a.six, a.id()).cmp(&(b.six, b.id()))));
    l.truncate(max);
    l
}

/// 這一輪還沒做的；都做完了、也隔夠久了就開始新的一輪
fn plan(cdn: &Cdn, list: &mut [Target]) {
    let now = (now_ms() / 60_000) as u32;
    for six in [false, true] {
        let lib: Option<&NodeLib> = if six { cdn.nodelib6.as_ref() } else { cdn.nodelib.as_ref() };
        let mut st = cdn.state();
        let n = nodes(&mut st, six);
        if n.round.start == 0 || n.round.start > now {
            n.round = Round {
                start: now,
                ..Default::default()
            };
        }
        let mut fill = |n: &Nodes| {
            let mut left = 0;
            for t in list.iter_mut().filter(|t| t.six == six) {
                t.own = n.due(&t.key, &t.kind).into();
                t.pos = n.round.pos.get(&t.id()).copied().unwrap_or(0);
                let picked = lib.and_then(|l| l.pick(&t.key, &t.kind)).filter(|p| p.share.tries() > 0);
                let own = n.providers.get(&t.key);
                t.lib = picked.iter().flat_map(|p| p.list.iter().skip(t.pos as usize)).copied().collect();
                // 已經是自己的，上面那份會量
                left += t.own.len() + t.lib.iter().filter(|c| !own.is_some_and(|p| p.nodes.contains_key(&c.ip))).count();
            }
            left
        };
        if fill(n) == 0 && now - n.round.start >= ROUND_MIN {
            n.round = Round {
                start: now,
                ..Default::default()
            };
            n.dirty = true;
            fill(n);
        }
    }
}

/// 同時量幾個：（節點，毫秒；連不上是 None）。整批都連不上、而且線路是斷的就回 None
async fn measure(ctx: &JobCtx, ips: &[IpAddr], samples: u32) -> Option<Vec<(IpAddr, Option<f64>)>> {
    let since = std::time::Instant::now();
    let n = ips.len() as u32 * samples;
    ctx.gate.admit(n).await;
    let mut set = tokio::task::JoinSet::new();
    for &ip in ips {
        let net = ctx.cdn.net().clone();
        set.spawn(async move { (ip, net.tcp_ping(ip, TIMEOUT, samples).await) });
    }
    let got: HashMap<IpAddr, Option<f64>> = set.join_all().await.into_iter().map(|(ip, l)| (ip, l.ok.then_some(l.ms))).collect();
    ctx.gate.done(n, got.values().filter(|x| x.is_none()).count() as u32 * samples);
    let out: Vec<_> = ips.iter().map(|ip| (*ip, got.get(ip).copied().flatten())).collect();
    if out.iter().all(|x| x.1.is_none()) && !ctx.cdn.line_ok(ips[0].is_ipv6(), since).await {
        return None;
    }
    Some(out)
}

async fn night_run(ctx: &JobCtx, list: Vec<Target>, max: usize, r: &mut Report) {
    let cdn = &ctx.cdn;
    let mut done: HashSet<IpAddr> = HashSet::new();
    let mut q: VecDeque<Target> = list.into_iter().filter(|t| t.left() > 0).collect();
    // 每一種輪流做一小批：額度不夠時，每一種都有份
    while let Some(mut t) = q.pop_front() {
        if r.measured >= max {
            r.left += t.left();
            continue;
        }
        ctx.checkpoint().await;
        let room = BATCH.min(max - r.measured);
        let mut own: Vec<IpAddr> = vec![];
        while own.len() < room {
            let Some(ip) = t.own.pop_front() else { break };
            if done.insert(ip) {
                own.push(ip);
            }
        }
        let mut cands: Vec<IpAddr> = vec![];
        while own.len() + cands.len() < room {
            let Some(c) = t.lib.pop_front() else { break };
            t.pos += 1;
            let mine = nodes(&mut cdn.state(), t.six)
                .providers
                .get(&t.key)
                .is_some_and(|p| p.nodes.contains_key(&c.ip));
            if !mine && done.insert(c.ip) {
                cands.push(c.ip);
            }
        }
        let ips: Vec<IpAddr> = own.iter().chain(&cands).copied().collect();
        if !ips.is_empty() {
            let Some(got) = measure(ctx, &ips, 1).await else {
                r.offline = true;
                return; // 進度沒有記，下次從這一批重來
            };
            r.measured += ips.len();
            let now = (now_ms() / 60_000) as u32;
            let (mine, lib) = got.split_at(own.len());
            let (count, best) = cdn.with_state(|st| {
                let n = nodes(st, t.six);
                let best = mine.iter().filter_map(|x| x.1).fold(n.usable(&t.key, &t.kind).1, f64::min);
                for (ip, ms) in mine.iter().filter(|x| !x.1.is_some_and(resent)) {
                    r.dropped += usize::from(n.note(&t.key, *ip, *ms, best, now) == Noted::Dropped);
                }
                n.usable(&t.key, &t.kind)
            });
            let mut good: Vec<(IpAddr, f64)> = lib.iter().filter_map(|x| Some((x.0, x.1?))).filter(|x| !resent(x.1)).collect();
            good.sort_by(|a, b| a.1.total_cmp(&b.1));
            r.adopted += adopt(ctx, &mut t, good, count, best).await;
        }
        cdn.with_state(|st| {
            let n = nodes(st, t.six);
            n.round.pos.insert(t.id(), t.pos);
            n.dirty = true;
        });
        if t.left() > 0 {
            q.push_back(t);
        }
    }
}

/// 節點庫的：夠好才驗證，通過就收成自己的。回收了幾個
async fn adopt(ctx: &JobCtx, t: &mut Target, good: Vec<(IpAddr, f64)>, mut count: usize, mut best: f64) -> usize {
    let cdn = &ctx.cdn;
    let mut n = 0;
    for (ip, ms) in good {
        if t.tries >= VERIFY || !(count < ENOUGH || cdn.good_gain(best, ms)) {
            continue;
        }
        if t.base.is_none() {
            for (site, orig) in &t.sites {
                let b = cdn.net().https_probe(*orig, site, "/", ecs_opts(true)).await;
                if b.ok && b.status < 400 {
                    t.base = Some((site.clone(), b));
                    break;
                }
            }
        }
        // 沒有正常的頁面可以比對：這一種今天不驗證
        let Some((site, base)) = &t.base else {
            t.tries = VERIFY;
            break;
        };
        t.tries += 1;
        match cdn.ecs_check(site, &t.provider, ip, Some(base)).await {
            Ok(_) => {
                let now = (now_ms() / 60_000) as u32;
                let new = cdn.with_state(|st| {
                    let n = nodes(st, t.six);
                    let x = n.note(&t.key, ip, Some(ms), best.min(ms), now);
                    n.set_kind(&t.key, &t.kind, &[ip]);
                    x == Noted::New
                });
                (n, count, best) = (n + usize::from(new), count + usize::from(new), best.min(ms));
            }
            // 憑證不符：同一種的多半都不行，這一輪不再試
            Err(e) if e.contains("CERT") => {
                t.pos = t.pos.saturating_add(t.lib.len() as u16);
                t.lib.clear();
                t.tries = VERIFY;
            }
            Err(_) => {}
        }
    }
    n
}

/// 晚上尖峰：每一種最快的前幾個再量
async fn peak_run(ctx: &JobCtx, list: &[Target], max: usize, r: &mut Report) {
    let now = (now_ms() / 60_000) as u32;
    let mut done: HashSet<IpAddr> = HashSet::new();
    for t in list {
        let mut ips = nodes(&mut ctx.cdn.state(), t.six).peak_due(&t.key, &t.kind, PEAK_TOP, now);
        ips.retain(|ip| done.insert(*ip));
        ips.truncate(max.saturating_sub(r.measured));
        if ips.is_empty() {
            continue;
        }
        ctx.checkpoint().await;
        let Some(got) = measure(ctx, &ips, 2).await else {
            r.offline = true;
            return;
        };
        r.measured += ips.len();
        ctx.cdn.with_state(|st| {
            for (ip, ms) in got {
                if let Some(ms) = ms.filter(|m| !resent(*m)) {
                    nodes(st, t.six).set_peak(&t.key, ip, ms, now);
                }
            }
        });
    }
}

/// 日誌用的一句話
pub fn log(r: &Report) {
    let what = if r.peak {
        "尖峰重量 CDN 節點"
    } else {
        "離峰重新驗證 CDN 節點"
    };
    let end = match (r.offline, r.left) {
        (true, _) => "，線路不通，下次繼續".to_string(),
        (_, 0) => String::new(),
        (_, n) => format!("，這一輪還剩 {n} 個"),
    };
    info!(
        "{what}：{} 種在用的，量了 {} 個，收進 {} 個、淘汰 {} 個{end}",
        r.kinds, r.measured, r.adopted, r.dropped
    );
}
