//! 每一輪要做的事：`watch` 的樣本進來（[`Cdn::lw_samples`]）→ 走一步狀態機（[`Cdn::lw_step`]，都在狀態鎖裡、只有算術）
//! → 放開鎖做網路的部分（[`Cdn::lw_work`]）：確認、停著的節點、完整檢查、測速。
//!
//! 網路的部分一輪最多 [`WORK_SECS`] 秒、同時最多兩條 HTTPS、一條下載；忙的時候、背景量測在跑、線路剛斷時不做

use super::alert::{self, Confirm, SpeedVerdict, WHY_SLOW, WHY_SPEED};
use super::route::{self, NetKey};
use super::*;
use crate::cdn::{Cdn, State, Task};
use crate::config::SpeedMode;
use crate::db::{Domain, Strategy};
use crate::plan::{AliasPlan, EcsPlan, Plan4};
use crate::pools::{net_key, Cls, Pools};
use crate::util::now_ms;
use crate::{providers, watch};
use kuroshio_net::probe::HttpsOpts;
use kuroshio_proto::message::rtype;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use tokio::time::Instant;
use tracing::info;

/// 一輪的網路工作最多做多久（超過就不再開新的）
const WORK_SECS: u64 = 20;
/// 一輪最多幾個確認、幾個停著的檢查、幾個網站的完整檢查
const CONFIRMS: usize = 4;
const HELD_CHECKS: usize = 2;
const SITES: usize = 3;
/// 沒有連上的再試一次之前等多久
const RETRY_MS: u64 = 500;
/// 換走一條路線時，同網段的節點最多一起停幾個
const HOLD_NODES: usize = 16;
const HOLD_NODES_LITE: usize = 8;
/// 主程式沒有給位址、資料庫也沒有的服務：多久解析一次
const RESOLVE_SECS: u64 = 3600;
/// 一個時段裡一條線最多量幾個位址（換了節點要量新的；答案一直輪替時不跟著一直量）
const SLOT_TRIES: u8 = 3;
/// 公開頁的「網站 N」一天最多編到幾號（比同時追蹤的上限大很多，正常用不完）
const NUMBERS_MAX: usize = 99;

/// 這一輪的完整檢查正在做：放掉就可以做下一輪
pub(crate) struct Flight(Arc<Cdn>);

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.lw_busy.store(false, Relaxed);
    }
}

/// 一個網站現在的兩條線
struct View {
    provider: &'static str,
    orig: IpAddr,
    /// 沒有改寫就是原本的
    served: IpAddr,
    switched: bool,
    tw: bool,
}

/// 對照節點：台灣、別家業者
#[derive(Debug, Clone, Copy)]
struct Control {
    ip: IpAddr,
    usual: f64,
    provider: &'static str,
}

/// 一次確認要量的
struct Job {
    net: NetKey,
    node: IpAddr,
    provider: &'static str,
    state: RouteState,
    site: Option<Arc<str>>,
    service: bool,
    orig: Option<IpAddr>,
    alt: Option<IpAddr>,
    alt_provider: &'static str,
    alt_bad: bool,
    controls: Vec<Control>,
    /// 沒有對照節點可以問、而且其他路線現在也都慢
    others_slow: bool,
    speed_bad: u64,
    rounds: u16,
}

fn label(p: &'static str) -> &'static str {
    providers::get(p).map_or(p, |x| x.label)
}

fn name_of(p: &str) -> &'static str {
    providers::get(p).map_or(providers::OTHER, |x| x.name)
}

/// 節點的業者、機房代碼、在不在台灣
fn about(pools: &Pools, tw_ip: &crate::cidr::CidrSet, ip: IpAddr) -> (&'static str, [u8; 3], bool) {
    let c = pools.classify(ip);
    let provider = c.as_ref().map_or(providers::OTHER, |c| name_of(c.provider));
    let pop = pools.p.get(provider).and_then(|d| {
        let l = if ip.is_ipv6() { &d.pool6 } else { &d.pool4 };
        l.iter().find(|n| n.ip == ip).and_then(|n| n.pop.clone())
    });
    let pop = pop.as_deref().unwrap_or("");
    let tw = match pop {
        "" => c.is_some_and(|c| c.cls == Cls::Tw) || tw_ip.contains(ip),
        p => providers::is_tw_pop(p),
    };
    (provider, place_of(pop), tw)
}

/// 機房代碼的前三碼（只收英文字母；回應標頭來的是不可信文字）
pub(super) fn place_of(pop: &str) -> [u8; 3] {
    let b = pop.as_bytes();
    if b.len() < 3 || !b[..3].iter().all(u8::is_ascii_alphabetic) {
        return [0; 3];
    }
    [0, 1, 2].map(|i| b[i].to_ascii_uppercase())
}

/// 一個請求花多久：連線＋握手＋第一個位元組（沒有分段的用整段）
fn total_ms(r: &ProbeResult) -> f64 {
    r.timing.request_ms().unwrap_or(r.ms)
}

impl Cdn {
    pub(crate) fn lw_flight(self: &Arc<Self>) -> Option<Flight> {
        (!self.lw_busy.swap(true, Relaxed)).then(|| Flight(self.clone()))
    }

    // ------------------------------------------------------------ 現在給哪個節點

    /// 現在會給這個網站的節點（空的 = 照原本的答案）。跟查詢路徑同一套判斷（`plan.rs`），不另外寫
    pub(crate) fn lw_served(&self, st: &State, e: &Domain, v6: bool) -> Vec<IpAddr> {
        let now = now_ms();
        let Some(provider) = e.provider() else { return vec![] };
        let swap = |p: AliasPlan| match p {
            AliasPlan::Swap(s) if !(s.trial && self.cfg.trial_original) => s.serve,
            _ => vec![],
        };
        if !v6 {
            return match self.plan4(st, e, &e.name, provider, now) {
                Plan4::Cross(c) => c.ips,
                Plan4::Alias(p) => swap(p),
                Plan4::Ecs(EcsPlan::Found { ips, .. }) => ips,
                _ => vec![],
            };
        }
        if self.uses_pool(&st.pools, provider, rtype::AAAA) {
            return swap(self.alias_plan(&st.pools, Some(e), provider, 6, &e.ips6, now));
        }
        let cname = e.cname.val().map_or("", |c| c);
        match self.ecs_plan(st, e, &e.name, provider, cname, rtype::AAAA, &e.ips4, true, now) {
            EcsPlan::Found { ips, .. } => ips,
            _ => vec![],
        }
    }

    fn lw_view(&self, st: &State, site: &str) -> Option<View> {
        let e = st.db.get(site)?;
        let orig = *e.ips4.first()?;
        let served = self.lw_served(st, e, false).first().copied();
        let ip = served.unwrap_or(orig);
        Some(View {
            provider: name_of(e.provider()?),
            orig,
            served: ip,
            switched: served.is_some_and(|ip| ip != orig),
            tw: about(&st.pools, &st.tw_ip, ip).2,
        })
    }

    /// 這條路線不能用時，這個網站會改用哪個節點：把這條路線的節點都當成停著，再算一次。
    /// 沒有別的就是原本的答案（原本的也在這條路線上就沒有）
    fn lw_alt(&self, st: &mut State, site: &str, net: NetKey, v6: bool) -> Option<IpAddr> {
        let e = st.db.get(site)?;
        let orig = if v6 { e.ips6.first() } else { e.ips4.first() }.copied();
        let on = |ip: &IpAddr| net_key(*ip) == Some(net);
        let mut extra: Vec<IpAddr> = lw_pool_nodes(&st.pools, net);
        if let Some(x) = e.ecs.as_deref() {
            extra.extend([&x.ips4, &x.ips6, &x.alt4].into_iter().flatten().flatten().copied().filter(on));
        }
        if let Some(x) = e.cross4.as_deref() {
            extra.extend(x.ips.iter().flatten().copied().filter(on));
        }
        extra.retain(|ip| !st.pools.down.contains(ip));
        st.pools.down.extend(extra.iter().copied());
        let out = st
            .db
            .get(site)
            .and_then(|e| self.lw_served(st, e, v6).into_iter().find(|ip| !on(ip)));
        for ip in &extra {
            st.pools.down.remove(ip);
        }
        out.or(orig.filter(|ip| !on(ip)))
    }

    /// 對照節點：別家業者、台灣機房、平常延遲最低的，優先有測速檔的。最多兩個（不同業者）
    fn lw_controls(&self, st: &State, provider: &str, net: NetKey) -> Vec<Control> {
        let mut l: Vec<(bool, Control)> = Vec::new();
        for (name, d) in st.pools.p.iter().filter(|(n, _)| **n != provider && !st.pools.is_nearest(n)) {
            let best = d
                .pool4
                .iter()
                .filter(|n| !d.is_bad(n.ip) && !st.pools.is_down(n.ip) && net_key(n.ip) != Some(net))
                .filter(|n| n.pop.as_deref().is_none_or(providers::is_tw_pop))
                .filter_map(|n| {
                    let usual = st.lw.route(n.ip).and_then(Route::usual).or_else(|| n.ms.get());
                    usual.filter(|m| m.is_finite() && *m > 0.0).map(|m| (n.ip, m))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1));
            if let Some((ip, usual)) = best {
                let provider = name_of(name);
                let no_speed = providers::get(provider).is_none_or(|p| p.speed_url.is_none());
                l.push((no_speed, Control { ip, usual, provider }));
            }
        }
        l.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.usual.total_cmp(&b.1.usual)));
        l.into_iter().map(|x| x.1).take(2).collect()
    }

    // ------------------------------------------------------------ 每一輪（拿著鎖，只有算術）

    /// `watch` 這一輪連線的結果：（節點、連上了嗎、毫秒、重試才上）
    pub(crate) fn lw_samples(&self, st: &mut State, list: &[(IpAddr, bool, f64, bool)], now: u64) {
        if !st.lw.on() {
            return;
        }
        st.lw.roll(now);
        st.lw.seen = (now, list.iter().map(|x| (x.0, x.1, x.2)).collect());
        let State {
            lw,
            pools,
            tw_ip,
            watch,
            db,
            ..
        } = st;
        let sites: std::collections::HashMap<IpAddr, Option<&Arc<str>>> = watch.in_use(now).map(|x| (x.0, x.2)).collect();
        for (ip, _, ms, retried) in list {
            let Some((r, new)) = lw.open_route(*ip, now) else { continue };
            let site = sites.get(ip).copied().flatten();
            if new || (r.provider == providers::OTHER && r.place[0] == 0) {
                let (p, place, tw) = about(pools, tw_ip, *ip);
                // 範圍裡認不得的（用 CNAME 認出來的業者）：照用它的網站
                let by_site = || site.and_then(|s| db.get(s)).and_then(Domain::provider).map_or(p, name_of);
                r.provider = if p == providers::OTHER { by_site() } else { p };
                r.place = place;
                r.tw = tw;
            }
            if sites.contains_key(ip) {
                r.node = *ip;
                if let Some(s) = site {
                    r.site = Some(s.clone());
                }
            }
            r.push(*ms, *retried, now);
        }
    }

    /// 更新追蹤的網站、走一步狀態機、換走或放掉節點
    pub(crate) fn lw_step(self: &Arc<Self>, now: u64, line_down: bool) {
        if !self.cfg.linewatch.enabled {
            return;
        }
        let line = self.net.uplink();
        let frozen = [line.suspect(false), line.suspect(true)];
        let (tasks, notes) = self.with_state(|st| {
            st.lw.roll(now);
            if std::mem::take(&mut st.lw.rewound) {
                st.watch.clock_back(now);
            }
            if line_down {
                st.lw.note_line_down();
            }
            self.lw_track(st, now);
            // 線路剛斷：不動
            if frozen[0] || line_down {
                return (vec![], vec![]);
            }
            let used: std::collections::HashSet<NetKey> = st.watch.in_use(now).filter_map(|x| net_key(x.0)).collect();
            let held: std::collections::HashSet<NetKey> = st.watch.slow_held().filter_map(|x| net_key(x.0)).collect();
            let dead: std::collections::HashSet<NetKey> = st.watch.stopped().filter_map(net_key).collect();
            let steps = st
                .lw
                .step(now, &|k| used.contains(&k), &|k| held.contains(&k), &|k| dead.contains(&k), frozen);
            let mut tasks = Vec::new();
            let mut notes = Vec::new();
            for (net, why) in steps.hold {
                let (t, n) = self.lw_hold(st, net, why, now);
                tasks.extend(t);
                notes.push(n);
            }
            for net in steps.release {
                st.watch.release_slow(net, now);
            }
            self.any_alert.store(st.lw.shortening(), Relaxed);
            (tasks, notes)
        });
        for n in notes {
            info!("{n}");
        }
        for t in tasks {
            self.schedule(t);
        }
    }

    /// 把一條路線的節點都停用（`watch` 的同一套）。已經沒有別的可以給的網站排一次重新探測；
    /// 還有備用的不用：備用的本來就驗證過，再找一次是重複的
    fn lw_hold(&self, st: &mut State, net: NetKey, why: u8, now: u64) -> (Vec<Task>, String) {
        let on = |ip: &IpAddr| net_key(*ip) == Some(net);
        let max = if self.cfg.linewatch.lite { HOLD_NODES_LITE } else { HOLD_NODES };
        let mut nodes: Vec<IpAddr> = st.watch.in_use(now).map(|x| x.0).filter(on).collect();
        let mut sites: Vec<Arc<str>> = Vec::new();
        for (ip, _, site) in st.watch.in_use(now) {
            if let Some(s) = site.filter(|s| on(&ip) && !sites.contains(s)) {
                sites.push(s.clone());
            }
        }
        for t in &st.lw.tracked {
            if t.ip(SERVED).as_ref().is_some_and(on) && !sites.contains(&t.site) {
                sites.push(t.site.clone());
            }
        }
        nodes.extend(lw_pool_nodes(&st.pools, net));
        for s in &sites {
            if let Some(x) = st.db.get(s).and_then(|e| e.ecs.as_deref()) {
                nodes.extend([&x.ips4, &x.alt4].into_iter().flatten().flatten().copied().filter(on));
            }
        }
        for ip in nodes.iter().take(max) {
            st.watch.hold_slow(*ip, why, now);
        }
        self.sync_down(st);
        let left = st.lw.quota.recheck_left(&st.lw.k);
        let tasks: Vec<Task> = sites
            .iter()
            .filter_map(|s| {
                let e = st.db.get(s)?;
                self.lw_served(st, e, false).is_empty().then(|| recheck_task(e))?
            })
            .take(left)
            .collect();
        st.lw.quota.use_recheck(tasks.len());
        self.lw_track(st, now);
        let r = st.lw.routes.iter().find(|r| r.net == net);
        let text = r.map_or(String::new(), |r| {
            let ms = |x: Option<f64>| x.map_or("?".into(), |m| format!("{m:.0}"));
            let what = if why == WHY_SPEED {
                "下載慢到不能用"
            } else {
                "持續變慢"
            };
            format!(
                "{} 的節點 {} {what}（平常 {} 毫秒，現在 {} 毫秒），確認有更好的，先改用別的",
                label(r.provider),
                r.node,
                ms(r.usual()),
                ms(r.last())
            )
        });
        (tasks, text)
    }

    /// 追蹤的網站：每個時段重新挑一次，每一輪更新三條線的節點
    fn lw_track(&self, st: &mut State, now: u64) {
        let slot = st.lw.slot;
        if st.lw.picked != slot || st.lw.tracked.is_empty() {
            self.lw_pick(st, now);
            st.lw.picked = slot;
        }
        let day = (now / 86_400) as u32;
        let seen: Vec<(Option<View>, u64)> = (0..st.lw.tracked.len())
            .map(|i| {
                let t = &st.lw.tracked[i];
                let v = self.lw_view(st, &t.site);
                let e = st.db.get(&t.site);
                let used = e.map_or(0, |e| e.last_seen / 1000);
                // 原本的答案常常有好幾個位址輪流排第一個：還在裡面就繼續量同一個
                let keep = t.ip(ORIG).filter(|ip| e.is_some_and(|e| e.ips4.contains(ip)));
                let v = v.map(|v| match keep {
                    Some(ip) if ip != v.served => View { orig: ip, ..v },
                    _ => v,
                });
                (v, used)
            })
            .collect();
        let in_use: Vec<(Arc<str>, u64)> = st.watch.in_use(now).filter_map(|x| Some((x.2?.clone(), x.1))).collect();
        let LineWatch { tracked, services, .. } = &mut st.lw;
        for (t, (v, used)) in tracked.iter_mut().zip(seen) {
            let svc = t.service.as_ref().and_then(|id| services.iter().find(|s| *s.def.id == **id));
            let w = in_use.iter().filter(|x| x.0 == t.site).map(|x| x.1).max().unwrap_or(0);
            t.last_used = t.last_used.max(used).max(w).max(svc.map_or(0, |s| s.used));
            let Some(v) = v else {
                // 資料庫沒有（不是 CDN，或記錄移出去了）：服務照量，兩條線同一個位址
                let ip = svc.and_then(|s| s.ip);
                t.same = true;
                t.lines[ORIG].set_ip(ip);
                t.lines[SERVED].set_ip(ip);
                t.off_since = if t.off_since == 0 { now } else { t.off_since };
                continue;
            };
            t.provider = v.provider;
            t.tw = v.tw;
            t.lines[ORIG].set_ip(Some(v.orig));
            t.set_served(v.served);
            if v.switched {
                t.off_since = 0;
                // 第一次選的：選上的那一刻，之後每天重新記一次
                if t.lines[PINNED].ip.is_none() || t.pinned_day != day {
                    t.lines[PINNED].set_ip(Some(v.served));
                    t.pinned_day = day;
                }
            } else if t.off_since == 0 {
                t.off_since = now;
            }
            t.same = t.service.is_some() && t.lines[PINNED].ip.is_none();
        }
    }

    fn lw_pick(&self, st: &mut State, now: u64) {
        // 內建服務：資料庫裡看得到的（CDN 上的）自己更新最近使用，其他的由主程式給
        for i in 0..st.lw.services.len() {
            let last = |h: &str| st.db.get(h).map_or(0, |e| e.last_seen / 1000);
            let d = &st.lw.services[i].def;
            let used = d.hosts.iter().map(|h| last(h).max(last(&format!("www.{h}")))).max().unwrap_or(0);
            let s = &mut st.lw.services[i];
            s.used = s.used.max(used);
        }
        let svc_host = |site: &str| st.lw.services.iter().any(|s| s.def.hosts.iter().any(|h| is_under(site, h)));
        let mut cands: Vec<Cand> = Vec::new();
        for (_, used, site) in st.watch.in_use(now) {
            let Some(site) = site.filter(|s| !svc_host(s)) else { continue };
            match cands.iter_mut().find(|c| c.site == *site) {
                Some(c) => c.last_used = c.last_used.max(used),
                None => cands.push(Cand {
                    site: site.clone(),
                    provider: "",
                    last_used: used,
                    first: false,
                    waiting: !st.lw.had_turn(site, now),
                }),
            }
        }
        // 沒有換節點的不追蹤：兩條線一定一樣
        cands.retain_mut(|c| match self.lw_view(st, &c.site) {
            Some(v) if v.switched => {
                c.provider = v.provider;
                true
            }
            _ => false,
        });
        let kept = |svc: bool| -> Vec<Kept> {
            let l = st.lw.tracked.iter().filter(|t| t.service.is_some() == svc);
            l.map(|t| Kept {
                site: t.site.clone(),
                provider: t.provider,
                since: t.since,
                last_used: t.last_used,
                off: if t.off_since == 0 || svc {
                    0
                } else {
                    now.saturating_sub(t.off_since)
                },
                odd: t.bad > 0 || t.ip(SERVED).and_then(|ip| st.lw.route(ip)).is_some_and(|r| r.a.abnormal()),
            })
            .collect()
        };
        let sites = pick_tracked(&kept(false), &cands, self.cfg.linewatch.track_max, IDLE_SECS, now);
        let svcs: Vec<Cand> = st
            .lw
            .services
            .iter()
            .filter(|s| s.used != 0 && now.saturating_sub(s.used) <= 86_400)
            .filter_map(|s| {
                let host = s.def.hosts.first()?;
                let v = self.lw_view(st, host);
                Some(Cand {
                    site: Arc::from(host.as_str()),
                    provider: v.as_ref().map_or("", |v| v.provider),
                    last_used: s.used,
                    first: v.is_some_and(|v| v.switched),
                    // 服務照原本的固定一天：清單是固定的幾十個，最常用的就是要看的
                    waiting: false,
                })
            })
            .collect();
        let hosts: Vec<Arc<str>> = svcs.iter().map(|c| c.site.clone()).collect();
        // 清單換過、不在裡面的服務不留
        let keep: Vec<Kept> = kept(true).into_iter().filter(|k| hosts.contains(&k.site)).collect();
        let svcs = pick_tracked(&keep, &svcs, self.cfg.linewatch.svc_max, 86_400, now);
        st.lw.set_tracked(sites, svcs, now);
        st.lw.number(now);
    }

    // ------------------------------------------------------------ 網路的部分

    /// 這一輪要連出去的。`now` 是這一輪的時間（秒）
    pub(crate) async fn lw_work(self: &Arc<Self>, now: u64) {
        // 忙的時候不做；背景量測在跑、線路剛斷時只做原本就有的那一個檢查
        if self.locally_strained() {
            return;
        }
        if crate::jobs::linegate::active() || self.net.uplink().suspect(false) {
            return self.watch_deep(now).await;
        }
        let t0 = Instant::now();
        let more = || t0.elapsed() < Duration::from_secs(WORK_SECS);
        for _ in 0..CONFIRMS {
            let Some(j) = more().then(|| self.with_state(|st| self.lw_job(st))).flatten() else {
                break;
            };
            self.lw_confirm(j, now, t0).await;
        }
        for _ in 0..HELD_CHECKS {
            let Some(net) = more().then(|| self.with_state(|st| st.lw.next_held())).flatten() else {
                break;
            };
            self.lw_check_held(net, now).await;
        }
        if more() {
            self.watch_deep(now).await;
        }
        self.lw_resolve(now).await;
        for _ in 0..SITES {
            let Some(site) = more().then(|| self.state().lw.next_site(now)).flatten() else {
                break;
            };
            self.lw_check(&site, now, false).await;
        }
        if more() {
            self.lw_speed(now).await;
        }
    }

    fn lw_opts() -> HttpsOpts {
        HttpsOpts {
            max_body: 4096,
            rcvbuf: alert::RCVBUF,
            ..watch::deep_opts()
        }
    }

    /// 只確認連線：`watch` 剛連過的直接用，其他的用同樣的方法連一次（不行隔半秒再試）
    async fn lw_conn(&self, ip: IpAddr) -> (bool, f64) {
        let seen = {
            let st = self.state();
            let (at, l) = &st.lw.seen;
            let fresh = st.lw.stepped.saturating_sub(*at) < st.lw.k.tick;
            l.iter().find(|x| fresh && x.0 == ip).map(|x| (x.1, x.2))
        };
        if let Some(x) = seen {
            return x;
        }
        let mut l = self.net.tcp_ping(ip, Duration::from_millis(1500), 1).await;
        let mut n = 1;
        if !l.ok {
            tokio::time::sleep(Duration::from_millis(RETRY_MS)).await;
            l = self.net.tcp_ping(ip, Duration::from_millis(2000), 2).await;
            n = 3;
        }
        self.with_state(|st| st.lw.quota.conns += n);
        (l.ok, l.ms)
    }

    /// 確認用的一次請求：平常是完整檢查；今天的流量用完了就只確認連線（回傳的樣子一樣，只有連線的時間）
    async fn lw_probe(&self, ip: IpAddr, site: &str, full: bool) -> ProbeResult {
        if full {
            return self.lw_https(ip, site).await;
        }
        let (ok, ms) = self.lw_conn(ip).await;
        if !ok {
            return ProbeResult::failed("ECONN", false);
        }
        ProbeResult {
            ok,
            status: 200,
            ms,
            timing: kuroshio_net::probe::Timing {
                connect_ms: ms,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub(crate) fn lw_save(&self) -> alert::Save {
        self.state().lw.quota.save(self.cfg.linewatch.daily_mb)
    }

    /// 完整檢查的那一次請求；沒有連上的再試一次（掉一個封包不算不可用）
    async fn lw_https(&self, ip: IpAddr, site: &str) -> ProbeResult {
        let r = self.net.https_probe(ip, site, "/", Self::lw_opts()).await;
        let (mut n, mut bytes) = (1, r.bytes);
        let r = if r.ok || r.tls_error {
            r
        } else {
            tokio::time::sleep(Duration::from_millis(RETRY_MS)).await;
            n = 2;
            self.net.https_probe(ip, site, "/", Self::lw_opts()).await
        };
        bytes = bytes.saturating_add(if n == 2 { r.bytes } else { 0 });
        self.with_state(|st| {
            st.lw.quota.https += n;
            st.lw.quota.https_kb = st.lw.quota.https_kb.saturating_add(bytes.div_ceil(1024));
            // 順便從回應標頭知道是哪個機房
            let pools = &st.pools;
            let of_site = || st.db.get(site).and_then(Domain::provider).map_or(providers::OTHER, name_of);
            if let Some(x) = st.lw.route_mut(ip).filter(|x| r.ok && x.place[0] == 0) {
                // 範圍裡認不得的：照這個網站的業者（CNAME 認出來的）
                if x.provider == providers::OTHER {
                    x.provider = of_site();
                }
                let p = providers::get(x.provider).map(|p| p.pop(&r.headers, &r.body)).unwrap_or_default();
                x.place = place_of(&p);
                if x.place[0] != 0 && !pools.is_nearest(x.provider) {
                    x.tw = providers::is_tw_pop(&p);
                }
            }
        });
        r
    }

    /// 測一次速，用了多久就讓出兩倍的時間（最多 3 秒），不把家裡的線路塞滿
    async fn lw_sample(&self, ip: IpAddr, url: &str, routine: bool, orig: bool, now: u64) -> SpeedSample {
        let t0 = Instant::now();
        let s = self.net.download_sample(ip, url, alert::SPEED_MAX_MS, alert::SPEED_BYTES).await;
        self.with_state(|st| {
            st.lw.quota.use_speed(routine, s.bytes);
            st.lw.note_speed(ip, orig, &s, now);
        });
        tokio::time::sleep((t0.elapsed() * 2).min(Duration::from_secs(3))).await;
        s
    }

    /// 下一個要確認的
    fn lw_job(&self, st: &mut State) -> Option<Job> {
        let i = st.lw.routes.iter().position(|r| r.a.want)?;
        let r = &mut st.lw.routes[i];
        r.a.want = false;
        let (net, v6, mut node, mut site) = (r.net, r.v6(), r.node, r.site.clone());
        let (provider, state, speed_bad, rounds) = (r.provider, r.a.state, r.a.speed_bad, r.a.rounds);
        // 有追蹤網站就用它（結果順便算進這個時段）
        let on = |ip: Option<IpAddr>| ip.and_then(net_key) == Some(net);
        let line = if state == RouteState::Held { PINNED } else { SERVED };
        let t = st
            .lw
            .tracked
            .iter()
            .filter(|t| !t.same && on(t.ip(line)))
            .max_by_key(|t| (t.service.is_none(), t.last_used));
        let mut service = false;
        if let Some(t) = t {
            (site, service) = (Some(t.site.clone()), t.service.is_some());
            node = t.ip(line).unwrap_or(node);
        }
        let orig = site
            .as_ref()
            .and_then(|s| st.db.get(s))
            .and_then(|e| if v6 { e.ips6.first() } else { e.ips4.first() }.copied());
        let alt = site.as_ref().and_then(|s| self.lw_alt(st, s, net, v6));
        let own: Vec<IpAddr> = site.as_ref().and_then(|s| st.db.get(s)).map_or(vec![], |e| {
            let x = e.ecs.as_deref();
            let found = x.into_iter().flat_map(|x| [&x.ips4, &x.ips6, &x.alt4]).flatten().flatten();
            found.chain(e.ips4.iter()).chain(e.ips6.iter()).copied().collect()
        });
        let controls = self.lw_controls(st, provider, net);
        let mut others = st
            .lw
            .routes
            .iter()
            .filter(|r| r.net != net && r.usual().is_some() && !r.a.abnormal())
            .peekable();
        Some(Job {
            net,
            node,
            provider,
            state,
            site,
            service,
            orig: orig.filter(|o| *o != node),
            alt,
            alt_provider: alt.map_or("", |ip| match about(&st.pools, &st.tw_ip, ip).0 {
                // 範圍裡認不得的（用 CNAME 認出來的業者）：原本的答案、用鄰近網段找到的，都是同一家
                providers::OTHER if own.contains(&ip) => provider,
                p => p,
            }),
            alt_bad: alt.and_then(|ip| st.lw.route(ip)).is_some_and(|r| r.a.abnormal()),
            others_slow: controls.is_empty() && others.peek().is_some() && others.all(Route::slow_now),
            controls,
            speed_bad,
            rounds,
        })
    }

    /// 確認一條路線：目前的節點、原本的、會換過去的，加上對照節點。都是實際連線
    async fn lw_confirm(self: &Arc<Self>, j: Job, now: u64, t0: Instant) {
        let site = j.site.as_deref();
        let full = self.lw_save() != alert::Save::Limit;
        let get = |ip: Option<IpAddr>| async move {
            match (ip, site) {
                (Some(ip), Some(s)) => Some(self.lw_probe(ip, s, full).await),
                _ => None,
            }
        };
        let (cur, orig) = tokio::join!(get(Some(j.node)), get(j.orig));
        let alt = if j.alt == j.orig { orig.clone() } else { get(j.alt).await };
        // 對照節點：第一個慢才問第二個，都慢才算家裡或整條線路
        let mut control_slow = j.others_slow;
        for c in &j.controls {
            let l = self.net.tcp_ping(c.ip, Duration::from_millis(1500), 2).await;
            control_slow = !l.ok || route::is_slow(l.ms, c.usual);
            if !control_slow {
                break;
            }
        }
        let (usual, floor, mode) = self.with_state(|st| {
            let usual = site.map_or((None, None), |s| st.lw.usual_of(s, j.node));
            let speed = st.lw.speed_of(j.node).and_then(SpeedNode::usual);
            (usual, alert::speed_floor(self.cfg.linewatch.speed, speed), self.cfg.linewatch.speed)
        });
        let m_cur = cur.as_ref().map(|r| judge(r, orig.as_ref(), j.service, usual));
        let m_orig = orig.as_ref().map(|r| judge(r, None, j.service, (None, None)));
        let m_alt = alt.as_ref().map(|r| judge(r, orig.as_ref(), j.service, (None, None)));
        let slow_now = self.state().lw.route(j.node).is_some_and(Route::slow_now);
        // 內容不對、5xx、憑證只換那個網站（`lw_check`）；路線的問題是連不上、逾時、慢
        let cur_dead = m_cur.is_some_and(|m| m.net_fail);
        let cur_slow = match (m_cur, cur.as_ref()) {
            (Some(m), Some(r)) if r.timing.connect_ms > 0.0 => m.slow[0],
            _ => slow_now,
        };
        let alt_ok = !j.alt_bad && m_alt.is_some_and(|m| m.content == Content::Ok);
        let faster = match (&cur, &alt) {
            (Some(c), Some(a)) => crate::reach::slower_than(total_ms(c), total_ms(a)),
            _ => false,
        };
        let latency = cur_dead || cur_slow;
        let mut better = latency && alt_ok && (cur_dead || faster);
        let mut why = WHY_SLOW;
        let mut speed_bad = j.speed_bad;
        let mut poor = false;

        // 速度：第一次確認測目前的節點；之前測到不能用的，滿一分鐘連候選、對照一起比
        let url = providers::get(j.provider)
            .and_then(|p| p.speed_url)
            .filter(|_| mode != SpeedMode::Off);
        let retest = j.speed_bad != 0 && now >= j.speed_bad + alert::SPEED_RETEST_SECS;
        let first = j.speed_bad == 0 && j.rounds <= 1 && j.state == RouteState::Suspect;
        let ok = |n: u32| full && self.state().lw.quota.speed_ok(false, n, self.cfg.linewatch.speed_daily_mb, now);
        if let Some(url) = url.filter(|_| (retest && ok(3)) || (first && ok(1))) {
            let in_time = t0.elapsed() < Duration::from_secs(WORK_SECS);
            if in_time {
                let s = self.lw_sample(j.node, url, false, false, now).await;
                let relative = self.lw_relative(j.node, &s);
                if !retest {
                    if alert::measured(&s) && (s.mbps < floor || relative) {
                        speed_bad = now;
                    }
                } else {
                    let (mut sa, mut sc) = (None, None);
                    if alert::measured(&s) && s.mbps < floor {
                        if let Some(ip) = j.alt.filter(|_| j.alt_provider == j.provider) {
                            sa = Some(self.lw_sample(ip, url, false, j.alt == j.orig, now).await);
                        }
                        sc = self.lw_control_speed(&j.controls, now).await;
                    }
                    let v = alert::speed_judge(&s, sa.as_ref(), alt_ok, sc.as_ref(), floor);
                    let compared = sc.as_ref().is_some_and(alert::measured);
                    match v {
                        SpeedVerdict::Unknown | SpeedVerdict::Fine => speed_bad = 0,
                        // 對照也慢：不是這個節點的問題（由狀態機結束，記成整條線路）
                        SpeedVerdict::Busy => control_slow = true,
                        SpeedVerdict::Poor | SpeedVerdict::Better => {
                            poor = true;
                            if !latency {
                                why = WHY_SPEED;
                            }
                            better |= v == SpeedVerdict::Better && !j.alt_bad;
                        }
                    }
                    let slot = match v {
                        SpeedVerdict::Fine if relative => Some(Slot::Slow),
                        SpeedVerdict::Fine => Some(Slot::Up),
                        SpeedVerdict::Poor | SpeedVerdict::Better if compared => {
                            Some(if s.mbps < alert::SPEED_POOR_MBPS { Slot::Down } else { Slot::Slow })
                        }
                        _ => None,
                    };
                    if let Some(x) = slot {
                        self.with_state(|st| st.lw.note_speed_state(j.node, x));
                    }
                }
            }
        }

        let c = Confirm {
            at: now,
            cur_bad: latency || poor,
            control_slow,
            better,
            why,
            alt: j.alt,
        };
        self.with_state(|st| {
            if let Some(s) = site {
                for (ip, m) in [(Some(j.node), m_cur), (j.orig, m_orig), (j.alt.filter(|_| j.alt != j.orig), m_alt)] {
                    if let (Some(ip), Some(m)) = (ip, m) {
                        st.lw.note_https(s, ip, Meas { conn: !full, ..m });
                    }
                }
            }
            if j.state == RouteState::Held && better {
                st.lw.tally.improved += 1;
            }
            if let Some(r) = st.lw.routes.iter_mut().find(|r| r.net == j.net) {
                r.a.confirm = Some(c);
                r.a.speed_bad = speed_bad;
            }
        });
    }

    /// 比自己平常慢很多嗎
    fn lw_relative(&self, ip: IpAddr, s: &SpeedSample) -> bool {
        let usual = self.state().lw.speed_of(ip).and_then(SpeedNode::usual);
        alert::measured(s) && alert::speed_relative_slow(s.mbps, usual)
    }

    async fn lw_control_speed(&self, controls: &[Control], now: u64) -> Option<SpeedSample> {
        let (c, url) = controls
            .iter()
            .find_map(|c| providers::get(c.provider).and_then(|p| p.speed_url).map(|u| (c, u)))?;
        let t0 = Instant::now();
        let s = self.net.download_sample(c.ip, url, alert::SPEED_MAX_MS, alert::SPEED_BYTES).await;
        self.with_state(|st| {
            st.lw.quota.roll(now);
            st.lw.quota.use_speed(false, s.bytes);
        });
        tokio::time::sleep((t0.elapsed() * 2).min(Duration::from_secs(3))).await;
        Some(s)
    }

    /// 停著的節點快可以恢復了：網站（與速度）真的正常才算
    async fn lw_check_held(&self, net: NetKey, now: u64) {
        let Some((ip, site, service, why, provider)) = ({
            let st = self.state();
            st.lw.routes.iter().find(|r| r.net == net).map(|r| {
                let on = |t: &&Tracked| t.ip(PINNED).and_then(net_key) == Some(net) && !t.same;
                let t = st.lw.tracked.iter().find(on);
                let ip = t.and_then(|t| t.ip(PINNED)).unwrap_or(r.node);
                let site = t.map(|t| t.site.clone()).or_else(|| r.site.clone());
                (ip, site, t.is_some_and(|t| t.service.is_some()), r.a.why, r.provider)
            })
        }) else {
            return;
        };
        let full = self.lw_save() != alert::Save::Limit;
        let mut ok = match &site {
            Some(s) => {
                let r = self.lw_probe(ip, s, full).await;
                let usual = self.state().lw.usual_of(s, ip);
                let m = judge(&r, None, service, usual);
                // 網站自己的問題（5xx、憑證）不擋：那個由網站那一邊處理
                !m.net_fail && !m.slow[0]
            }
            None => true,
        };
        let url = providers::get(provider).and_then(|p| p.speed_url).filter(|_| why == WHY_SPEED);
        if let Some(url) = url.filter(|_| ok) {
            let quota = full && self.state().lw.quota.speed_ok(false, 1, self.cfg.linewatch.speed_daily_mb, now);
            if quota {
                let s = self.lw_sample(ip, url, false, false, now).await;
                ok = alert::measured(&s) && s.mbps >= alert::SPEED_POOR_MBPS;
            }
            // 今天的流量用完了：沒有辦法確認速度，照「不慢了、網站正常」恢復（壞的最多再換一次，次數有上限）
        }
        self.with_state(|st| {
            if let Some(r) = st.lw.routes.iter_mut().find(|r| r.net == net) {
                r.a.held_ok = if ok { now } else { 0 };
            }
        });
    }

    /// 連不上、逾時是不是交給狀態機處理（這條路線正在變慢，而且預警開著）
    pub(crate) fn lw_handles(&self, ip: IpAddr) -> bool {
        self.cfg.linewatch.enabled
            && self.cfg.linewatch.alert
            && self
                .state()
                .lw
                .route(ip)
                .is_some_and(|r| r.usual().is_some() && (r.a.abnormal() || r.slow_now()))
    }

    /// 這個網站的這個節點是不是由完整檢查負責
    pub(crate) fn lw_checks(&self, site: &str, ip: IpAddr) -> bool {
        self.cfg.linewatch.enabled && self.state().lw.tracked.iter().any(|t| &*t.site == site && t.ip(SERVED) == Some(ip))
    }

    /// 一個網站這個時段的檢查：缺哪幾條線就量哪幾條，同一個位址只量一次。平常只確認連線，
    /// 輪到的時段、上一次不正常、剛換節點的才做完整檢查（[`Tracked::due_full`]）；連線就不正常的當場做完整檢查。
    /// `deep`：這一次同時是 `watch` 的 HTTPS 檢查（預警關掉也要換掉壞掉的）
    pub(crate) async fn lw_check(self: &Arc<Self>, site: &str, now: u64, deep: bool) {
        let since = std::time::Instant::now();
        let save = self.lw_save();
        let (todo, orig, served, service, mut full, tired) = {
            let st = self.state();
            let Some(t) = st.lw.tracked.iter().find(|t| &*t.site == site) else {
                return;
            };
            let full = t.due_full(&st.lw.k, st.lw.slot, save, now);
            let tired = save == alert::Save::Limit || t.bad >= alert::FULL_BAD_MAX;
            (t.missing(st.lw.slot), t.ip(ORIG), t.ip(SERVED), t.service.is_some(), full, tired)
        };
        let todo_empty = todo.is_empty();
        if !full && !todo_empty {
            let mut l = Vec::new();
            for ip in &todo {
                l.push((*ip, self.lw_conn(*ip).await));
            }
            self.with_state(|st| {
                for (ip, (ok, ms)) in l {
                    let t = st.lw.tracked.iter().find(|t| &*t.site == site);
                    // 同一個位址上一次完整檢查的結論。一小時以前的（流量用完之後）不能再代表現在
                    let recent = |slot: u32| u64::from(st.lw.slot.saturating_sub(slot)) * st.lw.k.slot <= 3600;
                    let last = t.and_then(|t| t.lines.iter().find(|l| l.last_of.0 == Some(ip) && recent(l.last_of.1)));
                    let last = last.and_then(|l| l.last);
                    let m = judge_conn(ok, ms, last, st.lw.usual_of(site, ip).0);
                    st.lw.note_https(site, ip, m);
                    full |= m.state != Slot::Up && !tired;
                }
            });
        }
        let mut got: Vec<(IpAddr, ProbeResult)> = Vec::new();
        for ip in todo.into_iter().filter(|_| full) {
            got.push((ip, self.lw_https(ip, site).await));
        }
        let fresh = !todo_empty;
        let base = got.iter().find(|x| Some(x.0) == orig).map(|x| x.1.clone());
        let ends = self.with_state(|st| {
            for (ip, r) in &got {
                let b = base.as_ref().filter(|_| Some(*ip) != orig);
                let usual = st.lw.usual_of(site, *ip);
                let m = judge(r, b, service, usual);
                st.lw.note_https(site, *ip, m);
                if service && m.net_fail {
                    st.lw.ask_again(site, now);
                }
            }
            // 兩邊都要是這個時段量現在這個位址的：同一個時段裡剛換過節點，上一個節點的結果不算
            let t = st.lw.tracked.iter().find(|t| &*t.site == site)?;
            let of = |i: usize, ip: Option<IpAddr>| t.lines[i].fresh(st.lw.slot).filter(|_| t.ip(i) == ip);
            Some((of(ORIG, orig)?, of(SERVED, served)?))
        });
        let Some((o, s)) = ends else { return };
        // 原本的、黑潮給的都連不上：先問線路通不通，斷了就不算任何一邊
        if fresh && o.net_fail && s.net_fail && !self.line_ok(false, since).await {
            return self.with_state(|st| st.lw.note_line_down());
        }
        // 黑潮給的壞了、原本的正常：只換這個網站（跟 `watch_deep` 一樣）。像是路線的問題就交給狀態機
        let Some(ip) = served.filter(|ip| Some(*ip) != orig) else { return };
        // 只確認連線的不能用來換節點（內容是沿用上一次完整檢查的）
        let bad = !s.conn && !o.conn && s.content != Content::Ok && s.content != Content::Mismatch;
        if bad && o.content == Content::Ok && (deep || self.cfg.linewatch.alert) && !(s.net_fail && self.lw_handles(ip)) {
            self.site_broken(site, ip);
        }
    }

    /// 有人用、但不知道位址的服務：自己解析（一小時最多一次，一輪一個）
    async fn lw_resolve(&self, now: u64) {
        let Some(host) = self.with_state(|st| st.lw.next_resolve(now)) else {
            return;
        };
        let ip = self.net.resolve_host(&host).await.into_iter().find(IpAddr::is_ipv4);
        self.with_state(|st| {
            if let Some(s) = st.lw.services.iter_mut().find(|s| s.def.hosts.first() == Some(&host)) {
                s.ip = ip.or(s.ip);
            }
        });
    }

    /// 例行測速：一輪最多一個節點；懷疑的（沒有狀態機的那些）再測一次時連對照一起
    async fn lw_speed(self: &Arc<Self>, now: u64) {
        let c = &self.cfg.linewatch;
        if c.speed == SpeedMode::Off || c.speed_daily_mb == 0 {
            return;
        }
        let Some((ip, url, orig, retest, controls)) = self.with_state(|st| {
            // 今天的流量用到八成：停例行的；用完：再測的也停
            let save = st.lw.quota.save(self.cfg.linewatch.daily_mb);
            let (ip, provider, orig, retest) = self.lw_next_speed(st, now)?;
            if save >= if retest { alert::Save::Limit } else { alert::Save::Slow } {
                return None;
            }
            let n = if retest { 2 } else { 1 };
            if !st.lw.quota.speed_ok(!retest, n, c.speed_daily_mb, now) {
                return None;
            }
            let controls = if retest {
                self.lw_controls(st, provider, net_key(ip)?)
            } else {
                vec![]
            };
            Some((ip, providers::get(provider)?.speed_url?, orig, retest, controls))
        }) else {
            return;
        };
        let usual = self.state().lw.speed_of(ip).and_then(SpeedNode::usual);
        let s = self.lw_sample(ip, url, !retest, orig, now).await;
        if !alert::measured(&s) {
            return;
        }
        let poor = s.mbps < alert::SPEED_POOR_MBPS;
        let slow = alert::speed_relative_slow(s.mbps, usual);
        let mut mark = None;
        let mut again = 0;
        if poor && retest {
            // 跟對照比過才能說是這個節點的問題
            let sc = self.lw_control_speed(&controls, now).await;
            match alert::speed_judge(&s, None, false, sc.as_ref(), alert::SPEED_POOR_MBPS) {
                SpeedVerdict::Poor | SpeedVerdict::Better if sc.as_ref().is_some_and(alert::measured) => {
                    mark = Some(Slot::Down);
                    again = now + alert::SPEED_BAD_EVERY_SECS;
                }
                _ => {}
            }
        } else if poor {
            again = now + alert::SPEED_RETEST_SECS;
        } else {
            mark = Some(if slow { Slot::Slow } else { Slot::Up });
        }
        self.with_state(|st| {
            if let Some(m) = mark {
                st.lw.note_speed_state(ip, m);
            }
            // 有狀態機的節點：進入懷疑，一分鐘後連候選、對照一起比
            let by_route = !orig && c.alert && st.lw.route(ip).is_some();
            if by_route && (poor || slow) {
                if let Some(r) = st.lw.route_mut(ip).filter(|r| r.a.speed_bad == 0 && r.a.state == RouteState::Ok) {
                    r.a.speed_bad = now;
                }
            } else if let Some(x) = st.lw.speeds.iter_mut().find(|x| x.ip == ip) {
                x.retest = again;
            }
        });
    }

    /// 下一個要測速的：（節點、業者、是原本的、是再測一次）。要再測的先，其他最久沒測的先
    fn lw_next_speed(&self, st: &State, now: u64) -> Option<(IpAddr, &'static str, bool, bool)> {
        let mut best: Option<(u64, IpAddr, &'static str, bool, bool)> = None;
        let peak = self.cfg.is_peak(now * 1000);
        // 隔了一般的間隔；或現在是尖峰、上一次不是在尖峰測的（晚上最容易塞，一天至少要有一次）
        let due = |at: u64| {
            let ago = now.saturating_sub(at);
            ago >= st.lw.k.speed_every || (peak && ago >= alert::SPEED_PEAK_GAP && !self.cfg.is_peak(at * 1000))
        };
        for t in &st.lw.tracked {
            for line in [SERVED, ORIG] {
                let orig = line == ORIG && t.ip(ORIG) != t.ip(SERVED);
                let Some(ip) = t.ip(line).filter(|_| line == SERVED || orig) else {
                    continue;
                };
                let p = match about(&st.pools, &st.tw_ip, ip).0 {
                    providers::OTHER if !orig => t.provider,
                    p => p,
                };
                // 沒有可以測速的公開檔案：沒有速度資料。原本的節點只有任播型的測（別種的不一定有那個檔案）
                let Some(x) = providers::get(p).filter(|x| x.speed_url.is_some() && (!orig || x.alias)) else {
                    continue;
                };
                let s = st.lw.speed_of(ip);
                let retest = s.is_some_and(|s| s.retest != 0 && s.retest <= now);
                let at = s.map_or(0, |s| s.at);
                // 狀態機正在確認的由它測
                let busy = !orig && st.lw.route(ip).is_some_and(|r| r.a.abnormal() || r.a.speed_bad != 0);
                if busy || (!retest && at != 0 && (!due(at) || s.is_some_and(|s| s.retest != 0))) {
                    continue;
                }
                let key = if retest { 0 } else { at + 1 };
                if best.as_ref().is_none_or(|b| key < b.0) {
                    best = Some((key, ip, x.name, orig, retest));
                }
            }
        }
        best.map(|b| (b.1, b.2, b.3, b.4))
    }

    // ------------------------------------------------------------ 主程式的介面

    /// 內建服務的清單（`data/linewatch/sources.json`）。啟動時、換資料檔時呼叫；已經記著的使用時間留著
    pub fn set_line_services(&self, list: Vec<LineService>) {
        self.with_state(|st| {
            let old = std::mem::take(&mut st.lw.services);
            st.lw.services = list
                .into_iter()
                .filter(|d| !d.hosts.is_empty())
                .take(64)
                .map(|def| {
                    let o = old.iter().find(|s| s.def.id == def.id);
                    Svc {
                        used: o.map_or(0, |s| s.used),
                        ip: o.filter(|s| s.def.hosts == def.hosts).and_then(|s| s.ip),
                        asked: o.map_or(0, |s| s.asked),
                        def,
                    }
                })
                .collect();
        });
    }

    /// 最近 24 小時有人用的內建服務。主程式大約每 10 分鐘給一次（從統計算；查詢路徑不為這個多做事）。
    /// 走 CDN、黑潮認得的網域自己就知道，這裡主要是補其他的（例如自己有機房的大公司）。沒給到的不會清掉，過 24 小時自己失效
    pub fn note_services_used(&self, list: &[ServiceUse]) {
        self.with_state(|st| {
            for u in list {
                if let Some(s) = st.lw.services.iter_mut().find(|s| s.def.id == u.id) {
                    s.used = s.used.max(u.last_used);
                    s.ip = u.ip.filter(IpAddr::is_ipv4).or(s.ip);
                }
            }
        });
    }

    /// 外部資料的提示（[`ExtHint`]）：只排確認、縮短有效時間，不改任何判斷；一天的次數有上限
    pub fn linewatch_hint(&self, hint: ExtHint) {
        self.linewatch_hint_at(&hint, now_ms() / 1000);
    }

    pub(crate) fn linewatch_hint_at(&self, hint: &ExtHint, now: u64) {
        self.with_state(|st| st.lw.ext_hint(hint, now));
    }

    /// 外部資料今天用了多少（位元組）：算進 `linewatch.dailyMB`。回傳還能不能繼續讀（用到八成就先停）
    pub fn linewatch_ext_bytes(&self, bytes: u64) -> bool {
        self.linewatch_ext_bytes_at(bytes, now_ms() / 1000)
    }

    pub(crate) fn linewatch_ext_bytes_at(&self, bytes: u64, now: u64) -> bool {
        let kb = bytes.div_ceil(1024).min(u64::from(u32::MAX)) as u32;
        self.with_state(|st| {
            st.lw.quota.roll(now);
            st.lw.quota.ext_kb = st.lw.quota.ext_kb.max(kb);
            st.lw.quota.save(self.cfg.linewatch.daily_mb) == alert::Save::No
        })
    }

    /// 記憶體壓力到 Critical：放掉只給圖表用的明細（時段狀態與歷史留著）
    pub fn linewatch_release_memory(&self) {
        self.with_state(|st| st.lw.release_memory());
    }

    /// [`FILE`] 的內容（64 KB 以內）。UTC 0、6、12、18 點與關機時寫一次就夠
    pub fn linewatch_snapshot(&self) -> Vec<u8> {
        let lw = self.state().lw.clone();
        lw.snapshot()
    }

    /// 啟動時讀回；不認得的版本、壞掉的內容整份不用
    pub fn linewatch_restore(&self, bytes: &[u8]) {
        let now = now_ms() / 1000;
        self.with_state(|st| st.lw.restore(bytes, now));
    }

    /// `/api/status` 的 `linewatch`（主程式再補 `ext`）
    pub fn linewatch_status(&self) -> Value {
        self.state().lw.status_json()
    }

    /// 有路線正在「懷疑」的 CDN（主程式拿去提早看那一家的官方公告）
    pub fn linewatch_suspects(&self) -> Vec<&'static str> {
        let st = self.state();
        let mut v: Vec<&'static str> = Vec::new();
        for r in st.lw.routes.iter().filter(|r| r.a.state == RouteState::Suspect) {
            if !v.contains(&r.provider) {
                v.push(r.provider);
            }
        }
        v
    }

    /// 追蹤中、事件紀錄裡的網站（主程式拿去查有幾個人用過，決定公開頁可不可以寫名稱）
    pub fn linewatch_sites(&self) -> Vec<Arc<str>> {
        let st = self.state();
        let mut v: Vec<Arc<str>> = st.lw.tracked.iter().map(|t| t.site.clone()).collect();
        v.extend(st.lw.events.iter().filter_map(|e| e.site.clone()));
        v.extend(st.lw.routes.iter().filter_map(|r| r.site.clone()));
        v.sort_unstable();
        v.dedup();
        v
    }

    /// 公開的那一份：從頭組，跟後台一樣完整，但沒達到門檻的網站不寫名稱與節點，時間只到小時。
    /// `shown(服務代號)`＝達到匿名門檻；`named(網站)`＝達到門檻時公開用的名稱（主網域）。
    /// 主程式再併上外部資料（`isp`、`chainedFromUpstream`、`services[].official`、`cdn[].official`、`sources`）
    pub fn linewatch_public(&self, range: Range, shown: &dyn Fn(&str) -> bool, named: &dyn Fn(&str) -> Option<String>) -> Value {
        let (lw, pops) = self.lw_copy();
        lw.public_json(range, now_ms() / 1000, shown, named, &pops)
    }

    /// 後台的那一份（要登入）：公開的全部，加上個別網站、路線、名額
    pub fn linewatch_admin(&self, range: Range) -> Value {
        let (lw, pops) = self.lw_copy();
        lw.admin_json(range, now_ms() / 1000, &pops)
    }

    /// 抄一份出來，JSON 在鎖外面組
    fn lw_copy(&self) -> (LineWatch, Vec<json::Pop>) {
        let st = self.state();
        let held: Vec<(IpAddr, u64)> = st.watch.slow_held().collect();
        let mut lw = st.lw.clone();
        for r in &mut lw.routes {
            r.held_until = held.iter().filter(|x| net_key(x.0) == Some(r.net)).map(|x| x.1).max().unwrap_or(0);
        }
        let pops = st.line.health.iter().filter(|h| h.family == 4).map(|h| json::Pop {
            provider: h.provider,
            place: place_of(&h.pop),
            slot: match (h.nodes, h.bad) {
                (0, _) => Slot::NoData,
                (n, b) if b >= n => Slot::Down,
                _ if h.degraded() => Slot::Slow,
                _ => Slot::Up,
            },
            ms: h.median_ms,
        });
        (lw, pops.collect())
    }
}

/// 同網段裡節點池的節點
fn lw_pool_nodes(pools: &Pools, net: NetKey) -> Vec<IpAddr> {
    let nodes = pools.p.values().flat_map(|d| d.pool4.iter().chain(&d.pool6));
    nodes.map(|n| n.ip).filter(|ip| net_key(*ip) == Some(net)).collect()
}

/// 幫一個網站重新找節點：跟查詢路徑排的是同一種工作（同一個佇列、同樣的並行與名額）
fn recheck_task(e: &Domain) -> Option<Task> {
    let name = e.name.to_string();
    let orig = e.orig_ip(4);
    Some(match e.best? {
        Strategy::Alias => Task::Verify {
            name,
            provider: e.provider()?.to_string(),
            family: 4,
            orig,
        },
        Strategy::Ecs => Task::Ecs {
            name,
            ips4: e.ips4.to_vec(),
            ips6: e.ips6.to_vec(),
        },
        Strategy::Cross => Task::Cross {
            name,
            from: e.provider()?.to_string(),
            orig: orig?,
        },
    })
}

/// `site` 就是 `host`、或是它的子網域
fn is_under(site: &str, host: &str) -> bool {
    site.strip_suffix(host).is_some_and(|x| x.is_empty() || x.ends_with('.'))
}

impl Tracked {
    fn new(site: Arc<str>, service: Option<Arc<str>>, slots: usize, now: u64) -> Tracked {
        let lines = if service.is_some() { 0 } else { 2 };
        Tracked {
            site,
            service,
            same: false,
            provider: providers::OTHER,
            tw: false,
            since: now,
            last_used: now,
            off_since: 0,
            lines: Default::default(),
            full_slot: 0,
            need: alert::FULL_NEED,
            bad: 0,
            web: (0, [0; 2]),
            pinned_day: 0,
            slots: Ring::new(slots),
            detail: (0..lines).map(|_| Ring::new(slots)).collect(),
        }
    }

    /// 這個時段還缺的節點。先後順序每個時段輪替，避免固定誰先誰後
    fn missing(&self, slot: u32) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        for i in 0..3 {
            let l = &self.lines[(i + slot as usize) % 3];
            let want = l.cur.is_none() || (l.now_of != (l.ip, slot) && l.tries < SLOT_TRIES);
            if let Some(ip) = l.ip.filter(|ip| want && !out.contains(ip)) {
                out.push(ip);
            }
        }
        out
    }
}

impl LineWatch {
    /// 公開頁上沒有達到門檻的網站叫「網站 N」。一天換一次、同一天固定；同一批一起編號時照亂數排，
    /// 從號碼看不出是哪一個網站，也看不出誰先誰後
    fn number(&mut self, now: u64) {
        use std::hash::{BuildHasher, RandomState};
        let day = (now / 86_400) as u32;
        if self.numbers.0 != day {
            self.numbers = (day, Vec::new());
        }
        let rng = RandomState::new();
        let mut new: Vec<(u64, Arc<str>)> = (self.tracked.iter())
            .filter(|t| !self.numbers.1.contains(&t.site))
            .map(|t| (rng.hash_one(&*t.site), t.site.clone()))
            .collect();
        new.sort_unstable();
        // 一天裡換過很多批：最舊的號碼收回來從頭用
        if self.numbers.1.len() + new.len() > NUMBERS_MAX {
            self.numbers.1.clear();
            return self.number(now);
        }
        self.numbers.1.extend(new.into_iter().map(|x| x.1));
    }

    pub(super) fn number_of(&self, site: &str) -> Option<usize> {
        self.numbers.1.iter().position(|s| &**s == site).map(|i| i + 1)
    }

    /// 最近一天追蹤過
    fn had_turn(&self, site: &str, now: u64) -> bool {
        let h = crate::nodes::fnv(site);
        self.turns.iter().any(|x| x.0 == h && now.saturating_sub(x.1) < STICKY_SECS)
    }

    fn shortening(&self) -> bool {
        !self.short.is_empty()
    }

    /// 換成新挑的這一批；留下來的資料接著用
    fn set_tracked(&mut self, sites: Vec<Arc<str>>, services: Vec<Arc<str>>, now: u64) {
        let slots = self.slots_per_day() as usize;
        let mut old = std::mem::take(&mut self.tracked);
        let id = |host: &str| {
            let s = self.services.iter().find(|s| s.def.hosts.first().is_some_and(|h| h == host));
            s.map(|s| Arc::from(s.def.id.as_str()))
        };
        let list = sites
            .into_iter()
            .map(|s| (s, None))
            .chain(services.into_iter().map(|s| (s.clone(), id(&s))));
        let mut parked = std::mem::take(&mut self.parked);
        self.tracked = list
            .map(
                |(site, service)| match old.iter().position(|t| t.site == site && t.service == service) {
                    Some(i) => old.swap_remove(i),
                    None => {
                        let mut t = Tracked::new(site, service, slots, now);
                        // 又輪到了：24 小時的格子接著用
                        if let Some(i) = parked.iter().position(|p| p.0 == t.site) {
                            t.slots = parked.remove(i).map_or(t.slots, |p| p.2);
                        }
                        t
                    }
                },
            )
            .collect();
        for t in old {
            self.turns.push_back((crate::nodes::fnv(&t.site), now));
            parked.push_back((t.site, t.same, t.slots));
        }
        let oldest = self.slot.saturating_sub(self.slots_per_day());
        parked.retain(|p| p.2.span().1 > oldest);
        while parked.len() > PARKED_MAX[usize::from(self.cfg.lite)] {
            parked.pop_front();
        }
        self.parked = parked;
        while self.turns.len() > TURNS_MAX || self.turns.front().is_some_and(|x| now.saturating_sub(x.1) > STICKY_SECS) {
            self.turns.pop_front();
        }
    }

    /// 這個時段還沒檢查完的網站。分散在時段的前七成，不擠在一起
    fn next_site(&self, now: u64) -> Option<Arc<str>> {
        let n = self.tracked.len() as u64;
        let into = now % self.k.slot;
        (0..n)
            .filter(|i| into >= i * (self.k.slot * 7 / 10) / n)
            .map(|i| &self.tracked[((i + u64::from(self.slot)) % n) as usize])
            .find(|t| !t.missing(self.slot).is_empty())
            .map(|t| t.site.clone())
    }

    fn next_held(&mut self) -> Option<NetKey> {
        let r = self.routes.iter_mut().find(|r| r.a.want_held)?;
        r.a.want_held = false;
        Some(r.net)
    }

    /// 服務連不上：可能是位址舊了，重新解析（10 分鐘內最多一次）
    fn ask_again(&mut self, host: &str, now: u64) {
        let s = self.services.iter_mut().find(|s| s.def.hosts.first().is_some_and(|h| h == host));
        if let Some(s) = s.filter(|s| now.saturating_sub(s.asked) > 600) {
            s.ip = None;
        }
    }

    /// 下一個要解析的服務：正在追蹤、現在沒有從資料庫拿到位址的
    fn next_resolve(&mut self, now: u64) -> Option<String> {
        let LineWatch { services, tracked, .. } = self;
        let s = services.iter_mut().find(|s| {
            let t = tracked.iter().find(|t| t.service.as_deref() == Some(s.def.id.as_str()));
            // 主程式給的位址（沒有自己問過）就不問
            let age = now.saturating_sub(s.asked);
            let due = if s.ip.is_none() {
                age > 600
            } else {
                s.asked != 0 && age >= RESOLVE_SECS
            };
            due && t.is_some_and(|t| t.ip(ORIG) == s.ip)
        })?;
        s.asked = now.max(1);
        s.def.hosts.first().cloned()
    }
}
