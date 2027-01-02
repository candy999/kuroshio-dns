//! 替網站找更近的 IPv6 節點（3.8.1；流程同 [`crate::ecs`] 的 IPv4，規格 06 第 3.18 節）。
//!
//! 3.8.0 以前只有「IPv4 換了，順便帶同一個網段問 AAAA」，而且 A 查詢的時候多半還不知道這個網站有沒有 IPv6。
//! 現在 IPv6 自己走一輪：原本的 IPv6 夠近就不動；慢的先試已知的節點（自己收過的、附帶的 IPv6 節點庫），
//! 還不夠近才帶一個台灣網段問 AAAA。一樣要比原本的明顯快、用這個網站的名稱通過 HTTPS 驗證、網頁沒有比較慢才換。
//!
//! 結果記在同一筆 `ecs` 上（`ips6`、`orig6Ms`、`ecs6Ms`、`near6`）：IPv4 本來就好、只有 IPv6 慢的網站也適用。

use crate::cdn::Cdn;
use crate::config::EcsMode;
use crate::db::{Domain, Ecs, Ecs6};
use crate::ecs::{best, ecs_opts, fmt, fmt_s, is_public, node_key};
use crate::nodelib::{kind_of, tune};
use crate::providers::OTHER;
use crate::util::{self, intern, now_ms, Num, HOUR_MS};
use crate::webcheck::{static_path, Shot};
use kuroshio_net::probe::ProbeResult;
use kuroshio_proto::message::rtype;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::info;

/// 原本的 IPv6 最多量幾個
const ORIG_MAX: usize = 3;
/// 最多給裝置幾個
const GIVE: usize = 2;
/// 帶網段問到的最多驗證幾個
const ASKED_HTTPS: usize = 2;
/// 一輪最多重量幾個候選的網頁（IPv4 那一輪另外算）
const WEB_CHECKS: u32 = 1;

/// 這一輪的狀態
struct Six<'a> {
    name: &'a str,
    provider: &'a str,
    tw_far: f64,
    ms: HashMap<IpAddr, f64>,
    orig_ms: f64,
    /// 原本節點的回應（只問一次）：（節點，回應）
    base: Option<(IpAddr, ProbeResult)>,
    used: Vec<IpAddr>,
    web_left: u32,
    web_slow: bool,
}

impl Cdn {
    /// `hint`：IPv4 這次是用哪個網段找到的。`orig6`：這次答案裡的 IPv6，空的就用最近看到的
    pub(crate) async fn ecs_probe6(self: &Arc<Self>, name: &str, orig6: &[IpAddr], hint: Option<&str>) {
        if self.net.v6_usable() == Some(false) {
            return;
        }
        let now = (now_ms() / 60_000) as u32;
        let since = std::time::Instant::now();
        let (provider, key, kind, orig6, orig4, used, down) = {
            let st = self.state();
            let Some(e) = st.db.get(name) else { return };
            let Some(p) = e.provider().map(str::to_string) else { return };
            let c = e.cname.val();
            let key = c.and_then(|c| node_key(name, &p, c)).unwrap_or_else(|| p.clone());
            let l = if orig6.is_empty() { &e.ips6[..] } else { orig6 };
            (
                p,
                key,
                c.map(|c| kind_of(c)).unwrap_or_default(),
                l.iter().filter(|ip| is_public(ip)).take(ORIG_MAX).copied().collect::<Vec<_>>(),
                e.ips4.first().copied(),
                e.ecs.as_ref().and_then(|x| x.ips6.clone()).unwrap_or_default(),
                st.pools.down.clone(),
            )
        };
        let mode = self.cfg.ecs_mode(&provider);
        if orig6.is_empty() || mode == EcsMode::Off {
            return;
        }
        let far = self.cfg.cross.min_orig_ms;
        let prov = crate::providers::get(&provider);
        let mut p = Six {
            name,
            provider: &provider,
            tw_far: self.tw_far_ms(),
            ms: HashMap::new(),
            orig_ms: f64::INFINITY,
            base: None,
            used,
            web_left: WEB_CHECKS,
            web_slow: false,
        };
        self.ecs_rank(&orig6, &mut p.ms).await;
        p.orig_ms = best(&p.ms, &orig6);
        if p.orig_ms < far {
            return self.save6(&p, vec![]).await; // 本來就夠近
        }
        let mut seen = orig6.clone();
        let mut got: Vec<IpAddr> = vec![];
        let learn = self.cfg.ecs.learn;
        let share = learn && !prov.is_some_and(|p| p.own_ip);
        let (mut good_all, mut from_lib): (Vec<IpAddr>, Vec<IpAddr>) = (vec![], vec![]);
        let mut misfit = false;

        // 1. 已知的節點
        if share && self.with_state(|st| st.nodes6.borrow_ready(&key, &kind)) {
            let picked = self.nodelib6.as_ref().and_then(|l| l.pick(&key, &kind));
            let skip: Vec<IpAddr> = orig6.iter().chain(&down).copied().collect();
            let orig = p.orig_ms;
            let known = self.with_state(|st| {
                let good = |m: f64| self.good_gain(orig, m);
                st.nodes6.known(&key, &kind, &p.used, &skip, picked.as_deref(), good)
            });
            let ips: Vec<IpAddr> = known.iter().map(|k| k.0).collect();
            self.ecs_rank(&ips, &mut p.ms).await;
            self.with_state(|st| {
                for (ip, lib_ms) in &known {
                    if let (Some(l), Some(m)) = (lib_ms, p.ms.get(ip)) {
                        st.nodes6.fit.seen(*l, *m);
                    }
                }
            });
            from_lib = known.iter().filter(|k| k.1.is_some()).map(|k| k.0).collect();
            if self.good_gain(orig, best(&p.ms, &ips)) {
                let (good, tried) = self.verify6(&mut p, &ips, true, orig4).await;
                if !good.is_empty() || (tried && !p.web_slow) {
                    self.with_state(|st| st.nodes6.borrowed(&key, &kind, !good.is_empty()));
                    misfit = good.is_empty();
                }
                good_all.extend(&good);
                got = good;
            }
            seen.extend(ips);
        }

        // 2. 還不夠近：帶一個台灣網段問 AAAA（IPv4 有換的用同一個網段，CDN 多半給同一個地方的）
        let mut asked = vec![];
        if got.is_empty() || best(&p.ms, &got) >= p.tw_far {
            let first = self.ecs_subnets().into_iter().next();
            if let Some(s) = hint.map(str::to_string).or(first) {
                asked = self.resolve_with_ecs(name, rtype::AAAA, Some(&s)).await;
                asked.retain(|ip| is_public(ip) && !down.contains(ip));
                let fresh: Vec<IpAddr> = asked.iter().filter(|ip| !p.ms.contains_key(ip)).copied().collect();
                self.ecs_rank(&fresh, &mut p.ms).await;
                seen.extend(fresh);
                let (m, cur) = (best(&p.ms, &asked), best(&p.ms, &got).min(p.orig_ms));
                if self.good_gain(cur, m) {
                    let compare = provider == OTHER || prov.is_some_and(|p| p.challenge != 0);
                    let (good, _) = self.verify6(&mut p, &asked, compare, orig4).await;
                    good_all.extend(&good);
                    if !good.is_empty() {
                        got = good;
                    }
                }
            }
        }

        // 一個都連不上，而且 IPv6 線路是斷的：這次不算數
        if !p.ms.values().any(|m| m.is_finite()) && !self.line_ok(true, since).await {
            return;
        }
        if share {
            let keep: Vec<IpAddr> = seen
                .iter()
                .filter(|ip| !from_lib.contains(ip) || good_all.contains(ip))
                .copied()
                .collect();
            self.note_nodes(&provider, &key, &keep, &p.ms, now);
            let served: Vec<IpAddr> = orig6.iter().chain(&asked).chain(&good_all).copied().collect();
            self.with_state(|st| {
                st.nodes6.set_kind(&key, &kind, &served);
                if !got.is_empty() {
                    st.nodes6.tried(&key, name, true, None, now);
                } else if mode == EcsMode::Trial {
                    st.nodes6.missed(&key, name, !misfit, now);
                }
            });
        }
        self.save6(&p, got).await;
    }

    /// 驗證候選，快的先試。回（通過的，真的試過了嗎）
    async fn verify6(&self, p: &mut Six<'_>, ips: &[IpAddr], compare: bool, orig4: Option<IpAddr>) -> (Vec<IpAddr>, bool) {
        let now = now_ms() / 1000;
        let of = |p: &Six, ip: &IpAddr| p.ms.get(ip).copied().unwrap_or(f64::INFINITY);
        let mut cand: Vec<IpAddr> = ips.iter().filter(|ip| self.good_gain(p.orig_ms, of(p, ip))).copied().collect();
        let n = cand.len();
        if p.orig_ms.is_finite() {
            let st = self.state();
            cand.retain(|ip| !st.web.blocked(p.name, *ip, now));
        }
        p.web_slow |= cand.len() < n;
        cand.sort_by(|a, b| of(p, a).total_cmp(&of(p, b)));
        cand.truncate(if compare { tune::KNOWN_HTTPS } else { ASKED_HTTPS });
        if cand.is_empty() {
            return (cand, false);
        }
        if p.base.is_none() {
            // 原本的 IPv6 連不上就跟 IPv4 的比（同一個網站）
            let o =
                p.ms.iter()
                    .filter(|x| *x.1 == p.orig_ms && p.orig_ms.is_finite())
                    .map(|x| *x.0)
                    .next();
            if let Some(o) = o.or(orig4) {
                p.base = Some((o, self.net.https_probe(o, p.name, "/", ecs_opts(true)).await));
            }
        }
        let page = p.base.as_ref().map(|b| &b.1).filter(|b| b.ok && b.status < 400);
        if compare && page.is_none() {
            return (vec![], false);
        }
        let (mut good, mut shots) = (vec![], vec![]);
        for ip in cand {
            match self.ecs_check(p.name, p.provider, ip, page.filter(|_| compare)).await {
                Ok(r) => {
                    good.push(ip);
                    shots.push(Shot::from(&r));
                }
                Err(e) if e.contains("CERT") => break,
                Err(_) => {}
            }
        }
        // 網頁有沒有跟著變快：同樣是 IPv6 的才比
        let base = p.base.as_ref().filter(|b| b.0.is_ipv6() && b.1.ok);
        while let (Some(&ip), Some((o, b))) = (good.first(), base) {
            let (tw, serving) = (of(p, &ip) < p.tw_far, p.used.contains(&ip));
            let file = static_path(p.name, &b.body);
            let slow = self
                .web_slow(p.name, (*o, b), (ip, shots[0]), tw, file, serving, &mut p.web_left)
                .await;
            if slow.is_none() {
                break;
            }
            p.web_slow = true;
            let net = crate::pools::net_key(ip);
            let keep: Vec<bool> = good.iter().map(|x| crate::pools::net_key(*x) != net).collect();
            let (mut a, mut b) = (keep.iter(), keep.iter());
            good.retain(|_| a.next() == Some(&true));
            shots.retain(|_| b.next() == Some(&true));
        }
        good.truncate(GIVE);
        (good, true)
    }

    /// 結果記到網域上。還沒有 IPv4 的結果（IPv4 本來就快，沒有找過）就補一筆「不用換」
    async fn save6(&self, p: &Six<'_>, ips6: Vec<IpAddr>) {
        let now = now_ms();
        let top = best(&p.ms, &ips6);
        let near = !ips6.is_empty() && top >= p.tw_far && top.min(self.node_quality(ips6[0], (now / 60_000) as u32).await) >= p.tw_far;
        if let Some(ip) = ips6.first() {
            info!(
                "✔ {} 找到更近的 IPv6 節點 {ip}（{}ms → {}ms）",
                p.name,
                fmt_s(p.orig_ms),
                util::round(top, 1)
            );
        }
        let ttl = (self.cfg.ecs.result_hours * HOUR_MS as f64) as u64;
        self.with_state(|st| {
            let Some(e) = st.db.get(p.name) else { return };
            if !live(e, now) {
                let e = Ecs {
                    verdict: Some(intern("none")),
                    reason: Some("IPv4 原本就夠近".into()),
                    until: Some(now + ttl),
                    ..Default::default()
                };
                st.db.set_ecs(p.name, e);
            }
            st.db.set_ecs6(
                p.name,
                Ecs6 {
                    near: (!ips6.is_empty()).then_some(near),
                    orig_ms: fmt(p.orig_ms),
                    ms: if ips6.is_empty() { Num::Absent } else { fmt(top) },
                    ips: ips6,
                },
            );
        });
    }

    /// 這次的 AAAA 查詢要不要排「只找 IPv6」：IPv4 那一輪做完了（或不用做），這個網站的 IPv6 還沒看過，而且不是已知夠近的。
    /// 每個網站每個有效期最多一次
    pub(crate) fn want_v6(&self, st: &crate::cdn::State, e: &Domain, cname: &str, ips6: &[IpAddr], now: u64) -> bool {
        let Some(&ip) = ips6.first().filter(|ip| is_public(ip)) else {
            return false;
        };
        let Some(provider) = e.provider() else { return false };
        let mode = self.cfg.ecs_mode(provider);
        if mode == EcsMode::Off || self.net.v6_usable() == Some(false) {
            return false;
        }
        let (fast, slow) = match self.net.cached(ip) {
            Some(c) => (c.ok && c.ms < self.cfg.cross.min_orig_ms, c.ok),
            None => (false, false),
        };
        if fast {
            return false;
        }
        if live(e, now) {
            return e.ecs.as_ref().is_some_and(|x| x.orig6_ms.is_absent() && !x.has6());
        }
        // 只認得的 CDN、IPv4 本來就快：IPv4 那一輪不會做。要知道 IPv6 比較慢，或節點庫有這一家才找
        let v4_fast = e
            .ips4
            .first()
            .and_then(|ip| self.net.cached(*ip))
            .is_some_and(|c| c.ok && c.ms < self.cfg.cross.min_orig_ms);
        let min = (now / 60_000) as u32;
        let key = node_key(&e.name, provider, cname);
        let key = key.as_deref().unwrap_or(provider);
        mode == EcsMode::Trial
            && v4_fast
            && (slow || self.nodelib6.as_ref().is_some_and(|l| l.has(provider)))
            && !st.nodes6.paused(key, min)
            && !st.nodes6.zone_paused(key, &e.name, min)
            && !kuroshio_net::comm::is_comm(&e.name)
    }
}

fn live(e: &Domain, now: u64) -> bool {
    e.ecs.as_ref().is_some_and(|x| x.until.unwrap_or(0) > now)
}
