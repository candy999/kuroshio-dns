//! 同一個網站的 IPv4、IPv6 互比網頁回應（3.8.1，`cdn.v6SlowSkip`，規格 06 第 3.18 節）
//!
//! 3.7.0 起只比連線延遲（`resolver.rs` 的 `compare_v6`）。實測裡 IPv6 比較慢的網站有兩成是連線一樣快、節點回主機才慢，
//! 延遲看不出來；另外有一些網站好幾個 IPv6 裡只有一兩個特別慢。這裡用同一個首頁各連一次來比：
//!
//! - 全部的 IPv6 都比 IPv4 慢 → 這個網站先不回 IPv6，讓裝置走 IPv4。
//! - 只有其中幾個慢（比 IPv4 慢，也比最快的 IPv6 慢）→ 只拿掉那幾個。
//!
//! 連續兩次（隔 10 分鐘以上）都慢才算；停一天後重新比，恢復了就放回來，還是慢就加倍，最多 7 天。紀錄跟網頁回應檢查
//! 放在一起（[`WebCheck`]，`cdn/web-check.json`）。只比最近一天常用、而且連線延遲看不出差別的網站，每天有上限。

use crate::cdn::Cdn;
use crate::db::Policy;
use crate::svcb::{self, Hint};
use crate::util::{self, now_ms, DAY_MS};
use crate::webcheck::{Key, Pace, Shot, WebCheck};
use kuroshio_net::probe::HttpsOpts;
use kuroshio_proto::message::{rtype, Message, RData};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

/// 一次（10 分鐘）比幾個網站、每天最多幾個；[0]＝一般、[1]＝小機器
const PER_TICK: [usize; 2] = [2, 1];
const DAY_MAX: [u16; 2] = [60, 15];
/// 一個網站最多比幾個 IPv6
const V6_MAX: usize = 3;
/// 一天內查過幾次以上才比
const MIN_HITS: u32 = 3;
/// 看起來慢：隔多久再量一次
const AGAIN: Duration = Duration::from_secs(2);

/// 整個網站的 IPv6 都慢；個別的用 /64（前面加一個不會跟節點網段撞到的位元）
const SITE: Key = (true, u128::MAX);
const ONE: u128 = 1 << 100;

fn one(ip: Ipv6Addr) -> Key {
    (true, ONE | (u128::from(ip) >> 64))
}

fn ours(k: Key) -> bool {
    k == SITE || (k.0 && k.1 >> 64 == ONE >> 64)
}

/// 今天比了幾個、每個網站上次什麼時候比的（只在記憶體；重新啟動就重新比，上限照舊從零算）
#[derive(Debug, Clone, Default)]
pub struct V6Comp {
    day: u32,
    n: u16,
    /// 網站名稱的雜湊 → 分鐘
    seen: HashMap<u32, u32>,
}

impl V6Comp {
    fn room(&mut self, lite: bool, now: u64) -> usize {
        let day = (now / 86_400) as u32;
        if day != self.day {
            (self.day, self.n) = (day, 0);
            let min = (now / 60) as u32;
            self.seen.retain(|_, t| min.saturating_sub(*t) < 24 * 60);
        }
        let l = usize::from(lite);
        PER_TICK[l].min(DAY_MAX[l].saturating_sub(self.n) as usize)
    }

    pub fn status(&self, web: &WebCheck, lite: bool, now: u64) -> Value {
        let today = if (now / 86_400) as u32 == self.day { self.n } else { 0 };
        json!({ "sitesToday": today, "sitesMax": DAY_MAX[usize::from(lite)],
                "slowSites": web.count(now, |k| k == SITE), "pulled": web.count(now, |k| k != SITE && ours(k)) })
    }
}

/// 比出來的結果（純函式）：（全部都慢，個別慢的）
fn judge(v4: Pace, v6: &[(Ipv6Addr, Pace)]) -> (bool, Vec<Ipv6Addr>) {
    let slow = |p: &Pace| p.slower_than(&v4);
    if v6.iter().all(|x| slow(&x.1)) {
        return (!v6.is_empty(), vec![]);
    }
    let Some(best) = v6.iter().map(|x| x.1).min_by(|a, b| a.total_ms.total_cmp(&b.total_ms)) else {
        return (false, vec![]);
    };
    let l = v6.iter().filter(|x| slow(&x.1) && x.1.slower_than(&best));
    (false, l.map(|x| x.0).collect())
}

/// 這個網站的 IPv6 現在整個先不回
pub(crate) fn site_slow(web: &WebCheck, site: &str, now: u64) -> bool {
    web.until_key(site, SITE, now) != 0
}

/// 拿掉個別比較慢的 IPv6（AAAA 與 HTTPS 記錄的 `ipv6hint`）；至少留一個。回有沒有拿掉
pub(crate) fn pull(msg: &mut Message, qtype: u16, web: &WebCheck, site: &str, now: u64) -> bool {
    let bad = |ip: &Ipv6Addr| web.until_key(site, one(*ip), now) != 0;
    if qtype == rtype::AAAA {
        let is_bad = |d: &RData| matches!(d, RData::Aaaa(ip) if bad(ip));
        let n = msg.answers.iter().filter(|a| a.rtype == rtype::AAAA).count();
        let k = msg.answers.iter().filter(|a| is_bad(&a.data)).count();
        if k == 0 || k == n {
            return false;
        }
        msg.answers.retain(|a| !is_bad(&a.data));
        return true;
    }
    let mut any = false;
    for a in msg.answers.iter_mut().filter(|a| qtype == rtype::HTTPS && a.rtype == rtype::HTTPS) {
        let RData::Raw(d) = &a.data else { continue };
        let all = svcb::hints(d).1;
        let keep: Vec<Ipv6Addr> = all.iter().filter(|ip| !bad(ip)).copied().collect();
        if keep.is_empty() || keep.len() == all.len() {
            continue;
        }
        if let Some(n) = svcb::rewrite(d, &Hint::Keep, &Hint::Set(keep)) {
            a.data = RData::Raw(n);
            any = true;
        }
    }
    any
}

impl Cdn {
    /// 每 10 分鐘一次：挑一兩個最近常用的網站來比。等第二次確認的先做
    pub async fn v6_compare_tick(self: &Arc<Self>) {
        if self.net.v6_usable() != Some(true) || crate::jobs::linegate::active() {
            return;
        }
        for (name, v4, v6) in self.v6_compare_pick() {
            self.v6_compare(&name, v4, &v6).await;
        }
    }

    /// 要比的：（網站，現在給的 IPv4，現在給的 IPv6）
    fn v6_compare_pick(&self) -> Vec<(Arc<str>, IpAddr, Vec<Ipv6Addr>)> {
        let now = now_ms();
        let min = (now / 60_000) as u32;
        let mut st = self.state();
        let st = &mut *st;
        let room = st.v6comp.room(self.cfg.lite, now / 1000);
        if room == 0 {
            return vec![];
        }
        let mut names = st.web.waiting(now / 1000, ours);
        // 一小時內才比過的先不急
        names.retain(|n| {
            st.v6comp
                .seen
                .get(&crate::nodes::fnv(n))
                .is_none_or(|t| min.saturating_sub(*t) >= 60)
        });
        let mut by: Vec<(u32, Arc<str>)> = st
            .db
            .domains
            .values()
            .filter(|e| e.hits >= MIN_HITS && now.saturating_sub(e.last_seen) < DAY_MS && !e.ips4.is_empty() && !e.ips6.is_empty())
            .filter(|e| !st.v6comp.seen.contains_key(&crate::nodes::fnv(&e.name)))
            .map(|e| (e.hits, e.name.clone()))
            .collect();
        by.sort_by_key(|a| std::cmp::Reverse(a.0));
        names.extend(by.into_iter().map(|x| x.1));
        let mut out = vec![];
        for name in names {
            if out.len() >= room {
                break;
            }
            let Some(e) = st.db.get(&name).filter(|_| !out.iter().any(|x: &(Arc<str>, _, _)| x.0 == name)) else {
                continue;
            };
            st.v6comp.seen.insert(crate::nodes::fnv(&name), min);
            if e.policy() == Policy::Never
                || e.provider().is_none()
                || kuroshio_net::comm::no_rewrite(&name)
                || site_slow(&st.web, &name, now / 1000)
                || crate::twfirst::v6_refused(e.v4.as_deref(), e.v6.as_deref(), now)
            {
                continue;
            }
            let given = |v6: bool, orig: &[IpAddr]| {
                let l = self.lw_served(st, e, v6);
                if l.is_empty() {
                    orig.to_vec()
                } else {
                    l
                }
            };
            let Some(v4) = given(false, &e.ips4).first().copied() else {
                continue;
            };
            let v6: Vec<Ipv6Addr> = given(true, &e.ips6)
                .into_iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(a) if crate::ecs::is_public(&ip) && st.web.until_key(&name, one(a), now / 1000) == 0 => Some(a),
                    _ => None,
                })
                .take(V6_MAX)
                .collect();
            // 連線延遲就看得出來的，查詢時已經處理了
            let ms = |ip: IpAddr| self.net.cached(ip).filter(|l| l.ok).map(|l| l.ms);
            let fast6 = v6.iter().filter_map(|a| ms((*a).into())).fold(f64::INFINITY, f64::min);
            let by_latency = ms(v4).is_some_and(|m| fast6.is_finite() && crate::twfirst::site_v6_slow(m, fast6, true));
            if v6.is_empty() || by_latency {
                continue;
            }
            st.v6comp.n += 1;
            out.push((name, v4, v6));
        }
        out
    }

    async fn v6_compare(&self, name: &str, v4: IpAddr, v6: &[Ipv6Addr]) {
        // 各連一次；看起來慢的再一輪，兩輪取快的
        let Some(mut a) = self.v6_page(name, v4).await else { return };
        let mut b: Vec<(Ipv6Addr, Pace)> = vec![];
        for ip in v6 {
            if let Some(p) = self.v6_page(name, (*ip).into()).await {
                b.push((*ip, p));
            }
        }
        let (all, some) = judge(a, &b);
        if all || !some.is_empty() {
            tokio::time::sleep(AGAIN).await;
            let Some(p) = self.v6_page(name, v4).await else { return };
            a = faster(a, p);
            for x in b.iter_mut() {
                if let Some(p) = self.v6_page(name, x.0.into()).await {
                    x.1 = faster(x.1, p);
                }
            }
        }
        if b.is_empty() {
            return;
        }
        let (all, some) = judge(a, &b);
        let (lite, now) = (self.cfg.lite, now_ms() / 1000);
        let (site, pulled) = self.with_state(|st| {
            let site = all && st.web.slow_key(name, SITE, true, lite, now);
            if !all {
                st.web.passed_key(name, SITE, now);
            }
            let mut pulled = vec![];
            for (ip, _) in &b {
                if some.contains(ip) {
                    if st.web.slow_key(name, one(*ip), true, lite, now) {
                        pulled.push(*ip);
                    }
                } else if !all {
                    st.web.passed_key(name, one(*ip), now);
                }
            }
            (site, pulled)
        });
        if site {
            let m = b.iter().map(|x| x.1.total_ms).fold(f64::INFINITY, f64::min);
            info!(
                "{name} 的 IPv6 網頁比較慢（IPv4 {}ms、IPv6 {}ms），先走 IPv4",
                util::round(a.total_ms, 0),
                util::round(m, 0)
            );
        }
        for ip in pulled {
            info!("{name} 的 IPv6 節點 {ip} 特別慢，先不給這一個");
        }
    }

    async fn v6_page(&self, name: &str, ip: IpAddr) -> Option<Pace> {
        let o = HttpsOpts {
            timeout: Duration::from_millis(5000),
            max_body: 0,
            ..Default::default()
        };
        let r = self.net.https_probe(ip, name, "/", o).await;
        let (total_ms, ttfb_ms) = Shot::from(&r).times()?;
        Some(Pace { total_ms, ttfb_ms })
    }
}

fn faster(a: Pace, b: Pace) -> Pace {
    Pace {
        total_ms: a.total_ms.min(b.total_ms),
        ttfb_ms: a.ttfb_ms.min(b.ttfb_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(t: f64) -> Pace {
        Pace {
            total_ms: t,
            ttfb_ms: t / 2.0,
        }
    }
    fn a(i: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, i, 0, 0, 0, 1)
    }

    #[test]
    fn all_slow_or_only_some() {
        assert_eq!(judge(p(100.0), &[(a(1), p(300.0)), (a(2), p(200.0))]), (true, vec![]));
        assert_eq!(judge(p(100.0), &[(a(1), p(300.0)), (a(2), p(110.0))]), (false, vec![a(1)]));
        assert_eq!(
            judge(p(100.0), &[(a(1), p(150.0)), (a(2), p(90.0))]),
            (false, vec![]),
            "只差 50 毫秒"
        );
        assert_eq!(
            judge(p(900.0), &[(a(1), p(300.0)), (a(2), p(600.0))]),
            (false, vec![]),
            "都比 IPv4 快：不抽"
        );
        assert_eq!(judge(p(100.0), &[]), (false, vec![]));
    }

    #[test]
    fn keys_do_not_collide() {
        assert!(ours(SITE) && ours(one(a(1))) && one(a(1)) != one(a(2)));
        let net = crate::pools::net_key(a(1).into()).unwrap();
        assert!(!ours((true, net)) && !ours((false, 7)));
    }
}
