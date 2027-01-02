//! 網段清單標成台灣（或沒有回應）、但這台量到其實不在台灣的網段（3.8.0）。
//!
//! 附帶的網段分類是在別條線路上掃的，每週的網段掃描（`jobs/scan.rs`）做完才換成這台自己的。在那之前，以及路線在
//! 兩次掃描之間變了的時候，不能只照清單說「已經在台灣」就不去找近的節點：
//!
//! - 查詢拿到標成台灣的位址時，同一個網段一天量一次延遲（跟平常一樣的 TCP 連線，十分鐘內量過的不重量）。
//! - 延遲不像在台灣的，再用業者自己的網站問一次機房。回報的機房不在台灣才算，只是慢不算。
//! - 算的這段時間分類改成國外，照一般流程找近的節點、驗證後才換。每天重新確認一次，回到台灣就改回來。
//!
//! 只在記憶體、有上限；換線路時清掉。

use crate::cdn::{Cdn, Task};
use crate::cidr::CidrSet;
use crate::pools::Pools;
use crate::providers::{self, is_tw_pop};
use crate::util::{self, now_ms};
use crate::Cls;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::info;

/// 最多記幾個網段（小機器）
const MAX: usize = 1024;
const MAX_LITE: usize = 256;
/// 確認過的多久再確認一次（秒）
const AGAIN: u32 = 24 * 3600;
/// 連不上、問不到機房的多久再試（秒）
const RETRY: u32 = 3600;
/// 排了但還沒有結果：這段時間不重複排（秒）
const PENDING: u32 = 600;
/// 一直問不到結果的，最多照上次的判斷多久（秒）
const KEEP: u32 = 3 * 24 * 3600;
/// 定時重新確認一次最多幾個
const TICK_MAX: usize = 32;

#[derive(Debug, Clone, Copy)]
struct Seen {
    provider: &'static str,
    /// 下次可以再查的時間（秒）
    next: u32,
    /// 確認不在台灣的時間（秒）；0 = 沒有
    far_at: u32,
    /// 查的那個位址（重新確認時用同一個）
    ip: IpAddr,
}

/// 一次查證的結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Near,
    Far,
    /// 連不上、問不到機房
    Unknown,
}

/// 各網段（IPv4 /24、IPv6 /48）查過的紀錄
#[derive(Debug, Default)]
pub struct FarLabels {
    seen: HashMap<IpAddr, Seen>,
}

fn net_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & 0xffff_ff00).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & !((1u128 << 80) - 1)).into()),
    }
}

impl FarLabels {
    /// 這個位址的網段現在要不要查；要的話先記下來，不會重複排（查詢路徑：查一次雜湊表）
    fn due(&mut self, pools: &Pools, provider: &str, ip: IpAddr, max: usize, now: u32) -> bool {
        let key = net_of(ip);
        if let Some(s) = self.seen.get_mut(&key) {
            if s.next > now {
                return false;
            }
            s.next = now + PENDING;
            return true;
        }
        let Some(c) = pools
            .classify(ip)
            .filter(|c| c.provider == provider && matches!(c.cls, Cls::Tw | Cls::Dead))
        else {
            return false;
        };
        if self.seen.len() >= max {
            self.seen.retain(|_, s| s.far_at != 0 || s.next > now);
            if self.seen.len() >= max {
                return false;
            }
        }
        let s = Seen {
            provider: c.provider,
            next: now + PENDING,
            far_at: 0,
            ip,
        };
        self.seen.insert(key, s);
        true
    }

    /// 記下結果；回傳（業者，分類要不要換）
    fn note(&mut self, ip: IpAddr, found: Found, now: u32) -> Option<(&'static str, bool)> {
        let s = self.seen.get_mut(&net_of(ip))?;
        let before = s.far_at != 0;
        (s.next, s.far_at) = match found {
            Found::Near => (now + AGAIN, 0),
            Found::Far => (now + AGAIN, now.max(1)),
            Found::Unknown if before && now.saturating_sub(s.far_at) >= KEEP => (now + RETRY, 0),
            Found::Unknown => (now + RETRY, s.far_at),
        };
        Some((s.provider, before != (s.far_at != 0)))
    }

    /// 到了要重新確認的時間、目前算國外的（標成國外之後查詢路徑不會再查它）
    fn recheck(&mut self, now: u32) -> Vec<(&'static str, IpAddr)> {
        let mut out = Vec::new();
        for s in self.seen.values_mut().filter(|s| s.far_at != 0 && s.next <= now).take(TICK_MAX) {
            s.next = now + PENDING;
            out.push((s.provider, s.ip));
        }
        out
    }

    fn set_of(&self, provider: &str) -> CidrSet {
        let mut set = CidrSet::new();
        for (net, _) in self.seen.iter().filter(|(_, s)| s.provider == provider && s.far_at != 0) {
            set.add(&format!("{net}/{}", if net.is_ipv4() { 24 } else { 48 }));
        }
        set.done()
    }

    /// 換線路：全部忘掉，分類回到清單寫的
    pub(crate) fn clear(&mut self, pools: &mut Pools) {
        self.seen.clear();
        for d in pools.p.values_mut().filter(|d| !d.far.is_empty()) {
            d.far = Arc::default();
        }
    }
}

impl Cdn {
    /// 查詢拿到的都標成台灣、不用換：該查證的排一個（一次查詢最多一個）
    pub(crate) fn far_label_task(&self, st: &mut crate::cdn::State, provider: &str, recs: &[IpAddr]) -> Option<Task> {
        if recs.first()?.is_ipv6() && self.net.v6_usable() == Some(false) {
            return None;
        }
        let now = (now_ms() / 1000) as u32;
        let max = if self.cfg.lite { MAX_LITE } else { MAX };
        let crate::cdn::State { far, pools, .. } = st;
        let ip = *recs.iter().take(4).find(|ip| far.due(pools, provider, **ip, max, now))?;
        Some(Task::FarLabel {
            provider: provider.to_string(),
            ip,
        })
    }

    /// 定時（每小時）重新確認目前算國外的
    pub(crate) fn far_label_recheck(&self, now: u64) -> Vec<Task> {
        let due = self.with_state(|st| st.far.recheck((now / 1000) as u32));
        due.into_iter()
            .map(|(p, ip)| Task::FarLabel {
                provider: p.to_string(),
                ip,
            })
            .collect()
    }

    /// 查證一個網段
    pub(crate) async fn far_label_check(&self, provider: &str, ip: IpAddr) {
        let l = self.net.latency(ip).await;
        let (found, pop) = if !l.ok {
            (Found::Unknown, String::new())
        } else if l.ms < self.tw_far_ms() {
            (Found::Near, String::new())
        } else {
            let pop = match providers::get(provider) {
                Some(p) => crate::health::pop_now(&*self.net, p, ip).await,
                None => String::new(),
            };
            let found = match pop.as_str() {
                "" => Found::Unknown,
                p if is_tw_pop(p) => Found::Near,
                _ => Found::Far,
            };
            (found, pop)
        };
        let now = (now_ms() / 1000) as u32;
        self.with_state(|st| {
            let Some((name, changed)) = st.far.note(ip, found, now) else {
                return;
            };
            if !changed {
                return;
            }
            let set = Arc::new(st.far.set_of(name));
            if let Some(d) = st.pools.p.get_mut(name) {
                d.far = set;
            }
            if found == Found::Far {
                info!(
                    "{} {}：跟附帶或上次掃描的分類不同，這台量到在 {pop}（{}ms），當成國外、照一般流程找近的節點",
                    provider,
                    util::subnet_key(ip),
                    l.ms.round()
                );
            } else {
                info!("{} {}：不再當成國外", provider, util::subnet_key(ip));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{ip, ips};

    fn pools() -> Pools {
        let c = crate::tests::selftest::setup(serde_json::json!({})).0;
        c.with_state(|st| {
            let d = st.pools.p.get_mut("cloudflare").unwrap();
            d.tw = crate::pools::cidr(&["104.16.0.0/16"]);
        });
        let mut st = c.state();
        std::mem::replace(&mut st.pools, Pools::empty(c.cfg.clone()))
    }

    #[test]
    fn due_once_then_daily() {
        let (p, mut f) = (pools(), FarLabels::default());
        let a = ip("104.16.3.4");
        assert!(f.due(&p, "cloudflare", a, 10, 1000));
        assert!(!f.due(&p, "cloudflare", a, 10, 1000 + PENDING - 1), "排了還沒有結果");
        assert!(f.due(&p, "cloudflare", a, 10, 1000 + PENDING), "工作被丟掉：之後再排");
        assert_eq!(f.note(a, Found::Near, 2000), Some(("cloudflare", false)));
        assert!(!f.due(&p, "cloudflare", a, 10, 2000 + AGAIN - 1));
        assert!(f.due(&p, "cloudflare", a, 10, 2000 + AGAIN));
        // 別家的、標成國外的不查
        assert!(!f.due(&p, "cloudflare", ip("192.0.2.1"), 10, 0));
        assert!(!f.due(&p, "cloudflare", ip("104.21.0.5"), 10, 0));
        assert!(!f.due(&p, "fastly", ip("104.16.9.9"), 10, 0));
    }

    #[test]
    fn far_is_rechecked_and_expires() {
        let (p, mut f) = (pools(), FarLabels::default());
        let a = ip("104.16.3.4");
        f.due(&p, "cloudflare", a, 10, 1000);
        assert_eq!(f.note(a, Found::Far, 1000), Some(("cloudflare", true)));
        assert!(f.set_of("cloudflare").contains(ip("104.16.3.200")));
        assert!(f.recheck(1000 + AGAIN - 1).is_empty());
        assert_eq!(f.recheck(1000 + AGAIN), vec![("cloudflare", a)]);
        assert!(f.recheck(1000 + AGAIN).is_empty(), "不重複排");
        // 問不到：先照上次的判斷，最多 3 天
        assert_eq!(f.note(a, Found::Unknown, 1000 + AGAIN), Some(("cloudflare", false)));
        assert_eq!(f.note(a, Found::Unknown, 1000 + KEEP), Some(("cloudflare", true)));
        assert!(f.set_of("cloudflare").is_empty());
    }

    #[test]
    fn bounded() {
        let (p, mut f) = (pools(), FarLabels::default());
        let n = (0..50u8)
            .filter(|i| f.due(&p, "cloudflare", ip(&format!("104.16.{i}.1")), 20, 1000))
            .count();
        assert_eq!((n, f.seen.len()), (20, 20));
        // 過期的讓出位置
        assert!(f.due(&p, "cloudflare", ip("104.16.99.1"), 20, 1000 + PENDING));
        assert_eq!(f.seen.len(), 1);
    }

    #[test]
    fn nets() {
        assert_eq!(
            [net_of(ip("198.51.100.77")), net_of(ip("2001:db8:1:2::3"))],
            ips(&["198.51.100.0", "2001:db8:1::"])[..]
        );
    }
}
