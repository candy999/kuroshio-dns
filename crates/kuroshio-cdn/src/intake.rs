//! 不信任來源（好友同步、分享檔）的節點怎麼變成候選（3.7.2：以前好友、分享檔各寫一份），
//! 以及一家 CDN 的官方範圍怎麼讀（以前寫了三份）。
//!
//! 規則：在那家的範圍（含掃描分類）內、節點池與候選名單都還沒有的才放；每家、每個位址家族一批最多
//! [`CANDIDATE_BATCH_MAX`]；候選名單滿了不放（不擠掉自己流量收集到的）。候選不會直接使用：
//! 每日節點池工作在本機量過、確認能用才進節點池。
//!
//! 串接上游的節點池不走這裡（`Cdn::import_shared`）：上游是「直系血親」，查核過就進節點池，跟朋友給的不同待遇。
//!
//! 已知差異：好友給的，這台沒啟用的業者不收；分享檔照樣記成候選（匯入時不知道啟用了哪些，只佔幾個名額）。

use crate::cidr::CidrSet;
use crate::pools::{unmap, RangeReader};
use crate::providers::Provider;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// 一批最多收幾個（每家 CDN、每個位址家族）
pub const CANDIDATE_BATCH_MAX: usize = 500;

/// 一家 CDN 的官方範圍（加上內建的）與 IPv4 掃描分類
pub struct RangeSets {
    pub range4: Arc<CidrSet>,
    pub range6: Arc<CidrSet>,
    pub tw: Arc<CidrSet>,
    pub global: Arc<CidrSet>,
    pub dead: Arc<CidrSet>,
}

pub fn read_range_sets(read: RangeReader, prov: &Provider) -> RangeSets {
    let name = prov.name;
    let set = |rel: String, extra: &[&str]| {
        let mut s = CidrSet::new();
        if let Some(t) = read(&rel) {
            s.add_text(&t);
        }
        s.add_many(extra.iter().copied());
        Arc::new(s.done())
    };
    RangeSets {
        range4: set(format!("ranges/{name}-ipv4.txt"), prov.extra_v4),
        range6: set(format!("ranges/{name}-ipv6.txt"), prov.extra_v6),
        tw: set(format!("scan/{name}-ipv4-TW.txt"), &[]),
        global: set(format!("scan/{name}-ipv4-Global.txt"), &[]),
        dead: set(format!("scan/{name}-ipv4-Dead.txt"), &[]),
    }
}

impl RangeSets {
    /// 在不在這家的範圍裡（跟節點池的 `Pools::in_ranges` 同一個判斷）
    pub fn contains(&self, ip: IpAddr) -> bool {
        match unmap(ip) {
            ip @ IpAddr::V4(_) => [&self.range4, &self.tw, &self.global, &self.dead].iter().any(|s| s.contains(ip)),
            ip => self.range6.contains(ip),
        }
    }
}

/// 候選名單放在哪：執行中（節點池與網域資料庫）、離線（狀態檔）
pub trait CandidateStore {
    fn in_ranges(&mut self, provider: &str, ip: IpAddr) -> bool;
    /// 節點池或候選名單已經有
    fn known(&self, provider: &str, ip: IpAddr) -> bool;
    /// 放進候選名單；滿了回 false
    fn add(&mut self, provider: &str, ip: IpAddr) -> bool;
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    pub added: usize,
    pub known: usize,
    pub out_of_range: usize,
    /// 超過這一批的上限，或候選名單滿了
    pub over: usize,
}

pub fn admit_candidates<'a>(
    store: &mut dyn CandidateStore,
    nodes: impl IntoIterator<Item = (&'a str, IpAddr)>,
    per_batch: usize,
) -> Admitted {
    let cap = per_batch.min(CANDIDATE_BATCH_MAX);
    let mut taken: HashMap<(&str, bool), usize> = HashMap::new();
    let mut r = Admitted::default();
    for (p, ip) in nodes {
        let ip = unmap(ip);
        if !store.in_ranges(p, ip) {
            r.out_of_range += 1;
        } else if store.known(p, ip) {
            r.known += 1;
        } else {
            let n = taken.entry((p, ip.is_ipv6())).or_default();
            if *n < cap && store.add(p, ip) {
                *n += 1;
                r.added += 1;
            } else {
                r.over += 1;
            }
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Vec<IpAddr>, usize);
    impl CandidateStore for Fake {
        fn in_ranges(&mut self, p: &str, ip: IpAddr) -> bool {
            p == "cloudflare" && !ip.to_string().starts_with("203.")
        }
        fn known(&self, _: &str, ip: IpAddr) -> bool {
            self.0.contains(&ip)
        }
        fn add(&mut self, _: &str, ip: IpAddr) -> bool {
            let ok = self.0.len() < self.1;
            if ok {
                self.0.push(ip);
            }
            ok
        }
    }

    #[test]
    fn counts_every_outcome() {
        let nodes: Vec<(&str, IpAddr)> = [
            ("cloudflare", "192.0.2.1"),
            ("cloudflare", "::ffff:192.0.2.1"), // 同一個
            ("cloudflare", "192.0.2.2"),
            ("cloudflare", "192.0.2.3"),   // 超過這一批的上限
            ("cloudflare", "2001:db8::1"), // IPv6 另外算
            ("cloudflare", "203.0.113.1"),
            ("other", "192.0.2.4"),
        ]
        .map(|(p, i)| (p, i.parse().unwrap()))
        .to_vec();
        let mut s = Fake(vec![], 100);
        let r = admit_candidates(&mut s, nodes.clone(), 2);
        let want = Admitted {
            added: 3,
            known: 1,
            out_of_range: 2,
            over: 1,
        };
        assert_eq!(r, want);
        // 名單滿了：不放
        let mut s = Fake(vec![], 1);
        let r = admit_candidates(&mut s, nodes, 2);
        assert_eq!((r.added, r.over), (1, 3));
    }

    #[test]
    fn range_sets_agree_with_pools() {
        let text = |rel: &str| {
            let t = match rel {
                "ranges/cloudflare-ipv4.txt" => "198.51.100.0/25\n",
                "ranges/cloudflare-ipv6.txt" => "2001:db8:1::/48\n",
                "scan/cloudflare-ipv4-TW.txt" => "192.0.2.0/26\n",
                "scan/cloudflare-ipv4-Global.txt" => "192.0.2.64/26\n",
                "scan/cloudflare-ipv4-Dead.txt" => "192.0.2.128/26\n",
                _ => return None,
            };
            Some(t.to_string())
        };
        let cfg = Arc::new(crate::config::CdnConfig::from_value(
            &serde_json::json!({ "providers": { "cloudflare": {} } }),
        ));
        let mut v6 = Default::default();
        let pools = crate::pools::Pools::load(cfg, &text, None, &mut v6);
        let sets = read_range_sets(&text, crate::providers::get("cloudflare").unwrap());
        for (ip, want) in [
            ("198.51.100.1", true),
            ("198.51.100.200", false),
            ("192.0.2.1", true),
            ("192.0.2.65", true),
            ("192.0.2.129", true),
            ("192.0.2.193", false),
            ("::ffff:192.0.2.1", true),
            ("2001:db8:1::1", true),
            ("2001:db8:2::1", false),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(sets.contains(ip), want, "{ip}");
            assert_eq!(pools.in_ranges("cloudflare", ip), want, "{ip}");
        }
    }
}
