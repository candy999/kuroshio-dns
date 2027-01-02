//! 節點池裡「這個位址現在能不能用」的紀錄（3.7.2）：一家 CDN 一張表，一個位址一筆。
//!
//! 以前分成三張（壞節點、被驗證標壞的次數、當初連不上的網站），健檢、品質檢查、驗證各寫各的，互相蓋掉：
//! 品質檢查只看連不連得上，就把健檢判定「不是台灣機房」的節點放回來。
//!
//! 現在誰標的分開記（[`why`]），各自只解除自己標的；健檢通過是最完整的確認，全部解除（還在暫停時間裡的除外）。
//! 只在記憶體裡，讀取是一次雜湊查詢。
//!
//! 維持分開的（問的是不同的事）：正在用的節點連不連得上（`watch.rs`，30 秒一輪、包含不在節點池的位址）、
//! 整個 /24 暫停（`bad24`）、節點對某個網站不相容（`zone`）、自己收集的候選（`nodes.rs`，會存檔）。

use crate::pools::{Strike, STRIKE_CAP, STRIKE_FORGET_MS};
use std::collections::HashMap;
use std::net::IpAddr;

/// 誰說它現在不能用（位元，可以同時有）
pub mod why {
    /// 定時健檢：不是台灣機房，或連不上
    pub const HEALTH: u8 = 1;
    /// 品質檢查：全部掉包。只看連不連得上，是最弱的證據
    pub const QUALITY: u8 = 2;
    /// 驗證網站時：機房變了、幾個網站都連不上
    pub const VERIFY: u8 = 4;
}

#[derive(Debug, Clone)]
pub struct Mark {
    /// 0 = 現在可以用，只留著次數
    why: u8,
    /// 最近一次標的時間
    at: u64,
    /// `/api/cdn/pools` 的 `bad`
    reason: String,
    /// 被驗證標壞的次數（3.5.1 K2，暫停時間逐次加倍）；`n` 是 0 = 沒有過
    strike: Strike,
    /// 當初連不上的網站（3.7.1）：節點恢復時拿它們確認
    sites: Vec<Box<str>>,
}

impl Mark {
    fn held(&self, now: u64) -> bool {
        self.strike.n > 0 && self.strike.held(now)
    }
    fn forgotten(&self, now: u64) -> bool {
        self.strike.n == 0 || now.saturating_sub(self.strike.at) > STRIKE_FORGET_MS
    }
}

#[derive(Debug, Clone, Default)]
pub struct Marks(HashMap<IpAddr, Mark>);

impl Marks {
    fn get(&self, ip: IpAddr) -> Option<&Mark> {
        self.0.get(&ip).filter(|m| m.why != 0)
    }

    pub fn is_bad(&self, ip: IpAddr) -> bool {
        self.get(ip).is_some()
    }

    pub fn reason(&self, ip: IpAddr) -> Option<&str> {
        self.get(ip).map(|m| &*m.reason)
    }

    /// 現在不能用的有幾個
    pub fn count(&self) -> usize {
        self.0.values().filter(|m| m.why != 0).count()
    }

    /// 被驗證標壞的次數與時間（沒有過是 0 次）
    pub fn strike(&self, ip: IpAddr) -> Strike {
        self.0.get(&ip).map_or(Strike { n: 0, at: 0 }, |m| m.strike)
    }

    /// 還在暫停時間裡嗎：健檢通過也不恢復（健檢連的是業者自己的網站，證明不了對那個網站可以用）
    pub fn left_ms(&self, ip: IpAddr, now: u64) -> u64 {
        self.0.get(&ip).filter(|m| m.strike.n > 0).map_or(0, |m| m.strike.left_ms(now))
    }

    /// 不是只有品質檢查標的（那種由品質檢查自己解除）
    pub fn beyond_quality(&self, ip: IpAddr) -> bool {
        self.get(ip).is_some_and(|m| m.why & !why::QUALITY != 0)
    }

    pub fn sites(&self, ip: IpAddr) -> &[Box<str>] {
        self.get(ip).map_or(&[], |m| &m.sites)
    }

    /// 被驗證標壞的位址
    pub fn verify_marked(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.0.iter().filter(|(_, m)| m.why & why::VERIFY != 0).map(|(ip, _)| *ip)
    }

    /// 健檢、品質檢查沒過。回傳是不是原本可以用。已經有更完整的原因就不換
    pub fn set(&mut self, ip: IpAddr, bit: u8, reason: &str, now: u64) -> bool {
        let m = self.0.entry(ip).or_insert_with(|| Mark {
            why: 0,
            at: now,
            reason: String::new(),
            strike: Strike { n: 0, at: 0 },
            sites: Vec::new(),
        });
        let was_ok = m.why == 0;
        if m.why & !why::QUALITY == 0 && m.why & bit == 0 {
            m.reason = reason.to_string();
            m.at = now;
        }
        m.why |= bit;
        was_ok
    }

    /// 驗證時發現不能用：次數加 1（隔太久就從 1 算），暫停時間加倍
    pub fn fail(&mut self, ip: IpAddr, reason: &str, now: u64) -> Strike {
        self.set(ip, why::VERIFY, reason, now);
        let Some(m) = self.0.get_mut(&ip) else {
            return Strike { n: 1, at: now };
        };
        let n = if m.forgotten(now) { 0 } else { m.strike.n };
        m.strike = Strike {
            n: n.saturating_add(1),
            at: now,
        };
        m.at = now;
        m.reason = reason.to_string();
        m.sites.clear();
        m.strike
    }

    pub fn set_sites(&mut self, ip: IpAddr, sites: Vec<Box<str>>) {
        if let Some(m) = self.0.get_mut(&ip) {
            m.sites = sites;
        }
    }

    /// 解除其中幾種。回傳是不是因此又可以用了
    pub fn clear(&mut self, ip: IpAddr, bits: u8) -> bool {
        let Some(m) = self.0.get_mut(&ip).filter(|m| m.why != 0) else {
            return false;
        };
        m.why &= !bits;
        let ok = m.why == 0;
        if ok {
            m.reason = String::new();
            m.sites = Vec::new();
            if m.strike.n == 0 {
                self.0.remove(&ip);
            }
        }
        ok
    }

    /// 健檢通過：全部解除；還在暫停時間裡的不動
    pub fn health_ok(&mut self, ip: IpAddr, now: u64) -> bool {
        self.left_ms(ip, now) == 0 && self.clear(ip, u8::MAX)
    }

    /// 另外確認過可以用了：提早結束暫停。次數留著，一天內再壞照樣加倍
    /// `bits` 是這次確認得了的原因；別人標的不動（3.8.0）。回傳是不是又可以用了
    pub fn release(&mut self, ip: IpAddr, bits: u8, now: u64) -> bool {
        if let Some(m) = self.0.get_mut(&ip).filter(|m| m.strike.n > 0) {
            m.strike.at = m.strike.at.min(now.saturating_sub(m.strike.hold_ms()));
        }
        self.clear(ip, bits);
        !self.is_bad(ip)
    }

    /// 換上新的節點池：剛量過，全部重新算；還在暫停時間裡而且還在節點池的留著（3.7.2）
    pub fn new_pool(&mut self, in_pool: impl Fn(IpAddr) -> bool, now: u64) {
        for (ip, m) in &mut self.0 {
            if !(m.held(now) && in_pool(*ip)) {
                m.why = 0;
                m.reason = String::new();
                m.sites = Vec::new();
            }
        }
        self.prune(in_pool, now);
    }

    /// 忘掉過期的，並維持上限 [`STRIKE_CAP`]。不在節點池的位址沒有健檢會來解除它，一天沒再發生就忘掉；
    /// 以前只增不減，串接上游給的節點一直被擋在外面
    pub fn prune(&mut self, in_pool: impl Fn(IpAddr) -> bool, now: u64) {
        self.0.retain(|ip, m| {
            if m.why == 0 {
                !m.forgotten(now)
            } else {
                m.held(now) || now.saturating_sub(m.at) <= STRIKE_FORGET_MS || in_pool(*ip)
            }
        });
        let over = self.0.len().saturating_sub(STRIKE_CAP);
        if over > 0 {
            // 先丟不在節點池的、只留著次數的，各自從最舊的開始；節點池裡正在壞的不丟
            let mut v: Vec<(bool, u64, IpAddr)> = self
                .0
                .iter()
                .filter_map(|(ip, m)| {
                    let inside = in_pool(*ip);
                    (!inside || m.why == 0).then_some((inside, m.at, *ip))
                })
                .collect();
            v.sort_unstable();
            for (_, _, ip) in v.into_iter().take(over) {
                self.0.remove(&ip);
            }
        }
    }

    pub fn clear_all(&mut self) {
        self.0.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// 測試用：把被標壞的時間往前撥
    #[cfg(test)]
    pub(crate) fn set_strike_at(&mut self, ip: IpAddr, at: u64) {
        self.0.get_mut(&ip).unwrap().strike.at = at;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000_000;
    const MIN: u64 = 60_000;

    fn ip(n: u32) -> IpAddr {
        std::net::Ipv4Addr::from(0xC000_0200 + n).into()
    }

    #[test]
    fn each_source_clears_only_its_own() {
        let mut m = Marks::default();
        // 品質檢查先標、健檢再標（不是台灣機房）：品質檢查通過不能把它放回來
        assert!(m.set(ip(1), why::QUALITY, "連不上", T));
        assert!(!m.set(ip(1), why::HEALTH, "POP=HKG", T));
        assert_eq!(m.reason(ip(1)), Some("POP=HKG"), "換成比較完整的原因");
        assert!(!m.clear(ip(1), why::QUALITY));
        assert!(m.is_bad(ip(1)));
        assert!(m.health_ok(ip(1), T) && !m.is_bad(ip(1)));
        // 反過來：健檢的原因不被品質檢查蓋掉
        m.set(ip(1), why::HEALTH, "TIMEOUT", T);
        m.set(ip(1), why::QUALITY, "連不上", T);
        assert_eq!(m.reason(ip(1)), Some("TIMEOUT"));
        // 只有品質檢查標的：健檢通過也解除
        m.set(ip(2), why::QUALITY, "連不上", T);
        assert!(!m.beyond_quality(ip(2)) && m.health_ok(ip(2), T));
    }

    #[test]
    fn strikes_double_and_survive_recovery() {
        let mut m = Marks::default();
        assert_eq!(m.fail(ip(1), "x", T).n, 1);
        m.set_sites(ip(1), vec!["a.example.com".into()]);
        assert!(!m.health_ok(ip(1), T + 10 * MIN), "暫停中");
        assert!(m.health_ok(ip(1), T + 31 * MIN));
        assert!(!m.is_bad(ip(1)) && m.sites(ip(1)).is_empty());
        assert_eq!((m.count(), m.len()), (0, 1), "次數留著，但不算壞的");
        let s = m.fail(ip(1), "x", T + 40 * MIN);
        assert_eq!((s.n, s.hold_ms()), (2, 60 * MIN));
        // 提早結束暫停
        assert!(m.release(ip(1), u8::MAX, T + 41 * MIN));
        assert!(!m.is_bad(ip(1)) && m.left_ms(ip(1), T + 41 * MIN) == 0);
        assert_eq!(m.strike(ip(1)).n, 2);
        // 一天沒再發生：從 1 算
        assert_eq!(m.fail(ip(1), "x", T + STRIKE_FORGET_MS + 60 * MIN).n, 1);
    }

    #[test]
    fn marks_outside_the_pool_expire_and_are_capped() {
        let mut m = Marks::default();
        let inside = |x: IpAddr| x == ip(1);
        for i in [1, 2] {
            m.set(ip(i), why::HEALTH, "x", T);
        }
        m.prune(inside, T + STRIKE_FORGET_MS + 1);
        assert!(m.is_bad(ip(1)), "節點池裡的由健檢解除");
        assert!(!m.is_bad(ip(2)), "不在節點池的一天後忘掉");
        for i in 0..400 {
            m.fail(ip(1000 + i), "x", T + u64::from(i));
        }
        m.prune(inside, T + 400);
        assert_eq!(m.len(), STRIKE_CAP);
        assert!(m.is_bad(ip(1)) && m.is_bad(ip(1399)) && !m.is_bad(ip(1000)), "丟最舊的");
    }

    #[test]
    fn new_pool_keeps_only_held_nodes_in_it() {
        let mut m = Marks::default();
        m.fail(ip(1), "x", T);
        m.fail(ip(2), "x", T);
        m.set(ip(3), why::HEALTH, "x", T);
        m.new_pool(|x| x != ip(2), T + MIN);
        assert!(m.is_bad(ip(1)) && !m.is_bad(ip(2)) && !m.is_bad(ip(3)));
        assert_eq!(m.strike(ip(2)).n, 1, "次數留著");
        m.new_pool(|_| true, T + 31 * MIN);
        assert!(!m.is_bad(ip(1)));
    }
}
