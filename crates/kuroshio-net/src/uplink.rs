//! 自家對外線路通不通（3.7.2）：全程式只有這裡回答，IPv4、IPv6 分開。
//!
//! 以前健檢、故障偵測、上游暫停、測速、連上游各看各的：線路斷的時候有的算在節點頭上、有的算在上游頭上，
//! 線路恢復了還要各自等很久。
//!
//! - **誰更新**：只有對公網位址（[`wan_addr`]）實際連線的結果。區網、本機位址連得上不代表對外是通的，不算。
//!   上游「答成功」每筆查詢都會走到，那裡什麼都不加。
//! - **懷疑**（[`Uplink::suspect`]）：這台機器回報「沒有路由」，留 20 秒，連線成功就清掉。
//! - **確認**（[`Uplink::confirm`]）：背景工作要判定「節點壞了」之前才問，同時只問一次；確認不通的結果留 15 秒。
//!   不另外定時探測。
//! - **WAN 變動**（[`Uplink::reset`]）：全部忘掉重來。
//!
//! 狀態是行程層級的（線路是這台機器的事），重新載入不用交接。

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// 本機回報沒有路由之後，懷疑多久（0.1 秒為單位）
const SUSPECT_DS: u32 = 200;
/// 確認不通的結果留多久：線路斷的時候，健檢每一家、每個家族不用各問一次公共 DNS
const NEG_TTL: Duration = Duration::from_secs(15);
/// 「這台沒有 IPv6」多久之後回到不知道，讓下一輪健檢再試
const V6_NO_DS: u32 = 30 * 60 * 10;

/// 單調時間（0.1 秒為單位，從 1 開始；0 留給「沒有」）。32 位元 MIPS 沒有 64 位元原子操作
fn mono_ds(t: Instant) -> u32 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    let base = *BASE.get_or_init(Instant::now);
    (t.saturating_duration_since(base).as_millis() / 100).min(u32::MAX as u128 - 1) as u32 + 1
}

/// 公網位址：連得上（或連不上）說明得了對外線路的狀況
pub fn wan_addr(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_documentation()
                || o[0] == 0
                || o[0] >= 224
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 198 && o[1] & 0xfe == 18)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0))
        }
        // 全域單播 2000::/3，去掉文件用的
        IpAddr::V6(a) => {
            let s = a.segments();
            s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

#[derive(Default)]
struct Fam {
    /// 懷疑到什麼時候（0 = 沒有）
    suspect_until: AtomicU32,
    /// 最近一次對公網位址連線成功（0 = 沒有）
    ok_at: AtomicU32,
    /// 最近一次主動確認（0 = 沒有）與結果
    checked_at: AtomicU32,
    checked_ok: AtomicBool,
    /// 同時只確認一次
    flight: tokio::sync::Mutex<()>,
}

pub struct Uplink {
    fam: [Fam; 2],
    /// 這台有沒有 IPv6：0 不知道、1 有、2 沒有
    v6: AtomicU8,
    v6_at: AtomicU32,
    epoch: AtomicU32,
    neg_ds: u32,
}

/// 正式環境用的那一份
pub fn global() -> &'static Arc<Uplink> {
    static G: OnceLock<Arc<Uplink>> = OnceLock::new();
    G.get_or_init(|| Arc::new(Uplink::new(NEG_TTL)))
}

impl Default for Uplink {
    fn default() -> Uplink {
        Uplink::new(NEG_TTL)
    }
}

impl Uplink {
    /// `neg_ttl`：確認不通的結果留多久
    pub fn new(neg_ttl: Duration) -> Uplink {
        Uplink {
            fam: Default::default(),
            v6: AtomicU8::new(0),
            v6_at: AtomicU32::new(0),
            epoch: AtomicU32::new(0),
            neg_ds: (neg_ttl.as_millis() / 100) as u32,
        }
    }

    fn of(&self, v6: bool) -> &Fam {
        &self.fam[v6 as usize]
    }

    /// 連線成功（TCP 連上就算）
    pub fn note_ok(&self, ip: IpAddr) {
        if wan_addr(ip) {
            self.ok(ip.to_canonical().is_ipv6());
        }
    }

    fn ok(&self, v6: bool) {
        let now = mono_ds(Instant::now());
        let f = self.of(v6);
        if f.ok_at.load(Relaxed) != now {
            f.ok_at.store(now, Relaxed);
        }
        if f.suspect_until.load(Relaxed) != 0 {
            f.suspect_until.store(0, Relaxed);
        }
        if v6 {
            self.v6.store(1, Relaxed);
        }
    }

    /// 這台機器回報沒有路由（[`crate::path::is_no_route`]）：線路可能斷了
    pub fn note_no_route(&self, ip: IpAddr) {
        if wan_addr(ip) {
            let v6 = ip.to_canonical().is_ipv6();
            self.of(v6)
                .suspect_until
                .store(mono_ds(Instant::now()).saturating_add(SUSPECT_DS), Relaxed);
        }
    }

    /// 測速連 IPv6 時沒有路由：這台沒有 IPv6
    pub fn note_no_v6(&self) {
        self.v6_at.store(mono_ds(Instant::now()), Relaxed);
        self.v6.store(2, Relaxed);
    }

    /// 這台有沒有 IPv6（還不知道是 `None`）
    pub fn has_v6(&self) -> Option<bool> {
        match self.v6.load(Relaxed) {
            1 => Some(true),
            2 if mono_ds(Instant::now()).saturating_sub(self.v6_at.load(Relaxed)) < V6_NO_DS => Some(false),
            _ => None,
        }
    }

    /// 線路可能斷了嗎。平常只有一次原子讀取
    pub fn suspect(&self, v6: bool) -> bool {
        let t = self.of(v6).suspect_until.load(Relaxed);
        t != 0 && t > mono_ds(Instant::now())
    }

    /// 狀態頁用：這個家族最近一次連線成功到現在幾秒（還沒有過是 `None`）
    pub fn ok_ago_sec(&self, v6: bool) -> Option<u32> {
        let t = self.of(v6).ok_at.load(Relaxed);
        (t != 0).then(|| mono_ds(Instant::now()).saturating_sub(t) / 10)
    }

    /// `since` 之後有沒有連線成功過（同一個 0.1 秒內的不算：分不出先後）
    pub fn ok_since(&self, v6: bool, since: Instant) -> bool {
        let t = self.of(v6).ok_at.load(Relaxed);
        t > mono_ds(since)
    }

    /// `since` 之後線路通不通：有連線成功過、或已經確認過就用那個結果；沒有才跑 `probe`（同時只跑一次）
    pub async fn confirm<Fut: std::future::Future<Output = bool>>(&self, v6: bool, since: Instant, probe: impl FnOnce() -> Fut) -> bool {
        if self.ok_since(v6, since) {
            return true;
        }
        let f = self.of(v6);
        let _one = f.flight.lock().await;
        if self.ok_since(v6, since) {
            return true;
        }
        let at = f.checked_at.load(Relaxed);
        if at != 0 {
            let ok = f.checked_ok.load(Relaxed);
            if at > mono_ds(since) || (!ok && mono_ds(Instant::now()).saturating_sub(at) < self.neg_ds) {
                return ok;
            }
        }
        let epoch = self.epoch.load(Relaxed);
        let ok = probe().await;
        // 確認到一半換了線路：結果是舊線路的，不記
        if self.epoch.load(Relaxed) == epoch {
            f.checked_ok.store(ok, Relaxed);
            f.checked_at.store(mono_ds(Instant::now()), Relaxed);
            if ok {
                self.ok(v6);
            }
        }
        ok
    }

    /// WAN 變動：以前的結果都不算
    pub fn reset(&self) {
        self.epoch.fetch_add(1, Relaxed);
        for f in &self.fam {
            f.suspect_until.store(0, Relaxed);
            f.ok_at.store(0, Relaxed);
            f.checked_at.store(0, Relaxed);
        }
        self.v6.store(0, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_count() {
        for s in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "198.18.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!wan_addr(ip(s)), "{s}");
        }
        for s in ["1.1.1.1", "8.8.8.8", "100.128.0.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(wan_addr(ip(s)), "{s}");
        }
        let u = Uplink::default();
        let t = Instant::now();
        u.note_ok(ip("192.168.1.1"));
        u.note_no_route(ip("192.168.1.1"));
        assert!(!u.ok_since(false, t) && !u.suspect(false));
    }

    #[test]
    fn suspect_is_cleared_by_success_and_expires() {
        let u = Uplink::default();
        u.note_no_route(ip("1.1.1.1"));
        assert!(u.suspect(false) && !u.suspect(true), "兩個家族分開");
        u.note_ok(ip("8.8.8.8"));
        assert!(!u.suspect(false));
        // 過期
        u.fam[0].suspect_until.store(1, Relaxed);
        assert!(!u.suspect(false));
    }

    #[test]
    fn v6_presence() {
        let u = Uplink::default();
        assert_eq!(u.has_v6(), None);
        u.note_no_v6();
        assert_eq!(u.has_v6(), Some(false));
        u.note_ok(ip("2606:4700:4700::1111"));
        assert_eq!(u.has_v6(), Some(true), "連得上就是有");
        u.note_no_v6();
        u.reset();
        assert_eq!(u.has_v6(), None, "換了線路：不知道");
        assert!(!u.ok_since(true, Instant::now()));
    }

    #[tokio::test]
    async fn confirm_probes_once() {
        let u = Arc::new(Uplink::default());
        let n = Arc::new(AtomicU32::new(0));
        let t = Instant::now();
        let ask = |ok: bool, since: Instant| {
            let (u, n) = (u.clone(), n.clone());
            async move {
                u.confirm(false, since, || async move {
                    n.fetch_add(1, Relaxed);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    ok
                })
                .await
            }
        };
        // 同時問只跑一次；不通的結果留著，後來開始的那一輪也不再問
        let (a, b) = tokio::join!(ask(false, t), ask(false, t));
        assert!(!a && !b);
        assert_eq!(n.load(Relaxed), 1);
        assert!(!ask(true, Instant::now() + Duration::from_secs(1)).await);
        assert_eq!(n.load(Relaxed), 1);
        // 這一輪開始之後有連線成功：不用問
        tokio::time::sleep(Duration::from_millis(120)).await;
        u.note_ok(ip("1.1.1.1"));
        assert!(ask(false, t).await);
        assert_eq!(n.load(Relaxed), 1);
        // 換了線路：重新確認
        u.reset();
        assert!(ask(true, t).await);
        assert_eq!(n.load(Relaxed), 2);
        // 不留不通的結果：下一輪重新確認
        let z = Uplink::new(Duration::ZERO);
        assert!(!z.confirm(true, Instant::now(), || async { false }).await);
        assert!(z.confirm(true, Instant::now() + Duration::from_secs(1), || async { true }).await);
    }

    #[tokio::test]
    async fn confirm_result_from_old_line_is_dropped() {
        let u = Uplink::default();
        let t = Instant::now();
        assert!(
            !u.confirm(false, t, || async {
                u.reset();
                false
            })
            .await
        );
        assert!(u.confirm(false, t, || async { true }).await, "換線路前的「不通」不留");
    }
}
