//! 換過去的節點壞了，立刻換備用的（3.7.0，`cdn.watch`，規格 06 第 3.19 節）
//!
//! 節點池的健檢 30 分鐘一輪，自己收集的節點採用之後 6 小時才重新量。中間節點壞了，裝置會一直連不上。
//! 這裡只看「現在有人在用、而且是黑潮換過去的」節點：每 [`TICK`] 秒每個節點一次 TCP 連線，壞了馬上不給，
//! 改用同一個網站驗證過的備用節點；都沒有就照原本的答案。恢復之後自己回來。
//!
//! - **上限**：最多看 [`MAX_WATCH`] 個（小機器 [`MAX_WATCH_LITE`] 個）；[`IDLE_SECS`] 秒沒有人用就不看。不管多少人用，一個節點一次只連一條。
//! - **不誤判**：連不上馬上再試一次；這一輪全部連不上時，先確認這條線路是通的（[`Cdn::line_ok`]），線路斷了不算節點的。
//! - **不來回跳**：壞過的至少停 [`HOLD_SECS`] 秒，一天內反覆的加倍，最多 [`HOLD_MAX_SECS`] 秒；恢復要連續兩次連得上。
//!   沒有確認恢復就不給：一直壞著的改成每 [`SLOW_SECS`] 秒看一次（久了每 [`SLOWER_SECS`] 秒），最多看 [`GONE_SECS`] 秒。
//! - **節點池也在暫停的**（多個網站都連不上、健檢沒過）：恢復時拿當初連不上的網站（或業者自己的網站）確認一次，
//!   都正常就提早結束暫停，不用等 30 分鐘到 8 小時。每一輪最多確認 [`CONFIRM_PER_TICK`] 個，沒過就照原本的時間等。
//! - **恢復就用回**：沒有備用節點的網站，原本成功的結果留在 [`Watch`] 裡，節點恢復時放回去，不必重新探測。
//! - **網站在這個節點上壞了**（連得上、但憑證不對或 5xx）：每一輪挑一個網站做一次 HTTPS 檢查，
//!   原本的節點正常才算是這個節點的問題，只換這個網站，不影響別的網站。
//!
//! 狀態只在記憶體裡，重新啟動就清空。

use crate::cdn::{Cdn, Task};
use crate::db::{Ecs, Strategy};
use crate::pools::Paused;
use crate::util::{self, intern, now_ms};
use kuroshio_net::probe::HttpsOpts;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// 多久看一輪（秒）；小機器加倍
pub const TICK: u64 = 30;
/// 換過去的答案最多讓裝置記多久（秒）：換備用時裝置才會很快跟著換
pub const SWITCH_TTL: u32 = 60;
pub const MAX_WATCH: usize = 64;
pub const MAX_WATCH_LITE: usize = 24;
/// 多久沒有人用就不看了
const IDLE_SECS: u64 = 600;
/// 壞過的至少停多久、最多停多久
const HOLD_SECS: u64 = 300;
const HOLD_MAX_SECS: u64 = 3600;
/// 停著的節點：快到可以恢復的時候（秒）才開始看
const PRE_SECS: u64 = 120;
/// 過了可以恢復的時間 [`IDLE_SECS`] 秒還是壞的：改成多久看一次；壞了 [`LONG_SECS`] 秒以上再放慢
const SLOW_SECS: u64 = 300;
const LONG_SECS: u64 = 6 * 3600;
const SLOWER_SECS: u64 = 1800;
/// 最多看多久：跟留得最久的結果（跨 CDN，3 天）一樣長。太早不看，還壞著的又會給裝置（3.7.1；以前是 6 小時）
const GONE_SECS: u64 = 3 * 86_400;
/// 多久沒再壞就從頭算
const FORGET_SECS: u64 = 86_400;
/// 同一個節點多久做一次 HTTPS 檢查；小機器三倍
const DEEP_SECS: u64 = 600;
/// 每一輪最多確認幾個「節點池也在暫停」的節點（每個最多兩個網站）
const CONFIRM_PER_TICK: usize = 2;
/// 網站在這個節點上壞了、又沒有備用的：多久之後再找
const BROKEN_RETRY_MS: u64 = 30 * 60_000;

#[derive(Debug, Clone)]
struct Item {
    /// 最近一次給裝置的時間（秒）
    used: u64,
    /// 用它的網站（HTTPS 檢查用；檢查過就清掉，換下一個來問的網站）
    site: Option<Arc<str>>,
    /// 上次 HTTPS 檢查（秒）
    deep: u64,
    /// 壞了：最早什麼時候可以恢復（秒）；0 = 正常
    down: u64,
    /// 一天內壞過幾次
    times: u8,
    last_down: u64,
    /// 停著的時候連續連得上幾次
    oks: u8,
    /// 上次連它（秒）
    seen: u64,
    /// 為什麼停著（3.8.0，`linewatch.rs`）：0 = 連不上；1 = 變慢；2 = 下載慢到不能用。
    /// 後兩種連得上，恢復時另外要「不慢了」
    why: u8,
}

impl Item {
    /// 停用：至少 [`HOLD_SECS`] 秒，一天內反覆的加倍
    fn stop(&mut self, why: u8, now: u64) {
        self.times = if now.saturating_sub(self.last_down) > FORGET_SECS {
            1
        } else {
            self.times.saturating_add(1)
        };
        self.last_down = now;
        self.down = now + (HOLD_SECS << (self.times - 1).min(8)).min(HOLD_MAX_SECS);
        self.oks = 0;
        self.why = why;
    }
}

/// 節點全部壞了、又沒找到別的網站：原本成功的結果，等節點恢復放回去
#[derive(Debug)]
struct Held {
    ecs: Ecs,
    /// 資料庫裡現在那筆「沒找到」的時間；不一樣就是之後有別的結論，不要蓋掉
    at: u64,
}

/// 正在看的節點
#[derive(Debug, Default)]
pub struct Watch {
    pub on: bool,
    cap: usize,
    items: HashMap<IpAddr, Item>,
    held: HashMap<String, Held>,
    /// 連得上了、節點池還在暫停：等著確認能不能提早恢復
    confirm: Vec<IpAddr>,
    /// 換成備用（或原本的答案）的次數
    pub switched: u32,
}

/// 節點的狀態變了
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    Down,
    Up,
}

impl Watch {
    pub fn new(on: bool, lite: bool) -> Watch {
        Watch {
            on,
            cap: if lite { MAX_WATCH_LITE } else { MAX_WATCH },
            ..Default::default()
        }
    }

    /// 現在停著的節點
    fn down_set(&self) -> HashSet<IpAddr> {
        self.items.iter().filter(|(_, x)| x.down != 0).map(|(k, _)| *k).collect()
    }

    /// 剛把這些節點給了裝置。滿了：換掉沒有人用的，都有人用就不收
    pub fn used(&mut self, site: &str, ips: impl IntoIterator<Item = IpAddr>, now: u64) {
        if !self.on {
            return;
        }
        for ip in ips {
            if let Some(x) = self.items.get_mut(&ip) {
                x.used = now;
                if x.site.is_none() {
                    x.site = Some(Arc::from(site));
                }
                continue;
            }
            // 停著的不佔名額、也不拿來換（3.7.1）：換掉等於沒確認恢復就當成好的。它們另外算，見 `trim_down`
            if self.items.len() >= self.cap && self.items.values().filter(|x| x.down == 0).count() >= self.cap {
                let old = self
                    .items
                    .iter()
                    .filter(|(_, x)| x.down == 0 && now.saturating_sub(x.used) > IDLE_SECS / 2)
                    .min_by_key(|(_, x)| x.used);
                let Some(k) = old.map(|(k, _)| *k) else { return };
                self.items.remove(&k);
            }
            self.items.insert(
                ip,
                Item {
                    used: now,
                    site: Some(Arc::from(site)),
                    deep: now,
                    down: 0,
                    times: 0,
                    last_down: 0,
                    oks: 0,
                    seen: 0,
                    why: 0,
                },
            );
        }
    }

    /// 停著的最多跟名額一樣多：超過就放掉壞最久的
    fn trim_down(&mut self) {
        let mut down: Vec<(u64, IpAddr)> = self
            .items
            .iter()
            .filter(|(_, x)| x.down != 0)
            .map(|(k, x)| (x.last_down, *k))
            .collect();
        if down.len() > self.cap {
            down.sort_unstable();
            for (_, ip) in &down[..down.len() - self.cap] {
                self.items.remove(ip);
            }
        }
    }

    /// 這一輪要看的節點；順便丟掉沒有人用的。停著的不因為沒有人用就丟掉，不然等於沒確認恢復就當成好的
    fn due(&mut self, now: u64) -> Vec<IpAddr> {
        self.items.retain(|_, x| match x.down {
            // 一天內壞過的留著次數（3.8.0）：以前恢復時早就過了 10 分鐘沒人用，馬上被丟掉，再壞又從 5 分鐘算起，不會加倍
            0 => now.saturating_sub(x.used) <= IDLE_SECS || (x.times > 0 && now.saturating_sub(x.last_down) <= FORGET_SECS),
            _ => now.saturating_sub(x.last_down) <= GONE_SECS,
        });
        self.trim_down();
        let items = &self.items;
        self.held
            .retain(|_, h| h.ecs.nodes4().any(|ip| items.get(&ip).is_some_and(|x| x.down != 0)));
        let mut out = Vec::new();
        for (ip, x) in &mut self.items {
            let go = match x.down {
                0 => now.saturating_sub(x.used) <= IDLE_SECS,
                // 因為變慢停著的要先連續 5 分鐘不慢才能恢復：早一點開始看
                d if now
                    + if x.why == 0 {
                        PRE_SECS
                    } else {
                        crate::linewatch::alert::CLEAR_SECS
                    }
                    < d =>
                {
                    false
                }
                d if now > d + IDLE_SECS && x.oks == 0 => {
                    let long = now.saturating_sub(x.last_down) > LONG_SECS;
                    now.saturating_sub(x.seen) >= if long { SLOWER_SECS } else { SLOW_SECS }
                }
                _ => true,
            };
            if go {
                x.seen = now;
                out.push(*ip);
            }
        }
        out
    }

    /// 這個網站在等節點恢復嗎（查詢路徑用；平常是空的）
    pub fn holding(&self, site: &str) -> bool {
        !self.held.is_empty() && self.held.contains_key(site)
    }

    /// 重新找過、沒有別的可用：`ecs` 是原本成功的（給 None = 之前就留著的），`at` 是剛寫進資料庫那筆的時間。
    /// 回傳有沒有留著
    pub(crate) fn hold(&mut self, site: &str, ecs: Option<Ecs>, at: u64) -> bool {
        match (self.held.get_mut(site), ecs) {
            (Some(h), None) => h.at = at,
            (None, None) => return false,
            (old, Some(ecs)) => {
                if old.is_none() && self.held.len() >= self.cap {
                    return false;
                }
                self.held.insert(site.to_string(), Held { ecs, at });
            }
        }
        true
    }

    /// 排進「確認能不能提早恢復」（最多 `cap` 個）
    fn queue_confirm(&mut self, ip: IpAddr) {
        if self.confirm.len() < self.cap && !self.confirm.contains(&ip) {
            self.confirm.push(ip);
        }
    }

    pub(crate) fn recheck(&mut self, ips: Vec<IpAddr>) {
        for ip in ips {
            self.queue_confirm(ip);
        }
    }

    pub(crate) fn unhold(&mut self, site: &str) {
        self.held.remove(site);
    }

    /// 節點恢復了：拿出用它的網站
    fn release(&mut self, ip: IpAddr) -> Vec<(String, Held)> {
        self.held.extract_if(|_, h| h.ecs.nodes4().any(|x| x == ip)).collect()
    }

    /// 一個節點這一輪的結果
    #[cfg(test)]
    fn result(&mut self, ip: IpAddr, ok: bool, now: u64) -> Change {
        self.result_with(ip, ok, true, now)
    }

    /// 同上；`clear`：因為變慢停著的，現在不慢了嗎（`LineWatch::clear`；連不上才停的不看）
    fn result_with(&mut self, ip: IpAddr, ok: bool, clear: bool, now: u64) -> Change {
        let Some(x) = self.items.get_mut(&ip) else { return Change::None };
        match (x.down != 0, ok) {
            (false, true) => Change::None,
            (false, false) => {
                x.stop(0, now);
                self.switched = self.switched.saturating_add(1);
                Change::Down
            }
            (true, false) => {
                x.oks = 0;
                Change::None
            }
            (true, true) => {
                x.oks = x.oks.saturating_add(1);
                if x.oks < 2 || now < x.down || (x.why != 0 && !clear) {
                    return Change::None;
                }
                x.down = 0;
                x.why = 0;
                Change::Up
            }
        }
    }

    /// 連得上但變慢（`why` 1）、下載慢到不能用（2）：跟連不上一樣停著，停多久、加倍、恢復都照同一套（3.8.0）。
    /// 沒有在看的（同網段、還沒給過裝置的節點）也收，不然馬上又會選到同一條路線
    pub(crate) fn hold_slow(&mut self, ip: IpAddr, why: u8, now: u64) -> Change {
        if !self.on {
            return Change::None;
        }
        let new = !self.items.contains_key(&ip);
        let x = self.items.entry(ip).or_insert(Item {
            used: now,
            site: None,
            deep: now,
            down: 0,
            times: 0,
            last_down: 0,
            oks: 0,
            seen: 0,
            why: 0,
        });
        if x.down != 0 {
            return Change::None;
        }
        x.stop(why, now);
        self.switched = self.switched.saturating_add(u32::from(!new));
        Change::Down
    }

    /// 因為變慢停著的不必再等（當成新的平常）：接下來連得上就恢復
    pub(crate) fn release_slow(&mut self, net: u128, now: u64) {
        for (_, x) in self
            .items
            .iter_mut()
            .filter(|(ip, x)| x.why != 0 && crate::pools::net_key(**ip) == Some(net))
        {
            x.down = x.down.min(now).max(1);
        }
    }

    /// 時鐘往回跳：停到「以後」的節點從現在重新算，不會停到時鐘追上才恢復
    pub(crate) fn clock_back(&mut self, now: u64) {
        for x in self.items.values_mut() {
            for t in [&mut x.used, &mut x.deep, &mut x.last_down, &mut x.seen] {
                *t = (*t).min(now);
            }
            if x.down != 0 {
                x.down = x.down.min(now + HOLD_SECS);
            }
        }
    }

    /// 停著的節點（不管為什麼）
    pub(crate) fn stopped(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.items.iter().filter(|(_, x)| x.down != 0).map(|(ip, _)| *ip)
    }

    /// 只是留著次數、沒有人在用的（不看、也不算「正在用」）
    fn idle(x: &Item, now: u64) -> bool {
        x.down == 0 && now.saturating_sub(x.used) > IDLE_SECS
    }

    /// 正在用、沒有停著的：節點、最近一次給裝置的時間、用它的網站（3.8.0，`linewatch.rs`）
    pub(crate) fn in_use(&self, now: u64) -> impl Iterator<Item = (IpAddr, u64, Option<&Arc<str>>)> {
        self.items
            .iter()
            .filter(move |(_, x)| x.down == 0 && !Self::idle(x, now))
            .map(|(ip, x)| (*ip, x.used, x.site.as_ref()))
    }

    /// 因為變慢停著的節點，與可以恢復的時間（秒）
    pub(crate) fn slow_held(&self) -> impl Iterator<Item = (IpAddr, u64)> + '_ {
        self.items
            .iter()
            .filter(|(_, x)| x.down != 0 && x.why != 0)
            .map(|(ip, x)| (*ip, x.down))
    }

    /// 這一輪做 HTTPS 檢查的（最久沒檢查的一個）
    fn deep(&mut self, now: u64, gap: u64) -> Option<(IpAddr, Arc<str>)> {
        let (ip, x) = self
            .items
            .iter_mut()
            .filter(|(_, x)| {
                x.down == 0 && x.site.is_some() && now.saturating_sub(x.deep) >= gap && now.saturating_sub(x.used) <= IDLE_SECS
            })
            .min_by_key(|(_, x)| x.deep)?;
        x.deep = now;
        Some((*ip, x.site.take()?))
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.held.clear();
        self.confirm.clear();
    }

    /// 狀態：開了沒、看幾個、停著幾個、換過幾次
    pub fn status(&self) -> serde_json::Value {
        let now = now_ms() / 1000;
        let n = self.items.values().filter(|x| !Self::idle(x, now)).count();
        serde_json::json!({ "enabled": self.on, "nodes": n, "down": self.down_set().len(), "switched": self.switched })
    }

    /// 停著的節點（管理介面用）
    pub fn down_list(&self) -> serde_json::Value {
        self.items
            .iter()
            .filter(|(_, x)| x.down != 0)
            .map(|(ip, x)| serde_json::json!({ "ip": ip, "since": x.last_down * 1000, "times": x.times }))
            .collect::<Vec<_>>()
            .into()
    }
}

/// HTTPS 檢查的選項：只看憑證與狀態碼
pub(crate) fn deep_opts() -> HttpsOpts {
    HttpsOpts {
        timeout: Duration::from_millis(4000),
        ..Default::default()
    }
}

/// 節點恢復時的日誌。同一個節點可能另外被節點池暫停（多個網站都連不上、健檢沒過），那時不會馬上回到答案：
/// 寫清楚，免得以為已經用回來了
fn up_text(ip: IpAddr, paused: Option<&Paused>) -> String {
    if paused.is_some_and(|p| p.can_check) {
        return format!("節點 {ip} 連得上了；節點池還在暫停它，先確認能不能提早恢復");
    }
    match paused.map(|p| p.left_ms.div_ceil(60_000)) {
        None => format!("節點 {ip} 恢復，可以再用"),
        Some(0) => format!("節點 {ip} 連得上了；節點池還在暫停它，下次健檢通過就會再用"),
        Some(m) => format!("節點 {ip} 連得上了；節點池還在暫停它，至少再 {m} 分鐘，之後健檢通過就會再用"),
    }
}

impl Cdn {
    /// `since`（這一輪開始）之後線路是通的嗎（IPv4、IPv6 分開看）：有別的連線成功過就算；
    /// 沒有才連公共 DNS，連得上任何一個就算。判斷與「不通」留多久都在 [`kuroshio_net::uplink`]
    pub(crate) async fn line_ok(&self, v6: bool, since: std::time::Instant) -> bool {
        self.net.uplink().confirm(v6, since, || self.probe_line(v6)).await
    }

    /// 查詢路徑看的「連不上的節點」跟 `watch` 對齊（只有這裡寫）
    pub(crate) fn sync_down(&self, st: &mut crate::cdn::State) {
        st.pools.down = st.watch.down_set();
        self.any_down.store(!st.pools.down.is_empty(), Relaxed);
    }

    async fn probe_line(&self, v6: bool) -> bool {
        let list = if v6 {
            ["2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::fe"]
        } else {
            ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        };
        for ip in list {
            let ip = ip.parse().unwrap();
            if self.net.tcp_ping(ip, Duration::from_millis(1500), 1).await.ok {
                return true;
            }
        }
        false
    }

    /// 看一輪（主程式每 [`TICK`] 秒呼叫一次）
    pub async fn watch_tick(self: &Arc<Self>) {
        let now = now_ms() / 1000;
        if cfg!(test) || !self.cfg.linewatch.enabled {
            return self.watch_tick_at(now).await;
        }
        // 3.8.0：完整檢查慢的時候要十幾秒，不能拖到下一輪；上一輪的還沒做完就不再開
        self.watch_core(now).await;
        if let Some(one) = self.lw_flight() {
            let me = self.clone();
            tokio::spawn(async move {
                me.lw_work(now).await;
                drop(one);
            });
        }
    }

    /// 同上，時間由外面給（測試用；這裡等完整檢查做完才回來）
    pub(crate) async fn watch_tick_at(self: &Arc<Self>, now: u64) {
        let any = self.watch_core(now).await;
        if self.cfg.linewatch.enabled {
            self.lw_work(now).await;
        } else if any {
            self.watch_deep(now).await;
        }
    }

    /// 連一次正在用的節點、套用結果。回傳有沒有節點要看
    async fn watch_core(self: &Arc<Self>, now: u64) -> bool {
        let list = self.with_state(|st| {
            let l = st.watch.due(now);
            self.sync_down(st);
            l
        });
        if list.is_empty() {
            self.lw_step(now, false);
            self.watch_confirm(now_ms()).await;
            return false;
        }
        let since = std::time::Instant::now();
        let net = self.net.clone();
        let out = crate::health::map_paced(list, 8, crate::health::HEALTH_NODES_PER_SEC, move |ip: IpAddr| {
            let net = net.clone();
            async move {
                let mut l = net.tcp_ping(ip, Duration::from_millis(1500), 1).await;
                let retried = !l.ok;
                if retried {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    l = net.tcp_ping(ip, Duration::from_millis(2000), 2).await;
                }
                (ip, l.ok, if l.ok { l.ms } else { f64::INFINITY }, retried)
            }
        })
        .await;
        let mut out: Vec<(IpAddr, bool, f64, bool)> = out.into_iter().flatten().collect();
        let mut line_down = false;
        for v6 in [false, true] {
            // 全部連不上才確認線路；已經停著的節點再連不上也不會變，只有它們的話不用問
            let fam = || out.iter().filter(|x| x.0.is_ipv6() == v6);
            let ask = fam().all(|x| !x.1) && {
                let st = self.state();
                fam().any(|x| !st.pools.down.contains(&x.0))
            };
            if ask && !self.line_ok(v6, since).await {
                out.retain(|x| x.0.is_ipv6() != v6); // 線路斷了：不是節點的問題
                line_down |= !v6;
            }
        }
        let changes: Vec<(IpAddr, Change, Option<Paused>)> = self.with_state(|st| {
            let mut c: Vec<(IpAddr, Change, Option<Paused>)> = Vec::with_capacity(out.len());
            self.lw_samples(st, &out, now);
            for (ip, ok, ..) in &out {
                let clear = st.lw.clear(*ip, now);
                let ch = st.watch.result_with(*ip, *ok, clear, now);
                let paused = if ch == Change::Up { st.pools.paused(*ip, now_ms()) } else { None };
                if paused.as_ref().is_some_and(|p| p.can_check) {
                    st.watch.queue_confirm(*ip);
                }
                c.push((*ip, ch, paused));
            }
            self.sync_down(st);
            for (ip, ..) in c.iter().filter(|x| x.1 == Change::Up) {
                for (site, h) in st.watch.release(*ip) {
                    let cur = st.db.get(&site).and_then(|e| e.ecs.as_deref());
                    let same = cur.is_some_and(|x| !x.is("ok") && x.at == Some(h.at));
                    if same && h.ecs.until.unwrap_or(0) > now_ms() {
                        st.db.set_ecs(&site, h.ecs);
                    }
                }
            }
            c
        });
        for (ip, c, paused) in changes {
            match c {
                Change::Down => warn!("節點 {ip} 連不上，正在用它的網站改用備用節點"),
                Change::Up => info!("{}", up_text(ip, paused.as_ref())),
                Change::None => {}
            }
        }
        self.lw_step(now, line_down);
        self.watch_confirm(now_ms()).await;
        true
    }

    /// 節點連得上了、節點池還在暫停：確認能不能提早恢復
    async fn watch_confirm(self: &Arc<Self>, now: u64) {
        for _ in 0..CONFIRM_PER_TICK {
            // 忙的時候、線路剛斷的時候不做，下一輪再說
            let line = self.net.uplink();
            if self.state().watch.confirm.is_empty() || self.locally_strained() || line.suspect(false) || line.suspect(true) {
                return;
            }
            let next = self.with_state(|st| {
                let ip = st.watch.confirm.remove(0);
                // 這段時間又壞了、已經恢復了的不用確認
                let p = st.pools.paused(ip, now).filter(|p| p.can_check && !st.pools.is_down(ip))?;
                Some((ip, p))
            });
            let Some((ip, p)) = next else { continue };
            let ok = if p.left_ms == 0 {
                self.node_healthy(p.provider, ip, &p.pop).await
            } else {
                let mut ok = true;
                for site in &p.sites {
                    let r = self.net.https_probe(ip, site, "/", deep_opts()).await;
                    ok = ok && r.ok && (r.status < 500 || crate::providers::is_challenge(p.provider, r.status));
                    if !ok {
                        break;
                    }
                }
                ok
            };
            if ok {
                // 只用網站確認過的：健檢標的（機房變了）留著，下一輪再用健檢的方式確認（3.8.0）
                let all = p.left_ms == 0;
                let free = self.with_state(|st| {
                    let free = st.pools.unpause(p.provider, ip, now, all);
                    if !free {
                        st.watch.queue_confirm(ip);
                    }
                    free
                });
                if free {
                    info!("節點 {ip} 確認正常，提早結束暫停，可以再用");
                }
            } else {
                info!("節點 {ip} 確認還有問題，照原本的時間繼續暫停");
            }
        }
    }

    /// 挑一個網站做 HTTPS 檢查：節點連得上，但這個網站在上面壞了
    pub(crate) async fn watch_deep(self: &Arc<Self>, now: u64) {
        // 忙的時候不做
        if self.locally_strained() {
            return;
        }
        let gap = if self.cfg.lite { DEEP_SECS * 3 } else { DEEP_SECS };
        let Some((ip, site)) = self.with_state(|st| st.watch.deep(now, gap)) else {
            return;
        };
        // 追蹤中的網站（3.8.0）：這個時段的完整檢查就是同一件事，不另外做一次。
        // 今天的流量用完之後那邊只確認連線，看不出網站在節點上壞了：這一個照原本的做
        if self.lw_checks(&site, ip) && self.lw_save() != crate::linewatch::alert::Save::Limit {
            return self.lw_check(&site, now, true).await;
        }
        // 節點自己的拒絕頁也算壞了（3.7.1）：以前只看 5xx，網站在這個節點上整個打不開也抓不到
        let prov = self.state().db.get(&site).and_then(|e| e.provider().map(crate::util::intern));
        let prov = prov.as_deref().unwrap_or("");
        let good = |r: &kuroshio_net::probe::ProbeResult| {
            r.ok && (r.status < 500 || crate::providers::is_challenge(prov, r.status)) && !crate::verifier::edge_refused(r)
        };
        let r = self.net.https_probe(ip, &site, "/", deep_opts()).await;
        // 連不上、逾時，而且這條路線正在變慢：是路線的問題，由 `linewatch` 的狀態機處理
        if good(&r) || (!r.ok && !r.tls_error && self.lw_handles(ip)) {
            return;
        }
        // 原本的節點也不正常：是網站自己的問題，換了也沒有用
        let orig = self
            .state()
            .db
            .get(&site)
            .and_then(|e| if ip.is_ipv6() { e.ips6.first() } else { e.ips4.first() }.copied());
        let Some(orig) = orig.filter(|o| *o != ip) else { return };
        if !good(&self.net.https_probe(orig, &site, "/", deep_opts()).await) {
            return;
        }
        self.site_broken(&site, ip);
    }

    /// 這個網站在這個節點上壞了：只換這個網站
    pub(crate) fn site_broken(self: &Arc<Self>, site: &str, ip: IpAddr) {
        let family = if ip.is_ipv6() { 6 } else { 4 };
        let task = self.with_state(|st| {
            let e = st.db.get(site)?;
            // 只有 IPv6 換的（3.8.1）：拿掉那一個就好
            if let Some(x) = e.ecs.as_ref().filter(|x| !x.is("ok") && x.ips6.iter().flatten().any(|i| *i == ip)) {
                let r = crate::db::Ecs6 {
                    ips: x.ips6.iter().flatten().filter(|i| **i != ip).copied().collect(),
                    orig_ms: x.orig6_ms,
                    ms: x.ecs6_ms,
                    near: x.near6,
                };
                st.db.set_ecs6(site, r);
                return None;
            }
            match e.best? {
                Strategy::Ecs => {
                    let mut x = (**e.ecs.as_ref()?).clone();
                    // IPv6 的壞了只拿掉 IPv6 的（3.7.1）：以前沒有處理，日誌說換了、實際上一直給壞的
                    if let Some(l) = x.ips6.as_mut() {
                        l.retain(|i| *i != ip);
                    }
                    x.ips6 = x.ips6.filter(|l| !l.is_empty());
                    for l in [&mut x.ips4, &mut x.alt4].into_iter().flatten() {
                        l.retain(|i| *i != ip);
                    }
                    if x.ips4.as_ref().is_none_or(Vec::is_empty) {
                        x.ips4 = x.alt4.take();
                        x.ips6 = None; // 跟壞掉的 IPv4 是同一個地方的
                    }
                    if x.ips4.as_ref().is_none_or(Vec::is_empty) {
                        x.verdict = Some(intern("fail"));
                        x.reason = Some("換過去的節點後來對這個網站出錯".into());
                        x.until = Some(now_ms() + BROKEN_RETRY_MS);
                    }
                    st.db.set_ecs(site, x);
                    None
                }
                Strategy::Alias => Some(Task::Verify {
                    name: site.to_string(),
                    provider: e.provider()?.to_string(),
                    family,
                    orig: e.orig_ip(family),
                }),
                Strategy::Cross => {
                    let mut x = (**e.cross4.as_ref()?).clone();
                    if let Some(l) = x.ips.as_mut() {
                        l.retain(|i| *i != ip);
                    }
                    if x.ips.as_ref().is_none_or(Vec::is_empty) {
                        x.until = Some(now_ms() + util::HOUR_MS);
                        x.verdict = Some(intern("fail"));
                    }
                    st.db.set_cross(site, x);
                    None
                }
            }
        });
        self.with_state(|st| st.watch.switched = st.watch.switched.saturating_add(1));
        info!("{site} 在節點 {ip} 上出錯（原本的節點正常），改用別的");
        if let Some(t) = task {
            self.schedule(t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_text_tells_remaining_pause() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let p = |left_ms, can_check| Paused {
            provider: "cloudflare",
            left_ms,
            can_check,
            sites: vec![],
            pop: String::new(),
        };
        assert_eq!(up_text(ip, None), "節點 192.0.2.1 恢復，可以再用");
        assert!(up_text(ip, Some(&p(0, false))).contains("下次健檢通過"));
        assert!(up_text(ip, Some(&p(24 * 60_000 + 1, false))).contains("至少再 25 分鐘"));
        assert!(up_text(ip, Some(&p(24 * 60_000, true))).contains("先確認"));
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn down_and_back_with_growing_hold() {
        let mut w = Watch::new(true, false);
        let is_down = |w: &Watch, n: u8| w.down_set().contains(&ip(n));
        w.used("a.example.com", [ip(1)], 1000);
        assert_eq!(w.result(ip(1), true, 1000), Change::None);
        assert_eq!(w.result(ip(1), false, 1030), Change::Down);
        assert!(is_down(&w, 1) && !is_down(&w, 2));
        assert_eq!(w.result(ip(1), true, 1060), Change::None, "至少停 5 分鐘");
        assert_eq!(w.result(ip(1), false, 1300), Change::None);
        assert_eq!(w.result(ip(1), true, 1330), Change::None, "要連續兩次");
        assert_eq!(w.result(ip(1), true, 1360), Change::Up);
        assert!(!is_down(&w, 1));
        assert_eq!(w.result(ip(1), false, 1390), Change::Down);
        w.result(ip(1), true, 1700);
        assert_eq!(w.result(ip(1), true, 1730), Change::None, "第二次停 10 分鐘");
        assert_eq!(w.result(ip(1), true, 1990), Change::Up);
    }

    /// 3.8.0：停著的時候沒有人用（當然），恢復之後也還記得壞過幾次，再壞會加倍；沒人用的不去連、不算正在用
    #[test]
    fn strikes_survive_idle_after_recovery() {
        let mut w = Watch::new(true, false);
        w.used("a.example.com", [ip(1)], 1000);
        w.result(ip(1), false, 1030);
        w.result(ip(1), false, 2000);
        w.result(ip(1), true, 2400);
        assert_eq!(w.result(ip(1), true, 2430), Change::Up);
        assert!(w.due(2460).is_empty(), "沒有人用：不去連");
        assert_eq!(w.in_use(2460).count(), 0);
        assert!(w.items.contains_key(&ip(1)));
        w.used("a.example.com", [ip(1)], 3000);
        assert_eq!((w.due(3000), w.in_use(3000).count()), (vec![ip(1)], 1));
        w.result(ip(1), false, 3030);
        w.result(ip(1), true, 3340);
        assert_eq!(w.result(ip(1), true, 3370), Change::None, "第二次停 10 分鐘");
        w.result(ip(1), true, 3700);
        assert!(!w.down_set().contains(&ip(1)));
        w.due(3030 + FORGET_SECS + 1);
        assert!(w.items.is_empty(), "一天沒再壞就忘掉");
        // 滿了先換掉這種的
        let mut w = Watch::new(true, true);
        w.used("a.example.com", (1..=MAX_WATCH_LITE as u8).map(ip), 1000);
        w.result(ip(1), false, 1000);
        w.result(ip(1), true, 1600);
        w.result(ip(1), true, 1630);
        w.used("a.example.com", (2..=MAX_WATCH_LITE as u8).map(ip), 1700);
        w.used("b.example.com", [ip(99)], 1700);
        assert!(w.items.contains_key(&ip(99)) && !w.items.contains_key(&ip(1)));
    }

    #[test]
    fn bounded_and_forgets_idle_nodes() {
        let mut w = Watch::new(true, true);
        w.used("a.example.com", (1..=30).map(ip), 1000);
        assert_eq!(w.items.len(), MAX_WATCH_LITE, "都有人用：滿了不收");
        w.used("b.example.com", [ip(99)], 1000 + IDLE_SECS);
        assert!(w.items.contains_key(&ip(99)), "換掉沒有人用的");
        assert_eq!(w.due(1001 + IDLE_SECS), [ip(99)]);
        // 停著的不會被擠掉，也不佔名額（3.7.1）；一直壞著的看 3 天、放慢看
        let mut w = Watch::new(true, true);
        w.used("a.example.com", [ip(200)], 1000);
        w.result(ip(200), false, 1000);
        let later = 1000 + LONG_SECS + 600;
        w.used("a.example.com", (1..=30).map(ip), later);
        assert_eq!(w.items.len(), MAX_WATCH_LITE + 1);
        assert!(w.down_set().contains(&ip(200)));
        assert!(w.due(later).contains(&ip(200)));
        w.result(ip(200), false, later);
        assert!(!w.due(later + SLOW_SECS).contains(&ip(200)));
        assert!(w.due(later + SLOWER_SECS).contains(&ip(200)));
        w.due(1001 + GONE_SECS);
        assert!(w.down_set().is_empty());
        // 停著的也有上限
        for n in 0..(MAX_WATCH_LITE as u8 + 5) {
            w.used("a.example.com", [ip(n)], u64::from(n));
            w.result(ip(n), false, u64::from(n));
        }
        w.due(100);
        assert_eq!(w.down_set().len(), MAX_WATCH_LITE);
        assert!(!w.down_set().contains(&ip(0)), "先放掉壞最久的");
        let mut off = Watch::new(false, false);
        off.used("a.example.com", [ip(1)], 0);
        assert!(off.due(0).is_empty(), "關掉就什麼都不看");
    }
}
