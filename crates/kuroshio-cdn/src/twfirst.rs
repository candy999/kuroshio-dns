//! 積極台灣節點（3.5.2，`cdn.twFirst`，預設開；關掉＝3.5.1 的行為）。
//!
//! 雙協定的裝置會先走 IPv6（Happy Eyeballs）。黑潮把 IPv4 換到台灣節點了，IPv6 卻換不到（那家 CDN 沒有台灣 IPv6
//! 節點、IPv6 驗證沒過、還在驗證）時，裝置照樣走 IPv6 出國。開了這個選項，黑潮認得的 CDN 網域在這種情況下：
//!
//! 1. IPv6 的答案是台灣節點（換好的、或原本就在台灣）→ 照常回。
//! 2. IPv6 不是台灣，同一個網域的 IPv4 是驗證過的台灣節點（或原本就在台灣），而且 IPv4 不塞 →
//!    AAAA 回空答案（NOERROR、沒有記錄）、HTTPS 記錄拿掉 `ipv6hint`，TTL 最多 [`TW_FIRST_TTL`] 秒。
//! 3. IPv4 也不是台灣（換不到、還在驗證、驗證沒過）→ 照常回 IPv6。Akamai 這類 ECS 型、Fastly 這類最近節點型、
//!    只認得 CNAME 的沒有台灣節點池：實際要回給裝置的 IPv4 在台灣 IP 範圍（`tw-ip.json`）裡才算台灣（業者網路裡的節點）。
//! 4. IPv4 很塞（[`busy_reason`]）→ 照常回 IPv6。
//!
//! 「很塞」只用既有的量測，在背景（每一輪定時健檢結束時）算好放進原子旗標，查詢路徑只讀旗標；
//! 剛開機還沒量過的那一家當成「不知道」，照常回 IPv6（寧可不換也不換錯）。
//!
//! 空答案照黑潮其他自己產生的空答案（`v6Policy = drop`、HTTPS 擋掉）的慣例不另外造 SOA：沒有 SOA 的否定回應
//! RFC 2308 第 5 節說不該快取，裝置很快會再問；串接的下游黑潮把它當 60 秒的否定答案（`logic::negative_ttl`）。
//!
//! **IPv6 比較慢時先走 IPv4**（3.7.0，`cdn.v6SlowSkip`，預設開，跟上面分開的開關）有兩層，都只用既有的量測、不另外發探測：
//! - 逐一網站（不限 CDN）：上游給的 IPv4、IPv6 本來就會測連線延遲來排序，寫進快取時互比（[`site_v6_slow`]；在主程式的 `resolver.rs`）。
//! - 黑潮換上的台灣節點：兩邊都是台灣節點，但這家 CDN 的 IPv6 台灣節點明顯比 IPv4 差（[`v6_worse_reason`]），用健檢的量測，
//!   連續 [`V6_WORSE_ROUNDS`] 輪都差才開始、一輪不差就恢復（不確定時照常回 IPv6）。

use crate::cdn::{Cdn, State};
use crate::db::Domain;
use crate::providers::{self, PROVIDERS};
use crate::reach::{slower_than, POP_BAD_RATE};
use crate::svcb::{self, Hint};
use crate::util::{now_ms, HOUR_MS};
use crate::Cls;
use kuroshio_proto::message::{rtype, RData};
use kuroshio_proto::Message;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tracing::{info, warn};

/// 先不回 IPv6 的答案最多快取幾秒：關掉設定、IPv6 換成功、IPv4 變塞之後一分鐘內恢復
pub const TW_FIRST_TTL: u32 = 60;
/// 「很塞」解除要連續幾輪健檢都不塞（定時健檢預設 30 分鐘一輪：最快 1 小時）。進入只要一輪：
/// 進入很塞＝照常回 IPv6（3.5.1 的行為），是保守的那一邊；離開才要確認，不在邊界來回
pub const BUSY_CLEAR_ROUNDS: u8 = 2;
/// IPv6 明顯比較差要連續幾輪健檢都成立才先不回 IPv6（3.7.0）；離開只要一輪：照常回 IPv6 是保守的那一邊
pub const V6_WORSE_ROUNDS: u8 = 2;
/// IPv6 台灣節點連不上（或機房跑到國外）的比例到這麼多才算差（3.7.0）。比 [`POP_BAD_RATE`] 高：
/// 壞掉的節點本來就會從節點池排除，剩下的還能用，只有大半都壞才是 IPv6 這條路有問題
pub const V6_BAD_RATE: f64 = 0.5;
/// 「很塞」的量測幾輪健檢沒更新就過期（照常回 IPv6，下一輪健檢自然恢復）
pub const STALE_ROUNDS: u64 = 3;
/// 「平常」的延遲：最近幾個小時裡每小時健檢量到的 IPv4 台灣節點延遲中位數，取最低的
pub const USUAL_HOURS: usize = 24;

/// IPv4 台灣節點「很塞」的原因
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    /// 節點池沒有可用的節點（空了、全部標壞或暫停）
    Empty,
    /// 這一輪健檢連不上、或機房不在台灣的比例 ≥ 20%（同 E5 判斷機房變差的門檻）
    Loss,
    /// 延遲中位數明顯比同一家的 IPv6 台灣節點差（同 E7「比原本慢」：× 0.7 還多 10 毫秒以上）
    SlowerThanV6,
    /// 延遲中位數明顯比最近 24 小時最好的時候差（同上的算法）
    SlowerThanUsual,
    /// 最近一小時很多網站的台灣節點驗證都比原本慢（E7 的保險絲跳了：多半是線路壅塞）
    Fuse,
}

impl Busy {
    pub fn code(self) -> &'static str {
        match self {
            Busy::Empty => "empty",
            Busy::Loss => "loss",
            Busy::SlowerThanV6 => "slower-than-v6",
            Busy::SlowerThanUsual => "slower-than-usual",
            Busy::Fuse => "slower-fuse",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Busy::Empty => "IPv4 台灣節點池沒有可用的節點",
            Busy::Loss => "IPv4 台灣節點這一輪健檢有兩成以上連不上",
            Busy::SlowerThanV6 => "IPv4 台灣節點的延遲明顯比 IPv6 台灣節點高",
            Busy::SlowerThanUsual => "IPv4 台灣節點的延遲明顯比平常高",
            Busy::Fuse => "最近一小時很多網站的台灣節點都比原本慢",
        }
    }
}

/// 一輪健檢裡一家 CDN、一個家族的台灣節點結果
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct FamRound {
    /// 檢查的節點數
    pub nodes: u32,
    /// 連不上、或機房不在台灣的
    pub bad: u32,
    /// 正常節點的連線延遲中位數（毫秒）
    pub median_ms: Option<f64>,
}

/// IPv4 台灣節點很塞嗎（純函式；`usable4` 是節點池現在可用的 IPv4 節點數，`usual4` 是平常的延遲）。
///
/// 門檻都是 repo 已有的數字：失敗率用 E5 的 [`POP_BAD_RATE`]（20%，節點數 ≥ 3 或壞的 ≥ 2 個才算，少量節點不因一個失敗就判），
/// 延遲用 E7 的 [`slower_than`]（× 0.7 還多 10 毫秒以上才算慢：偏向「不塞」，也就是偏向台灣）
pub fn busy_reason(usable4: usize, r4: Option<&FamRound>, r6: Option<&FamRound>, usual4: Option<f64>) -> Option<Busy> {
    if usable4 == 0 {
        return Some(Busy::Empty);
    }
    let r4 = r4?;
    if r4.nodes == 0 {
        return None;
    }
    let rate = r4.bad as f64 / r4.nodes as f64;
    if rate >= POP_BAD_RATE && (r4.nodes >= 3 || r4.bad >= 2) {
        return Some(Busy::Loss);
    }
    let m4 = r4.median_ms?;
    if let Some(m6) = r6.and_then(|r| r.median_ms) {
        if slower_than(m4, m6) {
            return Some(Busy::SlowerThanV6);
        }
    }
    if let Some(u) = usual4 {
        if slower_than(m4, u) {
            return Some(Busy::SlowerThanUsual);
        }
    }
    None
}

/// IPv6 台灣節點明顯比 IPv4 差的原因（3.7.0）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6Worse {
    /// 延遲中位數明顯比 IPv4 高（同 E7「比原本慢」：× 0.7 還多 10 毫秒以上）
    Slower,
    /// 這一輪有一半以上連不上、或機房不在台灣
    Loss,
}

impl V6Worse {
    pub fn code(self) -> &'static str {
        match self {
            V6Worse::Slower => "slower-than-v4",
            V6Worse::Loss => "loss",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            V6Worse::Slower => "IPv6 台灣節點的延遲明顯比 IPv4 高",
            V6Worse::Loss => "IPv6 台灣節點有一半以上連不上",
        }
    }
}

/// IPv6 台灣節點明顯比 IPv4 差嗎（純函式，3.7.0；呼叫端先確認 IPv4 不塞）。有一邊沒量到就是「不知道」，回 None
pub fn v6_worse_reason(r4: Option<&FamRound>, r6: Option<&FamRound>) -> Option<V6Worse> {
    let (m4, r6) = (r4?.median_ms?, r6?);
    if r6.bad >= 2 && r6.bad as f64 / r6.nodes.max(1) as f64 >= V6_BAD_RATE {
        return Some(V6Worse::Loss);
    }
    slower_than(r6.median_ms?, m4).then_some(V6Worse::Slower)
}

/// 逐一網站互比時，IPv6 要多慢至少幾毫秒才算（3.7.0）：每個 IP 只連過一次，比節點池的中位數容易受抖動影響，門檻放寬
pub const SITE_SLOW_MIN_MS: f64 = 30.0;

/// 同一個網站的 IPv6 比 IPv4 差很多嗎（純函式，3.7.0；不限 CDN）。`v4`、`v6` 是兩邊最快的位址的連線延遲（毫秒，連不上是無限大）。
/// IPv4 連不上 → 不判；IPv6 全部連不上 → 這台確定有 IPv6（`v6_usable`）才算（不然是這台自己沒有 IPv6，裝置可能有）
pub fn site_v6_slow(v4: f64, v6: f64, v6_usable: bool) -> bool {
    if !v4.is_finite() {
        return false;
    }
    if !v6.is_finite() {
        return v6_usable;
    }
    v6 - v4 >= SITE_SLOW_MIN_MS && slower_than(v6, v4)
}

/// 驗證紀錄過期之後，還沒重新驗證完之前，「IPv6 被網站拒絕」再沿用多久（毫秒）：不要每次到期就閃一下
const REFUSED_GRACE_MS: u64 = 3_600_000;

/// 這個網站用 IPv6 開會被拒絕（403、451）、IPv4 正常（2xx、3xx）嗎（純函式，3.7.0）。兩邊都是黑潮本來就會做的節點驗證：
/// IPv6 那筆是 `ok`，也就是原本的節點與要換的節點回得一樣，所以是網站自己不讓 IPv6 進來，不是節點換錯。
/// 兩邊都回 403（例如要瀏覽器才過得了的檢查頁）就分不出來，不動
pub fn v6_refused(v4: Option<&crate::db::Verdict>, v6: Option<&crate::db::Verdict>, now: u64) -> bool {
    let status = |v: Option<&crate::db::Verdict>| -> Option<u32> {
        let v = v.filter(|v| v.is("ok") && v.until.is_some_and(|u| now < u.saturating_add(REFUSED_GRACE_MS)))?;
        match v.status {
            crate::util::Num::V(s) if s > 0.0 => Some(s as u32),
            _ => None,
        }
    };
    matches!(status(v6), Some(403 | 451)) && matches!(status(v4), Some(200..=399))
}

/// 驗證紀錄裡的 403／451 是什麼意思（一句話，3.7.0）：`verdict: ok` 配 `status: 403` 很容易看成「IPv6 壞了」。
/// 驗證看的是節點對不對（換之前、換之後回得一樣），不是網頁開不開得了。沒有這種狀態碼就是 `None`
pub fn refused_note(v4: Option<&crate::db::Verdict>, v6: Option<&crate::db::Verdict>, now: u64) -> Option<String> {
    let code = |v: Option<&crate::db::Verdict>| match v.filter(|v| v.is("ok"))?.status {
        crate::util::Num::V(s) if s == 403.0 || s == 451.0 => Some(s as u32),
        _ => None,
    };
    if v6_refused(v4, v6, now) {
        let c = code(v6).unwrap_or(403);
        return Some(format!(
            "黑潮檢查節點時，這個網站用 IPv6 回 {c}、IPv4 正常：多半是網站不讓 IPv6 進來。「IPv6 比較慢時先走 IPv4」開著時會先不回 IPv6。"
        ));
    }
    let (four, six) = (code(v4), code(v6));
    let (c, side) = match (four, six) {
        (Some(c), Some(_)) => (c, "IPv4、IPv6 都"),
        (Some(c), None) => (c, "IPv4 "),
        (None, Some(c)) => (c, "IPv6 "),
        (None, None) => return None,
    };
    Some(format!(
        "黑潮檢查節點時，{side}收到網站回的 {c}：連得到、節點也對，不是壞掉。常見的是圖片、檔案伺服器的首頁本來就不給看（圖片照樣開得了），或網站擋下自動檢查。網頁與圖片看得到就不用處理。"
    ))
}

/// 從回應拿掉 IPv6：AAAA 查詢拿掉 AAAA（CNAME 留著，就是 NODATA）、HTTPS 記錄拿掉 `ipv6hint`。回傳有沒有拿掉東西
pub fn strip_v6(msg: &mut Message, qtype: u16) -> bool {
    if qtype == rtype::AAAA {
        let n = msg.answers.len();
        msg.answers.retain(|a| a.rtype != rtype::AAAA);
        return msg.answers.len() != n;
    }
    let mut any = false;
    for a in msg.answers.iter_mut().filter(|a| a.rtype == rtype::HTTPS || a.rtype == rtype::SVCB) {
        if let RData::Raw(d) = &a.data {
            if !svcb::hints(d).1.is_empty() {
                if let Some(n) = svcb::rewrite(d, &Hint::Keep, &Hint::Remove) {
                    a.data = RData::Raw(n);
                    any = true;
                }
            }
        }
    }
    any
}

/// 「平常」的延遲：每小時一格（固定大小），記那一小時量到的最低中位數
#[derive(Debug, Clone, Default)]
pub struct Usual {
    /// （Unix 小時，最低的中位數）；小時 0 = 空格
    slots: [(u32, f32); USUAL_HOURS],
}

impl Usual {
    pub fn note(&mut self, ms: f64, now: u64) {
        if !ms.is_finite() || ms <= 0.0 {
            return;
        }
        let h = (now / HOUR_MS) as u32;
        let s = &mut self.slots[h as usize % USUAL_HOURS];
        if s.0 != h {
            *s = (h, ms as f32);
        } else if (ms as f32) < s.1 {
            s.1 = ms as f32;
        }
    }

    /// 最近 24 小時（不含這一小時：跟這一輪比的是「之前」）最低的；沒有資料回 None
    pub fn get(&self, now: u64) -> Option<f64> {
        let h = (now / HOUR_MS) as u32;
        self.slots
            .iter()
            .filter(|s| s.0 != 0 && s.0 < h && h - s.0 <= USUAL_HOURS as u32)
            .map(|s| s.1 as f64)
            .min_by(f64::total_cmp)
    }
}

/// 一家 CDN 的「很塞」狀態（背景用，跟著狀態鎖）
#[derive(Debug, Clone, Default)]
pub struct ProvWatch {
    pub busy: Option<Busy>,
    /// 從什麼時候開始很塞（Unix 毫秒）
    pub since: u64,
    /// 很塞之後連續幾輪不塞
    clean: u8,
    usual: Usual,
    /// 最近一輪的（IPv4、IPv6）延遲中位數與時間（狀態頁用）
    pub last4: Option<f64>,
    pub last6: Option<f64>,
    pub at: u64,
    /// IPv6 明顯比 IPv4 差（3.7.0；已經連續 [`V6_WORSE_ROUNDS`] 輪）
    pub v6_worse: Option<V6Worse>,
    /// 從什麼時候開始（Unix 毫秒）
    pub v6_since: u64,
    /// 連續幾輪明顯比較差
    v6_hits: u8,
}

/// 各家 CDN 的「很塞」狀態（`Line` 裡；重新啟動清空，不存檔）
#[derive(Debug, Clone, Default)]
pub struct Watch {
    provs: Vec<(&'static str, ProvWatch)>,
}

impl Watch {
    pub fn get(&self, provider: &str) -> Option<&ProvWatch> {
        self.provs.iter().find(|p| p.0 == provider).map(|p| &p.1)
    }

    /// 一輪健檢結束（一家 CDN 的 IPv4、IPv6 都量完）：算這一輪塞不塞、套用遲滯，回傳現在的狀態
    pub fn round(&mut self, provider: &'static str, usable4: usize, r4: Option<FamRound>, r6: Option<FamRound>, now: u64) -> Option<Busy> {
        let i = match self.provs.iter().position(|p| p.0 == provider) {
            Some(i) => i,
            None => {
                self.provs.push((provider, ProvWatch::default()));
                self.provs.len() - 1
            }
        };
        let p = &mut self.provs[i].1;
        let reason = busy_reason(usable4, r4.as_ref(), r6.as_ref(), p.usual.get(now));
        if let Some(m) = r4.and_then(|r| r.median_ms) {
            p.usual.note(m, now);
        }
        p.last4 = r4.and_then(|r| r.median_ms);
        p.last6 = r6.and_then(|r| r.median_ms);
        p.at = now;
        let label = providers::label(provider);
        match reason {
            Some(r) => {
                if p.busy.is_none() {
                    p.since = now;
                    warn!(
                        "積極台灣節點：{label} {}，先照常回 IPv6（不塞之後連續 {BUSY_CLEAR_ROUNDS} 輪才恢復）",
                        r.text()
                    );
                }
                p.busy = Some(r);
                p.clean = 0;
            }
            None if p.busy.is_some() => {
                p.clean = p.clean.saturating_add(1);
                if p.clean >= BUSY_CLEAR_ROUNDS {
                    p.busy = None;
                    p.clean = 0;
                    info!("積極台灣節點：{label} 的 IPv4 台灣節點連續 {BUSY_CLEAR_ROUNDS} 輪不塞，恢復「IPv6 換不到台灣時先走 IPv4」");
                }
            }
            None => {}
        }
        // IPv6 比 IPv4 差（3.7.0）：IPv4 自己很塞時不判（那時要照常回 IPv6）
        let worse = if p.busy.is_none() {
            v6_worse_reason(r4.as_ref(), r6.as_ref())
        } else {
            None
        };
        match worse {
            Some(w) => {
                p.v6_hits = p.v6_hits.saturating_add(1);
                if p.v6_hits >= V6_WORSE_ROUNDS {
                    if p.v6_worse.is_none() {
                        p.v6_since = now;
                        info!(
                            "{label} 的{}（連續 {V6_WORSE_ROUNDS} 輪）：`cdn.v6SlowSkip` 開著時先不回 IPv6",
                            w.text()
                        );
                    }
                    p.v6_worse = Some(w);
                }
            }
            None => {
                if p.v6_worse.is_some() {
                    info!("{label} 的 IPv6 台灣節點沒有明顯比 IPv4 差了，照常回 IPv6");
                }
                p.v6_worse = None;
                p.v6_hits = 0;
            }
        }
        p.busy
    }

    /// WAN 變動：線路可能不一樣了，「平常」的延遲重新累積（很塞的狀態留著，下一輪健檢自然更新）。
    /// 「IPv6 比較差」要重新連續量到才算（3.7.0）
    pub fn wan_changed(&mut self) {
        for p in &mut self.provs {
            p.1.usual = Usual::default();
            p.1.v6_worse = None;
            p.1.v6_hits = 0;
        }
    }
}

#[cfg(test)]
impl Watch {
    /// 測試用：最近一輪的時間往前推 `ms`（等於健檢這麼久沒跑）
    pub(crate) fn age(&mut self, ms: u64) {
        for p in &mut self.provs {
            p.1.at = p.1.at.saturating_sub(ms);
        }
    }
}

/// 查詢路徑讀的旗標（每家 CDN 一個位元，依 [`PROVIDERS`] 的順序）：量過了沒、很塞嗎。32 位元原子操作
#[derive(Debug, Default)]
pub struct Flags {
    known: AtomicU32,
    busy: AtomicU32,
    /// IPv6 台灣節點明顯比 IPv4 差（3.7.0）
    v6_worse: AtomicU32,
}

fn bit(provider: &str) -> Option<u32> {
    PROVIDERS
        .iter()
        .position(|p| p.name == provider)
        .filter(|i| *i < 32)
        .map(|i| 1u32 << i)
}

impl Flags {
    pub fn set(&self, provider: &str, busy: bool) {
        let Some(b) = bit(provider) else { return };
        if busy {
            self.busy.fetch_or(b, Ordering::Relaxed);
        } else {
            self.busy.fetch_and(!b, Ordering::Relaxed);
        }
        self.known.fetch_or(b, Ordering::Release);
    }

    pub fn set_v6_worse(&self, provider: &str, on: bool) {
        let Some(b) = bit(provider) else { return };
        if on {
            self.v6_worse.fetch_or(b, Ordering::Relaxed);
        } else {
            self.v6_worse.fetch_and(!b, Ordering::Relaxed);
        }
    }

    /// IPv6 台灣節點明顯比 IPv4 差嗎（3.7.0）
    pub fn v6_worse(&self, provider: &str) -> bool {
        bit(provider).is_some_and(|b| self.v6_worse.load(Ordering::Relaxed) & b != 0)
    }

    /// WAN 變動：全部當成沒有比較差，重新量
    pub fn clear_v6_worse(&self) {
        self.v6_worse.store(0, Ordering::Relaxed);
    }

    /// （量過了沒，很塞嗎）
    pub fn get(&self, provider: &str) -> (bool, bool) {
        let Some(b) = bit(provider) else { return (false, false) };
        let known = self.known.load(Ordering::Acquire) & b != 0;
        (known, self.busy.load(Ordering::Relaxed) & b != 0)
    }
}

/// 這筆查詢要照誰的「先不回 IPv6」設定：串接的下游黑潮帶著它自己的設定；`None` = 用這台的
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct V6Prefs {
    /// 積極台灣節點（`cdn.twFirst`，3.5.2）
    pub tw_first: Option<bool>,
    /// IPv6 比較慢時先走 IPv4（`cdn.v6SlowSkip`，3.7.0）
    pub v6_slow: Option<bool>,
}

/// 這個網域的 IPv4 現在會不會回台灣節點
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V4 {
    /// 會：驗證過的台灣節點（`orig` = 原本的答案就在台灣；`isp` = Akamai 這類 ECS 型、最近節點型、只認得 CNAME 的，
    /// 要回給裝置的 IPv4 在台灣 IP 範圍裡，也就是台灣業者網路裡的節點）
    Tw { orig: bool, isp: bool },
    /// 還在驗證（試用期）
    Trial,
    /// 不會：驗證沒過、節點池沒有、要回的 IPv4 不在台灣
    NotTw,
    /// 會，但 IPv4 台灣節點現在很塞
    Busy(Busy),
    /// 會，但剛開機這一家的健檢還沒跑完，不知道塞不塞
    Unmeasured,
}

/// IPv6 的這個位址是不是台灣節點：在台灣 IP 範圍裡（台灣業者網路裡的節點），或節點池分類是台灣
/// （換好的節點都在台灣 /48 裡），或就是這家 IPv6 節點池的節點。最近節點型（Fastly）的節點池不在台灣，不算
pub(crate) fn tw6(st: &State, ip: IpAddr) -> bool {
    if st.tw_ip.contains(ip) {
        return true;
    }
    let pools = &st.pools;
    match pools.classify(ip) {
        Some(c) if !pools.is_nearest(c.provider) => {
            c.cls == Cls::Tw || pools.p.get(c.provider).is_some_and(|d| d.pool6.iter().any(|x| x.ip == ip))
        }
        _ => false,
    }
}

/// 這些 IPv4 是不是都在台灣（有一個以上、全部在台灣 IP 範圍裡）
fn all_in(st: &State, ips: &[IpAddr]) -> bool {
    !ips.is_empty() && ips.iter().all(|ip| st.tw_ip.contains(*ip))
}

impl Cdn {
    /// 換上台灣 IP 範圍（`tw-ip.json` 的 CIDR，IPv4、IPv6 混在一起；主程式啟動時與資料更新時呼叫）。
    /// 格式錯誤的略過。回傳收進來的筆數
    pub fn set_tw_ip<'a>(&self, cidrs: impl IntoIterator<Item = &'a str>) -> usize {
        let mut s = crate::cidr::CidrSet::new();
        let mut n = 0;
        for c in cidrs {
            n += s.add(c) as usize;
        }
        let s = Arc::new(s.done());
        self.with_state(|st| st.tw_ip = s);
        n
    }

    /// 這個網域的 IPv4 現在會不會回台灣節點（查詢路徑與 `explain` 共用；拿著狀態鎖時呼叫、不發請求、不另外加鎖）。
    ///
    /// - 任播置換型（Cloudflare 等，有台灣節點池）：跟 `alias_family()` 同樣的判斷——原本的答案在台灣（節點池分類是台灣，
    ///   或在台灣 IP 範圍裡），或驗證通過、驗證過的節點現在還能用（`verified_ips`）。塞不塞看健檢的旗標。
    /// - ECS 型（Akamai）、最近節點型（Fastly）、只認得 CNAME 的：看實際要回給裝置的那一組 IPv4——ECS 採用的結果、
    ///   最近節點型換過去的節點，或原本的答案——全部在台灣 IP 範圍裡才算（台灣業者網路裡的節點）。這幾種沒有台灣節點池的健檢，
    ///   塞不塞只看 E7 的保險絲
    pub(crate) fn tw_first_v4(&self, st: &State, e: &Domain, provider: &str, now: u64) -> V4 {
        let pools = &st.pools;
        let prov = providers::get(provider);
        let alias = prov.is_some_and(|p| p.alias && !p.nearest) && pools.has(provider);
        if !alias {
            if !self.served4_tw(st, e, provider, now) {
                return V4::NotTw;
            }
            if st.line.fuse.active(now) {
                return V4::Busy(Busy::Fuse);
            }
            return V4::Tw { orig: false, isp: true };
        }
        let (mut tw, mut abroad) = (false, false);
        for ip in e.ips4.iter() {
            match pools.classify(*ip).filter(|c| c.provider == provider).map(|c| c.cls) {
                _ if st.tw_ip.contains(*ip) => tw = true,
                Some(Cls::Tw) => tw = true,
                Some(Cls::Global | Cls::Unknown) => abroad = true,
                _ => {}
            }
        }
        let orig = tw && !abroad;
        if !orig {
            match Self::vstate(pools, Some(e), 4, now) {
                crate::optimizer::VState::Trial => return V4::Trial,
                crate::optimizer::VState::Fail => return V4::NotTw,
                crate::optimizer::VState::Ok => {}
            }
            let needs: Vec<IpAddr> = e
                .ips4
                .iter()
                .copied()
                .filter(|ip| {
                    pools
                        .classify(*ip)
                        .is_some_and(|c| c.provider == provider && matches!(c.cls, Cls::Global | Cls::Unknown))
                })
                .collect();
            let usable = match e.verdict(4).filter(|v| v.is("ok") && v.valid(now)) {
                Some(v) => !Self::verified_ips(pools, provider, 4, v, Some(&needs)).is_empty(),
                // 手動「一定換」：沒有驗證結果也換（同 `serve_pool`）
                None => !pools.map_ips(provider, 4, &needs).is_empty(),
            };
            if !usable {
                return V4::NotTw;
            }
        }
        let (known, busy) = self.tw_flags.get(provider);
        // 健檢太久沒跑（記憶體壓力、沒對時時定時健檢不做）：量測過期，當成不知道
        let stale = st.line.tw.get(provider).is_none_or(|p| now.saturating_sub(p.at) > self.stale_ms());
        if !known || stale {
            return V4::Unmeasured;
        }
        if busy {
            let why = st.line.tw.get(provider).and_then(|p| p.busy).unwrap_or(Busy::Loss);
            return V4::Busy(why);
        }
        if st.line.fuse.active(now) {
            return V4::Busy(Busy::Fuse);
        }
        V4::Tw { orig, isp: false }
    }

    /// 沒有台灣節點池的 CDN（ECS 型、最近節點型、只認得 CNAME 的）：A 查詢實際會回給裝置的 IPv4 是不是都在台灣 IP 範圍裡。
    /// 順序同 `apply_locked()`：ECS 結果有效而且採用 → ECS 的；最近節點型驗證通過、比原本快 → 換過去的節點；其他 → 原本的答案
    fn served4_tw(&self, st: &State, e: &Domain, provider: &str, now: u64) -> bool {
        let pools = &st.pools;
        if self.cfg.is_ecs(provider) {
            if let Some(x) = e.ecs.as_deref().filter(|x| x.until.unwrap_or(0) > now && x.is("ok")) {
                let l = x.live4(pools);
                if !l.is_empty() {
                    return all_in(st, &l);
                }
            }
            return all_in(st, &e.ips4);
        }
        if pools.is_nearest(provider) && pools.has(provider) {
            let needs: Vec<IpAddr> = e
                .ips4
                .iter()
                .copied()
                .filter(|ip| {
                    pools
                        .classify(*ip)
                        .is_some_and(|c| c.provider == provider && matches!(c.cls, Cls::Global | Cls::Unknown))
                })
                .collect();
            let pool = pools.map_ips(provider, 4, &needs);
            let rewritten = !needs.is_empty() && !pool.is_empty() && self.nearest_gain(pools, provider, 4, &needs, &pool).0;
            if rewritten {
                return match Self::vstate(pools, Some(e), 4, now) {
                    crate::optimizer::VState::Ok => match e.verdict(4).filter(|v| v.is("ok") && v.valid(now)) {
                        Some(v) => all_in(st, &Self::verified_ips(pools, provider, 4, v, Some(&needs))),
                        None => all_in(st, &pool),
                    },
                    crate::optimizer::VState::Trial if !self.cfg.trial_original => all_in(st, &pool),
                    _ => all_in(st, &e.ips4),
                };
            }
        }
        all_in(st, &e.ips4)
    }

    /// 「很塞」的量測多久沒更新就當成不知道：3 輪健檢再加 10 分鐘（預設 100 分鐘）
    fn stale_ms(&self) -> u64 {
        (STALE_ROUNDS * self.cfg.health_interval_min + 10) * 60_000
    }

    /// 一輪健檢結束（一家 CDN）：更新「很塞」的狀態與旗標。最近節點型（Fastly）沒有台灣節點，不判斷
    pub(crate) fn tw_first_round(&self, st: &mut State, provider: &'static str, r4: Option<FamRound>, r6: Option<FamRound>) {
        if Cdn::is_nearest(provider) {
            return;
        }
        let usable4 = st.pools.pool_size(provider, 4);
        let busy = st.line.tw.round(provider, usable4, r4, r6, now_ms());
        self.tw_flags.set(provider, busy.is_some());
        let worse = st.line.tw.get(provider).is_some_and(|p| p.v6_worse.is_some());
        self.tw_flags.set_v6_worse(provider, worse);
    }

    /// 這些 IPv6 都是這家 CDN 自己的位址（節點池的量測才代表得了它們；多家混在一起的不算）
    pub(crate) fn own_v6(st: &State, provider: &str, ips: impl IntoIterator<Item = IpAddr>) -> bool {
        let mut any = false;
        for ip in ips {
            if st.pools.classify(ip).is_none_or(|c| c.provider != provider) {
                return false;
            }
            any = true;
        }
        any
    }

    /// `/api/status` 的 `cdn.twFirst`：開了沒、各家 IPv4 台灣節點的「很塞」狀態（背景算好的，這裡只複製）
    pub fn tw_first_json(&self) -> Value {
        let now = now_ms();
        let st = self.state();
        let fuse = st.line.fuse.active(now);
        let provs: Vec<Value> = st
            .line
            .tw
            .provs
            .iter()
            .map(|(name, p)| {
                json!({
                    "provider": name, "busy": p.busy.is_some(), "reason": p.busy.map(Busy::code),
                    "text": p.busy.map(Busy::text), "since": p.busy.map(|_| p.since),
                    "v4MedianMs": p.last4, "v6MedianMs": p.last6, "usualMs": p.usual.get(now), "at": p.at,
                    "v6Worse": p.v6_worse.is_some(), "v6Reason": p.v6_worse.map(V6Worse::code),
                    "v6Text": p.v6_worse.map(V6Worse::text), "v6Since": p.v6_worse.map(|_| p.v6_since),
                })
            })
            .collect();
        json!({ "enabled": self.cfg.tw_first, "v6SlowSkip": self.cfg.v6_slow_skip, "ttl": TW_FIRST_TTL, "slowerFuse": fuse, "providers": provs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(nodes: u32, bad: u32, ms: Option<f64>) -> FamRound {
        FamRound { nodes, bad, median_ms: ms }
    }

    #[test]
    fn busy_rules() {
        // 空了
        assert_eq!(busy_reason(0, Some(&r(4, 0, Some(3.0))), None, None), Some(Busy::Empty));
        // 失敗率：20% 以上而且節點 ≥ 3 或壞 ≥ 2（同 E5）
        assert_eq!(busy_reason(4, Some(&r(5, 1, Some(3.0))), None, None), Some(Busy::Loss));
        assert_eq!(busy_reason(4, Some(&r(6, 1, Some(3.0))), None, None), None, "1/6 不到 20%");
        assert_eq!(
            busy_reason(1, Some(&r(2, 1, Some(3.0))), None, None),
            None,
            "節點太少、只壞一個不判"
        );
        assert_eq!(busy_reason(1, Some(&r(2, 2, None)), None, None), Some(Busy::Loss));
        // 延遲：同 E7 的 slower_than（× 0.7 還多 10 毫秒）
        assert_eq!(
            busy_reason(4, Some(&r(4, 0, Some(30.0))), Some(&r(4, 0, Some(5.0))), None),
            Some(Busy::SlowerThanV6)
        );
        assert_eq!(
            busy_reason(4, Some(&r(4, 0, Some(20.0))), Some(&r(4, 0, Some(5.0))), None),
            None,
            "20 × 0.7 = 14，沒有多 10 毫秒"
        );
        assert_eq!(
            busy_reason(4, Some(&r(4, 0, Some(40.0))), None, Some(6.0)),
            Some(Busy::SlowerThanUsual)
        );
        assert_eq!(busy_reason(4, Some(&r(4, 0, Some(8.0))), None, Some(6.0)), None);
        // 這一輪沒量到 IPv4：沒有新的資訊
        assert_eq!(busy_reason(4, None, None, None), None);
    }

    #[test]
    fn usual_is_previous_24h_minimum() {
        let mut u = Usual::default();
        let t0 = 1_000 * HOUR_MS;
        u.note(9.0, t0);
        u.note(5.0, t0 + 10 * 60_000);
        assert_eq!(u.get(t0 + 30 * 60_000), None, "同一個小時的不算（跟之前比）");
        assert_eq!(u.get(t0 + HOUR_MS), Some(5.0));
        u.note(20.0, t0 + 3 * HOUR_MS);
        assert_eq!(u.get(t0 + 4 * HOUR_MS), Some(5.0));
        assert_eq!(u.get(t0 + 25 * HOUR_MS), Some(20.0), "超過 24 小時的忘掉");
        assert_eq!(u.get(t0 + 28 * HOUR_MS), None);
        u.note(f64::NAN, t0);
        u.note(0.0, t0);
    }

    #[test]
    fn hysteresis_enter_fast_leave_after_two_clean_rounds() {
        let mut w = Watch::default();
        let t = 2_000 * HOUR_MS;
        let ok = Some(r(4, 0, Some(4.0)));
        assert_eq!(w.round("cloudflare", 4, ok, None, t), None);
        assert_eq!(
            w.round("cloudflare", 4, Some(r(4, 2, Some(4.0))), None, t + 1),
            Some(Busy::Loss),
            "一輪就進入"
        );
        assert_eq!(w.round("cloudflare", 4, ok, None, t + 2), Some(Busy::Loss), "不塞一輪還不離開");
        assert_eq!(w.round("cloudflare", 4, ok, None, t + 3), None, "連續兩輪不塞才離開");
        assert_eq!(w.round("cloudflare", 0, None, None, t + 4), Some(Busy::Empty));
        assert_eq!(w.get("cloudflare").unwrap().since, t + 4);
        assert!(w.get("gcore").is_none());
    }

    #[test]
    fn refused_note_explains_403() {
        use crate::db::Verdict;
        let v = |verdict: &str, status: f64| Verdict {
            verdict: Some(verdict.into()),
            status: crate::util::Num::V(status),
            until: Some(1_000),
            ..Default::default()
        };
        let note = |a: Option<&Verdict>, b: Option<&Verdict>| refused_note(a, b, 1);
        let (ok, no) = (v("ok", 200.0), v("ok", 403.0));
        assert!(note(Some(&ok), Some(&no)).unwrap().contains("IPv4 正常"));
        assert!(note(Some(&no), Some(&no)).unwrap().contains("IPv4、IPv6 都收到網站回的 403"));
        assert!(note(None, Some(&no)).unwrap().contains("IPv6 收到"));
        assert_eq!(note(Some(&ok), Some(&ok)), None);
        assert_eq!(note(None, Some(&v("fail", 403.0))), None, "節點驗證失敗的原因另外寫在 reason");
        assert_eq!(note(None, None), None);
    }

    #[test]
    fn v6_refused_rules() {
        use crate::db::Verdict;
        let v = |verdict: &str, status: f64, until: u64| Verdict {
            verdict: Some(verdict.into()),
            status: crate::util::Num::V(status),
            until: Some(until),
            ..Default::default()
        };
        let now = 10 * REFUSED_GRACE_MS;
        let hit = |a: &Verdict, b: &Verdict| v6_refused(Some(a), Some(b), now);
        assert!(hit(&v("ok", 200.0, now + 1), &v("ok", 403.0, now + 1)));
        assert!(hit(&v("ok", 301.0, now + 1), &v("ok", 451.0, now + 1)));
        assert!(!hit(&v("ok", 403.0, now + 1), &v("ok", 403.0, now + 1)), "兩邊都一樣：分不出來");
        assert!(
            !hit(&v("ok", 200.0, now + 1), &v("fail", 403.0, now + 1)),
            "是節點不對，不是網站拒絕"
        );
        assert!(!hit(&v("ok", 200.0, now + 1), &v("ok", 404.0, now + 1)));
        assert!(hit(&v("ok", 200.0, now + 1), &v("ok", 403.0, now - 1)), "剛到期、還沒重新驗證完");
        assert!(!hit(&v("ok", 200.0, now + 1), &v("ok", 403.0, now - REFUSED_GRACE_MS)), "太舊了");
        assert!(!v6_refused(None, Some(&v("ok", 403.0, now + 1)), now));
    }

    #[test]
    fn site_v6_slow_rules() {
        let inf = f64::INFINITY;
        assert!(site_v6_slow(1.0, 151.0, true), "IPv4 1 毫秒、IPv6 151 毫秒");
        assert!(site_v6_slow(5.0, 40.0, true));
        assert!(!site_v6_slow(5.0, 30.0, true), "只差 25 毫秒：不動");
        assert!(!site_v6_slow(100.0, 135.0, true), "兩邊都遠，比例不夠：不動");
        assert!(!site_v6_slow(151.0, 1.0, true), "IPv6 比較快");
        assert!(site_v6_slow(5.0, inf, true), "IPv6 連不上、IPv4 可以");
        assert!(!site_v6_slow(5.0, inf, false), "這台自己沒有 IPv6：不知道裝置怎樣");
        assert!(
            !site_v6_slow(inf, 150.0, true) && !site_v6_slow(inf, inf, true),
            "IPv4 連不上：不能拿掉 IPv6"
        );
    }

    #[test]
    fn v6_worse_rules() {
        let v4 = r(4, 0, Some(5.0));
        let w = |r6: FamRound| v6_worse_reason(Some(&v4), Some(&r6));
        assert_eq!(w(r(4, 0, Some(40.0))), Some(V6Worse::Slower));
        assert_eq!(w(r(4, 0, Some(20.0))), None, "20 × 0.7 = 14，沒有多 10 毫秒");
        assert_eq!(w(r(4, 0, Some(3.0))), None);
        assert_eq!(w(r(4, 1, Some(5.0))), None, "壞一個：節點池自己會排除");
        assert_eq!(w(r(4, 2, Some(5.0))), Some(V6Worse::Loss));
        assert_eq!(w(r(3, 3, None)), Some(V6Worse::Loss), "全部連不上");
        assert_eq!(w(r(1, 1, None)), None, "只有一個節點、壞一次不判");
        assert_eq!(v6_worse_reason(None, Some(&r(4, 4, None))), None, "IPv4 沒量到：不知道");
        assert_eq!(v6_worse_reason(Some(&v4), None), None, "IPv6 沒量到：不知道");
    }

    #[test]
    fn v6_worse_needs_two_rounds_and_leaves_after_one() {
        let mut w = Watch::default();
        let t = 2_000 * HOUR_MS;
        let v4 = Some(r(4, 0, Some(4.0)));
        let (slow, fine) = (Some(r(4, 0, Some(60.0))), Some(r(4, 0, Some(4.0))));
        let worse = |w: &Watch| w.get("cloudflare").unwrap().v6_worse;
        w.round("cloudflare", 4, v4, slow, t);
        assert_eq!(worse(&w), None, "一輪還不算");
        w.round("cloudflare", 4, v4, slow, t + 1);
        assert_eq!(worse(&w), Some(V6Worse::Slower));
        assert_eq!(w.get("cloudflare").unwrap().v6_since, t + 1);
        w.round("cloudflare", 4, v4, fine, t + 2);
        assert_eq!(worse(&w), None, "一輪不差就恢復");
        // 中間斷掉要重新算
        w.round("cloudflare", 4, v4, slow, t + 3);
        w.round("cloudflare", 4, v4, None, t + 4);
        w.round("cloudflare", 4, v4, slow, t + 5);
        assert_eq!(worse(&w), None);
        w.round("cloudflare", 4, v4, slow, t + 6);
        assert!(worse(&w).is_some());
        // IPv4 變塞：馬上照常回 IPv6
        w.round("cloudflare", 4, Some(r(4, 4, None)), slow, t + 7);
        assert_eq!(worse(&w), None);
        // WAN 變動：重新量
        let mut w = Watch::default();
        w.round("cloudflare", 4, v4, slow, t);
        w.round("cloudflare", 4, v4, slow, t + 1);
        w.wan_changed();
        assert_eq!(worse(&w), None);
    }

    #[test]
    fn flags_are_per_provider() {
        let f = Flags::default();
        assert_eq!(f.get("cloudflare"), (false, false), "還沒量過");
        f.set("cloudflare", true);
        f.set("gcore", false);
        assert_eq!(f.get("cloudflare"), (true, true));
        assert_eq!(f.get("gcore"), (true, false));
        f.set("cloudflare", false);
        assert_eq!(f.get("cloudflare"), (true, false));
        assert_eq!(f.get("no-such-cdn"), (false, false));
        f.set_v6_worse("cloudflare", true);
        assert!(f.v6_worse("cloudflare") && !f.v6_worse("gcore") && !f.v6_worse("no-such-cdn"));
        assert_eq!(f.get("cloudflare"), (true, false), "跟很塞分開");
        f.clear_v6_worse();
        assert!(!f.v6_worse("cloudflare"));
    }
}
