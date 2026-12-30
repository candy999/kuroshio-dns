//! DNS 快取（對齊 2.x `Resolver.cache`）
//!
//! - 鍵：`類型|名稱`（名稱小寫）；類別不是 IN、或查詢帶 DO / CD 位元時是 `類型+類別[d][c]|名稱`
//!   （會改變答案內容的都要算進鍵裡，不然要 DNSSEC 記錄的用戶端會拿到沒有簽章的快取）
//! - 每分鐘清掃：過期超過 serve-stale 時間的刪掉；超過上限時刪掉最久沒用的，降到上限的 90%

use kuroshio_proto::logic::Class;
use kuroshio_proto::message::Record;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Entry {
    pub rcode: u16,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub class: Class,
    /// 回答的上游 id（或「全部失敗」）
    pub source: String,
    /// 回應裡的 CNAME 指向被封鎖的網域（分類）
    pub blocked: Option<&'static str>,
    /// 串接模式（3.4.0）：`blocked` 是因為這個 CNAME 目標命中「繞過防護」清單（`bypass`）。
    /// 只記目標名稱；放不放行每次依查詢的來源判斷（登記中的下游、名稱在它登記的 names 裡），不寫進快取
    pub blocked_bypass: Option<String>,
    /// 第一個上游先回的「快速回應」，之後會被合併測速後的結果取代
    pub fast: bool,
    /// IP 測速摘要，例如「12ms/6IP」
    pub ranked: Option<String>,
    /// 「如果用一般 DNS 會怎樣」：固定上游以外的上游給的 A 記錄（CDN 路由統計用）
    pub baseline: Option<kuroshio_cdn::Baseline>,
    /// 答案來自串接上游（上游黑潮，3.4.1）：回應時不做 CDN 改寫與背景驗證（上游已經做過）
    pub chained: bool,
    /// 同一個網站的 IPv6 明顯比 IPv4 差（3.7.0）：AAAA 與 HTTPS 的項目才有意義。寫進快取時互比算好（`Resolver::compare_v6`），
    /// 命中快取時只讀這個旗標
    pub v6_slow: AtomicBool,
    pub stored_at: Instant,
    pub expires_at: Instant,
    /// 寫入時的 TTL（自適應預取用）
    pub ttl: u32,
    last_access: AtomicU32,
    pub hits: AtomicU32,
    /// 上次更新失敗的時間（0.1 秒，相對 `stored_at`，加 1；0 = 沒有失敗過；3.7.0，[`Entry::failed_recently`]）
    failed_at: AtomicU32,
    /// 預取來的、還沒有人用到（3.7.0，[`Cache::prefetch_used`]）
    pub prefetched: AtomicBool,
}

/// 更新失敗之後，這段時間同一個鍵直接回舊答案、不再問上游（RFC 8767 的 failure recheck timer，建議 30 秒；3.7.0）
pub const FAIL_RECHECK: Duration = Duration::from_secs(30);

/// 記憶體控制縮快取時，通訊類網域加的分數（比任何單調時間都大：一定排在最後才淘汰）
const COMM_KEEP_BONUS: u64 = 1 << 40;

/// 記憶體控制縮快取時，查詢次數每多一倍加的分數（0.1 秒為單位：5 分鐘）
const HOT_BONUS_DS: u64 = 3000;

/// 開機預熱名單：同一個主網域最多幾筆（[`crate::stats::site_of`] 的規則：最後兩段、常見的二級網域三段）
pub const WARM_PER_SITE: usize = 8;
/// 開機預熱名單：至少命中幾次才收（第一次查是寫入、之後才算命中）
pub const WARM_MIN_HITS: u32 = 2;
/// 開機預熱名單：同一個託管平台（[`crate::stats::PLATFORM_SUFFIX`]，Public Suffix List 的 private 段）底下全部加起來最多幾筆（3.5.1）。
/// 平台底下每個名稱是不同的網站，各自照 [`WARM_PER_SITE`]；但這些平台大多對任何子網域都回答，外部探測用平台底下的隨機名稱、
/// 每個查幾次，就能塞滿 2,000 筆的名單。32 筆 ≈ 16 個網站的 A 與 AAAA，家裡常用的平台網站通常比這少；超過的只是開機時不預熱
pub const WARM_PER_PLATFORM: usize = 32;
/// 開機預熱名單：上一份名單裡的名稱，最後一次出現在名單裡（或這次開機有人查過）之後保留幾天（3.5.1，[`Cache::hot_merge_at`]）
pub const WARM_KEEP_DAYS: u32 = 7;

/// 預熱名單的一筆：鍵（`類型|名稱`）與最後一次出現的日子（UTC 的 Unix 日數；不知道是 [`UNKNOWN_DAY`]）
pub type HotName = (String, u32);
/// 不知道是哪一天出現的（3.5.0 以前的名單、系統時間還沒對時時寫的）：下一次對時之後寫出時當成那一天
pub const UNKNOWN_DAY: u32 = u32::MAX;

/// 開機預熱名單的共同過濾（寫出名單、讀進舊名單都用）：依原本的順序，同一個主網域最多 [`WARM_PER_SITE`] 筆、
/// 同一個託管平台底下最多 [`WARM_PER_PLATFORM`] 筆，重複的、格式不對的略過；`skip_special` 時特殊用途網域（RFC 6761，本機直接回答、不必預熱）也略過，最多 `n` 筆。
/// 3.5.0 以前的名單只要查過一次就收，外部探測每 10 秒查一個隨機子網域就塞滿整份名單，重新啟動時逐一重問上游
pub fn cap_per_site(keys: impl IntoIterator<Item = String>, n: usize, skip_special: bool) -> Vec<String> {
    cap_per_site_by(keys, |k| k, n, skip_special)
}

/// 同 [`cap_per_site`]，每一筆帶著別的資料（`key` 取出鍵）
pub fn cap_per_site_by<T>(items: impl IntoIterator<Item = T>, key: impl Fn(&T) -> &str, n: usize, skip_special: bool) -> Vec<T> {
    let mut per: HashMap<String, usize> = HashMap::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut platform = [0usize; crate::stats::PLATFORM_SUFFIX.len()];
    let mut out = Vec::new();
    for item in items {
        if out.len() >= n {
            break;
        }
        let k = key(&item);
        let Some((t, name)) = k.split_once('|') else { continue };
        if t.parse::<u16>().is_err() || name.is_empty() || (skip_special && crate::resolver::special_use(name).is_some()) {
            continue;
        }
        let site = crate::stats::site_key(name).unwrap_or(name);
        let p = crate::stats::platform_of(site);
        if p.is_some_and(|p| platform[p] >= WARM_PER_PLATFORM) {
            continue;
        }
        let c = per.entry(site.to_string()).or_insert(0);
        if *c >= WARM_PER_SITE || !seen.insert(k.to_string()) {
            continue;
        }
        *c += 1;
        if let Some(p) = p {
            platform[p] += 1;
        }
        out.push(item);
    }
    out
}

/// 單調時鐘（0.1 秒為單位，u32 可以撐 13 年）。32 位元 MIPS 沒有 64 位元原子操作，所以用 u32
fn mono_ds(base: Instant, t: Instant) -> u32 {
    (t.saturating_duration_since(base).as_millis() / 100).min(u32::MAX as u128) as u32
}

impl Entry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rcode: u16,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        class: Class,
        source: String,
        ttl: u32,
        fast: bool,
        ranked: Option<String>,
    ) -> Entry {
        let now = Instant::now();
        Entry {
            rcode,
            answers,
            authorities,
            class,
            source,
            blocked: None,
            blocked_bypass: None,
            v6_slow: AtomicBool::new(false),
            fast,
            ranked,
            baseline: None,
            chained: false,
            stored_at: now,
            expires_at: now + Duration::from_secs(ttl as u64),
            ttl,
            last_access: AtomicU32::new(0),
            hits: AtomicU32::new(0),
            failed_at: AtomicU32::new(0),
            prefetched: AtomicBool::new(false),
        }
    }

    /// 更新失敗、保留這份舊答案（3.7.0）：記在項目上，成功的更新會換掉整個項目，自然恢復
    pub fn note_failed(&self, now: Instant) {
        self.failed_at
            .store(mono_ds(self.stored_at, now).saturating_add(1), Ordering::Relaxed);
    }

    /// [`FAIL_RECHECK`] 以內更新失敗過：先不再問上游（沒失敗過時只有一次原子讀取）
    pub fn failed_recently(&self, now: Instant) -> bool {
        let t = self.failed_at.load(Ordering::Relaxed);
        t != 0 && u64::from(mono_ds(self.stored_at, now).saturating_sub(t - 1)) * 100 < FAIL_RECHECK.as_millis() as u64
    }

    /// 剩幾秒（負數 = 已過期幾秒）
    pub fn remaining(&self, now: Instant) -> f64 {
        if self.expires_at >= now {
            self.expires_at.duration_since(now).as_secs_f64()
        } else {
            -(now.duration_since(self.expires_at).as_secs_f64())
        }
    }

    pub fn approx_bytes(&self) -> usize {
        let rec = |r: &Record| r.name.len() + 48 + matches!(r.data, kuroshio_proto::RData::Raw(ref d) if !d.is_empty()) as usize * 32;
        160 + self.source.len()
            + self.blocked_bypass.as_ref().map_or(0, String::len)
            + self.answers.iter().map(rec).sum::<usize>()
            + self.authorities.iter().map(rec).sum::<usize>()
    }
}

pub struct Cache {
    map: HashMap<String, Arc<Entry>>,
    pub max: usize,
    base: Instant,
    /// 預取來的項目：有人用到的、換掉或清掉時還沒人用過的（3.7.0；重新載入時跟著快取走）
    prefetch_used: AtomicU32,
    prefetch_unused: AtomicU32,
}

impl Cache {
    pub fn new(max: usize) -> Cache {
        Cache {
            map: HashMap::new(),
            max: max.max(16),
            base: Instant::now(),
            prefetch_used: AtomicU32::new(0),
            prefetch_unused: AtomicU32::new(0),
        }
    }

    /// 預取有沒有用（3.7.0）：（有人用到, 換掉或清掉時還沒人用過）
    pub fn prefetch_used(&self) -> (u32, u32) {
        (
            self.prefetch_used.load(Ordering::Relaxed),
            self.prefetch_unused.load(Ordering::Relaxed),
        )
    }

    /// 要丟掉的項目裡，預取來、還沒人用過的
    fn note_dropped(&self, e: &Entry) {
        if e.prefetched.load(Ordering::Relaxed) {
            self.prefetch_unused.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 只留下 `keep` 的，丟掉的算進預取統計
    fn retain(&mut self, keep: impl Fn(&str, &Entry) -> bool) {
        let mut unused = 0;
        self.map.retain(|k, e| {
            let ok = keep(k, e);
            unused += u32::from(!ok && e.prefetched.load(Ordering::Relaxed));
            ok
        });
        self.prefetch_unused.fetch_add(unused, Ordering::Relaxed);
    }

    /// 一般查詢（類別 IN、沒有 DO / CD）的鍵
    pub fn key(qtype: u16, qname: &str) -> String {
        format!("{qtype}|{qname}")
    }

    /// 完整的鍵：類型、類別、DO（要不要 DNSSEC 記錄）、CD（不要上游驗證）都會改變答案，分開快取。
    /// 一般查詢維持 `類型|名稱`（開機預熱的名單、管理 API 都用這個格式）
    pub fn key_for(qtype: u16, qclass: u16, qname: &str, dnssec_ok: bool, cd: bool) -> String {
        if qclass == 1 && !dnssec_ok && !cd {
            return Self::key(qtype, qname);
        }
        format!(
            "{qtype}+{qclass}{}{}|{qname}",
            if dnssec_ok { "d" } else { "" },
            if cd { "c" } else { "" }
        )
    }

    /// 鍵裡的查詢類型
    pub fn key_qtype(key: &str) -> u16 {
        key.split(['|', '+']).next().and_then(|t| t.parse().ok()).unwrap_or(1)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 取出並記錄使用時間；回傳 (項目, 上次使用距今)
    pub fn get(&self, key: &str, now: Instant) -> Option<(Arc<Entry>, Duration)> {
        let e = self.map.get(key)?.clone();
        let now_ds = mono_ds(self.base, now);
        let last = e.last_access.swap(now_ds, Ordering::Relaxed);
        e.hits.fetch_add(1, Ordering::Relaxed);
        // 預取來的第一次被用到（過期之後才有人問的不算：那一次還是要再更新）
        if e.prefetched.load(Ordering::Relaxed) && e.expires_at > now {
            e.prefetched.store(false, Ordering::Relaxed);
            self.prefetch_used.fetch_add(1, Ordering::Relaxed);
        }
        Some((e, Duration::from_millis(now_ds.saturating_sub(last) as u64 * 100)))
    }

    pub fn peek(&self, key: &str) -> Option<Arc<Entry>> {
        self.map.get(key).cloned()
    }

    /// 寫入：快速回應不覆蓋還新鮮的完整結果。回傳實際在快取裡的項目
    pub fn insert(&mut self, key: String, e: Entry, now: Instant) -> Arc<Entry> {
        let old = self.map.get(&key);
        if e.fast {
            if let Some(o) = old {
                if !o.fast && o.expires_at > now {
                    return o.clone();
                }
            }
        }
        // 沿用舊項目的使用紀錄（prefetch 判斷要看「最近有沒有人用」）
        let last = old
            .map(|o| o.last_access.load(Ordering::Relaxed))
            .unwrap_or_else(|| mono_ds(self.base, now));
        let hits = old.map(|o| o.hits.load(Ordering::Relaxed)).unwrap_or(0);
        if let Some(o) = old {
            self.note_dropped(o);
        }
        e.last_access.store(last, Ordering::Relaxed);
        e.hits.store(hits, Ordering::Relaxed);
        let e = Arc::new(e);
        self.map.insert(key, e.clone());
        if self.map.len() > self.max + self.max / 10 {
            self.sweep(now, 0);
        }
        e
    }

    /// 同一次更新的後續寫入（快速回應之後的完整結果、背景補問合併後的；3.7.0）：預取的記號沿用，不算換掉
    pub fn insert_same(&mut self, key: String, e: Entry, now: Instant) -> Arc<Entry> {
        if let Some(o) = self.map.get(&key) {
            e.prefetched.store(o.prefetched.swap(false, Ordering::Relaxed), Ordering::Relaxed);
        }
        self.insert(key, e, now)
    }

    pub fn remove_where(&mut self, f: impl Fn(&str) -> bool) -> usize {
        let before = self.map.len();
        self.retain(|k, _| !f(k));
        before - self.map.len()
    }

    pub fn clear(&mut self) {
        self.retain(|_, _| false);
    }

    /// 重新載入設定時把整份快取交給下一輪（不複製）：取出後這裡變成空的
    pub fn take(&mut self) -> Cache {
        std::mem::replace(self, Cache::new(self.max))
    }

    /// 接手上一輪的快取。`recheck_cname` = 過濾規則可能變了：答案裡有 CNAME 的項目丟掉
    /// （「CNAME 指到被封鎖的網域」是寫入時判斷、存在項目裡的；查詢網域本身的封鎖每次查詢前都用新的過濾器判斷）。
    /// 上限變小時立刻縮到新上限。回傳接手了幾筆
    pub fn adopt(&mut self, old: Cache, recheck_cname: bool, now: Instant) -> usize {
        let max = self.max;
        *self = old;
        self.max = max;
        if recheck_cname {
            self.retain(|_, e| e.blocked.is_none() && !e.answers.iter().any(|r| r.rtype == kuroshio_proto::message::rtype::CNAME));
        }
        if self.map.len() > self.max {
            // 只依上限縮（過期的照 serve-stale 規則由定時清掃處理）
            self.sweep(now, 365 * 86400);
        }
        self.map.len()
    }

    /// 清掃：過期超過 stale 秒的刪掉；超過上限刪掉最久沒用的，降到 90%
    pub fn sweep(&mut self, now: Instant, stale_sec: u64) {
        let stale = Duration::from_secs(stale_sec);
        self.retain(|_, e| e.expires_at + stale >= now);
        if self.map.len() > self.max {
            let target = self.max * 9 / 10;
            let mut v: Vec<(u32, &String)> = self.map.iter().map(|(k, e)| (e.last_access.load(Ordering::Relaxed), k)).collect();
            let n = v.len() - target;
            // 只要分出最久沒用的 n 筆，不用全部排序；名稱也只複製要刪的（3.7.2）
            v.select_nth_unstable_by_key(n - 1, |x| x.0);
            let drop: Vec<String> = v[..n].iter().map(|x| x.1.clone()).collect();
            for k in drop {
                if let Some(e) = self.map.remove(&k) {
                    self.note_dropped(&e);
                }
            }
        }
    }

    /// 記憶體控制（規格 09）：縮到剩 `target` 筆，留下熱門的。
    /// 分數 = 上次使用時間 + 每多一倍的查詢次數加 5 分鐘：常用的名稱就算剛好幾分鐘沒人查也留著，
    /// 只查過一兩次、很久沒用的先刪。回傳（刪掉幾筆，估計釋出的 bytes）
    pub fn shed_to(&mut self, target: usize) -> (usize, usize) {
        if self.map.len() <= target {
            return (0, 0);
        }
        let score = |e: &Entry| {
            let hits = e.hits.load(Ordering::Relaxed);
            u64::from(e.last_access.load(Ordering::Relaxed)) + HOT_BONUS_DS * u64::from(32 - hits.leading_zeros())
        };
        // 通訊類網域（推播，3.5.0）與時間同步、連線偵測、地震速報（3.5.0 F11 的 `hold`）優先留下：分數加一個比任何時間都大的值
        // （記憶體控制縮快取時才算，不在查詢路徑上）
        let comm = |k: &str| kuroshio_net::comm::flags_of(k.rsplit('|').next().unwrap_or(k)).hold;
        let mut v: Vec<(u64, &String)> = self
            .map
            .iter()
            .map(|(k, e)| (score(e) + if comm(k) { COMM_KEEP_BONUS } else { 0 }, k))
            .collect();
        let n = v.len() - target;
        v.select_nth_unstable_by_key(n - 1, |x| x.0);
        let drop: Vec<String> = v[..n].iter().map(|x| x.1.clone()).collect();
        let mut bytes = 0;
        for k in drop {
            if let Some(e) = self.map.remove(&k) {
                self.note_dropped(&e);
                bytes += k.len() + 48 + e.approx_bytes();
            }
        }
        self.map.shrink_to_fit();
        (n, bytes)
    }

    /// 開機預熱的名單（規格 06 第 1.2 節）：最多 n 個鍵，只列一般查詢（預熱只會重問 `類型|名稱`）。
    ///
    /// - 只收正常有答案的（[`Class::Ok`]、不是 CNAME 被擋）：不存在、沒有這個類型、被擋、失敗、拒絕的重問也沒用
    /// - 至少命中 [`WARM_MIN_HITS`] 次：只查過一次的一次性網域（外部探測每次換一個隨機子網域）不收
    /// - 依「命中次數 ÷（1 + 上次使用距今幾小時）」排：常用、最近還在用的在前
    /// - 同一個主網域最多 [`WARM_PER_SITE`] 筆、同一個託管平台底下最多 [`WARM_PER_PLATFORM`] 筆（[`cap_per_site`]）
    ///
    /// 每 10 分鐘與關機時各算一次（背景），不在查詢路徑上
    pub fn hot_keys(&self, n: usize) -> Vec<String> {
        self.hot_keys_at(n, Instant::now())
    }

    /// 同 [`Cache::hot_keys`]，時間由呼叫端給（測試用）
    pub fn hot_keys_at(&self, n: usize, now: Instant) -> Vec<String> {
        // 特殊用途網域在本機回答時根本不會進快取；關掉時照一般網域
        cap_per_site(self.hot_ranked(now).into_iter().cloned(), n, false)
    }

    /// 寫出的預熱名單（3.5.1）：這次開機的（[`Cache::hot_keys`] 的規則）在前，接著是上一份名單 `prev` 裡還沒太舊的，
    /// 總數、同一個主網域、同一個平台的上限照舊（[`cap_per_site_by`]）。以前只收這次開機的，重新啟動之間用戶端查得少，
    /// 名單就一路縮小（Windows 測試機重新載入幾次之後只剩 1 個網域）。
    ///
    /// 上一份名單裡的：
    /// - 最後一次出現超過 [`WARM_KEEP_DAYS`] 天的不留（會衰退，不會永遠留著）；
    /// - 這次開機有人查過（命中 1 次以上；開機預熱自己查的不算）的記成今天；
    /// - 快取裡現在是不存在、被擋、失敗的不留；
    /// - 依最後出現的日子排（新的在前），同一天的照上一份的順序。
    ///
    /// `today`：UTC 的 Unix 日數；系統時間還沒對時（沒有 RTC 的路由器開機時是 1970 年）時是 None：
    /// 不衰退、上一份的日子照舊，這次開機的記成 [`UNKNOWN_DAY`]（對時之後下一次寫出時當成那一天）。
    /// 每 10 分鐘與關機時各算一次（背景），不在查詢路徑上
    pub fn hot_merge_at(&self, n: usize, prev: &[HotName], today: Option<u32>, now: Instant) -> Vec<HotName> {
        let stamp = today.unwrap_or(UNKNOWN_DAY);
        let cur = self.hot_ranked(now).into_iter().map(|k| (k.clone(), stamp));
        // 不知道日子的當成今天；比今天晚的（時鐘被調回去）也當成今天
        let day = |d: u32| today.map_or(d, |t| d.min(t));
        let mut old: Vec<HotName> = prev
            .iter()
            .filter(|(_, d)| today.is_none_or(|t| t.saturating_sub(day(*d)) <= WARM_KEEP_DAYS))
            .filter_map(|(k, d)| match self.map.get(k) {
                Some(e) if e.class != Class::Ok || e.blocked.is_some() => None,
                Some(e) if e.hits.load(Ordering::Relaxed) > 0 => Some((k.clone(), stamp)),
                _ => Some((k.clone(), day(*d))),
            })
            .collect();
        old.sort_by_key(|x| std::cmp::Reverse(x.1));
        cap_per_site_by(cur.chain(old), |x| &x.0, n, false)
    }

    /// 這次開機的預熱候選，依分數排好（還沒套上限）
    fn hot_ranked(&self, now: Instant) -> Vec<&String> {
        let now_ds = mono_ds(self.base, now);
        // 分數用整數算（MT7621 沒有浮點運算單元）：命中次數 × 1 小時 ÷（1 小時 + 上次使用距今），0.1 秒為單位
        const HOUR_DS: u64 = 36_000;
        let mut v: Vec<(&String, u64)> = self
            .map
            .iter()
            .filter(|(k, _)| !k.split('|').next().unwrap_or("").contains('+'))
            .filter(|(_, e)| e.class == Class::Ok && e.blocked.is_none())
            .filter_map(|(k, e)| {
                let hits = e.hits.load(Ordering::Relaxed);
                if hits < WARM_MIN_HITS {
                    return None;
                }
                let age = u64::from(now_ds.saturating_sub(e.last_access.load(Ordering::Relaxed)));
                Some((k, u64::from(hits) * HOUR_DS * 16 / (HOUR_DS + age)))
            })
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        v.into_iter().map(|x| x.0).collect()
    }

    pub fn approx_bytes(&self) -> usize {
        self.map.iter().map(|(k, e)| k.len() + 48 + e.approx_bytes()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn entry(ttl: u32, fast: bool) -> Entry {
        Entry::new(
            0,
            vec![Record::a("a.test", ttl, Ipv4Addr::new(1, 2, 3, 4))],
            vec![],
            Class::Ok,
            "up".into(),
            ttl,
            fast,
            None,
        )
    }

    /// 3.7.0：更新失敗之後 30 秒內不再問；時間到了、或換成新的答案就恢復
    #[test]
    fn failed_entry_rechecks_after_30s() {
        let e = entry(1, false);
        let t = e.stored_at;
        let s = |n: u64| t + Duration::from_secs(n);
        assert!(!e.failed_recently(s(5)), "沒失敗過");
        e.note_failed(s(5));
        assert!(e.failed_recently(s(5)) && e.failed_recently(s(34)));
        assert!(!e.failed_recently(s(36)), "30 秒後再試一次");
        e.note_failed(s(36));
        assert!(e.failed_recently(s(60)));
        assert!(!entry(1, false).failed_recently(s(60)), "成功換上新的項目：記號不會留著");
    }

    /// 3.7.0：預取來的項目第一次被用到算有用；換掉、清掉、過期之後才有人問的算沒用到；同一次更新的後續寫入不重複算
    #[test]
    fn prefetch_usefulness_is_counted_once() {
        let now = Instant::now();
        let mut c = Cache::new(100);
        let pre = |ttl: u32, fast: bool| {
            let e = entry(ttl, fast);
            e.prefetched.store(true, Ordering::Relaxed);
            e
        };
        c.insert("1|a.example.com".into(), pre(300, false), now);
        c.get("1|a.example.com", now);
        c.get("1|a.example.com", now);
        assert_eq!(c.prefetch_used(), (1, 0), "只算第一次");
        c.insert("1|a.example.com".into(), entry(300, false), now);
        assert_eq!(c.prefetch_used(), (1, 0), "用過的換掉不算沒用到");
        // 沒人用過就換掉、清掉、過期清掃
        c.insert("1|a.example.com".into(), pre(300, false), now);
        c.insert("1|a.example.com".into(), pre(300, false), now);
        assert_eq!(c.prefetch_used(), (1, 1));
        c.remove_where(|k| k == "1|a.example.com");
        assert_eq!(c.prefetch_used(), (1, 2));
        c.insert("1|b.example.com".into(), pre(10, false), now);
        c.get("1|b.example.com", now + Duration::from_secs(20));
        c.sweep(now + Duration::from_secs(20), 0);
        assert_eq!(c.prefetch_used(), (1, 3), "過期之後才有人問：不算有用");
        // 快速回應 → 完整結果 → 背景補問合併：同一次更新
        c.insert("1|c.example.com".into(), pre(300, true), now);
        c.insert_same("1|c.example.com".into(), entry(300, false), now);
        assert_eq!(c.prefetch_used(), (1, 3));
        c.get("1|c.example.com", now);
        c.insert_same("1|c.example.com".into(), entry(300, false), now);
        c.get("1|c.example.com", now);
        assert_eq!(c.prefetch_used(), (2, 3));
        // 重新載入接手：累計跟著走
        let mut n = Cache::new(100);
        n.adopt(c.take(), false, now);
        assert_eq!(n.prefetch_used(), (2, 3));
    }

    /// 3.5.0 B6：記憶體控制縮快取時，通訊類網域（推播）優先留下
    #[test]
    fn shed_keeps_comm_entries_first() {
        let now = Instant::now();
        let mut c = Cache::new(100);
        let comm = format!("1|gw.{}", kuroshio_net::comm::COMM_SUFFIXES[0].0);
        c.insert(comm.clone(), entry(300, false), now);
        for i in 0..20 {
            let k = format!("1|n{i}.example.com");
            let e = c.insert(k, entry(300, false), now);
            // 其他的都比較熱門、比較晚用到
            e.hits.store(100, Ordering::Relaxed);
        }
        c.shed_to(1);
        assert_eq!(c.len(), 1);
        assert!(c.peek(&comm).is_some(), "通訊類網域留下");
    }

    /// 3.5.0 F11：記憶體控制縮快取時，`hold` 的類別（推播、時間同步、連線偵測、地震速報）先留；憑證撤銷、系統更新照一般規則
    #[test]
    fn floor_keeps_hold_kinds_first() {
        use kuroshio_net::comm::{set_test_entries, CommKind, TEST_ENTRIES};
        set_test_entries(TEST_ENTRIES);
        let now = Instant::now();
        let mut c = Cache::new(100);
        let key = |k: CommKind| {
            let s = TEST_ENTRIES.iter().find(|x| x.1 == k).unwrap().0;
            format!("1|gw.{s}")
        };
        for k in [
            CommKind::Ntp,
            CommKind::NetCheck,
            CommKind::Revocation,
            CommKind::Update,
            CommKind::Quake,
        ] {
            c.insert(key(k), entry(300, false), now);
        }
        for i in 0..20 {
            let e = c.insert(format!("1|n{i}.example.com"), entry(300, false), now);
            e.hits.store(100, Ordering::Relaxed);
        }
        c.shed_to(3);
        assert_eq!(c.len(), 3);
        for k in [CommKind::Ntp, CommKind::NetCheck, CommKind::Quake] {
            assert!(c.peek(&key(k)).is_some(), "{k:?} 留下");
        }
        assert!(c.peek(&key(CommKind::Revocation)).is_none());
        assert!(c.peek(&key(CommKind::Update)).is_none());
    }

    #[test]
    fn handover_keeps_entries_and_drops_cname_when_filter_changed() {
        let now = Instant::now();
        let mut old = Cache::new(100);
        old.insert("1|a.test".into(), entry(300, false), now);
        let mut c = entry(300, false);
        c.answers.insert(
            0,
            Record {
                name: "cdn.test".into(),
                rtype: kuroshio_proto::message::rtype::CNAME,
                class: 1,
                ttl: 300,
                data: kuroshio_proto::message::RData::Name("edge.example".into()),
            },
        );
        old.insert("1|cdn.test".into(), c, now);
        let mut blocked = entry(300, false);
        blocked.blocked = Some("ads");
        old.insert("1|b.test".into(), blocked, now);
        // 設定沒變：全部接手，使用紀錄也在
        let mut src = old;
        let moved = src.take();
        assert!(src.is_empty());
        let mut n = Cache::new(100);
        let hits_before = moved.peek("1|a.test").unwrap().hits.load(Ordering::Relaxed);
        assert_eq!(n.adopt(moved, false, now), 3);
        assert_eq!(n.peek("1|a.test").unwrap().hits.load(Ordering::Relaxed), hits_before);
        // 過濾設定變了：有 CNAME（或 CNAME 被封鎖）的丟掉
        let moved = n.take();
        let mut m = Cache::new(100);
        assert_eq!(m.adopt(moved, true, now), 1);
        assert!(m.peek("1|a.test").is_some() && m.peek("1|cdn.test").is_none());
        // 新的上限比較小：立刻縮
        let mut big = Cache::new(100);
        for i in 0..100 {
            big.insert(format!("1|n{i}.test"), entry(300, false), now);
        }
        let mut small = Cache::new(20);
        assert!(small.adopt(big.take(), false, now) <= 20);
        assert_eq!(small.max, 20);
    }

    #[test]
    fn fast_does_not_replace_fresh_full_result() {
        let mut c = Cache::new(100);
        let now = Instant::now();
        c.insert("1|a.test".into(), entry(60, false), now);
        let kept = c.insert("1|a.test".into(), entry(10, true), now);
        assert!(!kept.fast);
        let replaced = c.insert("1|a.test".into(), entry(60, false), now);
        assert!(!replaced.fast);
    }

    #[test]
    fn sweep_stale_and_lru() {
        let mut c = Cache::new(20);
        let t0 = Instant::now();
        for i in 0..20 {
            c.insert(format!("1|n{i}.test"), entry(60, false), t0);
        }
        // 讓前 10 筆最近被用過
        for i in 0..10 {
            c.get(&format!("1|n{i}.test"), t0 + Duration::from_secs(5));
        }
        for i in 20..23 {
            c.insert(format!("1|n{i}.test"), entry(60, false), t0 + Duration::from_secs(6));
        }
        c.sweep(t0 + Duration::from_secs(6), 0);
        assert_eq!(c.len(), 18, "超過上限降到 90%");
        assert!(c.peek("1|n0.test").is_some(), "最近用過的保留");
        // 過期 + stale 時間之後才刪
        c.sweep(t0 + Duration::from_secs(61 + 30), 60);
        assert_eq!(c.len(), 18);
        c.sweep(t0 + Duration::from_secs(61 + 61), 60);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn shed_keeps_hot_entries() {
        // 記憶體控制：縮到 10 筆時，常用的（查很多次）就算比較久沒用也留著；只查過一次的先刪
        let mut c = Cache::new(1000);
        let t0 = Instant::now();
        for i in 0..100 {
            c.insert(format!("1|n{i}.test"), entry(600, false), t0);
        }
        // n0–n4：熱門（各查 64 次），之後就沒人查
        for i in 0..5 {
            for _ in 0..64 {
                c.get(&format!("1|n{i}.test"), t0 + Duration::from_secs(1));
            }
        }
        // n50–n99：比較晚查過一次
        for i in 50..100 {
            c.get(&format!("1|n{i}.test"), t0 + Duration::from_secs(120));
        }
        let (removed, bytes) = c.shed_to(10);
        assert_eq!((removed, c.len()), (90, 10));
        assert!(bytes > 90 * 100, "{bytes}");
        for i in 0..5 {
            assert!(c.peek(&format!("1|n{i}.test")).is_some(), "熱門的 n{i} 要留著");
        }
        // 其餘 5 筆是最近用過的
        let recent = (50..100).filter(|i| c.peek(&format!("1|n{i}.test")).is_some()).count();
        assert_eq!(recent, 5);
        assert_eq!(c.shed_to(10), (0, 0), "已經在目標以下");
    }

    #[test]
    fn keys() {
        assert_eq!(Cache::key(1, "a.test"), "1|a.test");
        assert_eq!(Cache::key_for(1, 1, "a.test", false, false), "1|a.test");
        assert_eq!(Cache::key_for(1, 1, "a.test", true, false), "1+1d|a.test");
        assert_eq!(Cache::key_for(28, 1, "a.test", true, true), "28+1dc|a.test");
        assert_eq!(Cache::key_for(16, 3, "version.bind", false, false), "16+3|version.bind");
        for k in ["1|a.test", "1+1d|a.test", "1+3|a|b"] {
            assert_eq!(Cache::key_qtype(k), 1);
        }
        assert_eq!(Cache::key_qtype("28+1dc|a.test"), 28);
        // 預熱名單只列一般查詢
        let mut c = Cache::new(100);
        let now = Instant::now();
        for k in ["1|a.example.com", "1+1d|a.example.com", "16+3|a.example.com"] {
            c.insert(k.into(), entry(60, false), now);
            c.get(k, now);
            c.get(k, now);
        }
        assert_eq!(c.hot_keys(10), vec!["1|a.example.com"]);
    }

    fn with_class(class: Class) -> Entry {
        let mut e = entry(300, false);
        e.class = class;
        e
    }

    /// 3.5.1：預熱名單不收一次性網域、否定與錯誤的答案，同一個主網域最多 8 筆，最近用過的在前
    #[test]
    fn hot_keys_skip_one_shot_negative_and_cap_per_site() {
        let mut c = Cache::new(10_000);
        let t0 = Instant::now();
        // 外部探測：同一個網域底下 200 個隨機子網域，每個都被查了好幾次（最壞情況）
        for i in 0..200 {
            let k = format!("1|r{i:03}x.example.com");
            c.insert(k.clone(), entry(300, false), t0);
            for _ in 0..5 {
                c.get(&k, t0);
            }
        }
        // 只查過一次（命中 0）、命中 1 次的不收
        c.insert("1|once.example.net".into(), entry(300, false), t0);
        c.insert("1|twice.example.net".into(), entry(300, false), t0);
        c.get("1|twice.example.net", t0);
        // 否定、錯誤、被擋的答案不收
        for (name, class) in [
            ("nx.example.net", Class::NxDomain),
            ("nodata.example.net", Class::NoData),
            ("refused.example.net", Class::Refused),
            ("servfail.example.net", Class::ServFail),
            ("sinkhole.example.net", Class::Blocked),
            ("err.example.net", Class::Error),
        ] {
            let k = format!("1|{name}");
            c.insert(k.clone(), with_class(class), t0);
            c.get(&k, t0);
            c.get(&k, t0);
        }
        let mut b = entry(300, false);
        b.blocked = Some("ads");
        c.insert("1|cname-blocked.example.net".into(), b, t0);
        c.get("1|cname-blocked.example.net", t0);
        c.get("1|cname-blocked.example.net", t0);
        // 真正常用的：www 查 4 次但很久沒用，api 查 3 次剛剛才用
        c.insert("1|www.example.net".into(), entry(300, false), t0);
        for _ in 0..4 {
            c.get("1|www.example.net", t0);
        }
        c.insert("28|api.example.org".into(), entry(300, false), t0);
        for _ in 0..3 {
            c.get("28|api.example.org", t0 + Duration::from_secs(4 * 3600));
        }
        let keys = c.hot_keys_at(2000, t0 + Duration::from_secs(4 * 3600));
        let probe = keys.iter().filter(|k| k.ends_with(".example.com")).count();
        assert_eq!(probe, WARM_PER_SITE, "同一個主網域最多 8 筆：{keys:?}");
        for k in keys.iter().filter(|k| !k.ends_with(".example.com")) {
            assert!(["1|www.example.net", "28|api.example.org"].contains(&k.as_str()), "{k}");
        }
        assert_eq!(keys.len(), WARM_PER_SITE + 2);
        // 依最近使用加權：4 小時沒用的 www（4 ÷ 5）排在剛用過的 api（3 ÷ 1）後面
        let pos = |k: &str| keys.iter().position(|x| x == k).unwrap();
        assert!(pos("28|api.example.org") < pos("1|www.example.net"), "{keys:?}");
        assert_eq!(c.hot_keys(3).len(), 3, "最多 n 筆");
    }

    /// 3.5.1 升級遷移：讀進舊版寫的名單（只有鍵）也套同樣的上限，重複與格式不對的略過
    #[test]
    fn cap_per_site_filters_old_lists() {
        let mut old: Vec<String> = (0..1878).map(|i| format!("1|p{i:04}abcdefgh.example.com")).collect();
        old.extend(
            [
                "1|www.example.net",
                "28|www.example.net",
                "1|www.example.net",
                "x|bad.example.net",
                "nopipe",
            ]
            .map(String::from),
        );
        old.extend((0..10).map(|i| format!("1|s{i}.shop.example.com.tw")));
        let kept = cap_per_site(old, usize::MAX, true);
        assert_eq!(kept.iter().filter(|k| k.ends_with(".example.com")).count(), WARM_PER_SITE);
        assert_eq!(
            kept.iter().filter(|k| k.ends_with(".example.com.tw")).count(),
            WARM_PER_SITE,
            "常見二級網域算三段"
        );
        assert_eq!(kept.iter().filter(|k| k.contains("www.example.net")).count(), 2, "重複的只留一筆");
        assert!(!kept.iter().any(|k| k.contains("bad") || k == "nopipe"));
        assert_eq!(cap_per_site(kept.clone(), 3, true).len(), 3);
        // 特殊用途網域：本機回答時不預熱，關掉時照一般網域
        let special = vec![
            "1|a.test".to_string(),
            "1|b.invalid".into(),
            "28|localhost".into(),
            "1|a.example.com".into(),
        ];
        assert_eq!(cap_per_site(special.clone(), 10, true), vec!["1|a.example.com"]);
        assert_eq!(cap_per_site(special, 10, false).len(), 4);
    }

    /// 3.5.1（D3 R4）：託管平台（PSL 的 private 段）底下每個名稱是不同的網站，各自照「同一個主網域最多 8 筆」；
    /// 但同一個平台底下全部加起來最多 [`WARM_PER_PLATFORM`] 筆，隨機名稱塞不滿名單。別的平台、一般網域不受影響
    #[test]
    fn cap_per_site_limits_each_platform() {
        let plat = crate::stats::PLATFORM_SUFFIX;
        let (a, b) = (plat[0], plat[1]);
        // 平台底下的網站各自是主網域：同一個網站最多 8 筆，平台本身也是一般的主網域
        let one = (0..12).map(|i| format!("1|s{i}.site.{a}")).collect::<Vec<_>>();
        assert_eq!(cap_per_site(one, usize::MAX, true).len(), WARM_PER_SITE);
        assert_eq!(crate::stats::platform_of(&format!("site.{a}")), Some(0));
        assert_eq!(crate::stats::platform_of(a), None, "平台本身不算在平台底下");
        assert_eq!(crate::stats::platform_of("example.com"), None);
        assert_eq!(crate::stats::platform_of("example.com.tw"), None, "常見二級網域不是託管平台");
        // 家裡常用的：平台底下 10 個網站、各有 A 與 AAAA，全部留著
        let mut keys: Vec<String> = Vec::new();
        for i in 0..10 {
            keys.push(format!("1|home{i}.{a}"));
            keys.push(format!("28|home{i}.{a}"));
        }
        // 外部探測：同一個平台底下 2,000 個隨機名稱（每個都命中好幾次，排在後面）
        keys.extend((0..2000).map(|i| format!("1|r{i:04}qwxz.{a}")));
        // 另一個平台、很多個一般網站（保留的 .example 頂級網域）、同一個網站很多名稱照常
        keys.extend((0..5).map(|i| format!("1|other{i}.{b}")));
        keys.extend((0..40).map(|i| format!("1|www.s{i}.example")));
        keys.extend((0..40).map(|i| format!("1|s{i}.example.net")));
        // `.example` 是特殊用途網域：這裡照一般網域算（skip_special = false）
        let kept = cap_per_site(keys, 2000, false);
        let under = |p: &str| kept.iter().filter(|k| k.ends_with(&format!(".{p}"))).count();
        assert_eq!(under(a), WARM_PER_PLATFORM, "同一個平台底下最多 {WARM_PER_PLATFORM} 筆");
        assert_eq!(kept.iter().filter(|k| k.contains("|home")).count(), 20, "常用的在前、全部留著");
        assert_eq!(under(b), 5, "別的平台不受影響");
        assert_eq!(kept.iter().filter(|k| k.ends_with(".example")).count(), 40, "一般網站不受影響");
        assert_eq!(kept.iter().filter(|k| k.ends_with(".example.net")).count(), WARM_PER_SITE);
        assert_eq!(kept.len(), WARM_PER_PLATFORM + 5 + 40 + WARM_PER_SITE);
    }

    /// 3.5.1（Windows 測試機 W2：重新啟動幾次之後名單只剩 1 個網域）：寫出的預熱名單跟上一份合併。
    /// 這次開機的在前；上一份裡 7 天內出現過的接在後面，新的在前；這次有人查過的記成今天；
    /// 超過 7 天的、快取裡現在是否定答案的不留；總數與同一個主網域的上限照舊；不查就會衰退
    #[test]
    fn hot_names_merge_with_previous_list() {
        let t0 = Instant::now();
        let today = 20_000u32;
        let mut c = Cache::new(100);
        let hit = |c: &mut Cache, k: &str, n: usize| {
            c.insert(k.into(), entry(300, false), t0);
            for _ in 0..n {
                c.get(k, t0);
            }
        };
        hit(&mut c, "1|a.example.com", 3);
        // 這次開機只查過 1 次（不夠進這次的名單，但算「有人用」）
        hit(&mut c, "1|used.example.org", 1);
        // 開機預熱自己查的（命中 0）：照上一份的日子
        hit(&mut c, "1|warm.example.org", 0);
        c.insert("1|nx.example.org".into(), with_class(Class::NxDomain), t0);
        let p = |k: &str, d: u32| (k.to_string(), d);
        let prev = vec![
            p("1|b.example.com", today - 1),
            p("1|a.example.com", today - 3),
            p("1|c.example.net", today - 7),
            p("1|old.example.net", today - 8),
            p("1|used.example.org", today - 5),
            p("1|warm.example.org", today - 2),
            p("1|nx.example.org", today - 1),
            p("1|legacy.example.org", UNKNOWN_DAY),
        ];
        let m = c.hot_merge_at(100, &prev, Some(today), t0);
        assert_eq!(
            m,
            vec![
                p("1|a.example.com", today),
                p("1|used.example.org", today),
                p("1|legacy.example.org", today),
                p("1|b.example.com", today - 1),
                p("1|warm.example.org", today - 2),
                p("1|c.example.net", today - 7),
            ]
        );
        // 總數上限：這次開機的優先
        assert_eq!(c.hot_merge_at(2, &prev, Some(today), t0), m[..2].to_vec());
        // 同一個主網域最多 8 筆：這次開機的先佔
        let mut c2 = Cache::new(100);
        for i in 0..8 {
            hit(&mut c2, &format!("1|n{i}.example.com"), 2);
        }
        let m2 = c2.hot_merge_at(100, &[p("1|z.example.com", today), p("1|z.example.net", today)], Some(today), t0);
        assert_eq!(m2.iter().filter(|x| x.0.ends_with(".example.com")).count(), WARM_PER_SITE);
        assert!(!m2.iter().any(|x| x.0 == "1|z.example.com") && m2.iter().any(|x| x.0 == "1|z.example.net"));
        // 之後都沒人查（新開機、快取是空的）：7 天內照留，超過就衰退
        let empty = Cache::new(100);
        let later = empty.hot_merge_at(100, &m, Some(today + 6), t0);
        assert_eq!(later, m[..4].to_vec(), "最後出現超過 7 天的不留");
        assert!(empty.hot_merge_at(100, &later, Some(today + 8), t0).is_empty(), "全部超過 7 天");
        // 系統時間還沒對時：不衰退，這次開機的記成不知道哪一天
        let m3 = c.hot_merge_at(100, &prev, None, t0);
        assert_eq!(m3[0], p("1|a.example.com", UNKNOWN_DAY));
        assert!(m3.contains(&p("1|old.example.net", today - 8)), "沒對時不丟：{m3:?}");
    }

    #[test]
    fn remaining_and_hits() {
        let mut c = Cache::new(10);
        let t0 = Instant::now();
        c.insert("1|a.test".into(), entry(10, false), t0);
        let (e, _) = c.get("1|a.test", t0).unwrap();
        assert!(e.remaining(t0 + Duration::from_secs(4)) > 5.0);
        assert!(e.remaining(t0 + Duration::from_secs(15)) < -4.0);
        assert_eq!(e.hits.load(Ordering::Relaxed), 1);
    }
}
