//! 查詢紀錄（3.5.0，規格 11 C4；3.6.8 擴充）：管理介面看最近的查詢（網域、類型、來源、結果、延遲、答案來源、
//! 回給用戶端的答案），用來除錯。
//!
//! - **只在記憶體**：不寫磁碟、不進備份、不給公開頁、不傳給上游／下游／好友。除錯資料不遮任何東西（3.6.8）。
//! - **三種開法**：
//!   - 暫時開啟：最長 60 分鐘，到時間自動關閉並釋放；筆數 `system.queryLogRing`，小記憶體再收緊。
//!   - 一律保留（`log.queryLog`，3.6.8）：保留 `log.queryLogMinutes` 分鐘（1～1440），筆數依實體記憶體
//!     （[`keep_capacity`]）；記憶體吃緊時縮小（[`QueryLog::shrink`]），恢復後長回來（[`QueryLog::regrow`]）。
//!   - 「出問題了」標記（3.6.8）：鎖住標記前後的紀錄（預設各 30 分鐘、保留 48 小時），見 [`QueryLog::mark_create`]。
//! - **重複合併**（3.6.8）：同一個來源、網域、類型、結果、答案，在 [`MERGE_SECS`] 秒內重複的合併成一筆，記次數。
//! - **查詢絕不等這把鎖**：寫入用 `try_lock()`，拿不到就丟掉這一筆、累加 `dropped`。主紀錄寫入時不配置
//!   （緩衝在開啟時一次配好，每筆是固定大小的結構）；標記進行中時，複製一份進標記（有筆數上限）。
//! - 32 位元：時間用 `u32` 秒，計數器用 `AtomicU32`。

use kuroshio_cdn::Check;
use kuroshio_proto::message::{rtype, RData, Record};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// 網域最多記幾個位元組（超過截斷）
const NAME_MAX: usize = 80;
/// 答案來源（上游網址；擋掉時是「分類：規則」）最多記幾個位元組（超過截斷）
const SRC_MAX: usize = 64;
/// 每筆最多記幾個答案 IP（其餘只記總數）
pub const ANS_MAX: usize = 4;
/// 暫時開啟最長幾分鐘
pub const MAX_MINUTES: u32 = 60;
/// 一律保留：最長、預設幾分鐘
pub const KEEP_MAX_MINUTES: u32 = 1440;
pub const KEEP_DEFAULT_MINUTES: u32 = 120;
/// 一次最多讀幾筆（一鍵複製「這個區間的全部」也是這個上限）
pub const READ_MAX: usize = 5000;
/// 重複合併：幾秒內
pub const MERGE_SECS: u32 = 2;
/// 重複合併：往回看幾筆
const MERGE_LOOKBACK: usize = 4;
/// 記憶體吃緊時主紀錄最少留幾筆
pub const SHRINK_FLOOR: usize = 1000;
/// 標記：前後最長幾分鐘、預設幾分鐘
pub const MARK_SIDE_MAX: u32 = 120;
pub const MARK_SIDE_DEFAULT: u32 = 30;
/// 標記：保留最短、最長、預設幾小時
pub const MARK_KEEP_MIN_H: u32 = 1;
pub const MARK_KEEP_MAX_H: u32 = 168;
pub const MARK_KEEP_DEFAULT_H: u32 = 48;
/// 標記附註最多幾個字元
const NOTE_MAX: usize = 100;

/// 這一筆是怎麼回答的
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// 快取命中
    Hit = 0,
    /// 問了上游
    Miss = 1,
    /// 過濾擋掉
    Blocked = 2,
    /// 快取過期的舊資料（serve-stale）
    Stale = 3,
    /// 自訂對應（3.7.0）：自訂網域對應（`rewrites`）與自訂規則的 `$dnsrewrite`
    Rewrite = 4,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Hit => "hit",
            Kind::Miss => "miss",
            Kind::Blocked => "blocked",
            Kind::Stale => "stale",
            Kind::Rewrite => "rewrite",
        }
    }
    fn from_u8(v: u8) -> Kind {
        match v {
            0 => Kind::Hit,
            2 => Kind::Blocked,
            3 => Kind::Stale,
            4 => Kind::Rewrite,
            _ => Kind::Miss,
        }
    }
}

/// 旗標：來源是 IPv6
const F_V6: u8 = 1;
/// 旗標：CDN 換過答案（`orig` 是換之前的第一個 IP）
const F_SWAP: u8 = 2;
/// 旗標：`orig` 是 IPv6
const F_ORIG6: u8 = 4;
/// 旗標：答案經過 CNAME
const F_CNAME: u8 = 8;

/// 固定大小的一筆（約 270 bytes）
#[derive(Clone, Copy)]
struct Rec {
    at: u32,
    /// 重複合併時最後一次的時間
    last: u32,
    /// 回給用戶端的 TTL（第一筆答案）
    ttl: u32,
    qtype: u16,
    ms: u16,
    /// 合併了幾次（1 = 沒有重複）
    rep: u16,
    rcode: u8,
    kind: u8,
    flags: u8,
    name_len: u8,
    src_len: u8,
    /// 答案裡 A／AAAA 的總數（可能比記下的多）
    n_ans: u8,
    /// 第 i 個答案是 IPv6 的位元
    ans_v6: u8,
    /// CDN 換不換的依據（[`Check`]，3.6.9；用原本補齊的空位，每筆大小不變）
    check: u8,
    client: [u8; 16],
    name: [u8; NAME_MAX],
    src: [u8; SRC_MAX],
    ans: [[u8; 16]; ANS_MAX],
    orig: [u8; 16],
}

const EMPTY: Rec = Rec {
    at: 0,
    last: 0,
    ttl: 0,
    qtype: 0,
    ms: 0,
    rep: 0,
    rcode: 0,
    kind: 0,
    flags: 0,
    name_len: 0,
    src_len: 0,
    n_ans: 0,
    ans_v6: 0,
    check: 0,
    client: [0; 16],
    name: [0; NAME_MAX],
    src: [0; SRC_MAX],
    ans: [[0; 16]; ANS_MAX],
    orig: [0; 16],
};

/// 每筆佔多少位元組（狀態頁與文件用）
pub const REC_BYTES: usize = std::mem::size_of::<Rec>();

/// 把字串的前面幾個位元組（在字元邊界截斷）複製進陣列的 `off` 之後，不配置；回傳複製後的總長度
fn copy_at(dst: &mut [u8], off: usize, s: &str) -> usize {
    let room = dst.len().saturating_sub(off);
    let mut n = s.len().min(room);
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    dst[off..off + n].copy_from_slice(&s.as_bytes()[..n]);
    off + n
}

fn put_ip(dst: &mut [u8; 16], ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            *dst = [0; 16];
            dst[..4].copy_from_slice(&v.octets());
            false
        }
        IpAddr::V6(v) => {
            *dst = v.octets();
            true
        }
    }
}

fn get_ip(b: &[u8; 16], v6: bool) -> IpAddr {
    if v6 {
        IpAddr::from(*b)
    } else {
        IpAddr::from([b[0], b[1], b[2], b[3]])
    }
}

fn rec_addr(r: &Record) -> Option<IpAddr> {
    match &r.data {
        RData::A(a) => Some(IpAddr::V4(*a)),
        RData::Aaaa(a) => Some(IpAddr::V6(*a)),
        _ => None,
    }
}

impl Rec {
    fn name(&self) -> &str {
        std::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
    fn src(&self) -> &str {
        std::str::from_utf8(&self.src[..self.src_len as usize]).unwrap_or("")
    }
    fn client(&self) -> IpAddr {
        get_ip(&self.client, self.flags & F_V6 != 0)
    }
    fn answers(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let n = (self.n_ans as usize).min(ANS_MAX);
        (0..n).map(move |i| get_ip(&self.ans[i], self.ans_v6 & (1 << i) != 0))
    }
    fn swapped_from(&self) -> Option<IpAddr> {
        (self.flags & F_SWAP != 0).then(|| get_ip(&self.orig, self.flags & F_ORIG6 != 0))
    }
    /// 同一件事（重複合併用）：來源、網域、類型、結果、rcode、第一個答案、CDN 的依據都一樣
    fn same_as(&self, o: &Rec) -> bool {
        self.qtype == o.qtype
            && self.kind == o.kind
            && self.rcode == o.rcode
            && self.flags & F_V6 == o.flags & F_V6
            && self.client == o.client
            && self.n_ans == o.n_ans
            && self.check == o.check
            && (self.n_ans == 0 || (self.ans[0] == o.ans[0] && self.ans_v6 & 1 == o.ans_v6 & 1))
            && self.name_len == o.name_len
            && self.name[..self.name_len as usize] == o.name[..o.name_len as usize]
    }
    fn json(&self) -> Value {
        let mut v = json!({
            "at": u64::from(self.at) * 1000, "name": self.name(), "type": self.qtype, "client": self.client().to_string(),
            "result": Kind::from_u8(self.kind).name(), "rcode": self.rcode, "ms": self.ms,
            "source": self.src(),
            "answers": self.answers().map(|a| a.to_string()).collect::<Vec<_>>(),
            "answerCount": self.n_ans, "ttl": self.ttl,
        });
        if self.rep > 1 {
            v["count"] = json!(self.rep);
            v["last"] = json!(u64::from(self.last) * 1000);
        }
        if let Some(o) = self.swapped_from() {
            v["original"] = json!(o.to_string());
        }
        if self.flags & F_CNAME != 0 {
            v["cname"] = json!(true);
        }
        let c = Check::from_u8(self.check).as_str();
        if !c.is_empty() {
            v["cdnCheck"] = json!(c);
        }
        v
    }
}

/// 一筆查詢紀錄的內容（[`QueryLog::push`] 用；欄位都是借用，不配置）
pub struct Item<'a> {
    pub name: &'a str,
    pub qtype: u16,
    pub client: IpAddr,
    pub kind: Kind,
    pub rcode: u8,
    pub ms: f64,
    /// 答案來源（上游網址、cache 等）；擋掉時是分類
    pub source: &'a str,
    /// 擋掉時命中的規則（接在分類後面）；其他時候空字串
    pub detail: &'a str,
    /// 回給用戶端的答案
    pub answers: &'a [Record],
    /// 換之前的答案（快取或上游給的原樣；沒有就空）
    pub original: &'a [Record],
    /// CDN 換了的依據、沒換的原因
    pub check: Check,
}

impl Item<'_> {
    fn fill(&self, rec: &mut Rec, now: u32) {
        rec.at = now;
        rec.last = now;
        rec.rep = 1;
        rec.qtype = self.qtype;
        rec.ms = self.ms.clamp(0.0, u16::MAX as f64) as u16;
        rec.rcode = self.rcode;
        rec.kind = self.kind as u8;
        rec.check = self.check as u8;
        rec.flags = 0;
        if put_ip(&mut rec.client, self.client) {
            rec.flags |= F_V6;
        }
        rec.name_len = copy_at(&mut rec.name, 0, self.name) as u8;
        let mut n = copy_at(&mut rec.src, 0, self.source);
        if !self.detail.is_empty() {
            n = copy_at(&mut rec.src, n, "：");
            n = copy_at(&mut rec.src, n, self.detail);
        }
        rec.src_len = n as u8;
        rec.n_ans = 0;
        rec.ans_v6 = 0;
        rec.ttl = self.answers.first().map_or(0, |a| a.ttl);
        let mut total = 0usize;
        for r in self.answers {
            if r.rtype == rtype::CNAME {
                rec.flags |= F_CNAME;
            }
            if let Some(ip) = rec_addr(r) {
                if total < ANS_MAX && put_ip(&mut rec.ans[total], ip) {
                    rec.ans_v6 |= 1 << total;
                }
                total += 1;
            }
        }
        rec.n_ans = total.min(u8::MAX as usize) as u8;
        // CDN 換過：原答案的第一個 IP 不在回給用戶端的答案裡
        // （3.7.0：IPv6 比較慢、先不回 IPv6 的是空答案，也記原本的 IPv6）
        if let Some(o) = self.original.iter().find_map(rec_addr) {
            let kept = self.answers.iter().filter_map(rec_addr).any(|a| a == o);
            if !kept && (total > 0 || self.check == Check::V6Slow) {
                rec.flags |= F_SWAP;
                if put_ip(&mut rec.orig, o) {
                    rec.flags |= F_ORIG6;
                }
            }
        }
    }
}

struct Ring {
    buf: Vec<Rec>,
    /// 下一筆寫在哪裡
    next: usize,
    /// 目前有幾筆
    len: usize,
}

impl Ring {
    fn new(cap: usize) -> Ring {
        Ring {
            buf: vec![EMPTY; cap],
            next: 0,
            len: 0,
        }
    }
    /// 新的在前
    fn iter_newest(&self) -> impl Iterator<Item = &Rec> + '_ {
        let cap = self.buf.len();
        (0..self.len).map(move |i| &self.buf[(self.next + cap - 1 - i) % cap])
    }
    /// 換大小：保留最新的 `min(len, cap)` 筆
    fn resized(&self, cap: usize) -> Ring {
        let keep = self.len.min(cap);
        let mut r = Ring::new(cap);
        let olds: Vec<&Rec> = self.iter_newest().take(keep).collect();
        for (i, rec) in olds.into_iter().rev().enumerate() {
            r.buf[i] = *rec;
        }
        r.len = keep;
        r.next = keep % cap.max(1);
        r
    }
    /// 最舊一筆的時間
    fn oldest(&self) -> Option<u32> {
        self.iter_newest().last().map(|r| r.at)
    }
}

/// 「出問題了」標記
struct Mark {
    id: u32,
    at: u32,
    note: String,
    /// 前、後各幾分鐘
    before: u32,
    after: u32,
    /// 什麼時候刪除（unix 秒）
    expires: u32,
    /// 時間順序（舊 → 新）
    recs: VecDeque<Rec>,
    /// 實際涵蓋的區間（主紀錄沒有更早的、或筆數上限捨棄了兩端時，比設定的窄）
    cov_from: u32,
    cov_to: u32,
    /// 因為筆數上限捨棄過
    cut_cap: bool,
    /// 因為記憶體不足縮短過
    cut_mem: bool,
}

impl Mark {
    fn start(&self) -> u32 {
        self.at.saturating_sub(self.before * 60)
    }
    fn end(&self) -> u32 {
        self.at.saturating_add(self.after * 60)
    }
    fn active(&self, now: u32) -> bool {
        now < self.end()
    }
    /// 離標記時間多遠
    fn dist(&self, t: u32) -> u32 {
        t.abs_diff(self.at)
    }
    /// 超過 `cap` 筆：從離標記最遠的一端開始捨棄
    fn trim(&mut self, cap: usize) -> bool {
        let mut cut = false;
        while self.recs.len() > cap {
            let (Some(f), Some(b)) = (self.recs.front(), self.recs.back()) else {
                break;
            };
            if self.dist(f.at) >= self.dist(b.at) {
                self.recs.pop_front();
            } else {
                self.recs.pop_back();
            }
            cut = true;
        }
        if cut {
            if let Some(f) = self.recs.front() {
                self.cov_from = self.cov_from.max(f.at);
            }
            if let Some(b) = self.recs.back() {
                self.cov_to = self.cov_to.min(b.last);
            }
        }
        cut
    }
    fn json(&self, now: u32) -> Value {
        json!({
            "id": self.id, "at": u64::from(self.at) * 1000, "note": self.note,
            "before": self.before, "after": self.after, "active": self.active(now),
            "expires": u64::from(self.expires) * 1000,
            "from": u64::from(self.cov_from) * 1000, "to": u64::from(self.cov_to.min(now)) * 1000,
            "size": self.recs.len(), "bytes": self.recs.len() * REC_BYTES,
            "cutByCap": self.cut_cap, "cutByMemory": self.cut_mem,
        })
    }
}

/// 重新載入時交給下一輪的紀錄（[`QueryLog::hand_over`]）
pub struct Handoff {
    state: Option<State>,
    until: u32,
    shrunk: u32,
    dropped: u32,
}

impl Handoff {
    /// 有沒有東西（沒開、也沒有標記時不用交接）
    pub fn is_empty(&self) -> bool {
        self.state.as_ref().is_none_or(|s| s.ring.is_none() && s.marks.is_empty())
    }
}

struct State {
    ring: Option<Ring>,
    marks: Vec<Mark>,
    next_id: u32,
}

/// 設定（[`QueryLog::configure`]）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// 暫時開啟的筆數
    pub temp_cap: u32,
    /// 一律保留
    pub keep: bool,
    /// 一律保留幾分鐘
    pub keep_minutes: u32,
    /// 一律保留的筆數
    pub keep_cap: u32,
    /// 標記最多幾個、每個最多幾筆
    pub mark_max: u32,
    pub mark_recs: u32,
}

impl Config {
    /// 依設定與實體記憶體換算
    pub fn for_memory(ring: u64, keep: bool, keep_minutes: u64, mem_total: Option<u64>) -> Config {
        let small = mem_total.is_some_and(|t| t < 512 * MB);
        Config {
            temp_cap: capacity_for(ring, mem_total),
            keep,
            keep_minutes: (keep_minutes.clamp(1, KEEP_MAX_MINUTES as u64)) as u32,
            keep_cap: keep_capacity(mem_total),
            mark_max: if small { 3 } else { 5 },
            mark_recs: if small { 5_000 } else { 20_000 },
        }
    }
}

impl Default for Config {
    fn default() -> Config {
        Config {
            temp_cap: 0,
            keep: false,
            keep_minutes: KEEP_DEFAULT_MINUTES,
            keep_cap: 0,
            mark_max: 5,
            mark_recs: 20_000,
        }
    }
}

const MB: u64 = 1024 * 1024;

/// 讀取的篩選條件
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub limit: usize,
    /// 網域包含這段文字
    pub name: Option<String>,
    pub client: Option<IpAddr>,
    /// 時間區間（unix 秒，含兩端）
    pub since: Option<u32>,
    pub until: Option<u32>,
    /// hit / miss / blocked / stale / swap（CDN 換過）/ fail（rcode 不是 0）
    pub result: Option<String>,
}

impl Filter {
    fn prepare(mut self) -> Filter {
        self.limit = self.limit.clamp(1, READ_MAX);
        self.name = self
            .name
            .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| !n.is_empty());
        self.client = self.client.map(|c| c.to_canonical());
        self
    }
    fn hit(&self, r: &Rec) -> bool {
        if self.since.is_some_and(|s| r.last < s) || self.until.is_some_and(|u| r.at > u) {
            return false;
        }
        if self.client.is_some_and(|c| c != r.client()) {
            return false;
        }
        if self.name.as_deref().is_some_and(|f| !r.name().contains(f)) {
            return false;
        }
        match self.result.as_deref() {
            None | Some("") | Some("all") => true,
            Some("swap") => r.flags & F_SWAP != 0 && r.check != Check::V6Slow as u8,
            // 自訂對應回「不存在」是使用者自己設的，不算失敗；目標查不到（SERVFAIL）才算
            Some("fail") => r.rcode != 0 && r.kind != Kind::Blocked as u8 && (r.kind != Kind::Rewrite as u8 || r.rcode == 2),
            Some(k) => Kind::from_u8(r.kind).name() == k,
        }
    }
}

#[derive(Default)]
pub struct QueryLog {
    /// 開著（查詢路徑只看這個）
    on: AtomicBool,
    /// 一律保留（設定檔的 `log.queryLog`）
    permanent: AtomicBool,
    /// 一律保留幾秒
    keep_secs: AtomicU32,
    /// 暫時開啟到什麼時候（unix 秒）；0 = 沒有暫時開啟
    until: AtomicU32,
    /// 暫時開啟、一律保留各自的筆數上限（設定值）
    temp_cap: AtomicU32,
    keep_cap: AtomicU32,
    /// 記憶體吃緊縮小了（0 = 沒有；1 = 減半；2 = 最少）
    shrunk: AtomicU32,
    mark_max: AtomicU32,
    mark_recs: AtomicU32,
    /// 拿不到鎖丟掉的筆數
    dropped: AtomicU32,
    /// 有進行中的標記（查詢路徑先看這個，不用每筆都掃標記）
    marking: AtomicBool,
    state: Mutex<Option<State>>,
}

fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl QueryLog {
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut g = self.state.lock().unwrap();
        let s = g.get_or_insert_with(|| State {
            ring: None,
            marks: Vec::new(),
            next_id: 1,
        });
        f(s)
    }

    /// 目前該有的筆數上限（記憶體吃緊時縮小）
    fn target_cap(&self) -> usize {
        let full = if self.permanent.load(Ordering::Relaxed) {
            self.keep_cap.load(Ordering::Relaxed)
        } else {
            self.temp_cap.load(Ordering::Relaxed)
        } as usize;
        match self.shrunk.load(Ordering::Relaxed) {
            0 => full,
            1 => (full / 2).max(SHRINK_FLOOR).min(full),
            _ => SHRINK_FLOOR.min(full),
        }
    }

    /// 套用設定：筆數上限、一律保留與保留時間、標記上限。一律保留時立刻配好緩衝
    pub fn configure(&self, c: Config) {
        self.temp_cap.store(c.temp_cap, Ordering::Relaxed);
        self.keep_cap.store(c.keep_cap, Ordering::Relaxed);
        self.permanent.store(c.keep, Ordering::Relaxed);
        self.keep_secs
            .store(c.keep_minutes.clamp(1, KEEP_MAX_MINUTES) * 60, Ordering::Relaxed);
        self.mark_max.store(c.mark_max, Ordering::Relaxed);
        self.mark_recs.store(c.mark_recs, Ordering::Relaxed);
        if c.keep && c.keep_cap > 0 {
            self.open();
        } else if self.until.load(Ordering::Relaxed) == 0 {
            self.close();
        } else {
            self.open();
        }
    }

    /// 配好（或換大小）緩衝並開啟
    fn open(&self) {
        let cap = self.target_cap();
        if cap == 0 {
            return;
        }
        self.with(|s| match &s.ring {
            Some(r) if r.buf.len() == cap => {}
            Some(r) => s.ring = Some(r.resized(cap)),
            None => s.ring = Some(Ring::new(cap)),
        });
        self.on.store(true, Ordering::Relaxed);
    }

    /// 關閉並釋放主紀錄（標記另外留著，到期或手動刪除才清）
    pub fn close(&self) {
        self.on.store(false, Ordering::Relaxed);
        self.until.store(0, Ordering::Relaxed);
        self.with(|s| s.ring = None);
    }

    /// 釋放主紀錄並停止記錄（舊的介面：測試與「關閉」用）；回傳釋出多少位元組
    pub fn release(&self) -> u64 {
        let bytes = self.with(|s| s.ring.as_ref().map_or(0, |r| (r.buf.len() * REC_BYTES) as u64));
        self.permanent.store(false, Ordering::Relaxed);
        self.close();
        bytes
    }

    /// 記憶體吃緊（3.6.8）：主紀錄縮小、保留最新的。`level` 1 = 減半（最少 [`SHRINK_FLOOR`] 筆），
    /// 2 = 只留 [`SHRINK_FLOOR`] 筆，標記也各縮一半（從離標記最遠的兩端）。回傳釋出多少位元組
    pub fn shrink(&self, level: u32) -> (u64, String) {
        if self.shrunk.load(Ordering::Relaxed) >= level {
            return (0, String::new());
        }
        self.shrunk.store(level, Ordering::Relaxed);
        let cap = self.target_cap();
        self.with(|s| {
            let mut bytes = 0u64;
            let mut detail = Vec::new();
            if let Some(r) = &s.ring {
                if r.buf.len() > cap && cap > 0 {
                    bytes += ((r.buf.len() - cap) * REC_BYTES) as u64;
                    detail.push(format!("查詢紀錄 {} → {cap} 筆", r.buf.len()));
                    s.ring = Some(r.resized(cap));
                }
            }
            if level >= 2 {
                let mut n = 0usize;
                for m in s.marks.iter_mut() {
                    let before = m.recs.len();
                    let want = before / 2;
                    if m.trim(want) {
                        m.cut_mem = true;
                        m.recs.shrink_to_fit();
                        n += before - m.recs.len();
                    }
                }
                if n > 0 {
                    bytes += (n * REC_BYTES) as u64;
                    detail.push(format!("標記少 {n} 筆"));
                }
            }
            (bytes, detail.join("、"))
        })
    }

    /// 記憶體恢復：主紀錄長回設定值（已經捨棄的不會回來）
    pub fn regrow(&self) {
        self.regrow_to(0);
    }

    /// 記憶體恢復一部分：縮小的等級降到 `level`（最低限度解除時回到「減半」）
    pub fn regrow_to(&self, level: u32) {
        if self.shrunk.load(Ordering::Relaxed) <= level {
            return;
        }
        self.shrunk.store(level, Ordering::Relaxed);
        if self.enabled() {
            self.open();
        }
    }

    /// 暫時開啟 `minutes` 分鐘（1～60）；0 = 關閉暫時開啟（一律保留的不受影響）。
    /// 開、關各寫一行 INFO（3.5.0 F6／H12：以前沒有日誌），回傳那一行（測試用）
    pub fn enable_for(&self, minutes: u32, now: u32) -> String {
        let msg = if minutes == 0 {
            self.until.store(0, Ordering::Relaxed);
            if self.permanent.load(Ordering::Relaxed) {
                "查詢紀錄的暫時開啟取消（設定是一律保留，照樣記錄）".to_string()
            } else {
                let n = self.with(|s| s.ring.as_ref().map_or(0, |r| r.len));
                self.close();
                format!("查詢紀錄關閉（清掉 {n} 筆）")
            }
        } else {
            let m = minutes.min(MAX_MINUTES);
            let until = now.saturating_add(m * 60).max(self.until.load(Ordering::Relaxed));
            self.until.store(until, Ordering::Relaxed);
            self.open();
            format!("查詢紀錄開啟 {m} 分鐘（只在記憶體，到期自動關）")
        };
        tracing::info!("{msg}");
        msg
    }

    /// 開著嗎（查詢路徑先看這個；關閉時只有這一次原子讀取）
    #[inline]
    pub fn enabled(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// 暫時開啟到期了：關閉並釋放
    fn expire(&self, now: u32) -> bool {
        let until = self.until.load(Ordering::Relaxed);
        if until != 0 && now >= until && !self.permanent.load(Ordering::Relaxed) {
            self.close();
            return true;
        }
        false
    }

    /// 記一筆。拿不到鎖就丟掉（查詢不等）
    pub fn push(&self, now: u32, it: &Item<'_>) {
        if !self.enabled() || self.expire(now) {
            return;
        }
        let Ok(mut g) = self.state.try_lock() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(s) = g.as_mut() else { return };
        let Some(r) = s.ring.as_mut() else { return };
        let cap = r.buf.len();
        if cap == 0 {
            return;
        }
        let mut tmp = EMPTY;
        it.fill(&mut tmp, now);
        // 重複合併：往回看幾筆，同一件事、2 秒內 → 次數加一
        let mut merged = None;
        for i in 0..r.len.min(MERGE_LOOKBACK) {
            let idx = (r.next + cap - 1 - i) % cap;
            let old = &mut r.buf[idx];
            if now.saturating_sub(old.last) <= MERGE_SECS && old.same_as(&tmp) {
                old.rep = old.rep.saturating_add(1);
                old.last = now;
                merged = Some(*old);
                break;
            }
        }
        let rec = match merged {
            Some(m) => m,
            None => {
                r.buf[r.next] = tmp;
                r.next = (r.next + 1) % cap;
                r.len = (r.len + 1).min(cap);
                tmp
            }
        };
        if self.marking.load(Ordering::Relaxed) {
            let max = self.mark_recs.load(Ordering::Relaxed) as usize;
            let mut any = false;
            for m in s.marks.iter_mut().filter(|m| m.active(now)) {
                any = true;
                m.cov_to = now;
                if merged.is_some() {
                    if let Some(x) = m
                        .recs
                        .iter_mut()
                        .rev()
                        .take(MERGE_LOOKBACK)
                        .find(|x| x.at == rec.at && x.same_as(&rec))
                    {
                        *x = rec;
                        continue;
                    }
                }
                m.recs.push_back(rec);
                if m.trim(max) {
                    m.cut_cap = true;
                }
            }
            if !any {
                self.marking.store(false, Ordering::Relaxed);
            }
        }
    }

    /// 一律保留時，最早看得到哪一秒
    fn keep_since(&self, now: u32) -> Option<u32> {
        (self.permanent.load(Ordering::Relaxed) && self.until.load(Ordering::Relaxed) <= now)
            .then(|| now.saturating_sub(self.keep_secs.load(Ordering::Relaxed)))
    }

    /// 最近的紀錄（新的在前）：最多 `limit` 筆（上限 [`READ_MAX`]）；`total` 是符合條件的總筆數
    pub fn read(&self, now: u32, f: Filter) -> Value {
        self.expire(now);
        let mut f = f.prepare();
        if let Some(k) = self.keep_since(now) {
            f.since = Some(f.since.map_or(k, |s| s.max(k)));
        }
        let (out, total) = self.with(|s| {
            let mut out = Vec::new();
            let mut total = 0usize;
            if let Some(r) = s.ring.as_ref() {
                for rec in r.iter_newest().filter(|x| f.hit(x)) {
                    total += 1;
                    if out.len() < f.limit {
                        out.push(rec.json());
                    }
                }
            }
            (out, total)
        });
        let mut v = self.status(now);
        v["entries"] = Value::Array(out);
        v["total"] = json!(total);
        v
    }

    /// 狀態（`/api/status` 只放這個，不放內容）
    pub fn status(&self, now: u32) -> Value {
        self.expire(now);
        self.expire_marks(now);
        let until = self.until.load(Ordering::Relaxed);
        let keep_since = self.keep_since(now);
        let (size, cap, oldest, marks, mark_bytes) = self.with(|s| {
            let (size, cap, oldest) = s.ring.as_ref().map_or((0, 0, None), |r| (r.len, r.buf.len(), r.oldest()));
            let mb: usize = s.marks.iter().map(|m| m.recs.len() * REC_BYTES).sum();
            (size, cap, oldest, s.marks.len(), mb)
        });
        // 實際可回看到哪一秒：保留時間與最舊一筆取晚的
        let back = match (oldest, keep_since) {
            (Some(o), Some(k)) => Some(o.max(k)),
            (o, _) => o,
        };
        let configured = if self.permanent.load(Ordering::Relaxed) {
            self.keep_cap.load(Ordering::Relaxed)
        } else {
            self.temp_cap.load(Ordering::Relaxed)
        };
        json!({
            "enabled": self.enabled(),
            "permanent": self.permanent.load(Ordering::Relaxed) && self.enabled(),
            "keepMinutes": self.keep_secs.load(Ordering::Relaxed) / 60,
            "until": if until == 0 { Value::Null } else { json!(u64::from(until) * 1000) },
            "capacity": cap,
            "configuredCapacity": configured,
            "shrunk": self.shrunk.load(Ordering::Relaxed) > 0,
            "size": size,
            "oldest": back.map(|t| u64::from(t) * 1000),
            "dropped": self.dropped.load(Ordering::Relaxed),
            "bytes": if self.enabled() { cap * REC_BYTES } else { 0 },
            "recordBytes": REC_BYTES,
            "marks": marks,
            "markBytes": mark_bytes,
            "markMax": self.mark_max.load(Ordering::Relaxed),
        })
    }

    /// 重新載入（3.6.8）：這一輪結束時把紀錄與標記交出去，下一輪 [`QueryLog::adopt`] 接手（存設定不會清掉）
    pub fn hand_over(&self) -> Handoff {
        self.on.store(false, Ordering::Relaxed);
        self.marking.store(false, Ordering::Relaxed);
        Handoff {
            state: self.state.lock().unwrap().take(),
            until: self.until.swap(0, Ordering::Relaxed),
            shrunk: self.shrunk.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    /// 接手上一輪的紀錄與標記（之後再 [`QueryLog::configure`]：筆數不同時換大小、保留最新的）
    pub fn adopt(&self, h: Handoff, now: u32) {
        let active = h.state.as_ref().is_some_and(|s| s.marks.iter().any(|m| m.active(now)));
        *self.state.lock().unwrap() = h.state;
        self.until.store(h.until, Ordering::Relaxed);
        self.shrunk.store(h.shrunk, Ordering::Relaxed);
        self.dropped.store(h.dropped, Ordering::Relaxed);
        self.marking.store(active, Ordering::Relaxed);
    }

    // ---------------------------------------------------------------- 標記

    fn expire_marks(&self, now: u32) {
        self.with(|s| s.marks.retain(|m| now < m.expires));
    }

    /// 「出問題了」：插一個標記，鎖住前後各 `before`／`after` 分鐘（0～120）的紀錄，保留 `keep_h` 小時（1～168）。
    /// 主紀錄沒開時暫時開到標記結束（前面的部分就沒有資料）
    pub fn mark_create(&self, now: u32, note: &str, before: u32, after: u32, keep_h: u32) -> Result<Value, String> {
        self.expire(now);
        self.expire_marks(now);
        let max = self.mark_max.load(Ordering::Relaxed) as usize;
        if self.with(|s| s.marks.len()) >= max {
            return Err(format!("標記最多 {max} 個，請先刪除不要的"));
        }
        let before = before.min(MARK_SIDE_MAX);
        let after = after.min(MARK_SIDE_MAX);
        let was_on = self.enabled();
        if !was_on && after > 0 {
            // 沒開：暫時開到標記結束（最長 60 分鐘的限制在這裡不適用：標記本身有上限）
            let until = now.saturating_add(after * 60).max(self.until.load(Ordering::Relaxed));
            self.until.store(until, Ordering::Relaxed);
            self.open();
        }
        // 備註可以由帶金鑰的除錯網址寫入（3.7.2）：控制字元與角括號不收
        let ok = |c: &char| !c.is_control() && !matches!(c, '<' | '>');
        let note: String = note.trim().chars().filter(ok).take(NOTE_MAX).collect();
        let v = self.with(|s| {
            let id = s.next_id;
            s.next_id = s.next_id.wrapping_add(1).max(1);
            let mut m = Mark {
                id,
                at: now,
                note,
                before,
                after,
                expires: now.saturating_add(keep_h.clamp(MARK_KEEP_MIN_H, MARK_KEEP_MAX_H) * 3600),
                recs: VecDeque::new(),
                cov_from: now,
                cov_to: now,
                cut_cap: false,
                cut_mem: false,
            };
            backfill(&mut m, s.ring.as_ref(), now);
            if m.trim(self.mark_recs.load(Ordering::Relaxed) as usize) {
                m.cut_cap = true;
            }
            let v = m.json(now);
            s.marks.push(m);
            v
        });
        if after > 0 {
            self.marking.store(true, Ordering::Relaxed);
        }
        tracing::info!("查詢紀錄：使用者標記「出問題了」（前 {before} 分鐘、後 {after} 分鐘）");
        let mut v = v;
        if !was_on {
            v["warning"] = json!("查詢紀錄原本沒有開，標記之前的部分沒有資料；已經暫時開到標記結束");
        }
        Ok(v)
    }

    /// 改標記：前後分鐘、附註、保留小時（沒給的不改）。前後延長時從主紀錄補（只補得到主紀錄還留著的部分）
    pub fn mark_update(
        &self,
        now: u32,
        id: u32,
        note: Option<&str>,
        before: Option<u32>,
        after: Option<u32>,
        keep_h: Option<u32>,
    ) -> Result<Value, String> {
        self.expire_marks(now);
        let max = self.mark_recs.load(Ordering::Relaxed) as usize;
        let r = self.with(|s| {
            let State { ring, marks, .. } = s;
            let m = marks
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or_else(|| "找不到這個標記（可能已經到期刪除）".to_string())?;
            if let Some(n) = note {
                m.note = n.trim().chars().take(NOTE_MAX).collect();
            }
            if let Some(h) = keep_h {
                m.expires = m.at.saturating_add(h.clamp(MARK_KEEP_MIN_H, MARK_KEEP_MAX_H) * 3600);
            }
            if before.is_some() || after.is_some() {
                m.before = before.unwrap_or(m.before).min(MARK_SIDE_MAX);
                m.after = after.unwrap_or(m.after).min(MARK_SIDE_MAX);
                let (start, end) = (m.start(), m.end());
                m.recs.retain(|x| x.last >= start && x.at <= end);
                m.cov_from = m.cov_from.max(start);
                m.cov_to = m.cov_to.min(end);
                backfill(m, ring.as_ref(), now);
                if m.trim(max) {
                    m.cut_cap = true;
                }
                m.recs.shrink_to_fit();
            }
            Ok::<_, String>((m.json(now), m.active(now)))
        })?;
        if r.1 {
            self.marking.store(true, Ordering::Relaxed);
        }
        Ok(r.0)
    }

    pub fn mark_delete(&self, id: u32) -> bool {
        self.with(|s| {
            let n = s.marks.len();
            s.marks.retain(|m| m.id != id);
            s.marks.len() != n
        })
    }

    /// 標記列表（新的在前）
    pub fn marks(&self, now: u32) -> Value {
        self.expire_marks(now);
        let v: Vec<Value> = self.with(|s| s.marks.iter().rev().map(|m| m.json(now)).collect());
        json!({ "marks": v, "max": self.mark_max.load(Ordering::Relaxed), "recordsMax": self.mark_recs.load(Ordering::Relaxed) })
    }

    /// 某個標記鎖住的紀錄（新的在前，套用篩選）
    pub fn mark_read(&self, now: u32, id: u32, f: Filter) -> Option<Value> {
        self.expire_marks(now);
        let f = f.prepare();
        self.with(|s| {
            let m = s.marks.iter().find(|m| m.id == id)?;
            let mut out = Vec::new();
            let mut total = 0usize;
            for rec in m.recs.iter().rev().filter(|x| f.hit(x)) {
                total += 1;
                if out.len() < f.limit {
                    out.push(rec.json());
                }
            }
            let mut v = m.json(now);
            v["entries"] = Value::Array(out);
            v["total"] = json!(total);
            Some(v)
        })
    }
}

/// 從主紀錄補進標記：標記區間內、而且不在已涵蓋區間的（主紀錄沒有更早的時，涵蓋區間從主紀錄最舊一筆算）
fn backfill(m: &mut Mark, ring: Option<&Ring>, now: u32) {
    let (start, end) = (m.start(), m.end().min(now));
    let had = !m.recs.is_empty() || m.cov_from < m.cov_to;
    let (cf, ct) = (m.cov_from, m.cov_to);
    let mut add: Vec<Rec> = Vec::new();
    let mut oldest_ring = None;
    if let Some(r) = ring {
        oldest_ring = r.oldest();
        for rec in r.iter_newest() {
            if rec.last < start || rec.at > end {
                continue;
            }
            let inside = had && rec.at >= cf && rec.at <= ct;
            if !inside {
                add.push(*rec);
            }
        }
    }
    if !add.is_empty() {
        let mut all: Vec<Rec> = m.recs.drain(..).chain(add).collect();
        all.sort_by_key(|r| r.at);
        m.recs = all.into();
    }
    // 涵蓋區間：主紀錄最舊一筆比區間開始晚，就只涵蓋到那裡
    let from = match oldest_ring {
        Some(o) if o > start => o.min(cf.max(start)),
        Some(_) => start,
        None => cf.max(start),
    };
    m.cov_from = from.min(m.recs.front().map_or(from, |r| r.at));
    m.cov_to = end.max(ct.min(end));
}

/// 暫時開啟的筆數上限：設定值（`system.queryLogRing`），小記憶體再收緊（160 MB 以下最多 1,000 筆、512 MB 以下最多 5,000 筆）
pub fn capacity_for(configured: u64, mem_total: Option<u64>) -> u32 {
    let limit = match mem_total {
        Some(t) if t < 160 * MB => 1_000,
        Some(t) if t < 512 * MB => 5_000,
        _ => 100_000,
    };
    configured.min(limit) as u32
}

/// 一律保留的筆數上限（3.6.8）：160 MB 以下 8,000 筆、512 MB 以下 30,000 筆、更大 100,000 筆
pub fn keep_capacity(mem_total: Option<u64>) -> u32 {
    match mem_total {
        Some(t) if t < 160 * MB => 8_000,
        Some(t) if t < 512 * MB => 30_000,
        _ => 100_000,
    }
}

/// 現在的 unix 秒（呼叫端傳進 `push`／`read`，測試可以注入）
pub fn now() -> u32 {
    now_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, n))
    }

    fn cfg(cap: u32, keep: bool) -> Config {
        Config {
            temp_cap: cap,
            keep,
            keep_minutes: KEEP_MAX_MINUTES,
            keep_cap: cap,
            mark_max: 3,
            mark_recs: 100,
        }
    }

    fn push(q: &QueryLog, now: u32, name: &str, client: IpAddr, kind: Kind) {
        push_ans(q, now, name, client, kind, &[], &[]);
    }

    fn push_ans(q: &QueryLog, now: u32, name: &str, client: IpAddr, kind: Kind, ans: &[Record], orig: &[Record]) {
        q.push(
            now,
            &Item {
                name,
                qtype: 1,
                client,
                kind,
                rcode: 0,
                ms: 1.0,
                source: "udp://192.0.2.53:53",
                detail: "",
                answers: ans,
                original: orig,
                check: Check::None,
            },
        );
    }

    fn all(q: &QueryLog, now: u32) -> Vec<Value> {
        q.read(
            now,
            Filter {
                limit: READ_MAX,
                ..Default::default()
            },
        )["entries"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn a(n: u8) -> Record {
        Record::a("www.example.com", 60, Ipv4Addr::new(198, 51, 100, n))
    }

    #[test]
    fn disabled_is_noop() {
        let q = QueryLog::default();
        q.configure(cfg(10, false));
        assert!(!q.enabled());
        push(&q, 100, "www.example.com", ip(2), Kind::Miss);
        assert!(all(&q, 100).is_empty());
        assert_eq!(q.status(100)["bytes"], 0, "關閉時沒有配置緩衝");
    }

    /// 3.7.0：自訂對應的結果叫 `rewrite`，可以單獨篩選；自己設的「不存在」不算失敗
    #[test]
    fn rewrite_kind_is_named_and_filtered() {
        let q = QueryLog::default();
        q.configure(cfg(10, true));
        for (name, rcode, kind) in [
            ("nas.example.com", 0, Kind::Rewrite),
            ("gone.example.com", 3, Kind::Rewrite),
            ("broken.example.com", 2, Kind::Rewrite),
            ("www.example.com", 3, Kind::Miss),
        ] {
            q.push(
                100,
                &Item {
                    name,
                    qtype: 1,
                    client: ip(2),
                    kind,
                    rcode,
                    ms: 0.1,
                    source: "自訂對應",
                    detail: "",
                    answers: &[],
                    original: &[],
                    check: Check::None,
                },
            );
        }
        let names = |f: &str| -> Vec<String> {
            let filter = Filter {
                limit: READ_MAX,
                result: Some(f.to_string()),
                ..Default::default()
            };
            let v = q.read(100, filter);
            let e = v["entries"].as_array().unwrap();
            e.iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(names("rewrite"), ["broken.example.com", "gone.example.com", "nas.example.com"]);
        assert_eq!(names("fail"), ["www.example.com", "broken.example.com"]);
    }

    #[test]
    fn ring_overwrites_oldest_and_truncates() {
        let q = QueryLog::default();
        q.configure(cfg(3, true));
        for i in 0..5u8 {
            push(&q, 100 + i as u32 * 10, &format!("n{i}.example.com"), ip(i), Kind::Hit);
        }
        let names: Vec<String> = all(&q, 200).iter().map(|x| x["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(
            names,
            vec!["n4.example.com", "n3.example.com", "n2.example.com"],
            "新的在前、最舊的被蓋掉"
        );
        // 長網域截斷（在字元邊界）；擋掉時來源是「分類：規則」
        let long = format!("{}.example.com", "a".repeat(200));
        q.push(
            300,
            &Item {
                name: &long,
                qtype: 28,
                client: ip(9),
                kind: Kind::Blocked,
                rcode: 3,
                ms: 0.5,
                source: "ads",
                detail: &"x".repeat(300),
                answers: &[],
                original: &[],
                check: Check::None,
            },
        );
        let e = all(&q, 300)[0].clone();
        assert_eq!(e["name"].as_str().unwrap().len(), NAME_MAX);
        assert!(e["source"].as_str().unwrap().starts_with("ads：xxx"));
        assert!(e["source"].as_str().unwrap().len() <= SRC_MAX);
        assert_eq!(e["result"], "blocked");
        assert_eq!(e["type"], 28);
        let cjk = "測".repeat(40);
        push(&q, 400, &cjk, ip(9), Kind::Miss);
        let n = all(&q, 400)[0]["name"].as_str().unwrap().to_string();
        assert!(n.len() <= NAME_MAX && n.chars().all(|c| c == '測'), "不切在字元中間：{n}");
    }

    /// CDN 換不換的依據（3.6.9）：寫進每一筆、不影響大小；依據變了（驗證完成）不跟前一筆合併
    #[test]
    fn cdn_check_is_recorded_without_growing_the_record() {
        assert_eq!(REC_BYTES, 268, "每筆大小不變");
        let q = QueryLog::default();
        q.configure(cfg(10, true));
        let put = |check| {
            q.push(
                100,
                &Item {
                    name: "www.example.com",
                    qtype: 1,
                    client: ip(1),
                    kind: Kind::Hit,
                    rcode: 0,
                    ms: 1.0,
                    source: "cache",
                    detail: "",
                    answers: &[],
                    original: &[],
                    check,
                },
            )
        };
        put(Check::Pending);
        put(Check::Pending);
        put(Check::Verified);
        put(Check::None);
        let e = all(&q, 100);
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(e[0].get("cdnCheck").is_none());
        assert_eq!(e[1]["cdnCheck"], "verified");
        assert_eq!((&e[2]["cdnCheck"], &e[2]["count"]), (&json!("pending"), &json!(2)));
    }

    #[test]
    fn answers_ttl_and_cdn_swap_are_recorded() {
        let q = QueryLog::default();
        q.configure(cfg(10, true));
        let mut out = vec![Record {
            name: "www.example.com".into(),
            rtype: rtype::CNAME,
            class: 1,
            ttl: 30,
            data: RData::Name("edge.example.net".into()),
        }];
        for n in 1..=6 {
            out.push(a(n));
        }
        out.push(Record::aaaa("www.example.com", 60, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        // 原答案的第一個 IP 不在回給用戶端的答案裡 → CDN 換過
        push_ans(&q, 100, "www.example.com", ip(2), Kind::Miss, &out, &[a(99)]);
        let e = all(&q, 100)[0].clone();
        assert_eq!(
            e["answers"],
            json!(["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"])
        );
        assert_eq!(e["answerCount"], 7, "記下 4 個，總數 7 個");
        assert_eq!(e["ttl"], 30);
        assert_eq!(e["cname"], true);
        assert_eq!(e["original"], "198.51.100.99");
        // 原答案有出現 → 沒換
        push_ans(&q, 110, "b.example.com", ip(2), Kind::Miss, &[a(1)], &[a(1)]);
        assert!(all(&q, 110)[0].get("original").is_none());
        // 空答案：一般的不記原答案；「IPv6 比較慢，先不回」的記（3.7.0），但不算 CDN 換過
        for (name, check, want) in [
            ("c.example.com", Check::None, None),
            ("d.example.com", Check::V6Slow, Some("2001:db8::9")),
        ] {
            let orig = [Record {
                name: name.into(),
                rtype: 28,
                class: 1,
                ttl: 60,
                data: RData::Aaaa("2001:db8::9".parse().unwrap()),
            }];
            q.push(
                110,
                &Item {
                    name,
                    qtype: 28,
                    client: ip(2),
                    kind: Kind::Hit,
                    rcode: 0,
                    ms: 1.0,
                    source: "",
                    detail: "",
                    answers: &[],
                    original: &orig,
                    check,
                },
            );
            assert_eq!(all(&q, 110)[0].get("original").and_then(Value::as_str), want);
        }
        let swapped = q.read(
            110,
            Filter {
                limit: READ_MAX,
                result: Some("swap".into()),
                ..Default::default()
            },
        );
        assert!(swapped["entries"].as_array().unwrap().iter().all(|e| e["name"] != "d.example.com"));
        // IPv6 答案
        let v6 = [Record::aaaa("v6.example.com", 60, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2))];
        push_ans(&q, 120, "v6.example.com", ip(2), Kind::Miss, &v6, &[]);
        assert_eq!(all(&q, 120)[0]["answers"], json!(["2001:db8::2"]));
        // 篩選：只看換過的
        let f = Filter {
            limit: 10,
            result: Some("swap".into()),
            ..Default::default()
        };
        let v = q.read(130, f);
        assert_eq!(v["total"], 1);
        assert_eq!(v["entries"][0]["name"], "www.example.com");
    }

    #[test]
    fn repeats_within_two_seconds_merge() {
        let q = QueryLog::default();
        q.configure(cfg(10, true));
        push_ans(&q, 100, "a.example.com", ip(2), Kind::Hit, &[a(1)], &[]);
        push_ans(&q, 101, "b.example.com", ip(2), Kind::Hit, &[a(2)], &[]);
        push_ans(&q, 101, "a.example.com", ip(2), Kind::Hit, &[a(1)], &[]);
        push_ans(&q, 103, "a.example.com", ip(2), Kind::Hit, &[a(1)], &[]);
        // 不同來源、不同答案、隔太久：不合併
        push_ans(&q, 103, "a.example.com", ip(3), Kind::Hit, &[a(1)], &[]);
        push_ans(&q, 103, "a.example.com", ip(2), Kind::Hit, &[a(9)], &[]);
        push_ans(&q, 110, "a.example.com", ip(2), Kind::Hit, &[a(1)], &[]);
        let e = all(&q, 120);
        assert_eq!(e.len(), 5);
        let first_a = e.iter().find(|x| x["at"] == json!(100_000)).unwrap();
        assert_eq!(first_a["count"], 3);
        assert_eq!(first_a["last"], json!(103_000));
        assert!(e[0].get("count").is_none());
    }

    #[test]
    fn keep_minutes_hides_older_and_reports_oldest() {
        let q = QueryLog::default();
        let mut c = cfg(100, true);
        c.keep_minutes = 10;
        q.configure(c);
        push(&q, 1000, "old.example.com", ip(2), Kind::Miss);
        push(&q, 1500, "new.example.com", ip(2), Kind::Miss);
        let e = all(&q, 1000 + 601);
        assert_eq!(e.len(), 1, "超過 10 分鐘的不顯示");
        let st = q.status(1601);
        assert_eq!(st["keepMinutes"], 10);
        assert_eq!(st["oldest"], json!(1001u64 * 1000), "可回看到：保留時間與最舊一筆取晚的");
        assert_eq!(st["permanent"], true);
    }

    #[test]
    fn time_range_and_total() {
        let q = QueryLog::default();
        q.configure(cfg(6000, true));
        for i in 0..5500u32 {
            push(
                &q,
                10_000 + i,
                if i % 2 == 0 { "even.example.com" } else { "odd.example.net" },
                ip((i % 3) as u8),
                Kind::Miss,
            );
        }
        let v = q.read(
            20_000,
            Filter {
                limit: 9999,
                ..Default::default()
            },
        );
        assert_eq!(v["entries"].as_array().unwrap().len(), READ_MAX, "最多 5,000 筆");
        assert_eq!(v["total"], 5500);
        let v = q.read(
            20_000,
            Filter {
                limit: 100,
                name: Some("Odd.Example.Net.".into()),
                since: Some(10_100),
                until: Some(10_199),
                ..Default::default()
            },
        );
        assert_eq!(v["total"], 50);
        assert!(v["entries"].as_array().unwrap().iter().all(|x| x["name"] == "odd.example.net"));
        let v = q.read(
            20_000,
            Filter {
                limit: 10,
                client: Some(ip(1)),
                ..Default::default()
            },
        );
        assert!(v["entries"].as_array().unwrap().iter().all(|x| x["client"] == "192.168.1.1"));
    }

    #[test]
    fn temporary_enable_expires_and_frees() {
        let q = QueryLog::default();
        q.configure(cfg(100, false));
        q.enable_for(10, 1000);
        assert!(q.enabled());
        push(&q, 1001, "a.example.com", ip(2), Kind::Miss);
        assert_eq!(q.status(1001)["size"], 1);
        assert_eq!(q.status(1001)["until"], json!((1000u64 + 600) * 1000));
        push(&q, 1600, "b.example.com", ip(2), Kind::Miss);
        assert!(!q.enabled());
        assert_eq!(q.status(1600)["size"], 0);
        q.enable_for(999, 2000);
        assert_eq!(q.status(2000)["until"], json!((2000u64 + 3600) * 1000));
        q.enable_for(0, 2001);
        assert!(!q.enabled());
    }

    /// 3.5.0 F6／H12：開、關都寫一行（以前沒有日誌）
    #[test]
    fn querylog_toggle_is_logged() {
        let q = QueryLog::default();
        q.configure(cfg(100, false));
        assert_eq!(q.enable_for(10, 1000), "查詢紀錄開啟 10 分鐘（只在記憶體，到期自動關）");
        assert_eq!(q.enable_for(999, 1000), "查詢紀錄開啟 60 分鐘（只在記憶體，到期自動關）");
        push(&q, 1001, "a.example.com", ip(2), Kind::Miss);
        push(&q, 1005, "b.example.com", ip(2), Kind::Miss);
        assert_eq!(q.enable_for(0, 1006), "查詢紀錄關閉（清掉 2 筆）");
        assert!(!q.enabled());
        let p = QueryLog::default();
        p.configure(cfg(100, true));
        assert!(p.enable_for(0, 1003).contains("一律保留"));
        assert!(p.enabled());
    }

    #[test]
    fn push_drops_when_locked() {
        let q = QueryLog::default();
        q.configure(cfg(10, true));
        let g = q.state.lock().unwrap();
        push(&q, 100, "a.example.com", ip(2), Kind::Miss);
        drop(g);
        assert_eq!(q.status(100)["dropped"], 1, "拿不到鎖：丟掉、不等");
        assert_eq!(q.status(100)["size"], 0);
    }

    #[test]
    fn release_frees_and_stops() {
        let q = QueryLog::default();
        q.configure(cfg(100, true));
        assert_eq!(q.release(), (100 * REC_BYTES) as u64);
        assert!(!q.enabled());
        push(&q, 1, "a.example.com", ip(2), Kind::Miss);
        assert_eq!(q.status(1)["size"], 0);
    }

    #[test]
    fn shrink_keeps_newest_and_regrows() {
        let q = QueryLog::default();
        q.configure(cfg(4000, true));
        for i in 0..4000u32 {
            push(&q, 10_000 + i * 3, &format!("n{i}.example.com"), ip(2), Kind::Miss);
        }
        let (bytes, detail) = q.shrink(1);
        assert_eq!(bytes, (2000 * REC_BYTES) as u64, "減半");
        assert!(detail.contains("4000 → 2000"), "{detail}");
        let st = q.status(30_000);
        assert_eq!(st["capacity"], 2000);
        assert_eq!(st["shrunk"], true);
        assert_eq!(all(&q, 30_000)[0]["name"], "n3999.example.com", "留最新的");
        // 再吃緊：最少 1,000 筆；同一級不重做
        assert_eq!(q.shrink(1).0, 0);
        q.shrink(2);
        assert_eq!(q.status(30_000)["capacity"], SHRINK_FLOOR);
        // 恢復：長回設定值，留著的還在
        q.regrow();
        let st = q.status(30_000);
        assert_eq!(st["capacity"], 4000);
        assert_eq!(st["size"], SHRINK_FLOOR);
        assert_eq!(st["shrunk"], false);
        // 小的設定不會被「最少 1,000 筆」撐大
        let s = QueryLog::default();
        s.configure(cfg(300, true));
        s.shrink(2);
        assert_eq!(s.status(1)["capacity"], 300);
    }

    #[test]
    fn mark_locks_before_and_after() {
        let q = QueryLog::default();
        q.configure(cfg(10_000, true));
        for i in 0..100u32 {
            push(&q, 10_000 + i * 60, &format!("b{i}.example.com"), ip(2), Kind::Miss);
        }
        // 標記在 10_000 + 99*60 = 15_940；前 30 分鐘 = 15_940 - 1800 = 14_140 起
        let now = 15_940;
        let m = q.mark_create(now, "  App 打不開  ", 30, 30, 48).unwrap();
        let id = m["id"].as_u64().unwrap() as u32;
        assert_eq!(m["note"], "App 打不開");
        assert_eq!(m["size"], 31, "14_140 ~ 15_940 每分鐘一筆");
        assert_eq!(m["expires"], json!((u64::from(now) + 48 * 3600) * 1000));
        // 之後 30 分鐘的新紀錄也進標記；超過就不進
        push(&q, now + 60, "after.example.com", ip(2), Kind::Miss);
        push(&q, now + 1801, "late.example.com", ip(2), Kind::Miss);
        let v = q
            .mark_read(
                now + 2000,
                id,
                Filter {
                    limit: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(v["total"], 32);
        assert_eq!(v["entries"][0]["name"], "after.example.com");
        assert_eq!(v["active"], false);
        // 主紀錄被洗掉，標記還在
        q.release();
        q.configure(cfg(10_000, true));
        let v = q
            .mark_read(
                now + 2000,
                id,
                Filter {
                    limit: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(v["total"], 32);
        // 縮短：前 10 分鐘、後 0 分鐘
        let v = q.mark_update(now + 2000, id, Some("新附註"), Some(10), Some(0), Some(1)).unwrap();
        assert_eq!(v["size"], 11);
        assert_eq!(v["note"], "新附註");
        assert_eq!(v["expires"], json!((u64::from(now) + 3600) * 1000));
        // 到期刪除
        assert_eq!(q.marks(now + 3600)["marks"].as_array().unwrap().len(), 0);
        assert!(q.mark_read(now + 3600, id, Filter::default()).is_none());
    }

    #[test]
    fn mark_extend_backfills_from_ring() {
        let q = QueryLog::default();
        q.configure(Config {
            mark_recs: 1000,
            ..cfg(10_000, true)
        });
        for i in 0..200u32 {
            push(&q, 10_000 + i * 60, &format!("b{i}.example.com"), ip(2), Kind::Miss);
        }
        let now = 10_000 + 199 * 60;
        let id = q.mark_create(now, "", 10, 0, 48).unwrap()["id"].as_u64().unwrap() as u32;
        assert_eq!(q.mark_read(now, id, Filter::default()).unwrap()["size"], 11);
        // 往前延長到 120 分鐘：從主紀錄補
        let v = q.mark_update(now, id, None, Some(120), None, None).unwrap();
        assert_eq!(v["size"], 121);
        assert_eq!(v["from"], json!(u64::from(now - 7200) * 1000));
        // 往後延長（標記已經結束）：補到現在為止，之後繼續收
        push(&q, now + 60, "x.example.com", ip(2), Kind::Miss);
        let v = q.mark_update(now + 60, id, None, None, Some(5), None).unwrap();
        assert_eq!(v["size"], 122);
        assert_eq!(v["active"], true);
        push(&q, now + 120, "y.example.com", ip(2), Kind::Miss);
        assert_eq!(q.mark_read(now + 120, id, Filter::default()).unwrap()["size"], 123);
    }

    #[test]
    fn mark_limits_and_trim_far_ends() {
        let q = QueryLog::default();
        q.configure(cfg(10_000, true));
        for i in 0..300u32 {
            push(&q, 10_000 + i * 10, &format!("b{i}.example.com"), ip(2), Kind::Miss);
        }
        let now = 10_000 + 299 * 10;
        // 每個標記最多 100 筆：留離標記最近的
        let m = q.mark_create(now, "", 120, 0, 48).unwrap();
        assert_eq!(m["size"], 100);
        assert_eq!(m["cutByCap"], true);
        assert_eq!(m["from"], json!(u64::from(now - 99 * 10) * 1000));
        q.mark_create(now, "", 1, 0, 48).unwrap();
        q.mark_create(now, "", 1, 0, 48).unwrap();
        assert!(q.mark_create(now, "", 1, 0, 48).unwrap_err().contains("最多 3 個"));
        // 記憶體很吃緊：標記各縮一半
        q.shrink(2);
        let ms = q.marks(now)["marks"].clone();
        assert!(ms.as_array().unwrap().iter().any(|m| m["size"] == 50 && m["cutByMemory"] == true));
        assert!(q.mark_delete(m["id"].as_u64().unwrap() as u32));
        assert!(!q.mark_delete(9999));
    }

    #[test]
    fn mark_when_log_off_opens_until_end() {
        let q = QueryLog::default();
        q.configure(cfg(100, false));
        let m = q.mark_create(1000, "", 30, 10, 48).unwrap();
        assert!(m["warning"].as_str().unwrap().contains("原本沒有開"));
        assert!(q.enabled());
        push(&q, 1100, "a.example.com", ip(2), Kind::Miss);
        assert_eq!(q.marks(1100)["marks"][0]["size"], 1);
        // 到標記結束（10 分鐘）主紀錄關掉，標記留著
        push(&q, 1600, "b.example.com", ip(2), Kind::Miss);
        assert!(!q.enabled());
        assert_eq!(q.marks(1600)["marks"][0]["size"], 1);
    }

    #[test]
    fn hand_over_keeps_log_and_marks_across_reload() {
        let q = QueryLog::default();
        q.configure(cfg(100, true));
        push(&q, 1000, "a.example.com", ip(2), Kind::Miss);
        q.mark_create(1000, "x", 30, 30, 48).unwrap();
        let h = q.hand_over();
        assert!(!h.is_empty());
        assert!(!q.enabled());
        let n = QueryLog::default();
        n.adopt(h, 1005);
        n.configure(cfg(50, true));
        push(&n, 1010, "b.example.com", ip(2), Kind::Miss);
        let st = n.status(1010);
        assert_eq!(
            (st["capacity"].clone(), st["size"].clone(), st["marks"].clone()),
            (json!(50), json!(2), json!(1))
        );
        assert_eq!(n.marks(1010)["marks"][0]["size"], 2, "進行中的標記照樣收");
        assert!(QueryLog::default().hand_over().is_empty());
    }

    #[test]
    fn capacity_by_memory() {
        assert_eq!(capacity_for(20_000, Some(128 * MB)), 1_000);
        assert_eq!(capacity_for(20_000, Some(256 * MB)), 5_000);
        assert_eq!(capacity_for(20_000, Some(2048 * MB)), 20_000);
        assert_eq!(capacity_for(20_000, None), 20_000);
        assert_eq!(capacity_for(500, Some(128 * MB)), 500);
        assert_eq!(keep_capacity(Some(128 * MB)), 8_000);
        assert_eq!(keep_capacity(Some(448 * MB)), 30_000);
        assert_eq!(keep_capacity(Some(2048 * MB)), 100_000);
        let c = Config::for_memory(20_000, true, 99_999, Some(256 * MB));
        assert_eq!((c.keep_minutes, c.mark_max, c.mark_recs), (KEEP_MAX_MINUTES, 3, 5_000));
        let c = Config::for_memory(20_000, true, 0, None);
        assert_eq!((c.keep_minutes, c.mark_max, c.mark_recs), (1, 5, 20_000));
        const { assert!(REC_BYTES <= 280, "每筆約 270 bytes") };
    }
}
