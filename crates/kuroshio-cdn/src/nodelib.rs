//! 附帶的節點庫（3.8.0）：`data/seed/cdn-nodes.bin`（IPv4）、`cdn-nodes6.bin`（IPv6，3.8.1），由 `tools/node-library.js` 從實測結果產生。
//!
//! 新安裝的機器第一次遇到一個網站時，從 CNAME 認出是哪一家、哪一種類型，就能從這裡拿幾個已知比較近的節點來量，
//! 不必先帶好幾個網段問 DNS。裡面的延遲是別人家的線路量的，**只用來決定先試誰**：每個節點都要在這條線路上重新量、
//! 用那個網站的名稱驗證過才會用。沒有任何網站名稱。
//!
//! - 唯讀，不寫 Flash。開機只讀檔頭（每家一筆，幾 KB）；用到哪一家才讀、才解壓那一家，挑完就放掉，只留挑好的幾個。
//! - 沒有檔案、檔案壞了、格式不認得：當成沒有節點庫，其他照常。
//! - 內容當成不可信的輸入：每個長度都有上限、每次讀都檢查邊界。
//!
//! 檔案（數字都是小端序）：`KRNL`、格式（1 = IPv4、2 = IPv6）、來源電信的 AS 號碼 u32、日期 u32（20270101）、業者數 u8，
//! 每家：名稱（u8 長度＋文字）、台灣有沒有 u8、可借用程度 u8、個數、解開、壓縮後大小各 u32；
//! 接著依序是每家一段 zstd，解開後：類型表（可借用程度 u8、u8 長度＋文字）、類型組合表，
//! 再來三欄：位址（跟前一個的差，varint）、延遲級距（高 5 位元）＋服務過幾個網站（低 3 位元）、類型組合的編號（varint）。
//! 同一種類型、同一個網段（IPv4 是 /24、IPv6 是 /64）、同一個級距只留代表。

use crate::providers::zone_of;
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// 相對於 `seed/`
pub const FILE: &str = "cdn-nodes.bin";
/// IPv6 的（3.8.1）。另外一個檔：舊版不認得，退版也不會誤讀
pub const FILE6: &str = "cdn-nodes6.bin";

/// 找節點流程的參數（3.8.0）。依據是實測（規格 13 第 9 節），要調就改這裡
pub mod tune {
    /// 已知的節點（自己收過的加節點庫的）一次最多量幾個、最多驗證幾個。
    /// 補測：第 1 個就能用的 50%、前 2 個 54%、前 3 個 56%、前 4 個 58%，再多沒有意義
    pub const KNOWN_TRY: usize = 3;
    pub const KNOWN_HTTPS: usize = 2;
    /// 其中節點庫的最多幾個（不同 /24）：可借用程度低（一成以下）、中（或沒有資料）、高（九成以上）
    pub const LIB_TRY: [usize; 3] = [0, 2, 3];
    /// 延遲差在這個範圍內的當成一樣快，先試服務過比較多網站的（毫秒）
    pub const GRADE_MS: u16 = 12;
    /// 一種類型挑好之後最多留幾個、最多記幾種類型（只在記憶體）
    pub const KEEP: usize = 24;
    pub const KEEP_KINDS: usize = 32;
    /// 鄰近網段問到的最多新量幾個。已知的最多 3 個（3.7.x 是 4 個），合起來不比以前多
    pub const NEAR_CONNECTS: usize = 16;
    /// 一個網站最多做幾次 HTTPS（不含 IPv6）。3.7.x 最壞的情況是 11 次以上
    pub const HTTPS_MAX: u32 = 11;
    /// 台灣沒有節點的業者：平常只帶幾個台灣網段去問；隔多久全部問一次（分鐘），它進台灣就會發現
    pub const TW_FEW: usize = 1;
    pub const TW_FULL_MIN: u32 = 7 * 24 * 60;
    /// 不是來源電信的線路：量過幾個之後才決定要不要照節點庫的順序；這個比例以上差很多就不照
    pub const SAMPLE_MIN: u16 = 8;
    pub const SAMPLE_OFF: f32 = 0.5;
    /// 同一種類型連續幾個網站都借不到，就改成每 8 次試一次
    pub const BORROW_FAILS: u16 = 12;
    /// 連線時間落在這裡：第一個封包掉了、系統 1 秒後重送，不是節點的延遲（毫秒）
    pub const RESENT_MS: (f64, f64) = (900.0, 1200.0);
}

// ---------------- 讀檔的上限 ----------------
const MAX_FILE: u64 = 4 << 20;
const MAX_HEAD: u64 = 64 << 10;
/// 一家最多幾個節點、解開之後最多多大
const MAX_NODES: u32 = 200_000;
const MAX_RAW: u32 = 2 << 20;
const MAX_KINDS: usize = 4096;

/// 這一家在台灣有沒有節點（起始值，之後以自己問到的為準）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InTaiwan {
    No,
    Few,
    Yes,
    Unknown,
}

/// 這一類的已知節點，拿去開同類的其他網站打不打得開
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Share {
    Low,
    Middle,
    High,
}

impl Share {
    fn of(b: u8) -> Share {
        match b {
            0 => Share::Low,
            2 => Share::High,
            _ => Share::Middle,
        }
    }
    pub fn tries(self) -> usize {
        tune::LIB_TRY[self as usize]
    }
}

#[derive(Debug, Clone)]
struct Entry {
    tw: InTaiwan,
    share: Share,
    n: u32,
    raw: u32,
    len: u32,
    at: u64,
}

/// 一個候選
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cand {
    pub ip: IpAddr,
    /// 來源線路上的延遲（級距的中間值）
    pub ms: u16,
    /// 已知服務過同一種類型；false = 類型不明，只知道是這一家的
    pub typed: bool,
}

/// 一種類型挑出來的結果（每個網段一個，照該試的順序）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    pub share: Share,
    pub list: Vec<Cand>,
}

/// （業者，類型）
type Kind = (String, String);

pub struct NodeLib {
    file: PathBuf,
    v6: bool,
    /// 資料是在哪個電信量的（AS 號碼）、日期（20270101）
    pub asn: u32,
    pub date: u32,
    index: HashMap<Box<str>, Entry>,
    cache: Mutex<Vec<(Kind, Arc<Picked>)>>,
}

/// CNAME 類型：四段以上取最後三段，不到的取主網域（第三段多半是那個網站自己的代號）；小寫。
/// 同 `tools/node-library.js` 的 `kindOf`
pub fn kind_of(cname: &str) -> String {
    let h = cname.trim_end_matches('.');
    match h.rmatch_indices('.').nth(2) {
        Some((i, _)) => &h[i + 1..],
        None => zone_of(h),
    }
    .to_ascii_lowercase()
}

/// FNV-1a 64 位元。沒收錄的 CDN 在節點庫裡只記這個，不寫主網域
fn zone_hash(s: &str) -> String {
    let h = s
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
    format!("{h:016x}")
}

/// 級距 → 毫秒（中間值）：0～63 每 4 毫秒一級、64～127 每 8、128 以上每 16。同工具的 `levelOf`
fn level_ms(l: u8) -> u16 {
    let l = l as u16;
    match l {
        0..=15 => l * 4 + 2,
        16..=23 => 64 + (l - 16) * 8 + 4,
        _ => 128 + (l - 24) * 16 + 8,
    }
}

/// 逐步讀一段位元組：超出範圍回 None
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn text(&mut self) -> Option<&'a str> {
        let n = self.u8()? as usize;
        std::str::from_utf8(self.take(n)?).ok()
    }
    fn varint128(&mut self) -> Option<u128> {
        let mut v = 0u128;
        for i in 0..19 {
            let b = self.u8()?;
            let x = (b & 127) as u128;
            if i == 18 && x > 3 {
                return None;
            }
            v |= x << (7 * i);
            if b < 128 {
                return Some(v);
            }
        }
        None
    }
    fn varint(&mut self) -> Option<u32> {
        let mut v = 0u64;
        for i in 0..5 {
            let b = self.u8()?;
            v |= ((b & 127) as u64) << (7 * i);
            if b < 128 {
                return u32::try_from(v).ok();
            }
        }
        None
    }
}

/// 位址的整數：IPv4 是 `u32`、IPv6 是 `u128`（分開編譯，IPv4 的不必用 128 位元算）
trait Addr: Copy + Ord + Default {
    fn read(c: &mut Cur) -> Option<Self>;
    fn plus(self, d: Self) -> Option<Self>;
    /// 網段：同一段只留一個
    fn net(self) -> Self;
    /// 公開位址；不是就不用
    fn public(self) -> Option<IpAddr>;
}

impl Addr for u32 {
    fn read(c: &mut Cur) -> Option<u32> {
        c.varint()
    }
    fn plus(self, d: u32) -> Option<u32> {
        self.checked_add(d)
    }
    fn net(self) -> u32 {
        self >> 8
    }
    fn public(self) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(self))).filter(crate::ecs::is_public)
    }
}

impl Addr for u128 {
    fn read(c: &mut Cur) -> Option<u128> {
        c.varint128()
    }
    fn plus(self, d: u128) -> Option<u128> {
        self.checked_add(d)
    }
    fn net(self) -> u128 {
        self >> 64
    }
    fn public(self) -> Option<IpAddr> {
        Some(IpAddr::V6(Ipv6Addr::from(self))).filter(crate::ecs::is_public)
    }
}

impl NodeLib {
    /// 只讀檔頭。沒有檔案回 None；檔案不對記一行警告、一樣回 None
    pub fn open(file: &Path) -> Option<NodeLib> {
        if !file.exists() {
            return None;
        }
        match Self::read_head(file) {
            Ok(l) => {
                info!(
                    "附帶的節點庫：{} 家 CDN、{} 個 {}（AS{}，{}）",
                    l.index.len(),
                    l.total(),
                    if l.v6 { "IPv6" } else { "IPv4" },
                    l.asn,
                    l.date
                );
                Some(l)
            }
            Err(e) => {
                warn!("附帶的節點庫讀不了，照沒有節點庫的方式運作：{e}");
                None
            }
        }
    }

    fn read_head(file: &Path) -> Result<NodeLib, String> {
        let mut f = std::fs::File::open(file).map_err(|e| e.to_string())?;
        let size = f.metadata().map_err(|e| e.to_string())?.len();
        if size > MAX_FILE {
            return Err(format!("檔案太大（{size} bytes）"));
        }
        let mut b = Vec::new();
        f.by_ref().take(MAX_HEAD).read_to_end(&mut b).map_err(|e| e.to_string())?;
        Self::parse_head(&b, size, file).ok_or_else(|| "格式不對".into())
    }

    fn parse_head(b: &[u8], size: u64, file: &Path) -> Option<NodeLib> {
        let mut c = Cur(b);
        if c.take(4)? != b"KRNL" {
            return None;
        }
        let v6 = match c.u8()? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let (asn, date, n) = (c.u32()?, c.u32()?, c.u8()?);
        let mut list = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let name = c.text()?;
            let tw = match c.u8()? {
                0 => InTaiwan::No,
                1 => InTaiwan::Few,
                2 => InTaiwan::Yes,
                _ => InTaiwan::Unknown,
            };
            let share = Share::of(c.u8()?);
            let (n, raw, len) = (c.u32()?, c.u32()?, c.u32()?);
            if n > MAX_NODES || raw > MAX_RAW {
                return None;
            }
            let e = Entry {
                tw,
                share,
                n,
                raw,
                len,
                at: 0,
            };
            list.push((name, e));
        }
        let mut at = (b.len() - c.0.len()) as u64;
        let mut index = HashMap::with_capacity(list.len());
        for (name, mut e) in list {
            e.at = at;
            at += e.len as u64;
            index.insert(name.into(), e);
        }
        // 檔案被截斷或後面多了東西：整個不用
        (at == size).then(|| NodeLib {
            file: file.to_path_buf(),
            v6,
            asn,
            date,
            index,
            cache: Mutex::new(Vec::new()),
        })
    }

    pub fn total(&self) -> u32 {
        self.index.values().map(|e| e.n).sum()
    }

    pub fn has(&self, provider: &str) -> bool {
        self.index.contains_key(provider)
    }

    pub fn in_taiwan(&self, provider: &str) -> InTaiwan {
        self.index.get(provider).map_or(InTaiwan::Unknown, |e| e.tw)
    }

    /// `key`（`nodes.rs` 的鍵：業者，或 `other:主網域`）這一家、`kind` 這一種類型的候選，照該試的順序。
    /// 第一次會讀那一家（在背景的探測裡，不在查詢路徑），結果留著
    pub fn pick(&self, key: &str, kind: &str) -> Option<Arc<Picked>> {
        let (provider, kind) = match key.strip_prefix(crate::providers::OTHER_KEY) {
            Some(z) => (crate::providers::OTHER, zone_hash(z)),
            None => (key, kind.to_string()),
        };
        let e = self.index.get(provider)?;
        let id = (provider.to_string(), kind);
        {
            let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = c.iter().position(|x| x.0 == id) {
                let x = c.remove(i);
                let p = x.1.clone();
                c.push(x);
                return Some(p);
            }
        }
        let parse = if self.v6 { parse::<u128> } else { parse::<u32> };
        let p = match self.block(e).and_then(|b| parse(&b, e, &id.1, provider == crate::providers::OTHER)) {
            Some(p) => p,
            None => {
                warn!("附帶的節點庫裡 {provider} 那一段讀不了，不用它");
                Picked {
                    share: Share::Low,
                    list: vec![],
                }
            }
        };
        let p = Arc::new(p);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= tune::KEEP_KINDS {
            c.remove(0);
        }
        c.push((id, p.clone()));
        Some(p)
    }

    /// 讀並解開一家
    fn block(&self, e: &Entry) -> Option<Vec<u8>> {
        let mut f = std::fs::File::open(&self.file).ok()?;
        f.seek(SeekFrom::Start(e.at)).ok()?;
        let mut out = Vec::with_capacity(e.raw as usize);
        zstd::stream::read::Decoder::new(f.take(e.len as u64))
            .ok()?
            .take(e.raw as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() == e.raw as usize).then_some(out)
    }
}

/// 從一家的內容挑出這一種類型的候選。位址是排好的，同一個網段連在一起：邊讀邊留每個網段最好的，不必整份展開
fn parse<A: Addr>(b: &[u8], e: &Entry, kind: &str, other: bool) -> Option<Picked> {
    let mut share = e.share;
    if b.is_empty() {
        return Some(Picked { share, list: vec![] });
    }
    let mut c = Cur(b);
    // 這個類型在表裡（精確）；沒有的話，主網域一樣的都算（例如新的編號）
    let n = c.varint()? as usize;
    if n > MAX_KINDS {
        return None;
    }
    let (mut exact, mut near) = (None, vec![false; n]);
    let short = zone_of(kind);
    for (i, near) in near.iter_mut().enumerate() {
        let s = Share::of(c.u8()?);
        let k = c.text()?;
        if k == kind {
            exact = Some(i as u32);
            share = s;
        }
        *near = !kind.is_empty() && !other && zone_of(k) == short;
    }
    // 每一種組合對這個類型來說是第幾組：0 = 就是這一種（或主網域一樣）、1 = 類型不明、2 = 別種（不用）
    let m = c.varint()? as usize;
    if m > e.n as usize {
        return None;
    }
    let mut group = Vec::with_capacity(m + 1);
    group.push(1u8);
    for _ in 0..m {
        let mut g = 2;
        for _ in 0..c.varint()?.min(MAX_KINDS as u32) {
            let k = c.varint()?;
            let hit = match exact {
                Some(x) => x == k,
                None => *near.get(k as usize)?,
            };
            if hit {
                g = 0;
            }
        }
        group.push(g);
    }
    if kind.is_empty() {
        // 不知道類型：整家都算「不明」
        group.fill(1);
    }
    let n = e.n as usize;
    let mut ips = Cur(c.0);
    for _ in 0..n {
        A::read(&mut c)?;
    }
    let lv = c.take(n)?;
    // （組別，延遲分級，服務過的網站少的在後，毫秒，位址）：越小越先試
    type Rank<A> = (u8, u16, u8, u16, A);
    let mut best: Vec<Rank<A>> = Vec::new();
    let mut cur: [Option<Rank<A>>; 2] = [None; 2];
    let (mut ip, mut seg) = (A::default(), A::default());
    for &l in lv {
        ip = ip.plus(A::read(&mut ips)?)?;
        let g = *group.get(c.varint()? as usize)?;
        if ip.net() != seg {
            best.extend(cur.iter_mut().filter_map(Option::take));
            seg = ip.net();
        }
        let ms = level_ms(l >> 3);
        if g > 1 {
            continue;
        }
        let r = (g, ms / tune::GRADE_MS, 7 - (l & 7), ms, ip);
        let slot = &mut cur[g as usize];
        if slot.is_none_or(|x| r < x) {
            *slot = Some(r);
        }
    }
    best.extend(cur.into_iter().flatten());
    if best.len() > tune::KEEP * 2 {
        best.select_nth_unstable(tune::KEEP * 2);
        best.truncate(tune::KEEP * 2);
    }
    best.sort_unstable();
    let mut list: Vec<Cand> = Vec::new();
    let mut nets: Vec<A> = Vec::new();
    for (g, _, _, ms, ip) in best {
        // 同一個網段在兩組都有：只留前面那個
        if list.len() >= tune::KEEP || nets.contains(&ip.net()) {
            continue;
        }
        if let Some(a) = ip.public() {
            nets.push(ip.net());
            list.push(Cand { ip: a, ms, typed: g == 0 });
        }
    }
    Some(Picked { share, list })
}

/// 節點庫的延遲跟這條線路合不合（3.8.0，A11）：來源電信的直接照順序；其他電信先抽量，差很多就不照。
/// 只在記憶體；換線路重來
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LibFit {
    /// 這條線路就是來源電信
    pub same_isp: bool,
    n: u16,
    off: u16,
}

impl LibFit {
    /// 量到一個節點庫的節點：`lib` 是庫裡的毫秒
    pub fn seen(&mut self, lib: u16, ms: f64) {
        if !ms.is_finite() || resent(ms) {
            return;
        }
        let lib = lib as f64;
        self.n += 1;
        self.off += (ms > lib * 2.0 + 20.0 || ms < lib / 2.0 - 10.0) as u16;
        if self.n >= tune::SAMPLE_MIN * 4 {
            // 只看最近的：路由會變，之後合了就照回來
            self.n /= 2;
            self.off /= 2;
        }
    }

    /// 照節點庫的順序試嗎
    pub fn trusted(&self) -> bool {
        if self.n < tune::SAMPLE_MIN {
            return self.same_isp;
        }
        (self.off as f32) < self.n as f32 * tune::SAMPLE_OFF
    }

    pub fn reset(&mut self) {
        (self.n, self.off) = (0, 0);
    }

    /// 從候選裡選 `n` 個。照順序的：最前面的，而且庫裡就不比原本快多少的不試；
    /// 不照順序的：第一個，加上平均分散在後面的（近的、遠的都量到，才知道合不合）
    pub fn choose(&self, list: &[Cand], n: usize, good: impl Fn(f64) -> bool) -> Vec<Cand> {
        if self.trusted() {
            return list.iter().filter(|c| good(c.ms as f64)).take(n).copied().collect();
        }
        let (len, n) = (list.len(), n.min(list.len()));
        (0..n).map(|i| list[i * len / n]).collect()
    }
}

/// 第一個封包掉了、1 秒後重送的連線時間：不是節點的延遲
pub fn resent(ms: f64) -> bool {
    (tune::RESENT_MS.0..=tune::RESENT_MS.1).contains(&ms)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// （IP、毫秒級距、服務過幾個、類型組合）
    pub type N<'a> = (&'a str, u8, u8, u8);

    fn varint(o: &mut Vec<u8>, n: impl Into<u128>) {
        let mut n: u128 = n.into();
        while n > 127 {
            o.push((n & 127) as u8 | 128);
            n >>= 7;
        }
        o.push(n as u8);
    }

    /// 測試用的一家：類型（可借用程度，名稱）；組合 i＋1 就是只有第 i 種類型
    pub fn block(kinds: &[(u8, &str)], nodes: &[N]) -> Vec<u8> {
        let mut o = Vec::new();
        varint(&mut o, kinds.len() as u32);
        for (s, k) in kinds {
            o.extend([*s, k.len() as u8]);
            o.extend(k.as_bytes());
        }
        varint(&mut o, kinds.len() as u32);
        for i in 0..kinds.len() {
            varint(&mut o, 1u32);
            varint(&mut o, i as u32);
        }
        let num = |s: &str| match s.parse().unwrap() {
            IpAddr::V4(a) => u32::from(a) as u128,
            IpAddr::V6(a) => a.into(),
        };
        let mut v: Vec<(u128, &N)> = nodes.iter().map(|n| (num(n.0), n)).collect();
        v.sort_by_key(|x| x.0);
        let mut prev = 0;
        for (ip, _) in &v {
            varint(&mut o, ip - prev);
            prev = *ip;
        }
        o.extend(v.iter().map(|x| x.1 .1 << 3 | x.1 .2));
        v.iter().for_each(|x| varint(&mut o, x.1 .3 as u32));
        o
    }

    /// 測試用的節點庫：（業者，台灣，可借用，個數，內容）。檔名是 [`FILE6`] 的寫成 IPv6
    pub fn write(file: &Path, asn: u32, list: &[(&str, u8, u8, u32, Vec<u8>)]) {
        let mut h = b"KRNL".to_vec();
        h.push(if file.ends_with(FILE6) { 2 } else { 1 });
        h.extend(asn.to_le_bytes());
        h.extend(20270101u32.to_le_bytes());
        h.push(list.len() as u8);
        let z: Vec<Vec<u8>> = list.iter().map(|x| zstd::encode_all(&x.4[..], 3).unwrap()).collect();
        for (x, z) in list.iter().zip(&z) {
            h.push(x.0.len() as u8);
            h.extend(x.0.as_bytes());
            h.extend([x.1, x.2]);
            for n in [x.3, x.4.len() as u32, z.len() as u32] {
                h.extend(n.to_le_bytes());
            }
        }
        z.iter().for_each(|z| h.extend(z));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, h).unwrap();
    }

    fn sample() -> PathBuf {
        let f = crate::tests::tmpdir("nodelib").join(FILE);
        let b = block(
            &[(2, "eo.example.net"), (0, "vod.example.net")],
            &[
                ("198.51.100.1", 6, 1, 1),
                ("198.51.100.2", 6, 5, 1), // 同一個 /24：服務過比較多的留下
                ("203.0.113.9", 1, 0, 0),  // 最近，但類型不明：排在後面
                ("192.0.2.7", 6, 3, 1),
                ("192.0.2.8", 1, 7, 2), // 別種類型：不用
            ],
        );
        let o = block(&[(1, &zone_hash("example.net"))], &[("198.51.100.77", 5, 2, 1)]);
        write(&f, 3462, &[("tencent", 1, 1, 5, b), ("other", 3, 1, 1, o)]);
        f
    }

    fn ips(p: &Picked) -> Vec<String> {
        p.list.iter().map(|c| c.ip.to_string()).collect()
    }

    #[test]
    fn same_kind_first_then_unknown_one_per_network() {
        let l = NodeLib::open(&sample()).unwrap();
        assert_eq!((l.asn, l.date, l.total()), (3462, 20270101, 6));
        assert_eq!((l.in_taiwan("tencent"), l.in_taiwan("nobody")), (InTaiwan::Few, InTaiwan::Unknown));
        let p = l.pick("tencent", &kind_of("www.example.com.eo.example.net")).unwrap();
        assert_eq!(ips(&p), ["198.51.100.2", "192.0.2.7", "203.0.113.9"]);
        assert_eq!((p.share, p.list[0].typed, p.list[2].typed), (Share::High, true, false));
        // 沒看過的第三段：主網域一樣的都算，可借用程度用整家的
        let p = l.pick("tencent", "new.example.net").unwrap();
        assert_eq!((p.share, ips(&p).len(), p.list[0].typed), (Share::Middle, 3, true));
        // 可借用程度低的類型：一個都不試
        assert_eq!(l.pick("tencent", "vod.example.net").unwrap().share.tries(), 0);
        // 沒有 CNAME：整家都當類型不明
        assert!(l.pick("tencent", "").unwrap().list.iter().all(|c| !c.typed));
        // 沒收錄的：依主網域的雜湊找
        assert_eq!(ips(&l.pick("other:example.net", "x.example.net").unwrap()), ["198.51.100.77"]);
        assert!(l.pick("other:example.com", "").unwrap().list.is_empty());
        assert!(l.pick("nobody", "").is_none());
    }

    /// IPv6：同一個 /64 只留一個、不是公開位址的不要；檔頭寫的是哪一種就照哪一種解
    #[test]
    fn ipv6_one_per_64() {
        let f = crate::tests::tmpdir("nodelib6").join(FILE6);
        let b = block(
            &[(2, "eo.example.net")],
            &[
                ("2001:db8:1::1", 6, 1, 1),
                ("2001:db8:1::ffff", 6, 5, 1), // 同一個 /64：服務過比較多的留下
                ("2001:db8:1:1::1", 1, 3, 1),
                ("fd00::1", 1, 7, 1), // 內網的
            ],
        );
        write(&f, 3462, &[("tencent", 1, 2, 4, b)]);
        let p = NodeLib::open(&f).unwrap().pick("tencent", "eo.example.net").unwrap();
        assert_eq!(ips(&p), ["2001:db8:1:1::1", "2001:db8:1::ffff"]);
    }

    #[test]
    fn kinds() {
        for (c, k) in [
            ("d111.cloudfront.net.", "cloudfront.net"),
            ("E1.dscB.akamaiedge.net", "dscb.akamaiedge.net"),
            ("www.stream.ne.jp", "stream.ne.jp"),
            ("stream.ne.jp", "stream.ne.jp"),
            ("localhost", ""),
        ] {
            assert_eq!(kind_of(c), k);
        }
    }

    /// 缺檔、截斷、亂改任何一個位元組：不當掉，最多就是沒有候選
    #[test]
    fn damaged_files_are_harmless() {
        let f = sample();
        let good = std::fs::read(&f).unwrap();
        assert!(NodeLib::open(&f.with_extension("none")).is_none());
        for n in 0..good.len() {
            std::fs::write(&f, &good[..n]).unwrap();
            assert!(NodeLib::open(&f).is_none(), "截斷到 {n}");
        }
        for i in 0..good.len() {
            for x in [0x00, 0x7f, 0xff] {
                let mut b = good.clone();
                b[i] = x;
                std::fs::write(&f, &b).unwrap();
                if let Some(l) = NodeLib::open(&f) {
                    for k in ["tencent", "other:example.net"] {
                        let _ = l.pick(k, "eo.example.net");
                    }
                }
            }
        }
        // 沒有壓縮檢查碼也一樣：內容亂掉時解析自己要擋得住
        let b = block(&[(1, "eo.example.net")], &[("198.51.100.1", 1, 1, 1), ("192.0.2.1", 1, 1, 1)]);
        let e = Entry {
            tw: InTaiwan::No,
            share: Share::Middle,
            n: 2,
            raw: 0,
            len: 0,
            at: 0,
        };
        for i in 0..b.len() {
            for x in 0..=255u8 {
                let mut b = b.clone();
                b[i] = x;
                let _ = parse::<u32>(&b, &e, "eo.example.net", false);
                let _ = parse::<u32>(&b[..i], &e, "eo.example.net", false);
                let _ = parse::<u128>(&b, &e, "eo.example.net", false);
            }
        }
    }

    /// 附帶的那兩份：讀得了、每一家都解得開、沒有把網站名稱放進去
    #[test]
    fn bundled_libraries_are_usable() {
        for (file, size, total) in [(FILE, 300_000, 40_000), (FILE6, 100_000, 8_000)] {
            let f = crate::tests::repo().join("data/seed").join(file);
            assert!(std::fs::metadata(&f).unwrap().len() < size);
            let l = NodeLib::open(&f).unwrap();
            assert!(l.asn == 3462 && l.total() > total && l.v6 == (file == FILE6));
            for (name, e) in &l.index {
                let b = l.block(e).unwrap();
                let ok = if l.v6 {
                    parse::<u128>(&b, e, "", false).is_some()
                } else {
                    parse::<u32>(&b, e, "", false).is_some()
                };
                assert!(ok, "{name}");
                let mut c = Cur(&b);
                for _ in 0..c.varint().unwrap_or(0) {
                    c.u8().unwrap();
                    let k = c.text().unwrap();
                    if name.as_ref() == crate::providers::OTHER {
                        assert!(k.len() == 16 && k.bytes().all(|b| b.is_ascii_hexdigit()), "{k}");
                    } else {
                        // 有兩種是靠前面那一段認的（阿里的 a1.、Google 的 ghs.）
                        let of = |p: &str| crate::providers::provider_by_cname(&format!("{p}.{k}"));
                        assert!(["x", "a1", "ghs"].iter().any(|p| of(p) == Some(name.as_ref())), "{name} {k}");
                    }
                }
            }
            let p = l.pick("cloudfront", "cloudfront.net").unwrap();
            assert!(p.share == Share::High && p.list.len() == tune::KEEP && p.list[0].ms < 15);
            assert!(p.list.iter().all(|c| c.ip.is_ipv6() == l.v6));
        }
    }

    #[test]
    fn other_isp_samples_first_and_stops_following_when_far_off() {
        let list: Vec<Cand> = (0..9u8)
            .map(|i| Cand {
                ip: Ipv4Addr::new(192, 0, i, 1).into(),
                ms: 10 + i as u16 * 10,
                typed: true,
            })
            .collect();
        let pick = |f: &LibFit| f.choose(&list, 3, |m| m < 50.0).iter().map(|c| c.ms).collect::<Vec<_>>();
        let mut f = LibFit {
            same_isp: true,
            ..Default::default()
        };
        assert_eq!(pick(&f), [10, 20, 30], "來源電信：照順序");
        f.same_isp = false;
        assert_eq!(pick(&f), [10, 40, 70], "其他電信：先分散抽量");
        (0..8).for_each(|_| f.seen(20, 30.0));
        assert_eq!(pick(&f), [10, 20, 30], "差不多：照順序");
        (0..8).for_each(|_| f.seen(20, 180.0));
        assert!(!f.trusted(), "差很多：不照");
        (0..8).for_each(|_| f.seen(20, 1050.0));
        assert!(!f.trusted(), "重送的不算");
        (0..40).for_each(|_| f.seen(20, 22.0));
        assert!(f.trusted(), "之後合了就照回來");
    }
}
