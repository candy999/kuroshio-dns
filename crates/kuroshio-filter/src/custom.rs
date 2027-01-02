//! 自訂規則層的擴充（3.7.0）：AdGuard Home 的 `$client`、`$ctag`、`$denyallow`、`$dnsrewrite`，
//! 以及「全部網域」的規則（`||*^`、`*$denyallow=…`）。
//!
//! 只有自訂規則會走到這裡（見 `builder.rs` 的 `line()`）；訂閱清單帶這些修飾詞的規則照舊整條略過，
//! 別人的清單不能改寫你的答案，也不能指定裝置。資料放在 [`Extra`]，[`crate::Filter`] 只多一個指標：
//! 沒有這類規則時查詢路徑只多一次空指標檢查，清單層的資料結構沒有變大。
//!
//! 語意照 AdguardTeam/urlfilter 0.23（只看行為，程式是重寫的）：
//! - `$client`、`$ctag`：有列在 `~` 後面的 → 不套用；有列出不帶 `~` 的 → 只套用在那些；都沒命中 `~` → 套用。
//! - `$denyallow`：規則不套用在列出的網域與它們的子網域。
//! - `$dnsrewrite` 先於其他規則；`@@…$dnsrewrite` 只取消 `$dnsrewrite`（`$important` 的要用帶 `$important` 的例外才取消），
//!   一般的 `@@` 例外不影響它。

use std::net::IpAddr;
use std::sync::Arc;

use kuroshio_proto::rewrite::Rewrite;

use crate::filter::{class_of, has_trigrams, lit_trigrams, Query, F_ALLOW, F_IMPORTANT};
use crate::parse::{hosts_domain, is_cosmetic, parse_rule, Body, DnsType, Parsed};
use crate::regex::Regex;
use crate::{dnsrewrite, domain_hash, js, ClientRef};

/// 每次查詢都要逐條比對的自訂規則（「全部網域」、帶擴充修飾詞的萬用字元與正規表示式、沒有固定字串的正規表示式）最多幾條
pub const MAX_CUSTOM_SCAN: usize = 1_000;
/// 帶擴充修飾詞的自訂規則最多幾條（指定網域的用雜湊找，不影響速度，這是記憶體上限）
pub const MAX_CUSTOM_EXTRA: usize = 10_000;
/// 同一個網域的 `$dnsrewrite` 合併後最多幾筆記錄
const MAX_RECORDS: usize = 64;

/// `$client` 的一個值
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClientId {
    Net(IpAddr, u8),
    Mac([u8; 6]),
    Name(Box<str>),
}

impl ClientId {
    fn parse(v: &str) -> ClientId {
        if let Ok(ip) = v.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return ClientId::Net(ip, if ip.is_ipv4() { 32 } else { 128 });
        }
        if let Some((a, p)) = v.split_once('/') {
            if let (Ok(ip), Ok(p)) = (a.parse::<IpAddr>(), p.parse::<u8>()) {
                if p <= if ip.is_ipv4() { 32 } else { 128 } {
                    // `::ffff:192.168.1.0/120` 就是 192.168.1.0/24
                    if let (IpAddr::V6(_), v4 @ IpAddr::V4(_), 96..) = (ip, ip.to_canonical(), p) {
                        return ClientId::Net(v4, p - 96);
                    }
                    return ClientId::Net(ip, p);
                }
            }
        }
        match parse_mac(v) {
            Some(m) => ClientId::Mac(m),
            None => ClientId::Name(v.into()),
        }
    }

    fn matches(&self, c: &ClientRef<'_>) -> bool {
        match self {
            ClientId::Net(n, p) => in_net(c.ip, *n, *p),
            ClientId::Mac(m) => c.mac.as_ref() == Some(m),
            ClientId::Name(n) => c.name == Some(&**n),
        }
    }
}

/// `aa:bb:cc:dd:ee:ff`、`aa-bb-cc-dd-ee-ff`（不分大小寫）
fn parse_mac(v: &str) -> Option<[u8; 6]> {
    let sep = if v.contains('-') { '-' } else { ':' };
    let mut out = [0u8; 6];
    let mut n = 0;
    for p in v.split(sep) {
        if n == 6 || p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        out[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6).then_some(out)
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).checked_shr(32 - u32::from(prefix)).unwrap_or(0) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).checked_shr(128 - u32::from(prefix)).unwrap_or(0) == 0,
        _ => false,
    }
}

/// 帶 `~` 的與不帶的分開
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cond<T> {
    pub include: Vec<T>,
    pub exclude: Vec<T>,
}

impl<T> Cond<T> {
    fn new() -> Cond<T> {
        Cond {
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }
    fn holds(&self, m: impl Fn(&T) -> bool) -> bool {
        !self.exclude.iter().any(&m) && (self.include.is_empty() || self.include.iter().any(&m))
    }
}

#[derive(Debug)]
pub(crate) enum ExtBody {
    /// 全部網域
    All,
    Exact(u64),
    Suffix(u64),
    Pattern {
        re: Regex,
        lit: Option<Box<str>>,
        tri: Option<(u16, u16)>,
    },
}

/// 一條擴充規則
#[derive(Debug)]
pub(crate) struct ExtRule {
    pub body: ExtBody,
    pub allow: bool,
    pub important: bool,
    pub meta: u8,
    pub dnstype: Option<Box<DnsType>>,
    pub client: Option<Box<Cond<ClientId>>>,
    pub ctag: Option<Box<Cond<Box<str>>>>,
    /// `$denyallow` 的網域雜湊
    pub denyallow: Box<[u64]>,
    pub rewrite: Option<Arc<Rewrite>>,
    pub text: Box<str>,
}

impl ExtRule {
    /// 要知道是哪一台裝置才能判斷
    pub fn device(&self) -> bool {
        self.client.is_some() || self.ctag.is_some()
    }
    /// 每次查詢都要逐條比對
    pub fn scan(&self) -> bool {
        matches!(self.body, ExtBody::All | ExtBody::Pattern { .. })
    }
    /// 沒有任何限制條件（`$client`、`$ctag`、`$dnstype`、`$denyallow`）
    pub fn unrestricted(&self) -> bool {
        !self.device() && self.dnstype.is_none() && self.denyallow.is_empty()
    }
    fn class(&self) -> usize {
        class_of((if self.allow { F_ALLOW } else { 0 }) | (if self.important { F_IMPORTANT } else { 0 }))
    }

    /// 網域以外的條件。`client` 是 None（寫共用快取時）：要看裝置的規則一律不套用
    fn holds(&self, q: &Query<'_>, client: Option<&ClientRef<'_>>) -> bool {
        if self.device() {
            let Some(c) = client else { return false };
            if self.client.as_ref().is_some_and(|x| !x.holds(|id| id.matches(c))) {
                return false;
            }
            if self.ctag.as_ref().is_some_and(|x| !x.holds(|t| c.tags.iter().any(|y| **y == **t))) {
                return false;
            }
        }
        if self.dnstype.as_ref().is_some_and(|d| !q.qtype_matches(d)) {
            return false;
        }
        self.denyallow.is_empty() || !q.levels.iter().any(|(_, h)| self.denyallow.contains(h))
    }

    /// 「全部網域」與樣式（指定網域的由 [`Extra::by_domain`] 找）
    fn body_matches(&self, q: &Query<'_>) -> bool {
        match &self.body {
            ExtBody::All => true,
            ExtBody::Pattern { re, lit, tri } => {
                if let Some(l) = lit {
                    if tri.is_some_and(|t| !has_trigrams(q, t)) || !q.name.contains(&**l) {
                        return false;
                    }
                }
                re.is_match_within(q.chars(), &q.fuel)
            }
            _ => false,
        }
    }

    fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        let ids = |v: &Vec<ClientId>| {
            v.capacity() * size_of::<ClientId>() + v.iter().map(|x| if let ClientId::Name(n) = x { n.len() } else { 0 }).sum::<usize>()
        };
        let tags = |v: &Vec<Box<str>>| v.capacity() * size_of::<Box<str>>() + v.iter().map(|x| x.len()).sum::<usize>();
        self.text.len()
            + self.denyallow.len() * 8
            + self.dnstype.as_ref().map_or(0, |d| size_of::<DnsType>() + d.heap_bytes())
            + self
                .client
                .as_ref()
                .map_or(0, |c| size_of::<Cond<ClientId>>() + ids(&c.include) + ids(&c.exclude))
            + self
                .ctag
                .as_ref()
                .map_or(0, |c| size_of::<Cond<Box<str>>>() + tags(&c.include) + tags(&c.exclude))
            + self.rewrite.as_ref().map_or(0, |r| size_of::<Rewrite>() + r.records.len() * 48)
            + match &self.body {
                ExtBody::Pattern { re, lit, .. } => re.heap_bytes() + lit.as_ref().map_or(0, |l| l.len()),
                _ => 0,
            }
    }
}

/// 一行自訂規則
#[derive(Debug)]
pub(crate) enum Line {
    /// 沒有用到擴充：照原本的解析（`parse_rule`）
    Plain,
    Rule {
        rule: ExtRule,
        badfilter: bool,
    },
    /// 寫錯或不會生效：整條不採用（白話原因）
    Bad(String),
}

/// 純網域行後面的註解（`example.net # 說明`）：自訂規則層把註解去掉
pub(crate) fn strip_comment(line: &str) -> &str {
    let t = js::trim(line);
    if let Some(i) = t.find('#') {
        let head = js::trim(&t[..i]);
        if head.len() < i && !head.is_empty() && js::is_domain(&js::lower(head)) {
            return head;
        }
    }
    line
}

/// 樣式與修飾詞分開（照 urlfilter：最後一個沒有跳脫的 `$`；結尾是 `/` 的正規表示式沒有修飾詞）
pub(crate) fn split_rule(s: &str) -> (&str, Option<&str>) {
    if s.len() > 1 && s.starts_with('/') && s.ends_with('/') {
        return (s, None);
    }
    let b = s.as_bytes();
    match (0..b.len()).rev().find(|&i| b[i] == b'$' && (i == 0 || b[i - 1] != b'\\')) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

/// 依分隔字元切開：`\` 跳脫的、引號裡的不切（引號要緊接在 `=`、`|`、`~` 或開頭後面才算）。跳脫字元留著
fn split_escaped(s: &str, sep: u8) -> Vec<&str> {
    fn run(s: &str, sep: u8, quotes: bool) -> (Vec<&str>, bool) {
        let b = s.as_bytes();
        let (mut out, mut start, mut i, mut quote) = (Vec::new(), 0, 0, 0u8);
        while i < b.len() {
            let c = b[i];
            if c == b'\\' {
                i += 2;
                continue;
            }
            if quote != 0 {
                if c == quote {
                    quote = 0;
                }
            } else if quotes && (c == b'"' || c == b'\'') && (i == start || matches!(b[i - 1], b'=' | b'|' | b'~')) {
                quote = c;
            } else if c == sep {
                out.push(&s[start..i]);
                start = i + 1;
            }
            i += 1;
        }
        out.push(&s[start..]);
        (out, quote != 0)
    }
    match run(s, sep, true) {
        // 引號沒有收尾：當成一般字元
        (_, true) => run(s, sep, false).0,
        (v, false) => v,
    }
}

/// 去掉跳脫：只有列出的字元前面的 `\` 才拿掉
fn unescape(s: &str, set: &[char]) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' && it.peek().is_some_and(|n| set.contains(n)) {
            continue;
        }
        out.push(c);
    }
    out
}

/// `$client`、`$ctag` 的值
fn cond<T>(v: &str, what: &str, make: impl Fn(&str) -> Result<T, String>) -> Result<Cond<T>, String> {
    let mut c = Cond::new();
    for part in split_escaped(v, b'|') {
        let part = js::trim(part);
        let (neg, p) = match part.strip_prefix('~') {
            Some(r) => (true, r),
            None => (false, part),
        };
        let quoted = p.len() >= 2 && (p.starts_with('\'') || p.starts_with('"')) && p.as_bytes()[0] == p.as_bytes()[p.len() - 1];
        let p = if quoted { &p[1..p.len() - 1] } else { p };
        let p = unescape(p, &['\'', '"', ',', '|', '$']);
        if p.is_empty() {
            return Err(format!("${what} 沒有值（要寫成 ${what}=…）"));
        }
        let x = make(&p)?;
        if neg { &mut c.exclude } else { &mut c.include }.push(x);
    }
    Ok(c)
}

/// 「全部網域」的樣式：`*`、`||*^`、`||*`、`*^`、`||`、`|`、空的
fn is_all(p: &str) -> bool {
    let t = p.trim_start_matches('|');
    if t.is_empty() {
        return p.len() <= 2;
    }
    let t = t.strip_suffix('|').unwrap_or(t);
    let t = t.strip_suffix('^').unwrap_or(t);
    !t.is_empty() && t.bytes().all(|b| b == b'*')
}

/// `||ntp.^`：名稱裡有一段正好是 `ntp` 的網域（`ntp.example.com`、`tw.pool.ntp.example.org`）。照字面是「結尾是 `ntp.`」，
/// 不會命中任何名稱，寫的人要的是這一段。只有一段的才算：`||example.com.^` 是結尾多一個點的一般網域
fn label_anywhere(p: &str) -> Option<String> {
    let l = p.strip_prefix("||")?.strip_suffix(".^")?;
    (!l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')).then(|| l.to_ascii_lowercase())
}

const EXT_KEYS: [&str; 4] = ["client", "ctag", "denyallow", "dnsrewrite"];

fn options(opts: &str) -> impl Iterator<Item = (String, Option<&str>)> {
    split_escaped(opts, b',').into_iter().filter_map(|o| {
        let o = js::trim(o);
        let (k, v) = match o.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (o, None),
        };
        (!o.is_empty()).then(|| (js::lower(js::trim(k)).into_owned(), v))
    })
}

/// 解析一行自訂規則；沒有用到擴充的回 [`Line::Plain`]
pub(crate) fn parse(line: &str, meta: u8) -> Line {
    let s = js::trim(line);
    if s.is_empty() || s.starts_with(['!', '#', '[']) || is_cosmetic(s) || hosts_domain(s).is_some() {
        return Line::Plain;
    }
    let (allow, rest) = match s.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, s),
    };
    let (pattern, opts) = split_rule(rest);
    if pattern.starts_with('/') && !(pattern.len() > 1 && pattern.ends_with('/')) {
        return Line::Plain;
    }
    let ext = opts.is_some_and(|o| options(o).any(|(k, _)| EXT_KEYS.contains(&&*k)));
    // `||^`：很多人寫來指「全部網域」（照字面是「沒有網域」，不會命中任何名稱），照意思處理
    let nothing = matches!(pattern, "^" | "|^" | "||^");
    let all = nothing || is_all(pattern);
    if !ext && !all && label_anywhere(pattern).is_none() {
        return Line::Plain;
    }
    match parse_ext(line, allow, pattern, opts.unwrap_or(""), all, meta) {
        Ok((rule, badfilter)) => Line::Rule { rule, badfilter },
        Err(e) => Line::Bad(e),
    }
}

fn parse_ext(line: &str, allow: bool, pattern: &str, opts: &str, all: bool, meta: u8) -> Result<(ExtRule, bool), String> {
    let mut r = ExtRule {
        body: ExtBody::All,
        allow,
        important: false,
        meta,
        dnstype: None,
        client: None,
        ctag: None,
        denyallow: Box::new([]),
        rewrite: None,
        text: js::trim(line).into(),
    };
    let mut badfilter = false;
    for (k, v) in options(opts) {
        let need = || v.filter(|v| !v.is_empty()).ok_or_else(|| format!("${k} 沒有值（要寫成 ${k}=…）"));
        match &*k {
            "important" => r.important = true,
            "badfilter" => badfilter = true,
            "match-case" | "~match-case" => {}
            "dnstype" => {
                let v = need()?;
                if let Some(t) = unknown_dnstype(v) {
                    return Err(format!("$dnstype 不認得類型「{t}」"));
                }
                r.dnstype = Some(Box::new(DnsType::parse(v)));
            }
            "client" => r.client = Some(Box::new(cond(need()?, "client", |v| Ok(ClientId::parse(v)))?)),
            "ctag" => {
                r.ctag = Some(Box::new(cond(need()?, "ctag", |v| {
                    if v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
                        Ok(Box::from(v))
                    } else {
                        Err(format!("標籤「{v}」只能用小寫英文、數字與底線"))
                    }
                })?))
            }
            "denyallow" => {
                r.denyallow = need()?
                    .split('|')
                    .map(|d| {
                        let l = js::lower(js::trim(d));
                        let x = l.strip_suffix('.').unwrap_or(&l);
                        if js::is_domain(x) {
                            Ok(domain_hash(x))
                        } else {
                            Err(format!("$denyallow 的「{d}」不是網域（不能用 ~ 或 *）"))
                        }
                    })
                    .collect::<Result<_, _>>()?;
            }
            "dnsrewrite" => {
                let v = unescape(v.unwrap_or(""), &[',', '$']);
                r.rewrite = Some(Arc::new(dnsrewrite::parse(&v)?));
            }
            _ => return Err(unsupported_key(&k)),
        }
    }
    if all {
        // 照 urlfilter 的 isTooWide：太短又沒有限制條件的不採用；`||*^` 這種寫明了的照意思處理
        if (pattern.len() < 3 || !pattern.contains('*')) && r.unrestricted() {
            return Err("範圍太大：對象是全部網域、又沒有限制條件，不採用（AdGuard Home 也是）。真的要全部擋掉請寫 ||*^".into());
        }
        return Ok((r, badfilter));
    }
    if let Some(label) = label_anywhere(pattern) {
        let re = Regex::parse(&format!(r"(^|\.){label}(\.|$)")).map_err(|_| "樣式寫錯了".to_string())?;
        r.body = ExtBody::Pattern {
            tri: lit_trigrams(&label),
            lit: Some(label.into_boxed_str()),
            re,
        };
        return Ok((r, badfilter));
    }
    r.body = match parse_rule(pattern, false) {
        Parsed::Rule(p) => match p.body {
            Body::Exact(d) => ExtBody::Exact(domain_hash(&d)),
            Body::Suffix(d) => ExtBody::Suffix(domain_hash(&d)),
            Body::Pattern { re, lit } => ExtBody::Pattern {
                tri: lit.as_deref().and_then(lit_trigrams),
                lit: lit.map(String::into_boxed_str),
                re,
            },
        },
        Parsed::Unsupported { regex_feature: true } => return Err("正規表示式用了不支援的語法（反向參照、後顧）".into()),
        Parsed::Unsupported { .. } => return Err("樣式有網址路徑，DNS 只看得到網域".into()),
        Parsed::Skip => return Err("樣式寫錯了（正規表示式的括號、中括號有沒有成對？）".into()),
    };
    Ok((r, badfilter))
}

/// 第一個不認得的 `$dnstype` 類型
pub(crate) fn unknown_dnstype(v: &str) -> Option<&str> {
    v.split('|')
        .map(|t| t.strip_prefix('~').unwrap_or(t))
        .find(|t| crate::qtype_from_name(t).is_none())
}

pub(crate) fn unsupported_key(k: &str) -> String {
    match k {
        "respgeo" => "不支援 $respgeo（要看答案的 IP 在哪個國家）".into(),
        "domain" => "不支援 $domain（要知道是哪個網頁發出的，DNS 看不到）；要指定裝置請用 $client".into(),
        _ => format!("不支援修飾詞 ${k}（瀏覽器外掛用的，DNS 看不到這些資訊）"),
    }
}

/// 第一個不支援的修飾詞
pub(crate) fn first_unsupported(opts: &str) -> Option<String> {
    const OK: [&str; 5] = ["important", "badfilter", "dnstype", "match-case", "~match-case"];
    options(opts)
        .map(|o| o.0)
        .find(|k| !OK.contains(&&**k) && !EXT_KEYS.contains(&&**k))
}

/// `$badfilter` 比對用：動作、樣式、修飾詞排序後的寫法（不含 `badfilter`），所以修飾詞的順序不影響
pub(crate) fn canonical(line: &str) -> String {
    let s = js::trim(line);
    let (allow, rest) = match s.strip_prefix("@@") {
        Some(r) => ("@@", r),
        None => ("", s),
    };
    let (pattern, opts) = split_rule(rest);
    let mut o: Vec<String> = options(opts.unwrap_or(""))
        .filter(|(k, _)| k != "badfilter")
        .map(|(k, v)| match v {
            Some(v) if matches!(&*k, "client" | "ctag" | "denyallow" | "dnstype") => {
                let mut parts = split_escaped(v, b'|');
                parts.sort_unstable();
                format!("{k}={}", parts.join("|"))
            }
            Some(v) => format!("{k}={v}"),
            None => k,
        })
        .collect();
    o.sort_unstable();
    format!("{allow}{pattern}${}", o.join(","))
}

/// 自訂規則層的擴充資料
#[derive(Debug)]
pub(crate) struct Extra {
    pub rules: Box<[ExtRule]>,
    /// （網域雜湊, 規則編號），依雜湊排序
    by_domain: Box<[(u64, u32)]>,
    /// 逐條比對的規則編號
    scan: Box<[u32]>,
    /// 有要看裝置的規則
    pub device: bool,
}

/// 擴充規則的結果
#[derive(Debug, Default)]
pub(crate) struct Found {
    /// （優先等級, 規則編號, 命中的網域起點）
    pub basic: Option<(usize, usize, usize)>,
    pub rewrite: Option<(Arc<Rewrite>, usize)>,
}

impl Extra {
    pub fn new(rules: Vec<ExtRule>) -> Extra {
        let mut by_domain = Vec::new();
        let mut scan = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            match r.body {
                ExtBody::Exact(h) | ExtBody::Suffix(h) => by_domain.push((h, i as u32)),
                _ => scan.push(i as u32),
            }
        }
        by_domain.sort_unstable();
        Extra {
            device: rules.iter().any(ExtRule::device),
            rules: rules.into_boxed_slice(),
            by_domain: by_domain.into_boxed_slice(),
            scan: scan.into_boxed_slice(),
        }
    }

    pub fn needs_mac(&self) -> bool {
        let mac = |c: &Cond<ClientId>| c.include.iter().chain(&c.exclude).any(|x| matches!(x, ClientId::Mac(_)));
        self.rules.iter().any(|r| r.client.as_ref().is_some_and(|c| mac(c)))
    }

    pub fn scan_count(&self) -> usize {
        self.scan.len()
    }

    /// `rewrites`：要不要看 `$dnsrewrite`（CNAME 目標不看，跟 AdGuard Home 一樣只改寫被問的名稱）
    pub fn find(&self, q: &Query<'_>, client: Option<&ClientRef<'_>>, rewrites: bool) -> Found {
        let mut basic: Option<(usize, usize, usize)> = None;
        // 沒有命中就不配置記憶體
        let mut rw: Vec<usize> = Vec::new();
        let mut consider = |i: usize, start: usize, scan: bool| {
            let r = &self.rules[i];
            let class = r.class();
            if r.rewrite.is_some() {
                if !rewrites {
                    return;
                }
            } else if basic.is_some_and(|b| (b.0, b.1) <= (class, i)) {
                return;
            }
            if !r.holds(q, client) || (scan && !r.body_matches(q)) {
                return;
            }
            if r.rewrite.is_some() {
                rw.push(i);
            } else {
                basic = Some((class, i, start));
            }
        };
        if !self.by_domain.is_empty() {
            for (li, &(start, h)) in q.levels.iter().enumerate() {
                let at = self.by_domain.partition_point(|x| x.0 < h);
                for &(_, i) in self.by_domain[at..].iter().take_while(|x| x.0 == h) {
                    let i = i as usize;
                    // 精確規則只比對完整名稱
                    if li == 0 || !matches!(self.rules[i].body, ExtBody::Exact(_)) {
                        consider(i, start, false);
                    }
                }
            }
        }
        for &i in self.scan.iter() {
            consider(i as usize, 0, true);
        }
        let rewrite = if rw.is_empty() { None } else { self.merge(rw, q.name) };
        Found { basic, rewrite }
    }

    /// 套用例外之後合併：CNAME 與不是 NOERROR 的回應碼遇到第一條就用它，其餘的記錄合在一起
    fn merge(&self, mut hit: Vec<usize>, name: &str) -> Option<(Arc<Rewrite>, usize)> {
        hit.sort_unstable();
        let mut live: Vec<(usize, &Arc<Rewrite>, bool)> = Vec::new();
        for &i in &hit {
            let r = &self.rules[i];
            if let (false, Some(w)) = (r.allow, &r.rewrite) {
                // 改寫成自己等於沒有改寫（AdGuard Home 也略過）
                if w.cname.as_deref() != Some(name) {
                    live.push((i, w, r.important));
                }
            }
        }
        for e in hit.iter().map(|&i| &self.rules[i]).filter(|r| r.allow) {
            let Some(x) = &e.rewrite else { continue };
            // 沒有值的 `$dnsrewrite`（跟 `NOERROR;;` 一樣）取消全部
            let any = **x == Rewrite::default();
            live.retain(|(_, w, important)| (*important && !e.important) || !(any || same_rewrite(w, x)));
        }
        let &(first, w, _) = live.first()?;
        if let Some((i, w, _)) = live.iter().find(|(_, w, _)| w.cname.is_some() || w.rcode != 0) {
            return Some(((*w).clone(), *i));
        }
        if live.len() == 1 {
            return Some((w.clone(), first));
        }
        let mut out = Rewrite::default();
        for (_, w, _) in &live {
            for r in &w.records {
                if out.records.len() < MAX_RECORDS && !out.records.contains(r) {
                    out.records.push(r.clone());
                }
            }
        }
        Some((Arc::new(out), first))
    }

    pub fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Extra>()
            + self.rules.len() * std::mem::size_of::<ExtRule>()
            + self.by_domain.len() * std::mem::size_of::<(u64, u32)>()
            + self.scan.len() * 4
            + self.rules.iter().map(ExtRule::heap_bytes).sum::<usize>()
    }
}

/// 例外規則的值是不是指這一條
fn same_rewrite(rule: &Rewrite, exc: &Rewrite) -> bool {
    if exc.cname.is_some() || rule.cname.is_some() {
        return rule.cname == exc.cname;
    }
    rule.rcode == exc.rcode && (exc.rcode != 0 || rule.records == exc.records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(line: &str) -> ExtRule {
        match parse(line, 0) {
            Line::Rule { rule, .. } => rule,
            x => panic!("{line}：{x:?}"),
        }
    }

    #[test]
    fn plain_rules_keep_the_old_parser() {
        for l in [
            "",
            "! x",
            "||example.com^",
            "@@||example.com^$important",
            "example.com",
            "0.0.0.0 example.com",
            "/^ad$/",
            "/^ad[0-9]$/$important",
            "||example.com^$dnstype=AAAA",
            "||example.com^$third-party",
            "example.com##.ad",
            "||ad*.example.com^",
        ] {
            assert!(matches!(parse(l, 0), Line::Plain), "{l}");
        }
    }

    #[test]
    fn client_values() {
        let r = ext("||example.com^$client=192.168.1.7|~192.168.0.0/24|AA-BB-cc-dd-ee-0f|\"客廳, 電視\"");
        let c = r.client.unwrap();
        assert_eq!(
            c.include,
            vec![
                ClientId::Net("192.168.1.7".parse().unwrap(), 32),
                ClientId::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
                ClientId::Name("客廳, 電視".into())
            ]
        );
        assert_eq!(c.exclude, vec![ClientId::Net("192.168.0.0".parse().unwrap(), 24)]);
        // 官方文件的跳脫範例
        let name = |l: &str| match ext(l).client.unwrap() {
            c if c.include.is_empty() => ("~", c.exclude[0].clone()),
            c => ("", c.include[0].clone()),
        };
        assert_eq!(
            name(r"||example.org^$client='Frank\'s laptop'"),
            ("", ClientId::Name("Frank's laptop".into()))
        );
        assert_eq!(
            name(r"||example.org^$client=~'Mary\'s\, John\'s\, and Boris\'s laptops'"),
            ("~", ClientId::Name("Mary's, John's, and Boris's laptops".into()))
        );
        // 沒有收尾的引號當成一般字元
        assert_eq!(name("||example.org^$client='a,important"), ("", ClientId::Name("'a".into())));
        assert!(ext("||example.org^$client=Bob's Mac,important").important);
        for bad in [
            "||example.org^$client=",
            "||example.org^$client",
            "||example.org^$client=a|",
            "||example.org^$ctag=~",
        ] {
            assert!(matches!(parse(bad, 0), Line::Bad(_)), "{bad}");
        }
    }

    #[test]
    fn nets() {
        let hit = |id: &str, ip: &str| {
            ClientId::parse(id).matches(&ClientRef {
                ip: ip.parse().unwrap(),
                mac: None,
                name: None,
                tags: &[],
            })
        };
        assert!(hit("192.168.0.0/24", "192.168.0.255") && !hit("192.168.0.0/24", "192.168.1.0"));
        assert!(hit("192.168.0.9/24", "192.168.0.1"), "主機位元不是 0 也照網段算");
        assert!(hit("0.0.0.0/0", "198.51.100.1") && !hit("0.0.0.0/0", "2001:db8::1"));
        assert!(hit("::/0", "2001:db8::1") && hit("2001:db8::/32", "2001:db8:ffff::1") && !hit("2001:db8::/32", "2001:db9::1"));
        assert!(hit("192.168.1.2", "::ffff:192.168.1.2"), "IPv4 對應位址");
        assert!(hit("::ffff:192.168.1.0/120", "192.168.1.9") && !hit("::ffff:192.168.1.0/120", "192.168.2.9"));
        assert_eq!(ClientId::parse("192.168.1.0/33"), ClientId::Name("192.168.1.0/33".into()));
    }

    #[test]
    fn wide_patterns() {
        for l in [
            "||*^",
            "@@||*^",
            "||*",
            "*$denyallow=com|net",
            "@@*$denyallow=com|net",
            "$dnstype=AAAA,denyallow=example.org,dnsrewrite=NOERROR;;",
            "||$client=192.168.1.5",
            "||*^$client=192.168.1.5,dnsrewrite=NXDOMAIN;;",
            "||^$client=192.168.1.5",
            "^$client=192.168.1.5",
        ] {
            assert!(matches!(ext(l).body, ExtBody::All), "{l}");
        }
        for l in ["*", "||", "@@*", "*$important", "$dnsrewrite=NXDOMAIN;;", "^", "||^", "@@||^"] {
            assert!(matches!(parse(l, 0), Line::Bad(_)), "{l}");
        }
    }

    #[test]
    fn regex_with_slash_in_options() {
        let r = ext("/^ads[0-9]+\\./$client=192.168.0.0/24");
        assert!(matches!(r.body, ExtBody::Pattern { .. }));
        assert!(r.client.is_some());
        let r = ext(r"/^a$/$dnsrewrite=NOERROR;TXT;price\$5\, ok");
        assert_eq!(
            r.rewrite.unwrap().records[0].1,
            kuroshio_proto::message::RData::Raw(b"\x0bprice$5, ok"[..].to_vec())
        );
    }

    #[test]
    fn canonical_text() {
        assert_eq!(
            canonical("||a.example^$badfilter,client=b|a,important"),
            canonical(" ||a.example^$important,client=a|b ")
        );
        assert_ne!(canonical("||a.example^$client=a"), canonical("||a.example^$client=b"));
    }

    #[test]
    fn trailing_comment() {
        assert_eq!(strip_comment("example.net # 說明"), "example.net");
        assert_eq!(strip_comment("||example.net^ # x"), "||example.net^ # x");
        assert_eq!(strip_comment("example.com#@#.ad"), "example.com#@#.ad");
        assert_eq!(strip_comment("# example.net # x"), "# example.net # x");
    }
}
