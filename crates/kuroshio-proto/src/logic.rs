//! 解析流程用的判斷與回應產生（對齊 2.x 的 `lib/dnsmsg.js`）

use crate::message::{normalize, opt_code, rtype, Message, Opt, RData, Record, EDNS_DO};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 上游回應的分類
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Ok,
    NoData,
    NxDomain,
    /// 被上游自己的過濾擋掉（0.0.0.0 之類的 sinkhole 位址、停止解析名單的封鎖頁）
    Blocked,
    ServFail,
    Refused,
    Error,
}

/// 各家過濾型 DNS 的 sinkhole 位址（同 2.x）
const SINKHOLE_V4: [[u8; 4]; 12] = [
    [0, 0, 0, 0],
    [127, 0, 0, 1],
    [0, 0, 0, 1],
    [127, 0, 0, 2],
    [146, 112, 61, 104],
    [146, 112, 61, 105],
    [146, 112, 61, 106],
    [146, 112, 61, 107],
    [146, 112, 61, 108],
    [146, 112, 61, 110],
    [94, 140, 14, 35],
    [94, 140, 14, 33],
];

pub fn is_sinkhole(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => SINKHOLE_V4.contains(&v4.octets()),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

/// 台灣業者 DNS 的停止解析（RPZ）封鎖頁。路上的轉送器把附加區段的標記拿掉時，還認得出來（3.6.9）
const RPZ_PAGES: [Ipv4Addr; 1] = [Ipv4Addr::new(182, 173, 0, 181)];

/// 這個回應是不是上游照停止解析名單（RPZ）改寫過的（3.6.9）。
///
/// - 標記：附加區段有 SOA。RPZ 改寫時會附上名單的 SOA（台灣的是 `rpztw`），正常回應的 SOA 只在權威區段
/// - 答案是內網位址的不算：公司、學校用同一套機制把自己的主機名稱指到內網
fn rpz_rewritten(msg: &Message) -> bool {
    let marked = msg.additionals.iter().any(|r| r.rtype == rtype::SOA);
    if !marked {
        return msg
            .answers
            .iter()
            .any(|a| matches!(a.data, RData::A(ip) if RPZ_PAGES.contains(&ip)));
    }
    !msg.answers.iter().filter_map(ip_of).any(|ip| match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    })
}

/// 上游黑潮的過濾擋掉的：帶 EDE 15（被擋）或 17（被過濾，RFC 8914），回「不存在」、「拒絕」、空答案或
/// 指定的 IP 都一樣（`filter.blockingMode`，3.7.0）。只用在串接的上游；公共 DNS 的回答照 [`classify`]
pub fn blocked_by_ede(msg: &Message) -> bool {
    matches!(msg.rcode, 0 | 3 | 5)
        && msg.opt.as_ref().is_some_and(|o| {
            o.options.iter().any(|(code, d)| {
                *code == opt_code::EDE && d.len() >= 2 && matches!(u16::from_be_bytes([d[0], d[1]]), ede::BLOCKED | ede::FILTERED)
            })
        })
}

pub fn classify(msg: &Message, qtype: u16) -> Class {
    // 停止解析名單擋的（封鎖頁、空答案、「不存在」都有）：當成「上游擋」，改用其他上游的答案，
    // 要不要擋由這台自己的清單決定（原則 3）
    if matches!(msg.rcode, 0 | 3) && rpz_rewritten(msg) {
        return Class::Blocked;
    }
    match msg.rcode {
        0 => {}
        3 => return Class::NxDomain,
        2 => return Class::ServFail,
        5 => return Class::Refused,
        _ => return Class::Error,
    }
    if msg.answers.is_empty() {
        return Class::NoData;
    }
    for a in &msg.answers {
        match a.data {
            RData::A(ip) if is_sinkhole(IpAddr::V4(ip)) => return Class::Blocked,
            RData::Aaaa(ip) if is_sinkhole(IpAddr::V6(ip)) => return Class::Blocked,
            _ => {}
        }
    }
    let has_type = msg.answers.iter().any(|a| a.rtype == qtype);
    if !has_type && (qtype == rtype::A || qtype == rtype::AAAA) {
        return Class::NoData; // 只有 CNAME 沒有最終位址
    }
    Class::Ok
}

/// 答案與權威區段的最小 TTL（不含 OPT）；沒有記錄回 fallback
pub fn min_ttl(msg: &Message, fallback: u32) -> u32 {
    msg.answers.iter().chain(&msg.authorities).map(|r| r.ttl).min().unwrap_or(fallback)
}

/// 否定回應的 TTL：SOA 的 min(ttl, minimum)，沒有 SOA 用 60
pub fn negative_ttl(msg: &Message) -> u32 {
    msg.authorities
        .iter()
        .find_map(|r| match &r.data {
            RData::Soa { minimum, .. } => Some(r.ttl.min(*minimum)),
            _ => None,
        })
        .unwrap_or(60)
}

/// CNAME 鏈的最後一個名稱（小寫、無結尾點）
pub fn terminal_name(msg: &Message, qname: &str) -> String {
    let mut cur = normalize(qname);
    for _ in 0..16 {
        let next = msg
            .answers
            .iter()
            .find(|a| a.rtype == rtype::CNAME && normalize(&a.name) == cur)
            .and_then(|a| a.target());
        match next {
            Some(t) => cur = normalize(t),
            None => break,
        }
    }
    cur
}

/// 回應裡所有 CNAME 的目標
pub fn cname_targets(msg: &Message) -> Vec<String> {
    cname_targets_of(&msg.answers).collect()
}

/// 同 [`cname_targets`]，直接給記錄（快取項目用）
pub fn cname_targets_of(answers: &[Record]) -> impl Iterator<Item = String> + '_ {
    answers
        .iter()
        .filter(|a| a.rtype == rtype::CNAME)
        .filter_map(|a| a.target())
        .map(normalize)
}

/// A / AAAA 記錄的 IP
pub fn ip_of(r: &Record) -> Option<IpAddr> {
    match r.data {
        RData::A(ip) => Some(IpAddr::V4(ip)),
        RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    }
}

/// 回應裡某個類型的所有 IP
pub fn ips_of(msg: &Message, qtype: u16) -> Vec<IpAddr> {
    msg.answers.iter().filter(|a| a.rtype == qtype).filter_map(ip_of).collect()
}

/// ECS 選項（RFC 7871）內容
pub fn ecs_option(ip: IpAddr, prefix: u8) -> Vec<u8> {
    let (family, bytes, max): (u16, Vec<u8>, u8) = match ip {
        IpAddr::V4(v) => (1, v.octets().to_vec(), 32),
        IpAddr::V6(v) => (2, v.octets().to_vec(), 128),
    };
    let prefix = prefix.min(max);
    let n = (prefix as usize).div_ceil(8);
    let mut addr = bytes[..n].to_vec();
    if prefix % 8 != 0 {
        if let Some(last) = addr.last_mut() {
            *last &= 0xffu8 << (8 - prefix % 8);
        }
    }
    let mut out = family.to_be_bytes().to_vec();
    out.push(prefix);
    out.push(0);
    out.extend_from_slice(&addr);
    out
}

/// 由用戶端查詢重新產生乾淨的上游查詢：統一 EDNS 1232、照抄 DO、可加 ECS
pub fn upstream_query(client: &Message, id: u16, ecs: Option<(IpAddr, u8)>) -> Message {
    let mut options = Vec::new();
    if let Some((ip, p)) = ecs {
        options.push((opt_code::ECS, ecs_option(ip, p)));
    }
    Message {
        id,
        flags: crate::message::FLAG_RD | (client.flags & crate::message::FLAG_CD),
        rcode: 0,
        questions: client.questions.iter().take(1).cloned().collect(),
        opt: Some(Opt {
            udp_size: 1232,
            flags: if client.dnssec_ok() { EDNS_DO } else { 0 },
            options,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// 查詢附帶的裝置資訊（3.7.0）：前面的 dnsmasq 用 `add-subnet=32,128`、`add-mac` 加上的。
/// 只取完整的位址（/32、/128）與 6 個位元組的 MAC；要不要相信由呼叫的地方決定
pub fn attached_client(q: &Message) -> (Option<IpAddr>, Option<[u8; 6]>) {
    let (mut ip, mut mac) = (None, None);
    for (c, d) in q.opt.iter().flat_map(|o| &o.options) {
        match *c {
            opt_code::ECS => {
                ip = match (d.get(..3), d.len()) {
                    (Some([0, 1, 32]), 8) => d[4..].first_chunk::<4>().map(|a| IpAddr::from(*a)),
                    (Some([0, 2, 128]), 20) => d[4..].first_chunk::<16>().map(|a| IpAddr::from(*a).to_canonical()),
                    _ => None,
                }
                .filter(|i| !i.is_unspecified())
            }
            opt_code::DNSMASQ_MAC => mac = <[u8; 6]>::try_from(d.as_slice()).ok().filter(|m| *m != [0; 6]),
            _ => {}
        }
    }
    (ip, mac)
}

/// 拿掉查詢附帶的裝置資訊（ECS、MAC）；沒有帶就回 None（照原樣送，不重新編碼）。
/// 問上游的查詢由 [`upstream_query`] 重新產生，本來就不含用戶端的選項；這個給「照原封包轉送」的路用（`resolver.localForward`）
pub fn without_client_info(q: &Message) -> Option<Message> {
    let private = |c: u16| matches!(c, opt_code::ECS | opt_code::DNSMASQ_MAC | opt_code::DNSMASQ_MAC_TEXT);
    if !q.opt.as_ref()?.options.iter().any(|(c, _)| private(*c)) {
        return None;
    }
    let mut m = q.clone();
    m.opt.as_mut()?.options.retain(|(c, _)| !private(*c));
    Some(m)
}

/// Extended DNS Errors（RFC 8914）的資訊代碼
pub mod ede {
    pub const STALE_ANSWER: u16 = 3;
    pub const BLOCKED: u16 = 15;
    pub const FILTERED: u16 = 17;
    pub const NO_REACHABLE_AUTHORITY: u16 = 22;
}

/// 用戶端有 EDNS 時加上 EDE
pub fn add_ede(resp: &mut Message, code: u16, text: &str) {
    if let Some(o) = resp.opt.as_mut() {
        let mut d = code.to_be_bytes().to_vec();
        d.extend_from_slice(text.as_bytes());
        o.options.push((opt_code::EDE, d));
    }
}

/// 被封鎖的答案預設的 TTL（秒，`filter.blockedTtl`；3.5.0 以前固定 10 秒）
pub const BLOCKED_TTL: u32 = 60;

/// 擋掉時怎麼回答（`filter.blockingMode`，3.7.0；選項同 AdGuard Home）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockMode {
    /// A → 0.0.0.0、AAAA → ::、其他類型 → 空答案
    #[default]
    Default,
    /// 回「不存在」（NXDOMAIN）
    NxDomain,
    /// 拒絕（REFUSED）
    Refused,
    /// 指定的 IP；沒有填的那一種與其他類型回空答案
    CustomIp { v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr> },
}

/// 被封鎖的回應（同 2.x）：A → 0.0.0.0、AAAA → ::、其他 → 空回應；TTL `ttl` 秒（`filter.blockedTtl`，預設 [`BLOCKED_TTL`]）
pub fn blocked_response(query: &Message, ttl: u32, ede_code: u16, why: &str) -> Message {
    blocked_response_as(query, BlockMode::Default, ttl, ede_code, why)
}

/// 同 [`blocked_response`]，指定回答方式。每一種都帶 EDE（下游的黑潮靠它認出是「上游擋」），「不存在」與空答案附 SOA
pub fn blocked_response_as(query: &Message, mode: BlockMode, ttl: u32, ede_code: u16, why: &str) -> Message {
    let (rcode, v4, v6) = match mode {
        BlockMode::Default => (0, Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED)),
        BlockMode::NxDomain => (3, None, None),
        BlockMode::Refused => (5, None, None),
        BlockMode::CustomIp { v4, v6 } => (0, v4, v6),
    };
    let mut r = Message::response_to(query, rcode);
    if let Some(q) = query.question() {
        match (q.qtype, v4, v6) {
            (rtype::A, Some(ip), _) => r.answers.push(Record::a(&q.name, ttl, ip)),
            (rtype::AAAA, _, Some(ip)) => r.answers.push(Record::aaaa(&q.name, ttl, ip)),
            _ => {}
        }
        cacheable_negative(&mut r, ttl);
    }
    add_ede(&mut r, ede_code, why);
    r
}

/// 否定回答附的 SOA：讓裝置把「不存在」「沒有這種記錄」記 `ttl` 秒（RFC 2308），否則會一直重問
pub fn negative_soa(owner: &str, ttl: u32) -> Record {
    Record {
        name: owner.to_string(),
        rtype: rtype::SOA,
        class: 1,
        ttl,
        data: RData::Soa {
            mname: "kuroshio.invalid".into(),
            rname: "nobody.invalid".into(),
            serial: 1,
            refresh: 3600,
            retry: 1200,
            expire: 604_800,
            minimum: ttl,
        },
    }
}

/// 「不存在」與空答案沒有 SOA 時補上；其他回應不動
pub fn cacheable_negative(r: &mut Message, ttl: u32) {
    if matches!(r.rcode, 0 | 3) && r.answers.is_empty() && r.authorities.is_empty() {
        if let Some(soa) = r.question().map(|q| negative_soa(&q.name, ttl)) {
            r.authorities.push(soa);
        }
    }
}

pub fn servfail(query: &Message) -> Message {
    let mut r = Message::response_to(query, 2);
    add_ede(&mut r, ede::NO_REACHABLE_AUTHORITY, "所有上游都沒有回應");
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_query;

    fn resp(rcode: u16, answers: Vec<Record>) -> Message {
        let q = Message::parse(&build_query(1, "a.test", 1)).unwrap();
        let mut m = Message::response_to(&q, rcode);
        m.answers = answers;
        m
    }

    #[test]
    fn blocking_modes() {
        let ask = |t| {
            let mut q = Message::parse(&build_query(1, "Ads.example.com", t)).unwrap();
            q.opt = Some(Opt {
                udp_size: 1232,
                ..Default::default()
            });
            q
        };
        let custom = BlockMode::CustomIp {
            v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            v6: None,
        };
        // （方式, 類型, 回應碼, 答案數, SOA 數）
        for (mode, t, rcode, answers, soa) in [
            (BlockMode::Default, 1, 0, 1, 0),
            (BlockMode::Default, 28, 0, 1, 0),
            (BlockMode::Default, 65, 0, 0, 1),
            (BlockMode::NxDomain, 1, 3, 0, 1),
            (BlockMode::NxDomain, 65, 3, 0, 1),
            (BlockMode::Refused, 1, 5, 0, 0),
            (custom, 1, 0, 1, 0),
            (custom, 28, 0, 0, 1),
            (custom, 65, 0, 0, 1),
        ] {
            let r = blocked_response_as(&ask(t), mode, 120, ede::FILTERED, "x");
            let r = Message::parse(&r.encode()).unwrap();
            assert_eq!(
                (r.rcode, r.answers.len(), r.authorities.len()),
                (rcode, answers, soa),
                "{mode:?} {t}"
            );
            if soa == 1 {
                assert_eq!(negative_ttl(&r), 120, "裝置可以記住");
                assert_eq!(r.authorities[0].name, "Ads.example.com");
            }
            // 下游的黑潮都認得是「上游擋」
            assert!(blocked_by_ede(&r), "{mode:?} {t}");
        }
        // 公共 DNS 回「不存在」時就是不存在，有沒有附 EDE 都一樣
        let nx = blocked_response_as(&ask(1), BlockMode::NxDomain, 60, ede::FILTERED, "x");
        assert_eq!(classify(&nx, 1), Class::NxDomain);
        // 沒有 EDE 的照舊
        let mut nx = blocked_response_as(&ask(1), BlockMode::NxDomain, 60, ede::FILTERED, "x");
        nx.opt = None;
        assert_eq!(classify(&nx, 1), Class::NxDomain);
        // 其他 EDE（例如舊資料）不算
        let mut stale = Message::response_to(&ask(1), 3);
        add_ede(&mut stale, ede::STALE_ANSWER, "x");
        assert!(!blocked_by_ede(&stale));
    }

    #[test]
    fn classification() {
        assert_eq!(classify(&resp(3, vec![]), 1), Class::NxDomain);
        assert_eq!(classify(&resp(0, vec![]), 1), Class::NoData);
        assert_eq!(
            classify(&resp(0, vec![Record::a("a.test", 60, Ipv4Addr::new(0, 0, 0, 0))]), 1),
            Class::Blocked
        );
        assert_eq!(
            classify(&resp(0, vec![Record::a("a.test", 60, Ipv4Addr::new(146, 112, 61, 106))]), 1),
            Class::Blocked
        );
        assert_eq!(
            classify(&resp(0, vec![Record::a("a.test", 60, Ipv4Addr::new(1, 1, 1, 1))]), 1),
            Class::Ok
        );
        let cname = Record {
            name: "a.test".into(),
            rtype: rtype::CNAME,
            class: 1,
            ttl: 60,
            data: RData::Name("b.test".into()),
        };
        assert_eq!(classify(&resp(0, vec![cname.clone()]), 1), Class::NoData, "只有 CNAME");
        assert_eq!(classify(&resp(0, vec![cname]), 16), Class::Ok);
        assert_eq!(classify(&resp(2, vec![]), 1), Class::ServFail);
    }

    /// 3.6.9：停止解析名單（RPZ）改寫過的回應當成「上游擋」
    #[test]
    fn rpz_answers_are_blocked() {
        let soa = Record {
            name: "rpz.example".into(),
            rtype: rtype::SOA,
            class: 1,
            ttl: 60,
            data: RData::Soa {
                mname: "localhost".into(),
                rname: "h.example".into(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 60,
            },
        };
        let a = |ip: [u8; 4]| vec![Record::a("a.test", 60, Ipv4Addr::from(ip))];
        let marked = |rcode, ans| {
            let mut m = resp(rcode, ans);
            m.additionals.push(soa.clone());
            // 編碼再解析：跟真的從上游收到的一樣
            Message::parse(&m.encode()).unwrap()
        };
        assert_eq!(classify(&marked(0, a([192, 0, 2, 1])), 1), Class::Blocked, "封鎖頁");
        assert_eq!(classify(&marked(0, vec![]), 28), Class::Blocked, "AAAA 是空的");
        assert_eq!(classify(&marked(3, vec![]), 1), Class::Blocked, "改成不存在");
        assert_eq!(classify(&marked(0, a([192, 168, 1, 2])), 1), Class::Ok, "指到內網的不算");
        assert_eq!(classify(&marked(2, vec![]), 1), Class::ServFail);
        // 標記被轉送器拿掉：認已知的封鎖頁
        assert_eq!(classify(&resp(0, a(RPZ_PAGES[0].octets())), 1), Class::Blocked);
        // 正常的否定答案：SOA 在權威區段
        let mut m = resp(0, vec![]);
        m.authorities.push(soa.clone());
        assert_eq!(classify(&m, 1), Class::NoData);
        m.rcode = 3;
        assert_eq!(classify(&m, 1), Class::NxDomain);
    }

    #[test]
    fn chain_and_ttl() {
        let m = resp(
            0,
            vec![
                Record {
                    name: "A.test".into(),
                    rtype: rtype::CNAME,
                    class: 1,
                    ttl: 300,
                    data: RData::Name("B.test.".into()),
                },
                Record {
                    name: "b.test".into(),
                    rtype: rtype::CNAME,
                    class: 1,
                    ttl: 30,
                    data: RData::Name("c.test".into()),
                },
                Record::a("c.test", 120, Ipv4Addr::new(1, 2, 3, 4)),
            ],
        );
        assert_eq!(terminal_name(&m, "a.test."), "c.test");
        assert_eq!(cname_targets(&m), vec!["b.test", "c.test"]);
        assert_eq!(min_ttl(&m, 60), 30);
        assert_eq!(ips_of(&m, 1), vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[test]
    fn blocked_and_ede() {
        let mut q = Message::parse(&build_query(5, "ads.test", 28)).unwrap();
        q.opt = Some(Opt {
            udp_size: 4096,
            ..Default::default()
        });
        let r = Message::parse(&blocked_response(&q, BLOCKED_TTL, ede::FILTERED, "廣告").encode()).unwrap();
        assert_eq!(r.answers[0].data, RData::Aaaa(Ipv6Addr::UNSPECIFIED));
        assert_eq!(r.answers[0].ttl, 60);
        let r = Message::parse(&blocked_response(&q, 300, ede::FILTERED, "廣告").encode()).unwrap();
        assert_eq!(r.answers[0].ttl, 300);
        let ede = &r.opt.as_ref().unwrap().options[0];
        assert_eq!(ede.0, opt_code::EDE);
        assert_eq!(&ede.1[..2], &17u16.to_be_bytes());
        // 沒有 EDNS 的查詢不加 OPT
        let q2 = Message::parse(&build_query(5, "ads.test", 1)).unwrap();
        assert!(blocked_response(&q2, BLOCKED_TTL, ede::FILTERED, "x").opt.is_none());
    }

    #[test]
    fn ecs_and_upstream_query() {
        assert_eq!(ecs_option("203.0.113.77".parse().unwrap(), 24), vec![0, 1, 24, 0, 203, 0, 113]);
        assert_eq!(ecs_option("203.0.113.77".parse().unwrap(), 20), vec![0, 1, 20, 0, 203, 0, 112]);
        let mut c = Message::parse(&build_query(9, "x.test", 1)).unwrap();
        c.opt = Some(Opt {
            udp_size: 512,
            flags: EDNS_DO,
            ..Default::default()
        });
        let u = upstream_query(&c, 77, None);
        assert_eq!((u.id, u.opt.as_ref().unwrap().udp_size), (77, 1232));
        assert!(u.dnssec_ok());
    }

    #[test]
    fn attached_client_info_is_read_and_removed() {
        let with = |options: Vec<(u16, Vec<u8>)>| {
            let mut q = Message::parse(&build_query(9, "x.test", 1)).unwrap();
            q.opt = Some(Opt {
                udp_size: 1232,
                options,
                ..Default::default()
            });
            q
        };
        let ip4: IpAddr = "192.168.1.50".parse().unwrap();
        let ip6: IpAddr = "2001:db8::50".parse().unwrap();
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let q = with(vec![(opt_code::ECS, ecs_option(ip4, 32)), (opt_code::DNSMASQ_MAC, mac.to_vec())]);
        assert_eq!(attached_client(&q), (Some(ip4), Some(mac)));
        assert_eq!(
            attached_client(&with(vec![(opt_code::ECS, ecs_option(ip6, 128))])),
            (Some(ip6), None)
        );
        // 不完整、長度不對、全 0 的都不採用
        for bad in [
            (opt_code::ECS, ecs_option(ip4, 24)),
            (opt_code::ECS, ecs_option(ip4, 0)),
            (opt_code::ECS, vec![0, 1, 32, 0, 192]),
            (opt_code::ECS, vec![0, 1, 32, 0, 0, 0, 0, 0]),
            (opt_code::ECS, vec![]),
            (opt_code::DNSMASQ_MAC, vec![1, 2, 3]),
            (opt_code::DNSMASQ_MAC, vec![0; 6]),
        ] {
            assert_eq!(attached_client(&with(vec![bad.clone()])), (None, None), "{bad:?}");
        }
        // 問上游的查詢：用戶端帶來的選項一個都不留
        let u = upstream_query(&q, 1, None);
        assert!(u.opt.unwrap().options.is_empty());
        // 照原封包轉送的路：只拿掉裝置資訊，其他選項留著；沒帶就不重新編碼
        let mut q2 = q.clone();
        q2.opt.as_mut().unwrap().options.push((opt_code::COOKIE, vec![7; 8]));
        q2.opt
            .as_mut()
            .unwrap()
            .options
            .push((opt_code::DNSMASQ_MAC_TEXT, b"aa:bb:cc:dd:ee:ff".to_vec()));
        let m = without_client_info(&q2).unwrap();
        assert_eq!(m.opt.unwrap().options, vec![(opt_code::COOKIE, vec![7; 8])]);
        assert_eq!((m.id, m.questions), (q2.id, q2.questions));
        assert!(without_client_info(&with(vec![(opt_code::COOKIE, vec![7; 8])])).is_none());
        assert!(without_client_info(&Message::parse(&build_query(9, "x.test", 1)).unwrap()).is_none());
    }
}

/// EDNS Padding（RFC 7830 / 8467）：把訊息補到 `block` 的倍數。沒有 OPT 的訊息不動
pub fn pad(msg: &mut Message, block: usize) {
    let Some(opt) = msg.opt.as_mut() else { return };
    opt.options.retain(|(c, _)| *c != crate::message::opt_code::PADDING);
    let len = msg.encode().len() + 4; // 加上 padding 選項本身的 4 bytes
    let n = (block - len % block) % block;
    msg.opt
        .as_mut()
        .unwrap()
        .options
        .push((crate::message::opt_code::PADDING, vec![0; n]));
}

/// 查詢有沒有帶 padding 選項（用戶端要求補齊）
pub fn wants_padding(msg: &Message) -> bool {
    msg.opt
        .as_ref()
        .map(|o| o.options.iter().any(|(c, _)| *c == crate::message::opt_code::PADDING))
        .unwrap_or(false)
}

/// DDR（RFC 9462）：`_dns.resolver.arpa` 的 SVCB 記錄
#[derive(Debug, Clone)]
pub struct DdrEndpoint {
    /// h2,h3 / dot / doq
    pub alpn: Vec<String>,
    pub port: u16,
    /// DoH 路徑（`/dns-query{?dns}` 範本）
    pub dohpath: Option<String>,
}

pub fn svcb_rdata(priority: u16, target: &str, ep: &DdrEndpoint) -> Vec<u8> {
    let mut b = priority.to_be_bytes().to_vec();
    for label in target.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        b.push(label.len().min(63) as u8);
        b.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    b.push(0);
    // SvcParams 依 key 由小到大：1 alpn、3 port、7 dohpath
    let mut alpn = Vec::new();
    for a in &ep.alpn {
        alpn.push(a.len() as u8);
        alpn.extend_from_slice(a.as_bytes());
    }
    let mut param = |key: u16, val: &[u8]| {
        b.extend_from_slice(&key.to_be_bytes());
        b.extend_from_slice(&(val.len() as u16).to_be_bytes());
        b.extend_from_slice(val);
    };
    param(1, &alpn);
    param(3, &ep.port.to_be_bytes());
    if let Some(p) = &ep.dohpath {
        param(7, p.as_bytes());
    }
    b
}

#[cfg(test)]
mod pad_tests {
    use super::*;
    use crate::message::Opt;

    #[test]
    fn padding_blocks() {
        let mut q = Message::parse(&crate::build_query(1, "a.test", 1)).unwrap();
        q.opt = Some(Opt {
            udp_size: 1232,
            options: vec![(crate::message::opt_code::PADDING, vec![])],
            ..Default::default()
        });
        assert!(wants_padding(&q));
        pad(&mut q, 128);
        assert_eq!(q.encode().len(), 128);
        pad(&mut q, 468);
        assert_eq!(q.encode().len(), 468, "重新補齊不會累加");
        let mut none = Message::parse(&crate::build_query(1, "a.test", 1)).unwrap();
        pad(&mut none, 128);
        assert!(none.opt.is_none());
    }

    #[test]
    fn svcb() {
        let ep = DdrEndpoint {
            alpn: vec!["h2".into(), "h3".into()],
            port: 8443,
            dohpath: Some("/dns-query{?dns}".into()),
        };
        let r = svcb_rdata(1, "dns.example.com", &ep);
        assert_eq!(&r[..2], &[0, 1]);
        assert_eq!(&r[2..19], b"\x03dns\x07example\x03com\x00");
        assert_eq!(&r[19..27], &[0, 1, 0, 6, 2, b'h', b'2', 2]);
        assert!(r.ends_with(b"/dns-query{?dns}"));
    }
}
