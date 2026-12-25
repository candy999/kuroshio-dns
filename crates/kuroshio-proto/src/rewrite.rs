//! 改寫後的答案（3.7.0）：自訂網域對應（`rewrites`）與自訂規則的 `$dnsrewrite` 共用。
//!
//! 只描述「要回什麼」與組回應；CNAME 目標要往下查的部分在主程式（`Resolver::answer_rewrite`）。

use crate::message::{rtype, Message, RData, Record};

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

/// 要回的答案
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rewrite {
    /// 回應碼（0 = NOERROR、3 = NXDOMAIN、5 = REFUSED）；不是 0 時不看下面兩項
    pub rcode: u16,
    /// 記錄（類型, 內容）；擁有者一律是查詢的名稱，只回跟查詢類型相同的，沒有就是空答案（NODATA）
    pub records: Vec<(u16, RData)>,
    /// 改成另一個網域：回 CNAME，再接上目標的答案
    pub cname: Option<String>,
}

impl Rewrite {
    /// 要往下查的目標：改成另一個網域、而且問的不是 CNAME 本身（或 ANY）
    pub fn follow(&self, qtype: u16) -> Option<&str> {
        self.cname
            .as_deref()
            .filter(|_| self.rcode == 0 && qtype != rtype::CNAME && qtype != 255)
    }

    /// 組回應；不含 CNAME 目標的答案（主程式接上）。空答案與「不存在」附 SOA（[`negative_soa`]）
    pub fn respond(&self, query: &Message, ttl: u32) -> Message {
        let mut r = Message::response_to(query, self.rcode);
        let Some(q) = query.question() else {
            return r;
        };
        if self.rcode != 0 {
            // 不存在：附 SOA 讓裝置可以快取；拒絕（REFUSED）這類沒有可以快取的意思，不附
            if self.rcode == 3 {
                r.authorities.push(negative_soa(&q.name, ttl));
            }
            return r;
        }
        let rec = |rtype: u16, data: RData| Record {
            name: q.name.clone(),
            rtype,
            class: 1,
            ttl,
            data,
        };
        if let Some(c) = &self.cname {
            r.answers.push(rec(rtype::CNAME, RData::Name(c.clone())));
            return r;
        }
        for (t, d) in &self.records {
            if *t == q.qtype || q.qtype == 255 {
                r.answers.push(rec(*t, d.clone()));
            }
        }
        if r.answers.is_empty() {
            r.authorities.push(negative_soa(&q.name, ttl));
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_matching_types_are_returned() {
        let w = Rewrite {
            records: vec![(rtype::A, RData::A("192.168.1.2".parse().unwrap()))],
            ..Default::default()
        };
        let q = |t| Message::parse(&crate::build_query(1, "nas.example.com", t)).unwrap();
        assert_eq!(w.respond(&q(rtype::A), 60).answers.len(), 1);
        let aaaa = w.respond(&q(rtype::AAAA), 60);
        assert_eq!((aaaa.rcode, aaaa.answers.len()), (0, 0), "沒設 IPv6：空答案，不是不存在");
        assert_eq!(crate::logic::negative_ttl(&aaaa), 60, "附 SOA，裝置可以快取");
        assert!(w.respond(&q(rtype::A), 60).authorities.is_empty());
        let nx = Rewrite { rcode: 3, ..w.clone() };
        let r = nx.respond(&q(rtype::A), 60);
        assert_eq!((r.rcode, r.answers.len()), (3, 0));
        // 編碼再解析：SOA 是正確的封包，擁有者是查詢的名稱
        let r = Message::parse(&r.encode()).unwrap();
        assert_eq!((r.authorities[0].rtype, r.authorities[0].ttl), (rtype::SOA, 60));
        assert_eq!(r.authorities[0].name, "nas.example.com");
        let refused = Rewrite { rcode: 5, ..w.clone() };
        assert!(refused.respond(&q(rtype::A), 60).authorities.is_empty());
        let cname = Rewrite {
            cname: Some("target.example.net".into()),
            ..Default::default()
        };
        let r = cname.respond(&q(rtype::AAAA), 60);
        assert_eq!((r.answers.len(), r.authorities.len()), (1, 0), "CNAME：目標的答案由主程式接上");
    }
}
