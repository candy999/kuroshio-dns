//! 改寫後的答案（3.7.0）：自訂網域對應（`rewrites`）與自訂規則的 `$dnsrewrite` 共用。
//!
//! 只描述「要回什麼」與組回應；CNAME 目標要往下查的部分在主程式（`Resolver::answer_rewrite`）。

use crate::message::{rtype, Message, RData, Record};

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
    /// 組回應；不含 CNAME 目標的答案（主程式接上）
    pub fn respond(&self, query: &Message, ttl: u32) -> Message {
        let mut r = Message::response_to(query, self.rcode);
        let Some(q) = query.question().filter(|_| self.rcode == 0) else {
            return r;
        };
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
        let nx = Rewrite { rcode: 3, ..w.clone() };
        let r = nx.respond(&q(rtype::A), 60);
        assert_eq!((r.rcode, r.answers.len()), (3, 0));
    }
}
