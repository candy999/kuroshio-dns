//! `$dnsrewrite` 的值（3.7.0）：寫法照 AdGuard Home 的官方文件。
//!
//! - 簡寫：`1.2.3.4`、`2001:db8::1`、`example.net`（CNAME）、`NOERROR`／`NXDOMAIN`／`REFUSED`／`SERVFAIL`（要全大寫）
//! - 完整：`RCODE;類型;值`，例如 `NOERROR;A;192.168.1.2`、`NXDOMAIN;;`、`NOERROR;;`（空答案）
//!
//! 結果是 [`Rewrite`]：`rcode` 不是 0 時不看其他欄位；全部是空的（`NOERROR;;`、沒有值的 `$dnsrewrite`）就是空答案。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use kuroshio_proto::message::{rtype, RData};
use kuroshio_proto::rewrite::Rewrite;

use crate::js;

const RCODES: [(&str, u16); 11] = [
    ("NOERROR", 0),
    ("FORMERR", 1),
    ("SERVFAIL", 2),
    ("NXDOMAIN", 3),
    ("NOTIMP", 4),
    ("REFUSED", 5),
    ("YXDOMAIN", 6),
    ("YXRRSET", 7),
    ("NXRRSET", 8),
    ("NOTAUTH", 9),
    ("NOTZONE", 10),
];

/// 回應碼的名稱（規則檢查顯示用）
pub fn rcode_name(rcode: u16) -> Option<&'static str> {
    RCODES.iter().find(|(_, n)| *n == rcode).map(|(s, _)| *s)
}

/// TXT 的值最長多少位元組
const MAX_TXT: usize = 4096;

fn rcode(code: u16) -> Rewrite {
    Rewrite {
        rcode: code,
        ..Rewrite::default()
    }
}

fn record(t: u16, d: RData) -> Rewrite {
    Rewrite {
        records: vec![(t, d)],
        ..Rewrite::default()
    }
}

/// 主機名稱：小寫、不含結尾的點
fn host(v: &str) -> Result<String, String> {
    let l = js::lower(v);
    let d = l.strip_suffix('.').unwrap_or(&l);
    if !js::is_domain(d) || d.len() > 253 || d.split('.').any(|x| x.len() > 63) {
        return Err(format!("「{v}」不是正確的網域"));
    }
    Ok(d.to_owned())
}

/// 目標可以寫 `.`（RFC 2782、RFC 9460）
fn target(v: &str) -> Result<String, String> {
    if v == "." {
        Ok(String::new())
    } else {
        host(v)
    }
}

fn num16(v: &str, what: &str) -> Result<u16, String> {
    v.parse().map_err(|_| format!("{what}「{v}」要是 0～65535 的數字"))
}

pub(crate) fn parse(v: &str) -> Result<Rewrite, String> {
    let mut parts = v.splitn(3, ';');
    let first = parts.next().unwrap_or("");
    let (Some(ty), val) = (parts.next(), parts.next()) else {
        return short(first);
    };
    let Some(val) = val else {
        return Err("$dnsrewrite 要嘛用簡寫（例如 NXDOMAIN），要嘛寫滿三段（例如 NXDOMAIN;;）".into());
    };
    full(first, ty, val)
}

fn short(v: &str) -> Result<Rewrite, String> {
    if v.is_empty() {
        return Ok(Rewrite::default());
    }
    if v.bytes().all(|b| b.is_ascii_uppercase()) {
        return match v {
            "NOERROR" | "SERVFAIL" | "NXDOMAIN" | "REFUSED" => Ok(rcode(RCODES.iter().find(|r| r.0 == v).map_or(0, |r| r.1))),
            _ => Err(format!("不認得「{v}」：可以用 NOERROR、NXDOMAIN、REFUSED、SERVFAIL、IP 或網域")),
        };
    }
    match v.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok(record(rtype::A, RData::A(ip))),
        Ok(IpAddr::V6(ip)) => Ok(record(rtype::AAAA, RData::Aaaa(ip))),
        Err(_) => Ok(Rewrite {
            cname: Some(host(v)?),
            ..Rewrite::default()
        }),
    }
}

fn full(rc: &str, ty: &str, val: &str) -> Result<Rewrite, String> {
    let up = rc.to_ascii_uppercase();
    let Some(code) = RCODES.iter().find(|r| r.0 == up).map(|r| r.1) else {
        return Err(format!("不認得回應碼「{rc}」"));
    };
    if code != 0 || (ty.is_empty() && val.is_empty()) {
        return Ok(rcode(code));
    }
    Ok(match ty.to_ascii_uppercase().as_str() {
        "A" => record(
            rtype::A,
            RData::A(val.parse::<Ipv4Addr>().map_err(|_| format!("「{val}」不是 IPv4 位址"))?),
        ),
        "AAAA" => record(
            rtype::AAAA,
            RData::Aaaa(val.parse::<Ipv6Addr>().map_err(|_| format!("「{val}」不是 IPv6 位址"))?),
        ),
        "CNAME" => Rewrite {
            cname: Some(host(val)?),
            ..Rewrite::default()
        },
        "PTR" => record(rtype::PTR, RData::Name(host(val)?)),
        "MX" => {
            let (p, h) = val.split_once(' ').ok_or("MX 要寫「優先順序 主機」，例如 10 mail.example.com")?;
            record(rtype::MX, RData::Mx(num16(p, "MX 的優先順序")?, host(h)?))
        }
        "TXT" => {
            if val.len() > MAX_TXT {
                return Err(format!("TXT 太長（最多 {MAX_TXT} 個位元組）"));
            }
            record(rtype::TXT, RData::Raw(txt(val)))
        }
        "SRV" => {
            let f: Vec<&str> = val.split(' ').collect();
            if f.len() < 4 {
                return Err("SRV 要寫「優先順序 權重 埠號 主機」，例如 10 60 8080 example.com".into());
            }
            record(
                rtype::SRV,
                RData::Srv {
                    priority: num16(f[0], "SRV 的優先順序")?,
                    weight: num16(f[1], "SRV 的權重")?,
                    port: num16(f[2], "SRV 的埠號")?,
                    target: target(f[3])?,
                },
            )
        }
        "HTTPS" => record(rtype::HTTPS, RData::Raw(svcb(val)?)),
        "SVCB" => record(rtype::SVCB, RData::Raw(svcb(val)?)),
        _ => {
            return Err(format!(
                "不支援記錄類型「{ty}」：可以用 A、AAAA、CNAME、PTR、MX、TXT、SRV、SVCB、HTTPS"
            ))
        }
    })
}

/// TXT 的內容：每 255 個位元組一段
fn txt(v: &str) -> Vec<u8> {
    let b = v.as_bytes();
    if b.is_empty() {
        return vec![0];
    }
    let mut out = Vec::with_capacity(b.len() + b.len() / 255 + 1);
    for c in b.chunks(255) {
        out.push(c.len() as u8);
        out.extend_from_slice(c);
    }
    out
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(name.len() + 2);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        b.push(l.len() as u8);
        b.extend_from_slice(l.as_bytes());
    }
    b.push(0);
    b
}

const SVC_KEYS: [&str; 8] = [
    "mandatory",
    "alpn",
    "no-default-alpn",
    "port",
    "ipv4hint",
    "ech",
    "ipv6hint",
    "dohpath",
];

fn svc_key(k: &str) -> Result<u16, String> {
    SVC_KEYS
        .iter()
        .position(|x| *x == k)
        .map(|i| i as u16)
        .ok_or_else(|| format!("不支援參數「{k}」：可以用 {}", SVC_KEYS.join("、")))
}

/// HTTPS／SVCB：`優先順序 目標 參數=值 …`（RFC 9460）。參數可以用逗號給多個值（規則裡逗號要寫 `\,`）
fn svcb(v: &str) -> Result<Vec<u8>, String> {
    let mut f = v.split(' ').filter(|x| !x.is_empty());
    let (Some(p), Some(t)) = (f.next(), f.next()) else {
        return Err("HTTPS／SVCB 要寫「優先順序 主機 參數…」，例如 1 example.com alpn=h3".into());
    };
    let mut out = num16(p, "優先順序")?.to_be_bytes().to_vec();
    out.extend_from_slice(&wire_name(&target(t)?));
    let mut params: Vec<(u16, Vec<u8>)> = Vec::new();
    for pair in f {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        let key = svc_key(k)?;
        let list = || val.split(',').filter(|x| !x.is_empty());
        let mut d = Vec::new();
        match key {
            0 => {
                let mut ks = list().map(svc_key).collect::<Result<Vec<u16>, _>>()?;
                ks.sort_unstable();
                ks.dedup();
                ks.iter().for_each(|x| d.extend_from_slice(&x.to_be_bytes()));
            }
            1 => {
                for a in list() {
                    if a.len() > 255 {
                        return Err("alpn 太長".into());
                    }
                    d.push(a.len() as u8);
                    d.extend_from_slice(a.as_bytes());
                }
            }
            2 => {}
            3 => d.extend_from_slice(&num16(val, "port")?.to_be_bytes()),
            4 => {
                for a in list() {
                    d.extend_from_slice(
                        &a.parse::<Ipv4Addr>()
                            .map_err(|_| format!("ipv4hint「{a}」不是 IPv4 位址"))?
                            .octets(),
                    );
                }
            }
            5 => d = base64(val).ok_or("ech 不是正確的 base64")?,
            6 => {
                for a in list() {
                    d.extend_from_slice(
                        &a.parse::<Ipv6Addr>()
                            .map_err(|_| format!("ipv6hint「{a}」不是 IPv6 位址"))?
                            .octets(),
                    );
                }
            }
            _ => d.extend_from_slice(val.as_bytes()),
        }
        if d.is_empty() && key != 2 {
            return Err(format!("參數「{k}」沒有值"));
        }
        if params.iter().any(|x| x.0 == key) {
            return Err(format!("參數「{k}」重複"));
        }
        params.push((key, d));
    }
    // 參數依代號由小到大（RFC 9460 第 2.2 節）
    params.sort_unstable_by_key(|x| x.0);
    for (k, d) in params {
        out.extend_from_slice(&k.to_be_bytes());
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(&d);
    }
    Ok(out)
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(v: &str) -> (u16, RData) {
        parse(v).unwrap().records.remove(0)
    }

    #[test]
    fn shorthand() {
        assert_eq!(rec("192.0.2.4"), (1, RData::A("192.0.2.4".parse().unwrap())));
        assert_eq!(rec("2001:db8::1234"), (28, RData::Aaaa("2001:db8::1234".parse().unwrap())));
        assert_eq!(parse("Example.NET.").unwrap().cname.as_deref(), Some("example.net"));
        assert_eq!(parse("REFUSED").unwrap().rcode, 5);
        assert_eq!(parse("NOERROR").unwrap(), Rewrite::default());
        assert_eq!(parse("").unwrap(), Rewrite::default());
        assert!(parse("NOPE").is_err(), "全大寫只認關鍵字");
        assert!(parse("exa mple").is_err());
    }

    #[test]
    fn full_form() {
        assert_eq!(rec("NOERROR;A;192.0.2.4"), (1, RData::A("192.0.2.4".parse().unwrap())));
        assert_eq!(rec("noerror;aaaa;2001:db8::1").0, 28);
        assert_eq!(parse("NOERROR;CNAME;example.net").unwrap().cname.as_deref(), Some("example.net"));
        for (s, c) in [("REFUSED;;", 5), ("NXDOMAIN;;", 3), ("SERVFAIL;;", 2), ("NOERROR;;", 0)] {
            assert_eq!(parse(s).unwrap(), rcode(c), "{s}");
        }
        assert_eq!(rec("NOERROR;PTR;example.net."), (12, RData::Name("example.net".into())));
        assert_eq!(
            rec("NOERROR;MX;32 mail.example.com"),
            (15, RData::Mx(32, "mail.example.com".into()))
        );
        assert_eq!(rec("NOERROR;TXT;hello_world"), (16, RData::Raw(b"\x0bhello_world".to_vec())));
        assert_eq!(
            rec("NOERROR;SRV;10 60 8080 example.com"),
            (
                33,
                RData::Srv {
                    priority: 10,
                    weight: 60,
                    port: 8080,
                    target: "example.com".into()
                }
            )
        );
        for bad in [
            "NXDOMAIN;",
            "WHAT;;",
            "NOERROR;A;example.com",
            "NOERROR;A;2001:db8::1",
            "NOERROR;AAAA;192.0.2.1",
            "NOERROR;CAA;x",
            "NOERROR;MX;mail.example.com",
            "NOERROR;SRV;1 2 x example.com",
            "NOERROR;HTTPS;1",
            "NOERROR;HTTPS;1 example.com port=x",
            "NOERROR;HTTPS;1 example.com foo=1",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn svcb_wire() {
        let (t, d) = rec("NOERROR;HTTPS;32 example.com alpn=h3");
        assert_eq!(t, 65);
        let mut want = vec![0, 32, 7];
        want.extend_from_slice(b"example\x03com\x00");
        want.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'3']);
        assert_eq!(d, RData::Raw(want));
        assert_eq!(rec("NOERROR;SVCB;32 example.com alpn=h3").0, 64);
        // 參數排序、多個值
        let RData::Raw(d) = rec("NOERROR;HTTPS;1 . ipv4hint=192.0.2.1,192.0.2.2 port=8443 alpn=h2,h3").1 else {
            panic!()
        };
        assert_eq!(
            d,
            [0, 1, 0, 0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3', 0, 3, 0, 2, 0x20, 0xfb, 0, 4, 0, 8, 192, 0, 2, 1, 192, 0, 2, 2]
        );
        assert_eq!(base64("AQID").unwrap(), [1, 2, 3]);
        assert_eq!(base64("AQI=").unwrap(), [1, 2]);
        assert!(base64("A?").is_none());
    }
}
