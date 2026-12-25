//! 鄰居表（3.7.0）：區網裝置的 IP → MAC。
//!
//! - Linux：netlink 的 `RTM_GETNEIGH`（IPv4 的 ARP 與 IPv6 的 NDP 一次讀完；一個 socket、不開外部程式），
//!   讀不到時退回 `/proc/net/arp`（只有 IPv4）。
//! - 其他系統（Windows）：還不支援，一律是空的。
//!
//! 只在背景與管理 API 用（[`crate::clients`]），不在查詢路徑上讀系統。

use std::collections::HashMap;
use std::net::IpAddr;

pub type Mac = [u8; 6];

/// 這個系統讀不讀得到鄰居表
pub const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// 最多收幾筆
pub const MAX: usize = 1024;

pub fn format_mac(m: &Mac) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// `aa:bb:cc:dd:ee:ff` 或 `aa-bb-cc-dd-ee-ff`（不分大小寫）；全 0 與廣播位址不算
pub fn parse_mac(s: &str) -> Option<Mac> {
    let sep = if s.contains('-') { '-' } else { ':' };
    let mut m = [0u8; 6];
    let mut n = 0;
    for p in s.split(sep) {
        if n == 6 || p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        m[n] = u8::from_str_radix(p, 16).ok()?;
        n += 1;
    }
    (n == 6 && usable(&m)).then_some(m)
}

fn usable(m: &Mac) -> bool {
    *m != [0; 6] && *m != [0xff; 6]
}

/// 讀一次系統的鄰居表（最多 [`MAX`] 筆）；讀不到是空的
pub fn read() -> HashMap<IpAddr, Mac> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        match linux::dump() {
            Ok(t) => t,
            Err(e) => {
                tracing::debug!("netlink 讀不到鄰居表（{e}），改讀 /proc/net/arp");
                parse_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default())
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    HashMap::new()
}

/// `/proc/net/arp`：IP、硬體類型、旗標（0x0 = 還沒問到）、MAC、遮罩、介面
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
fn parse_arp(text: &str) -> HashMap<IpAddr, Mac> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (ip, _, flags, mac) = (f.next()?, f.next()?, f.next()?, f.next()?);
            (flags != "0x0").then_some(())?;
            Some((ip.parse().ok()?, parse_mac(mac)?))
        })
        .take(MAX)
        .collect()
}

/// 一包 netlink 回應裡的鄰居；回傳「還有沒有下一包」。每個長度都檢查過才讀，格式不對就停
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
fn parse_netlink(mut b: &[u8], out: &mut HashMap<IpAddr, Mac>) -> Result<bool, &'static str> {
    const DONE: u16 = 3;
    const ERROR: u16 = 2;
    const NEWNEIGH: u16 = 28;
    const DST: u16 = 1;
    const LLADDR: u16 = 2;
    // 還沒問到（INCOMPLETE）、失敗（FAILED）、不用 ARP 的（NOARP：多播、loopback）
    const SKIP: u16 = 0x01 | 0x20 | 0x40;
    let u16_at = |b: &[u8], i: usize| b.get(i..i + 2).map(|x| u16::from_ne_bytes([x[0], x[1]]));
    let u32_at = |b: &[u8], i: usize| b.get(i..i + 4).map(|x| u32::from_ne_bytes([x[0], x[1], x[2], x[3]]));
    let align = |n: usize| (n + 3) & !3;
    while b.len() >= 16 {
        let len = u32_at(b, 0).unwrap_or(0) as usize;
        if len < 16 || len > b.len() {
            return Err("長度不對");
        }
        match u16_at(b, 4) {
            Some(DONE) => return Ok(false),
            Some(ERROR) => return Err("核心回報錯誤"),
            Some(NEWNEIGH) if len >= 28 => {
                let m = &b[16..len];
                let state = u16_at(m, 8).unwrap_or(SKIP);
                let (mut ip, mut mac) = (None, None);
                let mut a = &m[12..];
                while a.len() >= 4 {
                    let n = u16_at(a, 0).unwrap_or(0) as usize;
                    if n < 4 || n > a.len() {
                        break;
                    }
                    let d = &a[4..n];
                    match u16_at(a, 2) {
                        Some(DST) => {
                            ip = <[u8; 4]>::try_from(d)
                                .map(IpAddr::from)
                                .or_else(|_| <[u8; 16]>::try_from(d).map(IpAddr::from))
                                .ok()
                        }
                        Some(LLADDR) => mac = Mac::try_from(d).ok().filter(usable),
                        _ => {}
                    }
                    a = &a[align(n).min(a.len())..];
                }
                if let (Some(ip), Some(mac), 0) = (ip, mac, state & SKIP) {
                    if out.len() < MAX {
                        out.insert(ip.to_canonical(), mac);
                    }
                }
            }
            _ => {}
        }
        b = &b[align(len).min(b.len())..];
    }
    Ok(true)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// 一包最多讀這麼多（核心一包最多 32 KB）
    const BUF: usize = 32 * 1024;
    /// 最多讀幾包（一筆鄰居約 80 bytes，1,024 筆約 80 KB；表很大時不一直讀）
    const ROUNDS: usize = 64;

    /// `RTM_GETNEIGH` 整張表。socket 有 1 秒的接收期限，不會卡住
    pub fn dump() -> io::Result<HashMap<IpAddr, Mac>> {
        // SAFETY: 一般的系統呼叫；成功時傳回的描述元只由 OwnedFd 擁有
        let fd = unsafe {
            let raw = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(raw)
        };
        // SAFETY: timeval 全部清零是合法的值；指標與長度是同一個區域變數
        let r = unsafe {
            let mut tv: libc::timeval = std::mem::zeroed();
            tv.tv_sec = 1;
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        // nlmsghdr（長度 28、RTM_GETNEIGH、REQUEST | DUMP、序號 1）＋ 全 0 的 ndmsg（AF_UNSPEC = IPv4 與 IPv6 都要）
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&28u32.to_ne_bytes());
        req[4..6].copy_from_slice(&30u16.to_ne_bytes());
        req[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        // SAFETY: 緩衝區與長度一致
        let n = unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) };
        if n != req.len() as isize {
            return Err(io::Error::last_os_error());
        }
        let mut out = HashMap::new();
        let mut buf = vec![0u8; BUF];
        for _ in 0..ROUNDS {
            // SAFETY: 核心最多寫 buf.len() 個位元組
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                return Err(io::Error::last_os_error());
            }
            if !parse_netlink(&buf[..n as usize], &mut out).map_err(io::Error::other)? || out.len() >= MAX {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: Mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    #[test]
    fn mac_text() {
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff"), Some(M));
        assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF"), Some(M));
        assert_eq!(format_mac(&M), "aa:bb:cc:dd:ee:ff");
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aabbccddeeff",
            "a:b:c:d:e:f",
            "zz:bb:cc:dd:ee:ff",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "192.168.1.2",
            "+a:bb:cc:dd:ee:ff",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn arp_file() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:ff     *        br-lan\n\
                 192.168.1.51     0x1         0x0         00:00:00:00:00:00     *        br-lan\n";
        assert_eq!(parse_arp(t), HashMap::from([("192.168.1.50".parse().unwrap(), M)]));
    }

    /// 一筆 RTM_NEWNEIGH
    fn neigh(ip: IpAddr, mac: &[u8], state: u16) -> Vec<u8> {
        let ip = match ip {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        };
        let mut b = vec![0u8; 28];
        b[24..26].copy_from_slice(&state.to_ne_bytes());
        for (t, d) in [(1u16, ip.as_slice()), (2, mac)] {
            b.extend_from_slice(&(d.len() as u16 + 4).to_ne_bytes());
            b.extend_from_slice(&t.to_ne_bytes());
            b.extend_from_slice(d);
            b.resize((b.len() + 3) & !3, 0);
        }
        let n = b.len() as u32;
        b[0..4].copy_from_slice(&n.to_ne_bytes());
        b[4..6].copy_from_slice(&28u16.to_ne_bytes());
        b
    }

    #[test]
    fn netlink_dump() {
        let (a, b): (IpAddr, IpAddr) = ("192.168.1.50".parse().unwrap(), "2001:db8::50".parse().unwrap());
        let mut p = neigh(a, &M, 0x02);
        p.extend(neigh(b, &M, 0x04));
        p.extend(neigh("192.168.1.51".parse().unwrap(), &M, 0x20)); // FAILED
        p.extend(neigh("192.168.1.52".parse().unwrap(), &[0; 6], 0x02));
        p.extend(neigh("192.168.1.53".parse().unwrap(), &[1, 2, 3], 0x02));
        let mut out = HashMap::new();
        assert_eq!(parse_netlink(&p, &mut out), Ok(true));
        assert_eq!(out, HashMap::from([(a, M), (b, M)]));
        let mut done = vec![0u8; 20];
        done[0..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&3u16.to_ne_bytes());
        assert_eq!(parse_netlink(&done, &mut out), Ok(false));
        // 截斷、亂填長度：不會讀過頭
        for cut in 0..p.len() {
            let _ = parse_netlink(&p[..cut], &mut HashMap::new());
        }
        for i in 0..64 {
            let mut x = p.clone();
            x[i] = 0xff;
            let _ = parse_netlink(&x, &mut HashMap::new());
        }
    }

    /// 真的讀一次系統的表：有沒有內容看環境，但不能卡住或出錯
    #[cfg(target_os = "linux")]
    #[test]
    fn reading_the_system_table_returns_quickly() {
        let t = std::time::Instant::now();
        assert!(read().len() <= MAX);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }
}
