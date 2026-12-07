//! 監聽 socket 的建立（3.6.2）：一般 DNS（UDP／TCP）、DoT、DoH、DoQ／DoH3 的 UDP、設定頁（管理 API）共用。
//!
//! - **Unix**：跟以前一樣。一般 DNS 與 TCP 監聽設 `SO_REUSEADDR`（剛關掉的連線還在 TIME_WAIT 時也綁得上），
//!   QUIC 的 UDP 不設。
//! - **Windows**：不設 `SO_REUSEADDR`（Windows 的 `SO_REUSEADDR` 讓別的程式可以搶同一個埠），改設
//!   `SO_EXCLUSIVEADDRUSE`：黑潮綁著的時候別的程式綁不上同一個位址；兩邊都綁萬用位址（`0.0.0.0`）同一個埠時
//!   黑潮綁不上（以前一般 DNS 設了 `SO_REUSEADDR` 會跟它共用：查詢被誰拿走說不準）。黑潮綁特定位址、別的程式一般綁定
//!   佔著萬用位址時，Windows 讓特定位址優先，照樣綁得上（跟以前一樣）。
//!   獨佔綁定在剛關掉的連線還在 TIME_WAIT、或上一個行程還沒結束時可能暫時綁不上（AddrInUse）：
//!   固定的埠有上限地重試（啟動時合計最多 [`RETRY_FOR`]），還是不行就退回一般綁定（不獨佔、不設
//!   `SO_REUSEADDR`）並記一行警告；真的被別的程式佔著時一般綁定也會失敗，照常回報錯誤。
//!   重新載入走 `listenbank`（同一個核心 socket 的複製品），沿用的位址不重新綁定，不受影響；新的位址綁不上時
//!   不重試，直接退回一般綁定（[`retry_budget`]：重新載入時一般 DNS 已經停止收查詢，不能在這裡等）。
//! - 綁不上時錯誤訊息帶白話的原因（[`explain`]）：埠被佔用、沒有權限、這台沒有這個位址。
//!
//! 只在啟動、重新載入時呼叫，不在查詢路徑上。

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;
#[cfg(any(windows, test))]
use std::time::{Duration, Instant};

/// 獨佔綁定遇到 AddrInUse 時重試的總時間（同一輪啟動合計；Windows）
#[cfg(any(windows, test))]
pub const RETRY_FOR: Duration = Duration::from_secs(3);

/// 建立監聽 socket 的選項
#[derive(Debug, Clone, Copy)]
pub struct Opts {
    /// Unix 上設 `SO_REUSEADDR`（Windows 一律不設，改設 `SO_EXCLUSIVEADDRUSE`）
    pub unix_reuse: bool,
    /// TCP：綁定之後就 `listen`（放進 `listenbank` 之前就要 listen，空窗期間的連線才進得了 accept 佇列）
    pub backlog: Option<i32>,
    /// 固定的埠在 Windows 上獨佔綁定遇到 AddrInUse 時重試、再退回一般綁定。
    /// false：不重試、不退回（例如測試用的埠 0 配對：綁不上就換一個埠）
    pub retry: bool,
}

impl Opts {
    /// TCP 監聽（設 `SO_REUSEADDR`（Unix）、`listen(backlog)`、會重試）
    pub fn tcp(backlog: i32) -> Opts {
        Opts {
            unix_reuse: true,
            backlog: Some(backlog),
            retry: true,
        }
    }

    /// UDP 監聽；`unix_reuse`：Unix 上要不要設 `SO_REUSEADDR`
    pub fn udp(unix_reuse: bool) -> Opts {
        Opts {
            unix_reuse,
            backlog: None,
            retry: true,
        }
    }
}

/// socket 的位址選項
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `SO_REUSEADDR`（Unix）
    #[cfg_attr(windows, allow(dead_code))]
    Reuse,
    /// `SO_EXCLUSIVEADDRUSE`（Windows）
    #[cfg_attr(not(windows), allow(dead_code))]
    Exclusive,
    /// 都不設
    Plain,
}

fn open(addr: SocketAddr, ty: Type, proto: Protocol, mode: Mode, backlog: Option<i32>) -> io::Result<Socket> {
    let s = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?; // 0.0.0.0 與 :: 可以同時綁同一個埠
    }
    match mode {
        Mode::Reuse => s.set_reuse_address(true)?,
        Mode::Exclusive => set_exclusive(&s)?,
        Mode::Plain => {}
    }
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    if let Some(b) = backlog {
        s.listen(b)?;
    }
    Ok(s)
}

#[cfg(windows)]
fn set_exclusive(s: &Socket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
    let on: i32 = 1;
    // SAFETY: socket 是這個函式借用期間有效的 socket；選項值是 4 個位元組的整數，長度照實傳
    let r = unsafe {
        setsockopt(
            s.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            &on as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_exclusive(_s: &Socket) -> io::Result<()> {
    Ok(())
}

/// 建立、設定、綁定（TCP 再 `listen`）一個監聽 socket；失敗時錯誤訊息帶白話的原因（[`explain`]），錯誤種類不變
pub fn bind(addr: SocketAddr, ty: Type, proto: Protocol, o: Opts) -> io::Result<Socket> {
    bind_inner(addr, ty, proto, o).map_err(explain)
}

#[cfg(not(windows))]
fn bind_inner(addr: SocketAddr, ty: Type, proto: Protocol, o: Opts) -> io::Result<Socket> {
    let mode = if o.unix_reuse { Mode::Reuse } else { Mode::Plain };
    open(addr, ty, proto, mode, o.backlog)
}

#[cfg(windows)]
fn bind_inner(addr: SocketAddr, ty: Type, proto: Protocol, o: Opts) -> io::Result<Socket> {
    let retry = o.retry && addr.port() != 0;
    let t0 = Instant::now();
    let (s, fell_back) = exclusive_or_plain(
        || open(addr, ty, proto, Mode::Exclusive, o.backlog),
        || open(addr, ty, proto, Mode::Plain, o.backlog),
        || retry.then(round_deadline),
        std::thread::sleep,
    )?;
    if let Some(e) = fell_back {
        tracing::warn!(
            "{addr}（{}）獨佔綁定{}（{e}）：改用一般綁定。可能是剛關掉的連線還在 TIME_WAIT，\
             或別的程式設了 SO_REUSEADDR 佔著同一個埠（這時兩邊都可能收到同一個埠的連線）",
            proto_name(ty),
            tried_text(t0.elapsed())
        );
    }
    Ok(s)
}

/// 退回一般綁定的警告裡「試了多久」：重新載入只試一次（[`retry_budget`]），啟動時最多重試 [`RETRY_FOR`]
#[cfg(any(windows, test))]
fn tried_text(waited: Duration) -> String {
    if waited < Duration::from_millis(100) {
        "綁不上".into()
    } else {
        format!("重試 {:.1} 秒還是綁不上", waited.as_secs_f32())
    }
}

#[cfg(windows)]
fn proto_name(ty: Type) -> &'static str {
    if ty == Type::DGRAM {
        "UDP"
    } else {
        "TCP"
    }
}

/// 這個行程開始過幾輪（[`new_round`]；第 2 輪起是重新載入）與這一輪的重試期限
#[cfg(windows)]
struct Round {
    started: u32,
    end: Option<Instant>,
}

#[cfg(windows)]
static ROUND: std::sync::Mutex<Round> = std::sync::Mutex::new(Round { started: 0, end: None });

/// 這一輪的重試期限：這一輪第一次遇到 AddrInUse 時起算 [`retry_budget`]（[`new_round`] 清掉）。
/// 好幾個位址都綁不上時合計也只等這麼久
#[cfg(windows)]
fn round_deadline() -> Instant {
    let mut r = ROUND.lock().unwrap_or_else(|e| e.into_inner());
    let budget = retry_budget(r.started > 1);
    *r.end.get_or_insert_with(|| Instant::now() + budget)
}

/// 一輪合計的重試時間：啟動（行程的第一輪）[`RETRY_FOR`]；重新載入不等（0），獨佔綁定綁不上就直接退回一般綁定。
/// 重新載入時一般 DNS 已經停止收查詢（`shutdown_reload`），在這裡等多久，原本的埠就跟著多久不回答
/// （新設定的埠被佔著時，改回上一份設定之前會空等 3 秒；3.6.2 Windows 實測）。沿用的位址走 `listenbank`、
/// 不重新綁定，會走到這裡的只有新的位址；同一個行程裡不會有「上一個行程還沒結束」，剛關掉的連線還在
/// TIME_WAIT 時一般綁定綁得上
#[cfg(any(windows, test))]
fn retry_budget(reload: bool) -> Duration {
    if reload {
        Duration::ZERO
    } else {
        RETRY_FOR
    }
}

/// 新的一輪啟動（`listenbank::begin`）：重試期限重新算，記下這是第幾輪
pub fn new_round() {
    #[cfg(windows)]
    {
        let mut r = ROUND.lock().unwrap_or_else(|e| e.into_inner());
        r.started = r.started.saturating_add(1);
        r.end = None;
    }
}

/// 先獨佔綁定；AddrInUse 時在 `deadline`（None = 不重試、不退回）之前每 0.1～0.5 秒重試，
/// 期限到了還不行就用 `plain` 綁一次。回傳（socket, 退回一般綁定時最後一次獨佔綁定的錯誤）。
/// AddrInUse 以外的錯誤直接回傳（重試也不會好）
#[cfg(any(windows, test))]
fn exclusive_or_plain<T>(
    mut exclusive: impl FnMut() -> io::Result<T>,
    plain: impl FnOnce() -> io::Result<T>,
    deadline: impl FnOnce() -> Option<Instant>,
    sleep: impl Fn(Duration),
) -> io::Result<(T, Option<io::Error>)> {
    let mut last = match exclusive() {
        Ok(t) => return Ok((t, None)),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => e,
        Err(e) => return Err(e),
    };
    let Some(end) = deadline() else {
        return Err(last);
    };
    let mut wait = Duration::from_millis(100);
    loop {
        let now = Instant::now();
        if now >= end {
            break;
        }
        sleep(wait.min(end - now));
        match exclusive() {
            Ok(t) => return Ok((t, None)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = e,
            Err(e) => return Err(e),
        }
        wait = (wait * 2).min(Duration::from_millis(500));
    }
    plain().map(|t| (t, Some(last)))
}

/// 綁定錯誤的白話說明（沒有對應的回 None）
pub fn reason(kind: io::ErrorKind) -> Option<&'static str> {
    Some(match kind {
        io::ErrorKind::AddrInUse => "埠已被其他程式佔用",
        io::ErrorKind::PermissionDenied => {
            if cfg!(windows) {
                "沒有權限綁這個埠（可能在系統保留的埠範圍內：netsh int ipv4 show excludedportrange protocol=tcp）"
            } else {
                "沒有權限綁這個埠（1024 以下的埠要 root 或 CAP_NET_BIND_SERVICE）"
            }
        }
        io::ErrorKind::AddrNotAvailable => "這台機器沒有這個位址（位址打錯，或網卡還沒有這個位址）",
        _ => return None,
    })
}

/// 綁定錯誤加上白話說明：「埠已被其他程式佔用（原始錯誤）」。錯誤種類不變（呼叫端還要判斷 AddrInUse 等）；
/// 已經加過的不再加
pub fn explain(e: io::Error) -> io::Error {
    match reason(e.kind()) {
        Some(r) if !e.to_string().starts_with(r) => io::Error::new(e.kind(), format!("{r}（{e}）")),
        _ => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn in_use() -> io::Error {
        io::Error::new(io::ErrorKind::AddrInUse, "in use")
    }

    /// 重新載入只試一次，警告不寫「一直」；啟動時重試過才寫試了多久
    #[test]
    fn fallback_warning_says_how_long() {
        assert_eq!(tried_text(Duration::ZERO), "綁不上");
        assert_eq!(tried_text(Duration::from_millis(3020)), "重試 3.0 秒還是綁不上");
    }

    #[test]
    fn explain_keeps_kind_and_original() {
        let e = explain(io::Error::from(io::ErrorKind::AddrInUse));
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        assert!(e.to_string().starts_with("埠已被其他程式佔用（"), "{e}");
        assert_eq!(explain(e).to_string().matches("埠已被其他程式佔用").count(), 1, "不重複加");
        let e = explain(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(e.to_string().starts_with("沒有權限"), "{e}");
        let e = explain(io::Error::from(io::ErrorKind::AddrNotAvailable));
        assert!(e.to_string().starts_with("這台機器沒有這個位址"), "{e}");
        // 其他照原文
        let e = explain(io::Error::other("奇怪的錯誤"));
        assert_eq!(e.to_string(), "奇怪的錯誤");
    }

    /// 真的綁一次：埠被佔著時錯誤訊息有白話的原因
    #[test]
    fn occupied_port_says_why() {
        let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = other.local_addr().unwrap();
        let e = bind(
            addr,
            Type::DGRAM,
            Protocol::UDP,
            Opts {
                retry: false,
                ..Opts::udp(true)
            },
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        assert!(e.to_string().contains("埠已被其他程式佔用"), "{e}");
    }

    #[test]
    fn exclusive_first_try() {
        let (v, fell) = exclusive_or_plain(|| Ok(1), || Ok(2), || panic!("不用算期限"), |_| panic!("不用等")).unwrap();
        assert_eq!((v, fell.is_none()), (1, true));
    }

    /// 獨佔綁定先失敗幾次（TIME_WAIT、上一個行程還沒結束），期限內綁上了：不退回
    #[test]
    fn retries_until_exclusive_works() {
        let n = Cell::new(0);
        let slept = Cell::new(Duration::ZERO);
        let r = exclusive_or_plain(
            || {
                n.set(n.get() + 1);
                if n.get() < 3 {
                    Err(in_use())
                } else {
                    Ok("exclusive")
                }
            },
            || Ok("plain"),
            || Some(Instant::now() + Duration::from_secs(60)),
            |d| slept.set(slept.get() + d),
        )
        .unwrap();
        assert_eq!((r.0, r.1.is_none(), n.get()), ("exclusive", true, 3));
        assert_eq!(slept.get(), Duration::from_millis(300), "0.1 + 0.2 秒");
    }

    /// 期限到了還是 AddrInUse：退回一般綁定，帶著最後一次的錯誤（給警告用）；重試次數有上限
    #[test]
    fn falls_back_to_plain_after_deadline() {
        let n = Cell::new(0);
        let end = Instant::now() + Duration::from_millis(250);
        let (v, fell) = exclusive_or_plain(
            || {
                n.set(n.get() + 1);
                Err::<&str, _>(in_use())
            },
            || Ok("plain"),
            || Some(end),
            std::thread::sleep,
        )
        .unwrap();
        assert_eq!(v, "plain");
        assert_eq!(fell.unwrap().kind(), io::ErrorKind::AddrInUse);
        assert!(n.get() <= 4, "0.25 秒內最多重試幾次：{}", n.get());
        assert!(Instant::now() >= end);
    }

    /// 一般綁定也失敗（真的被別的程式佔著）：回報錯誤，不再重試
    #[test]
    fn plain_failure_is_reported() {
        let e = exclusive_or_plain(
            || Err::<(), _>(in_use()),
            || Err(in_use()),
            || Some(Instant::now()),
            |_| panic!("期限已到，不用等"),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
    }

    /// 啟動時重試 [`RETRY_FOR`]；重新載入不等（一般 DNS 已經停止收查詢，等多久原本的埠就多久不回答）
    #[test]
    fn reload_does_not_wait() {
        assert_eq!(retry_budget(false), RETRY_FOR);
        assert_eq!(retry_budget(true), Duration::ZERO);
    }

    /// 重新載入（期限就是現在）：獨佔綁定綁不上就直接退回一般綁定，不睡、不再試獨佔綁定
    #[test]
    fn reload_falls_back_without_sleeping() {
        let n = Cell::new(0);
        let (v, fell) = exclusive_or_plain(
            || {
                n.set(n.get() + 1);
                Err::<&str, _>(in_use())
            },
            || Ok("plain"),
            || Some(Instant::now() + retry_budget(true)),
            |_| panic!("重新載入不等"),
        )
        .unwrap();
        assert_eq!((v, n.get()), ("plain", 1));
        assert_eq!(fell.unwrap().kind(), io::ErrorKind::AddrInUse);
    }

    /// 不重試的（埠 0 的配對）與 AddrInUse 以外的錯誤：直接回報，不退回一般綁定
    #[test]
    fn no_retry_and_other_errors_fail_fast() {
        let e = exclusive_or_plain(|| Err::<(), _>(in_use()), || panic!("不退回"), || None, |_| panic!("不等")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        let e = exclusive_or_plain(
            || Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied)),
            || panic!("不退回"),
            || panic!("不算期限"),
            |_| panic!("不等"),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    /// Windows：黑潮綁著的時候，別的 socket 設了 SO_REUSEADDR 也綁不上同一個位址（以前一般 DNS 可以被搶）
    #[cfg(windows)]
    #[test]
    fn windows_exclusive_blocks_reuseaddr() {
        for (ty, proto, backlog) in [(Type::STREAM, Protocol::TCP, Some(16)), (Type::DGRAM, Protocol::UDP, None)] {
            let o = Opts {
                unix_reuse: true,
                backlog,
                retry: false,
            };
            let mine = bind("127.0.0.1:0".parse().unwrap(), ty, proto, o).unwrap();
            let addr = mine.local_addr().unwrap().as_socket().unwrap();
            let other = Socket::new(Domain::IPV4, ty, Some(proto)).unwrap();
            other.set_reuse_address(true).unwrap();
            let r = other.bind(&addr.into());
            assert!(r.is_err(), "{ty:?} {addr}：設了 SO_REUSEADDR 的 socket 不該綁得上");
        }
    }

    /// Windows：別的程式用萬用位址（一般綁定）佔著同一個埠時——
    /// - 黑潮獨佔綁特定位址（127.0.0.1）照樣綁得上：Windows 讓特定位址優先，送到這個位址的由黑潮回答（跟以前一樣）；
    /// - 黑潮也綁萬用位址就綁不上，退回的一般綁定也綁不上（以前一般 DNS 設了 SO_REUSEADDR，會默默跟它共用同一個埠）
    #[cfg(windows)]
    #[test]
    fn windows_wildcard_taken_by_other() {
        for (ty, proto, backlog) in [(Type::STREAM, Protocol::TCP, Some(16)), (Type::DGRAM, Protocol::UDP, None)] {
            let other = Socket::new(Domain::IPV4, ty, Some(proto)).unwrap();
            other.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into()).unwrap();
            if let Some(b) = backlog {
                other.listen(b).unwrap();
            }
            let port = other.local_addr().unwrap().as_socket().unwrap().port();
            let specific = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port);
            let s = open(specific, ty, proto, Mode::Exclusive, backlog).expect("特定位址：獨佔綁定綁得上");
            assert_eq!(s.local_addr().unwrap().as_socket(), Some(specific));
            drop(s);
            let wild = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port);
            let ex = open(wild, ty, proto, Mode::Exclusive, backlog);
            assert_eq!(
                ex.err().map(|e| e.kind()),
                Some(io::ErrorKind::AddrInUse),
                "{ty:?}：萬用位址的獨佔綁定綁不上"
            );
            let plain = open(wild, ty, proto, Mode::Plain, backlog);
            assert_eq!(
                plain.err().map(|e| e.kind()),
                Some(io::ErrorKind::AddrInUse),
                "{ty:?}：退回的一般綁定也綁不上"
            );
        }
    }
}
