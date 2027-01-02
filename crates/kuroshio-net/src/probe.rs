//! 以「指定 IP + 指定 Host / SNI」送 HTTP 請求（對齊 2.x `lib/cdn/probe.js`）：
//! 判斷 CDN 節點的 POP、驗證網站換到某個節點後能不能用、下載測速。
//!
//! - 只讀狀態碼、標頭（名稱轉小寫，重複的用 `, ` 接起來）與前面一小段內容（有上限）
//! - `Connection: close`、`Accept-Encoding: identity`；chunked 會解開
//! - 整個請求有總時限，超過回 `TIMEOUT`（同 2.x）

use anyhow::{anyhow, bail, Result};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// 跟 2.x 相同的瀏覽器 User-Agent（有些 CDN 對非瀏覽器回不同內容）
pub const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeResult {
    /// 有收到 HTTP 回應（不管狀態碼）
    pub ok: bool,
    pub status: u16,
    /// 標頭名稱一律小寫；同名的用 `, ` 接起來
    pub headers: Vec<(String, String)>,
    /// 內容前段（UTF-8，無效位元組換成 U+FFFD）
    pub body: String,
    /// 從開始連線到結束的毫秒數
    pub ms: f64,
    /// 失敗原因（`TIMEOUT`、`ECONNREFUSED`、`ERR_TLS_CERT_ALTNAME_INVALID`…）
    pub error: Option<String>,
    /// 失敗是 TLS 造成的（憑證不符、握手被拒…）：通常代表「這個節點不服務這個網站」
    pub tls_error: bool,
    /// 分段時間（3.5.0：量測基礎，同一條連線順便記，不多連線）
    pub timing: Timing,
    /// 這次大約用了多少流量（3.8.0：上傳加下載，含 TCP/IP 標頭、TLS 握手；失敗的也算）。0 = 假的網路
    pub bytes: u32,
}

/// 一次 HTTP(S) 探測的分段時間（毫秒）。0 = 沒量到（失敗、假的網路、舊資料）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Timing {
    /// TCP 連線（三向交握）
    pub connect_ms: f64,
    /// TLS 握手（純 HTTP 是 0）
    pub tls_ms: f64,
    /// 送出請求到收完回應標頭（第一個位元組的時間，TTFB）
    pub ttfb_ms: f64,
}

impl Timing {
    /// 有量到（連線與 TTFB 都有數字）
    pub fn measured(&self) -> bool {
        self.connect_ms > 0.0 && self.ttfb_ms > 0.0
    }

    /// 一個請求從開始連線到收到標頭的時間：連線＋握手＋TTFB（沒量到回 None）
    pub fn request_ms(&self) -> Option<f64> {
        self.measured().then_some(self.connect_ms + self.tls_ms + self.ttfb_ms)
    }

    /// 連線＋TLS 握手（毫秒，不含 TTFB；3.5.0 F9、F13 共用，規格 11 第 6 節）。
    /// 兩個都量到才有：純 HTTP（沒有握手）、失敗、假的網路、舊資料回 None。
    /// TTFB 由原站與快取冷熱決定、單次樣本差幾百毫秒；握手只看「離得多遠」與雙方算密碼的時間
    pub fn handshake_ms(&self) -> Option<f64> {
        (self.connect_ms > 0.0 && self.tls_ms > 0.0).then_some(self.connect_ms + self.tls_ms)
    }
}

/// 一次下載測速的量測樣本（3.5.0）：相對評分、誤差範圍、之後的工作負載分數都用它。
/// 全部來自同一條連線，有上限（`max_bytes`、`max_ms`）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SpeedSample {
    /// MB/s（兩位小數）；0 = 量不到（連不上、轉址或錯誤、檔案太小）
    pub mbps: f64,
    /// 收到的內容位元組數
    pub bytes: u64,
    /// 收內容花的秒數（收到標頭後開始算）
    pub secs: f64,
    /// 連線＋握手（毫秒；0 = 沒量到）
    pub connect_ms: f64,
    /// 送出請求到收完標頭（毫秒；0 = 沒量到）
    pub ttfb_ms: f64,
    /// HTTP 狀態碼（3.5.0 F15）：0 = 沒有連上或沒有收到標頭。429／503 = 被對方限流
    pub status: u16,
    /// 收到第 1 MiB（[`HEAD_BYTES`]）內容時花了幾秒（3.5.0 F16；從收到標頭後開始算，同一條連線、不多收任何東西）。
    /// 0 = 沒量到（檔案不到 1 MiB、`max_bytes` 不到 1 MiB、失敗、假的網路、舊資料）
    pub head_secs: f64,
}

/// [`SpeedSample::head_secs`] 量的是前幾個位元組（1 MiB：快測下載的量，快測門檻跟它同類相比）
pub const HEAD_BYTES: u64 = 1024 * 1024;

impl SpeedSample {
    /// 只知道速度時（假的網路、舊的呼叫端）：當成收滿 `max_bytes`，時間用速度回推。
    /// 有速度時狀態碼當成 200（有收到內容），沒有速度時是 0；`head_secs` 沒量到（0）
    pub fn from_mbps(mbps: f64, max_bytes: u64) -> SpeedSample {
        let ok = mbps.is_finite() && mbps > 0.0;
        SpeedSample {
            mbps: if ok { mbps } else { 0.0 },
            bytes: if ok { max_bytes } else { 0 },
            secs: if ok { max_bytes as f64 / 1_048_576.0 / mbps } else { 0.0 },
            connect_ms: 0.0,
            ttfb_ms: 0.0,
            status: if ok { 200 } else { 0 },
            head_secs: 0.0,
        }
    }
}

impl ProbeResult {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// 沒有這個標頭時回空字串（同 2.x 的 `h[name] || ''`）
    pub fn h(&self, name: &str) -> &str {
        self.header(name).unwrap_or("")
    }

    pub fn failed(error: impl Into<String>, tls_error: bool) -> ProbeResult {
        ProbeResult {
            ok: false,
            error: Some(error.into()),
            tls_error,
            ms: f64::INFINITY,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpsOpts {
    pub timeout: Duration,
    pub max_body: usize,
    /// GET 或 HEAD
    pub method: &'static str,
    /// false = 不檢查憑證（2.x 的 `verifyCert: false`）
    pub verify: bool,
    /// 接收緩衝區（3.8.0）：越小，關掉之前白送過來的越少
    pub rcvbuf: u32,
}

impl Default for HttpsOpts {
    fn default() -> Self {
        HttpsOpts {
            timeout: Duration::from_millis(5000),
            max_body: 16384,
            method: "GET",
            verify: true,
            rcvbuf: crate::tls::PROBE_RCVBUF,
        }
    }
}

/// 網站驗證結果：連到 DNS 回答的 IP，用網域當 SNI 做 TLS 握手並完整檢查憑證
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteCheck {
    /// 憑證有效、而且是這個網域的：這個 IP 真的在服務這個網站（不是劫持）
    Valid,
    /// 有回應 TLS，但憑證不對（名稱不符、自簽、過期、不受信任）：確定是劫持或攔截頁
    Invalid,
    /// 連不上、逾時、握手被拒：無法判斷（不能當成劫持的證據）
    Unverified,
}

impl SiteCheck {
    pub fn name(self) -> &'static str {
        match self {
            SiteCheck::Valid => "憑證有效",
            SiteCheck::Invalid => "憑證不符",
            SiteCheck::Unverified => "無法驗證",
        }
    }
}

/// 驗證「這個 IP 是不是真的在服務這個網域」（每日評測判斷汙染、黑名單體檢共用）
pub async fn verify_site(ip: IpAddr, domain: &str, timeout: Duration) -> (SiteCheck, String) {
    match crate::tls::connect_ip_with(ip, 443, domain, true, timeout, true).await {
        Ok(_) => (SiteCheck::Valid, "OK".into()),
        Err(e) => {
            let (code, tls) = classify_error(&e);
            let invalid = tls && (code.starts_with("ERR_TLS") || code.starts_with("UNABLE_TO") || code.starts_with("CERT_"));
            (if invalid { SiteCheck::Invalid } else { SiteCheck::Unverified }, code)
        }
    }
}

/// 把連線 / TLS 錯誤轉成跟 2.x（node）相近的錯誤代碼
fn classify_error(e: &anyhow::Error) -> (String, bool) {
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        if let Some(tls) = io.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
            return (tls_code(tls), true);
        }
        let code = match io.kind() {
            std::io::ErrorKind::ConnectionRefused => "ECONNREFUSED",
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe => "ECONNRESET",
            std::io::ErrorKind::ConnectionAborted => "ECONNABORTED",
            std::io::ErrorKind::TimedOut => "ETIMEDOUT",
            std::io::ErrorKind::NetworkUnreachable => "ENETUNREACH",
            std::io::ErrorKind::HostUnreachable => "EHOSTUNREACH",
            std::io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
            std::io::ErrorKind::AddrInUse => "EADDRINUSE",
            _ => match local_os_code(io.raw_os_error()) {
                Some(c) => c,
                None => return (io.to_string(), false),
            },
        };
        return (code.to_string(), false);
    }
    if let Some(tls) = e.downcast_ref::<rustls::Error>() {
        return (tls_code(tls), true);
    }
    let s = e.to_string();
    if s.contains("逾時") {
        return ("TIMEOUT".into(), false);
    }
    (s, false)
}

/// 本機通訊端的錯誤碼（3.5.1 L4）：連接埠用完、緩衝不足、檔案描述元用完。`ErrorKind` 分不出來的照作業系統的錯誤號碼對應
fn local_os_code(code: Option<i32>) -> Option<&'static str> {
    let c = code?;
    if cfg!(windows) {
        return match c {
            10048 => Some("EADDRINUSE"),
            10049 => Some("EADDRNOTAVAIL"),
            10055 => Some("ENOBUFS"),
            10024 => Some("EMFILE"),
            _ => None,
        };
    }
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )) {
        return match c {
            48 => Some("EADDRINUSE"),
            49 => Some("EADDRNOTAVAIL"),
            55 => Some("ENOBUFS"),
            24 => Some("EMFILE"),
            23 => Some("ENFILE"),
            _ => None,
        };
    }
    // Linux：MIPS 的 errno 號碼跟其他架構不同（arch/mips/include/uapi/asm/errno.h）
    if cfg!(any(target_arch = "mips", target_arch = "mips64")) {
        return match c {
            125 => Some("EADDRINUSE"),
            126 => Some("EADDRNOTAVAIL"),
            132 => Some("ENOBUFS"),
            24 => Some("EMFILE"),
            23 => Some("ENFILE"),
            _ => None,
        };
    }
    match c {
        98 => Some("EADDRINUSE"),
        99 => Some("EADDRNOTAVAIL"),
        105 => Some("ENOBUFS"),
        24 => Some("EMFILE"),
        23 => Some("ENFILE"),
        _ => None,
    }
}

/// 這個錯誤是本機的通訊端問題（連接埠用完、緩衝不足、檔案描述元用完），不是對方的問題（3.5.1 L4）。
/// 驗證、跨 CDN 探索看到它時不能當成網站或節點的結論。也認得舊版寫下來的原始文字（Windows 的 `os error 10048` 之類）
pub fn is_local_error(err: &str) -> bool {
    matches!(err, "EADDRINUSE" | "EADDRNOTAVAIL" | "ENOBUFS" | "EMFILE" | "ENFILE")
        || [
            "os error 10048",
            "os error 10049",
            "os error 10055",
            "os error 10024",
            "Too many open files",
            "No buffer space",
        ]
        .iter()
        .any(|s| err.contains(s))
}

fn tls_code(e: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            C::NotValidForName | C::NotValidForNameContext { .. } => "ERR_TLS_CERT_ALTNAME_INVALID".into(),
            C::UnknownIssuer => "UNABLE_TO_VERIFY_LEAF_SIGNATURE".into(),
            C::Expired | C::ExpiredContext { .. } => "CERT_HAS_EXPIRED".into(),
            C::NotValidYet | C::NotValidYetContext { .. } => "CERT_NOT_YET_VALID".into(),
            C::Revoked => "CERT_REVOKED".into(),
            other => format!("CERT_ERROR {other:?}"),
        },
        rustls::Error::AlertReceived(a) => format!("SSL_ALERT {a:?}"),
        other => format!("TLS_ERROR {other}"),
    }
}

/// 數過去的位元組（上傳加下載）
struct Counted {
    s: TcpStream,
    n: Arc<AtomicU32>,
}

impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let old = buf.filled().len();
        let r = Pin::new(&mut self.s).poll_read(cx, buf);
        self.n.fetch_add((buf.filled().len() - old) as u32, Relaxed);
        r
    }
}

/// 關掉之前看一下已經送到、還沒讀的有多少：也算流量。對方一次送 16 KB，這種常常比讀過的多
impl Drop for Counted {
    fn drop(&mut self) {
        let mut b = vec![0u8; crate::tls::PROBE_RCVBUF as usize * 2];
        let mut b = ReadBuf::new(&mut b);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        if let Poll::Ready(Ok(n)) = self.s.poll_peek(&mut cx, &mut b) {
            self.n.fetch_add(n as u32, Relaxed);
        }
    }
}

impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.s).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.n.fetch_add(*n as u32, Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.s).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.s).poll_shutdown(cx)
    }
}

/// 開一條 TCP 再關掉（七個封包、各約 52 位元組的標頭）
pub const CONN_BYTES: u32 = 364;

/// 內容 `n` 位元組在線路上大約多少：加上開關連線，與每 1,400 位元組一個封包、兩個封包一個回覆的標頭
pub fn wire_bytes(n: u32) -> u32 {
    n.saturating_add(CONN_BYTES).saturating_add(n / 1400 * 78)
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
}

fn parse_head(raw: &[u8]) -> Head {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut headers: Vec<(String, String)> = Vec::new();
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match headers.iter_mut().find(|(n, _)| *n == k) {
            Some((_, old)) => {
                old.push_str(", ");
                old.push_str(v);
            }
            None => headers.push((k, v.to_string())),
        }
    }
    Head { status, headers }
}

/// 解開 chunked：回傳（內容，是否已讀到結尾的 0 長度區塊）
fn dechunk(raw: &[u8], max: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let Some(p) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            return (out, false);
        };
        let line = String::from_utf8_lossy(&raw[i..i + p]);
        let Ok(size) = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16) else {
            return (out, true); // 格式錯誤就到此為止
        };
        i += p + 2;
        if size == 0 {
            return (out, true);
        }
        let end = (i + size).min(raw.len());
        out.extend_from_slice(&raw[i..end]);
        if out.len() >= max {
            out.truncate(max);
            return (out, true);
        }
        if i + size + 2 > raw.len() {
            return (out, false);
        }
        i += size + 2;
    }
}

/// 送出請求、讀回標頭與內容前段（`max_body` 為上限）
async fn exchange(s: &mut dyn Io, req: &[u8], max_body: usize, head_only: bool, ttfb_ms: &mut f64) -> Result<(Head, Vec<u8>)> {
    let t_req = Instant::now();
    s.write_all(req).await?;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = vec![0u8; 8192];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 65536 {
            bail!("標頭太大");
        }
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    *ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
    let head = parse_head(&buf[..end]);
    let no_body = head_only || head.status == 204 || head.status == 304 || (100..200).contains(&head.status);
    if no_body {
        return Ok((head, Vec::new()));
    }
    let chunked = head
        .headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let len: Option<usize> = head
        .headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok());
    let mut raw = buf[end..].to_vec();
    // 讀取途中連線出錯：跟 2.x 一樣，已收到的部分照樣回傳
    loop {
        if chunked {
            let (body, done) = dechunk(&raw, max_body);
            if done || raw.len() > max_body * 2 + 65536 {
                return Ok((head, body));
            }
        } else {
            if let Some(l) = len {
                if raw.len() >= l {
                    raw.truncate(l.min(max_body));
                    return Ok((head, raw));
                }
            }
            if raw.len() >= max_body {
                raw.truncate(max_body);
                return Ok((head, raw));
            }
        }
        let n: usize = s.read(&mut tmp).await.unwrap_or_default();
        if n == 0 {
            let body = if chunked { dechunk(&raw, max_body).0 } else { raw };
            return Ok((head, body));
        }
        raw.extend_from_slice(&tmp[..n]);
    }
}

fn host_header(host: &str, port: u16, default: u16) -> String {
    let h = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default {
        h
    } else {
        format!("{h}:{port}")
    }
}

async fn run(
    addr: SocketAddr,
    tls: Option<(&str, bool, u32)>,
    req: String,
    timeout: Duration,
    max_body: usize,
    head_only: bool,
) -> ProbeResult {
    let t0 = Instant::now();
    // 分段時間放在外面：逾時或中途失敗時，已經量到的那幾段不會用到（只有成功的回應才帶）
    let mut timing = Timing::default();
    let n = Arc::new(AtomicU32::new(0));
    let count = |s| Counted { s, n: n.clone() };
    let r = tokio::time::timeout(timeout, async {
        let mut s: Box<dyn Io> = match tls {
            Some((sni, verify, rcvbuf)) => {
                let (s, tcp_ms) = crate::tls::connect_ip_wrapped(addr.ip(), addr.port(), sni, verify, timeout, Some(rcvbuf), count).await?;
                timing.connect_ms = tcp_ms;
                timing.tls_ms = (t0.elapsed().as_secs_f64() * 1000.0 - tcp_ms).max(0.0);
                Box::new(s)
            }
            None => {
                let s = crate::tls::probe_tcp(addr).await?;
                timing.connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
                Box::new(count(s))
            }
        };
        exchange(&mut *s, req.as_bytes(), max_body, head_only, &mut timing.ttfb_ms).await
    })
    .await;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes = wire_bytes(n.load(Relaxed));
    match r {
        Err(_) => ProbeResult {
            ms,
            bytes,
            ..ProbeResult::failed("TIMEOUT", false)
        },
        Ok(Err(e)) => {
            let (code, tls_error) = classify_error(&e);
            ProbeResult {
                ms,
                bytes,
                ..ProbeResult::failed(code, tls_error)
            }
        }
        Ok(Ok((head, body))) => ProbeResult {
            ok: true,
            status: head.status,
            headers: head.headers,
            body: String::from_utf8_lossy(&body).into_owned(),
            ms,
            error: None,
            tls_error: false,
            timing,
            bytes,
        },
    }
}

/// 純 HTTP 探測（同 CDNtest Step2：連到 IP、帶 Host 標頭），內容最多 4 KB
pub async fn http_probe(addr: SocketAddr, host: &str, path: &str, timeout: Duration) -> ProbeResult {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host_header(host, addr.port(), 80)
    );
    run(addr, None, req, timeout, 4096, false).await
}

/// HTTPS 探測：連到 IP，SNI 與 Host 用網域名稱
pub async fn https_probe(addr: SocketAddr, hostname: &str, path: &str, opts: &HttpsOpts) -> ProbeResult {
    let method = if opts.method.eq_ignore_ascii_case("HEAD") { "HEAD" } else { "GET" };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: text/html,application/json,*/*;q=0.8\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        host_header(hostname, addr.port(), 443)
    );
    run(
        addr,
        Some((hostname, opts.verify, opts.rcvbuf)),
        req,
        opts.timeout,
        opts.max_body,
        method == "HEAD",
    )
    .await
}

/// 節點池下載測速每次最多收多少（3.4.2 以前是 30 MiB：網路快的時候每個節點都把整個測速檔收完，
/// 一次節點池工作就是數百 MB 到 1 GB）。8 MiB 在 100 Mbps 要 0.7 秒，分得出快慢，也遠高於「慢」的門檻 1 MB/s
pub const SPEED_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// 下載測速：連到 `ip`（`port` 沒給就用網址的埠），Host / SNI 用網址的主機，回傳 MB/s（兩位小數）。
/// 收到標頭後開始計時；收到 `max_bytes`、或收內容滿 `max_ms` 而且至少收到 [`HEAD_BYTES`]（3.5.1：前 1 MiB 的時間
/// 要量得到），或從連線開始超過 `max_ms + 3` 秒（2.x 的上限）就停；狀態碼 ≥ 300 回 0。
/// 沒收滿 `max_bytes` 又不到 0.2 秒（檔案太小、連線被關）回 0；收滿了就照實際時間算（網路很快時不到 0.2 秒）
pub async fn download_speed(ip: IpAddr, port: Option<u16>, url: &str, max_ms: u64, max_bytes: u64) -> f64 {
    download_sample(ip, port, url, max_ms, max_bytes).await.mbps
}

/// 同 [`download_speed`]，回整個量測樣本（3.5.0）：速度之外還有位元組數、傳輸時間、連線與 TTFB。
/// 同一條連線、同樣的上限，流量跟 `download_speed` 完全一樣。
///
/// 每收一次就讓出一次執行緒（3.5.1，`tokio::task::yield_now`）：沒有 AES 的小機器（MT7621）上 HTTPS 解密（ChaCha20）
/// 每次約 16 KB、幾毫秒，資料一直到、讀取一直成功，tokio 只在用完一輪的額度（128 次）才強制讓出，
/// 同一條工作執行緒上的 DNS 查詢要等 0.5～0.8 秒。讓出只是排到後面，收的資料、計時都不變（計時包含讓出等待的時間，
/// 機器忙的時候量到的速度略低，同一輪的節點條件一樣，比較不受影響）
pub async fn download_sample(ip: IpAddr, port: Option<u16>, url: &str, max_ms: u64, max_bytes: u64) -> SpeedSample {
    let Ok(u) = crate::fetch::parse_url(url) else {
        return SpeedSample::default();
    };
    let addr = SocketAddr::new(ip, port.unwrap_or(u.port));
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(max_ms + 3000);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        u.path,
        host_header(&u.host, u.port, if u.tls { 443 } else { 80 })
    );
    let left = || deadline.saturating_duration_since(Instant::now());
    let r: Result<SpeedSample> = async {
        let mut s: Box<dyn Io> = if u.tls {
            Box::new(crate::tls::connect_ip(addr.ip(), addr.port(), &u.host, true, left()).await?)
        } else {
            Box::new(
                tokio::time::timeout(left(), TcpStream::connect(addr))
                    .await
                    .map_err(|_| anyhow!("逾時"))??,
            )
        };
        let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_req = Instant::now();
        tokio::time::timeout(left(), s.write_all(req.as_bytes()))
            .await
            .map_err(|_| anyhow!("逾時"))??;
        let mut buf = Vec::new();
        let mut tmp = vec![0u8; 65536];
        let end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if buf.len() > 65536 {
                bail!("標頭太大");
            }
            let n = tokio::time::timeout(left(), s.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("逾時"))??;
            if n == 0 {
                bail!("連線被關閉");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
        let status = parse_head(&buf[..end]).status;
        if status >= 300 {
            // 轉址或錯誤都不算測速（連線、TTFB 與狀態碼還是量到了）
            return Ok(SpeedSample {
                connect_ms,
                ttfb_ms,
                status,
                ..Default::default()
            });
        }
        let start = Instant::now();
        let mut bytes = (buf.len() - end) as u64;
        // 前 1 MiB 的時間（同一條連線順便記；標頭那一包已經超過 1 MiB 的話量不到）
        let mut head: Option<f64> = None;
        let body_max = Duration::from_millis(max_ms);
        while bytes < max_bytes {
            match tokio::time::timeout(left(), s.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    bytes += n as u64;
                    if head.is_none() && bytes >= HEAD_BYTES {
                        head = Some(start.elapsed().as_secs_f64());
                    }
                }
                _ => break,
            }
            // 收內容滿 `max_ms`：夠算速度了（前 1 MiB 也要收到，快測的參考才量得到）
            if head.is_some() && start.elapsed() >= body_max {
                break;
            }
            tokio::task::yield_now().await;
        }
        let secs = start.elapsed().as_secs_f64();
        let mbps = if secs > 0.2 || (bytes >= max_bytes && secs > 0.0) {
            speed_mbs(bytes, secs)
        } else {
            0.0
        };
        Ok(SpeedSample {
            mbps,
            bytes,
            secs,
            connect_ms,
            ttfb_ms,
            status,
            head_secs: head.unwrap_or(0.0),
        })
    }
    .await;
    r.unwrap_or_default()
}

fn speed_mbs(bytes: u64, sec: f64) -> f64 {
    (bytes as f64 / 1_048_576.0 / sec.max(0.001) * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.5.1 L4：本機通訊端的錯誤（連接埠用完、緩衝不足、檔案描述元用完）有固定的代碼，CDN 驗證不當成網站或節點的結論
    #[test]
    fn local_socket_errors_have_codes() {
        let code = |n: i32| classify_error(&anyhow::Error::from(std::io::Error::from_raw_os_error(n))).0;
        if cfg!(all(target_os = "linux", not(any(target_arch = "mips", target_arch = "mips64")))) {
            assert_eq!(code(98), "EADDRINUSE");
            assert_eq!(code(105), "ENOBUFS");
            assert_eq!(code(24), "EMFILE");
        }
        if cfg!(windows) {
            assert_eq!(code(10048), "EADDRINUSE");
            assert_eq!(code(10055), "ENOBUFS");
        }
        for e in [
            "EADDRINUSE",
            "EADDRNOTAVAIL",
            "ENOBUFS",
            "EMFILE",
            "ENFILE",
            "connect failed (os error 10048)",
        ] {
            assert!(is_local_error(e), "{e}");
        }
        for e in ["ECONNRESET", "ECONNREFUSED", "TIMEOUT", "ERR_TLS_CERT_ALTNAME_INVALID"] {
            assert!(!is_local_error(e), "{e}");
        }
    }

    #[test]
    fn heads_and_chunks() {
        let h = parse_head(b"HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\nCF-RAY: 8a-TPE\r\n\r\n");
        assert_eq!(h.status, 403);
        assert_eq!(h.headers[0], ("server".into(), "cloudflare".into()));
        assert_eq!(h.headers[1].1, "a=1, b=2");
        assert_eq!(h.headers[2], ("cf-ray".into(), "8a-TPE".into()));
        let (b, done) = dechunk(b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n", 100);
        assert_eq!((b.as_slice(), done), (&b"hello world"[..], true));
        let (b, done) = dechunk(b"5\r\nhel", 100);
        assert_eq!((b.as_slice(), done), (&b"hel"[..], false));
        let (b, done) = dechunk(b"5\r\nhello\r\n5\r\nworld\r\n", 7);
        assert_eq!((b.as_slice(), done), (&b"hellowo"[..], true));
        assert_eq!(host_header("::1", 8443, 443), "[::1]:8443");
        assert_eq!(host_header("a.test", 443, 443), "a.test");
    }

    /// 3.5.0 F9、F13：握手時間＝連線＋TLS 握手，兩個都量到才有（純 HTTP、失敗回 None）
    #[test]
    fn handshake_ms_needs_connect_and_tls() {
        let t = Timing {
            connect_ms: 21.0,
            tls_ms: 42.0,
            ttfb_ms: 120.0,
        };
        assert_eq!(t.handshake_ms(), Some(63.0), "不含 TTFB");
        assert_eq!(t.request_ms(), Some(183.0));
        let plain = Timing { tls_ms: 0.0, ..t };
        assert_eq!(plain.handshake_ms(), None, "純 HTTP 沒有握手");
        assert_eq!(Timing::default().handshake_ms(), None);
        let s = SpeedSample::from_mbps(2.0, 8 << 20);
        assert_eq!((s.status, s.head_secs), (200, 0.0));
        assert_eq!(SpeedSample::from_mbps(0.0, 8 << 20).status, 0);
    }

    /// 3.4.2：測速收滿上限就停（以前 30 MiB：網路快時每個節點都把整個測速檔收完）；收滿得很快也照算速度
    #[tokio::test]
    #[allow(clippy::disallowed_types)] // 測試只在 64 位元的 CI 上跑；正式程式碼不能用（32 位元 MIPS 沒有 64 位元原子操作）
    async fn speed_test_stops_at_cap() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sent = Arc::new(AtomicU64::new(0));
        let s2 = sent.clone();
        let total: u64 = 64 * 1024 * 1024;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n");
            s.write_all(head.as_bytes()).await.unwrap();
            let chunk = vec![0u8; 65536];
            while s2.load(Ordering::Relaxed) < total {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
                s2.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        });
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let mbs = download_speed(addr.ip(), Some(addr.port()), &url, 5000, SPEED_MAX_BYTES).await;
        assert!(mbs > 0.0, "收滿上限：照算速度（本機很快，不到 0.2 秒）");
        tokio::time::sleep(Duration::from_millis(300)).await;
        // 收滿就關：對方送出的量 = 上限 + 雙方的緩衝區，遠少於整個檔案
        let n = sent.load(Ordering::Relaxed);
        assert!(n < total / 2, "送了 {n} bytes");
        // 檔案比上限小、又很快收完：照舊回 0（量不準）
        assert_eq!(speed_mbs(0, 0.0), 0.0);
    }

    /// 3.5.0 F15、F16：測速樣本記狀態碼（429 = 被對方限流，速度 0）與收到第 1 MiB 的時間（同一條連線，不多收）
    #[tokio::test]
    async fn speed_sample_records_status_and_first_mib() {
        async fn serve(head: &'static str, body: usize) -> SocketAddr {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                s.write_all(head.as_bytes()).await.unwrap();
                let chunk = vec![0u8; 65536];
                let mut sent = 0;
                while sent < body {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                    sent += chunk.len();
                }
            });
            addr
        }
        let addr = serve("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n", 0).await;
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let s = download_sample(addr.ip(), Some(addr.port()), &url, 2000, SPEED_MAX_BYTES).await;
        assert_eq!((s.status, s.mbps, s.bytes), (429, 0.0, 0), "沒量到不記成速度");
        assert!(s.ttfb_ms > 0.0);
        let addr = serve("HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n", 2 << 20).await;
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let s = download_sample(addr.ip(), Some(addr.port()), &url, 2000, 2 << 20).await;
        assert_eq!(s.status, 200);
        assert!(s.head_secs > 0.0 && s.head_secs <= s.secs, "{s:?}");
        // 收不到 1 MiB：量不到
        let addr = serve("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n", 65536).await;
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let s = download_sample(addr.ip(), Some(addr.port()), &url, 2000, 2 << 20).await;
        assert_eq!(s.head_secs, 0.0);
    }

    /// 3.5.1：慢的線路（或小機器上 HTTPS 解密跟不上）收內容滿 `max_ms` 就停，不再收到 `max_bytes` 或 `max_ms + 3` 秒；
    /// 前 1 MiB 還沒收到時多等它（快測的參考要量得到）
    #[tokio::test]
    async fn speed_sample_stops_after_body_time() {
        // 先送 1 MiB + 64 KiB，之後每 50 ms 送 64 KiB（約 1.25 MB/s），總共 64 MiB
        async fn serve(first: usize) -> SocketAddr {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let total = 64usize << 20;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n");
                s.write_all(head.as_bytes()).await.unwrap();
                if s.write_all(&vec![0u8; first]).await.is_err() {
                    return;
                }
                let chunk = vec![0u8; 65536];
                for _ in 0..1000 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
            addr
        }
        let addr = serve((1 << 20) + 65536).await;
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let t0 = Instant::now();
        let s = download_sample(addr.ip(), Some(addr.port()), &url, 400, SPEED_MAX_BYTES).await;
        assert!(
            t0.elapsed() < Duration::from_millis(2000),
            "收內容滿 0.4 秒就停：{:?}",
            t0.elapsed()
        );
        assert!(s.mbps > 0.0 && s.head_secs > 0.0, "{s:?}");
        assert!(s.bytes < SPEED_MAX_BYTES / 2, "{s:?}");
        // 前 1 MiB 還沒到：等到收到第 1 MiB 才停（量得到 `head_secs`）
        let addr = serve(512 << 10).await;
        let url = format!("http://speed.example.com:{}/file", addr.port());
        let s = download_sample(addr.ip(), Some(addr.port()), &url, 100, SPEED_MAX_BYTES).await;
        assert!(s.head_secs > 0.0 && s.bytes >= HEAD_BYTES, "{s:?}");
        assert!(s.secs < 1.5, "{s:?}");
    }

    /// 3.4.2：探測用的連線接收緩衝區小（只讀前段就關，對方先送進來的資料也算流量）
    #[tokio::test]
    async fn probe_socket_has_small_receive_buffer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let acc = tokio::spawn(async move { l.accept().await.unwrap() });
        let s = crate::tls::probe_tcp(addr).await.unwrap();
        let _peer = acc.await.unwrap();
        let sock = tokio::net::TcpSocket::from_std_stream(s.into_std().unwrap());
        let n = sock.recv_buffer_size().unwrap();
        // Linux 會把設定值加倍（含簿記空間）
        assert!(n <= crate::tls::PROBE_RCVBUF * 2, "接收緩衝區 {n}");
    }

    #[tokio::test]
    async fn plain_http_probe() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let host = req.lines().find_map(|l| l.strip_prefix("Host: ")).unwrap_or("").to_string();
                    let body = format!("fl=1\nh={host}\ncolo=TPE\n");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: cloudflare\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        let r = http_probe(addr, "www.cloudflare.com", "/cdn-cgi/trace", Duration::from_secs(2)).await;
        assert!(r.ok, "{r:?}");
        assert_eq!(r.status, 200);
        assert!(r.body.contains("colo=TPE"));
        assert!(r.body.contains(&format!("h=www.cloudflare.com:{}", addr.port())));
        assert_eq!(r.h("server"), "cloudflare");

        // 沒有人聽的埠：連線被拒
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let caddr = closed.local_addr().unwrap();
        drop(closed);
        let r = http_probe(caddr, "x", "/", Duration::from_secs(2)).await;
        assert!(!r.ok && !r.tls_error);
        // Windows 連到本機沒在聽的埠會重送 SYN 約 2 秒才回「拒絕」，可能先逾時
        let e = r.error.as_deref();
        assert!(e == Some("ECONNREFUSED") || (cfg!(windows) && e == Some("TIMEOUT")), "{e:?}");
    }

    #[tokio::test]
    async fn probe_timeout() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut keep = Vec::new();
            loop {
                let (s, _) = l.accept().await.unwrap();
                keep.push(s); // 不回應
            }
        });
        let r = http_probe(addr, "x", "/", Duration::from_millis(200)).await;
        assert_eq!(r.error.as_deref(), Some("TIMEOUT"));
    }
}
