//! 加密上游（規格 01 第 1.2 節）：bootstrap、TLS 連線、DoT（持久連線 + 管線化）、DoH（HTTP/2 多工，退回 HTTP/1.1）

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::client::TlsStream;
use tracing::debug;

// ---------------- bootstrap：加密上游的主機名稱 → IP ----------------

static BOOTSTRAP: RwLock<Vec<IpAddr>> = RwLock::new(Vec::new());
type BootMap = HashMap<String, (Vec<IpAddr>, Instant)>;
type BootCache = Mutex<BootMap>;
fn boot_cache() -> &'static BootCache {
    static C: OnceLock<BootCache> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 快取最多幾筆（每日評測一次就會解析幾百個主機名稱，不設上限會一直長）
const BOOT_CACHE_MAX: usize = 512;
/// 過期多久以內還留著（bootstrap 查不到時先用過期的）；超過就在下次寫入時清掉
const BOOT_STALE_KEEP: Duration = Duration::from_secs(3600);

/// 寫入一筆：順便清掉過期太久的；超過上限時刪掉最早到期的
fn boot_cache_insert(c: &mut BootMap, key: String, v: (Vec<IpAddr>, Instant), now: Instant) {
    c.retain(|_, (_, exp)| *exp + BOOT_STALE_KEEP > now);
    c.insert(key, v);
    while c.len() > BOOT_CACHE_MAX {
        let Some(k) = c.iter().min_by_key(|(_, (_, exp))| *exp).map(|(k, _)| k.clone()) else {
            break;
        };
        c.remove(&k);
    }
}

pub fn set_bootstrap(list: &[String]) {
    let ips: Vec<IpAddr> = list.iter().filter_map(|s| s.trim().parse().ok()).collect();
    if !ips.is_empty() {
        *BOOTSTRAP.write().unwrap() = ips;
    }
}

pub fn bootstrap_servers() -> Vec<IpAddr> {
    let b = BOOTSTRAP.read().unwrap().clone();
    if b.is_empty() {
        vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])]
    } else {
        b
    }
}

/// 等到編號與問題都相符的回應；不相符的（遲到的、偽造的）丟掉繼續等，時限由呼叫端管
async fn recv_matching(s: &UdpSocket, q: &[u8], buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let n = s.recv(buf).await?;
        if kuroshio_proto::matches(q, &buf[..n]) {
            return Ok(n);
        }
    }
}

async fn udp_query(server: IpAddr, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32)> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let s = UdpSocket::bind(bind).await?;
    s.connect(SocketAddr::new(server, 53)).await?;
    let q = kuroshio_proto::build_query(crate::upstream::next_id(), name, qtype);
    s.send(&q).await?;
    let mut buf = vec![0u8; 1500];
    let n = tokio::time::timeout(Duration::from_millis(1500), recv_matching(&s, &q, &mut buf)).await??;
    let m = kuroshio_proto::Message::parse(&buf[..n])?;
    let ips = kuroshio_proto::logic::ips_of(&m, qtype);
    let ttl = m.answers.iter().map(|r| r.ttl).min().unwrap_or(300);
    Ok((ips, ttl))
}

/// 一般 DNS 被竄改時（路徑檢查判斷）bootstrap 改用這兩台：IP 直連的 DoH，不需要先解析主機名稱
const BOOT_DOH: [[u8; 4]; 2] = [[1, 1, 1, 1], [8, 8, 8, 8]];

fn boot_doh() -> &'static [Doh; 2] {
    static D: OnceLock<[Doh; 2]> = OnceLock::new();
    D.get_or_init(|| [Doh::default(), Doh::default()])
}

async fn doh_query(i: usize, name: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32)> {
    let ip = IpAddr::from(BOOT_DOH[i]);
    let q = kuroshio_proto::build_query(0, name, qtype);
    let r = boot_doh()[i]
        .exchange(&ip.to_string(), 443, "/dns-query", &q, Duration::from_secs(3))
        .await?;
    let m = kuroshio_proto::Message::parse(&r)?;
    let ips = kuroshio_proto::logic::ips_of(&m, qtype);
    let ttl = m.answers.iter().map(|r| r.ttl).min().unwrap_or(300);
    Ok((ips, ttl))
}

/// 解析加密上游的主機名稱（IP 直接回傳）；快取至少 5 分鐘，查不到時先用過期的。
/// 不能用 IPv6 時（路徑檢查）回傳的位址拿掉 IPv6
pub async fn resolve_host(host: &str) -> Result<Vec<IpAddr>> {
    resolve_host_all(host).await.map(crate::path::filter_addrs)
}

/// 同 [`resolve_host`]，但不拿掉 IPv6（要知道名稱上「有沒有」AAAA，不是要連線時用；3.6.5 DDNS）
pub async fn resolve_host_unfiltered(host: &str) -> Result<Vec<IpAddr>> {
    resolve_host_all(host).await
}

async fn resolve_host_all(host: &str) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let key = host.to_ascii_lowercase();
    let cached = boot_cache().lock().unwrap().get(&key).cloned();
    if let Some((ips, exp)) = &cached {
        if *exp > Instant::now() {
            return Ok(ips.clone());
        }
    }
    let store = |ips: &Vec<IpAddr>, ttl: u32| {
        let now = Instant::now();
        let exp = now + Duration::from_secs(ttl.max(300) as u64);
        boot_cache_insert(&mut boot_cache().lock().unwrap(), key.clone(), (ips.clone(), exp), now);
    };
    // 一般 DNS 被竄改：先用 IP 直連的 DoH；DoH 也不通才退回一般 DNS
    if crate::path::bootstrap_via_doh() && !crate::path::blocked(crate::path::Proto::Doh) {
        for i in 0..BOOT_DOH.len() {
            let mut ips = Vec::new();
            let mut ttl = u32::MAX;
            for t in [1u16, 28] {
                // Box::pin：DoH 連線本身也會呼叫 resolve_host（IP 直接回傳，不會真的遞迴），型別上要有間接層
                match Box::pin(doh_query(i, &key, t)).await {
                    Ok((v, tl)) => {
                        ips.extend(v);
                        ttl = ttl.min(tl);
                    }
                    Err(e) => debug!("bootstrap DoH 查詢 {key} 失敗：{e}"),
                }
            }
            if !ips.is_empty() {
                store(&ips, ttl);
                return Ok(ips);
            }
        }
    }
    for server in bootstrap_servers() {
        if !crate::path::addr_usable(server) {
            continue;
        }
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        for t in [1u16, 28] {
            if let Ok((v, tl)) = udp_query(server, &key, t).await {
                ips.extend(v);
                ttl = ttl.min(tl);
            }
        }
        if !ips.is_empty() {
            store(&ips, ttl);
            return Ok(ips);
        }
    }
    cached.map(|c| c.0).ok_or_else(|| anyhow!("bootstrap 解析不到 {host}"))
}

/// 查 TXT 記錄（社群共享的 `_kuroshio.<網域>` 第二管道用）：用 bootstrap 伺服器，回傳每筆記錄串起來的字串
pub async fn lookup_txt(name: &str) -> Result<Vec<String>> {
    let key = name.trim_end_matches('.').to_ascii_lowercase();
    let mut last = anyhow!("查不到 {key} 的 TXT");
    for server in bootstrap_servers() {
        let r = async {
            let bind: SocketAddr = if server.is_ipv4() {
                "0.0.0.0:0".parse()?
            } else {
                "[::]:0".parse()?
            };
            let s = UdpSocket::bind(bind).await?;
            s.connect(SocketAddr::new(server, 53)).await?;
            let q = kuroshio_proto::build_query(crate::upstream::next_id(), &key, 16);
            s.send(&q).await?;
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_millis(2000), recv_matching(&s, &q, &mut buf)).await??;
            let m = kuroshio_proto::Message::parse(&buf[..n])?;
            Ok::<_, anyhow::Error>(
                m.answers
                    .iter()
                    .filter(|r| r.rtype == 16)
                    .filter_map(|r| txt_strings(&r.data))
                    .collect::<Vec<_>>(),
            )
        }
        .await;
        match r {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// TXT 的 rdata：多段 <長度><內容>，串成一個字串
pub(crate) fn txt_strings(d: &kuroshio_proto::message::RData) -> Option<String> {
    let kuroshio_proto::message::RData::Raw(b) = d else { return None };
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let n = b[i] as usize;
        let seg = b.get(i + 1..i + 1 + n)?;
        out.push_str(&String::from_utf8_lossy(seg));
        i += 1 + n;
    }
    Some(out)
}

// ---------------- TLS ----------------

static EXTRA_ROOTS: RwLock<Vec<CertificateDer<'static>>> = RwLock::new(Vec::new());

/// 額外信任的憑證（測試用自簽憑證，或使用者指定的私有 CA）
pub fn add_root(cert: CertificateDer<'static>) {
    EXTRA_ROOTS.write().unwrap().push(cert);
}

pub(crate) fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    Arc::new(build_client_config(alpn))
}

fn build_client_config(alpn: &[&[u8]]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for c in EXTRA_ROOTS.read().unwrap().iter() {
        let _ = roots.add(c.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS 版本設定")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    // 同一個設定共用 session 快取：重新連線時用 TLS session resumption，少一次完整握手
    cfg
}

/// 探測用（節點探測、網站驗證、測速）：每次連的都是不同的 IP / 網域，session 快取幾乎用不到，
/// 只會留著幾百台伺服器的 session 不放，所以關掉 resumption
fn without_resumption(mut cfg: rustls::ClientConfig) -> Arc<rustls::ClientConfig> {
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

fn cached_config(alpn_h2: bool) -> Arc<rustls::ClientConfig> {
    static DOT: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static DOH: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if !EXTRA_ROOTS.read().unwrap().is_empty() {
        // 有額外憑證（測試）時不快取，確保新加的憑證生效
        return client_config(if alpn_h2 { &[b"h2", b"http/1.1"] } else { &[] });
    }
    if alpn_h2 {
        DOH.get_or_init(|| client_config(&[b"h2", b"http/1.1"])).clone()
    } else {
        DOT.get_or_init(|| client_config(&[])).clone()
    }
}

/// 一般 HTTPS 下載用（只提供 http/1.1）
pub async fn connect_h1(host: &str, port: u16, timeout: Duration) -> Result<TlsStream<TcpStream>> {
    connect_with(host, port, cached_config_h1(), timeout, None).await
}

/// 同 `connect_h1`，但指定從哪個本機位址 / 網卡連出去（多出口時偵測每個出口的公網 IP）
pub async fn connect_h1_from(host: &str, port: u16, timeout: Duration, from: Option<&LocalBind>) -> Result<TlsStream<TcpStream>> {
    connect_with(host, port, cached_config_h1(), timeout, from).await
}

/// 指定對外連線的出口：本機位址，加上（選用的）網卡名稱。
///
/// 只綁來源位址時，Linux 仍然照路由表選出口（除非另外設了依來源位址的路由規則）；
/// 所以 Linux 會再用 `SO_BINDTODEVICE` 綁網卡（需要 root 或 CAP_NET_RAW，失敗就只綁位址）。
/// Windows 綁來源位址就會從那張網卡送出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBind {
    pub ip: IpAddr,
    pub device: Option<String>,
}

impl LocalBind {
    pub fn ip(ip: IpAddr) -> LocalBind {
        LocalBind { ip, device: None }
    }
}

/// TCP 連線；`from` 有值時先綁本機位址（與網卡）。位址族不同（IPv4 出口連 IPv6 位址）直接回錯誤。
pub async fn tcp_connect(addr: SocketAddr, from: Option<&LocalBind>) -> std::io::Result<TcpStream> {
    let Some(b) = from else {
        return TcpStream::connect(addr).await;
    };
    if b.ip.is_ipv4() != addr.is_ipv4() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("出口位址 {} 跟目的地 {} 不是同一種 IP 版本", b.ip, addr.ip()),
        ));
    }
    let sock = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(dev) = b.device.as_deref().filter(|d| !d.is_empty()) {
        if let Err(e) = sock.bind_device(Some(dev.as_bytes())) {
            tracing::debug!("無法綁定網卡 {dev}（{e}），只綁來源位址 {}", b.ip);
        }
    }
    sock.bind(SocketAddr::new(b.ip, 0))?;
    sock.connect(addr).await
}

fn cached_config_h1() -> Arc<rustls::ClientConfig> {
    static H1: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if !EXTRA_ROOTS.read().unwrap().is_empty() {
        return client_config(&[b"http/1.1"]);
    }
    H1.get_or_init(|| client_config(&[b"http/1.1"])).clone()
}

/// 連線（依序試每個 IP）並完成 TLS 握手
pub async fn connect(host: &str, port: u16, alpn_h2: bool, timeout: Duration) -> Result<TlsStream<TcpStream>> {
    let r = connect_with(host, port, cached_config(alpn_h2), timeout, None).await;
    // 效能計數器（3.5.0）：加密上游（DoT、DoH）的握手是完整還是續用、協商到哪一種密碼套件
    let t = if alpn_h2 { &crate::perf::DOH } else { &crate::perf::DOT };
    match &r {
        Ok(s) => {
            let c = s.get_ref().1;
            let resumed = c.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
            t.handshake(resumed, c.negotiated_cipher_suite().map(|x| x.suite()));
        }
        Err(_) => t.failed(),
    }
    r
}

/// 不檢查憑證（2.x 的 `verifyCert: false`）：只用來探測節點、測速，不拿來傳使用者資料
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// 探測用的設定（`connect_ip`）：不跟一般 HTTPS 下載（`cached_config_h1`）共用，關掉 resumption
fn cached_config_probe(verify: bool) -> Arc<rustls::ClientConfig> {
    static VERIFY: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static NOVERIFY: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if verify {
        if !EXTRA_ROOTS.read().unwrap().is_empty() {
            return without_resumption(build_client_config(&[b"http/1.1"]));
        }
        return VERIFY
            .get_or_init(|| without_resumption(build_client_config(&[b"http/1.1"])))
            .clone();
    }
    NOVERIFY
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("TLS 版本設定")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            without_resumption(cfg)
        })
        .clone()
}

/// 連到指定 IP（不做 DNS 解析），SNI 用 `sni`，ALPN 只提供 http/1.1：
/// CDN 節點探測、網站驗證、測速用（同 2.x `lib/cdn/probe.js` 的 `httpsProbe`）。
/// `verify = false` 時不檢查憑證（2.x 的 `verifyCert: false`）。
/// 握手失敗時錯誤裡帶著 `rustls::Error`（可用 `downcast_ref` 判斷是不是 TLS 問題）。
pub async fn connect_ip(ip: IpAddr, port: u16, sni: &str, verify: bool, timeout: Duration) -> Result<TlsStream<TcpStream>> {
    connect_ip_with(ip, port, sni, verify, timeout, false).await
}

/// 探測（驗證節點、標頭探測）用的接收緩衝區：只讀標頭和內容前幾 KB 就關，緩衝區小，
/// 對方在關之前能先送進來的資料就少（系統預設會自動放大到數百 KB 到數 MB，關掉前那些都算流量）
pub const PROBE_RCVBUF: u32 = 32 * 1024;

/// 量測用的連線：關的時候直接中斷（RST），不走正常的四次揮手（3.7.3）。回應都讀完才關，對方沒有損失；
/// 正常關閉的連線會在路由器的連線追蹤表裡再留約 2 分鐘，直接中斷的約 10 秒。設不了就照常關
pub(crate) fn close_now(s: &TcpStream) {
    let _ = s.set_zero_linger();
}

/// 探測用的 TCP 連線：接收緩衝區設成 [`PROBE_RCVBUF`]（要在連線前設，視窗大小在握手時就定了）
pub async fn probe_tcp(addr: SocketAddr) -> std::io::Result<TcpStream> {
    probe_tcp_with(addr, PROBE_RCVBUF).await
}

/// 同 [`probe_tcp`]，接收緩衝區自己給
pub async fn probe_tcp_with(addr: SocketAddr, rcvbuf: u32) -> std::io::Result<TcpStream> {
    let s = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    // 設不了（少數平台）就用系統預設，不影響連線
    let _ = s.set_recv_buffer_size(rcvbuf);
    let tcp = s.connect(addr).await?;
    tcp.set_nodelay(true)?;
    close_now(&tcp);
    Ok(tcp)
}

/// 同 [`connect_ip`]，`probe` = 用 [`probe_tcp`]（只讀前段就關的探測）
pub async fn connect_ip_with(
    ip: IpAddr,
    port: u16,
    sni: &str,
    verify: bool,
    timeout: Duration,
    probe: bool,
) -> Result<TlsStream<TcpStream>> {
    Ok(connect_ip_timed(ip, port, sni, verify, timeout, probe).await?.0)
}

/// 同 [`connect_ip_with`]，另外回 TCP 連線花的毫秒數（3.5.0：探測的分段時間；握手時間＝總時間減掉它）
pub async fn connect_ip_timed(
    ip: IpAddr,
    port: u16,
    sni: &str,
    verify: bool,
    timeout: Duration,
    probe: bool,
) -> Result<(TlsStream<TcpStream>, f64)> {
    connect_ip_wrapped(ip, port, sni, verify, timeout, probe.then_some(PROBE_RCVBUF), |s| s).await
}

/// 同 [`connect_ip_timed`]，TCP 連線先包一層再做 TLS（3.8.0：探測算流量用）。`probe`：探測用的接收緩衝區
pub(crate) async fn connect_ip_wrapped<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ip: IpAddr,
    port: u16,
    sni: &str,
    verify: bool,
    timeout: Duration,
    probe: Option<u32>,
    wrap: impl FnOnce(TcpStream) -> S,
) -> Result<(TlsStream<S>, f64)> {
    let name = match sni.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(sni.to_string()).context("主機名稱格式錯誤")?,
    };
    let connector = tokio_rustls::TlsConnector::from(cached_config_probe(verify));
    tokio::time::timeout(timeout, async {
        let addr = SocketAddr::new(ip, port);
        let t0 = std::time::Instant::now();
        let tcp = if let Some(n) = probe {
            probe_tcp_with(addr, n).await?
        } else {
            let tcp = TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            tcp
        };
        let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok::<_, anyhow::Error>((connector.connect(name, wrap(tcp)).await?, tcp_ms))
    })
    .await
    .map_err(|_| anyhow!("連線逾時 {ip}:{port}"))?
}

// ---------------- 連線位址的順序：上次連上的排前面，沒連上（或還沒連上就被取消）的放最後 ----------------
//
// 3.4.2 Windows 實測：anycast.dns.nextdns.io 解析出 45.90.28.0 與 45.90.30.0，第一個 853 埠連不上（SYN 沒回應）。
// 依序試、每個位址等滿逾時，但查詢通常 0.3～0.6 秒就由別的上游回答、這邊被取消，永遠輪不到第二個位址；
// 被取消的不算失敗，上游也不會被暫停，於是每筆查詢都白送一次 SYN（單獨運作每秒 10 筆時 13 分鐘 885 次）

/// 主機:埠 →（上次連上的位址，上次沒連上的位址）
type AddrMemo = Mutex<HashMap<String, (Option<IpAddr>, Option<IpAddr>)>>;
const ADDR_MEMO_MAX: usize = 512;

fn addr_memo() -> &'static AddrMemo {
    static M: OnceLock<AddrMemo> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 依上次的結果排位址：上次沒連上的放最後；上次連上的排第一
fn order_addrs(host: &str, ips: &mut Vec<IpAddr>) {
    let m = addr_memo().lock().unwrap();
    let Some(&(ok, bad)) = m.get(host) else { return };
    if let Some(i) = bad.and_then(|b| ips.iter().position(|x| *x == b)) {
        let x = ips.remove(i);
        ips.push(x);
    }
    if let Some(i) = ok.filter(|g| Some(*g) != bad).and_then(|g| ips.iter().position(|x| *x == g)) {
        let x = ips.remove(i);
        ips.insert(0, x);
    }
}

/// `ok = false` 時 `failed` 分兩種：真的失敗（錯誤、逾時）會清掉「上次連上」；只是被取消就不清
/// （同一個位址上次連上、這次排在別的上游後面被取消，不代表它壞了）
fn note_addr(key: &str, ip: IpAddr, ok: bool) {
    note_addr_with(key, ip, ok, true)
}

fn note_addr_with(key: &str, ip: IpAddr, ok: bool, failed: bool) {
    let mut m = addr_memo().lock().unwrap();
    if m.len() >= ADDR_MEMO_MAX && !m.contains_key(key) {
        m.clear();
    }
    let e = m.entry(key.to_string()).or_insert((None, None));
    if ok {
        *e = (Some(ip), None);
    } else {
        e.1 = Some(ip);
        if failed && e.0 == Some(ip) {
            e.0 = None;
        }
    }
}

/// 紀錄的鍵：主機＋埠（同一台主機的 853 連不上、443 連得上時，DoT 與 DoH 的紀錄不互相蓋掉）
fn memo_key(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

/// 正在試的位址：TCP 還沒連上就結束（失敗、逾時、或整個查詢被取消）記成「沒連上」。
/// TCP 已經連上、TLS 握手途中被取消不算這個位址的問題（多半是別的上游先回答了）
struct Trying<'a> {
    key: &'a str,
    ip: IpAddr,
    done: bool,
    tcp_ok: std::sync::atomic::AtomicBool,
}

impl Drop for Trying<'_> {
    fn drop(&mut self) {
        if !self.done && !self.tcp_ok.load(std::sync::atomic::Ordering::Relaxed) {
            note_addr_with(self.key, self.ip, false, false);
        }
    }
}

async fn connect_with(
    host: &str,
    port: u16,
    cfg: Arc<rustls::ClientConfig>,
    timeout: Duration,
    from: Option<&LocalBind>,
) -> Result<TlsStream<TcpStream>> {
    let mut ips = resolve_host(host).await?;
    // 指定出口時只試同一種 IP 版本的位址
    if let Some(b) = from {
        ips.retain(|ip| ip.is_ipv4() == b.ip.is_ipv4());
    }
    let key = memo_key(host, port);
    order_addrs(&key, &mut ips);
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(host.to_string()).context("主機名稱格式錯誤")?,
    };
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let mut last = anyhow!("沒有可用的位址");
    for ip in ips {
        let mut trying = Trying {
            key: &key,
            ip,
            done: false,
            tcp_ok: std::sync::atomic::AtomicBool::new(false),
        };
        let tcp_ok = &trying.tcp_ok;
        let r = tokio::time::timeout(timeout, async {
            let tcp = tcp_connect(SocketAddr::new(ip, port), from)
                .await
                .inspect_err(|e| crate::path::note_conn_error(ip, e))?;
            tcp_ok.store(true, std::sync::atomic::Ordering::Relaxed);
            crate::uplink::global().note_ok(ip);
            tcp.set_nodelay(true)?;
            Ok::<_, anyhow::Error>(connector.connect(name.clone(), tcp).await?)
        })
        .await;
        trying.done = true;
        match r {
            Ok(Ok(s)) => {
                note_addr(&key, ip, true);
                return Ok(s);
            }
            Ok(Err(e)) => {
                note_addr(&key, ip, false);
                last = e;
            }
            Err(_) => {
                note_addr(&key, ip, false);
                last = anyhow!("連線逾時 {ip}:{port}");
            }
        }
    }
    Err(last)
}

/// 指定位址連線（呼叫者自己解析主機名稱，例如社群共享要用自己的解析器），SNI 與憑證驗證一律用 `host`
pub async fn connect_addrs(host: &str, addrs: &[SocketAddr], alpn: &[&[u8]], timeout: Duration) -> Result<TlsStream<TcpStream>> {
    let name = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(host.to_string()).context("主機名稱格式錯誤")?,
    };
    let connector = tokio_rustls::TlsConnector::from(client_config(alpn));
    let mut last = anyhow!("沒有可用的位址");
    for addr in addrs {
        let r = tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(*addr).await?;
            tcp.set_nodelay(true)?;
            Ok::<_, anyhow::Error>(connector.connect(name.clone(), tcp).await?)
        })
        .await;
        match r {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e,
            Err(_) => last = anyhow!("連線逾時 {addr}"),
        }
    }
    Err(last)
}

// ---------------- DoT：一條持久連線，同時送多筆查詢（RFC 7766 管線化） ----------------

/// 同 [`connect`]，交給背景工作用。要裝箱：查主機名稱時可能又用到加密上游，型別會繞一圈回來
fn connect_boxed(
    host: String,
    port: u16,
    h2: bool,
    timeout: Duration,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TlsStream<TcpStream>>> + Send>> {
    Box::pin(async move { connect(&host, port, h2, timeout).await })
}

type Reply = oneshot::Sender<Result<Vec<u8>>>;

/// 送出查詢之後，連線多久完全沒有收到東西就當成斷了（3.7.2）。重新撥號、路由器換 IP 之後，舊連線不會收到通知，
/// 系統要十幾分鐘才會放棄；以前這段期間這個上游每一筆都逾時
pub(crate) const STALL: Duration = Duration::from_secs(6);

/// 上游回了 HTTP 錯誤（429、5xx…）：連線是好的，不重新連線、也不再送一次（3.7.2；以前每一筆都重新握手、問兩次）
#[derive(Debug)]
pub(crate) struct HttpError(pub(crate) String);
impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HttpError {}

struct DotConn {
    tx: mpsc::Sender<(Vec<u8>, Reply)>,
}

#[derive(Default)]
pub struct Dot {
    conn: Arc<tokio::sync::Mutex<Option<DotConn>>>,
}

impl Dot {
    async fn get(&self, host: &str, port: u16, timeout: Duration) -> Result<mpsc::Sender<(Vec<u8>, Reply)>> {
        let mut slot = self.conn.clone().lock_owned().await;
        if let Some(c) = slot.as_ref().filter(|c| !c.tx.is_closed()) {
            return Ok(c.tx.clone());
        }
        let host = host.to_string();
        // 握手交給背景做完（3.7.2）：別的上游先答完、這筆被取消時，連線照樣留給下一筆用。
        // 以前每一筆都重新握手、又被取消，慢一點的上游永遠連不上
        tokio::spawn(async move {
            let s = connect_boxed(host, port, false, timeout).await?;
            let (tx, rx) = mpsc::channel(256);
            tokio::spawn(dot_task(s, rx));
            *slot = Some(DotConn { tx: tx.clone() });
            Ok(tx)
        })
        .await
        .map_err(|_| anyhow!("DoT 連線失敗"))?
    }

    pub async fn exchange(&self, host: &str, port: u16, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        // 用舊連線送一次；失敗（對方已關閉）就重新連線再送一次
        for attempt in 0..2 {
            let tx = self.get(host, port, timeout).await?;
            let (rtx, rrx) = oneshot::channel();
            let r = tokio::time::timeout(timeout, async {
                if tx.send((q.to_vec(), rtx)).await.is_err() {
                    return None;
                }
                rrx.await.ok()
            })
            .await;
            match r {
                Ok(Some(Ok(r))) => return Ok(r),
                Ok(Some(Err(e))) if attempt == 0 => debug!("DoT {host} 連線中斷，重新連線：{e}"),
                Ok(Some(Err(e))) => return Err(e),
                Ok(None) if attempt == 0 => {}
                Ok(None) => bail!("DoT 連線中斷"),
                Err(_) => bail!("DoT 逾時"),
            }
        }
        bail!("DoT 連線失敗")
    }
}

/// 送出去還沒收到回應的一筆
struct DotPending {
    /// 原本的 id
    orig: u16,
    q: Vec<u8>,
    reply: Reply,
    at: tokio::time::Instant,
}

/// 連線的讀寫迴圈：每筆查詢換一個連線內不重複的 id，回應依 id 送回；閒置 30 秒關閉、[`STALL`] 沒回應當成斷線。
/// id 對不上任何一筆、或 id 對上但問題不同的回應（偽造或錯置的）丟掉，那筆查詢繼續等（跟 UDP 一樣，等到逾時）
async fn dot_task(s: TlsStream<TcpStream>, mut rx: mpsc::Receiver<(Vec<u8>, Reply)>) {
    let (mut rd, mut wr) = tokio::io::split(s);
    let mut pending: HashMap<u16, DotPending> = HashMap::new();
    let mut next: u16 = 1;
    let idle = Duration::from_secs(30);
    // 收到的先放這裡再切（3.7.2）：以前在 select 裡直接讀滿 2 bytes，只收到一半時有新查詢進來，那一半就不見了
    let mut buf: Vec<u8> = Vec::new();
    // 從什麼時候開始等、一直沒收到任何東西
    let mut waiting: Option<tokio::time::Instant> = None;
    let why = 'conn: loop {
        let timer = match waiting {
            Some(t) => t + STALL,
            None => tokio::time::Instant::now() + idle,
        };
        tokio::select! {
            req = rx.recv() => {
                let Some((mut q, reply)) = req else { break "DoT 連線已關閉" };
                if q.len() < 12 {
                    let _ = reply.send(Err(anyhow!("查詢太短")));
                    continue;
                }
                while pending.contains_key(&next) {
                    next = next.wrapping_add(1);
                }
                let orig = u16::from_be_bytes([q[0], q[1]]);
                q[..2].copy_from_slice(&next.to_be_bytes());
                let mut frame = (q.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(&q);
                let at = tokio::time::Instant::now();
                pending.insert(next, DotPending { orig, q, reply, at });
                next = next.wrapping_add(1);
                waiting.get_or_insert(at);
                if !matches!(tokio::time::timeout(STALL, wr.write_all(&frame)).await, Ok(Ok(()))) {
                    break "DoT 寫入失敗";
                }
            }
            r = rd.read_buf(&mut buf) => {
                if !matches!(r, Ok(n) if n > 0) {
                    break "DoT 連線被關閉";
                }
                let mut p = 0;
                while buf.len() - p >= 2 {
                    let len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
                    if len < 12 {
                        break 'conn "DoT 回應不完整";
                    }
                    if buf.len() - p < 2 + len {
                        break;
                    }
                    let resp = &buf[p + 2..p + 2 + len];
                    p += 2 + len;
                    let id = u16::from_be_bytes([resp[0], resp[1]]);
                    if pending.get(&id).is_some_and(|x| kuroshio_proto::matches(&x.q, resp)) {
                        let x = pending.remove(&id).unwrap();
                        let mut resp = resp.to_vec();
                        resp[..2].copy_from_slice(&x.orig.to_be_bytes());
                        let _ = x.reply.send(Ok(resp));
                    } else {
                        debug!("DoT 回應的 id / 問題對不上，丟掉");
                    }
                }
                buf.drain(..p);
                // 沒人在等、又過了很久的（上游不回那一題）不留著，連線才閒得下來
                let now = tokio::time::Instant::now();
                pending.retain(|_, x| !(x.reply.is_closed() && now.duration_since(x.at) > STALL));
                waiting = (!pending.is_empty()).then_some(now);
            }
            _ = tokio::time::sleep_until(timer) => {
                break if waiting.is_some() { "DoT 連線沒有回應" } else { "DoT 連線閒置" };
            }
        }
    };
    rx.close();
    for (_, x) in pending.drain() {
        let _ = x.reply.send(Err(anyhow!("{why}")));
    }
    // 關閉後還在排隊的請求回錯誤，讓呼叫端重新連線
    while let Ok((_, r)) = rx.try_recv() {
        let _ = r.send(Err(anyhow!("DoT 連線已關閉")));
    }
}

// ---------------- DoH：HTTP/2 多工；伺服器不支援 h2 時用 HTTP/1.1 keep-alive ----------------

#[derive(Clone)]
enum DohConn {
    H2(H2Conn),
    H1(H1Slot),
}

#[derive(Clone)]
struct H2Conn {
    send: h2::client::SendRequest<Bytes>,
    /// 逾時的時候叫一下：背景送 PING 確認連線還在，沒回應就關掉（3.7.2，見 [`STALL`]）
    check: Arc<tokio::sync::Notify>,
    /// 連線還在（背景的工作結束就關閉）
    alive: Arc<tokio::sync::Semaphore>,
}

/// HTTP/1.1 的連線：一次只能服務一筆。`None` = 上一筆沒有完整做完，連線丟掉了
type H1Slot = Arc<tokio::sync::Mutex<Option<TlsStream<TcpStream>>>>;

#[derive(Default)]
pub struct Doh {
    conn: Arc<tokio::sync::Mutex<Option<DohConn>>>,
}

/// HTTP/2 連線的背景工作：收送資料；有人說逾時就送 PING，[`STALL`] 內沒回應就關掉
async fn h2_drive(mut conn: h2::client::Connection<TlsStream<TcpStream>, Bytes>, check: Arc<tokio::sync::Notify>) {
    let Some(mut ping) = conn.ping_pong() else { return };
    let watch = async {
        loop {
            check.notified().await;
            if !matches!(tokio::time::timeout(STALL, ping.ping(h2::Ping::opaque())).await, Ok(Ok(_))) {
                return;
            }
        }
    };
    tokio::select! {
        r = conn => {
            if let Err(e) = r {
                debug!("DoH HTTP/2 連線結束：{e}");
            }
        }
        _ = watch => debug!("DoH HTTP/2 連線沒有回應，關掉"),
    }
}

impl Doh {
    async fn get(&self, host: &str, port: u16, timeout: Duration) -> Result<DohConn> {
        let mut slot = self.conn.clone().lock_owned().await;
        match slot.as_ref() {
            Some(c @ DohConn::H2(h)) if !h.alive.is_closed() => return Ok(c.clone()),
            // 正在用（鎖著）的當成還在；空的是上一筆沒做完、連線丟掉了：重新連
            Some(c @ DohConn::H1(s)) if s.try_lock().map(|c| c.is_some()).unwrap_or(true) => return Ok(c.clone()),
            _ => {}
        }
        let host = host.to_string();
        // 握手在背景做完，理由同 [`Dot::get`]
        tokio::spawn(async move {
            let s = connect_boxed(host, port, true, timeout).await?;
            let h2 = s.get_ref().1.alpn_protocol() == Some(b"h2");
            let c = if h2 {
                let (send, conn) = tokio::time::timeout(timeout, h2::client::handshake(s))
                    .await
                    .map_err(|_| anyhow!("DoH 逾時"))??;
                let (check, alive) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Semaphore::new(0)));
                let h = H2Conn {
                    send,
                    check: check.clone(),
                    alive: alive.clone(),
                };
                tokio::spawn(async move {
                    h2_drive(conn, check).await;
                    alive.close();
                });
                DohConn::H2(h)
            } else {
                DohConn::H1(Arc::new(tokio::sync::Mutex::new(Some(s))))
            };
            *slot = Some(c.clone());
            Ok(c)
        })
        .await
        .map_err(|_| anyhow!("DoH 連線失敗"))?
    }

    /// 這條 HTTP/2 連線壞了：不再用它。已經換成別條（別筆先重新連好）就不動
    async fn drop_h2(&self, h: &H2Conn) {
        let mut slot = self.conn.lock().await;
        if matches!(slot.as_ref(), Some(DohConn::H2(x)) if Arc::ptr_eq(&x.alive, &h.alive)) {
            *slot = None;
        }
    }

    /// RFC 8484 POST；查詢 id 改成 0（方便 HTTP 快取），回應的 id 也必須是 0，再改回原本的 id
    pub async fn exchange(&self, host: &str, port: u16, path: &str, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let orig = [q[0], q[1]];
        let mut body = q.to_vec();
        body[..2].copy_from_slice(&[0, 0]);
        let body = Bytes::from(body);
        let mut last = anyhow!("DoH 失敗");
        for _ in 0..2 {
            let conn = self.get(host, port, timeout).await?;
            let r = tokio::time::timeout(timeout, async {
                match &conn {
                    DohConn::H2(h) => h2_post(h.send.clone(), host, path, body.clone()).await,
                    DohConn::H1(s) => h1_exchange(s.clone(), host, path, body.clone(), timeout).await,
                }
            })
            .await;
            match r {
                Ok(Ok(mut resp)) if resp.len() >= 12 => {
                    if resp[..2] != [0, 0] {
                        bail!("DoH 回應的 id 不是 0（送出的是 0）");
                    }
                    resp[..2].copy_from_slice(&orig);
                    return Ok(resp);
                }
                Ok(Ok(_)) => bail!("DoH 回應太短"),
                Ok(Err(e)) if e.is::<HttpError>() => return Err(e),
                Ok(Err(e)) => last = e,
                Err(_) => {
                    if let DohConn::H2(h) = &conn {
                        h.check.notify_one();
                    }
                    bail!("DoH 逾時");
                }
            }
            // HTTP/1.1 的壞掉時自己就丟掉了
            if let DohConn::H2(h) = &conn {
                self.drop_h2(h).await;
            }
        }
        Err(last)
    }
}

async fn h2_post(send: h2::client::SendRequest<Bytes>, host: &str, path: &str, body: Bytes) -> Result<Vec<u8>> {
    let mut send = send.ready().await?;
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("https://{host}{path}"))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", body.len())
        .body(())?;
    let (resp, mut stream) = send.send_request(req, false)?;
    stream.send_data(body, true)?;
    let resp = resp.await?;
    if resp.status() != 200 {
        return Err(HttpError(format!("DoH HTTP {}", resp.status())).into());
    }
    let mut b = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = b.data().await {
        let chunk = chunk?;
        let _ = b.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        if out.len() > 65535 {
            bail!("DoH 回應太大");
        }
    }
    Ok(out)
}

/// HTTP/1.1 的一次查詢（3.7.2）。以前別的上游先答完、這筆被取消時，還沒讀的回應留在連線裡，下一筆讀到的是上一筆的答案，
/// 之後每一筆都錯開一格，好的上游一直被當成壞的。
///
/// 送出之後交給背景做完：呼叫端被取消也照樣把回應讀完，連線才能給下一筆用（不必每次重新握手）。
/// 沒有完整做完（逾時、讀寫錯誤、回應不是這一題的、後面有多的資料）就丟掉連線。背景最多做 `timeout`，同一條連線一次一筆
async fn h1_exchange(slot: H1Slot, host: &str, path: &str, body: Bytes, timeout: Duration) -> Result<Vec<u8>> {
    let mut guard = slot.lock_owned().await; // 排隊時被取消：還沒送出，連線照舊
    let mut s = guard.take().ok_or_else(|| anyhow!("DoH 連線已關閉"))?;
    let (host, path) = (host.to_string(), path.to_string());
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let r = match tokio::time::timeout(timeout, h1_post(&mut s, &host, &path, &body)).await {
            Ok(Ok((status, resp, keep))) => {
                let ok = status == 200;
                if keep && (!ok || kuroshio_proto::matches(&body, &resp)) {
                    *guard = Some(s);
                }
                if ok {
                    Ok(resp)
                } else {
                    Err(HttpError(format!("DoH HTTP {status}")).into())
                }
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(anyhow!("DoH 逾時")),
        };
        drop(guard);
        let _ = tx.send(r);
    });
    rx.await.map_err(|_| anyhow!("DoH 連線已關閉"))?
}

/// 送一筆、讀完整個回應；回（狀態碼，內容，連線還能不能用）
async fn h1_post(s: &mut TlsStream<TcpStream>, host: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>, bool)> {
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(body).await?;
    // 讀標頭
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16384 {
            bail!("DoH 標頭太大");
        }
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            bail!("DoH 連線被關閉");
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let mut rest = buf[end..].to_vec();
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(&format!("{name}:")).map(|v| v.trim().to_string()))
    };
    let extra;
    let body = if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if len > 65535 {
            bail!("DoH 回應太大");
        }
        while rest.len() < len {
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                bail!("DoH 回應不完整");
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        extra = rest.len() > len;
        rest.truncate(len);
        rest
    } else if header("transfer-encoding").map(|v| v.contains("chunked")).unwrap_or(false) {
        let mut out = Vec::new();
        loop {
            while !rest.windows(2).any(|w| w == b"\r\n") {
                if rest.len() > 1024 {
                    bail!("DoH chunk 格式不對");
                }
                let n = s.read(&mut tmp).await?;
                if n == 0 {
                    bail!("DoH chunk 不完整");
                }
                rest.extend_from_slice(&tmp[..n]);
            }
            let p = rest.windows(2).position(|w| w == b"\r\n").unwrap();
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..p]).split(';').next().unwrap_or("").trim(), 16)?;
            // 長度是對方給的：先檢查，不能照著一直收
            if size > 65535 || out.len() + size > 65535 {
                bail!("DoH 回應太大");
            }
            rest.drain(..p + 2);
            while rest.len() < size + 2 {
                let n = s.read(&mut tmp).await?;
                if n == 0 {
                    bail!("DoH chunk 不完整");
                }
                rest.extend_from_slice(&tmp[..n]);
            }
            out.extend_from_slice(&rest[..size]);
            rest.drain(..size + 2);
            if size == 0 {
                break;
            }
        }
        extra = !rest.is_empty();
        out
    } else {
        bail!("DoH 回應沒有長度");
    };
    let close = header("connection").is_some_and(|v| v.contains("close"));
    Ok((status, body, !extra && !close))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.4.2：上次沒連上（或被取消）的位址放最後，上次連上的排第一
    #[test]
    fn connect_order_remembers_bad_and_good_addrs() {
        let a: IpAddr = "192.0.2.10".parse().unwrap();
        let b: IpAddr = "192.0.2.20".parse().unwrap();
        let host = "order-test.example";
        let order = || {
            let mut v = vec![a, b];
            order_addrs(host, &mut v);
            v
        };
        let trying = |ip, tcp| Trying {
            key: host,
            ip,
            done: false,
            tcp_ok: std::sync::atomic::AtomicBool::new(tcp),
        };
        assert_eq!(order(), vec![a, b], "沒有紀錄：照解析的順序");
        // 試 a 的途中（TCP 還沒連上）被取消（guard 沒標成功就丟掉）
        drop(trying(a, false));
        assert_eq!(order(), vec![b, a]);
        note_addr(host, b, true);
        assert_eq!(order(), vec![b, a], "b 連上了：之後先試 b");
        // b 的 TCP 已經連上、TLS 握手途中被取消（別的上游先回答）：不算 b 壞了
        drop(trying(b, true));
        assert_eq!(order(), vec![b, a], "TLS 途中被取消不換順序");
        note_addr(host, b, false);
        assert_eq!(order(), vec![a, b], "b 真的失敗：換回 a");
    }

    /// 被取消不清掉「上次連上」；紀錄依主機＋埠分開
    #[test]
    fn connect_order_cancel_keeps_good_and_ports_are_separate() {
        let a: IpAddr = "192.0.2.30".parse().unwrap();
        let b: IpAddr = "192.0.2.40".parse().unwrap();
        let dot = memo_key("port-test.example", 853);
        let doh = memo_key("port-test.example", 443);
        let order = |k: &str| {
            let mut v = vec![a, b];
            order_addrs(k, &mut v);
            v
        };
        note_addr(&dot, b, true);
        drop(Trying {
            key: &dot,
            ip: b,
            done: false,
            tcp_ok: std::sync::atomic::AtomicBool::new(false),
        });
        // b 同時是「上次連上」與「這次被取消」：order_addrs 只把 b 放最後
        assert_eq!(order(&dot), vec![a, b]);
        note_addr(&dot, a, false);
        assert_eq!(order(&dot), vec![b, a], "a 真的失敗後，b 的「上次連上」還在");
        assert_eq!(order(&doh), vec![a, b], "443 沒有紀錄，不受 853 影響");
    }

    #[test]
    fn boot_cache_prunes_and_caps() {
        let t0 = Instant::now();
        let ip = vec![IpAddr::from([1, 1, 1, 1])];
        let mut c = BootMap::new();
        // 過期太久的：下次寫入時清掉；剛過期的：留著（bootstrap 查不到時先用）
        c.insert("old.example".into(), (ip.clone(), t0));
        c.insert("stale.example".into(), (ip.clone(), t0 + Duration::from_secs(2 * 3600)));
        let now = t0 + BOOT_STALE_KEEP + Duration::from_secs(2 * 3600 - 60);
        boot_cache_insert(&mut c, "new.example".into(), (ip.clone(), now + Duration::from_secs(300)), now);
        assert!(!c.contains_key("old.example"));
        assert!(c.contains_key("stale.example"));
        assert!(c.contains_key("new.example"));
        // 上限：刪掉最早到期的
        let mut c = BootMap::new();
        for i in 0..BOOT_CACHE_MAX + 200 {
            let exp = t0 + Duration::from_secs(300 + i as u64);
            boot_cache_insert(&mut c, format!("h{i}.example"), (ip.clone(), exp), t0);
        }
        assert_eq!(c.len(), BOOT_CACHE_MAX);
        assert!(!c.contains_key("h0.example"));
        assert!(!c.contains_key("h199.example"));
        assert!(c.contains_key("h200.example"));
        assert!(c.contains_key(&format!("h{}.example", BOOT_CACHE_MAX + 199)));
    }

    #[test]
    fn probe_configs_disable_resumption() {
        let probe = format!("{:?}", rustls::client::Resumption::disabled());
        for v in [true, false] {
            assert_eq!(format!("{:?}", cached_config_probe(v).resumption), probe, "verify = {v}");
        }
        // 一般上游、HTTPS 下載照樣用 resumption
        assert_ne!(format!("{:?}", cached_config_h1().resumption), probe);
        assert_ne!(format!("{:?}", cached_config(true).resumption), probe);
        assert_ne!(format!("{:?}", cached_config(false).resumption), probe);
    }
}
