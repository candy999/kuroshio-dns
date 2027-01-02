//! QUIC 上游（規格 01 第 1.2 節）：DoQ（RFC 9250，UDP 853，ALPN `doq`）與 DoH3（RFC 8484 over HTTP/3，ALPN `h3`）
//!
//! - 每個上游一條持久 QUIC 連線，每筆查詢一條串流（多工，不會互相卡住）
//! - 連線斷掉就重新連線再試一次
//! - 用戶端端點（UDP socket）每個 tokio runtime 的 IPv4 / IPv6 各一個，同一個 runtime 的全部上游共用

use crate::tls::{client_config, resolve_host, STALL};
use anyhow::{anyhow, bail, Context, Result};
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::debug;

/// 用戶端端點表的一格：依（tokio runtime、位址家族）分開。
///
/// quinn 的端點驅動工作跑在「建立端點的那個 runtime」上；那個 runtime 結束後（設定頁存檔後重新載入、
/// 匯入備份後重新啟動、Windows 服務停止再啟動、測試程式的每個 `#[tokio::test]`）端點就變成
/// 「endpoint stopping」，之後每次連線都失敗。所以每個 runtime 各自建立自己的端點，
/// runtime 結束時從表裡移除（socket 跟著關閉，不會一直累積）。
struct Slot {
    rt: tokio::runtime::Id,
    v6: bool,
    /// 這個端點的序號：移除時比對，runtime 編號被重複使用時不會刪到新的端點
    token: u32,
    ep: quinn::Endpoint,
}

fn endpoints() -> &'static Mutex<Vec<Slot>> {
    static E: OnceLock<Mutex<Vec<Slot>>> = OnceLock::new();
    E.get_or_init(|| Mutex::new(Vec::new()))
}

/// 放在建立端點的 runtime 裡的一個永遠不結束的工作：runtime 結束時工作被丟掉，順便把端點從表裡移除
struct Remove(u32);

impl Drop for Remove {
    fn drop(&mut self) {
        if let Ok(mut v) = endpoints().lock() {
            v.retain(|s| s.token != self.0);
        }
    }
}

/// 這個 runtime 在表裡有幾個用戶端端點（測試用：確認 runtime 結束後沒有留下 socket）
#[doc(hidden)]
pub fn endpoints_of(rt: tokio::runtime::Id) -> usize {
    endpoints().lock().map(|v| v.iter().filter(|s| s.rt == rt).count()).unwrap_or(0)
}

/// 用戶端端點（同一個 runtime、同一個位址家族共用）
fn endpoint(v6: bool) -> Result<quinn::Endpoint> {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let handle = tokio::runtime::Handle::try_current().context("QUIC 必須在 tokio runtime 裡執行")?;
    let rt = handle.id();
    let mut v = endpoints().lock().unwrap();
    if let Some(s) = v.iter().find(|s| s.rt == rt && s.v6 == v6) {
        return Ok(s.ep.clone());
    }
    let bind: SocketAddr = if v6 { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
    let ep = quinn::Endpoint::client(bind).context("建立 QUIC 端點失敗")?;
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    v.push(Slot {
        rt,
        v6,
        token,
        ep: ep.clone(),
    });
    // 先放開鎖再 spawn：runtime 正在關閉時 spawn 會當場丟掉工作，Remove::drop 要拿同一把鎖
    drop(v);
    let guard = Remove(token);
    handle.spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await
    });
    Ok(ep)
}

/// DoQ／DoH3 共用的 QUIC 傳輸設定（用戶端與伺服器，3.5.1 K3）：不做路徑 MTU 探測，封包固定 1200 位元組以內。
///
/// quinn 預設每 10 分鐘探測一次、最大到 1452 位元組的 UDP 內容，IPv6 再加 48 位元組標頭剛好 1500。
/// 台灣常見的 PPPoE（MTU 1492，路由器通告給電腦的 IPv6 MTU 也是 1492）、VPN 介面放不下，Windows 送出時
/// 直接回 WSAEMSGSIZE（10040），quinn-udp 每次寫一行 WARN（Windows 實測 2 小時 44 分 18 行，跟每 10 分鐘探測一次對得上）。
/// DNS 的訊息幾乎都在 1200 位元組以內，探測到更大的封包沒有好處，只是多送探測封包
pub fn dns_transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.mtu_discovery_config(None);
    t
}

fn quic_config(alpn: &[u8]) -> Result<quinn::ClientConfig> {
    let tls = client_config(&[alpn]);
    let mut c = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|e| anyhow!("QUIC TLS 設定：{e}"))?,
    ));
    let mut t = dns_transport();
    // 閒置 30 秒關閉；每 10 秒送 keep-alive，避免 NAT 對應表過期
    t.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    t.keep_alive_interval(Some(Duration::from_secs(10)));
    c.transport_config(Arc::new(t));
    Ok(c)
}

/// 「開著的 QUIC 連線」的計數（3.5.0 F4，`perf.tls.quic.open`）：跟連線放在一起，連線結束或不再使用時 −1（只減一次）。
///
/// 另外開一個工作等連線結束（`closed()`）；那個工作也拿著連線，所以這個物件丟掉時要通知它放手，
/// 不然最後一個使用者丟掉連線時 quinn 不會自動關閉（keep-alive 會讓它一直開著）
pub struct OpenGuard(Option<tokio::sync::oneshot::Sender<()>>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

fn track_open(conn: &quinn::Connection) -> OpenGuard {
    use std::sync::atomic::Ordering::Relaxed;
    crate::perf::QUIC_OPEN.fetch_add(1, Relaxed);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    // −1 放在 Drop：工作被取消（runtime 結束）時也會減
    struct Dec;
    impl Drop for Dec {
        fn drop(&mut self) {
            crate::perf::QUIC_OPEN.fetch_sub(1, Relaxed);
        }
    }
    let dec = Dec;
    let c = conn.clone();
    tokio::spawn(async move {
        let _dec = dec;
        tokio::select! {
            _ = c.closed() => {}
            _ = rx => {}
        }
    });
    OpenGuard(Some(tx))
}

async fn connect(host: &str, port: u16, alpn: &[u8], timeout: Duration) -> Result<(quinn::Connection, OpenGuard)> {
    let ips = resolve_host(host).await?;
    let cfg = quic_config(alpn)?;
    let sni = host.trim_matches(|c| c == '[' || c == ']');
    let mut last = anyhow!("沒有可用的位址");
    for ip in ips {
        // 不能用 IPv6 時 resolve_host 已經拿掉 IPv6 位址；只剩 IPv6（例如 IPv6 位址的上游）就直接回錯誤，
        // 不送封包（quinn 送不出去時只會記一行 sendmsg 警告、等到逾時）
        if !crate::path::addr_usable(ip) {
            last = anyhow!("IPv6 目前不能用（{ip}）");
            continue;
        }
        let ep = endpoint(matches!(ip, IpAddr::V6(_)))?;
        let r = async {
            let connecting = ep.connect_with(cfg.clone(), SocketAddr::new(ip, port), sni)?;
            Ok::<_, anyhow::Error>(connecting.await?)
        };
        match tokio::time::timeout(timeout, r).await {
            Ok(Ok(c)) => {
                crate::perf::QUIC_NEW.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let g = track_open(&c);
                return Ok((c, g));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = anyhow!("QUIC 連線逾時 {ip}:{port}"),
        }
    }
    crate::perf::QUIC_FAIL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Err(last)
}

/// 指定位址建立 QUIC 連線（呼叫者自己解析主機名稱），SNI 與憑證驗證一律用 `host`；社群共享（ALPN `kuroshio/2`）用
pub async fn connect_addrs(host: &str, addrs: &[SocketAddr], alpn: &[u8], timeout: Duration) -> Result<quinn::Connection> {
    let cfg = quic_config(alpn)?;
    let sni = host.trim_matches(|c| c == '[' || c == ']');
    let mut last = anyhow!("沒有可用的位址");
    for addr in addrs {
        let ep = endpoint(addr.is_ipv6())?;
        let r = async {
            let connecting = ep.connect_with(cfg.clone(), *addr, sni)?;
            Ok::<_, anyhow::Error>(connecting.await?)
        };
        match tokio::time::timeout(timeout, r).await {
            Ok(Ok(c)) => return Ok(c),
            Ok(Err(e)) => last = e,
            Err(_) => last = anyhow!("QUIC 連線逾時 {addr}"),
        }
    }
    Err(last)
}

/// 送出查詢之後 [`STALL`] 都沒收到任何封包就換一條連線（3.8.0，跟 DoT、DoH 一樣）。重新撥號、路由器換 IP 之後舊連線不會收到通知，
/// 以前要等 30 秒的閒置上限，這段期間這個上游每一筆都逾時。只在逾時的時候看，不多送封包；同時最多一個在等
#[derive(Default)]
struct Stall(Arc<AtomicBool>);

/// 送出之前：那條連線收過幾個封包、什麼時候送的
type Mark = (u64, tokio::time::Instant);

fn mark(c: &quinn::Connection) -> Mark {
    (c.stats().udp_rx.datagrams, tokio::time::Instant::now())
}

impl Stall {
    fn timed_out(&self, c: &quinn::Connection, (got, at): Mark) {
        if c.stats().udp_rx.datagrams != got || self.0.swap(true, Ordering::Relaxed) {
            return;
        }
        let (c, busy) = (c.clone(), self.0.clone());
        tokio::spawn(async move {
            tokio::time::sleep_until(at + STALL).await;
            if c.stats().udp_rx.datagrams == got {
                debug!("QUIC 連線沒有回應，關掉重連");
                c.close(0u32.into(), b"");
            }
            busy.store(false, Ordering::Relaxed);
        });
    }
}

// ---------------- DoQ ----------------

#[derive(Default)]
pub struct Doq {
    conn: Arc<tokio::sync::Mutex<Option<(quinn::Connection, OpenGuard)>>>,
    stall: Stall,
}

/// 最後一個持有者丟掉時就關閉連線（不等閒置逾時：keep-alive 會讓閒置逾時永遠不到）
impl Drop for Doq {
    fn drop(&mut self) {
        if let Some((c, _g)) = self.conn.try_lock().ok().and_then(|mut s| s.take()) {
            c.close(0u32.into(), b"");
        }
    }
}

impl Doq {
    /// `bad`：剛剛失敗的那一條（`stable_id`），不再用它；別筆已經重新連好的照用
    async fn get(&self, host: &str, port: u16, timeout: Duration, bad: Option<usize>) -> Result<quinn::Connection> {
        let mut slot = self.conn.clone().lock_owned().await;
        if let Some((c, _)) = slot
            .as_ref()
            .filter(|(c, _)| c.close_reason().is_none() && Some(c.stable_id()) != bad)
        {
            return Ok(c.clone());
        }
        let host = host.to_string();
        // 握手在背景做完，理由同 `tls::Dot::get`
        tokio::spawn(async move {
            let (c, g) = connect(&host, port, b"doq", timeout).await?;
            *slot = Some((c.clone(), g));
            Ok(c)
        })
        .await
        .map_err(|_| anyhow!("DoQ 連線失敗"))?
    }

    /// 一筆查詢一條雙向串流：2 bytes 長度 + 訊息（id 必須是 0），送完關閉送出端
    pub async fn exchange(&self, host: &str, port: u16, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let orig = [q[0], q[1]];
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(q);
        msg[2..4].copy_from_slice(&[0, 0]);
        let mut last = anyhow!("DoQ 失敗");
        let mut bad = None;
        for _ in 0..2 {
            let conn = self.get(host, port, timeout, bad).await?;
            bad = Some(conn.stable_id());
            let m = mark(&conn);
            let r = tokio::time::timeout(timeout, async {
                let (mut send, mut recv) = conn.open_bi().await?;
                send.write_all(&msg).await?;
                send.finish()?;
                let buf = recv.read_to_end(65537).await?;
                Ok::<_, anyhow::Error>(buf)
            })
            .await;
            match r {
                Ok(Ok(buf)) if buf.len() >= 14 => {
                    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if buf.len() < 2 + len {
                        bail!("DoQ 回應不完整");
                    }
                    let mut resp = buf[2..2 + len].to_vec();
                    if resp[..2] != [0, 0] {
                        bail!("DoQ 回應的 id 不是 0（送出的是 0）");
                    }
                    resp[..2].copy_from_slice(&orig);
                    return Ok(resp);
                }
                Ok(Ok(_)) => bail!("DoQ 回應太短"),
                Ok(Err(e)) => {
                    debug!("DoQ {host} 失敗，重新連線：{e}");
                    last = e;
                }
                Err(_) => {
                    self.stall.timed_out(&conn, m);
                    bail!("DoQ 逾時")
                }
            }
        }
        Err(last)
    }
}

// ---------------- DoH3 ----------------

/// DoH3 的 POST 請求。跟 HTTP/2、HTTP/1.1 的 DoH 一樣帶 `content-length`：
/// h3 不會自己補，沒帶時部分伺服器回 400／405（padavan-tw 3.3.7：Cloudflare 的 h3 端點全部資格賽失敗，h2 正常）
fn doh3_request(authority: &str, path: &str, len: usize) -> Result<http::Request<()>> {
    Ok(http::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", len)
        .body(())?)
}

type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

#[derive(Default)]
pub struct Doh3 {
    send: Arc<tokio::sync::Mutex<Option<(H3Send, quinn::Connection, OpenGuard)>>>,
    stall: Stall,
}

impl Drop for Doh3 {
    fn drop(&mut self) {
        if let Some((_, c, _g)) = self.send.try_lock().ok().and_then(|mut s| s.take()) {
            c.close(0u32.into(), b"");
        }
    }
}

impl Doh3 {
    /// 同 [`Doq::get`]；另外回傳是哪一條連線
    async fn get(&self, host: &str, port: u16, timeout: Duration, bad: Option<usize>) -> Result<(H3Send, quinn::Connection)> {
        let mut slot = self.send.clone().lock_owned().await;
        if let Some((s, c, _)) = slot
            .as_ref()
            .filter(|(_, c, _)| c.close_reason().is_none() && Some(c.stable_id()) != bad)
        {
            return Ok((s.clone(), c.clone()));
        }
        let host = host.to_string();
        tokio::spawn(async move {
            let (conn, guard) = connect(&host, port, b"h3", timeout).await?;
            let (mut driver, send) = tokio::time::timeout(timeout, h3::client::new(h3_quinn::Connection::new(conn.clone())))
                .await
                .map_err(|_| anyhow!("DoH3 逾時"))?
                .map_err(|e| anyhow!("HTTP/3 握手失敗：{e}"))?;
            tokio::spawn(async move {
                let e = driver.wait_idle().await;
                debug!("DoH3 連線結束：{e}");
            });
            *slot = Some((send.clone(), conn.clone(), guard));
            Ok((send, conn))
        })
        .await
        .map_err(|_| anyhow!("DoH3 連線失敗"))?
    }

    pub async fn exchange(&self, host: &str, port: u16, path: &str, q: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let orig = [q[0], q[1]];
        let mut body = q.to_vec();
        body[..2].copy_from_slice(&[0, 0]);
        let body = Bytes::from(body);
        let authority = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
        let mut last = anyhow!("DoH3 失敗");
        let mut bad = None;
        for _ in 0..2 {
            let (mut send, conn) = self.get(host, port, timeout, bad).await?;
            bad = Some(conn.stable_id());
            let m = mark(&conn);
            let r = tokio::time::timeout(timeout, async {
                let req = doh3_request(&authority, path, body.len())?;
                let mut stream = send.send_request(req).await?;
                stream.send_data(body.clone()).await?;
                stream.finish().await?;
                let resp = stream.recv_response().await?;
                if resp.status() != 200 {
                    return Err(crate::tls::HttpError(format!("DoH3 HTTP {}", resp.status())).into());
                }
                let mut out = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await? {
                    let n = chunk.remaining();
                    out.extend_from_slice(&chunk.copy_to_bytes(n));
                    if out.len() > 65535 {
                        bail!("DoH3 回應太大");
                    }
                }
                Ok::<_, anyhow::Error>(out)
            })
            .await;
            match r {
                Ok(Ok(mut resp)) if resp.len() >= 12 => {
                    if resp[..2] != [0, 0] {
                        bail!("DoH3 回應的 id 不是 0（送出的是 0）");
                    }
                    resp[..2].copy_from_slice(&orig);
                    return Ok(resp);
                }
                Ok(Ok(_)) => bail!("DoH3 回應太短"),
                Ok(Err(e)) if e.is::<crate::tls::HttpError>() => return Err(e),
                Ok(Err(e)) => {
                    debug!("DoH3 {host} 失敗，重新連線：{e}");
                    last = e;
                }
                Err(_) => {
                    self.stall.timed_out(&conn, m);
                    bail!("DoH3 逾時")
                }
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::doh3_request;

    #[test]
    fn doh3_request_has_content_length() {
        let r = doh3_request("doh.example.com", "/dns-query", 33).unwrap();
        assert_eq!(r.method(), "POST");
        assert_eq!(r.uri().to_string(), "https://doh.example.com/dns-query");
        assert_eq!(r.headers()["content-type"], "application/dns-message");
        assert_eq!(r.headers()["accept"], "application/dns-message");
        assert_eq!(r.headers()["content-length"], "33");
        let r = doh3_request("doh.example.com:8443", "/q", 12).unwrap();
        assert_eq!(r.uri().authority().unwrap().as_str(), "doh.example.com:8443");
    }

    /// 3.5.1 K3：DoQ／DoH3 不做路徑 MTU 探測（PPPoE、VPN 上探測封包送不出去，Windows 會一直寫 WSAEMSGSIZE）
    #[test]
    fn dns_transport_has_no_mtu_discovery() {
        let t = format!("{:?}", super::dns_transport());
        assert!(t.contains("mtu_discovery_config: None"), "{t}");
        assert!(t.contains("initial_mtu: 1200"), "{t}");
    }
}
