//! CDN 用到的網路操作：全部經過 `Net` 這個介面，正式環境用 `RealNet`（`kuroshio-net`），
//! 測試換成假的實作（不連網路就能測驗證、ECS、跨 CDN、背景工作的判斷）。

use anyhow::{anyhow, Result};
use kuroshio_net::iprank::{IpRank, Latency, Quality};
use kuroshio_net::probe::{self, HttpsOpts, ProbeResult, SpeedSample};
use kuroshio_net::upstream::Upstream;
use kuroshio_proto::message::{opt_code, Message, Opt, Question, FLAG_RD};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// ECS 子網路（`168.95.0.0/24` → （IP，前綴長度））
pub fn parse_subnet(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse().ok()?),
        None => (s, if s.contains(':') { 56 } else { 24 }),
    };
    Some((crate::util::parse_ip(ip)?, len))
}

pub trait Net: Send + Sync {
    /// HTTPS 探測：連到 `ip`，SNI / Host 用 `host`
    fn https_probe<'a>(&'a self, ip: IpAddr, host: &'a str, path: &'a str, opts: HttpsOpts) -> BoxFut<'a, ProbeResult>;
    /// 純 HTTP 探測（80 埠）
    fn http_probe<'a>(&'a self, ip: IpAddr, host: &'a str, path: &'a str, timeout: Duration) -> BoxFut<'a, ProbeResult>;
    /// 下載測速（MB/s）
    /// 下載測速（MB/s）：`max_ms` 時間上限、`max_bytes` 收多少就停
    fn download_speed<'a>(&'a self, ip: IpAddr, url: &'a str, max_ms: u64, max_bytes: u64) -> BoxFut<'a, f64>;
    /// 下載測速的量測樣本（3.5.0）：速度、位元組數、傳輸時間、連線與 TTFB。每個節點一次，流量同 `download_speed`。
    /// 預設用 `download_speed` 的速度回推（當成收滿 `max_bytes`），假的網路不用另外實作
    fn download_sample<'a>(&'a self, ip: IpAddr, url: &'a str, max_ms: u64, max_bytes: u64) -> BoxFut<'a, SpeedSample> {
        let f = self.download_speed(ip, url, max_ms, max_bytes);
        Box::pin(async move { SpeedSample::from_mbps(f.await, max_bytes) })
    }
    /// TCP 443 連線延遲（取 `samples` 次最好的，不經過快取）
    fn tcp_ping(&self, ip: IpAddr, timeout: Duration, samples: u32) -> BoxFut<'_, Latency>;
    /// 連線品質（中位數延遲、抖動、掉包）
    fn quality(&self, ip: IpAddr, n: u32, timeout: Duration, gap: Duration) -> BoxFut<'_, Quality>;
    /// 延遲（使用 IP 測速快取）
    fn latency(&self, ip: IpAddr) -> BoxFut<'_, Latency>;
    /// 快取裡的延遲（不連線）
    fn cached(&self, ip: IpAddr) -> Option<Latency>;
    /// 依延遲排序
    fn rank<'a>(&'a self, ips: &'a [IpAddr]) -> BoxFut<'a, Vec<(IpAddr, Latency)>>;
    /// 本機有沒有 IPv6（還不知道是 None）
    fn v6_usable(&self) -> Option<bool>;
    /// 自家線路的狀態（3.7.2）：整個程式共用一份
    fn uplink(&self) -> &kuroshio_net::uplink::Uplink;
    /// 向 `resolver`（`udp://8.8.8.8` 之類）查詢，可帶 ECS
    fn dns<'a>(
        &'a self,
        resolver: &'a str,
        name: &'a str,
        qtype: u16,
        ecs: Option<(IpAddr, u8)>,
        timeout: Duration,
    ) -> BoxFut<'a, Result<Message>>;
    /// 解析主機名稱（bootstrap）
    fn resolve_host<'a>(&'a self, host: &'a str) -> BoxFut<'a, Vec<IpAddr>>;
    /// 下載文字檔（CDN 官方 IP 範圍）
    fn fetch_text<'a>(&'a self, url: &'a str, max: u64, timeout: Duration) -> BoxFut<'a, Result<String>>;
}

/// 正式環境：`kuroshio-net`
pub struct RealNet {
    pub iprank: Arc<IpRank>,
    /// 探測用的埠（測試時換成本機假伺服器的埠）
    pub https_port: u16,
    pub http_port: u16,
    ups: Mutex<HashMap<String, Upstream>>,
}

impl RealNet {
    pub fn new(iprank: Arc<IpRank>) -> RealNet {
        RealNet {
            iprank,
            https_port: 443,
            http_port: 80,
            ups: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_ports(mut self, https: u16, http: u16) -> RealNet {
        self.https_port = https;
        self.http_port = http;
        self
    }

    fn upstream(&self, spec: &str) -> Result<Upstream> {
        let mut m = self.ups.lock().unwrap();
        if let Some(u) = m.get(spec) {
            return Ok(u.clone());
        }
        let u = Upstream::parse(spec)?;
        if m.len() < 64 {
            m.insert(spec.to_string(), u.clone());
        }
        Ok(u)
    }
}

/// 組查詢（RD、EDNS 1232，可帶 ECS）
pub fn build_query(id: u16, name: &str, qtype: u16, ecs: Option<(IpAddr, u8)>) -> Message {
    let mut options = Vec::new();
    if let Some((ip, p)) = ecs {
        options.push((opt_code::ECS, kuroshio_proto::logic::ecs_option(ip, p)));
    }
    Message {
        id,
        flags: FLAG_RD,
        questions: vec![Question {
            name: name.trim_end_matches('.').to_string(),
            qtype,
            qclass: 1,
        }],
        opt: Some(Opt {
            udp_size: 1232,
            options,
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl Net for RealNet {
    fn https_probe<'a>(&'a self, ip: IpAddr, host: &'a str, path: &'a str, opts: HttpsOpts) -> BoxFut<'a, ProbeResult> {
        Box::pin(async move { probe::https_probe(SocketAddr::new(ip, self.https_port), host, path, &opts).await })
    }

    fn http_probe<'a>(&'a self, ip: IpAddr, host: &'a str, path: &'a str, timeout: Duration) -> BoxFut<'a, ProbeResult> {
        Box::pin(async move { probe::http_probe(SocketAddr::new(ip, self.http_port), host, path, timeout).await })
    }

    fn download_speed<'a>(&'a self, ip: IpAddr, url: &'a str, max_ms: u64, max_bytes: u64) -> BoxFut<'a, f64> {
        Box::pin(async move {
            let port = if url.starts_with("http://") {
                self.http_port
            } else {
                self.https_port
            };
            probe::download_speed(ip, Some(port), url, max_ms, max_bytes).await
        })
    }

    fn download_sample<'a>(&'a self, ip: IpAddr, url: &'a str, max_ms: u64, max_bytes: u64) -> BoxFut<'a, SpeedSample> {
        Box::pin(async move {
            let port = if url.starts_with("http://") {
                self.http_port
            } else {
                self.https_port
            };
            probe::download_sample(ip, Some(port), url, max_ms, max_bytes).await
        })
    }

    fn tcp_ping(&self, ip: IpAddr, timeout: Duration, samples: u32) -> BoxFut<'_, Latency> {
        Box::pin(async move { self.iprank.tcp_ping(ip, self.iprank.port(), timeout, samples).await })
    }

    fn quality(&self, ip: IpAddr, n: u32, timeout: Duration, gap: Duration) -> BoxFut<'_, Quality> {
        Box::pin(async move { self.iprank.quality(ip, n, timeout, gap).await })
    }

    fn latency(&self, ip: IpAddr) -> BoxFut<'_, Latency> {
        Box::pin(async move { self.iprank.latency(ip).await })
    }

    fn cached(&self, ip: IpAddr) -> Option<Latency> {
        self.iprank.cached(ip)
    }

    fn rank<'a>(&'a self, ips: &'a [IpAddr]) -> BoxFut<'a, Vec<(IpAddr, Latency)>> {
        Box::pin(async move { self.iprank.rank(ips).await })
    }

    fn v6_usable(&self) -> Option<bool> {
        self.iprank.v6_usable()
    }

    fn uplink(&self) -> &kuroshio_net::uplink::Uplink {
        self.iprank.uplink()
    }

    fn dns<'a>(
        &'a self,
        resolver: &'a str,
        name: &'a str,
        qtype: u16,
        ecs: Option<(IpAddr, u8)>,
        timeout: Duration,
    ) -> BoxFut<'a, Result<Message>> {
        Box::pin(async move {
            let up = self.upstream(resolver)?;
            let id = (crate::util::now_ms() as u16) ^ 0x4b44;
            let q = build_query(id, name, qtype, ecs).encode();
            let r = up.exchange(&q, timeout).await?;
            Message::parse(&r).map_err(|e| anyhow!("{e}"))
        })
    }

    fn resolve_host<'a>(&'a self, host: &'a str) -> BoxFut<'a, Vec<IpAddr>> {
        Box::pin(async move { kuroshio_net::tls::resolve_host(host).await.unwrap_or_default() })
    }

    fn fetch_text<'a>(&'a self, url: &'a str, max: u64, timeout: Duration) -> BoxFut<'a, Result<String>> {
        Box::pin(async move {
            let mut sink = TextSink { buf: Vec::new(), max };
            kuroshio_net::fetch::get_into(url, &Default::default(), max, timeout, &mut sink).await?;
            Ok(into_text(sink.buf))
        })
    }
}

/// [`RealNet::fetch_text`] 收內容的一端（3.6.4 D3：以前 `Vec::new()` 一路加倍長大，Azure 的 4.6 MB 長到 8 MB 的容量，
/// 之後轉成文字又整份複製一次，尖峰約 12.6 MB）。有 `Content-Length` 時照它預留一次
struct TextSink {
    buf: Vec<u8>,
    max: u64,
}

impl kuroshio_net::fetch::Sink for TextSink {
    fn expect(&mut self, len: u64) {
        reserve_for(&mut self.buf, len, self.max);
    }
    fn chunk(&mut self, d: &[u8]) -> Result<()> {
        self.buf.extend_from_slice(d);
        Ok(())
    }
}

/// 照對方說的總長度預留，但不超過 `max`（`fetch` 已經只在不超過時才說，這裡再擋一次：不能讓對方一句標頭就叫我們配置一大塊）。
/// 收的時候照常 `extend`：說的比實際長時 `fetch` 收不滿就當成下載不完整（整塊放掉），不會留下沒用到的容量
pub(crate) fn reserve_for(buf: &mut Vec<u8>, len: u64, max: u64) {
    if len > max {
        return;
    }
    if let Ok(n) = usize::try_from(len) {
        buf.reserve_exact(n.saturating_sub(buf.len()));
    }
}

/// 下載或讀進來的內容轉成文字：是合法的 UTF-8 就直接接手（不複製）；不是的話才換掉不合法的位元組，結果跟以前
/// `String::from_utf8_lossy(&b).into_owned()` 一樣
pub(crate) fn into_text(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuroshio_net::fetch::Sink;

    /// 合法的 UTF-8 直接接手同一塊記憶體（不複製）
    #[test]
    fn valid_utf8_is_taken_over_without_copy() {
        let b = "192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32\n".as_bytes().to_vec();
        let p = b.as_ptr();
        let t = into_text(b);
        assert_eq!(t, "192.0.2.0/24\n198.51.100.0/24\n2001:db8::/32\n");
        assert_eq!(t.as_ptr(), p, "應該接手原本那一塊，不是複製一份");
    }

    /// 不是合法的 UTF-8（含 BOM、截斷的多位元組字元、單獨的 0xff）：結果跟以前的 `from_utf8_lossy(..).into_owned()` 一樣
    #[test]
    fn invalid_utf8_matches_old_lossy_result() {
        for b in [
            b"192.0.2.0/24\n\xff\n198.51.100.0/24\n".to_vec(),
            b"\xef\xbb\xbf{\"a\":1}\xe4\xb8".to_vec(),
            vec![0xc0, 0x80, b'x'],
            Vec::new(),
        ] {
            assert_eq!(into_text(b.clone()), String::from_utf8_lossy(&b).into_owned(), "{b:?}");
        }
    }

    /// 說的長度不超過上限才預留；超過的不預先配置
    #[test]
    fn reserve_only_within_max() {
        let mut b = Vec::new();
        reserve_for(&mut b, 4_000_000_000, 32 << 20);
        assert_eq!(b.capacity(), 0, "比上限大的 Content-Length 不能預先配置");
        reserve_for(&mut b, (32 << 20) + 1, 32 << 20);
        assert_eq!(b.capacity(), 0);
        reserve_for(&mut b, 1000, 32 << 20);
        assert!(b.capacity() >= 1000);
    }

    fn sink(max: u64) -> TextSink {
        TextSink { buf: Vec::new(), max }
    }

    #[test]
    fn reserve_within_max_once() {
        let mut s = sink(1 << 20);
        s.expect(4096);
        assert!(s.buf.capacity() >= 4096);
        let cap = s.buf.capacity();
        for _ in 0..4 {
            s.chunk(&[b'x'; 1024]).unwrap();
        }
        assert_eq!(s.buf.len(), 4096);
        assert_eq!(s.buf.capacity(), cap, "照說的長度收完，不必再長大");
        // 比上限大：不預留
        let mut s = sink(1024);
        s.expect(4096);
        assert_eq!(s.buf.capacity(), 0);
    }
}
