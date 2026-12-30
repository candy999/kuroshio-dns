//! 下載過濾清單等檔案：HTTP/1.1，邊收邊交給呼叫者（不把整個檔案放進記憶體，規格 05 第 3.2 節）
//!
//! - http:// 與 https://（憑證驗證同加密上游）
//! - 轉址最多 5 次；content-length、chunked、讀到連線關閉三種長度
//! - If-None-Match / If-Modified-Since：清單沒變回 304，不必重新下載
//! - 大小上限，超過就中止

use anyhow::{anyhow, bail, Context, Result};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use crate::tls::LocalBind;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// 下載完成：狀態碼、總位元組數與新的驗證資訊
    Done { status: u16, bytes: u64, validators: Validators },
    /// 304：沒有變更
    NotModified,
}

pub(crate) struct Url {
    pub(crate) tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

pub(crate) fn parse_url(u: &str) -> Result<Url> {
    let (tls, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("只支援 http:// 與 https://：{u}");
    };
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default = if tls { 443 } else { 80 };
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        // IPv6：`[位址]` 或 `[位址]:埠`（位址裡的冒號不是埠號）
        let (h, after) = r.split_once(']').ok_or_else(|| anyhow!("網址的 IPv6 位址少了「]」：{u}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().context("埠號錯誤")?,
            None if after.is_empty() => default,
            None => bail!("網址格式錯誤：{u}"),
        };
        (h.to_string(), port)
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().context("埠號錯誤")?),
            None => (auth.to_string(), default),
        }
    };
    if host.is_empty() {
        bail!("網址缺少主機：{u}");
    }
    Ok(Url {
        tls,
        host,
        port,
        path: path.to_string(),
    })
}

/// 放進 Host 標頭與網址的主機：IPv6 位址要加中括號（不加的話伺服器看不懂，例如回 403）
fn bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn open(u: &Url, timeout: Duration, from: Option<&LocalBind>) -> Result<Box<dyn Io>> {
    if u.tls {
        // 下載不用 h2：只提供 http/1.1 的 ALPN
        Ok(Box::new(crate::tls::connect_h1_from(&u.host, u.port, timeout, from).await?))
    } else {
        let mut ips = crate::tls::resolve_host(&u.host).await?;
        if let Some(b) = from {
            ips.retain(|ip| ip.is_ipv4() == b.ip.is_ipv4());
        }
        let mut last = anyhow!("沒有可用的位址");
        for ip in ips {
            match tokio::time::timeout(timeout, crate::tls::tcp_connect(SocketAddr::new(ip, u.port), from)).await {
                Ok(Ok(s)) => return Ok(Box::new(s)),
                Ok(Err(e)) => last = e.into(),
                Err(_) => last = anyhow!("連線逾時"),
            }
        }
        Err(last)
    }
}

async fn read(s: &mut Box<dyn Io>, tmp: &mut [u8], timeout: Duration) -> Result<usize> {
    Ok(tokio::time::timeout(timeout, s.read(tmp))
        .await
        .map_err(|_| anyhow!("讀取逾時"))??)
}

/// 請求內容（API 呼叫用；一般下載用 `get`）
#[derive(Debug, Clone, Default)]
pub struct Request<'a> {
    pub method: &'a str,
    pub headers: Vec<(String, String)>,
    pub body: Option<&'a [u8]>,
}

/// 收下載內容的一端（[`get_into`]）：每收到一段交給 [`chunk`](Sink::chunk)，交完等 [`ready`](Sink::ready)
/// 再讀下一段。`ready` 是背壓：收的那一端處理不完（例如交給背景執行緒解析）時讓下載先停，內容不會在記憶體裡堆積
pub trait Sink {
    /// 回應有 `Content-Length`、而且不超過 `max` 時，交第一段之前先說總長度（3.6.4：整份收進記憶體的一端照這個預留，
    /// 不必邊收邊加倍）。超過 `max` 的不說（照舊收到上限就失敗），不能讓對方一句標頭就叫我們配置一大塊。預設什麼都不做
    fn expect(&mut self, _len: u64) {}
    fn chunk(&mut self, d: &[u8]) -> Result<()>;
    /// 預設不等
    fn ready(&mut self) -> impl std::future::Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// 一般的 `on_chunk` 閉包：不等
struct Each<F>(F);

impl<F: FnMut(&[u8]) -> Result<()>> Sink for Each<F> {
    fn chunk(&mut self, d: &[u8]) -> Result<()> {
        (self.0)(d)
    }
}

/// 下載 `url`，每收到一段資料就呼叫 `on_chunk`；`max` 是大小上限（位元組）
pub async fn get(url: &str, prev: &Validators, max: u64, timeout: Duration, on_chunk: impl FnMut(&[u8]) -> Result<()>) -> Result<Outcome> {
    get_into(url, prev, max, timeout, &mut Each(on_chunk)).await
}

/// 同 [`get`]，內容交給 `sink`，每一段交完等 [`Sink::ready`] 再讀下一段
pub async fn get_into(url: &str, prev: &Validators, max: u64, timeout: Duration, sink: &mut impl Sink) -> Result<Outcome> {
    stream(
        url,
        &Request {
            method: "GET",
            ..Default::default()
        },
        prev,
        max,
        timeout,
        false,
        None,
        None,
        sink,
    )
    .await
}

/// `get_status` 的結果：狀態碼與 `Retry-After`（429 / 503 時才有意義）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub code: u16,
    pub retry_after: Option<String>,
}

/// 同 `get`，但不是 200 也不當成錯誤：回傳狀態碼與 `Retry-After`（只有 200 的內容會交給 `on_chunk`）。
/// 背景工作要自己處理 429（照對方要求的時間再試）時用
pub async fn get_status(
    url: &str,
    headers: &[(String, String)],
    max: u64,
    timeout: Duration,
    on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Status> {
    let mut st = Status {
        code: 0,
        retry_after: None,
    };
    let r = Request {
        method: "GET",
        headers: headers.to_vec(),
        body: None,
    };
    if let Outcome::Done { status, .. } = stream(
        url,
        &r,
        &Validators::default(),
        max,
        timeout,
        false,
        None,
        Some(&mut st),
        &mut Each(on_chunk),
    )
    .await?
    {
        st.code = status;
    }
    Ok(st)
}

/// 送出請求並把整個回應讀進記憶體（API 用，回應小）；任何狀態碼都回傳
pub async fn request(url: &str, req: &Request<'_>, max: u64, timeout: Duration) -> Result<(u16, Vec<u8>)> {
    request_from(url, req, max, timeout, None).await
}

/// [`request_meta`] 的結果：狀態碼、內容與 `Retry-After`
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after: Option<String>,
}

/// 同 `request`，另外回傳 `Retry-After`（API 被限制請求頻率時照對方要求的時間再試）
pub async fn request_meta(url: &str, req: &Request<'_>, max: u64, timeout: Duration) -> Result<Response> {
    let mut body = Vec::new();
    let mut st = Status {
        code: 0,
        retry_after: None,
    };
    let mut sink = Each(|c: &[u8]| {
        body.extend_from_slice(c);
        Ok(())
    });
    let status = match stream(url, req, &Validators::default(), max, timeout, true, None, Some(&mut st), &mut sink).await? {
        Outcome::Done { status, .. } => status,
        Outcome::NotModified => 304,
    };
    Ok(Response {
        status,
        body,
        retry_after: st.retry_after,
    })
}

/// 同 `request`，但指定從哪個本機位址 / 網卡連出去（`None` = 系統預設路由）。
/// 多出口（多網卡、多條對外線路）時，用來偵測每個出口各自的公網 IP。
pub async fn request_from(url: &str, req: &Request<'_>, max: u64, timeout: Duration, from: Option<&LocalBind>) -> Result<(u16, Vec<u8>)> {
    let mut body = Vec::new();
    let mut sink = Each(|c: &[u8]| {
        body.extend_from_slice(c);
        Ok(())
    });
    match stream(url, req, &Validators::default(), max, timeout, true, from, None, &mut sink).await? {
        Outcome::Done { status, .. } => Ok((status, body)),
        Outcome::NotModified => Ok((304, body)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream(
    url: &str,
    r: &Request<'_>,
    prev: &Validators,
    max: u64,
    timeout: Duration,
    any_status: bool,
    from: Option<&LocalBind>,
    mut early: Option<&mut Status>,
    sink: &mut impl Sink,
) -> Result<Outcome> {
    let mut url = url.to_string();
    // 轉到別台主機、或從 HTTPS 轉成 HTTP 之後，不再帶呼叫端給的標頭（裡面可能有業者的金鑰，3.7.2）
    let first = parse_url(&url)?;
    let mut same = true;
    for _ in 0..6 {
        let u = parse_url(&url)?;
        same &= u.host == first.host && u.port == first.port && u.tls == first.tls;
        let mut s = open(&u, timeout, from).await?;
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: kuroshio/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            r.method,
            u.path,
            bracket(&u.host),
            env!("CARGO_PKG_VERSION")
        );
        for (k, v) in r.headers.iter().filter(|_| same) {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = r.body {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        if let Some(e) = &prev.etag {
            req.push_str(&format!("If-None-Match: {e}\r\n"));
        }
        if let Some(m) = &prev.last_modified {
            req.push_str(&format!("If-Modified-Since: {m}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await?;
        if let Some(b) = r.body {
            s.write_all(b).await?;
        }

        // 標頭
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = vec![0u8; 16384];
        let end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            if buf.len() > 65536 {
                bail!("標頭太大");
            }
            let n = tokio::time::timeout(timeout, s.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("讀取逾時"))??;
            if n == 0 {
                bail!("連線在標頭前被關閉");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_string();
        let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        let header = |name: &str| {
            head.lines().skip(1).find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
            })
        };
        if let Some(st) = early.as_deref_mut() {
            st.retry_after = header("retry-after");
        }
        match status {
            301 | 302 | 303 | 307 | 308 if r.method == "GET" => {
                let loc = header("location").ok_or_else(|| anyhow!("轉址沒有 Location"))?;
                url = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc
                } else if loc.starts_with('/') {
                    format!("{}://{}:{}{loc}", if u.tls { "https" } else { "http" }, bracket(&u.host), u.port)
                } else {
                    bail!("不支援的轉址：{loc}");
                };
                continue;
            }
            304 => return Ok(Outcome::NotModified),
            200 => {}
            // `get_status`：不是 200 就不讀內容，把狀態碼與 Retry-After 交回去
            // （`request_meta` 是任何狀態碼都讀內容，Retry-After 上面已經記下來）
            _ if early.is_some() && !any_status => {
                return Ok(Outcome::Done {
                    status,
                    bytes: 0,
                    validators: Validators::default(),
                });
            }
            _ if any_status => {}
            _ => bail!("HTTP {status}"),
        }
        let validators = Validators {
            etag: header("etag"),
            last_modified: header("last-modified"),
        };
        let mut rest = buf[end..].to_vec();
        let mut total: u64 = 0;
        // 交一段給 sink，交完等它（背壓）
        async fn emit(sink: &mut impl Sink, d: &[u8], total: &mut u64, max: u64) -> Result<()> {
            *total += d.len() as u64;
            if *total > max {
                bail!("檔案超過上限 {} MB", max / 1_048_576);
            }
            sink.chunk(d)?;
            sink.ready().await;
            // 每收一段讓出一次（3.7.1，同 `probe::download_sample`）：資料一直到時，tokio 要用完一輪額度（128 次、約 2 MB）
            // 才會讓，單核心機器下載台灣 IP 清單（46 MB）時 DNS 每次停 1.6～2.1 秒
            tokio::task::yield_now().await;
            Ok(())
        }
        if header("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            loop {
                while !rest.windows(2).any(|w| w == b"\r\n") {
                    if rest.len() > 4096 {
                        bail!("chunk 長度錯誤");
                    }
                    let n = read(&mut s, &mut tmp, timeout).await?;
                    if n == 0 {
                        bail!("chunk 不完整");
                    }
                    rest.extend_from_slice(&tmp[..n]);
                }
                let p = rest.windows(2).position(|w| w == b"\r\n").unwrap();
                let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..p]).split(';').next().unwrap_or("").trim(), 16)
                    .context("chunk 長度錯誤")?;
                rest.drain(..p + 2);
                if size == 0 {
                    break;
                }
                let mut left = size;
                loop {
                    let take = left.min(rest.len());
                    if take > 0 {
                        emit(sink, &rest[..take], &mut total, max).await?;
                        rest.drain(..take);
                        left -= take;
                    }
                    if left == 0 {
                        break;
                    }
                    let n = read(&mut s, &mut tmp, timeout).await?;
                    if n == 0 {
                        bail!("chunk 不完整");
                    }
                    rest.extend_from_slice(&tmp[..n]);
                }
                while rest.len() < 2 {
                    let n = read(&mut s, &mut tmp, timeout).await?;
                    if n == 0 {
                        bail!("chunk 不完整");
                    }
                    rest.extend_from_slice(&tmp[..n]);
                }
                rest.drain(..2);
            }
        } else {
            let len = header("content-length").and_then(|v| v.parse::<u64>().ok());
            if let Some(l) = len.filter(|&l| l <= max) {
                sink.expect(l);
            }
            if !rest.is_empty() {
                emit(sink, &rest, &mut total, max).await?;
            }
            loop {
                if len.map(|l| total >= l).unwrap_or(false) {
                    break;
                }
                let n = read(&mut s, &mut tmp, timeout).await?;
                if n == 0 {
                    if let Some(l) = len {
                        if total < l {
                            bail!("下載不完整（{total} / {l}）");
                        }
                    }
                    break;
                }
                emit(sink, &tmp[..n], &mut total, max).await?;
            }
        }
        return Ok(Outcome::Done {
            status,
            bytes: total,
            validators,
        });
    }
    bail!("轉址太多次")
}

/// 現在時間（Unix 毫秒），狀態 JSON 用
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.7.1：單執行緒、資料早就都到了、處理每一段要 2 毫秒：下載期間別的工作（回答 DNS）不能等太久
    #[test]
    fn download_does_not_hog_a_single_thread() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]);
            let body = vec![7u8; 4 << 20];
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
            let _ = s.write_all(&body);
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (longest, total) = rt.block_on(async {
            use std::{cell::Cell, rc::Rc};
            // 收了幾段；別的工作兩次輪到之間最多隔了幾段
            let (chunks, longest) = (Rc::new(Cell::new(0u32)), Rc::new(Cell::new(0u32)));
            let (c2, l2) = (chunks.clone(), longest.clone());
            let other = async move {
                let mut last = 0;
                loop {
                    tokio::task::yield_now().await;
                    l2.set(l2.get().max(c2.get() - last));
                    last = c2.get();
                }
            };
            let url = format!("http://{addr}/big");
            let prev = Validators::default();
            let get = get(&url, &prev, 8 << 20, Duration::from_secs(20), |_| {
                chunks.set(chunks.get() + 1);
                std::thread::sleep(Duration::from_millis(2));
                Ok(())
            });
            let set = tokio::task::LocalSet::new();
            set.spawn_local(other);
            set.run_until(get).await.unwrap();
            (longest.get(), chunks.get())
        });
        srv.join().unwrap();
        assert!(total >= 200, "{total}");
        assert!(longest <= 4, "收 {total} 段的期間，別的工作最久隔了 {longest} 段才輪到");
    }

    #[test]
    fn urls() {
        let u = parse_url("https://raw.githubusercontent.com/a/b/main/list.txt").unwrap();
        assert!(u.tls);
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("raw.githubusercontent.com", 443, "/a/b/main/list.txt")
        );
        let u = parse_url("http://127.0.0.1:8080").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8080, "/"));
        let u = parse_url("http://[::1]:81/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", 81));
        assert!(parse_url("ftp://x").is_err());
        // IPv6 沒寫埠號：位址最後一段不能當成埠號（DDNS 用 https://[位址]/ 查公網 IPv6）
        let u = parse_url("https://[2001:db8::1111]/cdn-cgi/trace").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("2001:db8::1111", 443, "/cdn-cgi/trace")
        );
        let u = parse_url("http://[2001:db8::1]").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.path.as_str()), ("2001:db8::1", 80, "/"));
        assert!(parse_url("http://[2001:db8::1/x").is_err(), "少了 ]");
        assert!(parse_url("http://[2001:db8::1]x/").is_err());
        assert!(parse_url("http://[2001:db8::1]:x/").is_err());
        // Host 標頭：IPv6 加中括號
        assert_eq!(bracket("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(bracket("example.com"), "example.com");
        assert_eq!(bracket("192.0.2.1"), "192.0.2.1");
    }

    /// 記下 `expect` 說的長度與收到的內容
    #[derive(Default)]
    struct Rec {
        expect: Vec<u64>,
        body: Vec<u8>,
    }

    impl Sink for Rec {
        fn expect(&mut self, len: u64) {
            self.expect.push(len);
        }
        fn chunk(&mut self, d: &[u8]) -> Result<()> {
            self.body.extend_from_slice(d);
            Ok(())
        }
    }

    /// 本機假伺服器：回一次 `head`（狀態列與標頭，不含空行）加 `body`
    async fn serve_once(head: String, body: Vec<u8>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut req = vec![0u8; 4096];
            let _ = s.read(&mut req).await;
            let _ = s.write_all(format!("{head}\r\n\r\n").as_bytes()).await;
            let _ = s.write_all(&body).await;
            let _ = s.shutdown().await;
        });
        format!("http://127.0.0.1:{port}/list.txt")
    }

    /// 下載到 `rec`（上限 `max`）
    async fn fetch(url: &str, max: u64, rec: &mut Rec) -> Result<Outcome> {
        let t = Duration::from_secs(5);
        get_into(url, &Validators::default(), max, t, rec).await
    }

    /// 3.6.4：有 `Content-Length`、不超過上限時，交內容之前先跟收的那一端說總長度（整份收進記憶體的照它預留一次）
    #[tokio::test]
    async fn content_length_is_announced_before_the_body() {
        let body = b"192.0.2.0/24\n198.51.100.0/24\n".to_vec();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}", body.len());
        let url = serve_once(head, body.clone()).await;
        let mut rec = Rec::default();
        fetch(&url, 1 << 20, &mut rec).await.unwrap();
        assert_eq!(rec.expect, vec![body.len() as u64]);
        assert_eq!(rec.body, body);
    }

    /// 說的長度超過上限：不說（收的那一端不會預先配置），照舊收到上限就失敗
    #[tokio::test]
    async fn content_length_over_max_is_not_announced() {
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 4000000000";
        let url = serve_once(head.into(), vec![b'x'; 2048]).await;
        let mut rec = Rec::default();
        let r = fetch(&url, 1024, &mut rec).await;
        assert!(r.unwrap_err().to_string().contains("超過上限"));
        assert!(rec.expect.is_empty(), "不能說：{:?}", rec.expect);
    }

    /// 分段傳送（沒有 `Content-Length`）：不說長度，內容照舊
    #[tokio::test]
    async fn chunked_does_not_announce() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked";
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
        let url = serve_once(head.into(), body).await;
        let mut rec = Rec::default();
        fetch(&url, 1 << 20, &mut rec).await.unwrap();
        assert!(rec.expect.is_empty());
        assert_eq!(rec.body, b"hello world");
    }
}
