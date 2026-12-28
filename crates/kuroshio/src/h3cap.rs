//! DoQ、DoH3 伺服器：一條連線「收到、還沒處理完」的資料有上限（3.7.0）。
//!
//! QUIC 的流量控制只管程式還沒讀的部分；`h3` 會把一個訊框整個讀進記憶體才往下走，一讀出來對方就能再送。
//! 所以在 `h3_quinn` 外面再包一層，邊讀邊算：
//!
//! - 每條請求串流最多 [`STREAM_MAX`]（標頭加上最大 64 KB 的 DNS 查詢綽綽有餘）
//! - 同一條連線上還沒處理完的請求合計最多 [`CONN_MAX`]
//! - 單向串流（控制、QPACK）每條最多 [`UNI_MAX`]；用完時連線會關閉，用戶端自動重連
//!
//! 超過的當成讀取失敗，只影響那一條。只用 32 位元的原子操作（MT7621 沒有 64 位元的）。

use bytes::{Buf, Bytes};
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

/// 一條請求串流最多收多少
pub const STREAM_MAX: u32 = 128 * 1024;
/// 同一條連線上還沒處理完的請求合計最多多少
pub const CONN_MAX: u32 = 1024 * 1024;
/// 一條單向串流從頭到尾最多收多少（正常的只有幾十到幾百 bytes）
pub const UNI_MAX: u32 = 256 * 1024;

/// 一條串流用掉的額度；丟掉時還給連線
pub struct Meter {
    used: u32,
    max: u32,
    conn: Option<Arc<AtomicU32>>,
}

impl Meter {
    /// 請求串流：同時算進連線的合計
    pub fn request(conn: &Arc<AtomicU32>) -> Meter {
        Meter {
            used: 0,
            max: STREAM_MAX,
            conn: Some(conn.clone()),
        }
    }

    fn uni() -> Meter {
        Meter {
            used: 0,
            max: UNI_MAX,
            conn: None,
        }
    }

    /// 又收到 `n` bytes；超過上限回 false
    pub fn take(&mut self, n: usize) -> bool {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        if n > self.max - self.used {
            return false;
        }
        if let Some(c) = &self.conn {
            if c.fetch_add(n, Ordering::Relaxed).saturating_add(n) > CONN_MAX {
                c.fetch_sub(n, Ordering::Relaxed);
                return false;
            }
        }
        self.used += n;
        true
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        if let Some(c) = &self.conn {
            c.fetch_sub(self.used, Ordering::Relaxed);
        }
    }
}

/// `h3_quinn::Connection` 加上額度
pub struct Conn {
    inner: h3_quinn::Connection,
    used: Arc<AtomicU32>,
}

impl Conn {
    pub fn new(c: quinn::Connection) -> Conn {
        Conn {
            inner: h3_quinn::Connection::new(c),
            used: Default::default(),
        }
    }
}

/// 收的那一半（單獨的單向串流、或雙向串流）加上額度
pub struct Capped<S> {
    inner: S,
    meter: Meter,
}

impl<B: Buf> quic::OpenStreams<B> for Conn {
    type BidiStream = Capped<h3_quinn::BidiStream<B>>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let inner = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx))?;
        let meter = Meter::request(&self.used);
        Poll::Ready(Ok(Capped { inner, meter }))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.inner, code, reason)
    }
}

/// 開新串流用的把手（伺服器端只有 h3 自己的控制串流會用）
pub struct Opener {
    inner: h3_quinn::OpenStreams,
    used: Arc<AtomicU32>,
}

impl<B: Buf> quic::OpenStreams<B> for Opener {
    type BidiStream = Capped<h3_quinn::BidiStream<B>>;
    type SendStream = h3_quinn::SendStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let inner = ready!(quic::OpenStreams::<B>::poll_open_bidi(&mut self.inner, cx))?;
        let meter = Meter::request(&self.used);
        Poll::Ready(Ok(Capped { inner, meter }))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        quic::OpenStreams::<B>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.inner, code, reason)
    }
}

impl<B: Buf> quic::Connection<B> for Conn {
    type RecvStream = Capped<h3_quinn::RecvStream>;
    type OpenStreams = Opener;

    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let inner = ready!(quic::Connection::<B>::poll_accept_recv(&mut self.inner, cx))?;
        Poll::Ready(Ok(Capped {
            inner,
            meter: Meter::uni(),
        }))
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let inner = ready!(quic::Connection::<B>::poll_accept_bidi(&mut self.inner, cx))?;
        let meter = Meter::request(&self.used);
        Poll::Ready(Ok(Capped { inner, meter }))
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener {
            inner: quic::Connection::<B>::opener(&self.inner),
            used: self.used.clone(),
        }
    }
}

impl<S: quic::RecvStream<Buf = Bytes>> quic::RecvStream for Capped<S> {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let got = ready!(self.inner.poll_data(cx))?;
        if got.as_ref().is_some_and(|b| !self.meter.take(b.len())) {
            let code = h3::error::Code::H3_EXCESSIVE_LOAD.value();
            self.inner.stop_sending(code);
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code: code }));
        }
        Poll::Ready(Ok(got))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code)
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<B: Buf, S: quic::SendStream<B>> quic::SendStream<B> for Capped<S> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_ready(cx)
    }

    fn send_data<T: Into<quic::WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.inner.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.inner.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

impl<B: Buf> quic::BidiStream<B> for Capped<h3_quinn::BidiStream<B>> {
    type SendStream = h3_quinn::SendStream<B>;
    type RecvStream = Capped<h3_quinn::RecvStream>;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let (send, inner) = self.inner.split();
        (send, Capped { inner, meter: self.meter })
    }
}

/// DoQ：讀完一條串流（最多 `max`），邊讀邊算進連線的合計；超過、對方中斷回 None
pub async fn read_all(recv: &mut quinn::RecvStream, max: usize, conn: &Arc<AtomicU32>) -> Option<(Vec<u8>, Meter)> {
    let mut meter = Meter::request(conn);
    let mut out = Vec::new();
    while let Some(c) = recv.read_chunk(max + 1, true).await.ok()? {
        if out.len() + c.bytes.len() > max || !meter.take(c.bytes.len()) {
            return None;
        }
        out.extend_from_slice(&c.bytes);
    }
    Some((out, meter))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_and_connection_budgets() {
        let conn = Arc::new(AtomicU32::new(0));
        let mut a = Meter::request(&conn);
        assert!(a.take(STREAM_MAX as usize));
        assert!(!a.take(1), "一條串流的上限");
        let mut rest: Vec<Meter> = (1..CONN_MAX / STREAM_MAX).map(|_| Meter::request(&conn)).collect();
        assert!(rest.iter_mut().all(|m| m.take(STREAM_MAX as usize)));
        let mut late = Meter::request(&conn);
        assert!(!late.take(1), "整條連線的合計");
        drop(a);
        assert!(late.take(100), "處理完的還回來");
        drop((rest, late));
        assert_eq!(conn.load(Ordering::Relaxed), 0);
        assert!(!Meter::uni().take(usize::MAX));
    }
}
