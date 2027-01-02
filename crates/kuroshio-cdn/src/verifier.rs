//! 驗證某網域換到台灣節點後是否真的能運作（對齊 2.x `lib/cdn/verifier.js`）：
//! 方案不同、POP 沒開該服務時會失敗（Cloudflare 1xxx、HTTP 421、CloudFront Distribution 錯誤…）。

use crate::cdn::Cdn;
use crate::db::Base;
use crate::pools::Pools;
use crate::providers::{self, detect_from_headers, hv, is_tw_pop};
use crate::util::{self, intern, now_ms, Num, HOUR_MS};
use kuroshio_net::probe::{HttpsOpts, ProbeResult};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// `10\d\d` 從 `i` 開始
fn code10(b: &[u8], i: usize) -> Option<&[u8]> {
    let c = b.get(i..i + 4)?;
    (c[0] == b'1' && c[1] == b'0' && c[2].is_ascii_digit() && c[3].is_ascii_digit()).then_some(c)
}

/// `error code:?\s*` 之後的位置
fn after_error_code(b: &[u8], i: usize) -> Option<usize> {
    if !b[i..].starts_with(b"error code") {
        return None;
    }
    let mut j = i + 10;
    if b.get(j) == Some(&b':') {
        j += 1;
    }
    while j < b.len() && (b[j] as char).is_ascii_whitespace() {
        j += 1;
    }
    Some(j)
}

/// Cloudflare 1xxx 錯誤頁：1001 DNS 錯誤、1003 直接 IP、1014 跨帳號 CNAME、1016 來源 DNS、1034 Edge IP 限制…
/// 回傳（是錯誤頁，錯誤代碼）
fn cf_error(body: &str) -> (bool, Option<String>) {
    let low = lower(body);
    let b = low.as_bytes();
    let mut hit = low.contains("cf-error-code") || low.contains("edge ip restricted");
    let mut code = None;
    for i in 0..b.len() {
        if b[i] != b'e' {
            continue;
        }
        // (?:error code:?\s*|Error )(10\d\d)：同一個位置先試第一種寫法
        if let Some(j) = after_error_code(b, i) {
            if let Some(c) = code10(b, j) {
                code.get_or_insert_with(|| String::from_utf8_lossy(c).into_owned());
                hit = true;
                break;
            }
        }
        if b[i..].starts_with(b"error ") {
            if let Some(c) = code10(b, i + 6) {
                code.get_or_insert_with(|| String::from_utf8_lossy(c).into_owned());
                hit = true;
                break;
            }
        }
    }
    (hit, code)
}

/// 回應看起來是「這個節點不服務這個網站」或壞掉了：回傳原因
pub fn looks_broken(provider: &str, status: u16, headers: &providers::Headers, body: &str) -> Option<String> {
    if status == 421 {
        return Some("HTTP 421 Misdirected（該節點不服務此網域）".into());
    }
    if provider == "cloudflare" {
        if (520..=530).contains(&status) {
            return Some(format!("Cloudflare {status}"));
        }
        let (hit, code) = cf_error(body);
        if hit {
            return Some(format!("Cloudflare 錯誤 {}", code.as_deref().unwrap_or("1xxx")));
        }
    }
    if provider == "cloudfront" && lower(hv(headers, "x-cache")).contains("error from cloudfront") && status >= 400 {
        let b = lower(body);
        if b.contains("could not be satisfied") || b.contains("bad request") || b.contains("configured to allow") {
            return Some(format!("CloudFront {status}（此 POP 不服務該 Distribution）"));
        }
        return Some(format!("CloudFront {status}"));
    }
    if status >= 500 {
        return Some(format!("HTTP {status}"));
    }
    None
}

/// Cloudflare 節點自己回的拒絕頁（3.7.1）：4xx，內容是節點內建的那一頁（最後一行 `<center>cloudflare</center>`）。
/// 網站自己回的 403 是網站的頁面（例如 `nginx`），狀態碼一樣、意思完全不同：前者連網站都沒到，每一個網址都打不開。
/// 429 是暫時限速，不算
pub fn edge_refused(r: &ProbeResult) -> bool {
    (400..500).contains(&r.status) && r.status != 429 && lower(&r.body).contains("<center>cloudflare</center>")
}

/// 換過去的節點自己拒絕、原本的節點沒有：這個節點不服務這個網站。原本的也是同一種頁面就是網站的設定，不算。
/// 以前只比狀態碼，首頁本來就回 403 的網站（圖片伺服器）會把這種節點當成「跟原本一樣」
pub fn edge_refused_only(base: Option<&ProbeResult>, r: &ProbeResult) -> bool {
    edge_refused(r) && !base.is_some_and(|b| b.ok && edge_refused(b))
}

/// 驗證結果的版本（`algo`）：2 = 保留最後一段的 CDN 會試多個網段；3 = 分得出節點自己的拒絕頁（3.7.1）
pub const VERIFY_ALGO: u32 = 3;

/// 舊版記的「通過」是不是要重新驗證一次（3.7.1）：Cloudflare、狀態碼 4xx，當時分不出是網站還是節點拒絕的。
/// 先比整數：重新驗證過的不會走到浮點數比較
pub(crate) fn stale_refused(v: &crate::db::Verdict, provider: Option<&str>) -> bool {
    v.algo.unwrap_or(0) < VERIFY_ALGO && matches!(v.status, Num::V(s) if (400.0..500.0).contains(&s)) && provider == Some("cloudflare")
}

pub fn looks_broken_r(provider: &str, r: &ProbeResult) -> Option<String> {
    looks_broken(provider, r.status, &r.headers, &r.body)
}

/// 「這個 IP 不服務這個網站」類的錯誤（記到相容性紀錄、換下一個再試）
fn zone_kind(broken: &str) -> bool {
    broken.contains("錯誤 1") || broken.contains("421") || broken.contains("Distribution")
}

/// 社群好友提示的 IP 與驗證結果（None = 沒輪到試）
struct Hinted {
    ip: IpAddr,
    from: String,
    result: Option<bool>,
    /// 失敗的原因是連線（不是憑證不符、回應不對）：本機忙、本機的網路有問題時不算好友的（3.5.1 L6）
    conn_fail: Option<String>,
}

/// 本機這邊的連線錯誤（3.5.1 L6）：通訊端用完、本機位址不能用、本機的網路不通。好友給的節點連不上是這種原因時不算好友的
pub(crate) fn local_conn_error(err: &str) -> bool {
    const LOCAL: [&str; 9] = [
        "EADDRNOTAVAIL",
        "ENETUNREACH",
        "ENOBUFS",
        "EMFILE",
        "ENFILE",
        "Too many open files",
        "No buffer space",
        "os error 10055", // Windows：WSAENOBUFS
        "os error 10024", // Windows：WSAEMFILE
    ];
    LOCAL.iter().any(|k| err.contains(k))
}

/// 好友提示最多試幾個（每個都要連一次）
const MAX_HINTS: usize = 4;

/// 一次驗證裡連不上（或憑證不符）幾個不同的台灣節點、一個都沒通過，就算是這個網站的問題（3.5.1 K2）：
/// 記在網站上（`fail`，失敗次數照加、逐次拉長），不暫停那些節點
pub const SITE_FAIL_NODES: usize = 3;

/// 這一次驗證裡連不上的節點（3.5.1 K2）：驗證結束後才決定要不要記到節點上
#[derive(Default)]
struct ConnOut {
    /// （節點，錯誤）
    list: Vec<(IpAddr, String)>,
    /// 判定是網站的問題：不記到節點上
    site_level: bool,
    /// 原本的 IP 連得上（連不上的時候多半是本機的網路，不記）
    base_ok: bool,
    /// 回「不服務這個網站」（HTTP 421、Cloudflare 錯誤 1xxx）的節點（3.5.1 M4；保留最後一段的 CDN 不算，那是網段的憑證組）
    zone: Vec<(IpAddr, String)>,
    /// 候選都回「不服務這個網站」、而且有 3 個以上：網站的問題，不記到節點上
    zone_site_level: bool,
}

/// 驗證結果暫時無法判定（`unknown`）的重試間隔：10 分鐘起，連續幾次就加倍（3.5.1 M4、L4），最多 [`UNSURE_MAX_SHIFT`] 次
pub const UNSURE_RETRY_MS: u64 = 10 * 60_000;
pub const UNSURE_MAX_SHIFT: u32 = 4;
/// 驗證結果 `extra` 裡連續「暫時無法判定」的次數
pub const UNSURE: &str = "unsure";

/// 原始節點 HTTPS 失敗的樣子（只用 HTTP 驗證時，候選節點要跟它一致）
struct HttpsFail {
    tls_error: bool,
    error: Option<String>,
}

struct ZoneFail {
    reason: String,
    pop: Option<String>,
    status: Option<u16>,
    ip: IpAddr,
}

/// 成功時寫入的資料
struct Done {
    /// None = 不更新（TLS 失敗時沒有 POP）
    pop: Option<String>,
    ms: Option<f64>,
    /// 連線延遲（3.8.1）：只在換過去時有
    conn_ms: Num,
    status: Option<u16>,
    ip: IpAddr,
    ips: Option<Vec<IpAddr>>,
    tried: Option<u32>,
    http: Option<bool>,
    reason: Option<String>,
    retry_at: Option<u64>,
    /// 握手比原本慢的判斷（3.5.0 F9）：確認比原本慢（`Fallback`）記成 `fail` 但不增加 `fails`
    slow: SlowMark,
    /// 上一次是「比原本慢」，這一次回到台灣節點（3.5.0 F9 的 `slowerReturned`）
    returned: bool,
}

/// 驗證時內容最多讀多少：判斷只看狀態碼與標頭（內容只用來找 Cloudflare 的 `colo=`，那在 /cdn-cgi/trace，
/// 不在首頁），跟純 HTTP 探測一樣讀 4 KB 就關（3.4.2 以前讀 16 KB）
/// 這家業者在這個網域的哪一格（多來源，3.5.0 B3）
enum Slot<'a> {
    Main,
    Alt(&'a crate::db::Alt),
    None,
}

/// 驗證用的「原本的 IP」（基準連線、`base.ip`、保留最後一段的候選）：要是這個位址家族、而且在這一家的官方範圍裡
/// （[`Pools::fits_orig`]）。不是的話改用這一格最近一次答案裡第一個符合的；都不符合就沒有（不量基準）。
///
/// 3.5.1 測試版第二版 Windows C3：每小時的複驗、輪流抽驗、手動驗證拿 `orig_ip()`（基準 IP 或這次答案的第一個 A）當原本的 IP。
/// 答案裡第一個 A 不一定是這一家的（CNAME 判斷出業者、或答案混著別家／非 CDN 的位址），拿它量的基準寫進 `base`，
/// 之後複驗又優先用 `base.ip`，一直用錯的那一個，要到下次啟動的整理才清掉
fn fit_orig(pools: &Pools, provider: &str, family: u8, orig: Option<IpAddr>, seen: &[IpAddr]) -> Option<IpAddr> {
    let fits = |ip: &IpAddr| ip.is_ipv6() == (family == 6) && pools.fits_orig(provider, *ip);
    orig.filter(fits).or_else(|| seen.iter().copied().find(fits))
}

fn slot_of<'a>(e: &'a crate::db::Domain, provider: &str, multi_cdn: bool) -> Slot<'a> {
    match e.provider() {
        _ if !multi_cdn => Slot::Main,
        None => Slot::Main,
        Some(p) if p == provider => Slot::Main,
        Some(_) => match e.src.as_ref().and_then(|s| s.alt.as_deref()) {
            Some(a) if a.provider.val().map(|p| &**p) == Some(provider) => Slot::Alt(a),
            _ => Slot::None,
        },
    }
}

const VERIFY_MAX_BODY: usize = 4096;

/// 驗證結果 `extra` 裡「比原本慢」的欄位（3.5.0 E7；`score`、`origScore` 同 B4 的 `Cross`，3.5.0 F9 起是握手時間）
pub const SLOWER: &str = "slower";
/// 跟 [`SLOWER`] 一起寫的：慢的是網頁回應，不是握手（3.8.1）
pub const WEB_SLOW: &str = "webSlow";
/// 第一次握手比原本慢、還沒確認（3.5.0 F9）：`{ "at": 毫秒, "score": 台灣, "origScore": 原本 }`
pub const SLOW1: &str = "slow1";

/// 握手比原本慢的判斷結果（3.5.0 F9）
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SlowMark {
    /// 沒有判、或不慢：清掉 `slow1`／`slower`
    Clear,
    /// 第一次慢：照常換台灣節點，記 `slow1`
    First { tw: f64, og: f64 },
    /// 第一次慢到現在還不到 10 分鐘（手動驗證、別的原因提早重驗）：不算確認，`slow1` 不動
    Keep,
    /// 確認比原本慢：暫時用原本的答案。`gap_min` = 跟第一次相隔幾分鐘；None = 退回之後重驗還是慢
    Fallback { tw: f64, og: f64, gap_min: Option<u64> },
    /// 連得比較近、但網頁比原本慢（3.8.1，[`crate::webcheck`]）：暫時用原本的答案
    Web,
}

/// 固定節點池的網頁檢查結果（3.8.1）：最後一個比較慢的節點
struct WebVeto {
    ip: IpAddr,
    pop: Option<String>,
    status: Option<u16>,
    text: String,
}

/// [`Cdn::slower_check`] 的結果
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SlowCheck {
    pub mark: SlowMark,
    /// 上一次是「比原本慢」，這一次不慢：回到台灣節點
    pub returned: bool,
    /// 手動驗證回應的 `speed`（沒有判的時候 None）
    pub speed: Option<serde_json::Value>,
}

impl SlowCheck {
    fn skipped() -> SlowCheck {
        SlowCheck {
            mark: SlowMark::Clear,
            returned: false,
            speed: None,
        }
    }
}

/// 上一次驗證留下的狀態（3.5.0 F9）
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct PrevSlow {
    /// 上一次是「比原本慢」（退回中，或退回已經到期）
    pub was_slower: bool,
    /// 第一次慢的時間
    pub slow1_at: Option<u64>,
}

impl PrevSlow {
    pub(crate) fn of(v: Option<&crate::db::Verdict>) -> PrevSlow {
        PrevSlow {
            // 網頁比較慢的有自己的確認次數（`webcheck`），不算握手的
            was_slower: v
                .is_some_and(|v| v.extra.get(SLOWER).and_then(serde_json::Value::as_bool) == Some(true) && v.extra.get(WEB_SLOW).is_none()),
            slow1_at: v.and_then(slow1_at),
        }
    }
}

/// `slow1` 的時間（沒有、或格式不對回 None）
pub(crate) fn slow1_at(v: &crate::db::Verdict) -> Option<u64> {
    v.extra.get(SLOW1).and_then(|x| x.get("at")).and_then(serde_json::Value::as_u64)
}

/// 驗證結果 `extra` 裡「原本的答案已經在台灣機房」的 POP（3.5.1）：有這個欄位的 `fail` 不是驗證失敗，是「不用換」
pub const ORIG_TW: &str = "origTw";

/// 驗證結果 `extra` 裡「最近節點型換到同一個 POP 不算改善」的 POP（3.5.1 L11）：有這個欄位的 `fail` 是「不用換」
pub const SAME_POP: &str = "samePop";

/// 「最近節點型換到同一個 POP」的 POP（沒有回 None）
pub fn same_pop_of(v: &crate::db::Verdict) -> Option<&str> {
    v.extra.get(SAME_POP).and_then(serde_json::Value::as_str)
}

/// 「原本的答案已經在台灣機房」的 POP（沒有回 None）
pub fn orig_tw_pop(v: &crate::db::Verdict) -> Option<&str> {
    v.extra.get(ORIG_TW).and_then(serde_json::Value::as_str)
}

fn clear_orig_tw(extra: &mut util::Extra) {
    clear_key(extra, ORIG_TW);
}

fn clear_key(extra: &mut util::Extra, key: &str) {
    if let Some(m) = extra.0.as_mut() {
        m.remove(key);
        if m.is_empty() {
            extra.0 = None;
        }
    }
}

/// 依判斷結果寫入或拿掉 `slower`／`slow1`（只有這兩種狀態存分數；沒有的時候不配置）
fn apply_slow(extra: &mut util::Extra, mark: SlowMark, now: u64) {
    if let Some(m) = extra.0.as_mut() {
        if !matches!(mark, SlowMark::Keep) {
            m.remove(SLOW1);
        }
        if m.remove(SLOWER).is_some() {
            m.remove("score");
            m.remove("origScore");
            m.remove(WEB_SLOW);
        }
    }
    match mark {
        SlowMark::Clear | SlowMark::Keep => {}
        SlowMark::Web => {
            let m = extra.0.get_or_insert_with(Default::default);
            m.insert(SLOWER.into(), serde_json::Value::Bool(true));
            m.insert(WEB_SLOW.into(), serde_json::Value::Bool(true));
        }
        SlowMark::First { tw, og } => {
            let m = extra.0.get_or_insert_with(Default::default);
            m.insert(SLOW1.into(), serde_json::json!({ "at": now, "score": tw, "origScore": og }));
        }
        SlowMark::Fallback { tw, og, .. } => {
            let m = extra.0.get_or_insert_with(Default::default);
            m.insert(SLOWER.into(), serde_json::Value::Bool(true));
            m.insert("score".into(), serde_json::json!(tw));
            m.insert("origScore".into(), serde_json::json!(og));
        }
    }
    if extra.0.as_ref().is_some_and(|m| m.is_empty()) {
        extra.0 = None;
    }
}

/// 一次驗證的連線延遲（TCP 交握）。整頁時間含第一次的握手與主機處理，不能拿來說「連到哪裡多遠」（3.8.1）
fn conn_ms(r: &ProbeResult) -> Num {
    let m = r.timing.connect_ms;
    if r.ok && m.is_finite() && m > 0.0 {
        Num::V(util::round(m, 1))
    } else {
        Num::Absent
    }
}

impl Cdn {
    fn until(&self, ok: bool, fails: u32) -> u64 {
        let now = now_ms();
        let c = &self.cfg;
        if ok {
            return now + (c.verify_ok_hours * HOUR_MS as f64) as u64;
        }
        let base = c.verify_fail_hours * HOUR_MS as f64;
        let backoff = base * 2f64.powi(fails.saturating_sub(1).min(30) as i32);
        now + backoff.min(c.verify_fail_max_days * 24.0 * HOUR_MS as f64) as u64
    }

    async fn probe_site(&self, ip: IpAddr, name: &str, http_mode: bool) -> ProbeResult {
        let t = Duration::from_millis(self.cfg.verify_timeout_ms);
        if http_mode {
            self.net.http_probe(ip, name, "/", t).await
        } else {
            self.net
                .https_probe(
                    ip,
                    name,
                    "/",
                    HttpsOpts {
                        timeout: t,
                        max_body: VERIFY_MAX_BODY,
                        ..Default::default()
                    },
                )
                .await
        }
    }

    /// 驗證（同 2.x `Verifier.verify`）：回傳 ok / fail / unknown，沒有候選 IP 回 None。
    /// 系統時間還沒對時（憑證驗不過）：不驗證、不記任何結果，回 `deferred`
    pub async fn verify(self: &Arc<Self>, name: &str, provider: &str, family: u8, orig: Option<IpAddr>) -> Option<&'static str> {
        if !kuroshio_net::clock::synced() {
            return Some("deferred");
        }
        self.verify_with_speed(name, provider, family, orig).await.0
    }

    /// 同 [`Cdn::verify`]，另外回這一次握手比原本慢的判斷（3.5.0 F9，手動驗證回應的 `speed`；沒有判的時候 None）
    pub(crate) async fn verify_with_speed(
        self: &Arc<Self>,
        name: &str,
        provider: &str,
        family: u8,
        orig: Option<IpAddr>,
    ) -> (Option<&'static str>, Option<serde_json::Value>) {
        if !kuroshio_net::clock::synced() {
            return (Some("deferred"), None);
        }
        let mut hinted: Vec<Hinted> = Vec::new();
        let mut speed = None;
        let mut conn = ConnOut::default();
        let r = self
            .verify_inner(name, provider, family, orig, &mut hinted, &mut speed, &mut conn)
            .await;
        // 連不上的節點（3.5.1 K2）：網站的問題不記；其餘記下來，同一個節點 1 小時內第 2 個網站也連不上才暫停
        if conn.base_ok && !conn.site_level && !conn.list.is_empty() {
            self.with_state(|st| {
                for (ip, err) in &conn.list {
                    st.pools.note_conn_fail(provider, *ip, name, &format!("驗證 {name} 時 {err}"));
                }
            });
        }
        // 回「不服務這個網站」的節點（3.5.1 M4）：同一個節點 1 小時內對第 2 個不同的網站也這樣才暫停（同 K2，反覆的逐次加倍）。
        // 一台 Windows 上 CloudFront 102 筆失敗都是同一個 IP 回 421、Cloudflare 66 筆是同一批節點回錯誤 1xxx，以前全部記在網站上
        if !conn.zone_site_level && !conn.zone.is_empty() {
            self.with_state(|st| {
                for (ip, why) in &conn.zone {
                    st.pools.note_conn_fail(provider, *ip, name, &format!("驗證 {name} 時 {why}"));
                }
            });
        }
        // 社群提示的命中率：好友給的 IP 在我這邊驗證成功 / 失敗（沒輪到試的不算）。
        // 3.5.1（L6）：連不上的失敗，本機忙（驗證減量中、記憶體不能長大）、原本的 IP 也連不上（本機的網路）、
        // 本機的通訊端錯誤時不算好友的（壓測時本機驗證失敗會拉低好友的品質分數）；憑證不符、回應不對照算
        if !hinted.is_empty() {
            if let Some(h) = self.hints() {
                let strained = self.locally_strained() || !conn.base_ok;
                for x in &hinted {
                    if let Some(ok) = x.result {
                        if !ok && x.conn_fail.as_deref().is_some_and(|e| strained || local_conn_error(e)) {
                            continue;
                        }
                        h.hint_result(&x.from, crate::cdn::HintKind::Site, ok);
                    }
                }
            }
        }
        (r, speed)
    }

    /// 只用 HTTP 驗證的網站（原始節點的 HTTPS 連不上）：候選節點的 HTTPS 也要「跟原始節點一樣」或「可以用」。
    /// 原始節點只是一時連不上 HTTPS 的時候，沒有這項檢查就會把「憑證沒驗證過」的節點回給用 HTTPS 的用戶端
    async fn https_consistent(&self, ip: IpAddr, name: &str, base: &HttpsFail) -> bool {
        let r = self.probe_site(ip, name, false).await;
        if r.ok {
            return true; // 憑證有效：比原始節點還好
        }
        r.tls_error == base.tls_error && (r.tls_error || r.error == base.error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_inner(
        self: &Arc<Self>,
        name: &str,
        provider: &str,
        family: u8,
        orig: Option<IpAddr>,
        hinted_out: &mut Vec<Hinted>,
        speed_out: &mut Option<serde_json::Value>,
        conn_out: &mut ConnOut,
    ) -> Option<&'static str> {
        let prov = providers::get(provider);
        let label = providers::label(provider);
        // （上一次的失敗次數，上一次的握手比原本慢的狀態（3.5.0 F9），手動設成「一定換」，原本的 IP）
        let (prev_fails, prev_slow, prev_used, always, orig) = {
            let st = self.state();
            let of = |v: Option<&crate::db::Verdict>| {
                // 現在換過去的節點（網頁檢查：已經在用的要連續兩次慢才換回）
                let used: Vec<IpAddr> = v
                    .filter(|v| v.is("ok"))
                    .map(|v| v.ips.iter().flatten().copied().chain(v.ip).collect())
                    .unwrap_or_default();
                (v.and_then(|v| v.fails).unwrap_or(0), PrevSlow::of(v), used)
            };
            // 多來源（3.5.0 B3）：這一家已經沒有格子（被別家擠掉、過期）→ 不驗證，結果沒有地方放
            let ((f, w, used), always, seen) = match st.db.get(name).map(|e| (e, slot_of(e, provider, st.db.multi_cdn))) {
                Some((e, Slot::Main)) => (
                    of(e.verdict(family)),
                    e.policy() == crate::db::Policy::Always,
                    if family == 6 { &e.ips6[..] } else { &e.ips4[..] },
                ),
                Some((e, Slot::Alt(a))) => (
                    of(if family == 6 { a.v6.as_deref() } else { a.v4.as_deref() }),
                    e.policy() == crate::db::Policy::Always,
                    if family == 6 { &a.ips6[..] } else { &a.ips4[..] },
                ),
                Some((_, Slot::None)) => return None,
                None => ((0, PrevSlow::default(), Vec::new()), false, &[][..]),
            };
            (f, w, used, always, fit_orig(&st.pools, provider, family, orig, seen))
        };
        let t = Duration::from_millis(self.cfg.verify_timeout_ms);

        // 1. 基準：用原始 IP 連一次，記錄原本被分配到哪個 POP（給分析用）
        // 有些網站只開 HTTP（OCSP / CRL、軟體更新鏡像…），原始節點的 HTTPS 就失敗時改用 HTTP 驗證
        let mut base: Option<ProbeResult> = None;
        // 原本的答案被分配到的 POP（3.5.1：已經是台灣機房就不換）
        let mut base_pop = String::new();
        let mut http_mode = false;
        let mut base_https: Option<HttpsFail> = None;
        // 3.5.1 M2：原本的 IP 要是這個家族的（舊資料的 v4 基準 IP 可能被 v6 驗證蓋成 IPv6，拿它量到的 POP 會判錯 v4）；
        // 也要是這一家的（上面的 `fit_orig`）
        if let Some(o) = orig {
            let mut b = self.probe_site(o, name, false).await;
            if !b.ok && b.error.as_deref() != Some("TIMEOUT") {
                let b2 = self.net.http_probe(o, name, "/", t).await;
                if b2.ok {
                    base_https = Some(HttpsFail {
                        tls_error: b.tls_error,
                        error: b.error.clone(),
                    });
                    b = b2;
                    http_mode = true;
                }
            }
            let det_pop = if b.ok {
                detect_from_headers(&b.headers, &b.body).pop
            } else {
                String::new()
            };
            let pop = match prov.filter(|p| b.ok && p.has_pop()) {
                Some(p) => {
                    let x = p.pop(&b.headers, &b.body);
                    if x.is_empty() {
                        det_pop
                    } else {
                        x
                    }
                }
                None => det_pop,
            };
            // 基準只記 v4（3.5.1 M2）：v6 驗證以前也寫同一格，把 v4 的基準 IP 蓋成 IPv6
            self.with_state(|st| {
                st.db.with_slot(name, provider, |db| {
                    if family != 4 {
                        return;
                    }
                    db.set_base(
                        name,
                        Base {
                            ip: Some(o),
                            ok: Some(b.ok),
                            status: if b.status > 0 { Num::V(b.status as f64) } else { Num::Null },
                            pop: Some(intern(&pop)),
                            ms: if b.ok { Num::V(util::round(b.ms, 1)) } else { Num::Null },
                            conn_ms: conn_ms(&b),
                            error: b.error.clone(),
                            ..Default::default()
                        },
                    )
                })
            });
            base_pop = pop;
            base = Some(b);
        }
        // 3.5.1 L4：連原本的 IP 都是本機通訊端出錯（Windows 10048／10055 這類）：這一輪什麼都判斷不了，短時間後重試
        if let Some(err) = base
            .as_ref()
            .and_then(|b| b.error.as_deref())
            .filter(|e| kuroshio_net::probe::is_local_error(e))
        {
            return Some(self.unsure(name, provider, family, &format!("本機通訊端錯誤 {err}（不是網站或節點的問題）")));
        }
        let base_ok = base.as_ref().filter(|b| b.ok);
        conn_out.base_ok = base_ok.is_some();
        // 3.5.1（Azure「台北換台北」）：原本的答案這條線連過去已經落在台灣機房 → 當成已是台灣、不換。
        // 換成節點池裡另一個台灣節點不會更近，實測握手反而常常比較慢（同一個城市換另一個節點）；
        // 也不必再對候選節點一個一個連。範圍同 F9：IPv4、非最近節點型、不是「一定換」、`cdn.slowerFallback` 開著；
        // 原本的回應要正常（狀態碼 500 以下、不像壞掉的頁面）
        if let (Some(b), Some(o)) = (base_ok, orig) {
            if family == 4
                && self.cfg.slower_fallback
                && !always
                && !Cdn::is_nearest(provider)
                && is_tw_pop(&base_pop)
                && b.status < 500
                && looks_broken_r(provider, b).is_none()
            {
                return Some(self.done_orig_tw(name, provider, family, prev_fails, o, &base_pop, b, false));
            }
        }

        // 2. 依序用台灣池內 IP 測試
        // 保留最後一段的 CDN（Fastly）：候選 = 最佳幾個 POP 的網段 + 原始 IP 最後一段
        let octet = family == 4 && self.state().pools.octet_mode(provider);
        let mut candidates: Vec<IpAddr> = {
            let st = self.state();
            if octet {
                // 這一家那一格看到的 IP（多來源時不能拿別家的 IP 來猜最後一段）
                let (mut observed, base_ip): (Vec<IpAddr>, Option<IpAddr>) =
                    match st.db.get(name).map(|e| (e, slot_of(e, provider, st.db.multi_cdn))) {
                        Some((e, Slot::Main)) => (e.ips4.to_vec(), e.base_ip4()),
                        Some((_, Slot::Alt(a))) => (a.ips4.to_vec(), a.base.as_ref().and_then(|b| b.ip).filter(IpAddr::is_ipv4)),
                        _ => (Vec::new(), None),
                    };
                if let Some(b) = base_ip {
                    observed.push(b);
                }
                st.pools.verify_candidates(provider, orig, &observed)
            } else {
                let mut v = st.pools.serve_ips(provider, family);
                v.truncate(self.cfg.verify_candidates);
                v
            }
        };
        // 自己的節點池沒有候選：好友的提示驗證通過也不能拿來用（見下面的 usable），不用試
        if candidates.is_empty() {
            return None;
        }
        // 社群好友驗證過這個網站可用的 IP：排在最前面先試
        if let Some(h) = self.hints() {
            let mut seen: HashSet<IpAddr> = HashSet::new();
            let st = self.state();
            for x in h.domain_hint(name, provider, family) {
                if !seen.insert(x.ip) {
                    continue;
                }
                // 只收「這家 CDN 官方範圍內、位址家族相符」的：好友給的只是候選，範圍外的（可能是任何人的機器）
                // 連試都不試，直接算沒命中。只用 HTTP 驗證的網站沒有憑證把關，這一關尤其重要
                let in_range = x.ip.is_ipv6() == (family == 6) && st.pools.classify(x.ip).map(|c| c.provider == provider).unwrap_or(false);
                let take = in_range && hinted_out.iter().filter(|h| h.result.is_none()).count() < MAX_HINTS;
                hinted_out.push(Hinted {
                    ip: x.ip,
                    from: x.from,
                    result: if in_range { None } else { Some(false) },
                    conn_fail: None,
                });
                if !take {
                    seen.remove(&x.ip);
                }
            }
            drop(st);
            if !seen.is_empty() {
                let mut c: Vec<IpAddr> = hinted_out.iter().map(|x| x.ip).filter(|ip| seen.contains(ip)).collect();
                c.extend(candidates.iter().copied().filter(|ip| !seen.contains(ip)));
                candidates = c;
            }
        }
        let note = |hinted: &mut Vec<Hinted>, ip: IpAddr, ok: bool| {
            if let Some(h) = hinted.iter_mut().find(|h| h.ip == ip) {
                h.result = Some(ok);
            }
        };
        // 網頁檢查（3.8.1）：原本的開得起來才有得比；「一定換」、只能用 HTTP 的不比。
        // 之前比過、網頁比較慢的先不用，換別的節點試
        let web_base = base_ok.zip(orig).filter(|_| self.cfg.slower_fallback && !always && !http_mode);
        let web_blocked = |ip: IpAddr| web_base.is_some() && self.state().web.blocked(name, ip, now_ms() / 1000);
        let mut web_left = crate::webcheck::PER_PROBE;
        let mut web_veto: Option<WebVeto> = None;
        let mut last_reason = "無可用台灣節點".to_string();
        let mut zone_fail: Option<ZoneFail> = None;
        // 這一次連不上或憑證不符的不同節點數（3.5.1 K2）
        let mut failed_nodes: Vec<IpAddr> = Vec::new();
        // 本機通訊端的錯誤（3.5.1 L4：連接埠用完、緩衝不足…）：不是網站也不是節點的結論
        let mut local_err: Option<String> = None;
        for (idx, &ip) in candidates.iter().enumerate() {
            if web_blocked(ip) {
                web_veto.get_or_insert_with(|| WebVeto {
                    ip,
                    pop: None,
                    status: None,
                    text: "之前比過".into(),
                });
                continue;
            }
            note(hinted_out, ip, false);
            let r = self.probe_site(ip, name, http_mode).await;
            if !r.ok {
                let err = r.error.clone().unwrap_or_default();
                if kuroshio_net::probe::is_local_error(&err) {
                    // 好友給的節點也一樣：本機的問題不算好友的（3.5.1 L6；結果照記「沒通過」，算分時看 conn_fail 略過）
                    if let Some(h) = hinted_out.iter_mut().find(|h| h.ip == ip) {
                        h.conn_fail = Some(err.clone());
                    }
                    local_err.get_or_insert(err);
                    continue;
                }
                if !failed_nodes.contains(&ip) {
                    failed_nodes.push(ip);
                }
                if r.tls_error {
                    self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
                    zone_fail.get_or_insert(ZoneFail {
                        reason: format!("TLS 失敗 ({err})"),
                        pop: None,
                        status: None,
                        ip,
                    });
                    continue;
                }
                last_reason = format!("連線失敗 {err}");
                if let Some(h) = hinted_out.iter_mut().find(|h| h.ip == ip) {
                    h.conn_fail = Some(err.clone());
                }
                // 3.5.1 K2：不馬上暫停節點，驗證結束後再看是網站還是節點的問題（`verify_with_speed()`）
                conn_out.list.push((ip, err));
                continue;
            }
            let pop = prov.filter(|p| p.has_pop()).map(|p| p.pop(&r.headers, &r.body)).unwrap_or_default();
            if let Some(p) = prov {
                if p.is_provider(&r.headers) == Some(false) {
                    // 回應裡沒有這家 CDN 的特徵：憑證已驗證是該網域的，只要狀態碼跟原始節點同一類就算可用
                    let same = base_ok.map(|b| b.status / 100 == r.status / 100 && r.status < 500).unwrap_or(false);
                    if !same {
                        last_reason = format!("回應不像 {label}（HTTP {}）", r.status);
                        continue;
                    }
                }
            }
            if !pop.is_empty() && !self.state().pools.accept_pop(provider, &pop) {
                // 節點漂移：這個 IP 已經不是台灣 POP
                self.with_state(|st| st.pools.mark_bad(provider, ip, &format!("POP 變成 {pop}")));
                last_reason = format!("節點漂移 {pop}");
                continue;
            }
            // 節點自己拒絕、原本的節點沒有（3.7.1）：換下一個節點試。原本的連不上時沒得比，不記到節點上
            if edge_refused_only(base_ok, &r) {
                let broken = format!("節點拒絕（Cloudflare 自己的 {} 頁面，沒有到網站）", r.status);
                if base_ok.is_some() {
                    self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
                    if !conn_out.zone.iter().any(|(x, _)| *x == ip) {
                        conn_out.zone.push((ip, broken.clone()));
                    }
                }
                zone_fail.get_or_insert(ZoneFail {
                    reason: broken,
                    pop: Some(pop),
                    status: Some(r.status),
                    ip,
                });
                continue;
            }
            if let Some(broken) = looks_broken_r(provider, &r) {
                let base_broken = base_ok.and_then(|b| looks_broken_r(provider, b));
                if let (Some(b), Some(_)) = (base_ok, base_broken) {
                    if b.status == r.status {
                        // 原始節點也是同樣錯誤 → 網站本身的問題，不算置換失敗
                        note(hinted_out, ip, true);
                        if !self.state().pools.usable(provider, ip) {
                            last_reason = "只有不在節點池裡的 IP 可用".into();
                            continue;
                        }
                        return Some(self.done(
                            name,
                            provider,
                            family,
                            true,
                            0,
                            Done {
                                pop: Some(pop),
                                ms: Some(r.ms),
                                conn_ms: conn_ms(&r),
                                status: Some(r.status),
                                ip,
                                ips: None,
                                tried: None,
                                http: None,
                                reason: Some("原站同樣錯誤".into()),
                                retry_at: None,
                                slow: SlowMark::Clear,
                                returned: false,
                            },
                            false,
                        ));
                    }
                }
                if zone_kind(&broken) {
                    self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
                    if !octet && !conn_out.zone.iter().any(|(x, _)| *x == ip) {
                        conn_out.zone.push((ip, broken.clone()));
                    }
                    zone_fail.get_or_insert(ZoneFail {
                        reason: broken,
                        pop: Some(pop),
                        status: Some(r.status),
                        ip,
                    });
                    continue;
                }
                return Some(self.done(
                    name,
                    provider,
                    family,
                    false,
                    prev_fails,
                    Done {
                        pop: Some(pop),
                        ms: None,
                        conn_ms: Num::Absent,
                        status: Some(r.status),
                        ip,
                        ips: None,
                        tried: None,
                        http: None,
                        reason: Some(broken),
                        retry_at: None,
                        slow: SlowMark::Clear,
                        returned: false,
                    },
                    false,
                ));
            }
            if let Some(b) = base_ok {
                if b.status < 400 && r.status >= 400 && r.status != b.status && r.status != 404 {
                    return Some(self.done(
                        name,
                        provider,
                        family,
                        false,
                        prev_fails,
                        Done {
                            pop: Some(pop),
                            ms: None,
                            conn_ms: Num::Absent,
                            status: Some(r.status),
                            ip,
                            ips: None,
                            tried: None,
                            http: None,
                            reason: Some(format!("狀態不同 原始 {} / 台灣 {}", b.status, r.status)),
                            retry_at: None,
                            slow: SlowMark::Clear,
                            returned: false,
                        },
                        false,
                    ));
                }
            }
            if let Some(bh) = &base_https {
                if !self.https_consistent(ip, name, bh).await {
                    last_reason = "HTTP 可以用，但 HTTPS 跟原始節點不一致".into();
                    continue;
                }
            }
            note(hinted_out, ip, true);
            // 驗證通過、但不在自己節點池裡的（好友提示的 IP）不能回給用戶端：只算好友的命中率，繼續找自己能用的。
            // 以前會把判定寫成「通過」，查詢時卻沒有 IP 可以回，於是每次查詢都重新驗證一輪
            if !self.state().pools.usable(provider, ip) {
                last_reason = "只有不在節點池裡的 IP 可用".into();
                continue;
            }
            self.with_state(|st| st.pools.zone_note_site(provider, ip, true, name));
            // 3.5.1 L11：最近節點型（Fastly）換到跟原本同一個 POP 不算改善（比照「原本就在台灣不換」）：
            // 同一個城市的另一台機器，連線的路一樣，量到的延遲差多半是雜訊。不加失敗次數、不標壞節點
            if let (Some(b), Some(o)) = (base_ok, orig) {
                if family == 4 && Cdn::is_nearest(provider) && !always && !base_pop.is_empty() && pop == base_pop {
                    return Some(self.done_orig_tw(name, provider, family, prev_fails, o, &base_pop, b, true));
                }
            }
            // 3.5.0 F9（E7 第二版）：台灣節點能用，但握手連續兩次（相隔 10 分鐘以上）比原本慢 → 暫時用原本的答案
            // （既有的「驗證失敗 → 原始」），15 分鐘後有人查再重驗。節點沒有壞：不標壞、不增加失敗次數；好友的提示照樣算命中
            let chk = self.slower_check(provider, family, orig, http_mode, base_ok, &r, prev_slow, always);
            speed_out.clone_from(&chk.speed);
            if let SlowMark::Fallback { tw, og, .. } = chk.mark {
                return Some(self.done(
                    name,
                    provider,
                    family,
                    false,
                    prev_fails,
                    Done {
                        pop: Some(pop),
                        ms: Some(r.ms),
                        conn_ms: conn_ms(&r),
                        status: Some(r.status),
                        ip,
                        ips: None,
                        tried: None,
                        http: None,
                        reason: Some(format!("台灣節點握手連續兩次比原本慢（{tw} 毫秒對 {og} 毫秒）")),
                        retry_at: Some(now_ms() + self.slower_retest_ms()),
                        slow: chk.mark,
                        returned: false,
                    },
                    false,
                ));
            }
            // 連握手都比較慢的，上面那條規則會處理（連續兩次才退回），這裡不搶先
            if let Some((b, o)) = web_base.filter(|_| chk.mark == SlowMark::Clear) {
                if let Some(text) = self
                    .pool_web_slow(name, (o, b), (ip, &r), prev_used.contains(&ip), &mut web_left)
                    .await
                {
                    web_veto = Some(WebVeto {
                        ip,
                        pop: Some(pop),
                        status: Some(r.status),
                        text,
                    });
                    continue;
                }
            }
            // 其餘候選也逐一確認：回給用戶端的每個 IP 都要驗證過（Cloudflare 有些網站只能用特定 IP）
            let mut ips = vec![ip];
            if !octet {
                for &ip2 in candidates[idx + 1..].iter().filter(|x| !web_blocked(**x)) {
                    let ok = self.passes(provider, name, http_mode, ip2, base_ok, base_https.as_ref()).await;
                    note(hinted_out, ip2, ok);
                    if ok && self.state().pools.usable(provider, ip2) {
                        ips.push(ip2);
                    }
                }
            } else {
                // 保留最後一段的 CDN（Fastly）：回給用戶端的備援 IP 也要針對這個網站驗證過
                // （以前備援是節點池裡「別的網站驗證過」的同一段 IP）。只找同一個 POP 的，湊到要回的數量為止，最多多試 4 個
                let want = self.cfg.serve_count_of(provider);
                let pop_of = |x: IpAddr| self.state().pools.pop_of_ip(provider, x);
                let my_pop = pop_of(ip);
                let mut extra = 0;
                for &ip2 in &candidates[idx + 1..] {
                    if ips.len() >= want || extra >= 4 {
                        break;
                    }
                    if pop_of(ip2) != my_pop || web_blocked(ip2) {
                        continue;
                    }
                    extra += 1;
                    let ok = self.passes(provider, name, http_mode, ip2, base_ok, base_https.as_ref()).await;
                    note(hinted_out, ip2, ok);
                    if ok && self.state().pools.usable(provider, ip2) {
                        ips.push(ip2);
                    }
                }
            }
            return Some(self.done(
                name,
                provider,
                family,
                true,
                0,
                Done {
                    pop: Some(pop),
                    ms: Some(r.ms),
                    conn_ms: conn_ms(&r),
                    status: Some(r.status),
                    ip,
                    ips: Some(ips),
                    tried: Some(idx as u32 + 1),
                    http: http_mode.then_some(true),
                    reason: None,
                    retry_at: None,
                    slow: chk.mark,
                    returned: chk.returned,
                },
                true,
            ));
        }
        // 有能用的節點，但網頁都比原本慢（3.8.1）：暫時用原本的答案，到最早可以再試的那一個為止。節點沒有壞，不加失敗次數
        if let Some(w) = web_veto {
            let sec = now_ms() / 1000;
            let until = {
                let st = self.state();
                candidates.iter().map(|ip| st.web.until(name, *ip, sec)).filter(|u| *u > 0).min()
            };
            return Some(self.done(
                name,
                provider,
                family,
                false,
                prev_fails,
                Done {
                    pop: w.pop,
                    ms: None,
                    conn_ms: Num::Absent,
                    status: w.status,
                    ip: w.ip,
                    ips: None,
                    tried: None,
                    http: None,
                    reason: Some(format!("節點連得到，但網頁比原本慢（{}），暫時用原本的答案", w.text)),
                    retry_at: Some(until.map_or(0, |u| u * 1000).max(now_ms() + self.slower_retest_ms())),
                    slow: SlowMark::Web,
                    returned: false,
                },
                false,
            ));
        }
        // 一個都沒通過，而且連不上（或憑證不符）的不同節點有 3 個以上：這個網站的問題（例如只接受業者專用的 IP），
        // 不是那些節點的問題（3.5.1 K2：D3 壓測裡 Fastly 節點被暫停的大多是這種）
        conn_out.site_level = base_ok.is_some() && failed_nodes.len() >= SITE_FAIL_NODES;
        // 3.5.1 L4：本機通訊端出錯、一個都沒通過：不下結論（不記在網站上、不記到節點上），短時間後重試
        if let Some(err) = &local_err {
            if zone_fail.is_none() && !conn_out.site_level {
                conn_out.list.clear();
                return Some(self.unsure(name, provider, family, &format!("本機通訊端錯誤 {err}（不是網站或節點的問題）")));
            }
        }
        // 3.5.1 M4：候選不到 3 個、都回「不服務這個網站」：分不出是網站還是那一兩個節點的問題 → 不記在網站上，
        // 暫時無法判定、短時間後重試（連續幾次就拉長）；節點那邊照上面記（多個網站都這樣才暫停）
        if zone_fail.is_some() && !octet && candidates.len() < SITE_FAIL_NODES {
            let z = zone_fail.as_ref().map(|z| z.reason.clone()).unwrap_or_default();
            return Some(self.unsure(
                name,
                provider,
                family,
                &format!("{z}（只有 {} 個候選節點，先不記在網站上）", candidates.len()),
            ));
        }
        conn_out.zone_site_level = zone_fail.is_some() && !octet;
        // 每個候選 IP 都明確表示「不服務這個網站」→ 判定失敗
        if let Some(z) = zone_fail {
            // Fastly 這類：可能只是還沒掃到放了這組憑證的網段，1 小時後再找一次；
            // 一直找不到就逐次拉長（1、2、4…小時，不超過一般失敗的到期時間；3.5.1 K2）
            let retry = octet.then(|| {
                let normal = self.until(false, prev_fails + 1);
                (now_ms() + (HOUR_MS << prev_fails.min(5))).min(normal)
            });
            return Some(self.done(
                name,
                provider,
                family,
                false,
                prev_fails,
                Done {
                    pop: z.pop,
                    ms: None,
                    conn_ms: Num::Absent,
                    status: z.status,
                    ip: z.ip,
                    ips: None,
                    tried: None,
                    http: None,
                    reason: Some(format!("{}（試了 {} 個網段）", z.reason, candidates.len())),
                    retry_at: retry,
                    slow: SlowMark::Clear,
                    returned: false,
                },
                false,
            ));
        }
        // 連不上很多個不同的節點（3.5.1 K2）：記在網站上，失敗次數照加、到期時間逐次拉長（以前是「暫不判定、10 分鐘後再試」，
        // 而且每個節點都暫停，結果對其他網站是好的節點一直被暫停又恢復）
        if conn_out.site_level {
            return Some(self.done(
                name,
                provider,
                family,
                false,
                prev_fails,
                Done {
                    pop: None,
                    ms: None,
                    conn_ms: Num::Absent,
                    status: None,
                    ip: failed_nodes[0],
                    ips: None,
                    tried: None,
                    http: None,
                    reason: Some(format!(
                        "試了 {} 個台灣節點都連不上（{last_reason}）：這個網站可能只接受業者專用的 IP",
                        failed_nodes.len()
                    )),
                    retry_at: None,
                    slow: SlowMark::Clear,
                    returned: false,
                },
                false,
            ));
        }
        // 全部因網路或漂移失敗 → 暫不判定，10 分鐘後再試
        Some(self.unsure(name, provider, family, &last_reason))
    }

    /// 暫時無法判定（`unknown`）：不算網站的失敗、不加失敗次數；[`UNSURE_RETRY_MS`] 後有人查再驗證，
    /// 連續幾次就加倍（最多 2^[`UNSURE_MAX_SHIFT`] 倍，160 分鐘），驗證有結論（通過或失敗）時歸零
    fn unsure(&self, name: &str, provider: &str, family: u8, reason: &str) -> &'static str {
        let now = now_ms();
        self.with_state(|st| {
            st.db.with_slot(name, provider, |db| {
                db.set_verdict(name, family, |v| {
                    let n = v
                        .extra
                        .get(UNSURE)
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0)
                        .min(u64::from(UNSURE_MAX_SHIFT)) as u32;
                    v.verdict = Some(intern("unknown"));
                    v.reason = Some(reason.to_string());
                    v.until = Some(now + (UNSURE_RETRY_MS << n));
                    v.extra
                        .0
                        .get_or_insert_with(Default::default)
                        .insert(UNSURE.into(), serde_json::json!((n + 1).min(UNSURE_MAX_SHIFT)));
                })
            })
        });
        warn!("{name} IPv{family} 暫無法判定：{reason}");
        "unknown"
    }

    /// 原本的答案已經在台灣機房（3.5.1）：記成 `fail`＋`origTw`（查詢路徑走既有的「驗證失敗 → 原始」），
    /// 不加失敗次數、不標壞節點、不算驗證失敗；[`CdnConfig::verify_fail_hours`]（預設 6 小時）後有人查再看一次
    /// （原本的答案也可能被業者改到國外）
    #[allow(clippy::too_many_arguments)]
    fn done_orig_tw(
        &self,
        name: &str,
        provider: &str,
        family: u8,
        prev_fails: u32,
        orig: IpAddr,
        pop: &str,
        b: &ProbeResult,
        same_pop: bool,
    ) -> &'static str {
        let now = now_ms();
        let until = now + (self.cfg.verify_fail_hours * HOUR_MS as f64) as u64;
        self.with_state(|st| {
            if !same_pop {
                st.stats.orig_tw = st.stats.orig_tw.saturating_add(1);
            }
            st.db.with_slot(name, provider, |db| {
                db.set_verdict(name, family, |v| {
                    v.verdict = Some(intern("fail"));
                    v.fails = Some(prev_fails);
                    v.until = Some(until);
                    v.algo = Some(VERIFY_ALGO);
                    v.pop = Some(intern(pop));
                    v.ms = if b.ms > 0.0 { Num::V(util::round(b.ms, 1)) } else { Num::Null };
                    v.status = Num::V(b.status as f64);
                    v.ip = Some(orig);
                    v.reason = Some(if same_pop {
                        format!("原本的答案已經在 {pop}，最近的節點也在 {pop}：換到同一個 POP 不會比較近，不換")
                    } else {
                        format!("原本的答案已經在台灣機房（{pop}），不換")
                    });
                    apply_slow(&mut v.extra, SlowMark::Clear, now);
                    clear_key(&mut v.extra, UNSURE);
                    clear_key(&mut v.extra, if same_pop { ORIG_TW } else { SAME_POP });
                    v.extra
                        .0
                        .get_or_insert_with(Default::default)
                        .insert((if same_pop { SAME_POP } else { ORIG_TW }).into(), serde_json::json!(pop));
                })
            })
        });
        if same_pop {
            info!(
                "◎ {name} IPv{family} 原本的答案已經在 {pop}，最近的節點也在 {pop}：不換；{} 小時後有人查再看一次",
                self.cfg.verify_fail_hours
            );
        } else {
            info!(
                "◎ {name} IPv{family} 原本的答案已經在台灣機房（{pop}），不換；{} 小時後有人查再看一次",
                self.cfg.verify_fail_hours
            );
        }
        "fail"
    }

    /// 確認比原本慢之後退回多久（3.5.0 F9：15 分鐘；`cdn.lite` 1 小時）
    pub(crate) fn slower_retest_ms(&self) -> u64 {
        if self.cfg.lite {
            crate::reach::SLOWER_RETEST_LITE_MS
        } else {
            crate::reach::SLOWER_RETEST_MS
        }
    }

    /// 固定節點池的網頁檢查（3.8.1）：驗證時兩邊各連過一次，看起來慢才重量（名額、門檻同 [`Cdn::web_slow`]）。
    /// 台灣的節點要有靜態檔才判得出來；驗證只讀首頁前 4 KB，找不到時才多讀一次
    async fn pool_web_slow(
        &self,
        name: &str,
        (orig_ip, base): (IpAddr, &ProbeResult),
        (ip, r): (IpAddr, &ProbeResult),
        serving: bool,
        left: &mut u32,
    ) -> Option<String> {
        use crate::webcheck::{static_path, Check, Shot};
        let taiwan = r.timing.connect_ms < self.tw_far_ms();
        Check::new(Shot::from(base), Shot::from(r), taiwan, true).next()?;
        // 這一次已經量過幾個、都比較慢：剩下的不再量，也不當成通過
        if *left == 0 {
            return Some("前面的節點也一樣".into());
        }
        if !self.with_state(|st| st.web.room(self.cfg.lite, now_ms() / 1000)) {
            return None;
        }
        let mut file = static_path(name, &base.body);
        if file.is_none() && (200..300).contains(&base.status) {
            let b = self.net.https_probe(orig_ip, name, "/", crate::ecs::ecs_opts(true)).await;
            self.with_state(|st| st.web.spend(u64::from(b.bytes), now_ms() / 1000));
            file = static_path(name, &b.body);
        }
        if taiwan && file.is_none() {
            return None;
        }
        self.web_slow(name, (orig_ip, base), (ip, Shot::from(r)), taiwan, file, serving, left)
            .await
    }

    /// 台灣節點的握手時間是不是比原本的慢（3.5.0 F9，E7 第二版）。
    ///
    /// 只處理 IPv4、非最近節點型、不是手動「一定換」、不是只能用 HTTP 驗證的網站（沒有握手）、原本的 IP 探測成功、
    /// 兩邊的握手時間（`Timing::handshake_ms()`，連線＋TLS，不含 TTFB）都量到的；保險絲跳了不判。
    /// `慢 = 台灣 × 0.7 > 原本 ＋ 10 毫秒`。同一次驗證裡不複測（不多連線）：
    /// - 第一次慢（沒有 `slow1`、或超過 24 小時）→ 照常換台灣節點，記 `slow1`
    /// - `slow1` 已經 10 分鐘以上（24 小時內）還是慢、或上一次已經退回、重驗還是慢 → 確認，退回原本的答案
    /// - `slow1` 不到 10 分鐘（手動驗證等）→ 不算確認，`slow1` 不動
    /// - 不慢 → 清掉；上一次是退回的就回到台灣節點（進去要兩次、回來只要一次）
    ///
    /// 保險絲只算確認的那幾次（`slow1` 不算）
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn slower_check(
        &self,
        provider: &str,
        family: u8,
        orig: Option<IpAddr>,
        http_mode: bool,
        base: Option<&ProbeResult>,
        r: &ProbeResult,
        prev: PrevSlow,
        always: bool,
    ) -> SlowCheck {
        if !self.cfg.slower_fallback || family != 4 || always || http_mode || Cdn::is_nearest(provider) {
            return SlowCheck::skipped();
        }
        if orig.filter(IpAddr::is_ipv4).is_none() {
            return SlowCheck::skipped();
        }
        let (Some(tw), Some(og)) = (r.timing.handshake_ms(), base.and_then(|b| b.timing.handshake_ms())) else {
            return SlowCheck::skipped();
        };
        let now = now_ms();
        if self.state().line.fuse.active(now) {
            return SlowCheck::skipped();
        }
        let (tw, og) = (util::round(tw, 1), util::round(og, 1));
        let slow = crate::reach::slower_than(tw, og);
        let age = prev
            .slow1_at
            .map(|a| now.saturating_sub(a))
            .filter(|a| *a <= crate::reach::SLOWER_FIRST_TTL_MS);
        let gap = crate::reach::SLOWER_CONFIRM_GAP_MS;
        let confirmed = slow && (prev.was_slower || age.is_some_and(|a| a >= gap));
        // 保險絲（只算確認的）：這一次跳的也照驗證通過處理
        let tripped = self.with_state(|st| st.line.fuse.note(confirmed, now));
        let mark = if !slow || tripped {
            SlowMark::Clear
        } else if confirmed {
            SlowMark::Fallback {
                tw,
                og,
                gap_min: if prev.was_slower { None } else { age.map(|a| a / 60_000) },
            }
        } else if age.is_some() {
            SlowMark::Keep
        } else {
            SlowMark::First { tw, og }
        };
        let (state, confirm_after) = match mark {
            SlowMark::Fallback { .. } => ("slower", 0),
            SlowMark::First { .. } => ("slow1", gap),
            SlowMark::Keep => ("slow1", gap.saturating_sub(age.unwrap_or(0))),
            SlowMark::Clear | SlowMark::Web => ("ok", 0),
        };
        SlowCheck {
            mark,
            returned: prev.was_slower && mark == SlowMark::Clear,
            speed: Some(serde_json::json!({
                "score": tw, "origScore": og, "weighted": util::round(tw * crate::reach::SLOWER_TW_WEIGHT, 1),
                "slower": slow, "state": state, "confirmAfter": confirm_after,
            })),
        }
    }

    /// 額外候選 IP 能不能服務這個網站（同樣的判斷，只是不寫判定）
    async fn passes(
        &self,
        provider: &str,
        name: &str,
        http_mode: bool,
        ip: IpAddr,
        base: Option<&ProbeResult>,
        base_https: Option<&HttpsFail>,
    ) -> bool {
        let prov = providers::get(provider);
        let r = self.probe_site(ip, name, http_mode).await;
        if !r.ok {
            if r.tls_error {
                self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
            }
            return false;
        }
        if let Some(p) = prov {
            if p.is_provider(&r.headers) == Some(false) {
                let same = base.map(|b| b.status / 100 == r.status / 100 && r.status < 500).unwrap_or(false);
                if !same {
                    return false;
                }
            }
        }
        let pop = prov.filter(|p| p.has_pop()).map(|p| p.pop(&r.headers, &r.body)).unwrap_or_default();
        if !pop.is_empty() && !self.state().pools.accept_pop(provider, &pop) {
            return false;
        }
        if edge_refused_only(base, &r) {
            if base.is_some() {
                self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
            }
            return false;
        }
        if let Some(broken) = looks_broken_r(provider, &r) {
            if zone_kind(&broken) {
                self.with_state(|st| st.pools.zone_note_site(provider, ip, false, name));
            }
            return false;
        }
        if let Some(b) = base {
            if b.status < 400 && r.status >= 400 && r.status != b.status && r.status != 404 {
                return false;
            }
        }
        if let Some(bh) = base_https {
            if !self.https_consistent(ip, name, bh).await {
                return false;
            }
        }
        self.with_state(|st| st.pools.zone_note_site(provider, ip, true, name));
        true
    }

    /// 寫入判定（合併到舊紀錄，同 2.x）；`full` = 驗證成功的完整結果（ips / tried / http 一併更新）
    #[allow(clippy::too_many_arguments)]
    fn done(&self, name: &str, provider: &str, family: u8, ok: bool, prev_fails: u32, d: Done, full: bool) -> &'static str {
        // 比原本慢（3.5.0 E7／F9）：節點沒有壞，失敗次數不加
        let fallback = matches!(d.slow, SlowMark::Fallback { .. } | SlowMark::Web);
        let returned = ok && d.returned;
        let fails = if ok {
            0
        } else if fallback {
            prev_fails
        } else {
            prev_fails + 1
        };
        let until = d.retry_at.unwrap_or_else(|| self.until(ok, fails));
        let reason = d.reason.clone();
        let now = now_ms();
        self.with_state(|st| {
            if ok {
                st.stats.verify_ok = st.stats.verify_ok.saturating_add(1);
            } else if fallback {
                st.stats.slower_fallback = st.stats.slower_fallback.saturating_add(1);
                st.line.note_slower(now);
            } else {
                st.stats.verify_fail = st.stats.verify_fail.saturating_add(1);
            }
            if matches!(d.slow, SlowMark::First { .. }) {
                st.stats.slower_first = st.stats.slower_first.saturating_add(1);
            }
            if returned {
                st.stats.slower_returned = st.stats.slower_returned.saturating_add(1);
            }
            st.db.with_slot(name, provider, |db| {
                db.set_verdict(name, family, |v| {
                    v.verdict = Some(intern(if ok { "ok" } else { "fail" }));
                    v.fails = Some(fails);
                    v.until = Some(until);
                    v.algo = Some(VERIFY_ALGO);
                    if let Some(p) = &d.pop {
                        v.pop = Some(intern(p));
                    }
                    if let Some(m) = d.ms {
                        v.ms = Num::V(util::round(m, 1));
                        v.conn_ms = d.conn_ms;
                    }
                    if let Some(s) = d.status {
                        v.status = Num::V(s as f64);
                    }
                    v.ip = Some(d.ip);
                    if full {
                        v.ips = d.ips.clone();
                        v.tried = d.tried;
                        v.http = d.http;
                    }
                    // 變成 ok 時連 reason 一起清掉（3.5.0 F9／H12：以前只在有新值時才寫，「比原本慢」會一直留著）
                    if ok {
                        v.reason.clone_from(&d.reason);
                    } else if let Some(r) = &d.reason {
                        v.reason = Some(r.clone());
                    }
                    apply_slow(&mut v.extra, d.slow, now);
                    clear_orig_tw(&mut v.extra);
                    clear_key(&mut v.extra, UNSURE);
                    clear_key(&mut v.extra, SAME_POP);
                })
            })
        });
        let minutes = self.slower_retest_ms() / 60_000;
        if let SlowMark::Fallback { tw, og, gap_min } = d.slow {
            match gap_min {
                Some(k) => info!(
                    "↷ {name} IPv{family} 台灣節點能用，但握手連續兩次比原本慢（{tw} 對 {og} 毫秒，相隔 {k} 分鐘）：暫時用原本的答案，{minutes} 分鐘後有人查再重驗"
                ),
                None => info!(
                    "↷ {name} IPv{family} 重驗握手還是比原本慢（{tw} 對 {og} 毫秒）：繼續用原本的答案，{minutes} 分鐘後有人查再重驗"
                ),
            }
        } else if d.slow == SlowMark::Web {
            info!("↷ {name} IPv{family} {}", d.reason.as_deref().unwrap_or(""));
        } else if ok {
            let note = match d.slow {
                SlowMark::First { tw, og } => {
                    format!("；握手比原本慢（{tw} 對 {og} 毫秒），先照常換，10 分鐘後有人查再確認一次")
                }
                _ if returned => "；重驗握手不比原本慢，回到台灣節點".to_string(),
                _ => String::new(),
            };
            info!(
                "✔ {name} IPv{family} 台灣節點可用 ({} {} {}ms){note}",
                d.pop.as_deref().filter(|p| !p.is_empty()).unwrap_or("?"),
                d.status.map(|s| s.to_string()).unwrap_or_default(),
                d.ms.map(|m| util::round(m, 1).to_string()).unwrap_or_default()
            );
        } else {
            warn!("✘ {name} IPv{family} 台灣節點不可用：{}", reason.unwrap_or_default());
        }
        if ok {
            "ok"
        } else {
            "fail"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn broken_pages() {
        // 對照 2.x selftest「驗證判斷」
        assert!(
            looks_broken("cloudflare", 403, &h(&[]), "error code: 1034").is_some(),
            "Cloudflare 1034 判定失敗"
        );
        assert_eq!(
            looks_broken("cloudflare", 403, &h(&[]), "error code: 1034").unwrap(),
            "Cloudflare 錯誤 1034"
        );
        assert!(
            looks_broken(
                "cloudfront",
                403,
                &h(&[("x-cache", "Error from cloudfront")]),
                "The request could not be satisfied"
            )
            .is_some(),
            "CloudFront POP 不服務判定失敗"
        );
        assert_eq!(looks_broken("cloudflare", 200, &h(&[]), "<html>"), None, "正常 200 不判定失敗");
        assert_eq!(
            looks_broken("cloudflare", 403, &h(&[]), "<b>Error 1016</b>").unwrap(),
            "Cloudflare 錯誤 1016"
        );
        assert_eq!(
            looks_broken("cloudflare", 403, &h(&[]), "edge IP Restricted").unwrap(),
            "Cloudflare 錯誤 1xxx"
        );
        assert_eq!(looks_broken("cloudflare", 525, &h(&[]), "").unwrap(), "Cloudflare 525");
        assert_eq!(
            looks_broken("fastly", 421, &h(&[]), "").unwrap(),
            "HTTP 421 Misdirected（該節點不服務此網域）"
        );
        assert_eq!(looks_broken("fastly", 503, &h(&[]), "").unwrap(), "HTTP 503");
        assert_eq!(
            looks_broken("cloudfront", 404, &h(&[("x-cache", "Error from cloudfront")]), "nope").unwrap(),
            "CloudFront 404"
        );
    }
}
