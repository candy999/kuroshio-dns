//! 下游的串接狀態機：探測、驗證、綁定、心跳（規格 1.4～1.8、1.10）
//!
//! ```text
//! none ──路徑檢查認出黑潮 ≥ 3.4.0──▶ detected ──探測通過──▶ verifying ──通過──▶ chained
//!   ▲                                  │                        │                  │
//!   └──── wan-changed、chain 關 ───────┴──── released（帶原因）◀─┴──── 心跳失敗等 ──┘
//! ```
//!
//! - 狀態都在一個 `Mutex<Inner>` 裡；狀態轉移是純函式 [`step`]（不做網路 IO），IO 在外層執行 [`Io`]
//!   （發挑戰、設定／清除上游），所以狀態機可以不靠網路測。網路 IO 一律不拿著鎖做。
//! - `chain` 關、沒有攔截、攔截者不是黑潮、版本低於 3.4.0：**不發任何 `chain.kuroshio` 查詢**。
//! - 綁定與「公鑰換過」的時間只在行程層級的 [`Client`] 裡（跨重新載入、不跨重開機）。信任過的上游金鑰與
//!   「等待確認」的新金鑰（[`Trust`]，3.5.3）存在快照目錄的 [`TRUST_FILE`]，跨重新啟動。
//! - 第一次見到上游黑潮時自動信任（零設定）；之後金鑰換了、又沒設 `chainPin`：不自動改綁，暫停串接、
//!   用自己的加密上游，等使用者確認（[`Client::accept_key`]）。
//! - 不用時間戳判斷回應有沒有過期（下游的時鐘可能還沒對時）：只靠一次性的 nonce 與簽章。
//! - 經攔截綁定後改成直連閘道（3.5.0 C2，規格 1.6）：之後的路徑檢查或心跳知道閘道了，就對閘道直連探測一次；
//!   簽章驗證通過、同一把金鑰才換位址（[`Event::GatewayProbed`]）。直連沒多久就失敗 → 一段時間不用直連（[`note_direct_end`]）。
//! - 登記（規格 4.2，[`Client::register`]）：探測／驗證／心跳之後，上游 `allow = true` 而且 `caps` 有 `reg` 時送出
//!   （不必等串接成立）；登記失敗不影響串接狀態，只記在 `chain.upstream.registered`。

use crate::chain::ident::NodeKey;
use crate::chain::responder::Responder;
use crate::upstream::Upstream;
use crate::upstreams::Manager;
use kuroshio_community::chain as proto;
use kuroshio_community::chain::RegAck;
use kuroshio_community::envelope::{from_cbor, to_cbor};
use kuroshio_community::identity::fingerprint;
use kuroshio_community::util::{hex, random_bytes, valid_domain};
use kuroshio_config::chain::ChainSettings;
use kuroshio_net::path::{Interceptor, Report};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
// 32 位元 MIPS（MT7621）沒有 AtomicU64：世代編號用 AtomicU32（只比相等，繞回去也沒關係）
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tracing::{info, warn};

/// 「上游節點的金鑰換過」的警告留多久
const KEY_CHANGE_WARN_MS: u64 = 24 * 3600 * 1000;

/// 經攔截綁定、沒設 `chainPin` 時的提示（狀態的 `upstream.hint`、發現清單；3.5.3）
pub const INTERCEPT_HINT: &str = "經攔截綁定（不是直連閘道）：建議設定 chainPin 鎖定上游黑潮的指紋，或讓這台直接以上游黑潮當閘道／DNS";

/// 信任過的上游金鑰與等待確認的新金鑰存在快照目錄的這個檔（3.5.3）
pub const TRUST_FILE: &str = "chain-trust.json";
/// 最多記住幾把信任過的上游金鑰（新的在前）。換網路的機器（例如筆電在家裡、公司各接一台上游黑潮）
/// 不必每次換回來都再確認一次
pub const MAX_TRUSTED: usize = 4;

// ---------------- 狀態與原因 ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    None,
    Detected,
    Verifying,
    Chained,
    Released,
}

impl State {
    pub fn code(self) -> &'static str {
        match self {
            State::None => "none",
            State::Detected => "detected",
            State::Verifying => "verifying",
            State::Chained => "chained",
            State::Released => "released",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    UpstreamTooOld,
    Unsupported,
    NotAllowed,
    VerifyFailed,
    UpstreamChanged,
    NoResponse,
    Gone,
    Loop,
    TooDeep,
    Tampered,
    /// 抽查上游給的 CDN 答案：憑證不符、而自己的上游的答案正常，1 小時內 3 次（3.4.2，規格 10 第 3.8 節）
    AuditFailed,
    /// 上游的指紋跟設定的 `chainPin` 不符（3.4.4；3.4.3 算成 `VerifyFailed`，狀態頁寫「簽章不對」）
    PinMismatch,
    /// 上游的金鑰跟記住的不同、沒設 `chainPin`：等使用者確認（3.5.3；以前自動改綁）
    KeyUnconfirmed,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::UpstreamTooOld => "upstream-too-old",
            Reason::Unsupported => "unsupported",
            Reason::NotAllowed => "not-allowed",
            Reason::VerifyFailed => "verify-failed",
            Reason::UpstreamChanged => "upstream-changed",
            Reason::NoResponse => "no-response",
            Reason::Gone => "gone",
            Reason::Loop => "loop",
            Reason::TooDeep => "too-deep",
            Reason::Tampered => "tampered",
            Reason::AuditFailed => "audit-failed",
            Reason::PinMismatch => "pin-mismatch",
            Reason::KeyUnconfirmed => "key-unconfirmed",
        }
    }

    /// 一句白話（記錄檔用；狀態頁的 `text` 另外組，見 [`Client::status_json`]）
    pub fn text(self) -> &'static str {
        match self {
            Reason::UpstreamTooOld => "上游黑潮的版本不支援串接（需要 3.4.0 以上）",
            Reason::Unsupported => "上游黑潮沒有回應串接查詢",
            Reason::NotAllowed => "上游不提供資料（allow_downstream 關閉）",
            Reason::VerifyFailed => "上游的身分驗證失敗（簽章、nonce 或節點 ID 不對）",
            Reason::UpstreamChanged => "上游節點的金鑰換了",
            Reason::NoResponse => "上游沒有回應",
            Reason::Gone => "一般 DNS 不再被上游黑潮接走",
            Reason::Loop => "上游的串接鏈裡有這台（會形成迴圈）",
            Reason::TooDeep => "上游的串接已經有 4 層（超過上限）",
            Reason::Tampered => "攔截者竄改答案",
            Reason::AuditFailed => "上游給的答案查核不通過（憑證不符，自己的上游的答案正常）",
            Reason::PinMismatch => "上游的指紋跟設定的 chainPin 不符",
            Reason::KeyUnconfirmed => "上游節點的金鑰換了，等你確認",
        }
    }
}

// ---------------- 時間 ----------------

#[derive(Debug, Clone)]
pub struct Timing {
    /// 一次挑戰的逾時
    pub ask: Duration,
    /// 心跳間隔（實際 ±10%）
    pub heartbeat: Duration,
    /// 綁定後提早心跳的範圍（縮短兩台同時互相綁定時的迴圈時間）
    pub early_min: Duration,
    pub early_max: Duration,
    /// 重試的起點與上限（驗證失敗、沒回應每次加倍；迴圈、太深、沒回應串接查詢直接用上限）
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// 心跳連續幾次沒回應就解除
    pub fail_limit: u32,
    /// 經攔截綁定後試著改成直連閘道（3.5.0 C2）：兩次嘗試最少隔多久；探測沒過時每次加倍，最多 `upgrade_every_max`
    pub upgrade_every: Duration,
    pub upgrade_every_max: Duration,
    /// 直連沒多久就失敗之後多久不用直連（退回經攔截）；連續 `direct_fail_limit` 次之後改用 `direct_block_long`
    pub direct_block: Duration,
    pub direct_block_long: Duration,
    pub direct_fail_limit: u32,
    /// 直連維持這麼久才算穩定（之前的失敗次數歸零）
    pub direct_stable: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            ask: Duration::from_millis(1500),
            heartbeat: Duration::from_secs(300),
            early_min: Duration::from_secs(5),
            early_max: Duration::from_secs(15),
            retry_min: Duration::from_secs(60),
            retry_max: Duration::from_secs(600),
            fail_limit: 3,
            upgrade_every: Duration::from_secs(600),
            upgrade_every_max: Duration::from_secs(6 * 3600),
            direct_block: Duration::from_secs(3600),
            direct_block_long: Duration::from_secs(24 * 3600),
            direct_fail_limit: 3,
            direct_stable: Duration::from_secs(3600),
        }
    }
}

impl Timing {
    /// 環境變數 `KUROSHIO_CHAIN_TIMING`（JSON，毫秒）覆寫，只給整合測試用：
    /// `{"heartbeat":2000,"earlyMin":200,"earlyMax":400,"retryMin":500,"retryMax":2000}`（另外可以有 `ask`、`failLimit`、
    /// `upgradeEvery`、`directBlock`、`directStable`）
    pub fn from_env() -> Timing {
        let mut t = Timing::default();
        let Some(v) = std::env::var("KUROSHIO_CHAIN_TIMING")
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        else {
            return t;
        };
        let ms = |k: &str| v.get(k).and_then(Value::as_u64).map(Duration::from_millis);
        for (k, f) in [
            ("ask", &mut t.ask),
            ("heartbeat", &mut t.heartbeat),
            ("earlyMin", &mut t.early_min),
            ("earlyMax", &mut t.early_max),
            ("retryMin", &mut t.retry_min),
            ("retryMax", &mut t.retry_max),
            ("upgradeEvery", &mut t.upgrade_every),
            ("directBlock", &mut t.direct_block),
            ("directStable", &mut t.direct_stable),
        ] {
            if let Some(d) = ms(k) {
                *f = d;
            }
        }
        if let Some(n) = v.get("failLimit").and_then(Value::as_u64) {
            t.fail_limit = n.clamp(1, 10) as u32;
        }
        warn!("串接：使用測試用的時間覆寫（KUROSHIO_CHAIN_TIMING）");
        t
    }
}

// ---------------- 探測 ----------------

/// 探測的結果（狀態頁、check-path 用）
///
/// - `error == None`：驗證通過（`public`、`kid` 有值）
/// - `error` 有值、`supported == false`：沒回應或格式不對（不支援串接）
/// - `error` 有值、`supported == true`：有回答串接格式，但驗證不過（簽章、nonce、節點 ID）
#[derive(Debug, Clone)]
pub struct Probe {
    pub supported: bool,
    pub allow: bool,
    pub public: Option<[u8; 32]>,
    pub kid: Option<[u8; 8]>,
    pub version: String,
    pub caps: Vec<String>,
    pub path: Vec<Vec<u8>>,
    pub peer: String,
    pub tok: Vec<u8>,
    pub error: Option<String>,
}

impl Probe {
    fn failed(supported: bool, error: String) -> Probe {
        Probe {
            supported,
            allow: false,
            public: None,
            kid: None,
            version: String::new(),
            caps: Vec::new(),
            path: Vec::new(),
            peer: String::new(),
            tok: Vec::new(),
            error: Some(error),
        }
    }

    pub fn fingerprint(&self) -> Option<String> {
        self.public.map(|p| fingerprint(&p))
    }
}

/// 一次 auth 挑戰（不重試）；`None` = 沒有回應（逾時、連不上）
async fn challenge(addr: SocketAddr, tcp: bool, limit: Duration) -> Result<Probe, String> {
    let nonce = random_bytes::<16>();
    let r = kuroshio_net::path::chaos_txt(addr, &proto::auth_name(&nonce), tcp, None, limit)
        .await
        .map_err(|e| format!("沒有回應（{e:#}）"))?;
    if r.rcode != 0 {
        return Ok(Probe::failed(false, format!("拒絕串接查詢（rcode {}）", r.rcode)));
    }
    let Some(txt) = r.txt else {
        return Ok(Probe::failed(false, "回應裡沒有串接資料".into()));
    };
    Ok(match proto::open_auth(&txt, &nonce) {
        Ok(b) => Probe {
            supported: true,
            allow: b.allow,
            public: b.public.as_slice().try_into().ok(),
            kid: b.kid.as_slice().try_into().ok(),
            version: super::clean_version(&b.app),
            caps: b
                .caps
                .iter()
                .take(8)
                .map(|c| kuroshio_net::text::clean_text(c, super::CAP_MAX))
                .collect(),
            // 記憶體上限：鏈超過 MAX_DEPTH 就已經太深，留 2 倍夠判斷迴圈與太深
            path: b.path.into_iter().take(2 * proto::MAX_DEPTH).collect(),
            peer: b.peer.chars().take(64).collect(),
            tok: b.tok.into_iter().take(32).collect(),
            error: None,
        },
        Err(e @ (proto::AuthError::Malformed | proto::AuthError::Version(_) | proto::AuthError::Kind)) => {
            Probe::failed(false, e.to_string())
        }
        Err(e) => Probe::failed(true, e.to_string()),
    })
}

/// 對 `addr` 發 auth 挑戰並驗證（逾時 `limit`，沒有回應再試一次）。不需要服務在跑：check-path 與狀態機共用
pub async fn probe(addr: SocketAddr, tcp: bool, limit: Duration) -> Probe {
    let mut last = String::new();
    for _ in 0..2 {
        match challenge(addr, tcp, limit).await {
            Ok(p) => return p,
            Err(e) => last = e,
        }
    }
    Probe::failed(false, last)
}

/// 探測結果能不能串接（規格 1.5 第 4、5 步）
fn judge(p: &Probe, own: &[[u8; 8]]) -> Result<(), Reason> {
    if p.error.is_some() || p.public.is_none() {
        return Err(if p.supported { Reason::VerifyFailed } else { Reason::Unsupported });
    }
    if !p.allow {
        return Err(Reason::NotAllowed);
    }
    proto::check_path(&p.path, own).map_err(|e| match e {
        proto::PathError::Loop => Reason::Loop,
        proto::PathError::TooDeep => Reason::TooDeep,
    })
}

// ---------------- 狀態 ----------------

/// 路徑檢查結果裡串接要用的部分
#[derive(Debug, Clone, Default)]
struct View {
    /// IPv4 的一般 DNS 被接走（3.4.0 只走 IPv4 那條路）
    intercepted: bool,
    /// 攔截者是黑潮：版本
    kuroshio: Option<String>,
    /// 攔截者竄改答案或改寫「不存在」
    tampered: bool,
    /// 命中的保留位址、是不是只有 TCP
    hit: Option<(SocketAddr, bool)>,
    /// TCP 的一般 DNS 也被接走（經攔截綁定時 TCP 可不可用）
    tcp_ok: bool,
    /// 驗證時直連的閘道（含埠）
    gateway: Option<SocketAddr>,
    /// 顯示用的預設閘道
    gateway_ip: Option<IpAddr>,
}

impl View {
    fn usable_hit(&self) -> Option<(SocketAddr, bool)> {
        self.hit.filter(|(a, _)| self.intercepted && a.is_ipv4())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Gateway,
    Intercept,
}

/// 綁定中的上游
#[derive(Debug, Clone)]
struct Bound {
    addr: SocketAddr,
    tcp: bool,
    via: Via,
    /// TCP 可用（共用結果要用 TCP）
    tcp_ok: bool,
    public: [u8; 32],
    since_ms: u64,
    last_ok_ms: u64,
    failures: u32,
    via_nat: bool,
    /// 直連閘道從什麼時候開始（經攔截是 None）：沒多久就失敗的話記一次直連失敗
    direct_since: Option<Instant>,
}

/// 經攔截 ↔ 直連閘道的切換紀錄（3.5.0 C2）。只在行程層級，跟著串接狀態跨重新載入；WAN 變動、`chain` 關掉時清掉
#[derive(Debug, Clone, Default)]
struct Direct {
    /// 這之前不再試著升級（兩次嘗試的最短間隔；探測沒過時逐次拉長）
    next_try: Option<Instant>,
    /// 升級探測沒過時目前的間隔
    probe_backoff: Option<Duration>,
    /// 直連沒多久就失敗過：這之前不用直連（初次綁定與升級都一樣），用經攔截
    blocked_until: Option<Instant>,
    blocked_until_ms: Option<u64>,
    /// 連續幾次「直連沒多久就失敗」
    failures: u32,
    /// 最近一次升級嘗試與結果（狀態頁）
    last_try_ms: Option<u64>,
    last_result: Option<&'static str>,
    /// 最近一次從經攔截改成直連的時間
    upgraded_at_ms: Option<u64>,
}

impl Direct {
    fn blocked(&self, now: Now) -> bool {
        self.blocked_until.is_some_and(|t| now.at < t)
    }

    fn json(&self) -> Value {
        if self.last_try_ms.is_none() && self.blocked_until_ms.is_none() && self.failures == 0 {
            return Value::Null;
        }
        json!({
            "lastTryAt": self.last_try_ms,
            "lastResult": self.last_result,
            "upgradedAt": self.upgraded_at_ms,
            "failures": self.failures,
            "blockedUntil": self.blocked_until_ms,
        })
    }
}

/// 等待確認的上游金鑰（3.5.3）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingKey {
    public: [u8; 32],
    /// 之前信任的（最近一次用的）金鑰
    previous: [u8; 32],
    /// 第一次看到的時間（毫秒）
    at: u64,
}

/// 信任過的上游金鑰與等待確認的新金鑰（3.5.3）。存在快照目錄（[`TRUST_FILE`]），有上限：
/// 信任的最多 [`MAX_TRUSTED`] 把，等待確認的只有一把（再換一把就取代）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trust {
    keys: Vec<[u8; 32]>,
    pending: Option<PendingKey>,
}

fn key_hex(v: &Value) -> Option<[u8; 32]> {
    let s = v.as_str()?;
    if s.len() != 64 {
        return None;
    }
    kuroshio_community::util::unhex(s)?.try_into().ok()
}

impl Trust {
    /// 記住（放到最前面，超過上限丟掉最舊的）；有變動回 true
    fn remember(&mut self, k: [u8; 32]) -> bool {
        if self.keys.first() == Some(&k) {
            return false;
        }
        self.keys.retain(|x| *x != k);
        self.keys.insert(0, k);
        self.keys.truncate(MAX_TRUSTED);
        true
    }

    pub fn to_json(&self) -> Value {
        json!({
            "trusted": self.keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "pending": self.pending.map(|p| json!({ "public": hex(&p.public), "previous": hex(&p.previous), "at": p.at })),
        })
    }

    /// 讀檔（格式不對的項目略過；超過上限的只留前面的）
    pub fn from_json(v: &Value) -> Trust {
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for k in v["trusted"].as_array().into_iter().flatten().filter_map(key_hex) {
            if !keys.contains(&k) && keys.len() < MAX_TRUSTED {
                keys.push(k);
            }
        }
        let p = &v["pending"];
        let pending = match (key_hex(&p["public"]), key_hex(&p["previous"])) {
            (Some(public), Some(previous)) if !keys.contains(&public) => Some(PendingKey {
                public,
                previous,
                at: p["at"].as_u64().unwrap_or(0),
            }),
            _ => None,
        };
        Trust { keys, pending }
    }
}

struct Inner {
    settings: ChainSettings,
    timing: Timing,
    state: State,
    reason: Option<Reason>,
    view: Option<View>,
    /// 最近一次探測／驗證／心跳的結果
    probe: Option<Probe>,
    bound: Option<Bound>,
    /// 最近一次綁定的上游位址（解除後狀態頁照樣顯示真正的位址，不顯示探測用的保留位址；3.4.2）
    last_addr: Option<(SocketAddr, bool, Via)>,
    /// 信任過的上游金鑰與等待確認的新金鑰（3.5.3；以前只記最近一次綁定的公鑰、換了就自動改綁）
    trust: Trust,
    /// `trust` 改過、還沒寫檔
    trust_dirty: bool,
    key_changed_at: Option<u64>,
    previous_fp: Option<String>,
    backoff: Option<Duration>,
    unsupported_retried: bool,
    /// 因為上游沒有回應而解除（`no-response`）、還在等它回來：這段期間重試的探測沒有回應
    /// 仍然算 `no-response`（照退避繼續重試），不當成「不支援串接」
    awaiting_return: bool,
    retry_at: Option<Instant>,
    retry_at_ms: Option<u64>,
    next_hb: Option<Instant>,
    hb_fail: u32,
    /// 最近一次登記的結果（`chain.upstream.registered`）
    registered: Option<Registered>,
    /// 因為抽查不通過而解除的上游公鑰與次數（同一把金鑰一再不通過，重試間隔逐次拉長；3.4.3）
    audit_key: Option<[u8; 32]>,
    audit_strikes: u32,
    /// 經攔截 ↔ 直連閘道的切換紀錄（3.5.0 C2）
    direct: Direct,
}

/// 最近一次登記的結果
#[derive(Debug, Clone)]
struct Registered {
    ok: bool,
    at: u64,
    expires_at: Option<u64>,
    names: usize,
    error: Option<String>,
}

impl Registered {
    fn json(&self) -> Value {
        if self.ok {
            json!({ "ok": true, "at": self.at, "expiresAt": self.expires_at, "names": self.names })
        } else {
            json!({ "ok": false, "at": self.at, "names": self.names, "error": self.error })
        }
    }
}

impl Inner {
    fn new(settings: ChainSettings, timing: Timing) -> Inner {
        Inner {
            settings,
            timing,
            state: State::None,
            reason: None,
            view: None,
            probe: None,
            bound: None,
            last_addr: None,
            trust: Trust::default(),
            trust_dirty: false,
            key_changed_at: None,
            previous_fp: None,
            backoff: None,
            unsupported_retried: false,
            awaiting_return: false,
            retry_at: None,
            retry_at_ms: None,
            next_hb: None,
            hb_fail: 0,
            registered: None,
            audit_key: None,
            audit_strikes: 0,
            direct: Direct::default(),
        }
    }
}

/// 狀態機的輸入
#[derive(Debug, Clone)]
enum Event {
    /// 路徑檢查做完
    Report(View),
    /// detected 的探測結果
    Probed(Probe),
    /// verifying 的結果：再一次挑戰、閘道直連（有試的話）
    Verified {
        again: Probe,
        gateway: Option<Box<(SocketAddr, Probe)>>,
    },
    /// 心跳時間到
    HeartbeatDue,
    /// 心跳的結果
    Heartbeat(Probe),
    /// 經攔截綁定中，對閘道直連探測的結果（3.5.0 C2）
    GatewayProbed(SocketAddr, Probe),
    /// 這次沒有探測閘道（串接上游正在暫停）：沒有發查詢，不必等整個間隔，過一下再試
    GatewayProbeSkipped,
    /// 重試時間到
    Retry,
    WanChanged,
    /// chain 關掉（重新載入）
    Disabled,
    /// 抽查上游給的答案不通過（3.4.2）
    AuditFailed,
    /// 上游的查詢一直失敗、心跳卻正常：暫停了 `CHAIN_RELEASE_TRIPS` 次（3.4.3）
    Unhealthy,
}

/// 狀態機要外層做的事
#[derive(Debug, Clone, PartialEq, Eq)]
enum Io {
    Probe {
        addr: SocketAddr,
        tcp: bool,
    },
    Verify {
        addr: SocketAddr,
        tcp: bool,
        gateway: Option<SocketAddr>,
    },
    Heartbeat {
        addr: SocketAddr,
        tcp: bool,
    },
    /// 經攔截綁定中：對閘道直連發一次挑戰，看是不是同一台上游（3.5.0 C2）
    ProbeGateway {
        addr: SocketAddr,
        tcp: bool,
    },
    Bind {
        addr: SocketAddr,
        tcp: bool,
        path: Vec<Vec<u8>>,
    },
    Unbind,
    SetPath(Vec<Vec<u8>>),
    /// 計時改了：叫醒背景工作
    Wake,
}

/// 這次轉移用到的「現在」與亂數（純函式要的輸入）
#[derive(Debug, Clone, Copy)]
struct Now {
    at: Instant,
    ms: u64,
    /// 0..1 的亂數（提早心跳、心跳的 ±10%）
    rnd: f64,
}

impl Now {
    fn get() -> Now {
        let r = u64::from_le_bytes(random_bytes::<8>());
        Now {
            at: Instant::now(),
            ms: now_ms(),
            rnd: (r >> 11) as f64 / (1u64 << 53) as f64,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lerp(a: Duration, b: Duration, t: f64) -> Duration {
    if b <= a {
        return a;
    }
    a + (b - a).mul_f64(t.clamp(0.0, 1.0))
}

/// `at`（毫秒）是不是在 `now` 之前 `ms` 毫秒內
fn changed_within(at: Option<u64>, now: u64, ms: u64) -> bool {
    at.is_some_and(|t| now < t.saturating_add(ms))
}

fn short_fp(p: &[u8; 32]) -> String {
    fingerprint(p)
}

/// 登記的對象符不符合 `chainPin`（沒設定時一律符合；探測沒有公鑰時不符合）
fn reg_pin_ok(i: &Inner, p: &Probe) -> bool {
    p.public.is_some_and(|k| i.settings.pin_ok(&short_fp(&k)))
}

fn set_state(i: &mut Inner, st: State, reason: Option<Reason>) {
    if i.state != st || i.reason != reason {
        match (st, reason) {
            (State::Released, Some(r)) => info!("串接：解除（{}）", r.text()),
            (State::None, Some(r)) => info!("串接：回到未偵測（{}）", r.text()),
            _ => {}
        }
    }
    i.state = st;
    i.reason = reason;
}

/// 解除：拿掉綁定，排重試（`retry` = None：跟著下一次路徑檢查）
fn release(i: &mut Inner, reason: Reason, retry: Option<Duration>, now: Now) -> Vec<Io> {
    let mut io = Vec::new();
    if let Some(b) = i.bound.take() {
        note_direct_end(i, &b, reason, now);
        io.push(Io::Unbind);
    }
    set_state(i, State::Released, Some(reason));
    i.awaiting_return = reason == Reason::NoResponse;
    i.next_hb = None;
    i.hb_fail = 0;
    i.retry_at = retry.map(|d| now.at + d);
    i.retry_at_ms = retry.map(|d| now.ms + d.as_millis() as u64);
    io.push(Io::Wake);
    io
}

/// 直連閘道的綁定結束了（3.5.0 C2）：沒多久就因為沒回應／驗證不過而解除，記一次「直連失敗」，接下來一段時間
/// 不用直連（重新綁定時用經攔截，也不升級）：1 小時；連續 3 次之後每次 24 小時。維持夠久才中斷的不算（歸零）。
/// 這樣「經攔截 → 直連 → 失敗 → 經攔截 → 直連 …」最快一小時一輪、三輪之後一天一輪，不會來回切換
fn note_direct_end(i: &mut Inner, b: &Bound, reason: Reason, now: Now) {
    let Some(since) = b.direct_since else { return };
    if !matches!(reason, Reason::NoResponse | Reason::VerifyFailed) {
        return;
    }
    if now.at.saturating_duration_since(since) >= i.timing.direct_stable {
        i.direct.failures = 0;
        return;
    }
    i.direct.failures = i.direct.failures.saturating_add(1);
    let block = if i.direct.failures >= i.timing.direct_fail_limit {
        i.timing.direct_block_long
    } else {
        i.timing.direct_block
    };
    i.direct.blocked_until = Some(now.at + block);
    i.direct.blocked_until_ms = Some(now.ms + block.as_millis() as u64);
    i.direct.last_result = Some("direct-failed");
    warn!(
        "串接：直連閘道 {} 沒多久就中斷（連續第 {} 次），{} 分鐘內不用直連，重新串接時改經攔截",
        b.addr.ip(),
        i.direct.failures,
        block.as_secs().div_ceil(60)
    );
}

/// 經攔截綁定中、知道閘道、沒有被擋、離上次嘗試夠久：對閘道直連探測一次（3.5.0 C2）。
/// 一次嘗試只有一筆 CH TXT 查詢（沒回應再一筆）；先把下一次最早的時間記好，探測結果回來再依結果調整
fn upgrade_io(i: &mut Inner, now: Now) -> Option<Io> {
    if i.state != State::Chained {
        return None;
    }
    let b = i.bound.as_ref()?;
    if b.via != Via::Intercept {
        return None;
    }
    let g = i.view.as_ref()?.gateway.filter(|g| *g != b.addr)?;
    if i.direct.blocked(now) || i.direct.next_try.is_some_and(|t| now.at < t) {
        return None;
    }
    let tcp = b.tcp;
    i.direct.next_try = Some(now.at + i.timing.upgrade_every);
    i.direct.last_try_ms = Some(now.ms);
    Some(Io::ProbeGateway { addr: g, tcp })
}

/// 回到未偵測
fn to_none(i: &mut Inner, reason: Option<Reason>) -> Vec<Io> {
    let mut io = Vec::new();
    if i.bound.take().is_some() {
        io.push(Io::Unbind);
    }
    set_state(i, State::None, reason);
    i.next_hb = None;
    i.hb_fail = 0;
    i.registered = None;
    i.retry_at = None;
    i.retry_at_ms = None;
    i.backoff = None;
    i.unsupported_retried = false;
    i.awaiting_return = false;
    io
}

/// 抽查不通過後第一次重試前等多久（同一把金鑰再不通過就加倍，最多 [`AUDIT_RETRY_MAX`]；3.4.3）
const AUDIT_RETRY: Duration = Duration::from_secs(6 * 3600);
const AUDIT_RETRY_MAX: Duration = Duration::from_secs(24 * 3600);

fn next_backoff(i: &mut Inner) -> Duration {
    let d = match i.backoff {
        Some(b) => (b * 2).min(i.timing.retry_max),
        None => i.timing.retry_min,
    };
    i.backoff = Some(d);
    d
}

/// 串接中，但綁定的不是 `chainPin` 指定的那一台（設定改過）
fn pin_mismatch(i: &Inner) -> bool {
    i.state == State::Chained && i.bound.as_ref().is_some_and(|b| !i.settings.pin_ok(&short_fp(&b.public)))
}

/// 探測／驗證／心跳不能串接時的處理
fn reject(i: &mut Inner, r: Reason, now: Now) -> Vec<Io> {
    // 上游沒回應而解除之後的重試：還是沒有回應就維持 no-response，照退避繼續重試（規格 1.4、1.8：上游回來自動接回），
    // 不能變成 unsupported（那個只重試一次，之後要等 6 小時後的路徑檢查）
    let r = if r == Reason::Unsupported && i.awaiting_return {
        Reason::NoResponse
    } else {
        r
    };
    let retry = match r {
        Reason::Unsupported if !i.unsupported_retried => {
            i.unsupported_retried = true;
            Some(i.timing.retry_max)
        }
        // 金鑰等確認（3.5.3）：照退避重試（1～10 分鐘一次，一次只是一兩筆 CH TXT 查詢）。上游換回記住的金鑰就自動接回；
        // 使用者接受之後立刻重試（[`Client::accept_key`]）
        Reason::VerifyFailed | Reason::NoResponse | Reason::PinMismatch | Reason::KeyUnconfirmed => Some(next_backoff(i)),
        // 上游關了 allow_downstream：每 10 分鐘（加 0～20% 亂數）探測一次，上游重新開放後自動接回（3.4.2；
        // 以前要等下一次路徑檢查，最久 6 小時）。探測只是一筆 CH TXT 查詢
        Reason::NotAllowed => Some(i.timing.retry_max.mul_f64(1.0 + 0.2 * now.rnd)),
        // 加 0～50% 的亂數：兩台同時因迴圈解除時，不會在同一時間重試、再一次同時互相綁定
        Reason::Loop | Reason::TooDeep => Some(i.timing.retry_max.mul_f64(1.0 + 0.5 * now.rnd)),
        _ => None,
    };
    release(i, r, retry, now)
}

/// 開始探測（從 none／released 進 detected）
fn start_probe(i: &mut Inner) -> Vec<Io> {
    match i.view.as_ref().and_then(View::usable_hit) {
        Some((addr, tcp)) => {
            set_state(i, State::Detected, None);
            i.retry_at = None;
            i.retry_at_ms = None;
            vec![Io::Probe { addr, tcp }]
        }
        None => to_none(i, None),
    }
}

/// 狀態轉移（純函式：不做網路 IO；`own` = 自己的 kid）
fn step(i: &mut Inner, ev: Event, own: &[[u8; 8]], now: Now) -> Vec<Io> {
    match ev {
        Event::Disabled => {
            // 信任過的金鑰與等待確認的金鑰留著（3.5.3）：關掉再打開不等於重新信任
            i.probe = None;
            i.last_addr = None;
            i.direct = Direct::default();
            to_none(i, None)
        }
        // 抽查不通過：解除串接、改用自己的加密上游；10～15 分鐘後重試（同 loop，加亂數）
        Event::AuditFailed => {
            if i.state != State::Chained {
                return Vec::new();
            }
            // 同一把金鑰一再不通過：重試間隔 6、12、24 小時（最多 24 小時；以前固定 10～15 分鐘就重試，
            // 說謊的上游會讓下游無限次「串接、解除」）。換了金鑰重新算（3.4.3）
            let key = i.bound.as_ref().map(|b| b.public);
            i.audit_strikes = if key.is_some() && key == i.audit_key {
                i.audit_strikes + 1
            } else {
                1
            };
            i.audit_key = key;
            let retry = AUDIT_RETRY.saturating_mul(1 << (i.audit_strikes - 1).min(2)).min(AUDIT_RETRY_MAX);
            release(i, Reason::AuditFailed, Some(retry.mul_f64(1.0 + 0.1 * now.rnd)), now)
        }
        Event::Unhealthy => {
            if i.state != State::Chained {
                return Vec::new();
            }
            let retry = next_backoff(i).mul_f64(1.0 + 0.2 * now.rnd);
            release(i, Reason::NoResponse, Some(retry), now)
        }
        Event::WanChanged => {
            // 信任過的金鑰留著（3.5.3；以前換網路就忘掉、下一把一律自動信任）
            i.view = None;
            i.probe = None;
            i.last_addr = None;
            // 換了網路：直連失敗的紀錄不適用了
            i.direct = Direct::default();
            to_none(i, None)
        }
        Event::Report(v) => {
            // 閘道換了（或剛知道閘道）：升級探測的間隔重新算；直連失敗的紀錄留著（保守）
            if i.view.as_ref().and_then(|o| o.gateway) != v.gateway {
                i.direct.next_try = None;
                i.direct.probe_backoff = None;
            }
            i.view = Some(v.clone());
            if !i.settings.downstream_enabled() {
                i.probe = None;
                return to_none(i, None);
            }
            // 第 1 步：IPv4 的一般 DNS 被接走＋攔截者是黑潮
            let (Some(ver), Some(_)) = (v.kuroshio.clone(), v.usable_hit()) else {
                let was = i.bound.is_some() || i.state == State::Chained;
                i.probe = None;
                return to_none(i, was.then_some(Reason::Gone));
            };
            // 第 2 步：版本低於 3.4.0 不發挑戰
            if !proto::version_ok(&ver) {
                i.probe = None;
                return release(i, Reason::UpstreamTooOld, None, now);
            }
            // 第 3 步：攔截者竄改答案
            if v.tampered {
                return release(i, Reason::Tampered, None, now);
            }
            match i.state {
                // 串接中、綁的是經攔截、這次知道閘道了：試著改成直連（3.5.0 C2；以前什麼都不做，一直經攔截）
                State::Chained => upgrade_io(i, now).into_iter().collect(),
                State::Detected | State::Verifying => Vec::new(),
                State::None | State::Released => start_probe(i),
            }
        }
        Event::Probed(p) => {
            if i.state != State::Detected {
                return Vec::new();
            }
            let verdict = judge(&p, own);
            i.probe = Some(p);
            if let Err(r) = verdict {
                return reject(i, r, now);
            }
            let Some((addr, tcp)) = i.view.as_ref().and_then(View::usable_hit) else {
                return to_none(i, None);
            };
            set_state(i, State::Verifying, None);
            // 直連沒多久就失敗過：這段時間不試直連，綁經攔截（3.5.0 C2）
            let gateway = i
                .view
                .as_ref()
                .and_then(|v| v.gateway)
                .filter(|g| *g != addr && !i.direct.blocked(now));
            vec![Io::Verify { addr, tcp, gateway }]
        }
        Event::Verified { again, gateway } => {
            if i.state != State::Verifying {
                return Vec::new();
            }
            let first = i.probe.as_ref().and_then(|p| p.public);
            let verdict = judge(&again, own);
            let public = again.public;
            i.probe = Some(again.clone());
            if let Err(r) = verdict {
                return reject(i, r, now);
            }
            let (Some(public), true) = (public, public == first) else {
                warn!("串接：驗證時上游的公鑰跟探測時不同，不串接");
                return reject(i, Reason::VerifyFailed, now);
            };
            // 限定了上游的指紋（`chainPin`）：不符就不串接（3.4.3）
            if !i.settings.pin_ok(&short_fp(&public)) {
                warn!("串接：上游的指紋 {} 跟設定的 chainPin 不符，不串接", short_fp(&public));
                return reject(i, Reason::PinMismatch, now);
            }
            let Some((hit, tcp)) = i.view.as_ref().and_then(View::usable_hit) else {
                return to_none(i, None);
            };
            // 第一次見到上游黑潮：自動信任（零設定）。之後金鑰換了、又沒設 `chainPin`：不自動改綁（3.5.3）。
            // 暫停串接、用自己的加密上游（本來就會走的路），等使用者確認是自己換的才接受
            let known = i.trust.keys.contains(&public);
            let previous = i.trust.keys.first().copied();
            if let (false, None, Some(old)) = (known, &i.settings.pin, previous) {
                if i.trust.pending.map(|p| p.public) != Some(public) {
                    i.trust.pending = Some(PendingKey {
                        public,
                        previous: old,
                        at: now.ms,
                    });
                    i.trust_dirty = true;
                    warn!(
                        "串接：上游黑潮的金鑰換了（舊指紋 {}，新指紋 {}）：先暫停串接、用自己的加密上游；\
                         確認是你換的才接受（管理頁的串接區塊，或 kuroshio chain accept-key）",
                        short_fp(&old),
                        short_fp(&public)
                    );
                }
                return reject(i, Reason::KeyUnconfirmed, now);
            }
            let (addr, via) = match gateway {
                Some(b) if b.1.error.is_none() && b.1.public == Some(public) => (b.0, Via::Gateway),
                _ => (hit, Via::Intercept),
            };
            // 記住的金鑰以外的（只有設了 chainPin、指紋符合時會到這裡）：記下換過
            if let (false, Some(old)) = (known, previous) {
                i.key_changed_at = Some(now.ms);
                i.previous_fp = Some(short_fp(&old));
                warn!(
                    "串接：上游節點的金鑰換了（舊指紋 {}，新指紋 {}），符合設定的 chainPin，改綁新的金鑰",
                    short_fp(&old),
                    short_fp(&public)
                );
            }
            if i.trust.remember(public) {
                i.trust_dirty = true;
            }
            // 等待確認的金鑰：上游換回記住的金鑰（或 chainPin 選了它）就不用再確認
            if let Some(p) = i.trust.pending.take() {
                i.trust_dirty = true;
                if p.public != public {
                    warn!(
                        "串接：上游黑潮回到記住的金鑰（指紋 {}）；先前出現、沒有接受的金鑰（指紋 {}）不再等確認",
                        short_fp(&public),
                        short_fp(&p.public)
                    );
                }
            }
            i.backoff = None;
            i.unsupported_retried = false;
            i.awaiting_return = false;
            i.retry_at = None;
            i.retry_at_ms = None;
            i.hb_fail = 0;
            let tcp_ok = via == Via::Gateway || i.view.as_ref().is_some_and(|v| v.tcp_ok);
            i.last_addr = Some((addr, tcp, via));
            i.bound = Some(Bound {
                addr,
                tcp,
                via,
                tcp_ok,
                public,
                since_ms: now.ms,
                last_ok_ms: now.ms,
                failures: 0,
                via_nat: false,
                direct_since: (via == Via::Gateway).then_some(now.at),
            });
            set_state(i, State::Chained, None);
            // 5～15 秒後（隨機）提早做一次心跳：縮短兩台同時互相綁定時的迴圈時間
            i.next_hb = Some(now.at + lerp(i.timing.early_min, i.timing.early_max, now.rnd));
            info!(
                "串接：上游 {}（黑潮 {}，指紋 {}）驗證通過，開始串接{}",
                addr.ip(),
                again.version,
                short_fp(&public),
                if via == Via::Gateway { "" } else { "（經攔截）" }
            );
            vec![
                Io::Bind {
                    addr,
                    tcp,
                    path: again.path.clone(),
                },
                Io::Wake,
            ]
        }
        Event::HeartbeatDue => match (&i.state, &i.bound) {
            (State::Chained, Some(b)) => {
                i.next_hb = None;
                vec![Io::Heartbeat { addr: b.addr, tcp: b.tcp }]
            }
            _ => Vec::new(),
        },
        Event::Heartbeat(p) => {
            if i.state != State::Chained || i.bound.is_none() {
                return Vec::new();
            }
            // 沒有回應（或格式不對）：連續 fail_limit 次才解除
            if p.error.is_some() && !p.supported {
                i.hb_fail += 1;
                let limit = i.timing.fail_limit;
                let b = i.bound.as_mut().expect("檢查過");
                b.failures = i.hb_fail;
                if i.hb_fail >= limit {
                    warn!("串接：上游連續 {limit} 次沒有回應心跳，改用自己的加密上游");
                    return reject(i, Reason::NoResponse, now);
                }
                // 沒回應時不等整個心跳間隔，快一點確認
                i.next_hb = Some(now.at + i.timing.heartbeat.min(i.timing.retry_min));
                return vec![Io::Wake];
            }
            if p.error.is_some() {
                i.probe = Some(p);
                return reject(i, Reason::VerifyFailed, now);
            }
            let bound_pub = i.bound.as_ref().map(|b| b.public);
            if p.public != bound_pub {
                // 上游換了：立刻重新探測。新的金鑰不在信任清單裡、又沒設 chainPin 時等確認（3.5.3）
                warn!(
                    "串接：心跳回來的上游公鑰跟綁定的不同（{} → {}），重新驗證",
                    bound_pub.map(|b| short_fp(&b)).unwrap_or_default(),
                    p.fingerprint().unwrap_or_default()
                );
                let addr = i.bound.as_ref().map(|b| (b.addr, b.tcp));
                i.probe = Some(p);
                let mut io = release(i, Reason::UpstreamChanged, None, now);
                let target = i.view.as_ref().and_then(View::usable_hit).or(addr);
                if let Some((addr, tcp)) = target {
                    set_state(i, State::Detected, None);
                    io.push(Io::Probe { addr, tcp });
                }
                return io;
            }
            let verdict = judge(&p, own);
            let path = p.path.clone();
            let changed = i.probe.as_ref().map(|o| o.path != p.path).unwrap_or(true);
            i.probe = Some(p);
            if let Err(r) = verdict {
                return reject(i, r, now);
            }
            i.hb_fail = 0;
            let stable = i.timing.direct_stable;
            let mut settled = false;
            if let Some(b) = i.bound.as_mut() {
                b.last_ok_ms = now.ms;
                b.failures = 0;
                settled = b.direct_since.is_some_and(|t| now.at.saturating_duration_since(t) >= stable);
            }
            if settled {
                // 直連穩定了：之前的直連失敗不再算
                i.direct.failures = 0;
            }
            let jitter = i.timing.heartbeat.mul_f64(0.1);
            i.next_hb = Some(now.at + lerp(i.timing.heartbeat - jitter, i.timing.heartbeat + jitter, now.rnd));
            let mut io = vec![Io::Wake];
            if changed {
                io.push(Io::SetPath(path));
            }
            // 經攔截綁定中：心跳成功時順便看能不能改成直連閘道（有間隔下限）
            io.extend(upgrade_io(i, now));
            io
        }
        Event::GatewayProbeSkipped => {
            i.direct.next_try = Some(now.at + i.timing.retry_min);
            i.direct.last_result = Some("suspended");
            Vec::new()
        }
        Event::GatewayProbed(addr, p) => {
            // 結果回來時情況變了（已經解除、已經是直連、閘道換了、剛被擋）：不理
            let same = i.state == State::Chained
                && i.bound.as_ref().is_some_and(|b| b.via == Via::Intercept)
                && i.view.as_ref().and_then(|v| v.gateway) == Some(addr)
                && !i.direct.blocked(now);
            if !same {
                return Vec::new();
            }
            let bound_pub = i.bound.as_ref().map(|b| b.public);
            // 跟初次綁定同一個標準：簽章驗證通過、同一把金鑰（＝同一台上游）、allow、鏈上沒有自己、不會太深、chainPin
            let why = if p.error.is_some() || p.public.is_none() {
                Some(if p.supported { "verify-failed" } else { "no-response" })
            } else if p.public != bound_pub {
                Some("other-key")
            } else if let Err(r) = judge(&p, own) {
                Some(r.code())
            } else if !p.public.is_some_and(|k| i.settings.pin_ok(&short_fp(&k))) {
                Some("pin-mismatch")
            } else {
                None
            };
            if let Some(why) = why {
                // 閘道不是那台上游（兩層 NAT、攔截者在更上游）或沒回應：維持經攔截，什麼都不改。
                // 下一次嘗試的間隔加倍（10 分鐘 → … → 6 小時），不對同一台一直發
                let d = match i.direct.probe_backoff {
                    Some(b) => (b * 2).min(i.timing.upgrade_every_max),
                    None => i.timing.upgrade_every,
                }
                .max(i.timing.upgrade_every);
                i.direct.probe_backoff = Some(d);
                i.direct.next_try = Some(now.at + d);
                if i.direct.last_result != Some(why) {
                    info!("串接：閘道 {} 不能直連（{why}），維持經攔截", addr.ip());
                }
                i.direct.last_result = Some(why);
                return Vec::new();
            }
            // 驗證通過才換：同一台上游、只換位址，串接沒有中斷（`since`、公鑰、心跳的計時都不動）
            let path = p.path.clone();
            let Some(b) = i.bound.as_mut() else { return Vec::new() };
            let (old, tcp) = (b.addr, b.tcp);
            b.addr = addr;
            b.via = Via::Gateway;
            b.tcp_ok = true;
            b.direct_since = Some(now.at);
            i.last_addr = Some((addr, tcp, Via::Gateway));
            i.probe = Some(p);
            i.direct.probe_backoff = None;
            i.direct.last_result = Some("upgraded");
            i.direct.upgraded_at_ms = Some(now.ms);
            info!(
                "串接：閘道 {} 就是同一台上游黑潮（指紋相同），從經攔截（{}）改成直連閘道",
                addr.ip(),
                old.ip()
            );
            vec![Io::Bind { addr, tcp, path }, Io::Wake]
        }
        Event::Retry => {
            i.retry_at = None;
            i.retry_at_ms = None;
            if i.state != State::Released || !i.settings.downstream_enabled() {
                return Vec::new();
            }
            start_probe(i)
        }
    }
}

// ---------------- Client ----------------

pub struct Client {
    key: Arc<NodeKey>,
    inner: Mutex<Inner>,
    mgr: Mutex<Weak<Manager>>,
    responder: Mutex<Option<Weak<Responder>>>,
    /// 計時改了、或串接上游連續失敗：叫醒背景工作
    wake: Notify,
    /// 同一時間只跑一個流程（路徑檢查之後的探測、心跳、重試）
    run: tokio::sync::Mutex<()>,
    /// 背景工作的代數：每一輪 runtime 呼叫一次 spawn，舊的那個看到代數變了就結束
    generation: AtomicU32,
    /// 「直連閘道」的覆寫（測試用；None = 用路徑檢查讀到的預設閘道）
    gateway_override: Mutex<Option<Option<SocketAddr>>>,
    /// 狀態改變時的回呼（WP5 的共用結果：串接解除時檢查資料新不新鮮、叫醒同步）
    on_change: Mutex<Vec<StateFn>>,
    /// 信任的上游金鑰存在哪（[`TRUST_FILE`]；還沒設定時不寫檔，測試用）
    trust_file: Mutex<Option<std::path::PathBuf>>,
}

/// 狀態改變的回呼：（原本的狀態，新的狀態）。不拿著狀態的鎖呼叫
pub type StateFn = Arc<dyn Fn(State, State) + Send + Sync>;

impl Client {
    pub fn new(settings: ChainSettings, key: Arc<NodeKey>, timing: Timing) -> Arc<Client> {
        Arc::new(Client {
            key,
            inner: Mutex::new(Inner::new(settings, timing)),
            mgr: Mutex::new(Weak::new()),
            responder: Mutex::new(None),
            wake: Notify::new(),
            run: tokio::sync::Mutex::new(()),
            generation: AtomicU32::new(0),
            gateway_override: Mutex::new(None),
            on_change: Mutex::new(Vec::new()),
            trust_file: Mutex::new(None),
        })
    }

    /// 信任的上游金鑰存在哪（快照目錄的 [`TRUST_FILE`]；3.5.3）。第一次設定（或換了位置）時讀檔，
    /// 之後以記憶體裡的為準（重新載入設定不重讀）
    pub fn set_trust_file(&self, path: std::path::PathBuf) {
        let mut f = self.trust_file.lock().unwrap();
        if f.as_ref() == Some(&path) {
            return;
        }
        let trust = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .map(|v| Trust::from_json(&v))
            .unwrap_or_default();
        if let Some(p) = trust.pending {
            warn!(
                "串接：上游黑潮的金鑰換了、還在等確認（新指紋 {}）：確認是你換的才接受（管理頁的串接區塊，或 kuroshio chain accept-key）",
                short_fp(&p.public)
            );
        }
        let mut i = self.inner.lock().unwrap();
        i.trust = trust;
        i.trust_dirty = false;
        *f = Some(path);
    }

    /// `trust` 改過就寫檔（只有第一次信任、換了金鑰、接受、等待確認的金鑰出現或消失時；很少）
    fn save_trust(&self) {
        let v = {
            let mut i = self.inner.lock().unwrap();
            if !i.trust_dirty {
                return;
            }
            i.trust_dirty = false;
            i.trust.to_json()
        };
        let Some(path) = self.trust_file.lock().unwrap().clone() else {
            return;
        };
        let body = serde_json::to_vec(&v).unwrap_or_default();
        if let Err(e) = crate::persist::write_atomic(&path, &body) {
            warn!("串接：信任的上游金鑰寫不進 {}：{e}", path.display());
        }
    }

    /// 接受等待確認的上游金鑰（3.5.3；管理頁的按鈕、`kuroshio chain accept-key`）。`fp`：要接受的指紋
    /// （給了就要跟等待確認的那一把相同，避免按下去時已經換成別把）。接受之後記住新的金鑰、立刻重新串接；
    /// 跟以前自動改綁一樣，24 小時內先不收上游的共用資料
    pub fn accept_key(&self, fp: Option<&str>) -> Result<Value, String> {
        let accepted = {
            let mut i = self.inner.lock().unwrap();
            let Some(p) = i.trust.pending else {
                return Err("沒有等待確認的上游金鑰".into());
            };
            let want = short_fp(&p.public);
            if let Some(f) = fp.map(str::trim).filter(|f| !f.is_empty()) {
                if kuroshio_config::chain::normalize_fp(f) != kuroshio_config::chain::normalize_fp(&want) {
                    return Err(format!("指紋不符：等待確認的是 {want}"));
                }
            }
            let now = now_ms();
            i.trust.pending = None;
            i.trust.remember(p.public);
            i.trust_dirty = true;
            i.key_changed_at = Some(now);
            i.previous_fp = Some(short_fp(&p.previous));
            if i.state == State::Released && i.reason == Some(Reason::KeyUnconfirmed) {
                i.backoff = None;
                i.retry_at = Some(Instant::now());
                i.retry_at_ms = Some(now);
            }
            info!(
                "串接：接受上游黑潮的新金鑰（指紋 {want}，舊指紋 {}），重新串接",
                short_fp(&p.previous)
            );
            want
        };
        self.save_trust();
        self.wake.notify_one();
        Ok(json!({ "ok": true, "fingerprint": accepted }))
    }

    /// 狀態改變時呼叫 `f`（狀態離開 `Chained`、進入 `Chained` 等；同一個狀態換原因不算）
    pub fn on_state_change(&self, f: StateFn) {
        self.on_change.lock().unwrap().push(f);
    }

    fn changed(&self, from: State) {
        let to = self.inner.lock().unwrap().state;
        if to != from {
            let fs = self.on_change.lock().unwrap().clone();
            for f in fs {
                f(from, to);
            }
        }
    }

    /// 驗證時「直連閘道」的位址覆寫：`Some(None)` = 沒有閘道；`Some(Some(位址))` = 用這個（含埠，不檢查私有位址）；
    /// `None` = 用路徑檢查讀到的預設閘道（私有位址才試、埠 53）。給 `KUROSHIO_PATH_TARGETS` 與測試用
    pub fn set_gateway_override(&self, g: Option<Option<SocketAddr>>) {
        *self.gateway_override.lock().unwrap() = g;
    }

    fn manager(&self) -> Option<Arc<Manager>> {
        self.mgr.lock().unwrap().upgrade()
    }

    fn responder(&self) -> Option<Arc<Responder>> {
        self.responder.lock().unwrap().as_ref().and_then(Weak::upgrade)
    }

    /// 新的一輪：換設定、接上新的 Manager 與 Responder；原本是 Chained 就立刻把綁定接回去。
    /// chain 關著 → 回到 None、清掉綁定
    pub fn attach(self: &Arc<Self>, settings: ChainSettings, mgr: &Arc<Manager>, responder: Option<&Arc<Responder>>) {
        for w in &settings.warnings {
            warn!("設定：{w}");
        }
        *self.mgr.lock().unwrap() = Arc::downgrade(mgr);
        *self.responder.lock().unwrap() = responder.map(Arc::downgrade);
        {
            let me = Arc::downgrade(self);
            mgr.on_chain_trouble(Arc::new(move |trips| {
                if let Some(c) = me.upgrade() {
                    c.trouble(trips);
                }
            }));
        }
        let enabled = settings.downstream_enabled();
        let before = self.inner.lock().unwrap().state;
        let (io, rebind) = {
            let mut i = self.inner.lock().unwrap();
            i.settings = settings;
            if !enabled {
                (step(&mut i, Event::Disabled, &[], Now::get()), None)
            } else if pin_mismatch(&i) {
                // 使用者改了 chainPin，現在綁定的不是指定的那一台：馬上解除（3.7.2；以前要等下次斷線才檢查）
                warn!("串接：目前的上游黑潮跟 chainPin 指定的不同，解除串接");
                (reject(&mut i, Reason::PinMismatch, Now::get()), None)
            } else if let (State::Chained, Some(b)) = (i.state, &i.bound) {
                let path = i.probe.as_ref().map(|p| p.path.clone()).unwrap_or_default();
                let r = (b.addr, b.tcp, path);
                // 接回後在背景做一次心跳
                i.next_hb = Some(Instant::now());
                (vec![Io::Wake], Some(r))
            } else {
                (Vec::new(), None)
            }
        };
        if let Some((addr, tcp, path)) = rebind {
            self.bind(addr, tcp, path);
        }
        self.exec_sync(io);
        self.changed(before);
    }

    fn bind(&self, addr: SocketAddr, tcp: bool, path: Vec<Vec<u8>>) {
        let spec = format!("{}://{addr}", if tcp { "tcp" } else { "udp" });
        match Upstream::parse(&spec) {
            Ok(u) => {
                if let Some(m) = self.manager() {
                    m.set_chain(Some(u));
                }
            }
            Err(e) => warn!("串接：無法設定上游 {spec}：{e}"),
        }
        if let Some(r) = self.responder() {
            r.set_upstream_path(Some(path));
        }
    }

    fn unbind(&self) {
        if let Some(m) = self.manager() {
            m.set_chain(None);
        }
        if let Some(r) = self.responder() {
            r.set_upstream_path(None);
        }
    }

    /// 不需要網路的 Io
    fn exec_sync(&self, io: Vec<Io>) {
        for x in io {
            match x {
                Io::Bind { addr, tcp, path } => self.bind(addr, tcp, path),
                Io::Unbind => self.unbind(),
                Io::SetPath(p) => {
                    if let Some(r) = self.responder() {
                        r.set_upstream_path(Some(p));
                    }
                }
                Io::Wake => self.wake.notify_one(),
                Io::Probe { .. } | Io::Verify { .. } | Io::Heartbeat { .. } | Io::ProbeGateway { .. } => {
                    debug_assert!(false, "需要網路的 Io 不能在這裡執行")
                }
            }
        }
    }

    /// 執行一個事件，以及它引起的探測、驗證、心跳（拿著 `run`，不拿著狀態的鎖做 IO）
    async fn drive(self: &Arc<Self>, ev: Event) {
        let _run = self.run.lock().await;
        let ask = self.inner.lock().unwrap().timing.ask;
        let mut queue = vec![ev];
        while let Some(ev) = queue.pop() {
            let own = self.key.own_kids();
            let (io, before) = {
                let mut i = self.inner.lock().unwrap();
                let before = i.state;
                (step(&mut i, ev, &own, Now::get()), before)
            };
            self.changed(before);
            for x in io {
                match x {
                    Io::Probe { addr, tcp } => queue.push(Event::Probed(probe(addr, tcp, ask).await)),
                    Io::Verify { addr, tcp, gateway } => {
                        let again = probe(addr, tcp, ask).await;
                        let gw = match gateway {
                            Some(g) if again.error.is_none() => Some(Box::new((g, probe(g, tcp, ask).await))),
                            _ => None,
                        };
                        queue.push(Event::Verified { again, gateway: gw });
                    }
                    Io::Heartbeat { addr, tcp } => queue.push(Event::Heartbeat(probe(addr, tcp, ask).await)),
                    Io::ProbeGateway { addr, tcp } => {
                        // 串接上游正在暫停（查詢連續失敗）：這時候不換位址、不發探測，等它穩定再試
                        if self.manager().is_some_and(|m| m.chain_suspended()) {
                            queue.push(Event::GatewayProbeSkipped);
                        } else {
                            queue.push(Event::GatewayProbed(addr, probe(addr, tcp, ask).await));
                        }
                    }
                    Io::Bind { addr, tcp, path } => {
                        self.bind(addr, tcp, path);
                        self.note_nat();
                    }
                    other => self.exec_sync(vec![other]),
                }
            }
        }
        self.save_trust();
        // 探測、驗證、心跳之後登記（條件不符時不發任何查詢）
        self.register().await;
    }

    /// 送出登記（規格 4.2）：狀態在 detected 之後、最近一次探測驗證通過、`allow = true` 而且 `caps` 有 `reg`、
    /// 自己的 `chain` 開著。回應用探測到（或綁定）的上游公鑰驗 `regack`。失敗只記在狀態裡，不影響串接
    pub async fn register(&self) -> Option<RegAck> {
        let (addr, tcp, probe, ask) = {
            let i = self.inner.lock().unwrap();
            // 上游沒回應、攔截者竄改答案：不登記（上游不在、或不是可以信任的路徑）
            if !i.settings.downstream_enabled() || i.state == State::None || matches!(i.reason, Some(Reason::Tampered | Reason::NoResponse))
            {
                return None;
            }
            let p = i.probe.clone()?;
            if p.error.is_some() || !p.allow || !p.caps.iter().any(|c| c == "reg") || p.public.is_none() || p.kid.is_none() {
                return None;
            }
            // 設了 `chainPin`、上游的指紋不符：不登記（主機名稱只給鎖定的那一台；3.4.4，3.4.3 複驗 G5）
            if !reg_pin_ok(&i, &p) {
                return None;
            }
            // 金鑰等確認中：不向還沒確認的那一台登記（3.5.3）
            if i.reason == Some(Reason::KeyUnconfirmed) || i.trust.pending.is_some_and(|k| Some(k.public) == p.public) {
                return None;
            }
            // 綁定中用綁定的位址；還沒綁定（或中斷）用攔截命中的保留位址。TCP 可用就走 TCP（登記封包比較大）
            let (addr, tcp) = match &i.bound {
                Some(b) => (b.addr, b.tcp || b.tcp_ok),
                None => {
                    let v = i.view.as_ref()?;
                    let (a, tcp_only) = v.usable_hit()?;
                    (a, tcp_only || v.tcp_ok)
                }
            };
            (addr, tcp, p, i.timing.ask)
        };
        let names = self.manager().map(|m| upstream_hostnames(&m)).unwrap_or_default();
        let n = names.len();
        let res = self.send_reg(addr, tcp, &probe, names, ask).await;
        let at = now_ms();
        let mut i = self.inner.lock().unwrap();
        // 登記期間設定關掉或回到未偵測：結果不記
        if i.state == State::None {
            return None;
        }
        match res {
            Ok(ack) => {
                if !i.registered.as_ref().is_some_and(|r| r.ok) {
                    info!("串接：已向上游黑潮登記（{n} 個主機名稱，{} 秒有效）", ack.ttl);
                }
                i.registered = Some(Registered {
                    ok: true,
                    at,
                    expires_at: Some(at + u64::from(ack.ttl) * 1000),
                    names: n,
                    error: None,
                });
                Some(ack)
            }
            Err(e) => {
                if i.registered.as_ref().is_none_or(|r| r.ok) {
                    warn!("串接：向上游黑潮登記失敗：{e}");
                }
                i.registered = Some(Registered {
                    ok: false,
                    at,
                    expires_at: None,
                    names: n,
                    error: Some(e),
                });
                None
            }
        }
    }

    async fn send_reg(&self, addr: SocketAddr, tcp: bool, p: &Probe, names: Vec<String>, ask: Duration) -> Result<RegAck, String> {
        let (Some(up_pub), Some(up_kid)) = (p.public, p.kid) else {
            return Err("沒有上游的公鑰".into());
        };
        // 這時才讀（或建立）自己的節點金鑰
        let key = self.key.get().map_err(|e| format!("讀不到也建立不了節點金鑰：{e:#}"))?;
        let local = p.peer.parse::<IpAddr>().is_ok_and(is_local_addr);
        let body = proto::RegBody {
            v: proto::PROTO,
            t: "reg".into(),
            up: up_kid.to_vec(),
            tok: p.tok.clone(),
            peer: p.peer.clone(),
            kid: key.kid.to_vec(),
            public: key.public.to_vec(),
            app: env!("CARGO_PKG_VERSION").into(),
            names,
            local,
        };
        let sealed = proto::seal(&key, "reg", to_cbor(&body));
        let r = kuroshio_net::path::chaos_txt(addr, proto::REG_NAME, tcp, Some((proto::OPT_CODE, sealed)), ask)
            .await
            .map_err(|e| format!("上游沒有回應登記（{e:#}）"))?;
        if r.rcode != 0 {
            return Err(format!("上游拒絕登記（rcode {}）", r.rcode));
        }
        let txt = r.txt.ok_or("登記的回應裡沒有資料")?;
        let b = proto::open(&txt, "regack", &up_pub).map_err(|e| format!("登記的回應驗不過（{e:#}）"))?;
        let ack: RegAck = from_cbor(&b).map_err(|_| "登記的回應格式不對".to_string())?;
        if ack.t != "regack" || ack.kid.as_slice() != key.kid {
            return Err("登記的回應不是給這台的".into());
        }
        Ok(ack)
    }

    /// 上游看到的位址是不是自己某張網卡的位址（否 = 中間有 NAT）
    fn note_nat(&self) {
        let peer = self
            .inner
            .lock()
            .unwrap()
            .probe
            .as_ref()
            .and_then(|p| p.peer.parse::<IpAddr>().ok());
        let Some(peer) = peer else { return };
        let local = is_local_addr(peer);
        if let Some(b) = self.inner.lock().unwrap().bound.as_mut() {
            b.via_nat = !local;
        }
    }

    fn view_of(&self, r: &Report) -> View {
        let gw_override = *self.gateway_override.lock().unwrap();
        let gateway = match gw_override {
            Some(g) => g,
            None => r
                .gateway
                .filter(|g| match g {
                    IpAddr::V4(v) => v.is_private(),
                    IpAddr::V6(v) => (v.segments()[0] & 0xfe00) == 0xfc00,
                })
                .map(|g| SocketAddr::new(g, 53)),
        };
        View {
            intercepted: r.plain_v4.intercepted(),
            kuroshio: match &r.interceptor {
                // 路徑檢查已經整理過（`kuroshio_net::path`）；報告也可能來自別處，這裡再整理一次（3.6.0 F1）
                Some(Interceptor::Kuroshio(v)) => Some(super::clean_version(v)),
                _ => None,
            },
            tampered: (!r.tampered.is_empty() && r.tampered.iter().any(|t| t.via == "interceptor"))
                || (!r.nx_rewrite.is_empty() && r.nx_via.as_deref() == Some("interceptor")),
            hit: r.hit.map(|a| (a, r.hit_tcp)),
            tcp_ok: r.plain_v4.tcp,
            gateway,
            gateway_ip: r.gateway,
        }
    }

    /// 路徑檢查做完之後呼叫（規格 1.5 的第 1～6 步，通過就接著驗證、綁定）
    pub async fn on_path_report(self: &Arc<Self>, r: &Report) {
        let v = self.view_of(r);
        self.drive(Event::Report(v)).await;
    }

    /// 抽查上游給的答案不通過（`chain::audit`）：解除串接，稍後重試
    pub fn audit_failed(&self) {
        let (io, before) = {
            let mut i = self.inner.lock().unwrap();
            let before = i.state;
            (step(&mut i, Event::AuditFailed, &[], Now::get()), before)
        };
        self.exec_sync(io);
        self.changed(before);
    }

    pub fn on_wan_changed(&self) {
        let (io, before) = {
            let mut i = self.inner.lock().unwrap();
            let before = i.state;
            (step(&mut i, Event::WanChanged, &[], Now::get()), before)
        };
        self.exec_sync(io);
        self.changed(before);
    }

    /// 串接上游連續失敗（解析流程）：立刻補一次心跳
    /// 上游黑潮的查詢連續失敗、暫停了第 `trips` 次：立刻補一次心跳；暫停太多次（心跳正常、查詢卻一直失敗）
    /// 就解除串接，照退避重試（3.4.3）
    fn trouble(&self, trips: u32) {
        if trips >= crate::upstreams::CHAIN_RELEASE_TRIPS {
            let (io, before) = {
                let mut i = self.inner.lock().unwrap();
                let before = i.state;
                (step(&mut i, Event::Unhealthy, &[], Now::get()), before)
            };
            if !io.is_empty() {
                warn!("串接：上游黑潮的查詢一直失敗（暫停 {trips} 次），解除串接，改用自己的上游");
            }
            self.exec_sync(io);
            self.changed(before);
            return;
        }
        let mut i = self.inner.lock().unwrap();
        if i.state == State::Chained {
            i.next_hb = Some(Instant::now());
            drop(i);
            self.wake.notify_one();
        }
    }

    pub fn state(&self) -> (State, Option<Reason>) {
        let i = self.inner.lock().unwrap();
        (i.state, i.reason)
    }

    pub fn is_chained(&self) -> bool {
        self.inner.lock().unwrap().state == State::Chained
    }

    /// 下游的 `chain` 開著
    pub fn downstream_enabled(&self) -> bool {
        self.inner.lock().unwrap().settings.downstream_enabled()
    }

    /// 綁定中的上游公鑰（WP5 驗清單用）
    /// 上游的金鑰在 `ms` 毫秒內換過（3.4.3：換了之後 24 小時內不收共用資料）
    pub fn key_changed_within(&self, ms: u64) -> bool {
        changed_within(self.inner.lock().unwrap().key_changed_at, kuroshio_community::util::now_ms(), ms)
    }

    pub fn bound_key(&self) -> Option<[u8; 32]> {
        self.inner.lock().unwrap().bound.as_ref().map(|b| b.public)
    }

    /// 綁定位址；第二個值 = TCP 可用（直連閘道一定可以；經攔截時看 TCP 的一般 DNS 有沒有被接走）
    pub fn bound_addr(&self) -> Option<(SocketAddr, bool)> {
        self.inner.lock().unwrap().bound.as_ref().map(|b| (b.addr, b.tcp_ok))
    }

    /// 最近一次探測／驗證／心跳的結果（WP6 登記用：tok、peer）
    pub fn last_probe(&self) -> Option<Probe> {
        self.inner.lock().unwrap().probe.clone()
    }

    /// 「上游黑潮」在狀態文字裡的寫法
    fn upstream_phrase(i: &Inner) -> String {
        match &i.bound {
            Some(b) if b.via == Via::Gateway => format!("上游 {}", b.addr.ip()),
            _ => match i.view.as_ref().and_then(|v| v.gateway_ip) {
                // 經攔截時接走查詢的不一定是閘道本身（兩層 NAT），不要寫成「上游 <閘道>」
                Some(g) => format!("上游黑潮（經攔截，閘道 {g} 或更上游）"),
                None => "上游黑潮".to_string(),
            },
        }
    }

    fn version_of(i: &Inner) -> String {
        i.probe
            .as_ref()
            .map(|p| p.version.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| i.view.as_ref().and_then(|v| v.kuroshio.clone()))
            .unwrap_or_else(|| "?".into())
    }

    fn text(i: &Inner, now_ms: u64) -> String {
        let sees_kuroshio = i.view.as_ref().is_some_and(|v| v.kuroshio.is_some() && v.usable_hit().is_some());
        if !i.settings.chain {
            return if sees_kuroshio {
                "已關閉串接（chain 關閉）：把上游黑潮當成一般的 DNS 攔截，自己做評測，會重複使用網路".into()
            } else {
                "已關閉串接（chain 關閉）".into()
            };
        }
        if !i.settings.path_check {
            return "路徑檢查關閉（path_check 0）：沒有偵測來源，不辨識上游黑潮".into();
        }
        let ver = Self::version_of(i);
        match (i.state, i.reason) {
            (State::Chained, _) => {
                let up = Self::upstream_phrase(i);
                match i.key_changed_at.filter(|t| now_ms < t + KEY_CHANGE_WARN_MS) {
                    Some(t) => format!(
                        "串接中：{up}（黑潮 {ver}）；上游節點的金鑰換過（{}，已接受），24 小時內先不收上游的共用資料",
                        kuroshio_jobs::time::fmt_date_time(t)
                    ),
                    None => format!("串接中：{up}（黑潮 {ver}），評測結果與 CDN 節點由上游提供"),
                }
            }
            (State::Detected, _) => format!("偵測到上游黑潮 {ver}：驗證身分中"),
            (State::Verifying, _) => format!("上游黑潮 {ver}：驗證通過，做最後確認中"),
            (State::Released, Some(Reason::NotAllowed)) => {
                format!("上游黑潮 {ver} 不提供資料（allow_downstream 關閉）：自己做評測，會重複使用網路；每 10 分鐘確認一次，上游重新開放就自動接回")
            }
            (State::Released, Some(Reason::UpstreamTooOld)) => format!("上游黑潮 {ver} 不支援串接（需要 3.4.0 以上）"),
            (State::Released, Some(Reason::NoResponse)) => "串接中斷：上游沒有回應，暫時用自己的加密上游".into(),
            (State::Released, Some(Reason::Unsupported)) => {
                format!("上游黑潮 {ver} 沒有回應串接查詢：不串接，自己做評測")
            }
            (State::Released, Some(Reason::VerifyFailed)) => "上游黑潮的身分驗證失敗（簽章不對）：不串接，用自己的上游".into(),
            (State::Released, Some(Reason::PinMismatch)) => {
                "不串接：上游黑潮的指紋跟設定的 chainPin 不符（設定鎖定的是別台），用自己的上游".into()
            }
            (State::Released, Some(Reason::UpstreamChanged)) => "上游節點的金鑰換了：重新驗證中".into(),
            (State::Released, Some(Reason::KeyUnconfirmed)) => match i.trust.pending {
                Some(p) => format!(
                    "暫停串接：上游黑潮的金鑰換了（舊指紋 {}，新指紋 {}），確認是你換的才接受；在那之前用自己的加密上游",
                    short_fp(&p.previous),
                    short_fp(&p.public)
                ),
                None => "暫停串接：上游黑潮的金鑰換了，等你確認；在那之前用自己的加密上游".into(),
            },
            (State::Released, Some(Reason::Loop)) => "不串接：上游的串接鏈裡有這台（會形成迴圈）".into(),
            (State::Released, Some(Reason::TooDeep)) => "不串接：上游的串接已經有 4 層（超過上限）".into(),
            (State::Released, Some(Reason::Tampered)) => "不串接：攔截者竄改答案，用自己的加密上游".into(),
            (State::Released, Some(Reason::AuditFailed)) => {
                "暫停串接：抽查上游給的答案不通過（憑證不符，自己的上游正常），先用自己的加密上游，稍後重試".into()
            }
            _ => "沒有偵測到上游黑潮".into(),
        }
    }

    fn upstream_json(i: &Inner) -> Value {
        let Some(p) = &i.probe else {
            return Value::Null;
        };
        let ids = |v: &[Vec<u8>]| v.iter().map(|k| hex(k)).collect::<Vec<_>>();
        let (address, proto, via) = match &i.bound {
            Some(b) => (
                Value::from(b.addr.ip().to_string()),
                Value::from(if b.tcp { "tcp" } else { "udp" }),
                Value::from(if b.via == Via::Gateway { "gateway" } else { "intercept" }),
            ),
            // 沒有綁定（解除、驗證中）：顯示真正的上游位址。探測用的是保留位址（例如 192.0.2.1，被上游接走），
            // 不是上游本身的位址（3.4.2）。依序：最近一次綁定的位址 → 預設閘道 → 才是保留位址（標成經攔截）
            None => {
                let hit = i.view.as_ref().and_then(View::usable_hit);
                let gw = i.view.as_ref().and_then(|v| v.gateway_ip);
                match (i.last_addr, gw, hit) {
                    (Some((a, tcp, via)), _, _) => (
                        Value::from(a.ip().to_string()),
                        Value::from(if tcp { "tcp" } else { "udp" }),
                        Value::from(if via == Via::Gateway { "gateway" } else { "intercept" }),
                    ),
                    (None, Some(g), Some((_, tcp))) => (
                        Value::from(g.to_string()),
                        Value::from(if tcp { "tcp" } else { "udp" }),
                        Value::Null,
                    ),
                    (None, _, Some((a, tcp))) => (
                        Value::from(a.ip().to_string()),
                        Value::from(if tcp { "tcp" } else { "udp" }),
                        Value::from("intercept"),
                    ),
                    _ => (Value::Null, Value::Null, Value::Null),
                }
            }
        };
        let b = i.bound.as_ref();
        json!({
            "address": address, "proto": proto, "via": via,
            "version": (!p.version.is_empty()).then(|| p.version.clone()),
            "nodeId": p.kid.map(|k| hex(&k)),
            "fingerprint": p.fingerprint(),
            "allowDownstream": p.error.is_none().then_some(p.allow),
            "caps": p.caps,
            "path": ids(&p.path),
            "depth": p.path.len() + 1,
            "viaNat": b.map(|b| b.via_nat),
            "since": b.map(|b| b.since_ms),
            "lastOkAt": b.map(|b| b.last_ok_ms),
            "failures": b.map(|b| b.failures).unwrap_or(i.hb_fail),
            "keyChangedAt": i.key_changed_at,
            "previousFingerprint": i.previous_fp,
            "registered": i.registered.as_ref().map(Registered::json),
            "direct": i.direct.json(),
            // 3.5.3：經攔截綁定、沒設 chainPin：攔截的人換成別台也只能靠第一次的信任與答案抽查，建議鎖定指紋或改成直連
            "hint": (i.state == State::Chained && b.is_some_and(|b| b.via == Via::Intercept) && i.settings.pin.is_none())
                .then_some(INTERCEPT_HINT),
            "error": p.error,
        })
    }

    /// 規格 1.10 的 `chain`（`shared` 是共用結果的同步、`serving` 是上游角色）
    pub fn status_json(&self) -> Value {
        let suspended = self.manager().is_some_and(|m| m.chain_suspended());
        // 這兩個會回頭問狀態機（拿狀態的鎖）：先算好
        let shared = crate::chain::share::shared_json();
        let serving = self.responder().map(|r| r.serving_json()).unwrap_or(Value::Null);
        // 自己（3.5.0 E13）：畫拓樸圖時跟 `upstream.path`、別台的 `downstreams[].nodeId` 對起來。
        // `chain` 關著、回應器沒有建立時也給（不會為了這個建立金鑰檔：還沒有金鑰時 nodeId 是 null）
        let (node_id, fp) = (self.key.node_id(), self.key.fingerprint());
        let i = self.inner.lock().unwrap();
        let now = now_ms();
        let depth = match (&i.probe, &i.bound) {
            (Some(p), Some(_)) if i.settings.chain => p.path.len() + 1,
            _ => 1,
        };
        json!({
            "self": { "nodeId": node_id, "fingerprint": fp, "version": env!("CARGO_PKG_VERSION"), "depth": depth },
            "enabled": i.settings.chain,
            "state": i.state.code(),
            "reason": i.reason.map(Reason::code),
            "text": Self::text(&i, now),
            "upstream": if i.settings.chain { Self::upstream_json(&i) } else { Value::Null },
            "backupActive": suspended || (i.state == State::Released && i.reason == Some(Reason::NoResponse)),
            "retryAt": i.retry_at_ms,
            // 3.5.3：上游黑潮的金鑰換了、等確認（`POST /api/chain/accept-key?fp=指紋` 接受）
            "pendingKey": match (i.settings.chain, i.trust.pending) {
                (true, Some(p)) => json!({
                    "fingerprint": short_fp(&p.public), "previousFingerprint": short_fp(&p.previous), "at": p.at,
                }),
                _ => Value::Null,
            },
            "trustedKeys": i.trust.keys.len(),
            "shared": if i.settings.chain { shared } else { Value::Null },
            "serving": serving,
        })
    }

    /// `network.path.interceptor.chain`（還沒探測過、或 chain 關著是 null）
    pub fn interceptor_json(&self) -> Value {
        let i = self.inner.lock().unwrap();
        if !i.settings.downstream_enabled() {
            return Value::Null;
        }
        match &i.probe {
            None => Value::Null,
            Some(p) => json!({
                "supported": p.supported,
                "allowDownstream": p.error.is_none() && p.allow,
                "nodeId": p.kid.map(|k| hex(&k)),
                "fingerprint": p.fingerprint(),
                "caps": p.caps,
                "error": p.error,
            }),
        }
    }

    /// 上游公鑰換過、24 小時內：給 /api/status.warnings 的一行；否則 None
    pub fn key_change_warning(&self, now_ms: u64) -> Option<String> {
        let i = self.inner.lock().unwrap();
        let t = i.key_changed_at.filter(|t| now_ms < t + KEY_CHANGE_WARN_MS)?;
        Some(format!(
            "串接：上游節點的金鑰換過（{}，舊指紋 {}）：已接受新的金鑰，24 小時內先不收上游的共用資料",
            kuroshio_jobs::time::fmt_date_time(t),
            i.previous_fp.as_deref().unwrap_or("?")
        ))
    }

    /// 心跳與重試的背景工作（每一輪 runtime 呼叫一次；舊的一輪的工作跟著 runtime 結束）
    pub fn spawn(self: &Arc<Self>) {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let me = self.clone();
        tokio::spawn(async move {
            // chain 剛打開（重新載入）：用上一次路徑檢查的結果，不等 6 小時
            let fresh = {
                let i = me.inner.lock().unwrap();
                i.settings.downstream_enabled() && matches!(i.state, State::None | State::Released) && i.retry_at.is_none()
            };
            if fresh {
                if let Some(r) = kuroshio_net::path::current() {
                    me.on_path_report(&r).await;
                }
            }
            loop {
                if me.generation.load(Ordering::SeqCst) != generation {
                    break;
                }
                let (state, hb, retry) = {
                    let i = me.inner.lock().unwrap();
                    (i.state, i.next_hb, i.retry_at)
                };
                let due = match state {
                    State::Chained => hb,
                    State::Released => retry,
                    _ => None,
                };
                match due {
                    Some(t) if t <= Instant::now() => {
                        let ev = if state == State::Chained {
                            Event::HeartbeatDue
                        } else {
                            Event::Retry
                        };
                        me.drive(ev).await;
                    }
                    Some(t) => {
                        tokio::select! {
                            _ = tokio::time::sleep_until(t.into()) => {}
                            _ = me.wake.notified() => {}
                        }
                    }
                    None => me.wake.notified().await,
                }
            }
        });
    }

    pub fn key(&self) -> &Arc<NodeKey> {
        &self.key
    }
}

/// 位址是不是這台自己某張網卡的（含迴路）：上游看到的 `peer` 不是自己的位址 = 中間有 NAT
fn is_local_addr(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || crate::netif::list()
            .iter()
            .any(|f| f.addrs.iter().any(|a| a.ip.to_canonical() == ip))
}

/// 下游要登記的主機名稱：固定、自動、備援、最後手段裡不是 IP 的主機，去重複、最多 32 個
pub fn upstream_hostnames(mgr: &Manager) -> Vec<String> {
    let mut ids: Vec<String> = mgr
        .list_json()
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|u| u["role"] != "chain")
                .filter_map(|u| u["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    ids.extend(mgr.last_resort.iter().map(|u| u.up.id.clone()));
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        let Ok(u) = Upstream::parse(&id) else { continue };
        let h = u.host.trim_end_matches('.').to_ascii_lowercase();
        if h.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok() || !valid_domain(&h) || out.contains(&h) {
            continue;
        }
        out.push(h);
        if out.len() >= proto::MAX_REG_NAMES {
            break;
        }
    }
    out
}

/// `/api/status` 的 `chain` 與 `GET /api/chain`：服務還沒建立狀態機時也是完整的物件（方便前端）
pub fn api_json() -> Value {
    match crate::chain::current() {
        Some(c) => {
            let mut v = c.status_json();
            // 抽查上游給的答案（直系血親，3.4.2）
            v["audit"] = crate::chain::audit::AUDIT.status_json();
            v
        }
        None => json!({
            "enabled": false, "state": "none", "reason": null, "text": "已關閉串接（chain 關閉）",
            "upstream": null, "backupActive": false, "retryAt": null, "shared": null, "serving": null,
        }),
    }
}

/// `network.path.interceptor.chain`
pub fn interceptor_api_json() -> Value {
    crate::chain::current().map(|c| c.interceptor_json()).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuroshio_community::identity::kid_of;

    fn settings(chain: bool) -> ChainSettings {
        ChainSettings {
            chain,
            allow_downstream: true,
            path_check: true,
            pin: None,
            warnings: Vec::new(),
        }
    }

    fn inner(chain: bool) -> Inner {
        Inner::new(settings(chain), Timing::default())
    }

    fn now() -> Now {
        Now {
            at: Instant::now(),
            ms: 1_795_000_000_000,
            rnd: 0.5,
        }
    }

    fn hit() -> SocketAddr {
        "192.0.2.1:53".parse().unwrap()
    }

    fn view(ver: Option<&str>) -> View {
        View {
            intercepted: true,
            kuroshio: ver.map(str::to_string),
            tampered: false,
            hit: Some((hit(), false)),
            tcp_ok: true,
            gateway: Some("192.168.1.1:53".parse().unwrap()),
            gateway_ip: Some("192.168.1.1".parse().unwrap()),
        }
    }

    fn ok_probe(public: [u8; 32], path: Vec<Vec<u8>>) -> Probe {
        Probe {
            supported: true,
            allow: true,
            public: Some(public),
            kid: Some(kid_of(&public)),
            version: "3.4.0".into(),
            caps: vec!["share".into(), "reg".into()],
            path,
            peer: "192.168.1.2".into(),
            tok: vec![0; 16],
            error: None,
        }
    }

    fn chained(i: &mut Inner, public: [u8; 32]) {
        assert_eq!(
            step(i, Event::Report(view(Some("3.4.0"))), &[], now()),
            vec![Io::Probe { addr: hit(), tcp: false }]
        );
        let io = step(i, Event::Probed(ok_probe(public, vec![])), &[], now());
        assert!(matches!(io[0], Io::Verify { .. }));
        let gw = ("192.168.1.1:53".parse().unwrap(), ok_probe(public, vec![]));
        let io = step(
            i,
            Event::Verified {
                again: ok_probe(public, vec![]),
                gateway: Some(Box::new(gw)),
            },
            &[],
            now(),
        );
        assert!(matches!(io[0], Io::Bind { .. }), "{io:?}");
        assert_eq!(i.state, State::Chained);
    }

    #[test]
    fn chain_off_never_probes() {
        let mut i = inner(false);
        for v in [view(Some("3.4.0")), view(Some("3.3.7")), view(None)] {
            assert!(step(&mut i, Event::Report(v), &[], now()).is_empty());
            assert_eq!(i.state, State::None);
        }
    }

    /// 3.4.2：解除之後狀態頁的上游位址是真正的上游（最近一次綁定的位址），不是探測用的保留位址 192.0.2.1；
    /// 從來沒綁定過時用預設閘道，連閘道都沒有才顯示保留位址並標成經攔截
    #[test]
    fn released_shows_real_upstream_address() {
        let mut i = inner(true);
        chained(&mut i, [7u8; 32]);
        assert_eq!(Client::upstream_json(&i)["address"], "192.168.1.1");
        for _ in 0..3 {
            step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], now());
        }
        assert_eq!(i.state, State::Released);
        let u = Client::upstream_json(&i);
        assert_eq!(
            (u["address"].clone(), u["via"].clone()),
            (json!("192.168.1.1"), json!("gateway")),
            "{u}"
        );
        // 沒有綁定過：用預設閘道
        let mut j = inner(true);
        step(&mut j, Event::Report(view(Some("3.4.0"))), &[], now());
        let mut p = ok_probe([8u8; 32], vec![]);
        p.allow = false;
        step(&mut j, Event::Probed(p.clone()), &[], now());
        assert_eq!((j.state, j.reason), (State::Released, Some(Reason::NotAllowed)));
        assert!(j.retry_at.is_some(), "not-allowed 也排重試");
        assert_eq!(Client::upstream_json(&j)["address"], "192.168.1.1");
        // 連閘道都沒有：保留位址，標成經攔截
        let mut k = inner(true);
        let mut v = view(Some("3.4.0"));
        v.gateway = None;
        v.gateway_ip = None;
        step(&mut k, Event::Report(v), &[], now());
        step(&mut k, Event::Probed(p), &[], now());
        let u = Client::upstream_json(&k);
        assert_eq!(
            (u["address"].clone(), u["via"].clone()),
            (json!("192.0.2.1"), json!("intercept")),
            "{u}"
        );
    }

    #[test]
    fn old_or_missing_kuroshio_never_probes() {
        let mut i = inner(true);
        assert!(step(&mut i, Event::Report(view(None)), &[], now()).is_empty());
        assert_eq!((i.state, i.reason), (State::None, None));
        let io = step(&mut i, Event::Report(view(Some("3.3.7"))), &[], now());
        assert!(!io.iter().any(|x| matches!(x, Io::Probe { .. })));
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::UpstreamTooOld)));
        // 3.4.0-rc1 算 3.4.0
        let io = step(&mut i, Event::Report(view(Some("3.4.0-rc1"))), &[], now());
        assert!(matches!(io[0], Io::Probe { .. }));
    }

    /// 上游沒回應而解除之後，重試的探測一直沒有回應：維持 no-response、照退避一直重試（不變成 unsupported 而停止），
    /// 上游回來就接回；接回之後同樣沒回應的探測照常算 unsupported
    #[test]
    fn no_response_keeps_retrying_until_upstream_returns() {
        let mut i = inner(true);
        let a = [7u8; 32];
        chained(&mut i, a);
        for _ in 0..3 {
            step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], now());
        }
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::NoResponse)));
        let mut last = Duration::ZERO;
        for _ in 0..6 {
            let io = step(&mut i, Event::Retry, &[], now());
            assert!(matches!(io[0], Io::Probe { .. }), "{io:?}");
            assert_eq!(i.state, State::Detected);
            step(&mut i, Event::Probed(Probe::failed(false, "沒有回應（逾時）".into())), &[], now());
            assert_eq!((i.state, i.reason), (State::Released, Some(Reason::NoResponse)));
            let wait = i.retry_at.expect("一直排重試").saturating_duration_since(now().at);
            assert!(wait + Duration::from_millis(50) >= last, "退避不會變短");
            assert!(wait <= i.timing.retry_max + Duration::from_secs(1), "最長 retry_max");
            last = wait;
        }
        assert_eq!(i.backoff, Some(i.timing.retry_max));
        // 上游回來：接回、清掉退避
        step(&mut i, Event::Retry, &[], now());
        step(&mut i, Event::Probed(ok_probe(a, vec![])), &[], now());
        step(
            &mut i,
            Event::Verified {
                again: ok_probe(a, vec![]),
                gateway: None,
            },
            &[],
            now(),
        );
        assert_eq!(i.state, State::Chained);
        assert!(!i.awaiting_return);
        assert!(i.key_changed_at.is_none(), "同一把金鑰");
        // 沒有經過 no-response 的「沒回應串接查詢」：照舊是 unsupported
        let mut j = inner(true);
        step(&mut j, Event::Report(view(Some("3.4.0"))), &[], now());
        step(&mut j, Event::Probed(Probe::failed(false, "沒有回應（逾時）".into())), &[], now());
        assert_eq!((j.state, j.reason), (State::Released, Some(Reason::Unsupported)));
    }

    #[test]
    fn full_path_binds_gateway_and_heartbeat_rules() {
        let mut i = inner(true);
        let a = [7u8; 32];
        chained(&mut i, a);
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Gateway);
        assert!(i.key_changed_at.is_none(), "第一次綁定不算換了");
        // 心跳：沒回應 2 次還在、第 3 次解除
        for n in 1..=3 {
            let io = step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], now());
            if n < 3 {
                assert_eq!(i.state, State::Chained);
            } else {
                assert_eq!((i.state, i.reason), (State::Released, Some(Reason::NoResponse)));
                assert!(io.contains(&Io::Unbind));
                assert!(i.retry_at.is_some());
            }
        }
        // 重試 → 重新探測 → 同一把金鑰：沒有警告
        let io = step(&mut i, Event::Retry, &[], now());
        assert!(matches!(io[0], Io::Probe { .. }));
        i.state = State::Detected;
        step(&mut i, Event::Probed(ok_probe(a, vec![])), &[], now());
        step(
            &mut i,
            Event::Verified {
                again: ok_probe(a, vec![]),
                gateway: None,
            },
            &[],
            now(),
        );
        assert_eq!(i.state, State::Chained);
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept);
        assert!(i.key_changed_at.is_none());
        // 心跳的公鑰換了 → 重新探測 → 沒設 chainPin：不自動改綁，等確認（3.5.3）
        let b = [9u8; 32];
        let io = step(&mut i, Event::Heartbeat(ok_probe(b, vec![])), &[], now());
        assert!(
            io.contains(&Io::Unbind) && io.iter().any(|x| matches!(x, Io::Probe { .. })),
            "{io:?}"
        );
        step(&mut i, Event::Probed(ok_probe(b, vec![])), &[], now());
        let io = step(
            &mut i,
            Event::Verified {
                again: ok_probe(b, vec![]),
                gateway: None,
            },
            &[],
            now(),
        );
        assert!(!io.iter().any(|x| matches!(x, Io::Bind { .. })), "{io:?}");
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::KeyUnconfirmed)));
        assert_eq!(i.trust.pending.map(|p| (p.public, p.previous)), Some((b, a)));
        assert!(i.key_changed_at.is_none(), "還沒接受");
    }

    /// 走完探測、驗證（同一把金鑰）；回傳驗證那一步的 Io
    fn probe_and_verify(i: &mut Inner, public: [u8; 32], t: Now) -> Vec<Io> {
        step(i, Event::Probed(ok_probe(public, vec![])), &[], t);
        step(
            i,
            Event::Verified {
                again: ok_probe(public, vec![]),
                gateway: None,
            },
            &[],
            t,
        )
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kuroshio-chain-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn test_client(dir: &std::path::Path) -> Arc<Client> {
        let key = Arc::new(NodeKey::new(dir.join("keys")));
        let c = Client::new(settings(true), key, Timing::default());
        c.set_trust_file(dir.join(TRUST_FILE));
        c
    }

    /// 3.5.3：第一次見到上游照常自動信任（零設定）；之後金鑰換了：暫停、用自己的上游、等確認；
    /// 上游換回記住的金鑰就自動接回
    #[test]
    fn first_sight_trusts_then_key_change_waits_for_confirmation() {
        let (a, b) = ([7u8; 32], [9u8; 32]);
        let mut i = inner(true);
        assert!(i.trust.keys.is_empty());
        chained(&mut i, a);
        assert_eq!(i.trust.keys, vec![a], "第一次：自動信任並記住");
        assert!(i.trust_dirty && i.key_changed_at.is_none());
        i.trust_dirty = false;
        assert!(Client::upstream_json(&i)["hint"].is_null(), "直連閘道：沒有提示");

        // WAN 變動、chain 關掉再打開：記住的金鑰留著
        step(&mut i, Event::WanChanged, &[], now());
        step(&mut i, Event::Disabled, &[], now());
        assert_eq!(i.trust.keys, vec![a]);

        // 換成別的金鑰：不綁定（狀態機不發 Bind，上游清單裡沒有串接上游 = 用自己的加密上游）
        step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
        let io = probe_and_verify(&mut i, b, now());
        assert!(!io.iter().any(|x| matches!(x, Io::Bind { .. })), "{io:?}");
        assert!(i.bound.is_none());
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::KeyUnconfirmed)));
        assert_eq!(Reason::KeyUnconfirmed.code(), "key-unconfirmed");
        assert!(i.retry_at.is_some(), "照退避重試（會自己恢復）");
        let p = i.trust.pending.unwrap();
        assert_eq!((p.public, p.previous), (b, a));
        assert!(i.trust_dirty, "等待確認要存檔");
        let t = Client::text(&i, now().ms);
        assert!(
            t.contains(&fingerprint(&a)) && t.contains(&fingerprint(&b)) && t.contains("確認"),
            "{t}"
        );
        let since = p.at;
        // 重試又看到同一把：等待確認的紀錄不變（不重寫檔）
        i.trust_dirty = false;
        assert!(matches!(step(&mut i, Event::Retry, &[], now())[0], Io::Probe { .. }));
        probe_and_verify(&mut i, b, now());
        assert_eq!(i.trust.pending.unwrap().at, since);
        assert!(!i.trust_dirty);
        assert_eq!(i.trust.keys, vec![a]);

        // 上游換回記住的金鑰：自動接回，不用再確認
        step(&mut i, Event::Retry, &[], now());
        let io = probe_and_verify(&mut i, a, now());
        assert!(io.iter().any(|x| matches!(x, Io::Bind { .. })), "{io:?}");
        assert_eq!(i.state, State::Chained);
        assert!(i.trust.pending.is_none() && i.key_changed_at.is_none());
    }

    /// 3.5.3：接受之後記住新的金鑰、立刻重試、恢復串接；等待確認的狀態存在快照目錄，重新啟動後還在；有上限
    #[test]
    fn accept_key_persists_and_resumes() {
        let dir = tmp_dir("trust");
        let (a, b) = ([7u8; 32], [9u8; 32]);
        let c = test_client(&dir);
        assert_eq!(c.accept_key(None).unwrap_err(), "沒有等待確認的上游金鑰");
        {
            let mut i = c.inner.lock().unwrap();
            chained(&mut i, a);
            step(&mut i, Event::WanChanged, &[], now());
            step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
            probe_and_verify(&mut i, b, now());
            assert_eq!(i.reason, Some(Reason::KeyUnconfirmed));
        }
        c.save_trust();
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.join(TRUST_FILE)).unwrap()).unwrap();
        assert_eq!(saved["trusted"], json!([hex(&a)]));
        assert_eq!(saved["pending"]["public"], hex(&b));

        // 重新啟動：從快照目錄讀回「等待確認」
        let c2 = test_client(&dir);
        let st = c2.status_json();
        assert_eq!(st["pendingKey"]["fingerprint"], fingerprint(&b));
        assert_eq!(st["pendingKey"]["previousFingerprint"], fingerprint(&a));
        assert_eq!(st["trustedKeys"], 1);
        {
            // 重新啟動後再看到同一把：還是等確認，不會因為重新啟動就自動信任
            let mut i = c2.inner.lock().unwrap();
            step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
            probe_and_verify(&mut i, b, now());
            assert_eq!((i.state, i.reason), (State::Released, Some(Reason::KeyUnconfirmed)));
        }
        // 重新載入（同一個檔）不重讀
        c2.set_trust_file(dir.join(TRUST_FILE));
        assert!(c2.inner.lock().unwrap().trust.pending.is_some());

        // 指紋不符：不接受
        let e = c2.accept_key(Some(&fingerprint(&a))).unwrap_err();
        assert!(e.contains("指紋不符") && e.contains(&fingerprint(&b)), "{e}");
        assert!(c2.inner.lock().unwrap().trust.pending.is_some());
        // 接受（指紋大小寫、分隔符號不拘）
        let v = c2.accept_key(Some(&fingerprint(&b).to_ascii_uppercase())).unwrap();
        assert_eq!(v["fingerprint"], fingerprint(&b));
        {
            let mut i = c2.inner.lock().unwrap();
            assert!(i.trust.pending.is_none());
            assert_eq!(i.trust.keys, vec![b, a], "記住新的金鑰（新的在前）");
            assert!(i.retry_at.is_some_and(|t| t <= Instant::now()), "立刻重試");
            assert!(i.key_changed_at.is_some(), "跟以前換金鑰一樣：24 小時內先不收共用資料");
            assert_eq!(i.previous_fp.as_deref(), Some(fingerprint(&a).as_str()));
            assert!(matches!(step(&mut i, Event::Retry, &[], now())[0], Io::Probe { .. }));
            let io = probe_and_verify(&mut i, b, now());
            assert!(io.iter().any(|x| matches!(x, Io::Bind { .. })), "接受之後恢復串接：{io:?}");
            assert_eq!(i.state, State::Chained);
        }
        let saved: Value = serde_json::from_slice(&std::fs::read(dir.join(TRUST_FILE)).unwrap()).unwrap();
        assert_eq!(saved["trusted"], json!([hex(&b), hex(&a)]));
        assert!(saved["pending"].is_null());

        // 有上限：信任的最多 MAX_TRUSTED 把，檔案裡多的不讀、格式不對的略過
        let mut many: Vec<String> = (1..=MAX_TRUSTED as u8 + 3).map(|n| hex(&[n; 32])).collect();
        many.insert(0, "zz".into());
        let t = Trust::from_json(&json!({ "trusted": many, "pending": { "public": "nothex", "previous": hex(&a) } }));
        assert_eq!(t.keys.len(), MAX_TRUSTED);
        assert!(t.pending.is_none());
        let mut t = Trust::default();
        for n in 0..10u8 {
            t.remember([n; 32]);
        }
        assert_eq!(t.keys.len(), MAX_TRUSTED);
        assert_eq!(t.keys[0], [9; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 3.5.3：設了 chainPin 時照舊：指紋符合的金鑰直接綁定（不用確認），不符的不綁
    #[test]
    fn chain_pin_skips_confirmation() {
        let (a, b) = ([7u8; 32], [9u8; 32]);
        let mut i = inner(true);
        chained(&mut i, a);
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&b)));
        step(&mut i, Event::WanChanged, &[], now());
        step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
        let io = probe_and_verify(&mut i, b, now());
        assert!(io.iter().any(|x| matches!(x, Io::Bind { .. })), "{io:?}");
        assert_eq!(i.state, State::Chained);
        assert!(i.trust.pending.is_none());
        assert_eq!(i.trust.keys, vec![b, a]);
        assert!(i.key_changed_at.is_some(), "換過：照舊記下");
    }

    /// 3.5.3：經攔截綁定、沒設 chainPin：狀態帶提示（建議設 chainPin 或改成直連）
    #[test]
    fn intercept_binding_hints_pin() {
        let mut i = inner(true);
        chained_via_intercept(&mut i, [7u8; 32], now());
        assert_eq!(Client::upstream_json(&i)["hint"], INTERCEPT_HINT);
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[7u8; 32])));
        assert!(Client::upstream_json(&i)["hint"].is_null(), "設了 chainPin：不提示");
    }

    /// 3.5.3：金鑰等確認中不向那一台登記
    #[test]
    fn no_registration_while_key_unconfirmed() {
        let dir = tmp_dir("reg");
        let c = test_client(&dir);
        {
            let mut i = c.inner.lock().unwrap();
            chained(&mut i, [7u8; 32]);
            step(&mut i, Event::WanChanged, &[], now());
            step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
            probe_and_verify(&mut i, [9u8; 32], now());
            assert_eq!(i.reason, Some(Reason::KeyUnconfirmed));
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert!(rt.block_on(c.register()).is_none());
        assert!(c.inner.lock().unwrap().registered.is_none(), "沒有送出登記");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------- 經攔截 → 直連閘道（3.5.0 C2）----------------

    fn gw() -> SocketAddr {
        "192.168.1.1:53".parse().unwrap()
    }

    /// `base` 之後 `secs` 秒
    fn at(base: Now, secs: u64) -> Now {
        Now {
            at: base.at + Duration::from_secs(secs),
            ms: base.ms + secs * 1000,
            rnd: 0.5,
        }
    }

    fn view_no_gateway() -> View {
        View {
            gateway: None,
            gateway_ip: None,
            ..view(Some("3.4.0"))
        }
    }

    /// 開機時還不知道閘道：綁成經攔截
    fn chained_via_intercept(i: &mut Inner, public: [u8; 32], t: Now) {
        assert_eq!(
            step(i, Event::Report(view_no_gateway()), &[], t),
            vec![Io::Probe { addr: hit(), tcp: false }]
        );
        let io = step(i, Event::Probed(ok_probe(public, vec![])), &[], t);
        assert_eq!(
            io,
            vec![Io::Verify {
                addr: hit(),
                tcp: false,
                gateway: None
            }]
        );
        step(
            i,
            Event::Verified {
                again: ok_probe(public, vec![]),
                gateway: None,
            },
            &[],
            t,
        );
        assert_eq!(i.state, State::Chained);
        let b = i.bound.as_ref().unwrap();
        assert_eq!((b.addr, b.via), (hit(), Via::Intercept));
    }

    fn probe_gw() -> Vec<Io> {
        vec![Io::ProbeGateway { addr: gw(), tcp: false }]
    }

    #[test]
    fn intercept_bound_upgrades_to_gateway_when_gateway_appears() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        // 還不知道閘道：路徑檢查、心跳都不探測
        assert!(step(&mut i, Event::Report(view_no_gateway()), &[], at(t0, 10)).is_empty());
        let io = step(&mut i, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, 20));
        assert!(!io.iter().any(|x| matches!(x, Io::ProbeGateway { .. })), "{io:?}");
        // 之後的路徑檢查拿到閘道了：對閘道直連探測一次（以前什麼都不做）
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept, "驗證通過之前不換");
        // 同一把金鑰：換成直連，上游的鏈跟著新的回應
        let path = vec![vec![3u8; 8]];
        let io = step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, path.clone())), &[], at(t0, 61));
        assert_eq!(
            io,
            vec![
                Io::Bind {
                    addr: gw(),
                    tcp: false,
                    path
                },
                Io::Wake
            ]
        );
        assert!(!io.contains(&Io::Unbind), "中間沒有解除");
        let b = i.bound.as_ref().unwrap();
        assert_eq!((b.addr, b.via, b.tcp_ok), (gw(), Via::Gateway, true));
        assert_eq!(i.state, State::Chained);
        let j = Client::upstream_json(&i);
        assert_eq!((j["via"].as_str(), j["address"].as_str()), (Some("gateway"), Some("192.168.1.1")));
        assert_eq!(j["direct"]["lastResult"], "upgraded");
        assert_eq!(j["direct"]["upgradedAt"], at(t0, 61).ms);
        assert!(Client::text(&i, t0.ms).starts_with("串接中：上游 192.168.1.1（"));
        // 已經是直連：之後不再探測，心跳對閘道發
        assert!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 4000)).is_empty());
        assert_eq!(
            step(&mut i, Event::HeartbeatDue, &[], at(t0, 4001)),
            vec![Io::Heartbeat { addr: gw(), tcp: false }]
        );
        let io = step(&mut i, Event::Heartbeat(ok_probe(a, vec![vec![3u8; 8]])), &[], at(t0, 4002));
        assert_eq!(io, vec![Io::Wake]);
    }

    /// 心跳成功時也會試（不必等 6 小時一次的路徑檢查）
    #[test]
    fn heartbeat_triggers_upgrade_probe() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        // 閘道是後來才知道的（例如另一輪路徑檢查在重新載入時進來）：直接改 view 模擬
        i.view = Some(view(Some("3.4.0")));
        let io = step(&mut i, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, 300));
        assert_eq!(io, [vec![Io::Wake], probe_gw()].concat());
    }

    #[test]
    fn no_upgrade_when_gateway_key_differs() {
        let mut i = inner(true);
        let (a, other) = ([7u8; 32], [8u8; 32]);
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        // 閘道上是別台黑潮（兩層 NAT、攔截者在更上游）：維持經攔截，什麼都不改
        let io = step(&mut i, Event::GatewayProbed(gw(), ok_probe(other, vec![])), &[], at(t0, 61));
        assert!(io.is_empty(), "{io:?}");
        let b = i.bound.as_ref().unwrap();
        assert_eq!((b.addr, b.via, b.public), (hit(), Via::Intercept, a));
        assert_eq!(i.probe.as_ref().unwrap().public, Some(a), "最近一次的探測結果不被別台的蓋掉");
        assert_eq!(i.trust.keys.first(), Some(&a));
        assert!(i.key_changed_at.is_none(), "不算上游換了金鑰");
        assert_eq!(Client::upstream_json(&i)["direct"]["lastResult"], "other-key");
        assert_eq!(Client::upstream_json(&i)["via"], "intercept");
    }

    #[test]
    fn no_upgrade_when_gateway_silent() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        for (p, why) in [
            (Probe::failed(false, "逾時".into()), "no-response"),
            (Probe::failed(true, "簽章不對".into()), "verify-failed"),
        ] {
            let io = step(&mut i, Event::GatewayProbed(gw(), p), &[], at(t0, 61));
            assert!(io.is_empty());
            assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept);
            assert_eq!(i.state, State::Chained, "探測閘道失敗不影響串接");
            assert_eq!(i.hb_fail, 0, "不算心跳失敗");
            assert_eq!(Client::upstream_json(&i)["direct"]["lastResult"], why);
        }
        // 閘道同一把金鑰、但不開放或鏈上有自己：一樣不換
        let own = [[1u8; 8]];
        let mut closed = ok_probe(a, vec![]);
        closed.allow = false;
        for (p, why) in [(closed, "not-allowed"), (ok_probe(a, vec![own[0].to_vec()]), "loop")] {
            assert!(step(&mut i, Event::GatewayProbed(gw(), p), &own, at(t0, 62)).is_empty());
            assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept);
            assert_eq!(Client::upstream_json(&i)["direct"]["lastResult"], why);
        }
    }

    #[test]
    fn no_upgrade_when_pin_mismatch() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        // 綁定之後設定改成鎖定別台（重新載入）：探測回來的金鑰跟綁定的一樣也不換
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[9u8; 32])));
        assert!(!i.settings.pin_ok(&short_fp(&a)));
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        assert!(step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 61)).is_empty());
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept);
        assert_eq!(Client::upstream_json(&i)["direct"]["lastResult"], "pin-mismatch");
        // 鎖定的就是這台：可以換
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&a)));
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 4000)), probe_gw());
        let io = step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 4001));
        assert!(matches!(io[0], Io::Bind { .. }));
    }

    /// 過期的結果不採用：已經解除、已經是直連、閘道換了
    #[test]
    fn stale_gateway_probe_is_ignored() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        let elsewhere: SocketAddr = "192.168.1.254:53".parse().unwrap();
        assert!(step(&mut i, Event::GatewayProbed(elsewhere, ok_probe(a, vec![])), &[], at(t0, 61)).is_empty());
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept, "不是目前的閘道");
        step(&mut i, Event::AuditFailed, &[], at(t0, 62));
        assert_eq!(i.state, State::Released);
        assert!(step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 63)).is_empty());
        assert!(i.bound.is_none() && i.state == State::Released, "解除之後回來的結果不會把它綁回去");
    }

    #[test]
    fn upgrade_attempts_rate_limited() {
        let mut i = inner(true);
        let (a, other) = ([7u8; 32], [8u8; 32]);
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        let report = |i: &mut Inner, secs: u64| step(i, Event::Report(view(Some("3.4.0"))), &[], at(t0, secs));
        let beat = |i: &mut Inner, secs: u64| {
            step(i, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, secs))
                .iter()
                .any(|x| matches!(x, Io::ProbeGateway { .. }))
        };
        let fail = |i: &mut Inner, secs: u64| {
            assert!(step(i, Event::GatewayProbed(gw(), ok_probe(other, vec![])), &[], at(t0, secs)).is_empty());
        };
        assert_eq!(report(&mut i, 0), probe_gw());
        // 結果還沒回來、或剛試過：10 分鐘內路徑檢查、心跳都不再試
        assert!(report(&mut i, 1).is_empty());
        assert!(!beat(&mut i, 300));
        fail(&mut i, 2);
        assert!(report(&mut i, 599).is_empty());
        assert!(!beat(&mut i, 601), "探測沒過：從結果回來起算 10 分鐘");
        // 之後每次沒過間隔加倍：10、20、40 分鐘 …，最多 6 小時
        let mut t = 2;
        let mut gaps = Vec::new();
        for _ in 0..8 {
            let mut gap = 0;
            // 每 5 分鐘一次心跳，數到下一次探測
            loop {
                gap += 300;
                if beat(&mut i, t + gap) {
                    break;
                }
                assert!(gap < 8 * 3600, "要會再試");
            }
            t += gap;
            fail(&mut i, t);
            gaps.push(gap / 60);
        }
        assert_eq!(gaps, vec![10, 20, 40, 80, 160, 320, 360, 360]);
        // 串接上游暫停中、這次沒有發探測：不必等整個間隔，一分鐘後再試
        assert!(step(&mut i, Event::GatewayProbeSkipped, &[], at(t0, t + 1)).is_empty());
        assert!(!beat(&mut i, t + 60));
        assert!(beat(&mut i, t + 62));
        fail(&mut i, t + 63);
        let t = t + 63;
        // 閘道換了（剛知道新的閘道）：間隔重新算
        let mut v = view(Some("3.4.0"));
        v.gateway = Some("192.168.1.254:53".parse().unwrap());
        let io = step(&mut i, Event::Report(v), &[], at(t0, t + 1));
        assert!(matches!(io[..], [Io::ProbeGateway { .. }]), "{io:?}");
    }

    #[test]
    fn upgrade_blocked_for_an_hour_after_direct_failure() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 61));
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Gateway);
        // 直連 5 分鐘後心跳連續 3 次沒回應 → 解除（既有流程）
        for n in 0..3 {
            step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], at(t0, 360 + n));
        }
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::NoResponse)));
        assert_eq!(i.direct.failures, 1);
        let j = Client::upstream_json(&i);
        assert_eq!(j["direct"]["lastResult"], "direct-failed");
        assert_eq!(j["direct"]["blockedUntil"], at(t0, 362).ms + 3600 * 1000);
        // 重試：這一小時內驗證時不試閘道，綁回經攔截
        let t1 = 430;
        assert!(matches!(step(&mut i, Event::Retry, &[], at(t0, t1))[0], Io::Probe { .. }));
        let io = step(&mut i, Event::Probed(ok_probe(a, vec![])), &[], at(t0, t1));
        assert_eq!(
            io,
            vec![Io::Verify {
                addr: hit(),
                tcp: false,
                gateway: None
            }],
            "被擋的期間不直連"
        );
        step(
            &mut i,
            Event::Verified {
                again: ok_probe(a, vec![]),
                gateway: None,
            },
            &[],
            at(t0, t1),
        );
        assert_eq!(i.bound.as_ref().unwrap().via, Via::Intercept, "退回經攔截");
        // 一小時內：路徑檢查、心跳都不升級
        for secs in [t1 + 10, t1 + 1800, 362 + 3599] {
            assert!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, secs)).is_empty());
            let io = step(&mut i, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, secs));
            assert!(!io.iter().any(|x| matches!(x, Io::ProbeGateway { .. })), "{secs}：{io:?}");
        }
        // 過了一小時：再試一次
        assert_eq!(
            step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 362 + 3601)),
            probe_gw()
        );
    }

    /// 連續 3 次「升級後沒多久又失敗」：之後一天才試一次（不是一小時），不會一直來回；直連穩定之後歸零
    #[test]
    fn upgrade_gives_up_after_three_failed_cycles() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        // 之後知道閘道了
        i.view = Some(view(Some("3.4.0")));
        let mut t = 0u64;
        let mut switches = 0;
        // 模擬 3 天：每 5 分鐘一次心跳；直連的心跳一律沒回應，經攔截的正常
        while t < 3 * 86400 {
            t += 300;
            match i.state {
                State::Chained if i.bound.as_ref().unwrap().via == Via::Gateway => {
                    step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], at(t0, t));
                }
                State::Chained => {
                    let io = step(&mut i, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, t));
                    if io.iter().any(|x| matches!(x, Io::ProbeGateway { .. })) {
                        // 閘道的挑戰有回（同一把金鑰），但直連的查詢／心跳之後就不通
                        let io = step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, t));
                        assert!(matches!(io[0], Io::Bind { .. }));
                        switches += 1;
                    }
                }
                State::Released => {
                    step(&mut i, Event::Retry, &[], at(t0, t));
                    let io = step(&mut i, Event::Probed(ok_probe(a, vec![])), &[], at(t0, t));
                    let Io::Verify { gateway, .. } = &io[0] else { panic!("{io:?}") };
                    assert_eq!(*gateway, None, "直連剛失敗過：重新綁定時不直連");
                    step(
                        &mut i,
                        Event::Verified {
                            again: ok_probe(a, vec![]),
                            gateway: None,
                        },
                        &[],
                        at(t0, t),
                    );
                }
                s => panic!("{s:?}"),
            }
        }
        // 第 1、2 次失敗各擋 1 小時，第 3 次起每次擋 24 小時：3 天裡最多 3 + 3 次
        assert!((4..=6).contains(&switches), "3 天裡換成直連 {switches} 次");
        assert!(i.direct.failures >= 3);
        // 直連穩定一小時（心跳都正常）：失敗次數歸零
        let mut j = inner(true);
        chained_via_intercept(&mut j, a, t0);
        j.direct.failures = 2;
        step(&mut j, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60));
        step(&mut j, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 61));
        step(&mut j, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, 61 + 1800));
        assert_eq!(j.direct.failures, 2, "還不到一小時");
        step(&mut j, Event::Heartbeat(ok_probe(a, vec![])), &[], at(t0, 61 + 3600));
        assert_eq!(j.direct.failures, 0);
        // 穩定之後才中斷的（上游重開機）：不算直連失敗、不擋
        for n in 0..3 {
            step(&mut j, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], at(t0, 9000 + n));
        }
        assert_eq!(j.state, State::Released);
        assert!(j.direct.blocked_until.is_none() && j.direct.failures == 0);
    }

    /// 換成直連只換位址：串接開始的時間、公鑰、心跳失敗的計數、金鑰換過的紀錄都不動
    #[test]
    fn upgrade_keeps_since_and_trip_count() {
        let mut i = inner(true);
        let a = [7u8; 32];
        let t0 = now();
        chained_via_intercept(&mut i, a, t0);
        i.key_changed_at = Some(t0.ms - 1000);
        let since = i.bound.as_ref().unwrap().since_ms;
        // 心跳失敗過 1 次（還沒到 3 次）
        step(&mut i, Event::Heartbeat(Probe::failed(false, "逾時".into())), &[], at(t0, 30));
        assert_eq!(i.hb_fail, 1);
        let hb = i.next_hb;
        assert_eq!(step(&mut i, Event::Report(view(Some("3.4.0"))), &[], at(t0, 60)), probe_gw());
        step(&mut i, Event::GatewayProbed(gw(), ok_probe(a, vec![])), &[], at(t0, 61));
        let b = i.bound.as_ref().unwrap();
        assert_eq!(b.via, Via::Gateway);
        assert_eq!(b.since_ms, since, "串接沒有中斷");
        assert_eq!(b.public, a);
        assert_eq!((i.hb_fail, b.failures), (1, 1), "心跳失敗的計數不歸零");
        assert_eq!(i.next_hb, hb, "心跳的時間不動");
        assert_eq!(i.key_changed_at, Some(t0.ms - 1000), "金鑰換過的紀錄（24 小時不收共用資料）照舊");
        assert!(changed_within(i.key_changed_at, at(t0, 61).ms, KEY_CHANGE_WARN_MS));
        assert_eq!(i.trust.keys.first(), Some(&a));
        // WAN 變動：直連的紀錄清掉
        i.direct.failures = 2;
        step(&mut i, Event::WanChanged, &[], at(t0, 100));
        assert_eq!(i.direct.failures, 0);
        assert!(Client::upstream_json(&i).is_null());
    }

    #[test]
    fn probe_rejections() {
        let own = [[1u8; 8]];
        let cases: Vec<(Probe, Reason)> = vec![
            (Probe::failed(false, "逾時".into()), Reason::Unsupported),
            (Probe::failed(true, "簽章".into()), Reason::VerifyFailed),
            (
                Probe {
                    allow: false,
                    ..ok_probe([3; 32], vec![])
                },
                Reason::NotAllowed,
            ),
            (ok_probe([3; 32], vec![vec![1; 8]]), Reason::Loop),
            (ok_probe([3; 32], vec![vec![2; 8]; 4]), Reason::TooDeep),
        ];
        for (p, r) in cases {
            let mut i = inner(true);
            step(&mut i, Event::Report(view(Some("3.4.0"))), &own, now());
            let io = step(&mut i, Event::Probed(p), &own, now());
            assert!(!io.iter().any(|x| matches!(x, Io::Bind { .. } | Io::Verify { .. })));
            assert_eq!((i.state, i.reason), (State::Released, Some(r)));
        }
        // 3 層可以
        let mut i = inner(true);
        step(&mut i, Event::Report(view(Some("3.4.0"))), &own, now());
        let io = step(&mut i, Event::Probed(ok_probe([3; 32], vec![vec![2; 8]; 3])), &own, now());
        assert!(matches!(io[0], Io::Verify { .. }));
    }

    #[test]
    fn verify_failed_backoff_doubles_to_max() {
        let mut i = inner(true);
        let mut got = Vec::new();
        for _ in 0..6 {
            step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
            step(&mut i, Event::Probed(Probe::failed(true, "簽章".into())), &[], now());
            got.push(i.backoff.unwrap().as_secs());
        }
        assert_eq!(got, vec![60, 120, 240, 480, 600, 600]);
    }

    #[test]
    fn gone_tampered_wan_changed() {
        let mut i = inner(true);
        chained(&mut i, [5; 32]);
        let io = step(&mut i, Event::Report(view(None)), &[], now());
        assert!(io.contains(&Io::Unbind));
        assert_eq!((i.state, i.reason), (State::None, Some(Reason::Gone)));

        let mut i = inner(true);
        chained(&mut i, [5; 32]);
        let mut v = view(Some("3.4.0"));
        v.tampered = true;
        step(&mut i, Event::Report(v), &[], now());
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::Tampered)));

        let mut i = inner(true);
        chained(&mut i, [5; 32]);
        let io = step(&mut i, Event::WanChanged, &[], now());
        assert_eq!(io, vec![Io::Unbind]);
        assert_eq!(i.state, State::None);
    }

    /// 抽查上游給的答案不通過 → 解除串接（audit-failed），6 小時後重試、重試時重新探測；同一把金鑰再不通過
    /// 就 12、24 小時（3.4.3；3.4.2 是固定 10～15 分鐘）；沒有串接時不做任何事
    #[test]
    fn audit_failed_releases_and_retries() {
        let mut i = inner(true);
        assert!(step(&mut i, Event::AuditFailed, &[], now()).is_empty(), "沒有串接：不動");
        let hours = |i: &Inner| i.retry_at.unwrap().saturating_duration_since(now().at).as_secs_f64() / 3600.0;
        // 重新串接（同一台機器的狀態機記著前幾次的不通過）
        let again = |i: &Inner| {
            let mut j = inner(true);
            (j.audit_key, j.audit_strikes) = (i.audit_key, i.audit_strikes);
            j
        };
        for (n, want) in [(1, 6.0), (2, 12.0), (3, 24.0), (4, 24.0)] {
            i = again(&i);
            chained(&mut i, [5; 32]);
            let io = step(&mut i, Event::AuditFailed, &[], now());
            assert!(io.contains(&Io::Unbind));
            assert_eq!((i.state, i.reason), (State::Released, Some(Reason::AuditFailed)));
            let h = hours(&i);
            assert!(h >= want * 0.99 && h <= want * 1.11, "第 {n} 次：{h} 小時");
        }
        assert!(Client::text(&i, 0).contains("抽查上游給的答案不通過"));
        let io = step(&mut i, Event::Retry, &[], now());
        assert_eq!(io, vec![Io::Probe { addr: hit(), tcp: false }], "重試：重新探測");
        // 換了金鑰：重新從 6 小時算
        i = again(&i);
        chained(&mut i, [6; 32]);
        step(&mut i, Event::AuditFailed, &[], now());
        assert!(hours(&i) < 6.7);
    }

    /// 3.4.3：上游的金鑰換了之後 24 小時內不收共用資料（`Syncer` 看這個）
    #[test]
    fn key_change_hold_window() {
        let day = 24 * 3600 * 1000;
        assert!(!changed_within(None, 1_000, day));
        assert!(changed_within(Some(1_000), 1_000 + day - 1, day));
        assert!(!changed_within(Some(1_000), 1_000 + day, day));
    }

    /// 3.4.3：限定了上游的指紋（`chainPin`）：指紋不符的上游不串接；符合的照常串接
    #[test]
    fn chain_pin_rejects_other_keys() {
        let mut i = inner(true);
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[9u8; 32])));
        step(&mut i, Event::Report(view(Some("3.4.0"))), &[], now());
        step(&mut i, Event::Probed(ok_probe([5; 32], vec![])), &[], now());
        let io = step(
            &mut i,
            Event::Verified {
                again: ok_probe([5; 32], vec![]),
                gateway: None,
            },
            &[],
            now(),
        );
        assert!(!io.iter().any(|x| matches!(x, Io::Bind { .. })), "{io:?}");
        assert_ne!(i.state, State::Chained);
        // 原因是 pin-mismatch（3.4.4；以前算 verify-failed，狀態頁寫「簽章不對」）
        assert_eq!(i.reason, Some(Reason::PinMismatch));
        assert_eq!(Reason::PinMismatch.code(), "pin-mismatch");
        let mut j = inner(true);
        j.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[5u8; 32])));
        chained(&mut j, [5; 32]);
        // 3.7.2：串接中改了 `chainPin`，跟現在綁定的不同
        assert!(!pin_mismatch(&j));
        j.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[9u8; 32])));
        assert!(pin_mismatch(&j));
    }

    /// 3.4.4（3.4.3 複驗 G5）：`chainPin` 不符的上游不登記主機名稱；符合或沒設定時照常登記
    #[test]
    fn chain_pin_blocks_registration() {
        let mut i = inner(true);
        assert!(reg_pin_ok(&i, &ok_probe([5; 32], vec![])), "沒設定 chainPin：照常登記");
        i.settings.pin = Some(kuroshio_config::chain::normalize_fp(&fingerprint(&[9u8; 32])));
        assert!(!reg_pin_ok(&i, &ok_probe([5; 32], vec![])), "指紋不符：不登記");
        assert!(reg_pin_ok(&i, &ok_probe([9; 32], vec![])), "指紋符合：照常登記");
    }

    /// 3.4.3：上游的查詢一直失敗（暫停 5 次）、心跳卻正常 → 解除串接（no-response），照退避重試
    #[test]
    fn unhealthy_releases_with_backoff() {
        let mut i = inner(true);
        assert!(step(&mut i, Event::Unhealthy, &[], now()).is_empty(), "沒有串接：不動");
        chained(&mut i, [5; 32]);
        let io = step(&mut i, Event::Unhealthy, &[], now());
        assert!(io.contains(&Io::Unbind));
        assert_eq!((i.state, i.reason), (State::Released, Some(Reason::NoResponse)));
        assert!(i.retry_at.is_some());
    }

    #[test]
    fn texts_follow_table() {
        let mut i = inner(false);
        i.view = Some(view(Some("3.4.0")));
        assert!(Client::text(&i, 0).contains("把上游黑潮當成一般的 DNS 攔截"));
        i.view = None;
        assert_eq!(Client::text(&i, 0), "已關閉串接（chain 關閉）");
        let mut i = inner(true);
        assert_eq!(Client::text(&i, 0), "沒有偵測到上游黑潮");
        chained(&mut i, [5; 32]);
        assert_eq!(
            Client::text(&i, 0),
            "串接中：上游 192.168.1.1（黑潮 3.4.0），評測結果與 CDN 節點由上游提供"
        );
    }
}
