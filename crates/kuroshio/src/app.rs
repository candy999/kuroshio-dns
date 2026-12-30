//! 由設定組出整個服務

use crate::acl::Acl;
use crate::iprank::IpRank;
use crate::persist::{Mem, Opts, Persister, Policy, Snapshot};
use crate::resolver::{LocalForward, Params, Resolver};
use crate::server::Server;
use crate::sysinfo::{self, Pressure, StorageClass, SysInfo};
use crate::upstream::Upstream;
use crate::upstreams::Manager;
use anyhow::{bail, Result};
use kuroshio_config::get;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// 2.x 的 state 路徑（`./state/xxx`）對應到 3.0 的快照目錄
pub fn state_path(cfg: &Value, rel: &str) -> PathBuf {
    let rel = rel.trim_start_matches("./");
    let rel = rel.strip_prefix("state/").unwrap_or(rel);
    persist_dir(cfg).join(rel)
}

/// 錯誤是不是「位址不可用」（系統沒有這個位址，例如關掉 IPv6 時的 ::1）
/// 綁定錯誤的一行說明：「127.0.0.1:53（UDP）綁不上：埠已被其他程式佔用（原始錯誤）」（各層用全形冒號接起來）
pub fn bind_error_text(e: &anyhow::Error) -> String {
    e.chain().map(|c| c.to_string()).collect::<Vec<_>>().join("：")
}

/// 一般 DNS 一個位址都沒綁上時的錯誤訊息：帶出綁不上的位址與原因（最多 [`NO_LISTENER_MAX`] 個，3.6.2）。
/// 以前只寫「沒有任何監聽位址」，真正的原因只在前面的警告裡，重新載入失敗時 `/api/status` 看不到
pub fn no_listener_message(plain_on: bool, failed: &[String]) -> String {
    if !plain_on {
        return "沒有任何監聽位址：一般 DNS 關掉了（listen.plain.enabled = false）".into();
    }
    if failed.is_empty() {
        return "沒有任何監聽位址：listen.plain.binds 是空的".into();
    }
    let mut msg = format!(
        "沒有任何監聽位址（listen.plain.binds）：{}",
        failed.iter().take(NO_LISTENER_MAX).cloned().collect::<Vec<_>>().join("；")
    );
    if failed.len() > NO_LISTENER_MAX {
        msg.push_str(&format!("；另外 {} 個位址也綁不上（見日誌）", failed.len() - NO_LISTENER_MAX));
    }
    msg
}

/// [`no_listener_message`] 最多列幾個位址
pub const NO_LISTENER_MAX: usize = 4;

fn addr_unavailable(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|c| c.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// 由設定組出解析器
pub fn build_resolver(cfg: &Value) -> Result<Arc<Resolver>> {
    let state = get(cfg, "upstream.autoStateFile")
        .and_then(Value::as_str)
        .unwrap_or("./state/upstreams.json");
    crate::tls::set_bootstrap(&strings(get(cfg, "upstream.bootstrap")));
    crate::pathcheck::configure(cfg);
    let ups = Arc::new(Manager::new(cfg, state_path(cfg, state)));
    adopt_upstreams(cfg, &ups);
    if ups.active().is_empty() && ups.backup().is_empty() {
        bail!("沒有可用的上游（upstream.pinned / upstream.fallback / resolver.lastResort）");
    }
    // 3.5.1 H2：沒填（"auto"）時依實體記憶體換算
    let cache_max = kuroshio_config::cache_max(cfg, crate::sysinfo::mem_bytes().0) as usize;
    let iprank = Arc::new(IpRank::with_uplink(cfg, cache_max / 2, kuroshio_net::uplink::global().clone()));
    // 區網網域交給本機 dnsmasq（OpenWrt 的 UCI 轉換會在需要時設定 resolver.localForward）
    let local = get(cfg, "resolver.localForward").and_then(|lf| {
        let server = lf.get("server")?.as_str()?;
        let up = Upstream::parse(server).ok()?;
        let domains = strings(lf.get("domains"))
            .iter()
            .map(|d| d.trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        Some(LocalForward {
            up,
            domains,
            private_ptr: lf.get("privatePtr").and_then(Value::as_bool).unwrap_or(true),
        })
    });
    // 通訊類網域（3.5.0）：使用者自己加的後綴（最多 64 個）
    kuroshio_net::comm::set_user(&strings(get(cfg, "resolver.keepNames")));
    // 3.5.0 F11：內建一定通過的服務（新加的五類）跟著 filter.protectComm；關掉時照清單擋、CDN 照常改寫
    kuroshio_net::comm::set_enabled(get(cfg, "filter.protectComm").and_then(Value::as_bool) != Some(false));
    let r = Resolver::new(Params::from_cfg(cfg), ups, cache_max, iprank, local);
    // 裝置清單與辨識（3.7.0）
    let _ = r.clients.set(crate::clients::Clients::from_cfg(cfg));
    adopt_cache(cfg, &r);
    // 自訂網域對應（3.7.0）：沒設定就不放，查詢路徑只多一次原子讀取。放在頂層，不在答案的指紋裡：改了照樣沿用快取
    if let Some(t) = crate::rewrites::Table::from_cfg(cfg) {
        for p in t.problems() {
            warn!("自訂網域對應：{p}");
        }
        if !t.is_empty() {
            info!("自訂網域對應：{} 個名稱{}", t.len(), if t.public { "（也開放給外面）" } else { "" });
        }
        let _ = r.rewrites.set(Arc::new(t));
    }
    // 查詢紀錄（3.5.0）：筆數上限依設定與實體記憶體；`log.queryLog` 是一律保留（3.6.8：保留 `log.queryLogMinutes` 分鐘），
    // 否則預設關閉、從管理介面暫時開啟。重新載入時接手上一輪的紀錄與標記（3.6.8）
    let ring = get(cfg, "system.queryLogRing").and_then(Value::as_u64).unwrap_or(20_000);
    let permanent = get(cfg, "log.queryLog").and_then(Value::as_bool).unwrap_or(false);
    let minutes = get(cfg, "log.queryLogMinutes")
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .unwrap_or(crate::querylog::KEEP_DEFAULT_MINUTES as u64);
    if let Some(h) = take_qlog_handoff() {
        r.querylog.adopt(h, crate::querylog::now());
    }
    r.querylog.configure(crate::querylog::Config::for_memory(
        ring,
        permanent,
        minutes,
        crate::sysinfo::mem_bytes().0,
    ));
    Ok(r)
}

/// 重新載入設定時交給下一輪的 DNS 快取：（答案相關設定的指紋, 過濾設定的指紋, 交出的時間, 快取）
type CacheHandoff = (String, String, Instant, crate::cache::Cache);
static CACHE_HANDOFF: Mutex<Option<CacheHandoff>> = Mutex::new(None);

/// 重新載入時交給下一輪的查詢紀錄與標記（3.6.8；跟設定無關，一律接手；1 分鐘內沒人接手就丟掉）
static QLOG_HANDOFF: Mutex<Option<(crate::querylog::Handoff, Instant)>> = Mutex::new(None);

fn take_qlog_handoff() -> Option<crate::querylog::Handoff> {
    let (h, at) = QLOG_HANDOFF.lock().unwrap().take()?;
    (at.elapsed() <= Duration::from_secs(60)).then_some(h)
}

/// `cdn` 裡只影響背景工作或觀測、不改變「這一筆查詢回什麼」的鍵（3.5.0 F5）：改了不清 DNS 快取
const CDN_BACKGROUND_KEYS: [&str; 8] = [
    "dbDiskBudgetKB",
    "maxEntries",
    "popAudit",
    "verifyConcurrency",
    "verifyPacing",
    "verifyPerMin",
    "healthIntervalMin",
    "qualityIntervalMin",
];
/// `cdn.cross` 裡只影響背景探索的鍵（3.5.0 F5）
const CDN_CROSS_BACKGROUND_KEYS: [&str; 3] = ["concurrency", "requestScore", "recheckHours"];

/// 會改變快取裡答案的設定（上游、解析、CDN、本機網域、快照位置）：都沒變才沿用上一輪的快取。
/// `upstream` 整段都算進去，所以串接的開關 `upstream.chain`（3.4.0，規格第 10 節）改了也不沿用。
/// 3.5.0 F5（H6）：`pool` 整段不算（只決定節點池工作怎麼量，量完之前快取裡的答案不會變）；`cdn` 裡只影響背景或觀測的
/// 鍵（[`CDN_BACKGROUND_KEYS`]、`cross` 的 [`CDN_CROSS_BACKGROUND_KEYS`]）拿掉再算。`enabled`、`lite`、`slowerFallback`、
/// `popSwitch`、`spreadPrefixes`、`v6Policy` 這些會改變回給裝置的答案，照舊算
fn answer_fingerprint(cfg: &Value) -> String {
    let mut res = get(cfg, "resolver").cloned().unwrap_or_default();
    if let Some(m) = res.as_object_mut() {
        // 只影響快取大小、預取與開機預熱的不算（只決定什麼時候更新，不改變答案；3.7.0 加上預取的三個）
        for k in [
            "cacheMax",
            "warmNames",
            "warmRate",
            "prefetch",
            "prefetchThresholdSec",
            "prefetchRecentSec",
        ] {
            m.remove(k);
        }
    }
    let mut cdn = get(cfg, "cdn").cloned().unwrap_or_default();
    if let Some(m) = cdn.as_object_mut() {
        for k in CDN_BACKGROUND_KEYS {
            m.remove(k);
        }
        if let Some(x) = m.get_mut("cross").and_then(Value::as_object_mut) {
            for k in CDN_CROSS_BACKGROUND_KEYS {
                x.remove(k);
            }
        }
    }
    let pick = |k: &str| get(cfg, k).cloned().unwrap_or_default();
    json!([pick("upstream"), res, cdn, pick("domain"), pick("system.persistDir")]).to_string()
}

/// 重新載入設定時交給下一輪的背景工作（3.5.0 F14）：（快照目錄, 交出的時間, 排隊中與執行中的工作）。
/// 快照目錄不同（另一個實例）不接手；60 秒內沒人接手就過期（下一輪接手時每一個都寫一行「取消」）
type JobHandoffSlot = (PathBuf, Instant, kuroshio_jobs::scheduler::JobHandoff);
static JOB_HANDOFF: Mutex<Option<JobHandoffSlot>> = Mutex::new(None);

/// 重新載入設定時交給下一輪的自動上游狀態（3.5.0 J2：上線以來從未成功的暫停、先不用）：（快照目錄, 交出的時間, 狀態）。
/// 跟背景工作一樣：只在重新載入時交（程式結束不交）、快照目錄不同不接、60 秒內沒人接手就過期
type UpHandoffSlot = (PathBuf, Instant, crate::upstreams::UpHandoff);
static UP_HANDOFF: Mutex<Option<UpHandoffSlot>> = Mutex::new(None);

/// 新的一輪：接手上一輪交出的自動上游狀態（同一個 id 才接；設定裡沒有的丟掉）
/// 3.6.3：先不拿走，這一輪全部啟動完才清掉（[`commit_handoffs`]）：新設定啟動失敗時，改回上一份設定的那一輪還接得到
fn adopt_upstreams(cfg: &Value, ups: &Manager) {
    let slot = {
        let g = UP_HANDOFF.lock().unwrap();
        match g.as_ref() {
            Some((dir, at, h)) if *dir == persist_dir(cfg) => Some((*at, h.clone())),
            _ => None,
        }
    };
    if let Some((at, h)) = slot {
        ups.adopt(h, at.elapsed());
    }
}

/// 新的一輪全部啟動完（3.6.3）：上一輪交出、還留著給「啟動失敗、改回上一份設定」用的（自動上游狀態、過濾清單）清掉
fn commit_handoffs() {
    UP_HANDOFF.lock().unwrap().take();
    crate::filtering::commit_lists_handoff();
}

/// 重新載入設定時交給下一輪的 CDN 網域資料庫（3.6.0 F2）：快照目錄、交出的時間、資料庫本身，
/// 與快照寫入器對這些檔的紀錄（上次什麼時候寫、多大）。下一輪接手就不讀檔（D3：每次重讀約 11 MB，musl 上每次多留約 0.45 MB）
struct CdnHandoff {
    dir: PathBuf,
    at: Instant,
    db: kuroshio_cdn::db::Db,
    files: Vec<(String, crate::persist::Written)>,
}
static CDN_HANDOFF: Mutex<Option<CdnHandoff>> = Mutex::new(None);

/// 交出的 CDN 網域資料庫多久沒人接手就丟掉（同快取、過濾清單的交接）
const CDN_HANDOFF_TTL: Duration = Duration::from_secs(60);

/// 網域資料庫的檔（分片、分片清單、舊版單一檔案、候選 IP）：跟著資料庫交給下一輪，下一輪不讀
fn cdn_db_file(name: &str) -> bool {
    use kuroshio_cdn::db;
    name.strip_prefix(db::SHARD_DIR).is_some_and(|r| r.starts_with('/')) || name == db::FILE || name == db::HARVEST_FILE
}

/// 新的一輪：拿上一輪交出的 CDN 網域資料庫（同一個快照目錄、60 秒內才拿得到；其他情況丟掉）
fn take_cdn_handoff(cfg: &Value) -> Option<CdnHandoff> {
    let h = CDN_HANDOFF.lock().unwrap_or_else(|e| e.into_inner()).take()?;
    if h.dir != persist_dir(cfg) {
        info!("重新載入：快照目錄換了，上一輪的 CDN 網域資料庫不沿用");
        return None;
    }
    if h.at.elapsed() > CDN_HANDOFF_TTL {
        return None;
    }
    Some(h)
}

/// 新的一輪沒有開 CDN：上一輪交出的網域資料庫直接丟掉，不留在記憶體裡
pub fn drop_cdn_handoff() {
    CDN_HANDOFF.lock().unwrap_or_else(|e| e.into_inner()).take();
}

/// 有沒有等下一輪接手的 CDN 網域資料庫（測試用）
#[doc(hidden)]
pub fn cdn_handoff_pending() -> bool {
    CDN_HANDOFF.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// 有沒有等下一輪接手的背景工作（3.5.0 F14；測試用）
#[doc(hidden)]
pub fn job_handoff_pending() -> bool {
    JOB_HANDOFF.lock().unwrap().is_some()
}

/// 過濾相關的設定：`filter` 整段（含清單的 `bypass` 標記），加上決定「繞過防護清單放不放行下游」的
/// `upstream.allowDownstream`（3.4.0，規格第 10 節）
fn filter_fingerprint(cfg: &Value) -> String {
    json!([
        get(cfg, "filter").cloned().unwrap_or_default(),
        get(cfg, "upstream.allowDownstream").cloned().unwrap_or_default()
    ])
    .to_string()
}

/// 結束這一輪：把快取留給下一輪（重新載入時用；1 分鐘內沒人接手就丟掉）。
/// 交出之後這一輪不再回 SERVFAIL（[`crate::server::Serving::retire`]）：還有查詢進來（已經建立的 TCP／TLS 連線）
/// 時快取是空的、要問上游，碰上執行環境關閉就會失敗，那種失敗不能當成答案回給用戶端
fn hand_over_cache(cfg: &Value, r: &Resolver) {
    r.serving.retire();
    let q = r.querylog.hand_over();
    if !q.is_empty() {
        *QLOG_HANDOFF.lock().unwrap() = Some((q, Instant::now()));
    }
    let c = r.cache.lock().unwrap().take();
    if c.is_empty() {
        return;
    }
    *CACHE_HANDOFF.lock().unwrap() = Some((answer_fingerprint(cfg), filter_fingerprint(cfg), Instant::now(), c));
}

/// 新的一輪：上一輪留下的快取設定相符就接手（不用重新問上游）。
/// 上游、解析、CDN 這類設定變了就不接；只改了過濾設定時丟掉有 CNAME 的項目。
///
/// 3.6.3（D3）：新設定啟動失敗時，改回上一份設定的那一輪要接得到同一份快取（以前 43,787 筆只剩 101 筆）：
/// - 設定不符時不拿走，留給下一輪（這一輪綁好一般 DNS 的監聽才放掉；60 秒沒人接手照樣過期）；
/// - 接手了就記下原本的交接資料（[`CACHE_ADOPTED_FROM`]），啟動失敗時 [`CacheBack`] 把快取原樣交回去
fn adopt_cache(cfg: &Value, r: &Resolver) {
    *CACHE_ADOPTED_FROM.lock().unwrap() = None;
    let (fp, ffp, at, c) = {
        let mut g = CACHE_HANDOFF.lock().unwrap();
        let Some((fp, _, at, _)) = g.as_ref() else {
            return;
        };
        if at.elapsed() > Duration::from_secs(60) {
            *g = None;
            return;
        }
        if *fp != answer_fingerprint(cfg) {
            info!("重新載入：上游、解析或 CDN 的設定有變，DNS 快取重新開始");
            return;
        }
        let Some(h) = g.take() else { return };
        h
    };
    let n = r.cache.lock().unwrap().adopt(c, ffp != filter_fingerprint(cfg), Instant::now());
    r.cache_adopted.store(true, Ordering::Relaxed);
    *CACHE_ADOPTED_FROM.lock().unwrap() = Some((fp, ffp, at));
    info!("重新載入：沿用上一輪的 DNS 快取（{n} 筆）");
}

/// 這一輪接手的快取原本的交接資料（答案設定的指紋, 過濾設定的指紋, 交出的時間；3.6.3）：啟動失敗時照原樣交回去
static CACHE_ADOPTED_FROM: Mutex<Option<(String, String, Instant)>> = Mutex::new(None);

/// 啟動到一半失敗（新設定綁不上監聽）時，把這一輪接手的 DNS 快取交回去（3.6.3）：
/// 交出的時間照舊（60 秒的期限不延長）。監聽綁好就 [`CacheBack::keep`]，什麼都不做
struct CacheBack(Option<Arc<Resolver>>);

impl CacheBack {
    fn keep(mut self) {
        self.0 = None;
        CACHE_ADOPTED_FROM.lock().unwrap().take();
    }
}

impl Drop for CacheBack {
    fn drop(&mut self) {
        let Some(r) = self.0.take() else { return };
        // 查詢紀錄與標記（3.6.8）也交回去
        let q = r.querylog.hand_over();
        if !q.is_empty() {
            QLOG_HANDOFF.lock().unwrap().get_or_insert((q, Instant::now()));
        }
        let Some((fp, ffp, at)) = CACHE_ADOPTED_FROM.lock().unwrap().take() else {
            return;
        };
        let c = r.cache.lock().unwrap().take();
        let n = c.len();
        let mut g = CACHE_HANDOFF.lock().unwrap();
        if n > 0 && g.is_none() {
            *g = Some((fp, ffp, at, c));
            info!("新設定沒有啟動：DNS 快取（{n} 筆）交回去，改回上一份設定的那一輪照樣接手");
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Encrypted {
    pub dot: Option<SocketAddr>,
    pub doh: Option<SocketAddr>,
    pub doq: Option<SocketAddr>,
    pub doh3: Option<SocketAddr>,
    /// 每個監聽位址的結果（多位址 `binds`、綁定失敗的原因）
    pub detail: Vec<ListenerInfo>,
    /// DoH 的 Windows 模式（`/api/status` 的 `dohMode`；DoH 沒開時 Null）
    pub doh_mode: Value,
    /// DoH3 由誰提供（`/api/status` 的 `doh3Provider`）
    pub doh3_provider: Value,
    /// 模式 B：向 HTTP.sys 登記的網址（關機、重新載入時移除）
    pub httpsys: Option<Arc<crate::httpsys::Server>>,
    /// 模式 B 的埠號（憑證自動同步到 HTTP.sys 的 `hostnameport`）
    pub httpsys_port: Option<u16>,
}

/// 一個加密監聽位址的結果（`/api/status` 的 `listenersDetail`）
#[derive(Debug, Clone)]
pub struct ListenerInfo {
    /// dot / doq / doh / doh3
    pub proto: &'static str,
    /// 設定裡寫的位址
    pub bind: String,
    pub port: u16,
    /// 實際監聽的位址（失敗 = None）
    pub bound: Option<SocketAddr>,
    /// 這個監聽自己做 TLS（DoH 在反向代理後面時是 false）
    pub tls: bool,
    pub error: Option<String>,
}

impl Encrypted {
    pub fn detail_json(&self) -> Value {
        self.detail
            .iter()
            .map(|l| {
                json!({
                    "proto": l.proto, "bind": l.bind, "port": l.bound.map(|b| b.port()).unwrap_or(l.port),
                    "ok": l.bound.is_some(), "tls": l.tls, "error": l.error,
                })
            })
            .collect()
    }
}

fn rel_path(base: &std::path::Path, p: &str) -> PathBuf {
    let pp = std::path::Path::new(p);
    if pp.is_absolute() {
        pp.to_path_buf()
    } else {
        base.join(pp.strip_prefix("./").unwrap_or(pp))
    }
}

/// 設定裡的一組憑證 / 私鑰路徑（`<prefix>.cert`、`<prefix>.key`），兩個都有填才算
fn cert_pair(cfg: &Value, prefix: &str, base: &std::path::Path) -> Option<(PathBuf, PathBuf)> {
    let s = |k: &str| {
        get(cfg, &format!("{prefix}.{k}"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    Some((rel_path(base, s("cert")?), rel_path(base, s("key")?)))
}

/// 某個加密協議（dot / doq / doh / doh3）用哪一份憑證：
/// 自己的 `listen.<x>.cert / key` → 共用的 `tls.cert / key` → 內建 ACME 的輸出位置（`acme.enabled` 才算）。
/// DoQ 沒有自己的憑證時沿用 DoT 的、再來 DoH 的；DoH3 跟 DoH 同一份。都沒有 → None。
pub fn cert_for(cfg: &Value, proto: &str, base: &std::path::Path) -> Option<(PathBuf, PathBuf)> {
    let own: &[&str] = match proto {
        "dot" => &["listen.dot"],
        "doq" => &["listen.doq", "listen.dot", "listen.doh"],
        "doh" | "doh3" => &["listen.doh"],
        _ => return None,
    };
    own.iter()
        .find_map(|p| cert_pair(cfg, p, base))
        .or_else(|| cert_pair(cfg, "tls", base))
        .or_else(|| {
            get(cfg, "acme.enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                .then(|| crate::acme::cert_paths(cfg, base))
        })
}

/// 監聽位址：`listen.<x>.binds` 有填就用它（可以同時有 IPv4 與 IPv6），沒填用 `listen.<x>.host`
fn listen_hosts(cfg: &Value, sec: &str) -> Vec<String> {
    let binds: Vec<String> = strings(get(cfg, &format!("listen.{sec}.binds")))
        .into_iter()
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty())
        .collect();
    if !binds.is_empty() {
        return binds;
    }
    let host = get(cfg, &format!("listen.{sec}.host"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or("0.0.0.0");
    vec![host.to_string()]
}

/// DDNS 發布 AAAA（`ddns.ipv6`），開著的加密 DNS 卻都只聽 IPv4：提醒一句（3.6.5；狀態頁的提醒）。
/// UCI 的「同時處理 IPv6」已經預設讓加密 DNS 也聽 `::`，這條主要給手寫 JSON 設定的人
pub fn ddns_v6_listen_warning(cfg: &Value) -> Option<String> {
    let b = |k: &str| get(cfg, k).and_then(Value::as_bool).unwrap_or(false);
    if !b("ddns.enabled") || !b("ddns.ipv6") {
        return None;
    }
    let names = [("doh", "DoH"), ("dot", "DoT"), ("doq", "DoQ")];
    // 開著、而且不是只聽本機（127.0.0.1 之類只給這台自己用的不算）
    let v4_only: Vec<&str> = names
        .into_iter()
        .filter(|(k, _)| b(&format!("listen.{k}.enabled")))
        .filter(|(k, _)| {
            let ips: Vec<IpAddr> = listen_hosts(cfg, k).iter().filter_map(|h| parse_host(h)).collect();
            ips.iter().any(|ip| !ip.is_loopback()) && !ips.iter().any(IpAddr::is_ipv6)
        })
        .map(|(_, n)| n)
        .collect();
    (!v4_only.is_empty()).then(|| {
        format!(
            "DDNS 有發布 IPv6（AAAA），但 {} 只聽 IPv4：從 IPv6 連進來會被拒絕。要讓外面用 IPv6 連，請在 listen.<協定>.binds 加上 \"::\"",
            v4_only.join("、")
        )
    })
}

fn parse_host(h: &str) -> Option<IpAddr> {
    h.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

fn cfg_port(cfg: &Value, key: &str) -> Option<u16> {
    get(cfg, key)
        .and_then(Value::as_u64)
        .filter(|p| *p > 0 && *p <= 65535)
        .map(|p| p as u16)
}

/// 監聽埠號 `listen.<sec>.port`：沒填或超出範圍（0、> 65535）時用這個欄位的內建預設值
/// （defaults.json；UCI 的 8443 等預設在 UCI 轉換時就已經填好）。
/// 監聽與公開頁、描述檔用同一個函式，兩邊的埠號才會一致（不會一邊截斷成 4464、一邊退回 443）
fn listen_port(cfg: &Value, sec: &str, fallback: u16) -> u16 {
    let key = format!("listen.{sec}.port");
    cfg_port(cfg, &key)
        .or_else(|| cfg_port(&kuroshio_config::defaults(), &key))
        .unwrap_or(fallback)
}

/// 裝置從外面連 DoT／DoQ 用的埠號（3.6.8）：`listen.<sec>.publicPort`（> 0，路由器做了埠號轉送、
/// 外面看到的跟監聽的不同）→ 監聽的埠號。好友的連線位址、公開頁的 DoT 說明都用這個
pub fn public_port(cfg: &Value, sec: &str, fallback: u16) -> u16 {
    cfg_port(cfg, &format!("listen.{sec}.publicPort")).unwrap_or_else(|| listen_port(cfg, sec, fallback))
}

/// 裝置從外面連 DoH 用的 TCP 埠號（公開頁、描述檔、QR 碼、Cloudflare HTTPS 記錄、Alt-Svc 都用這個）：
/// 1. `listen.doh.publicPort`（> 0）：外面看到的埠號跟監聽的不同時（例如路由器把 WAN 443 轉到本機 8443）
/// 2. DoH 自己做 TLS（`tls`）：`listen.doh.port`（超出範圍時跟監聽一樣用預設值）——DoH 可以用任何埠號，例如 443 被占用時改用 8443
/// 3. 前面有反向代理（IIS、nginx…，DoH 本身是明文）：443
pub fn public_doh_port(cfg: &Value, tls: bool) -> u16 {
    if let Some(p) = cfg_port(cfg, "listen.doh.publicPort") {
        return p;
    }
    if tls {
        listen_port(cfg, "doh", 8443)
    } else {
        443
    }
}

/// 裝置從外面連 DoH3（HTTP/3，UDP）用的埠號：
/// `listen.doh.altSvcPort` → DoH3 跟 DoH 同一個埠號（`http3Port` 是 0 或一樣）時同 [`public_doh_port`] → `listen.doh.http3Port`
pub fn public_doh3_port(cfg: &Value, tls: bool) -> u16 {
    if let Some(p) = cfg_port(cfg, "listen.doh.altSvcPort") {
        return p;
    }
    let listen = listen_port(cfg, "doh", 8443);
    match cfg_port(cfg, "listen.doh.http3Port") {
        Some(h3) if h3 != listen => h3,
        _ => public_doh_port(cfg, tls),
    }
}

/// Alt-Svc 要宣告的埠號（0 = 用 DoH3 實際綁定的埠）：`listen.doh.altSvcPort`；沒有指定時，
/// DoH3 跟 DoH 同埠號、而且設定了 `listen.doh.publicPort`（埠號轉送）→ 宣告外面看到的埠號
pub fn alt_svc_port(cfg: &Value, h3_bound: Option<u16>, doh_port: u16) -> u16 {
    match cfg_port(cfg, "listen.doh.altSvcPort") {
        Some(p) => p,
        None => match cfg_port(cfg, "listen.doh.publicPort") {
            Some(p) if h3_bound == Some(doh_port) => p,
            _ => 0,
        },
    }
}

/// DoH 的 TCP 監聽要不要自己做 TLS（`listen.doh.tls`：`"auto"` / `true` / `false`）。
///
/// auto：
/// - `listen.doh.windowsMode == "iis-proxy"`（IIS 在前面做 TLS）→ 明文 HTTP
/// - 只監聽本機（loopback）而且沒有明確寫 `listen.doh.cert / key`（前面有反向代理）→ 明文 HTTP
/// - 其他：找得到憑證（`cert_for`）就做 TLS，找不到就明文
///
/// OpenWrt 的 UCI 設定一律會寫 `listen.doh.cert / key`，所以行為跟以前一樣（TLS）。
pub fn doh_uses_tls(cfg: &Value, base: &std::path::Path) -> bool {
    // 模式 B：TLS 由 HTTP.sys 處理，對外一定是 HTTPS
    if cfg!(windows) && crate::httpsys::configured(cfg) == "httpsys" {
        return true;
    }
    match get(cfg, "listen.doh.tls") {
        Some(Value::Bool(b)) => return *b,
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "on" | "yes" => return true,
            "false" | "0" | "off" | "no" => return false,
            _ => {}
        },
        _ => {}
    }
    if get(cfg, "listen.doh.windowsMode").and_then(Value::as_str) == Some("iis-proxy") {
        return false;
    }
    let explicit = cert_pair(cfg, "listen.doh", base).is_some();
    let loopback = listen_hosts(cfg, "doh")
        .iter()
        .all(|h| parse_host(h).is_some_and(|ip| ip.is_loopback()));
    if loopback && !explicit {
        return false;
    }
    cert_for(cfg, "doh", base).is_some()
}

/// DoT / DoH 伺服器（規格 01 第 1.1 節）；開不起來只記警告，區網 DNS 照常。
/// 一個協議可以監聽多個位址（`binds`）；其中一個綁定失敗只記警告，其他照常。
async fn start_encrypted(cfg: &Value, resolver: &Arc<Resolver>, base: &std::path::Path) -> Encrypted {
    use crate::encrypted::{listen_doh, listen_doh3, listen_doq, listen_dot, CertStore, DohGate, DohOptions, Limits};
    let mut out = Encrypted::default();
    // 每個來源的連線上限：auto（沒填）= 總上限的 1/4（16–256 條，3.5.1 K9）；0 = 不限
    let per_ip = kuroshio_config::num_or_auto(get(cfg, "system.maxTlsConnectionsPerIp")).map(|n| n as usize);
    let max_tls = get(cfg, "system.maxTlsConnections").and_then(Value::as_u64).unwrap_or(2048) as usize;
    let limits = Limits::new(max_tls).with_per_ip(per_ip);
    // DoH 同時處理中的請求上限（HTTP/1.1、HTTP/2、HTTP/3、HTTP.sys 共用）：auto = TLS 連線上限的一半（64–1024）。
    // 滿了立刻回 503，不排隊（3.5.1 K7）
    let doh_inflight = kuroshio_config::num_or_auto(get(cfg, "system.maxDohInflight"))
        .filter(|n| *n > 0)
        .map(|n| n as usize)
        .unwrap_or_else(|| crate::encrypted::doh_inflight_default(max_tls));
    let gate = DohGate::new(doh_inflight);
    let mut stores: std::collections::HashMap<(PathBuf, PathBuf), Arc<CertStore>> = std::collections::HashMap::new();
    let mut store_for = |key: (PathBuf, PathBuf)| -> Arc<CertStore> {
        stores
            .entry(key.clone())
            .or_insert_with(|| {
                let s = CertStore::new(key.0.clone(), key.1.clone());
                s.spawn_watch();
                s
            })
            .clone()
    };
    // 0 = 讓系統挑一個空的埠（測試用）；超過 65535 不能用 `as u16` 截斷（70000 會變成 4464），改用預設值
    let port_of = |sec: &str, dport: u16| {
        let key = format!("listen.{sec}.port");
        match get(cfg, &key) {
            Some(v) if v.as_u64() == Some(0) => 0,
            Some(v) if !v.is_null() && cfg_port(cfg, &key).is_none() => {
                let p = listen_port(cfg, sec, dport);
                warn!("設定 {key} = {v} 不是有效的埠號（1–65535），改用預設值 {p}");
                p
            }
            _ => listen_port(cfg, sec, dport),
        }
    };
    let on = |sec: &str| get(cfg, &format!("listen.{sec}.enabled")).and_then(Value::as_bool).unwrap_or(false);
    // 記下每個位址的結果；回傳要監聽的位址（格式錯誤的直接記成失敗）
    fn targets(out: &mut Encrypted, proto: &'static str, hosts: &[String], port: u16, tls: bool) -> Vec<(usize, SocketAddr)> {
        let mut v = Vec::new();
        for h in hosts {
            let ip = parse_host(h);
            out.detail.push(ListenerInfo {
                proto,
                bind: h.clone(),
                port,
                bound: None,
                tls,
                error: ip.is_none().then(|| "位址格式錯誤".to_string()),
            });
            match ip {
                Some(ip) => v.push((out.detail.len() - 1, SocketAddr::new(ip, port))),
                None => warn!("{} 監聽位址格式錯誤：{h}", proto_label(proto)),
            }
        }
        v
    }
    fn done(out: &mut Encrypted, i: usize, r: Result<SocketAddr>) -> Option<SocketAddr> {
        match r {
            Ok(b) => {
                out.detail[i].bound = Some(b);
                Some(b)
            }
            // 錯誤帶位址與白話的原因（埠被佔用、沒有權限…，3.6.2）
            Err(e) => {
                let text = bind_error_text(&e);
                warn!("{text}，略過這個位址");
                out.detail[i].error = Some(text);
                None
            }
        }
    }
    fn skip(out: &mut Encrypted, proto: &'static str, hosts: &[String], port: u16, why: &str) {
        warn!("{why}");
        for h in hosts {
            out.detail.push(ListenerInfo {
                proto,
                bind: h.clone(),
                port,
                bound: None,
                tls: true,
                error: Some(why.to_string()),
            });
        }
    }
    if on("dot") {
        let (hosts, port) = (listen_hosts(cfg, "dot"), port_of("dot", 853));
        match cert_for(cfg, "dot", base) {
            None => skip(
                &mut out,
                "dot",
                &hosts,
                port,
                "DoT 需要憑證（tls.cert / key 或 listen.dot.cert / key），沒有啟動",
            ),
            Some(pair) => {
                let certs = store_for(pair);
                for (i, a) in targets(&mut out, "dot", &hosts, port, true) {
                    let r = listen_dot(a, certs.clone(), resolver.clone(), limits.clone()).await;
                    if let Some(b) = done(&mut out, i, r) {
                        out.dot.get_or_insert(b);
                    }
                }
            }
        }
    }
    // DoQ（UDP 853）：跟 DoT 共用憑證（沒有 DoT 憑證時用 DoH 的）
    let quic_max = get(cfg, "system.maxQuicConnections").and_then(Value::as_u64).unwrap_or(512) as usize;
    if on("doq") {
        let (hosts, port) = (listen_hosts(cfg, "doq"), port_of("doq", 853));
        match cert_for(cfg, "doq", base) {
            None => skip(
                &mut out,
                "doq",
                &hosts,
                port,
                "DoQ 需要憑證（tls.cert / key 或 listen.dot.cert / key），沒有啟動",
            ),
            Some(_) if quic_max == 0 => skip(
                &mut out,
                "doq",
                &hosts,
                port,
                "設定了 system.maxQuicConnections = 0（不開 QUIC），DoQ 沒有啟動",
            ),
            Some(pair) => {
                let certs = store_for(pair);
                for (i, a) in targets(&mut out, "doq", &hosts, port, true) {
                    let r = listen_doq(a, certs.clone(), resolver.clone(), Limits::new(quic_max).with_per_ip(per_ip)).await;
                    if let Some(b) = done(&mut out, i, r) {
                        out.doq.get_or_insert(b);
                    }
                }
            }
        }
    }
    if on("doh") {
        use crate::httpsys::{Doh3Plan, WinMode};
        let (hosts, port) = (listen_hosts(cfg, "doh"), port_of("doh", 8443));
        let path = match get(cfg, "listen.doh.path").and_then(Value::as_str).unwrap_or("") {
            "" => "/dns-query".to_string(),
            p => p.to_string(),
        };
        // Windows：跟 IIS 共用 443 的方式（規格 07 第 2 節），啟動時決定一次
        let configured = crate::httpsys::configured(cfg);
        let host_ips: Vec<IpAddr> = hosts.iter().filter_map(|h| parse_host(h)).collect();
        // 埠被自己上一輪留在 listenbank 的監聽占著（重新載入）：上一輪就是自己監聽，不是 IIS
        let (mode, mode_reason) = crate::httpsys::decide(&configured, cfg!(windows), port, || {
            if port != 0 && crate::listenbank::holds_tcp_port(port) {
                crate::httpsys::PortProbe::Free
            } else {
                crate::httpsys::probe_port(&host_ips, port)
            }
        });
        if cfg!(windows) {
            info!("DoH 的 Windows 模式：{}（{mode_reason}）", mode.name());
        } else if configured == "httpsys" {
            warn!("listen.doh.windowsMode = httpsys：{mode_reason}");
        }
        let (sys_h3, sys_alt) = if mode == WinMode::HttpSys {
            crate::httpsys::registry_http3()
        } else {
            (false, false)
        };
        let http3 = get(cfg, "listen.doh.http3").and_then(Value::as_bool).unwrap_or(false);
        let plan3 = crate::httpsys::doh3_plan(mode, http3, sys_h3);
        let trust_proxy = mode != WinMode::HttpSys && get(cfg, "listen.doh.trustProxy").and_then(Value::as_bool).unwrap_or(false);
        let mut opts = DohOptions {
            path: path.clone(),
            trust_proxy,
            alt_svc: None,
            gate: gate.clone(),
            idle: crate::encrypted::DOH_IDLE,
        };
        // DoH3（UDP，預設跟 DoH 同樣的位址與埠號；`listen.doh.http3Binds` 可以另外指定位址）：
        // 一定要憑證；開成功時 DoH 的回應加 Alt-Svc。HTTP.sys 開了 HTTP/3 的模式 B 由 HTTP.sys 提供，不綁 UDP
        if plan3 == Doh3Plan::Kuroshio {
            let h3_port = get(cfg, "listen.doh.http3Port")
                .and_then(Value::as_u64)
                .filter(|p| *p > 0)
                .map(|p| p as u16)
                .unwrap_or(port);
            let h3_hosts: Vec<String> = match strings(get(cfg, "listen.doh.http3Binds")) {
                b if b.iter().any(|x| !x.trim().is_empty()) => {
                    b.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
                }
                _ => hosts.clone(),
            };
            match cert_for(cfg, "doh3", base) {
                None => skip(&mut out, "doh3", &h3_hosts, h3_port, "DoH3 需要憑證，沒有啟動"),
                Some(_) if quic_max == 0 => skip(
                    &mut out,
                    "doh3",
                    &h3_hosts,
                    h3_port,
                    "設定了 system.maxQuicConnections = 0（不開 QUIC），DoH3 沒有啟動",
                ),
                Some(pair) => {
                    let certs = store_for(pair);
                    for (i, a) in targets(&mut out, "doh3", &h3_hosts, h3_port, true) {
                        let o3 = DohOptions::new(path.clone(), gate.clone());
                        let r = listen_doh3(a, certs.clone(), resolver.clone(), o3, Limits::new(quic_max).with_per_ip(per_ip)).await;
                        if let Some(b) = done(&mut out, i, r) {
                            out.doh3.get_or_insert(b);
                        }
                    }
                }
            }
        }
        // 對外埠號可能不同（例如 WAN 443 → 本機 8443）：listen.doh.altSvcPort 可以指定
        let adv = alt_svc_port(cfg, out.doh3.map(|b| b.port()), port);
        opts.alt_svc = crate::httpsys::alt_svc(plan3, out.doh3.map(|b| b.port()), port, sys_alt, adv);
        let mut urls_json = Vec::new();
        if mode == WinMode::HttpSys {
            out.httpsys_port = Some(port);
            // 上一輪自己監聽這個埠（改成 HTTP.sys 共用之後重新載入）：先關掉留著的，讓 HTTP.sys 接手
            crate::listenbank::release_unused(crate::listenbank::Proto::Tcp, port);
            if plan3 == Doh3Plan::HttpSys {
                crate::listenbank::release_unused(crate::listenbank::Proto::Udp, port);
            }
            let started = crate::httpsys::plan(cfg)
                .map_err(anyhow::Error::msg)
                .and_then(|(_, _, p)| crate::httpsys::start(&p, resolver.clone(), opts.clone()));
            let any = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port);
            match started {
                Ok(srv) => {
                    let failed: Vec<String> = srv.urls.iter().filter_map(|u| u.error.clone()).collect();
                    for u in &srv.urls {
                        urls_json.push(json!({ "url": u.url, "ok": u.error.is_none(), "error": u.error }));
                    }
                    out.detail.push(ListenerInfo {
                        proto: "doh",
                        bind: "httpsys".into(),
                        port,
                        bound: Some(any),
                        tls: true,
                        error: (!failed.is_empty()).then(|| failed.join("；")),
                    });
                    out.doh = Some(any);
                    if plan3 == Doh3Plan::HttpSys {
                        out.detail.push(ListenerInfo {
                            proto: "doh3",
                            bind: "httpsys".into(),
                            port,
                            bound: Some(any),
                            tls: true,
                            error: None,
                        });
                        out.doh3 = Some(any);
                    }
                    out.httpsys = Some(Arc::new(srv));
                }
                // 登記失敗（沒有權限、沒有網域…）只記警告，其他監聽照常
                Err(e) => skip(
                    &mut out,
                    "doh",
                    &["httpsys".to_string()],
                    port,
                    &format!("HTTP.sys 共用沒有啟動：{e:#}"),
                ),
            }
        } else {
            let tls = doh_uses_tls(cfg, base);
            match (tls, cert_for(cfg, "doh", base)) {
                (true, None) => skip(
                    &mut out,
                    "doh",
                    &hosts,
                    port,
                    "DoH 設定成要 TLS（listen.doh.tls）但是沒有憑證（tls.cert / key 或 listen.doh.cert / key），沒有啟動",
                ),
                (tls, pair) => {
                    let certs = pair.filter(|_| tls).map(&mut store_for);
                    for (i, a) in targets(&mut out, "doh", &hosts, port, tls) {
                        let r = listen_doh(a, certs.clone(), resolver.clone(), opts.clone(), limits.clone()).await;
                        if let Some(b) = done(&mut out, i, r) {
                            if !tls {
                                info!("{}", plain_doh_note(b));
                            }
                            out.doh.get_or_insert(b);
                        }
                    }
                }
            }
        }
        out.doh_mode = json!({
            "configured": configured, "mode": mode.name(), "reason": mode_reason,
            "urls": urls_json, "enableHttp3": sys_h3, "enableAltSvc": sys_alt,
            "altSvc": opts.alt_svc,
        });
        out.doh3_provider = match plan3 {
            Doh3Plan::Off => json!({ "provider": "none", "reason": "沒有開 HTTP/3（listen.doh.http3）" }),
            Doh3Plan::HttpSys if out.doh3.is_some() => {
                json!({ "provider": "httpsys", "reason": format!("HTTP.sys 開了 HTTP/3（EnableHttp3），登記的網址自動支援 UDP {port}") })
            }
            Doh3Plan::HttpSys => json!({ "provider": "none", "reason": "HTTP.sys 開了 HTTP/3，但是網址沒有登記成功" }),
            Doh3Plan::Kuroshio => match out.doh3 {
                Some(b) => json!({ "provider": "kuroshio", "reason": format!("黑潮 DNS 自己聽 UDP {}", b.port()) }),
                None => json!({
                    "provider": "none",
                    "reason": out.detail.iter().filter(|l| l.proto == "doh3").find_map(|l| l.error.clone()).unwrap_or_else(|| "DoH3 沒有啟動".into()),
                }),
            },
        };
    }
    out
}

/// DoH 用純 HTTP 時啟動日誌的說明（3.6.2；行為照舊，只是講清楚）。只綁本機、沒開 `listen.doh.tls` 是給本機的反向代理
pub fn plain_doh_note(bound: SocketAddr) -> String {
    if bound.ip().is_loopback() {
        format!("DoH 在 {bound} 用純 HTTP（給本機的反向代理）；要 HTTPS 請設 listen.doh.tls")
    } else {
        format!("DoH 在 {bound} 用純 HTTP（沒有憑證，或設了 listen.doh.tls = false）；要 HTTPS 請設憑證與 listen.doh.tls")
    }
}

fn proto_label(p: &str) -> &'static str {
    match p {
        "dot" => "DoT",
        "doq" => "DoQ",
        "doh3" => "DoH3",
        _ => "DoH",
    }
}

/// 自備憑證（沒開內建 ACME）的啟動檢查：檔案不存在、過期、沒有涵蓋綁定網域時提醒。只讀不寫。
fn warn_manual_certs(cfg: &Value, base: &std::path::Path) {
    if get(cfg, "acme.enabled").and_then(Value::as_bool).unwrap_or(false) {
        return;
    }
    let on = |sec: &str| get(cfg, &format!("listen.{sec}.enabled")).and_then(Value::as_bool).unwrap_or(false);
    let http3 = on("doh") && get(cfg, "listen.doh.http3").and_then(Value::as_bool).unwrap_or(false);
    let used = [
        ("dot", on("dot")),
        ("doq", on("doq")),
        ("doh", on("doh") && doh_uses_tls(cfg, base)),
        ("doh3", http3),
    ];
    let mut seen: Vec<(PathBuf, PathBuf)> = Vec::new();
    let domain = kuroshio_config::bound_domain(cfg);
    for (proto, enabled) in used {
        let Some(pair) = cert_for(cfg, proto, base).filter(|_| enabled) else {
            continue;
        };
        if seen.contains(&pair) {
            continue;
        }
        for p in crate::certinfo::problems(&pair.0, &pair.1, &domain) {
            warn!("{p}");
        }
        seen.push(pair);
    }
}

/// DDR：區網裝置查 `_dns.resolver.arpa` 時告訴它們有哪些加密協議（規格 01 第 2 節）
fn set_ddr(cfg: &Value, r: &Resolver, e: &Encrypted) {
    use kuroshio_proto::logic::DdrEndpoint;
    if !get(cfg, "listen.ddr").and_then(Value::as_bool).unwrap_or(false) {
        return;
    }
    let target = get(cfg, "site.hostname").and_then(Value::as_str).unwrap_or("").to_string();
    if target.is_empty() {
        warn!("DDR 需要網域（tls.domain / site.hostname），沒有啟用");
        return;
    }
    let path = get(cfg, "listen.doh.path").and_then(Value::as_str).unwrap_or("/dns-query");
    let mut eps = Vec::new();
    if let Some(d) = e.doh {
        let mut alpn = vec!["h2".to_string()];
        if e.doh3.map(|h| h.port() == d.port()).unwrap_or(false) {
            alpn.push("h3".into());
        }
        eps.push(DdrEndpoint {
            alpn,
            port: d.port(),
            dohpath: Some(format!("{path}{{?dns}}")),
        });
    }
    if let Some(h) = e.doh3.filter(|h| e.doh.map(|d| d.port() != h.port()).unwrap_or(true)) {
        eps.push(DdrEndpoint {
            alpn: vec!["h3".into()],
            port: h.port(),
            dohpath: Some(format!("{path}{{?dns}}")),
        });
    }
    if let Some(d) = e.dot {
        eps.push(DdrEndpoint {
            alpn: vec!["dot".into()],
            port: d.port(),
            dohpath: None,
        });
    }
    if let Some(d) = e.doq {
        eps.push(DdrEndpoint {
            alpn: vec!["doq".into()],
            port: d.port(),
            dohpath: None,
        });
    }
    if eps.is_empty() {
        warn!("DDR：沒有任何加密協議在執行，沒有啟用");
        return;
    }
    info!("DDR 已啟用：{target}（{} 種加密協議）", eps.len());
    *r.ddr.write().unwrap() = Some((target, eps));
}

/// 唯讀資料（種子、評測名單、CDN 官方範圍）的位置：
/// KUROSHIO_SHARE → system.dataDir → 執行檔旁的 data/ → /usr/share/kuroshio → ./data
pub fn share_dir(cfg: &Value) -> PathBuf {
    if let Some(p) = std::env::var_os("KUROSHIO_SHARE") {
        return PathBuf::from(p);
    }
    if let Some(p) = get(cfg, "system.dataDir").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(d) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.join("data")))
        .filter(|d| d.is_dir())
    {
        return d;
    }
    let sys = PathBuf::from("/usr/share/kuroshio");
    if sys.is_dir() {
        return sys;
    }
    PathBuf::from("./data")
}

/// 執行期暫存（鎖、評測報表）：一律放記憶體（tmpfs / 暫存資料夾），不寫 Flash
pub fn runtime_dir(cfg: &Value) -> PathBuf {
    match get(cfg, "system.runtimeDir").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None if cfg!(windows) => std::env::temp_dir().join("kuroshio"),
        None => PathBuf::from("/tmp/kuroshio"),
    }
}

/// 排程器：每日上游評測、CDN 範圍 / 網段分類（每週）、台灣節點池（每日）、台灣 IP 清單（每月）
fn start_scheduler(
    cfg: &Value,
    persister: &Arc<Mutex<Persister>>,
    base_dir: &std::path::Path,
    cdn: Option<&Arc<kuroshio_cdn::Cdn>>,
    access: Option<&Arc<crate::ipfilter::Access>>,
) -> Arc<kuroshio_jobs::Scheduler> {
    use kuroshio_jobs::{Options, Scheduler, JOBS_STATE_FILE};
    let state_dir = persist_dir(cfg);
    let mut o = Options::new(&state_dir, base_dir);
    // 記憶體吃緊、或系統時間還沒對時（排程與 TLS 都靠正確的時間）：不啟動新工作，執行中的在 checkpoint 暫停
    o.should_defer = Some(Arc::new(|| pressure() != Pressure::Normal || !crate::clock::synced()));
    o.lock_dir = Some(runtime_dir(cfg).join("locks"));
    // 串接中由上游黑潮提供結果的工作：補跑不排隊、不跑（3.4.2）
    o.provided = Some(Arc::new(crate::chain::share_skips));
    // 正在驗證上游黑潮、或串接了還沒同步過：先等第一次同步，再決定要不要補跑（最多 10 分鐘）
    o.provided_pending = Some(Arc::new(crate::chain::share_pending));
    // 自動上游還沒評測過（來自預設名單、或舊版的種子：upstreams.json 沒有 generatedAt）：
    // 每日評測的補跑排在 cdn-scan 前面（3.5.0）
    let up_file = state_path(
        cfg,
        get(cfg, "upstream.autoStateFile")
            .and_then(Value::as_str)
            .unwrap_or("./state/upstreams.json"),
    );
    o.catch_up_first = Some(Arc::new(move |name: &str| {
        name == "dns-benchmark" && !upstreams_benchmarked(&up_file)
    }));
    let slot: Arc<std::sync::OnceLock<std::sync::Weak<Scheduler>>> = Arc::new(std::sync::OnceLock::new());
    let (s2, p2) = (slot.clone(), persister.clone());
    o.on_run = Some(Arc::new(|name, start| {
        let what = format!("執行工作 {name}");
        if start {
            crate::mempeak::begin(&what)
        } else {
            crate::mempeak::done(&what)
        }
    }));
    o.on_state_change = Some(Arc::new(move || {
        if let Some(s) = s2.get().and_then(|w| w.upgrade()) {
            let (name, bytes) = s.snapshot();
            p2.lock().unwrap().stage(name, bytes);
        }
    }));
    let saved = persister.lock().unwrap().load(JOBS_STATE_FILE);
    let mut scfg = cfg.clone();
    // access.localUpdate=false 也關掉台灣 IP 清單的每月工作（排程清單裡顯示「已停用」）
    if access.map(|a| !a.settings.auto_update).unwrap_or(false) {
        if let Some(j) = scfg.pointer_mut("/jobs/tw-ip").and_then(Value::as_object_mut) {
            j.insert("enabled".into(), json!(false));
        }
    }
    let sched = Arc::new(Scheduler::new(scfg, saved.as_deref(), o));
    let _ = slot.set(Arc::downgrade(&sched));
    // 每日評測：可以的話在子程序跑（結束後記憶體全部還給系統，見 benchjob.rs）
    sched.register("dns-benchmark", crate::benchjob::BenchJob::new(cfg, &state_dir, base_dir));
    if let Some(cdn) = cdn {
        register_cdn_jobs(&sched, cdn);
    }
    if let Some(a) = access {
        register_twip_job(&sched, a, persister, runtime_dir(cfg));
    }
    // 排定時間、補跑計畫都用牆上時間算：系統時間對時之後才開始排程（1970 年算出來的時間點沒有意義）
    let s2 = sched.clone();
    tokio::spawn(async move {
        crate::clock::wait_synced().await;
        s2.start();
        // 3.5.0 F14：接手上一輪（重新載入前）排隊中與執行到一半的工作
        let handed = {
            let mut g = JOB_HANDOFF.lock().unwrap();
            match g.as_ref() {
                Some((dir, ..)) if *dir == state_dir => g.take(),
                _ => None,
            }
        };
        if let Some((_, at, h)) = handed {
            s2.adopt(h, at.elapsed());
        }
    });
    sched
}

/// `upstreams.json` 是不是評測過的結果（有 `generatedAt`）。預設名單產生的初始上游、讀不到的都不算
fn upstreams_benchmarked(path: &std::path::Path) -> bool {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v.get("generatedAt").is_some_and(Value::is_string))
}

/// 背景工作用的記憶體檢查：吃緊時回傳原因。記憶體控制改版時只要改這裡
pub fn job_memory_short() -> Option<String> {
    match pressure() {
        Pressure::Normal => None,
        Pressure::Low => Some("記憶體偏低".into()),
        Pressure::Critical => Some("記憶體不足".into()),
    }
}

/// 台灣 IP 清單（規格 08）：每月在本機慢慢重新產生，不連任何專案伺服器。
/// 成功後換上規則、經快照寫入器壓縮存檔（內容沒變不寫）、通知防火牆
fn register_twip_job(
    sched: &Arc<kuroshio_jobs::Scheduler>,
    access: &Arc<crate::ipfilter::Access>,
    persister: &Arc<Mutex<Persister>>,
    runtime: PathBuf,
) {
    use kuroshio_jobs::twip::{system_load, Hooks, Sources, TwIpJob};
    // 工作只留存取控制的弱參照：存取控制的 `update_status` 抓著這個工作，兩邊都用強參照就是一個循環，
    // 每次重新載入設定整份存取控制（台灣 IP 規則）都放不掉（3.5.1 測試版 D3 的重新載入 RSS）
    let (a1, a2, p2) = (Arc::downgrade(access), Arc::downgrade(access), persister.clone());
    let state_in_ram = persister.lock().unwrap().policy().class == StorageClass::Ram;
    let hooks = Hooks {
        current: Arc::new(move || a1.upgrade().map_or((None, false), |a| a.data_and_origin())),
        memory_short: Arc::new(job_memory_short),
        load: Arc::new(system_load),
        install: Arc::new(move |t, bytes: Vec<u8>| {
            let Some(a2) = a2.upgrade() else {
                anyhow::bail!("這一輪已經結束（重新載入設定），新的清單由下一輪重新產生");
            };
            a2.set_data(t, crate::ipfilter::LOCAL_SOURCE);
            crate::observe::set_isp_tw_ip(a2.data());
            p2.lock().unwrap().stage(crate::ipfilter::STATE_FILE, bytes.clone());
            tokio::spawn(crate::ipfilter::after_update(runtime.clone(), bytes));
            Ok(())
        }),
        state_in_ram,
    };
    let job = TwIpJob::new(Sources::default(), hooks);
    let j2 = job.clone();
    access.set_update_status(Arc::new(move || j2.status_json()));
    sched.register("tw-ip", job);
}

/// CDN 工作的執行環境：接上排程器的檢查點（讓出 CPU、記憶體吃緊時暫停）
fn cdn_job_ctx(ctx: kuroshio_jobs::JobCtx, cdn: Arc<kuroshio_cdn::Cdn>) -> kuroshio_cdn::jobs::JobCtx {
    let cfg = (*ctx.cfg).clone();
    let hook: kuroshio_cdn::jobs::Checkpoint = Arc::new(move || {
        let ctx = ctx.clone();
        Box::pin(async move { ctx.checkpoint().await })
    });
    kuroshio_cdn::jobs::JobCtx::new(cfg, cdn).with_checkpoint(hook)
}

/// CDN 的三個背景工作（同 2.x `jobs/cdn-*.js`，但在同一個行程裡跑，直接更新記憶體裡的狀態）
fn register_cdn_jobs(sched: &Arc<kuroshio_jobs::Scheduler>, cdn: &Arc<kuroshio_cdn::Cdn>) {
    use kuroshio_cdn::jobs::{pool, ranges, scan};
    let c = cdn.clone();
    sched.register("cdn-ranges", move |ctx: kuroshio_jobs::JobCtx| {
        let c = c.clone();
        async move {
            if crate::chain::share_skips("cdn-ranges") {
                info!("cdn-ranges：由上游黑潮提供，略過");
                return Ok(());
            }
            let r = ranges::run(&cdn_job_ctx(ctx, c)).await;
            // 3.6.3：範圍有更新時重新讀了範圍與網段分類（3.6.2 D3：那 10 分鐘 RSS 一次多 13 MB、之後沒有還）。
            // 3.6.4：沒有更新、甚至失敗也一樣下載過了（Azure 約 4.6 MB、AWS 約 2.7 MB 的原文），所以每次都整理一次。
            // 下載跨過 `.await` 會換工作執行緒，做配置的那幾條由 `collect_thread` 要求它們閒下來時各自整理（`on_worker_park`）
            crate::allocator::collect_thread(match &r {
                Ok(r) if r.changed => "重新載入 CDN 範圍",
                _ => "下載 CDN 範圍",
            });
            let r = r?;
            crate::chain::note_own_run("cdn-ranges");
            info!(
                "CDN 官方範圍：{} 家，{}",
                r.providers.len(),
                if r.changed { "有更新" } else { "沒有變動" }
            );
            Ok(())
        }
    });
    let c = cdn.clone();
    // 有手動執行的工作在等時，在一家 CDN 掃完的邊界讓出、5 分鐘後續跑（跳過已經掃完的那幾家），最多讓出 3 次（3.5.0）
    let resume: Arc<Mutex<scan::Resume>> = Default::default();
    sched.register("cdn-scan", move |ctx: kuroshio_jobs::JobCtx| {
        let (c, resume) = (c.clone(), resume.clone());
        async move {
            if crate::chain::share_skips("cdn-scan") {
                info!("cdn-scan：由上游黑潮提供，略過");
                return Ok(());
            }
            let (skip, may_yield) = resume.lock().unwrap().prepare(Instant::now());
            let mut cctx = cdn_job_ctx(ctx.clone(), c);
            cctx.scan_skip = skip;
            if may_yield && ctx.can_requeue() {
                let ctx2 = ctx.clone();
                cctx = cctx.with_yield_check(Arc::new(move || ctx2.priority_waiting()));
            }
            let r = scan::run(&cctx).await?;
            resume.lock().unwrap().finish(&r, Instant::now());
            if r.yielded {
                ctx.request_later(Duration::from_secs(300), "續跑（讓給手動執行的工作）");
                return Ok(());
            }
            if r.changed {
                crate::allocator::collect_thread("重新載入 CDN 網段分類");
            }
            crate::chain::note_own_run("cdn-scan");
            info!(
                "CDN 網段分類：{} 家，{}",
                r.providers.len(),
                if r.changed { "有更新" } else { "沒有變動" }
            );
            Ok(())
        }
    });
    let c = cdn.clone();
    sched.register("cdn-pool", move |ctx: kuroshio_jobs::JobCtx| {
        let c = c.clone();
        async move {
            if crate::chain::share_skips("cdn-pool") {
                info!("cdn-pool：由上游黑潮提供，略過");
                return Ok(());
            }
            let r = pool::run(&cdn_job_ctx(ctx, c.clone())).await?;
            crate::chain::note_own_run("cdn-pool");
            info!(
                "台灣節點池更新：{} 家（IPv6 {}）",
                r.providers.len(),
                if r.v6_ok { "可用" } else { "不可用" }
            );
            // 新的節點池：15 秒後重新量一次健康與品質
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                c.health_check().await;
                c.quality_check().await;
            });
            Ok(())
        }
    });
    // 3.5.0 E4、E5：這台目前的情況（串接中、記憶體壓力）。每輪健檢與抽查詢問時才讀，不在查詢路徑上
    cdn.set_line_env(|| kuroshio_cdn::LineEnv {
        chained: crate::chain::cdn_by_upstream(),
        memory_normal: pressure() == crate::sysinfo::Pressure::Normal,
    });
    // 某一家的節點不夠：提早跑節點池。同一家一直不夠（重建也補不起來，例如沒有 IPv6 對外連線）時退避：
    // 距上次執行至少 1 小時 → 6 小時 → 24 小時；超過 26 小時沒再發生就回到 1 小時
    let weak = Arc::downgrade(sched);
    let backoff: Arc<Mutex<HashMap<String, (usize, Instant)>>> = Default::default();
    cdn.set_on_low_pool(move |provider| {
        let Some(s) = weak.upgrade() else { return };
        let gap = {
            let mut b = backoff.lock().unwrap();
            low_pool_gap_min(b.entry(provider.to_string()).or_insert((0, Instant::now())), Instant::now())
        };
        let r = s.request_with_gap("cdn-pool", &format!("{provider} 節點不足"), gap);
        if r.get("ok").and_then(Value::as_bool) != Some(true) {
            // 沒有排進去（剛執行過、執行中、已在佇列）不算一次
            let mut b = backoff.lock().unwrap();
            if let Some(e) = b.get_mut(provider) {
                e.0 = e.0.saturating_sub(1);
            }
        }
    });
}

/// 節點不足時重建節點池的最短間隔（分鐘）。`entry` = (連續次數, 上次時間)，呼叫一次算一次：
/// 1 小時 → 6 小時 → 24 小時；距上次超過 26 小時就重新從 1 小時開始
fn low_pool_gap_min(entry: &mut (usize, Instant), now: Instant) -> f64 {
    const STEPS: [f64; 3] = [60.0, 360.0, 1440.0];
    if entry.0 > 0 && now.saturating_duration_since(entry.1) > Duration::from_secs(26 * 3600) {
        entry.0 = 0;
    }
    let gap = STEPS[entry.0.min(STEPS.len() - 1)];
    entry.0 += 1;
    entry.1 = now;
    gap
}

/// 社群的對外端點（好友連過來的網址）。OpenWrt 的 UCI 轉換會依 LuCI 的設定填好；
/// JSON 設定（Windows、其他 Linux）沒寫 `community.endpoints` 時，依實際開啟的 DoH / DoT / DoQ 與網域自動產生：
/// `https://<網域>[:對外埠]/.well-known/kuroshio`、`dot://<網域>:<埠>`、`doq://<網域>:<埠>`。有明確填寫的一律不動。
pub fn community_section(cfg: &Value, base: &std::path::Path) -> Option<Value> {
    let mut c = get(cfg, "community")?.clone();
    let given = match c.get("endpoints") {
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str().is_some_and(|s| !s.trim().is_empty())),
        Some(Value::Object(o)) => o.values().any(|x| x.as_str().is_some_and(|s| !s.trim().is_empty())),
        _ => false,
    };
    let domain = c
        .get("domain")
        .and_then(Value::as_str)
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| kuroshio_config::bound_domain(cfg));
    if given || domain.is_empty() {
        return Some(c);
    }
    let on = |p: &str| get(cfg, &format!("listen.{p}.enabled")).and_then(Value::as_bool).unwrap_or(false);
    let mut eps = serde_json::Map::new();
    if on("doh") {
        let port = public_doh_port(cfg, doh_uses_tls(cfg, base));
        let p = if port == 443 { String::new() } else { format!(":{port}") };
        eps.insert("doh".into(), json!(format!("https://{domain}{p}/.well-known/kuroshio")));
    }
    if on("dot") {
        eps.insert("dot".into(), json!(format!("dot://{domain}:{}", public_port(cfg, "dot", 853))));
    }
    if on("doq") {
        eps.insert("doq".into(), json!(format!("doq://{domain}:{}", public_port(cfg, "doq", 853))));
    }
    if let Some(o) = c.as_object_mut() {
        o.insert("endpoints".into(), Value::Object(eps));
    }
    Some(c)
}

/// 串接模式（規格 10 的 4.4）：登記中下游的來源位址更新到存取控制（每 60 秒清一次過期的；登記表變動時立刻）。
/// `allow_downstream` 關著時登記表永遠是空的，不用起工作。重新載入後回應器（連同登記表）重建，舊的工作自己結束
fn spawn_chain_grants(grants: &Arc<crate::chain::grants::Grants>, access: &Arc<crate::ipfilter::Access>) {
    if !grants.allow_downstream() {
        return;
    }
    let (g, a) = (Arc::downgrade(grants), Arc::downgrade(access));
    tokio::spawn(async move {
        loop {
            let Some(grants) = g.upgrade() else { return };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                _ = grants.changed() => {}
            }
            let Some(access) = a.upgrade() else { return };
            let now = std::time::Instant::now();
            grants.sweep(now);
            access.set_chain(&grants.allowed_addrs(now));
        }
    });
}

/// 串接模式的下游狀態機（規格 10 的 1.4～1.8）：綁定跨重新載入（行程層級）、不跨重開機；
/// 信任過的上游金鑰存在快照目錄（3.5.3）
fn start_chain(cfg: &Value, base_dir: &std::path::Path, resolver: &Arc<Resolver>) {
    use crate::chain::{client, ident};
    let settings = kuroshio_config::chain::ChainSettings::from_cfg(cfg);
    let c = crate::chain::current().unwrap_or_else(|| {
        let key = Arc::new(ident::NodeKey::new(ident::key_dir(cfg, base_dir)));
        let c = client::Client::new(settings.clone(), key, client::Timing::from_env());
        crate::chain::install(c.clone());
        c
    });
    c.set_gateway_override(crate::pathcheck::gateway_override());
    // 信任過的上游金鑰、等待確認的新金鑰（3.5.3）：存在快照目錄，跨重新啟動
    c.set_trust_file(persist_dir(cfg).join(client::TRUST_FILE));
    // 上游回應器（規格 1.9，在明文監聽之前已經建立）：串接中把上游的節點 ID 鏈告訴它（防迴圈）
    c.attach(settings, &resolver.upstreams, resolver.chain.get());
    c.spawn();
}

/// 社群共享 v2（規格 03）：金鑰在 community.dir，狀態經快照寫入器存在 state/community/
fn start_community(
    cfg: &Value,
    base_dir: &std::path::Path,
    resolver: &Arc<Resolver>,
    cdn: Option<Arc<kuroshio_cdn::Cdn>>,
) -> Option<Arc<kuroshio_community::Community>> {
    use kuroshio_community::{Community, Config, Options};
    let c = Config::from_json(&community_section(cfg, base_dir)?);
    if !c.enabled {
        return None;
    }
    let key_dir = crate::chain::ident::key_dir(cfg, base_dir);
    let mut opts = Options::new(key_dir, persist_dir(cfg));
    opts.provider = Arc::new(crate::community_bridge::CdnData::new(
        cdn.clone(),
        Some(resolver.upstreams.clone()),
        kuroshio_config::own_base_domains(cfg),
    ));
    let node = match Community::open(c, opts) {
        Ok(n) => n,
        Err(e) => {
            warn!("社群共享無法啟動：{e:#}");
            return None;
        }
    };
    resolver.community.set(node.clone());
    if let Some(a) = resolver.access.get() {
        crate::community_bridge::spawn_friend_ips(Arc::downgrade(&node), a.clone());
    }
    if let Some(cdn) = &cdn {
        cdn.set_hints(Some(Arc::new(crate::community_bridge::CommunityHints(Arc::downgrade(&node)))));
    }
    let n = node.clone();
    tokio::spawn(async move {
        // 加密監聽啟動後再做自我檢查（回連自己的網域）；好友之間都是 TLS，系統時間對時之後才開始
        tokio::time::sleep(Duration::from_secs(10)).await;
        crate::clock::wait_synced().await;
        n.check().await;
        let mut minute = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            minute += 1;
            if pressure() == Pressure::Critical || !crate::clock::synced() {
                continue;
            }
            // tick 內含每小時的維護（長期失聯的好友、品質分數、過期資料）
            n.tick().await;
            if minute.is_multiple_of(60) {
                n.check().await;
            }
        }
    });
    info!("社群共享已啟用");
    Some(node)
}

type BoxFut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// CDN 台灣節點：讀狀態（經過快照寫入器，記下雜湊）、接上解析器、啟動定時檢查
/// `cdn.lite` 是 "auto" 時，實體記憶體小於這個值（MB）就減量（3.4.2：padavan-tw 的 128 MB 模擬裡，
/// CDN 驗證是主要負擔；512 MB 的 D3 不受影響）
const LITE_BELOW_MB: u64 = 160;

/// CDN 網域資料庫：在背景執行緒載入（大的分片要解壓、解析），DNS 監聽已經在回答查詢了
async fn start_cdn(cfg: &Value, resolver: &Arc<Resolver>, persister: &Arc<Mutex<Persister>>) -> Option<Arc<kuroshio_cdn::Cdn>> {
    if !get(cfg, "cdn.enabled").and_then(Value::as_bool).unwrap_or(true) {
        // 關掉 CDN：上一輪交出的網域資料庫照舊丟掉（3.6.0 F2）
        drop_cdn_handoff();
        return None;
    }
    let handoff = take_cdn_handoff(cfg);
    let net: Arc<dyn kuroshio_cdn::Net> = Arc::new(kuroshio_cdn::RealNet::new(resolver.iprank.clone()));
    let paths = kuroshio_cdn::Paths::new(persist_dir(cfg), share_dir(cfg));
    let (mut c2, p2) = (cfg.clone(), persister.clone());
    // 小機器減量（3.4.2）：`cdn.lite` 是 "auto"（預設）時，實體記憶體小於 LITE_BELOW_MB 就減量（不是關掉）
    if kuroshio_cdn::config::lite_value(get(&c2, "cdn.lite")).is_none() {
        let small = crate::sysinfo::mem_bytes().0.is_some_and(|t| t < LITE_BELOW_MB * 1024 * 1024);
        if let Some(c) = c2.get_mut("cdn").and_then(Value::as_object_mut) {
            c.insert("lite".into(), Value::Bool(small));
        }
        if small {
            info!("CDN：記憶體小於 {LITE_BELOW_MB} MB，減量（只驗證問過 2 次以上的網域、每分鐘最多驗證 30 個、節點池測速 4 個節點）");
        }
    }
    // 小 Flash 的磁碟預算（3.5.0 C5）：`cdn.dbDiskBudgetKB` 是 "auto"（預設）時依狀態目錄所在的檔案系統大小換算成數字
    // （64 MB 以上、讀不到大小 = 0 = 不限）
    let budget_kb = crate::space::cdn_db_budget_kb(get(&c2, "cdn.dbDiskBudgetKB"), crate::space::total_bytes(&persist_dir(cfg)));
    if let Some(c) = c2.get_mut("cdn").and_then(Value::as_object_mut) {
        c.insert("dbDiskBudgetKB".into(), json!(budget_kb));
    }
    if budget_kb > 0 {
        info!(
            "CDN：網域資料的磁碟預算 {budget_kb} KB（cdn.dbDiskBudgetKB；超過時淘汰最久沒用的網域，把空間留給過濾清單的本機副本；0 = 不限）"
        );
    }
    // 重新載入：上一輪交出的網域資料庫直接用，不讀分片（3.6.0 F2）；冷資料（已經移出記憶體的）照樣留在磁碟
    let (db, files) = match handoff {
        Some(h) => (Some(h.db), h.files),
        None => (None, Vec::new()),
    };
    let cdn = tokio::task::spawn_blocking(move || {
        let c = kuroshio_cdn::Cdn::load_adopting(&c2, paths, net, &|rel| p2.lock().unwrap().load(rel), db);
        // 3.6.1：解壓縮、解析分片的暫存在這條執行緒上放掉，做完整理一次
        crate::allocator::collect_thread("載入 CDN 網域資料庫");
        c
    })
    .await
    .ok()?;
    if cdn.adopted_db() {
        persister.lock().unwrap().adopt_written(files);
    }
    if !cdn.enabled() {
        return None;
    }
    resolver.set_cdn(Some(cdn.clone()));
    // 3.5.2 積極台灣節點：台灣 IP 範圍（tw-ip.json，同來源存取控制用的那一份）交給 CDN，判斷「原本就在台灣」、
    // Akamai 這類 ECS 型拿到的是不是台灣業者網路裡的節點。之後每 10 分鐘看有沒有換過（每月工作、本機副本讀回來），換了才重建
    {
        let (c, r) = (cdn.clone(), resolver.clone());
        tokio::spawn(async move {
            let mut last: Option<Arc<kuroshio_jobs::geo::TwIp>> = None;
            let mut first = true;
            loop {
                let cur = r.access.get().and_then(|a| a.data());
                let same = match (&last, &cur) {
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    (None, None) => true,
                    _ => false,
                };
                if first || !same {
                    let list: Vec<String> = cur
                        .as_ref()
                        .map(|t| {
                            let all = t.all();
                            all.v4_cidrs().into_iter().chain(all.v6_cidrs()).collect()
                        })
                        .unwrap_or_default();
                    c.set_tw_ip(list.iter().map(String::as_str));
                    last = cur;
                    first = false;
                }
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
        });
    }
    let min = |k: &str, d: u64| Duration::from_secs(get(cfg, k).and_then(Value::as_u64).unwrap_or(d).max(1) * 60);
    let periodic = |first: Duration, every: Duration, f: fn(Arc<kuroshio_cdn::Cdn>) -> BoxFut| {
        let c = cdn.clone();
        tokio::spawn(async move {
            tokio::time::sleep(first).await;
            // 開機時還不知道會不會串接（第一次路徑檢查、驗證上游黑潮）：先等，最多 3 分鐘
            let t0 = Instant::now();
            while crate::chain::deciding() && t0.elapsed() < Duration::from_secs(180) {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            loop {
                // 系統時間沒對時：驗證、量測的結果帶著錯的時間，不做（不寫進學到的資料）。
                // 串接中：CDN 節點由上游黑潮處理，這台不改寫，健康檢查、品質量測、複驗都不做（3.4.2：
                // 以前重新啟動 2 分鐘後的複驗照樣連到 CDN 節點）
                if pressure() == Pressure::Normal && crate::clock::synced() && !crate::chain::cdn_by_upstream() {
                    f(c.clone()).await;
                }
                tokio::time::sleep(every).await;
            }
        });
    };
    periodic(Duration::from_secs(20), min("cdn.healthIntervalMin", 30), |c| {
        Box::pin(async move {
            c.health_check().await;
        })
    });
    // 沒有台灣 POP 的 CDN（Fastly）：量各鄰近節點的延遲 / 抖動 / 掉包，海纜壅塞時自動換 POP
    periodic(Duration::from_secs(60), min("cdn.qualityIntervalMin", 5), |c| {
        Box::pin(async move {
            c.quality_check().await;
        })
    });
    // 換過去的節點壞了立刻換備用（3.7.0，`cdn.watch`）：只看正在用的，沒有人用就什麼都不做
    if cdn.cfg.enabled && cdn.cfg.watch {
        let every = kuroshio_cdn::watch::TICK * if cdn.cfg.lite { 2 } else { 1 };
        periodic(Duration::from_secs(45), Duration::from_secs(every), |c| {
            Box::pin(async move {
                c.watch_tick().await;
            })
        });
    }
    // 啟動 2 分鐘後先複驗一次：種子資料裡過期的驗證結果不用等一小時
    periodic(Duration::from_secs(120), Duration::from_secs(3600), |c| {
        Box::pin(async move {
            // 3.5.1：分批走過全部網域、批與批之間會停一下：放在 blocking 執行緒上
            let _ = tokio::task::spawn_blocking(move || {
                c.recheck();
                crate::allocator::collect_thread("CDN 定時複驗");
            })
            .await;
        })
    });
    spawn_wan_subnet(resolver.clone(), 5, false);
    Some(cdn)
}

/// WAN 變動時要重設的線路狀態（3.7.2：只寫在這裡；收到通知、自己偵測到換了線路都呼叫）
pub fn wan_changed(r: &Resolver) {
    kuroshio_net::uplink::global().reset();
    kuroshio_net::path::forget_v6();
    // 線路感知（3.5.0 E3）：wanEpoch 加 1、reach 標成過期、清掉機房切換的連續計數與暫緩（不補跑健檢或掃描）
    if let Some(c) = r.cdn() {
        c.on_wan_changed();
    }
}

/// 偵測本機對外 IPv4（Cloudflare /cdn-cgi/trace），用它的 /24 當 ECS 子網路。
/// 第一次在 `first_delay` 秒後，失敗再試 4 次（間隔漸長）；系統時間沒對時（TLS 驗不過）時先等，不算一次失敗。
/// WAN 變動（`kuroshio notify wan-changed`）時用 `first_delay = 0` 重新偵測
/// 偵測對外 IP 的 /24（ECS、3.5.0 E10 的 ISP 群組）。`notified`：WAN 變動的通知已經呼叫過
/// [`wan_changed`]；不是通知來的（啟動時）而偵測到的子網路跟上一次不一樣，才在這裡呼叫（E3）
pub fn spawn_wan_subnet(resolver: Arc<Resolver>, first_delay: u64, notified: bool) {
    tokio::spawn(async move {
        for attempt in 0..5u64 {
            tokio::time::sleep(Duration::from_secs(if attempt == 0 { first_delay } else { 5 + attempt * 30 })).await;
            crate::clock::wait_synced().await;
            let req = crate::fetch::Request {
                method: "GET",
                headers: vec![],
                body: None,
            };
            let Ok((200, body)) = crate::fetch::request("https://1.1.1.1/cdn-cgi/trace", &req, 4096, Duration::from_secs(5)).await else {
                continue;
            };
            let text = String::from_utf8_lossy(&body);
            let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).map(String::from);
            let Some(ip) = field("ip=").and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) else {
                continue;
            };
            let o = ip.octets();
            let net = std::net::Ipv4Addr::new(o[0], o[1], o[2], 0);
            let subnet = (IpAddr::V4(net), 24);
            let prev = resolver.ecs_subnet.write().unwrap().replace(subnet);
            if let Some(c) = resolver.cdn() {
                c.ecs_add_subnet(&format!("{net}/24"));
            }
            if !notified && prev.is_some_and(|p| p != subnet) {
                wan_changed(&resolver);
            }
            // 3.5.0 E10：ISP 群組跟著對外 IP 重算（只在這裡與台灣 IP 資料換新時做一次區間查找）
            crate::observe::set_isp_sources(Some(subnet), resolver.access.get().and_then(|a| a.data()));
            info!(
                "本機對外 IP 的 ECS 子網路 {net}/24（Cloudflare 目前分配到 {}）",
                field("colo=").unwrap_or_default()
            );
            return;
        }
        warn!("無法偵測對外 IP：問上游時不帶 ECS");
    });
}

pub const HOT_NAMES: &str = "hot-names.json";
/// 統計歷史快照
pub const STATS_FILE: &str = "stats.json";

/// 把最常查的網域（只有名稱與類型）交給快照排程（規格 06 第 1.2 節）。
/// 跟上一份名單合併（3.5.1，[`crate::cache::Cache::hot_merge_at`]）：這次開機的在前，上一份裡 7 天內出現過的接在後面
pub fn stage_hot_names(r: &Resolver, p: &Mutex<Persister>, n: usize) {
    if n == 0 {
        return;
    }
    let today = today_utc();
    let mut prev = r.hot_prev.lock().unwrap();
    let names = r.cache.lock().unwrap().hot_merge_at(n, &prev, today, Instant::now());
    if names.is_empty() {
        return;
    }
    if let Ok(b) = serde_json::to_vec(&encode_hot_names(&names)) {
        p.lock().unwrap().stage(HOT_NAMES, b);
    }
    *prev = names;
}

/// 今天（UTC 的 Unix 日數）；系統時間還沒對時時 None（預熱名單不衰退）
fn today_utc() -> Option<u32> {
    crate::clock::clock_synced().then(|| (crate::persist::now_secs() / 86_400).min(u32::MAX as u64 - 1) as u32)
}

/// 預熱名單的檔案格式（3.5.1）：還是字串陣列，`@` 加日數的一筆標記「後面這些名稱最後一次出現在哪一天」
/// （UTC 的 Unix 日數；`@?` 是不知道哪一天，系統時間還沒對時時寫的），例如
/// `["@20418", "1|www.example.com", "@20415", "28|www.example.net"]`。
/// 舊版讀到標記時當成格式不對的一筆略過（沒有 `|`），其他照舊預熱：降版也不會整份讀不進來
pub fn encode_hot_names(names: &[crate::cache::HotName]) -> Vec<String> {
    let mut out = Vec::with_capacity(names.len() + 8);
    let mut last = None;
    for (k, d) in names {
        if last != Some(*d) {
            out.push(if *d == crate::cache::UNKNOWN_DAY {
                "@?".to_string()
            } else {
                format!("@{d}")
            });
            last = Some(*d);
        }
        out.push(k.clone());
    }
    out
}

/// 讀預熱名單（[`encode_hot_names`]）：沒有標記的（3.5.0 以前的名單）是不知道哪一天（[`crate::cache::UNKNOWN_DAY`]），
/// 下一次寫出時當成那一天
pub fn decode_hot_names(raw: Vec<String>) -> Vec<crate::cache::HotName> {
    let mut day = crate::cache::UNKNOWN_DAY;
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        match s.strip_prefix('@') {
            Some(d) => day = d.parse().unwrap_or(crate::cache::UNKNOWN_DAY),
            None => out.push((s, day)),
        }
    }
    out
}

/// 開機預熱：依序重新查詢上次最常用的網域，每秒最多 `rate` 筆，照每台上游的狀況調整（[`crate::warmup`]，3.7.0）。
/// 讀進來的名單照寫出時的規則再過濾一次（[`crate::cache::cap_per_site`]）：3.5.0 以前寫的名單
/// 可能塞滿同一個網域底下的一次性子網域，不再逐一重問上游。
///
/// 重新載入時接手了上一輪的 DNS 快取（3.5.1）：不預熱。名單本來就是從那份快取取的，快取裡有的照常命中，
/// 沒有或過期的上一輪也是一樣、照一般查詢的流程更新；以前每次重新載入都把整份名單再問一次上游
/// （而且新的一輪上游的成敗紀錄是空的，每筆都同時問好幾台）。
/// `starts`：記最近幾次啟動時間的檔案（放記憶體），短時間連續重啟時先等穩定。回傳有沒有排預熱
fn spawn_warmup(r: Arc<Resolver>, p: Arc<Mutex<Persister>>, rate: u64, starts: PathBuf) -> bool {
    // 上一份名單（下一次寫出時跟它合併，3.5.1）：接手快取、不預熱時也要讀
    let raw: Vec<String> = p
        .lock()
        .unwrap()
        .load(HOT_NAMES)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let prev = decode_hot_names(raw);
    let raw: Vec<String> = prev.iter().map(|x| x.0.clone()).collect();
    *r.hot_prev.lock().unwrap() = prev;
    if r.cache_adopted.load(Ordering::Relaxed) {
        info!("重新載入：已經接手上一輪的 DNS 快取，不重跑開機預熱");
        r.warm.set_skipped();
        return false;
    }
    let before = raw.len();
    let keys = crate::cache::cap_per_site(raw, usize::MAX, r.params.special_use);
    if keys.is_empty() || rate == 0 {
        return false;
    }
    if keys.len() < before {
        info!(
            "開機預熱：名單 {before} 筆裡有 {} 筆是同一個網域底下過多的子網域或格式不對，略過不重查",
            before - keys.len()
        );
    }
    let delay = crate::warmup::restart_delay(&starts, crate::persist::now_secs());
    if delay > Duration::from_secs(3) {
        info!("開機預熱：最近幾分鐘重新啟動過，先等 {} 秒穩定下來再開始", delay.as_secs());
    }
    tokio::spawn(crate::warmup::run(
        r,
        keys,
        rate.min(u64::from(crate::warmup::RATE_MAX)) as u32,
        delay,
    ));
    true
}

/// 記最近幾次啟動時間的檔案：在執行期暫存資料夾（記憶體），同一台跑好幾個實例時用快照目錄分開
fn warm_starts_file(cfg: &Value) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    persist_dir(cfg).hash(&mut h);
    runtime_dir(cfg).join(format!("warm-starts-{:08x}", h.finish() as u32))
}

fn spawn_hot_names(r: Arc<Resolver>, p: Arc<Mutex<Persister>>, n: usize) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            stage_hot_names(&r, &p, n);
        }
    });
}

/// 自訂規則用 MAC 指定裝置（`$client=aa:bb:…`，3.7.0）時，請裝置辨識開始讀鄰居表。每 30 秒看一次，規則改了也跟得上
fn want_mac_for_rules(r: &Resolver) {
    let needs = r.filter.read().unwrap().as_ref().is_some_and(|f| f.needs_mac());
    if let Some(c) = r.clients.get().filter(|_| needs) {
        c.want_mac();
    }
}

/// `legacy` = 沒有記憶體控制（`system.memoryGovernor: false`）時，照舊在記憶體偏低時縮快取、刪 CDN 網域
fn spawn_maintenance(r: Arc<Resolver>, legacy: bool) {
    tokio::spawn(async move {
        let mut tick = 0u64;
        let mut was_critical = false;
        loop {
            want_mac_for_rules(&r);
            tokio::time::sleep(Duration::from_secs(30)).await;
            tick += 1;
            r.upstreams.reload_auto();
            if tick.is_multiple_of(2) {
                r.sweep();
                // 記憶體偏低：快取縮到一半（規格 05 第 3.2 節）；於事無補（缺口是其他程式造成）時不縮
                if legacy && pressure() != Pressure::Normal && !crate::memgov::futile() {
                    let mut c = r.cache.lock().unwrap();
                    let max = c.max;
                    c.max = (max / 2).max(256);
                    c.sweep(std::time::Instant::now(), 0);
                    c.max = max;
                }
                // 記憶體不足：CDN 網域資料庫刪掉最少用的三成（進入不足狀態時一次）
                let critical = legacy && pressure() == Pressure::Critical;
                if critical && !was_critical {
                    if let Some(c) = r.cdn() {
                        // 3.5.1：分批淘汰、批與批之間會停一下讓查詢拿鎖：放在 blocking 執行緒上，不佔查詢的工作執行緒
                        let _ = tokio::task::spawn_blocking(move || {
                            c.shrink(0.7);
                            crate::allocator::collect_thread("CDN 網域資料庫淘汰");
                        })
                        .await;
                    }
                }
                was_critical = critical;
            }
        }
    });
}

/// 目錄（含子目錄）裡檔案的總大小；狀態頁每幾秒問一次，結果留 60 秒
fn state_dir_bytes(dir: &std::path::Path) -> u64 {
    fn walk(d: &std::path::Path, depth: u32) -> u64 {
        let Ok(rd) = std::fs::read_dir(d) else { return 0 };
        rd.flatten()
            .map(|e| match e.file_type() {
                Ok(t) if t.is_dir() && depth < 8 => walk(&e.path(), depth + 1),
                Ok(t) if t.is_file() => e.metadata().map(|m| m.len()).unwrap_or(0),
                _ => 0,
            })
            .sum()
    }
    static CACHE: Mutex<Option<(std::time::Instant, u64)>> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap();
    if let Some((t, b)) = *c {
        if t.elapsed() < Duration::from_secs(60) {
            return b;
        }
    }
    let b = walk(dir, 0);
    *c = Some((std::time::Instant::now(), b));
    b
}

/// 管理 API 需要的整體狀態
pub struct AppState {
    pub resolver: Arc<Resolver>,
    pub persister: Arc<Mutex<Persister>>,
    pub info: SysInfo,
    /// 系統記憶體保留量（規格 09）
    pub reserve: crate::memgov::Reserve,
    pub persist_dir: PathBuf,
    pub warm_names: usize,
    pub filter: Option<Arc<crate::filtering::FilterService>>,
    pub ddns: Option<Arc<crate::ddns::Ddns>>,
    pub acme: Option<Arc<crate::acme::Acme>>,
    pub community: Option<Arc<kuroshio_community::Community>>,
    /// 會產生快照的模組（關機時全部寫出）
    pub snap_sources: Vec<SnapSource>,
    /// 設定頁（登入、靜態檔、設定檔路徑）
    pub webui: Arc<crate::webui::WebUi>,
    /// 設定頁存檔後通知外層重新載入
    pub reload: Arc<tokio::sync::Notify>,
    pub scheduler: Option<Arc<kuroshio_jobs::Scheduler>>,
    /// 實際在監聽的加密協議
    pub encrypted: Encrypted,
    /// 備份 / 匯入用到的檔案位置
    pub backup: crate::backup::Locations,
    /// 合併後的設定（`/api/paths` 用）
    pub cfg: Arc<Value>,
    /// 記憶體控制（規格 09；`system.memoryGovernor: false` 時沒有）
    pub memgov: Option<Arc<crate::memgov::Governor>>,
}

impl AppState {
    /// `/api/status.memory`：記憶體控制的狀態（沒啟用時只有 RSS）。
    /// 快照目錄在 tmpfs 時多一個 `stateInRam`：那些檔案也佔記憶體（不算在本程式的 RSS 裡）
    pub fn memory_json(&self) -> Value {
        let mut v = self.memory_json_inner();
        // 3.6.6：處理中的查詢與問上游的工作（「其他」裡最大的一塊）、常駐記憶體分三類、tokio 的任務數
        v["queries"] = self.resolver.jobs_json();
        if let Some((anon, file, shmem)) = crate::sysinfo::rss_parts_kb() {
            v["rssParts"] = json!({ "anonKB": anon, "fileKB": file, "shmemKB": shmem });
        }
        v["peak"] = crate::mempeak::status();
        v["tasks"] = json!(tokio::runtime::Handle::try_current().map(|h| h.metrics().num_alive_tasks()).ok());
        // 背景工作：執行中的是哪一個；每日評測另外有手上的原始答案與開著的連線（結束後就沒有）
        if let Some(s) = &self.scheduler {
            let st = s.status();
            let name = st["running"]["name"].as_str().map(str::to_string);
            let d = name.as_ref().map(|n| st["detail"][n].clone()).unwrap_or(Value::Null);
            v["jobs"] = json!({
                "running": name,
                "rawBytes": d.get("rawBytes").cloned().unwrap_or(json!(0)),
                "openConnections": d.get("openConnections").cloned().unwrap_or(json!(0)),
                // 每日評測在子程序裡跑時：子程序目前與最高的實體記憶體（Linux；結束後回到 null）
                "processRssBytes": d.get("processRssBytes").cloned().unwrap_or(Value::Null),
                "processPeakRssBytes": d.get("processPeakRssBytes").cloned().unwrap_or(Value::Null),
                // 上一次每日評測（子程序）：結束時間、成功與否、花多久、記憶體最高多少（結束後也查得到）
                "lastBenchmark": st["detail"]["dns-benchmark"]["last"].clone(),
            });
        }
        // 不鎖 persister：system_json 拿著它的鎖時會呼叫這裡（std 的 Mutex 不能重複鎖）
        if storage_class(&self.cfg) == StorageClass::Ram {
            v["stateInRam"] = json!({ "dir": self.persist_dir, "bytes": state_dir_bytes(&self.persist_dir) });
        }
        v
    }

    fn memory_json_inner(&self) -> Value {
        match &self.memgov {
            Some(g) => g.status_json(),
            None => {
                let r = crate::memgov::Reading::now();
                json!({
                    "enabled": false,
                    "rssKB": r.rss.map(|b| b / 1024),
                    "availKB": r.avail.map(|b| b / 1024),
                    "totalKB": r.total.map(|b| b / 1024),
                    "reserveKB": self.reserve.bytes / 1024,
                    "reserveAuto": self.reserve.auto,
                    "reserveHow": self.reserve.how,
                    "headroomKB": crate::memgov::headroom(&r, &self.reserve).map(|b| b / 1024),
                    "futile": crate::memgov::futile(),
                    "deficitBytes": r.avail.map(|a| self.reserve.bytes.saturating_sub(a)),
                    "ownBytes": r.rss,
                    "simulated": crate::memgov::simulation_json(crate::memgov::simulation(crate::memgov::steady_secs()), crate::memgov::steady_secs()),
                })
            }
        }
    }

    pub fn system_json(&self) -> Value {
        let (total, avail) = sysinfo::meminfo();
        let mut persist = persist_status(&self.persister);
        persist["dir"] = json!(self.persist_dir);
        json!({
            "memTotalMB": total.or(self.info.mem_total_mb),
            "memAvailableMB": avail,
            // 3.5.0 F6／H12：用有 Windows 實作的 rss_bytes()（跟 memory.rssKB 同一個來源；以前 Windows 上是 null）
            "rssKB": sysinfo::rss_bytes().map(|b| b / 1024),
            "pressure": format!("{:?}", pressure()).to_lowercase(),
            "memory": self.memory_json(),
            "cores": self.info.cores,
            "arch": self.info.arch,
            "aes": self.info.aes,
            "persist": persist,
            "workerLag": crate::lagwatch::json(),
        })
    }
}

/// `system.persist`：快照寫入器的狀態。寫入器正在用（寫快照、移出 CDN 冷資料時拿著鎖寫 Flash，記憶體吃緊、
/// 而且那條執行緒降低了優先權時可能要幾十秒）就不等，回 `{"busy": true}`（3.6.6）。
/// 以前會等：`/api/status` 在 tokio 的工作執行緒上跑，等的期間那條執行緒什麼都不能做；監看程式每隔幾秒問一次、
/// 逾時了再問，很快所有工作執行緒都卡在這裡，DNS 跟著停住（CR6608 第三輪的 30～60 秒停頓）
fn persist_status(p: &Mutex<Persister>) -> Value {
    let g = match p.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return json!({ "busy": true }),
    };
    let mut v = g.status_json(crate::persist::now_secs());
    drop(g);
    v["busy"] = json!(false);
    v
}

pub struct Started {
    /// 加密 DNS 實際監聽的位址（DoT / DoH）
    pub encrypted: Encrypted,
    pub server: Arc<Server>,
    pub state: Arc<AppState>,
    pub admin: Option<SocketAddr>,
    pub resolver: Arc<Resolver>,
    pub bound: Vec<SocketAddr>,
    pub persister: Arc<Mutex<Persister>>,
}

impl AppState {
    /// 把有變動的快照全部寫出，回傳寫了幾份（關機、SIGUSR1）
    pub fn flush_now(&self) -> std::io::Result<usize> {
        self.flush_counted().map(|x| x.0)
    }

    /// 同 [`AppState::flush_now`]，另外回傳寫入的 bytes（管理 API 的 `POST /api/persist/flush`）
    pub fn flush_counted(&self) -> std::io::Result<(usize, u64)> {
        // 3.6.1：空間不夠時先請 CDN 讓位，再刪清單副本；3.6.3：登記之後再看一次（兩次合計最多 1 秒）
        let cdn = self.resolver.cdn();
        let deadline = write_yield_deadline(WRITE_YIELD_MAX);
        yield_cdn_for_write(&self.persister, cdn.as_deref(), deadline);
        stage_hot_names(&self.resolver, &self.persister, self.warm_names);
        stage_sources(&self.persister, &self.snap_sources);
        yield_cdn_for_pending(&self.persister, cdn.as_deref(), &self.snap_sources, deadline, false);
        self.persister.lock().unwrap().flush_all_counted(crate::persist::now_secs())
    }
}

/// 為什麼停止（3.5.0 C1）：決定日誌怎麼寫、關機寫快照的時間上限
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// SIGTERM（Unix）
    Terminate,
    /// Ctrl+C
    CtrlC,
    /// Ctrl+Break（Windows 主控台）
    CtrlBreak,
    /// 按主控台視窗的關閉鈕（Windows `CTRL_CLOSE_EVENT`）
    ConsoleClose,
    /// 登出（Windows `CTRL_LOGOFF_EVENT`）
    Logoff,
    /// 關機（Windows `CTRL_SHUTDOWN_EVENT`）
    SystemShutdown,
    /// Windows 服務的「停止」或系統關機（服務模式）
    Service,
    /// 主控台輸入 `quit`
    Quit,
    /// 記憶體回不來、離峰時原地重新啟動（3.5.1 N1；停完之後用同一個 PID 重新執行）
    MemoryRestart,
}

impl StopReason {
    /// 日誌裡的說法：「收到 {label}，正常停止」
    pub fn label(self) -> &'static str {
        match self {
            StopReason::Terminate => "SIGTERM",
            StopReason::CtrlC => "Ctrl+C",
            StopReason::CtrlBreak => "Ctrl+Break",
            StopReason::ConsoleClose => "主控台關閉",
            StopReason::Logoff => "登出",
            StopReason::SystemShutdown => "關機",
            StopReason::Service => "服務停止",
            StopReason::Quit => "quit 指令",
            StopReason::MemoryRestart => "記憶體控制的原地重新啟動要求",
        }
    }

    /// 系統只給幾秒就強制結束行程的事件（Windows 主控台的關閉、登出、關機：大約 5 秒）
    pub fn time_limited(self) -> bool {
        matches!(self, StopReason::ConsoleClose | StopReason::Logoff | StopReason::SystemShutdown)
    }

    /// 關機寫快照的時間上限：主控台關閉／登出／關機 3 秒，其他照舊 10 秒
    pub fn flush_budget(self) -> std::time::Duration {
        if self.time_limited() {
            crate::persist::CONSOLE_SHUTDOWN_BUDGET
        } else {
            crate::persist::SHUTDOWN_BUDGET
        }
    }

    /// 收到時記的那一行
    pub fn log_line(self) -> String {
        if self.time_limited() {
            format!(
                "收到{}，正常停止（系統大約 5 秒後強制結束，快照最多寫 {} 秒，小檔先寫）",
                self.label(),
                self.flush_budget().as_secs()
            )
        } else {
            // 英文開頭的（SIGTERM、Ctrl+C）前面空一格，中文的不空（3.5.0 F6／H12：以前是「收到 服務停止」）
            let l = self.label();
            let sp = if l.starts_with(|c: char| c.is_ascii()) { " " } else { "" };
            format!("收到{sp}{l}，正常停止")
        }
    }
}

impl Started {
    /// 重新載入設定時結束這一輪：把有變動的快照全部寫出（規格 05 第 5.3 節），最多 10 秒；
    /// 排隊中與執行中的背景工作交給下一輪（3.5.0 F14）。程式結束走 [`Started::shutdown_for`]，不交接工作
    ///
    /// 這個同步版本照舊在寫完快照時直接交出快取（測試、沒有執行環境可以等的地方用）；正式的重新載入走
    /// [`Started::shutdown_reload`]，交出快取之前先停止監聽、等處理中的查詢做完
    pub fn shutdown(&self) {
        crate::integration::note_reload();
        self.hand_over_state();
        self.shutdown_within(crate::persist::SHUTDOWN_BUDGET);
        self.hand_over_lists();
        self.hand_over_cdn();
    }

    /// 重新載入設定時結束這一輪（`main.rs` 的 `generation`；3.5.1）：
    /// 1. 背景工作、上游狀態、過濾清單層交給下一輪，寫出快照——這段時間照常回答查詢（快取還在）；
    /// 2. 停止收新的查詢（監聽 socket 還開在 `listenbank`，封包、連線留給下一輪），處理中的最多等
    ///    [`crate::server::QUIESCE_MAX`] 做完——它們的答案照常送出，問上游拿到的新答案也會跟著快取交出去；
    /// 3. 交出快取。之後這一輪不再收一般 DNS 的查詢，快取交出去的那一刻起每一筆都由下一輪回答
    pub async fn shutdown_reload(&self) {
        // `/api/status.reload.at`：記在行程層級，下一輪看得到（3.6.1；以前只有失敗才記）
        crate::integration::note_reload();
        self.hand_over_state();
        // 3.7.2：單核心只有一條執行緒，壓縮、寫檔放到背景執行緒，寫完之前照常回答查詢
        self.stop_httpsys();
        let st = self.state.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || flush_state(&st, crate::persist::SHUTDOWN_BUDGET)).await {
            warn!("重新載入前寫出快照沒有做完：{e}");
        }
        self.hand_over_lists();
        let t0 = Instant::now();
        let (loops, left) = self.state.resolver.serving.quiesce(crate::server::QUIESCE_MAX).await;
        let ms = t0.elapsed().as_millis();
        if left > 0 {
            warn!(
                "重新載入：停止收查詢（{loops} 個監聽），還有 {left} 筆查詢（含剛連上、第一筆還沒回完的連線）等了 {ms} ms 沒做完，交給用戶端重送"
            );
        } else {
            info!("重新載入：停止收查詢（{loops} 個監聽），處理中的都回完了（{ms} ms），把快取交給新的一輪");
        }
        self.hand_over_cdn();
        hand_over_cache(&self.state.cfg, &self.state.resolver);
    }

    /// 3.6.0 F2：CDN 網域資料庫（記憶體裡的分片、移出記憶體的冷資料名單、候選 IP）整個交給下一輪，下一輪不讀檔。
    /// 在停止收查詢之後（[`Started::shutdown_reload`]）：之後還進來的查詢（已經建立的 TCP／TLS 連線）、還在跑的背景工作
    /// 碰到的是空的資料庫，照原本的答案回，這一輪也不再寫網域資料庫的快照。
    /// 這一輪的快照寫入器裡還沒寫出去的分片（關機寫快照的時限到了、空間不夠）在交出的資料庫裡重新標成要寫，由下一輪寫
    fn hand_over_cdn(&self) {
        let Some(cdn) = self.state.resolver.cdn() else { return };
        // 拿著登記快照的鎖與快照寫入器：「看哪些還沒寫 → 交出」之間不會有新的登記、也不會有寫到一半的分片
        // （順序同記憶體控制移出冷資料：登記的鎖 → 快照寫入器 → CDN 狀態鎖）
        let _g = STAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let p = self.state.persister.lock().unwrap();
        let (files, unwritten) = p.hand_over(cdn_db_file);
        let Some(mut db) = cdn.hand_over_db() else { return };
        drop(p);
        for u in &unwritten {
            db.remark_unwritten(&u.name, u.lazy, &u.retire);
        }
        if !unwritten.is_empty() {
            info!("重新載入：CDN 網域資料庫有 {} 份快照還沒寫出，交給新的一輪寫", unwritten.len());
        }
        *CDN_HANDOFF.lock().unwrap_or_else(|e| e.into_inner()) = Some(CdnHandoff {
            dir: persist_dir(&self.state.cfg),
            at: Instant::now(),
            db,
            files,
        });
    }

    /// 重新載入時交給下一輪的狀態（快取、過濾清單以外）：背景工作、上游狀態
    fn hand_over_state(&self) {
        self.hand_over_jobs();
        self.hand_over_upstreams();
    }

    /// 3.5.1：建好的過濾清單層（清單沒變就不重建）與沒有本機副本的清單內容（清單有變也交）交給下一輪。
    /// 在快照寫完之後：寫的時候空間不夠、沒寫成的副本也收回來一起交，下一輪不必重新下載
    fn hand_over_lists(&self) {
        if let Some(f) = &self.state.filter {
            f.hand_over_lists(&persist_dir(&self.state.cfg));
        }
    }

    /// 3.5.0 F14：排隊中與執行中的工作交給下一輪（沒有就不放）
    fn hand_over_jobs(&self) {
        let Some(s) = &self.state.scheduler else { return };
        let h = s.handoff();
        if h.queued.is_empty() && h.running.is_none() {
            return;
        }
        *JOB_HANDOFF.lock().unwrap() = Some((persist_dir(&self.state.cfg), Instant::now(), h));
    }

    /// 3.5.0 J2：上線以來從未成功的自動上游的暫停、先不用狀態交給下一輪（沒有就不放）
    fn hand_over_upstreams(&self) {
        let h = self.state.resolver.upstreams.handoff();
        if !h.is_empty() {
            *UP_HANDOFF.lock().unwrap() = Some((persist_dir(&self.state.cfg), Instant::now(), h));
        }
    }

    /// 關機，時間上限依停止的原因（[`StopReason::flush_budget`]）
    pub fn shutdown_for(&self, why: StopReason) {
        self.shutdown_within(why.flush_budget())
    }

    /// 關機，寫快照（含準備快照內容）最多 `budget`；小檔先寫，寫不完的下次啟動用上一次存的
    pub fn shutdown_within(&self, budget: std::time::Duration) {
        // 快照寫完之後才交出快取（常用網域的快照要從快取裡取）
        let _hand = HandOver(&self.state.cfg, &self.state.resolver);
        self.flush_within(budget);
    }

    /// 寫出快照（含準備快照內容）最多 `budget`，不交出快取
    fn flush_within(&self, budget: std::time::Duration) {
        self.stop_httpsys();
        flush_state(&self.state, budget);
    }

    /// 模式 B：先移除 HTTP.sys 的網址（重新載入時新的一輪要重新登記）
    fn stop_httpsys(&self) {
        if let Some(h) = &self.encrypted.httpsys {
            h.stop();
        }
    }
}

/// 寫出快照（含準備快照內容）最多 `budget`
fn flush_state(state: &AppState, budget: std::time::Duration) {
    // 記下寫了幾份、多少、花多久：整合方可以依這個決定停止服務時要等多久
    let t0 = Instant::now();
    // 3.6.1：空間不夠時先請 CDN 讓位（忘掉只問過一次、沒有驗證成功的網域，變小的分片跟著這次寫出），
    // 再刪過濾清單的本機副本。最多 1 秒（算在寫快照的時限裡），到了就照原本的順序（3.5.3 D3 停止時先刪了清單副本）
    // 3.6.3：登記之後再看一次（批次寫入：暫存檔跟舊檔並存到最後才改名），兩次合計最多 1 秒
    let cdn = state.resolver.cdn();
    let deadline = write_yield_deadline(budget);
    yield_cdn_for_write(&state.persister, cdn.as_deref(), deadline);
    stage_hot_names(&state.resolver, &state.persister, state.warm_names);
    stage_sources(&state.persister, &state.snap_sources);
    yield_cdn_for_pending(&state.persister, cdn.as_deref(), &state.snap_sources, deadline, true);
    // 準備快照內容（序列化）花掉的時間也算在上限裡
    let left = budget.saturating_sub(t0.elapsed());
    let (r, (write, commit)) = {
        let mut p = state.persister.lock().unwrap();
        let r = p.flush_for_shutdown_within(crate::persist::now_secs(), left);
        (r, p.last_shutdown_ms())
    };
    let ms = t0.elapsed().as_millis();
    // 3.6.9：分開寫花在哪裡（CR6608 每次停止都 11 秒多，看不出是壓縮、寫檔，還是等 Flash 落地）
    let split = format!(
        "準備 {}、寫檔 {write}、落地 {commit}",
        ms.saturating_sub(u128::from(write) + u128::from(commit))
    );
    match r {
        // 超過 5 秒時記成警告（只收警告的系統記錄也看得到；整合方停止服務時要等多久的依據）
        Ok((n, bytes)) if ms >= 5000 => warn!("關機前寫出 {n} 份快照，{} KB，花了 {ms} ms（{split}）", bytes.div_ceil(1024)),
        Ok((n, bytes)) => info!("關機前寫出 {n} 份快照，{} KB，{ms} ms（{split}）", bytes.div_ceil(1024)),
        Err(e) => warn!("關機前寫出快照有失敗的：{e}（{ms} ms：{split}）"),
    }
    // 行程層級的共用結果同步抓著這一輪的 CDN 資料庫：這一輪結束就放掉，不留到下一輪換上新的（3.5.1 測試版 D3）
    if let Some(s) = crate::chain::syncer() {
        s.detach_sink();
    }
}

/// `shutdown` 結束時把快取交給下一輪
struct HandOver<'a>(&'a Value, &'a Arc<Resolver>);

impl Drop for HandOver<'_> {
    fn drop(&mut self) {
        hand_over_cache(self.0, self.1);
    }
}

/// 目前的記憶體壓力（記憶體監看依系統保留量更新；離保留量近時每 2–3 秒）
pub static PRESSURE: AtomicU8 = AtomicU8::new(0);

pub fn pressure() -> Pressure {
    match PRESSURE.load(Ordering::Relaxed) {
        2 => Pressure::Critical,
        1 => Pressure::Low,
        _ => Pressure::Normal,
    }
}

/// 快照目錄（`system.persistDir`，空白 = 平台預設）
/// 攜帶版：執行檔旁邊有 config.json 時，設定、快照、日誌都放在執行檔的資料夾（規格 07 第 1 節）
pub fn portable_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(PathBuf::from))
        .filter(|d| d.join("config.json").is_file())
}

pub fn persist_dir(cfg: &Value) -> PathBuf {
    match get(cfg, "system.persistDir").and_then(Value::as_str) {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ if portable_dir().is_some() && cfg!(windows) => portable_dir().unwrap().join("state"),
        _ if cfg!(windows) => {
            let base = std::env::var_os("ProgramData")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("kuroshio").join("state")
        }
        _ => PathBuf::from("/etc/kuroshio/state"),
    }
}

/// 設定目錄：快照目錄的上一層（相對路徑都以它為基準）
pub fn config_dir(cfg: &Value) -> PathBuf {
    let state = persist_dir(cfg);
    state.parent().map(|p| p.to_path_buf()).unwrap_or(state)
}

/// 實際在寫的日誌檔（Windows 服務、`kuroshio run --log-file`；3.6.6）
static LOG_FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// 記下實際在寫的日誌檔（`/api/paths` 的 `logFile`）。只記第一次（同一個行程不會換檔）
pub fn set_log_file(p: PathBuf) {
    let _ = LOG_FILE.set(p);
}

/// 各種檔案放在哪裡（`GET /api/paths`、`kuroshio paths`）。只有路徑與憑證的公開資訊，不含任何密鑰內容。
///
/// `tls.source`：`acme`（內建 ACME 申請、會寫入）、`manual`（自備憑證，只讀）、`none`（沒有設定憑證）
pub fn paths_json(cfg: &Value, config_file: Option<&std::path::Path>) -> Value {
    let state = persist_dir(cfg);
    let base = config_dir(cfg);
    let loc = crate::backup::Locations::from_cfg(cfg);
    let acme_on = get(cfg, "acme.enabled").and_then(Value::as_bool).unwrap_or(false);
    let (pair, source) = if acme_on {
        (Some(crate::acme::cert_paths(cfg, &base)), "acme")
    } else {
        match cert_pair(cfg, "tls", &base).or_else(|| ["dot", "doh", "doq"].iter().find_map(|p| cert_for(cfg, p, &base))) {
            Some(p) => (Some(p), "manual"),
            None => (None, "none"),
        }
    };
    let (cert, key) = pair.map(|(c, k)| (Some(c), Some(k))).unwrap_or((None, None));
    let exists = cert.as_ref().is_some_and(|c| c.is_file()) && key.as_ref().is_some_and(|k| k.is_file());
    let info = cert.as_ref().and_then(|c| crate::certinfo::read(c).ok());
    // 評測報表：Flash 上放記憶體（執行期暫存），硬碟才照 benchmark.outDir
    let bench = if storage_class(cfg) != StorageClass::Disk {
        Some(runtime_dir(cfg).join("benchmark"))
    } else {
        kuroshio_jobs::benchmark::BenchPaths::from_config(cfg, &state, &base).out_root
    };
    // 日誌檔：實際在寫的（Windows 服務、`run --log-file`）；沒有時 Windows 照服務的位置寫出（服務模式會寫在那裡），
    // 其他平台輸出到標準輸出（OpenWrt 用 logread 看）
    let log_file = LOG_FILE.get().cloned().or_else(|| {
        config_file
            .filter(|_| cfg!(windows))
            .map(|f| f.parent().unwrap_or(std::path::Path::new(".")).join("kuroshio.log"))
    });
    json!({
        "configFile": config_file,
        "configDir": base,
        "stateDir": state,
        "runtimeDir": runtime_dir(cfg),
        "shareDir": share_dir(cfg),
        "tls": { "cert": cert, "key": key, "source": source, "exists": exists, "info": info },
        "acme": {
            "enabled": acme_on,
            "account": state.join("acme-account.json"),
            "domains": strings(get(cfg, "acme.domains")),
        },
        "adminToken": crate::webui::token_file(cfg, &base),
        "customRules": loc.custom_rules,
        "benchmarkDir": bench,
        "communityKeyDir": loc.key_dir,
        "logFile": log_file,
    })
}

/// 快照目錄的儲存類型（`system.storageClass` 可以強制指定）
pub fn storage_class(cfg: &Value) -> StorageClass {
    get(cfg, "system.storageClass")
        .and_then(Value::as_str)
        .and_then(StorageClass::parse)
        .unwrap_or_else(|| sysinfo::storage_class(&persist_dir(cfg)))
}

pub fn persist_policy(cfg: &Value) -> Policy {
    let n = |k: &str| kuroshio_config::num_or_auto(get(cfg, k)).unwrap_or(0);
    Policy::new(
        storage_class(cfg),
        n("system.persistIntervalMin"),
        n("system.flashWriteBudgetKB").max(64),
    )
    .with_max_age_hours(n("system.persistMaxAgeHours"))
    .with_storage_reserve(
        n("system.storageReserveMB"),
        n("system.storageReservePercent"),
        n("system.minFreeKB"),
    )
}

/// 快照寫入器：依設定建立，CDN 的檔壓縮
pub fn new_persister(cfg: &Value) -> Persister {
    let mut p = Persister::new(persist_dir(cfg), persist_policy(cfg));
    p.set_compress(compressed_file);
    p.set_mem(mem_now(&crate::memgov::reserve_from_cfg(cfg)));
    p
}

/// 記憶體監看（規格 09）：依系統保留量更新整個程式的壓力訊號，記憶體控制開著時順便跑一輪控制。
/// 離保留量近（兩倍以內）或 PSI 看得到等待時每 2–3 秒量一次，遠的時候 30 秒
fn spawn_monitor(reserve: crate::memgov::Reserve, gov: Option<Arc<crate::memgov::Governor>>, cdn: Option<Arc<kuroshio_cdn::Cdn>>) {
    use crate::memgov::{poll_interval, pressure_of, Reading};
    // 記憶體控制另外一個工作：它可能要等清單重建（幾十秒），壓力訊號不能跟著停住。
    // 量測只留最新一筆，控制跑完一輪再拿最新的
    let (tx, mut rx) = tokio::sync::watch::channel::<Option<Reading>>(None);
    if let Some(g) = gov.clone() {
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let r = *rx.borrow_and_update();
                if let Some(r) = r {
                    g.tick(r, crate::memgov::steady_secs()).await;
                }
            }
        });
    }
    tokio::spawn(async move {
        let mut last = Pressure::Normal;
        // 「接近保留量」「回到保留量以上」兩種 info 每分鐘各最多一行（3.5.1：可用記憶體在門檻附近跳動時，
        // D3 壓測 6 分鐘內寫了十幾行）；「不足」的 WARN 照舊每次都寫
        let mut quiet_until: [Option<Instant>; 2] = [None, None];
        // 記憶體控制關掉時自己判斷「於事無補」（開著時由記憶體控制判斷，狀態頁看得到同一份）
        let mut gate = crate::memgov::FutileGate::default();
        // 「缺口是其他程式造成」那一行同一段於事無補只寫一次（3.5.0 J3）
        let mut note = crate::memgov::FutileNote::default();
        // 於事無補期間讀數跳回保留量以上（還沒離開）：「回到保留量以上」同一段也只寫一次（Windows 實測：5 次跳動寫 5 行）
        let mut note_up = crate::memgov::FutileNote::default();
        // 3.5.0 F12：每 10 秒量一次黑潮自己用掉的 CPU（佔整台機器），交給 CDN 驗證的節流依 CPU 調整速率
        let mut cpu = sysinfo::CpuMeter::new(kuroshio_config::Host::detect().cores);
        // 3.7.1：最高值變高時記下當時在做什麼
        let mut peak = crate::mempeak::Meter::default();
        loop {
            peak.tick();
            let r = match &gov {
                Some(g) => g.read(),
                None => Reading::now(),
            };
            // 退讓於事無補（3.5.0，規格 09 第 12 節）：缺口是其他程式造成、黑潮全部讓出也補不到一半時，
            // 「不足」降成「偏低」：不拒絕新的加密連線、清單更新不等到不足解除；記憶體結構照樣不長大。
            // 快照寫入器依它自己的量測（`mem_now`）照樣立刻寫出，不看這個訊號
            let now = crate::memgov::steady_secs();
            let futile = match &gov {
                Some(g) => g.observe_futile(&r, now),
                None => crate::memgov::observe_futile_standalone(&mut gate, &r, &reserve, now),
            };
            crate::memgov::set_futile(futile);
            note.observe(futile);
            note_up.observe(futile);
            let p = crate::memgov::signal_pressure(pressure_of(&r, &reserve), futile);
            PRESSURE.store(p as u8, Ordering::Relaxed);
            // 好友資料（社群共享）：解壓後不超過保留量以上可用空間的 1/4（至少 1 MB）
            let cap = crate::memgov::headroom(&r, &reserve).map_or(0, |h| ((h >> 20) / 4).clamp(1, u32::MAX as u64) as u32);
            kuroshio_community::config::set_memory_cap_mb(cap);
            if let Some(c) = &cdn {
                if let Some(pct) = cpu.tick(Instant::now(), sysinfo::cpu_ms) {
                    c.set_load(pct);
                }
            }
            let quiet = |i: usize, q: &mut [Option<Instant>; 2]| {
                let now = Instant::now();
                if q[i].is_some_and(|t| now < t) {
                    return false;
                }
                q[i] = Some(now + Duration::from_secs(60));
                true
            };
            if p != last {
                let (a, res) = (
                    crate::memgov::mb_round(r.avail.unwrap_or(0)),
                    crate::memgov::mb_round(reserve.bytes),
                );
                match p {
                    // 這是「當下」的量測；記憶體控制的狀態（`memory.state`）要穩定一段時間才放鬆（遲滯，預設 3 分鐘），
                    // 兩者會差幾分鐘（3.4.3：日誌寫「恢復正常」、狀態頁卻還是吃緊，看起來像錯誤）
                    Pressure::Normal if futile => {
                        if note_up.take() {
                            info!("記憶體回到保留量以上（可用 {a} MB，保留 {res} MB）；記憶體控制穩定幾分鐘後才放鬆（缺口是其他程式造成的這一段，讀數再跳動不另外記）")
                        }
                    }
                    Pressure::Normal => {
                        if quiet(0, &mut quiet_until) {
                            info!("記憶體回到保留量以上（可用 {a} MB，保留 {res} MB）；記憶體控制穩定幾分鐘後才放鬆")
                        }
                    }
                    Pressure::Low if futile => {
                        if note.take() {
                            info!(
                                "記憶體不足，但缺口是其他程式造成（可用 {a} MB，保留 {res} MB）：照「偏低」處理——背景工作延後、記憶體結構不再長大，照樣接受加密連線"
                            )
                        }
                    }
                    Pressure::Low => {
                        if quiet(1, &mut quiet_until) {
                            info!("記憶體接近保留量（可用 {a} MB，保留 {res} MB）：背景工作延後、記憶體結構不再長大")
                        }
                    }
                    Pressure::Critical => warn!("記憶體不足（可用 {a} MB，保留 {res} MB）：快照立刻寫出、暫不接受新的加密連線"),
                }
                last = p;
            }
            // 測試開關（3.5.0 C9）：模擬生效中每分鐘提醒一次、到期記一行（正式使用時一眼看得出來）
            if let Some(msg) = crate::memgov::SIM.notice(crate::memgov::steady_secs()) {
                warn!("{msg}");
            }
            if gov.is_some() {
                tx.send_replace(Some(r));
            }
            // 離保留量遠時記憶體 30 秒量一次；有 CDN 時最多 10 秒（CPU 每 10 秒量一次，3.5.0 F12）
            let mut wait = poll_interval(&r, &reserve);
            if cdn.is_some() {
                wait = wait.min(sysinfo::CPU_SAMPLE_SECS);
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    });
}

/// 會產生快照的模組（CDN、社群）：只在要寫的時候才序列化，有變動的才給
pub type SnapSource = Arc<dyn Fn() -> Vec<(String, Snapshot, Opts)> + Send + Sync>;

/// 一般模組：整份內容
fn bytes_source(f: impl Fn() -> Vec<(String, Vec<u8>)> + Send + Sync + 'static) -> SnapSource {
    Arc::new(move || f().into_iter().map(|(n, b)| (n, Snapshot::Bytes(b), Opts::default())).collect())
}

/// 哪些狀態檔壓縮成 `.zst`：CDN 的檔（網域分片、節點池、IPv6 節點、候選 IP、網段分類）與本機產生的台灣 IP 清單。
/// 分片清單很小、方便人看，維持一般 JSON
pub fn compressed_file(name: &str) -> bool {
    (name.starts_with("cdn/") && name != kuroshio_cdn::db::MANIFEST) || name == crate::ipfilter::STATE_FILE
}

/// CDN：網域資料庫分片寫（規格 05 第 5.3 節）。只登記有變動的分片，內容要寫的那一刻才邊序列化邊寫進檔案；
/// 只有計數變動的分片標成 `lazy`（不單獨觸發寫入，最久未存上限到了才寫）。分片清單等分片都寫好才寫
fn cdn_source(c: Arc<kuroshio_cdn::Cdn>) -> SnapSource {
    Arc::new(move || {
        let (small, ch) = c.snapshots_sharded(false);
        let mut v: Vec<(String, Snapshot, Opts)> = small.into_iter().map(|(n, b)| (n, Snapshot::Bytes(b), Opts::default())).collect();
        let n = ch.shards;
        for (i, mark) in ch.changed {
            let c = c.clone();
            v.push((
                kuroshio_cdn::db::shard_file(n, i),
                Snapshot::Stream(Arc::new(move |w| c.write_shard(n, i, w))),
                Opts {
                    lazy: mark <= kuroshio_cdn::db::Mark::Counters,
                    relearn: mark == kuroshio_cdn::db::Mark::Seen,
                    ..Opts::default()
                },
            ));
        }
        if let Some((m, retire)) = ch.manifest {
            v.push((
                kuroshio_cdn::db::MANIFEST.to_string(),
                Snapshot::Bytes(m),
                Opts {
                    after: (0..n).map(|i| kuroshio_cdn::db::shard_file(n, i)).collect(),
                    retire,
                    ..Opts::default()
                },
            ));
        }
        v
    })
}

/// 登記快照（`stage_sources`）的鎖：記憶體控制移出 CDN 冷資料時，「寫出 → 確認已在磁碟 → 移出」期間不能有新的登記
/// （登記會把分片的變動取走，取走之後到寫出之前，記憶體裡的才是最新的）
pub static STAGE_LOCK: Mutex<()> = Mutex::new(());

/// 有幾個人在等快照寫入器（3.6.8：記憶體控制移出 CDN 冷資料）。平常的寫入每寫完一份看一次，
/// 不是 0 就先停、把鎖讓出來（沒寫的下一輪寫）。32 位元原子（MT7621 沒有 64 位元原子操作）
pub static PERSIST_WAITERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// 等快照寫入器期間舉著 [`PERSIST_WAITERS`]，拿到鎖（或中途結束）就放下
pub struct PersistWait;

impl PersistWait {
    pub fn enter() -> PersistWait {
        PERSIST_WAITERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        PersistWait
    }
}

impl Drop for PersistWait {
    fn drop(&mut self) {
        PERSIST_WAITERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// 停止、重新載入、手動儲存、匯出備份時 CDN 讓位最多花多久（3.6.1）：到了就停，照原本的順序刪
/// （日誌 → 過濾清單的本機副本 → 可重建），不讓關機變慢
pub const WRITE_YIELD_MAX: Duration = Duration::from_secs(1);

/// 寫快照之前：空間不夠（[`Persister::space_shortfall`]）時先請 CDN 網域資料讓位（`Cdn::yield_space`：只忘掉只問過一次、
/// 沒有驗證成功的網域，有上限、分批拿鎖；3.6.1，規格 05 第 5.6 節）。這一輪有讓位、可用空間還在保留量以上時，
/// 寫的時候不刪過濾清單的本機副本與可重建的檔（[`Persister::set_cdn_yielding`]）；CDN 讓不出來、時間到了就照原本的順序。
/// 定時寫、停止、重新載入、手動儲存、匯出備份、記憶體控制移出 CDN 冷資料都先做這個。
/// 呼叫端拿著 [`STAGE_LOCK`]、在登記快照之前（變小的分片跟著這一次寫出）。回傳有沒有讓位
pub fn yield_cdn_for_write_locked(p: &Mutex<Persister>, cdn: Option<&kuroshio_cdn::Cdn>, deadline: Option<Instant>) -> bool {
    let short = p.lock().unwrap().space_shortfall();
    let yielding = match cdn {
        Some(c) if short > 0 => c.yield_space_within(short, deadline).0 > 0,
        _ => false,
    };
    p.lock().unwrap().set_cdn_yielding(yielding);
    yielding
}

/// 同 [`yield_cdn_for_write_locked`]，自己拿 [`STAGE_LOCK`]
pub fn yield_cdn_for_write(p: &Mutex<Persister>, cdn: Option<&kuroshio_cdn::Cdn>, deadline: Option<Instant>) -> bool {
    let _g = STAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    yield_cdn_for_write_locked(p, cdn, deadline)
}

/// 停止、重新載入、手動儲存、匯出備份的讓位期限（[`WRITE_YIELD_MAX`]，不超過 `budget`）：登記前、登記後兩次讓位合計
pub fn write_yield_deadline(budget: Duration) -> Option<Instant> {
    Some(Instant::now() + WRITE_YIELD_MAX.min(budget))
}

/// 登記快照之後、寫之前再看一次（3.6.3，規格 05 第 5.6 節）：[`yield_cdn_for_write_locked`] 在登記之前問，看不到這一輪
/// 真的要寫多少（3.6.2 D3：停止時寫 262 份、1.5 MB，登記前估「不缺」沒讓位，寫到一半空間不夠就刪了 4 份清單副本；
/// 手動儲存讓位了 10 KB，之後還有 3 份可重建檔沒寫）。登記好的全部寫出還差的話（[`Persister::pending_shortfall`]，
/// `batch` = 停止、重新載入的批次寫入），CDN 再讓位一次：先挑已經登記、這一輪會寫的分片（內容寫的那一刻才產生，
/// 忘掉的跟著寫出），有忘掉就重新登記（為了讓位改的其他分片跟著這一次寫出），這一輪算有讓位
/// （[`Persister::set_cdn_yielding`]：可用空間還在保留量以上時不刪清單副本）。呼叫端拿著 [`STAGE_LOCK`]。回傳有沒有讓位
pub fn yield_cdn_for_pending_locked(
    p: &Mutex<Persister>,
    cdn: Option<&kuroshio_cdn::Cdn>,
    sources: &[SnapSource],
    deadline: Option<Instant>,
    batch: bool,
) -> bool {
    let Some(c) = cdn else { return false };
    let short = p.lock().unwrap().pending_shortfall(batch);
    if short == 0 {
        return false;
    }
    let n = c.shard_count();
    let writing: Vec<bool> = {
        let p = p.lock().unwrap();
        (0..n).map(|i| p.is_pending(&kuroshio_cdn::db::shard_file(n, i))).collect()
    };
    if c.yield_space_writing(short, deadline, &writing).0 == 0 {
        return false;
    }
    p.lock().unwrap().set_cdn_yielding(true);
    stage_sources_locked(p, sources);
    true
}

/// 同 [`yield_cdn_for_pending_locked`]，自己拿 [`STAGE_LOCK`]
pub fn yield_cdn_for_pending(
    p: &Mutex<Persister>,
    cdn: Option<&kuroshio_cdn::Cdn>,
    sources: &[SnapSource],
    deadline: Option<Instant>,
    batch: bool,
) -> bool {
    let _g = STAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    yield_cdn_for_pending_locked(p, cdn, sources, deadline, batch)
}

pub fn stage_sources(p: &Mutex<Persister>, sources: &[SnapSource]) {
    let _g = STAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stage_sources_locked(p, sources);
}

/// 同 `stage_sources`，呼叫端已經拿著 [`STAGE_LOCK`]
pub fn stage_sources_locked(p: &Mutex<Persister>, sources: &[SnapSource]) {
    let now = crate::persist::now_secs();
    for src in sources {
        let snaps = src();
        let mut p = p.lock().unwrap();
        for (name, s, o) in snaps {
            p.stage_with(&name, s, o, now);
        }
    }
}

/// 各清單命中次數：只在有新命中時登記，而且是「只有計數」（不單獨觸發寫入，跟著別的檔或最久未存上限寫）
fn filter_hits_source(f: Arc<crate::filtering::FilterService>) -> SnapSource {
    Arc::new(move || {
        if !f.take_hits_dirty() {
            return Vec::new();
        }
        vec![(
            crate::filtering::HITS_FILE.to_string(),
            Snapshot::Bytes(f.hits_json()),
            Opts {
                lazy: true,
                ..Opts::default()
            },
        )]
    })
}

/// 記憶體控制（規格 09）：系統保留量、釋出階梯（由 [`spawn_monitor`] 依距離調整頻率呼叫）
fn start_governor(
    reserve: crate::memgov::Reserve,
    resolver: &Arc<Resolver>,
    persister: &Arc<Mutex<Persister>>,
    sources: &[SnapSource],
    cdn: Option<&Arc<kuroshio_cdn::Cdn>>,
    filter: Option<&Arc<crate::filtering::FilterService>>,
    restart: bool,
) -> Arc<crate::memgov::Governor> {
    use crate::memgov::{self, Governor, Step};
    let cache = memgov::CacheStep::new(resolver.clone());
    let cap = cache.cap.clone();
    let mut steps: Vec<Box<dyn Step>> = vec![Box::new(memgov::DiagStep::new(resolver.clone())), Box::new(cache)];
    if let Some(c) = cdn {
        let mut step = memgov::CdnStep::new(c.clone(), persister.clone(), sources.to_vec());
        step.reserve = Some(reserve.clone());
        steps.push(Box::new(step));
    }
    if let Some(f) = filter {
        steps.push(Box::new(memgov::FilterStep { filter: f.clone() }));
    }
    steps.push(Box::new(memgov::FloorStep::new(
        resolver.clone(),
        cap,
        cdn.map(|c| (c.clone(), persister.clone(), sources.to_vec())),
    )));
    if let Some(f) = filter {
        steps.push(Box::new(memgov::ProtectedStep { filter: f.clone() }));
    }
    // 記憶體控制的時間都是 `steady_secs`（`tick` 也是）。3.6.1 測試版這裡給的是牆上時間（Unix 秒，比 steady_secs 大得多）：
    // 「開機 10 分鐘後才定配置器的基準」永遠不成立，D3 的 `allocatorRetainedBytes` 一直是 null
    let g = Arc::new(Governor::new(reserve.clone(), steps, crate::memgov::steady_secs()));
    g.restart.store(restart, std::sync::atomic::Ordering::Relaxed);
    // 用 mimalloc 時（3.6.1 起 Windows 以外的預設，3.6.0 F3）：讓出之前先整理配置器、定時重算配置器留著多少；系統的配置器不設定
    if crate::allocator::ACTIVE {
        g.set_allocator(sysinfo::trim_heap);
    }
    {
        let r = resolver.clone();
        g.set_load_probe(move || r.stats.stale_15m().1);
    }
    if let Some(f) = filter {
        // 清單載入前先看空間：可以長大的部分放不下的不載入
        let (w, gw, res) = (Arc::downgrade(f), Arc::downgrade(&g), reserve.clone());
        f.set_allowance(Arc::new(move || {
            let f = w.upgrade()?;
            let r = gw.upgrade().map(|g| g.read()).unwrap_or_else(memgov::Reading::now);
            memgov::list_allowance(&r, &res, f.lists_bytes())
        }));
        // 重建時新舊兩份同時存在：建置中的那份要放得進保留量以上的空間
        let (gw, res) = (Arc::downgrade(&g), reserve.clone());
        f.set_build_room(Arc::new(move || {
            let r = gw.upgrade().map(|g| g.read()).unwrap_or_else(memgov::Reading::now);
            memgov::headroom(&r, &res)
        }));
    }
    info!(
        "記憶體控制：系統保留 {} MB（{}），可用記憶體低於保留量時依序讓出記憶體",
        crate::memgov::mb_round(reserve.bytes),
        reserve.how
    );
    g
}

/// 目前的記憶體狀況（給快照寫入器決定間隔）
fn mem_now(reserve: &crate::memgov::Reserve) -> Mem {
    let (total_mb, avail_mb) = sysinfo::meminfo();
    Mem {
        total_mb,
        avail_mb,
        reserve_mb: reserve.bytes >> 20,
    }
}

fn spawn_persist_loop(
    p: Arc<Mutex<Persister>>,
    sources: Vec<SnapSource>,
    reserve: crate::memgov::Reserve,
    cdn: Option<Arc<kuroshio_cdn::Cdn>>,
    filter: Option<std::sync::Weak<crate::filtering::FilterService>>,
) {
    tokio::spawn(async move {
        let mut round = 0u32;
        loop {
            tokio::time::sleep(Duration::from_secs(300)).await;
            round = round.wrapping_add(1);
            let (p, sources, reserve, cdn) = (p.clone(), sources.clone(), reserve.clone(), cdn.clone());
            // 3.5.1 K10：整段（預算整理、登記、序列化、zstd 壓縮、寫 Flash、fsync）在 blocking 執行緒上做，而且這段期間
            // 降低這條執行緒的優先權。以前直接在 tokio 的工作執行緒上跑：MT7621 只有兩個核心，等於一個查詢工作執行緒
            // 被佔住好幾秒，D3 每 7～8 分鐘查快取的 95% 跳到 120～400 ms（3.5.0 D3 壓測）
            let r = tokio::task::spawn_blocking(move || {
                let _low = LowPriority::enter();
                // CDN 網域資料的磁碟預算（3.5.0 C5）：登記之前先淘汰，這一輪要重寫的分片跟著這次登記。
                // 只在這裡做（關機、手動儲存都不淘汰）；跟記憶體控制移出冷資料用同一把鎖，不會交錯
                // 3.6.1：狀態目錄的空間掉到「保留 + 遲滯」以下時，CDN 網域資料先讓位（忘掉只問過一次、沒有驗證成功的網域，
                // 變小的分片跟著這一輪寫出），過濾清單的本機副本排在後面（規格 05 第 5.6 節）
                {
                    let _g = STAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(c) = &cdn {
                        c.budget_round();
                    }
                    yield_cdn_for_write_locked(&p, cdn.as_deref(), None);
                    stage_sources_locked(&p, &sources);
                    // 3.6.3：登記之後再看一次（這一輪真的要寫的）
                    yield_cdn_for_pending_locked(&p, cdn.as_deref(), &sources, None, false);
                }
                let mut p = p.lock().unwrap();
                // 記憶體越多、留在記憶體越久；記憶體吃緊時提早寫出、放掉待寫內容
                p.set_mem(mem_now(&reserve));
                p.check_space();
                // 3.6.8：記憶體控制在等（要移出 CDN 冷資料）就寫到一半先停，讓它先做
                let wrote = match p.flush_yielding(crate::persist::now_secs(), &|| {
                    PERSIST_WAITERS.load(std::sync::atomic::Ordering::Relaxed) > 0
                }) {
                    Ok(n) => n,
                    Err(e) => {
                        warn!("寫入快照失敗：{e}");
                        0
                    }
                };
                drop(p);
                // 3.6.1：序列化、壓縮的暫存在這條執行緒上放掉：有寫出東西的那一輪整理一次（每 5 分鐘最多一次）
                if wrote > 0 {
                    crate::allocator::collect_thread("寫快照");
                }
            })
            .await;
            if let Err(e) = r {
                warn!("寫入快照的工作中途結束：{e}");
            }
            // 寫的時候空間不夠、沒寫成的清單副本收回記憶體（重建、重新載入時不必重新下載）
            if let Some(f) = filter.as_ref().and_then(std::sync::Weak::upgrade) {
                f.reclaim_dropped();
                // 3.6.4：因為儲存空間不夠留在記憶體的清單，每小時看一次現在存不存得下（存得下才複製、登記；
                // 下一輪寫快照時寫出）。以前只有記憶體恢復時才試：空間後來夠了（CDN 讓位、別的檔變小），
                // 還是要等下次檢查更新、重新下載才有副本
                if round.is_multiple_of(12) {
                    f.persist_held_because("儲存空間夠了");
                }
            }
        }
    });
}

/// 這條執行緒暫時降低優先權（Linux：nice + [`LowPriority::NICE`]），離開時恢復原本的值（3.5.1 K10）。
/// blocking 執行緒是重複使用的，所以一定要恢復；其他平台什麼都不做
pub struct LowPriority {
    #[cfg(target_os = "linux")]
    old: Option<libc::c_int>,
}

impl LowPriority {
    /// 調低多少（nice 值越大越讓別人先跑）。只調 5：這段期間會短暫拿 CDN 狀態鎖序列化分片（每批幾百筆），
    /// 調太低時持鎖中被搶走 CPU，查詢反而要等它（優先權反轉）；主要的改善是離開 tokio 的工作執行緒
    pub const NICE: libc_compat::Nice = 5;

    pub fn enter() -> LowPriority {
        #[cfg(target_os = "linux")]
        {
            // Linux 的 setpriority(PRIO_PROCESS, 0, …) 只改呼叫的這條執行緒；讀到 -1 時要看 errno 分辨是不是錯誤
            // SAFETY: 只讀寫這條執行緒自己的排程優先權
            unsafe {
                *libc::__errno_location() = 0;
                let old = libc::getpriority(libc::PRIO_PROCESS, 0);
                if old == -1 && *libc::__errno_location() != 0 {
                    return LowPriority { old: None };
                }
                let target = (old + Self::NICE).min(19);
                if libc::setpriority(libc::PRIO_PROCESS, 0, target) != 0 {
                    return LowPriority { old: None };
                }
                LowPriority { old: Some(old) }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            LowPriority {}
        }
    }
}

impl Drop for LowPriority {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(old) = self.old {
            // 調回原本的值：一般使用者調低之後調不回來（沒有 CAP_SYS_NICE）時，這條執行緒之後就一直是低優先權——
            // 只影響 blocking 工作（寫檔、讀分片），不影響查詢的工作執行緒
            // SAFETY: 同上
            unsafe {
                libc::setpriority(libc::PRIO_PROCESS, 0, old);
            }
        }
    }
}

mod libc_compat {
    /// nice 值的型別（Linux 是 c_int；其他平台用不到，給個一樣大小的）
    #[cfg(target_os = "linux")]
    pub type Nice = libc::c_int;
    #[cfg(not(target_os = "linux"))]
    pub type Nice = i32;
}

pub async fn start(cfg: &Value) -> Result<Started> {
    // 新的一輪：監聽 socket 向行程層級的 listenbank 拿（重新載入時不拒絕連線，規格 10 第 7 節）
    crate::listenbank::begin();
    // 3.5.0 E2：發現清單只在記憶體，重新載入設定時清空（狀態類的下一次評估就回來）
    crate::observe::reset_findings();
    // 系統時間有沒有對時（沒有 RTC 的路由器開機時是 1970 年）：決定能不能用加密上游、背景工作要不要延後
    crate::clock::refresh();
    crate::clock::spawn_monitor();
    // data/ 的版本標記：跟執行檔不同版時提醒（不拒絕執行）
    crate::manifest::check(&share_dir(cfg)).log();
    // 記憶用完時核心不優先停掉 DNS（規格 09）：代價是本程式自己要先讓出記憶體
    crate::memgov::apply_oom_from_cfg(cfg);
    let reserve = crate::memgov::reserve_from_cfg(cfg);
    if let Some(w) = crate::sysinfo::cgroup_warning() {
        warn!("{w}");
    }
    // 設定頁 / 指令列匯入的備份：在讀取任何狀態之前合併（上一輪關機時已經把記憶體寫出）
    let backup = crate::backup::Locations::from_cfg(cfg);
    if crate::backup::apply_pending(&backup).is_some() {
        // 磁碟上的狀態剛合併過匯入的備份：上一輪交出的 CDN 網域資料庫是合併之前的，不沿用、改從磁碟讀（3.6.0 F2）
        drop_cdn_handoff();
    }
    // 上一次被強制結束留下的暫存檔（3.6.10）：整個行程只清一次。重新載入時不清，上一輪可能還有沒寫完的
    static TMP_CLEANED: std::sync::Once = std::sync::Once::new();
    TMP_CLEANED.call_once(|| {
        let (n, bytes) = crate::space::clean_stale_tmp(&persist_dir(cfg));
        if n > 0 {
            info!("清掉上一次沒寫完的暫存檔 {n} 個（{} KB）", bytes.div_ceil(1024));
        }
    });
    let persister = Arc::new(Mutex::new(new_persister(cfg)));
    {
        let p = persister.lock().unwrap();
        if p.policy().class == StorageClass::Ram {
            warn!(
                "快照目錄 {} 在記憶體（tmpfs）裡，重開機後節點池與驗證紀錄會遺失",
                persist_dir(cfg).display()
            );
        }
    }
    // 第一次啟動：state 還是空的就帶入種子資料（節點池、IPv6 節點、網站驗證紀錄）
    // （apply_seeds 自己會記錄帶入了哪些）
    let _ = kuroshio_jobs::apply_seeds(&persist_dir(cfg), &share_dir(cfg).join("seed"));
    // 還沒有評測結果：初始上游用預設名單的 A 級（3.5.0；以前用種子裡別條線路的評測結果）。
    // 只讀名單、不查詢任何伺服器；評測完成就被取代
    {
        let state_dir = persist_dir(cfg);
        let base = state_dir.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| state_dir.clone());
        let _ = kuroshio_jobs::apply_initial_upstreams(&crate::benchjob::bench_paths(cfg, &state_dir, &base), cfg);
    }
    let resolver = build_resolver(cfg)?;
    // 3.6.3：下面綁不上監聽而失敗時，接手的 DNS 快取交回去
    let cache_back = CacheBack(Some(resolver.clone()));
    // 來源 IP 存取控制（規格 08）：在任何監聽啟動之前
    let access = {
        let saved = persister.lock().unwrap().load(crate::ipfilter::STATE_FILE);
        crate::ipfilter::Access::from_cfg(cfg, &share_dir(cfg), saved)
    };
    access.refresh_local_in_background();
    let _ = resolver.access.set(access.clone());
    crate::ipfilter::spawn_tasks(access.clone());
    // 統計歷史（公開頁 7 / 30 天）：重開機後接續
    if let Some(b) = persister.lock().unwrap().load(STATS_FILE) {
        if !resolver.stats.restore(&b) {
            // 檔案壞了（斷電、磁碟錯誤）：以前不寫任何紀錄，統計歷史就默默從頭開始
            warn!("{STATS_FILE} 讀不懂（{} bytes）：統計歷史從頭開始，下次存檔會蓋掉這份", b.len());
        }
    }
    if let Some(p) = crate::presence::Presence::from_cfg(cfg) {
        let _ = resolver.presence.set(p);
    }
    let governor_on = get(cfg, "system.memoryGovernor").and_then(Value::as_bool).unwrap_or(true);
    spawn_maintenance(resolver.clone(), !governor_on);
    // 過濾：自訂規則與清單路徑以設定目錄（快照目錄的上一層）為基準。自訂規則很小，先載入；
    // 訂閱清單在背景下載 / 讀本機副本（載入期間照樣回答查詢）
    let base_dir = persist_dir(cfg)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| persist_dir(cfg));
    let filter = crate::filtering::FilterService::from_cfg(cfg, &base_dir);
    if filter.is_none() {
        // 這一輪沒開過濾：上一輪交出的清單層不留著
        crate::filtering::drop_lists_handoff();
    }
    if let Some(f) = &filter {
        if let Some(b) = persister.lock().unwrap().load(crate::filtering::HITS_FILE) {
            f.restore_hits(&b);
        }
        f.set_copies(persister.clone());
        // 重新載入：清單沒變就沿用上一輪建好的清單層（不重建；3.5.1 測試版 D3）
        f.adopt_lists(&persist_dir(cfg));
        f.spawn();
        resolver.set_filter(Some(f.clone()));
        want_mac_for_rules(&resolver);
    }
    // 串接模式的上游回應器（規格 1.9）：在明文監聽之前接上；金鑰等第一次有下游來問才讀／建立
    {
        // 設定的警告由下游狀態機（start_chain → Client::attach）記一次，這裡不重複
        let settings = kuroshio_config::chain::ChainSettings::from_cfg(cfg);
        let key = Arc::new(crate::chain::ident::NodeKey::new(crate::chain::ident::key_dir(cfg, &base_dir)));
        let responder = crate::chain::responder::Responder::new(&settings, key);
        if let Some(f) = &filter {
            responder.set_bypass_list_active(f.sources().iter().any(|s| s.bypass));
        }
        spawn_chain_grants(responder.grants(), &access);
        let _ = resolver.chain.set(responder);
    }
    // 明文 DNS 監聽：越早越好（重新啟動時區網斷線的時間越短）。CDN 網域資料庫、過濾清單等大的載入都在這之後
    let acl_list = strings(get(cfg, "listen.plain.allowFrom"));
    let server = Arc::new(Server {
        tcp: crate::server::tcp_limits(),
        resolver: resolver.clone(),
        acl: Arc::new(Acl::new(acl_list.iter().map(String::as_str))),
    });
    let port = get(cfg, "listen.plain.port").and_then(Value::as_u64).unwrap_or(53) as u16;
    let mut bound = Vec::new();
    // 綁不上的位址與原因（全部都綁不上時寫進錯誤訊息：重新載入失敗時 `/api/status` 的 `reload.error` 看得到，3.6.2）
    let mut failed: Vec<String> = Vec::new();
    let plain_on = get(cfg, "listen.plain.enabled").and_then(Value::as_bool).unwrap_or(true);
    if plain_on {
        for b in strings(get(cfg, "listen.plain.binds")) {
            let ip: IpAddr = match b.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    warn!("監聽位址格式錯誤：{b}");
                    failed.push(format!("「{b}」不是 IP 位址"));
                    continue;
                }
            };
            // 單一位址綁定失敗（例如沒有 IPv6）只記警告，其他位址照常監聽
            let open = strings(get(cfg, "listen.plain.openBinds"))
                .iter()
                .any(|o| o.parse::<IpAddr>().ok() == Some(ip));
            match server.listen(SocketAddr::new(ip, port), open).await {
                Ok(b) => bound.extend(b),
                // 這台沒有 IPv6（連 ::1 都沒有，padavan 關掉 IPv6 時）：正常狀況，不用警告
                Err(e) if ip.is_ipv6() && (addr_unavailable(&e) || !kuroshio_net::path::system_has_ipv6()) => {
                    info!("{}（這台沒有 IPv6），略過這個位址", bind_error_text(&e));
                    failed.push(format!("{}（這台沒有 IPv6）", bind_error_text(&e)));
                }
                Err(e) => {
                    warn!("{}，略過這個位址", bind_error_text(&e));
                    failed.push(bind_error_text(&e));
                }
            }
        }
    }
    if bound.is_empty() {
        bail!("{}", no_listener_message(plain_on, &failed));
    }
    // 監聽綁好了，這一輪不會再失敗（3.6.3）：接手的 DNS 快取留下；沒接手（設定不符）的這時就放掉，
    // 不跟這一輪後面的載入（CDN 網域資料庫等）疊在一起
    cache_back.keep();
    CACHE_HANDOFF.lock().unwrap().take();
    let cdn = start_cdn(cfg, &resolver, &persister).await;
    if cdn.is_none() {
        spawn_wan_subnet(resolver.clone(), 5, false);
    }
    // 串接模式（3.4.0）：行程層級的下游狀態機，新的一輪接上新的 Manager（原本串接中就立刻接回）
    start_chain(cfg, &base_dir, &resolver);
    // 路徑檢查：啟動後、每 6 小時、WAN 變動時
    crate::pathcheck::spawn();
    let mut snap_sources: Vec<SnapSource> = Vec::new();
    {
        let r = resolver.clone();
        snap_sources.push(bytes_source(move || vec![(STATS_FILE.to_string(), r.stats.snapshot())]));
    }
    if let Some(c) = &cdn {
        snap_sources.push(cdn_source(c.clone()));
    }
    if let Some(f) = &filter {
        snap_sources.push(filter_hits_source(f.clone()));
    }
    let warm_names = get(cfg, "resolver.warmNames").and_then(Value::as_u64).unwrap_or(0) as usize;
    let warm_rate = get(cfg, "resolver.warmRate").and_then(Value::as_u64).unwrap_or(20);
    spawn_warmup(resolver.clone(), persister.clone(), warm_rate, warm_starts_file(cfg));
    spawn_hot_names(resolver.clone(), persister.clone(), warm_names);
    // 內建 ACME：憑證不存在或快到期時在背景申請，不擋啟動（3.6.1；以前最多等 3 分鐘，設定頁要等申請完才開）。
    // 加密監聽照常先建立，憑證檔出現後 10 秒內自動換上（CertStore）；系統時間沒對時的話背景會等對時之後再處理
    let acme = crate::acme::AcmeConfig::from_cfg(cfg, &base_dir, &persist_dir(cfg)).map(crate::acme::Acme::new);
    match &acme {
        Some(a) => a.spawn(),
        // 自備憑證：只檢查、提醒，絕不申請或覆蓋
        None => warn_manual_certs(cfg, &base_dir),
    }
    let community = start_community(cfg, &base_dir, &resolver, cdn.clone());
    if let Some(c) = &community {
        let c = c.clone();
        snap_sources.push(bytes_source(move || c.snapshots()));
    }
    spawn_persist_loop(
        persister.clone(),
        snap_sources.clone(),
        reserve.clone(),
        cdn.clone(),
        filter.as_ref().map(Arc::downgrade),
    );
    // 3.5.1 N1：記憶體回不來時離峰原地重新啟動（只有 Linux：用 execve 保留同一個 PID）
    let restart = cfg!(target_os = "linux") && get(cfg, "system.memoryRestart").and_then(Value::as_bool).unwrap_or(true);
    let memgov = governor_on.then(|| {
        start_governor(
            reserve.clone(),
            &resolver,
            &persister,
            &snap_sources,
            cdn.as_ref(),
            filter.as_ref(),
            restart,
        )
    });
    // 測試開關（3.5.0 C9）：開著時明顯提醒；重新載入設定時關掉了就連進行中的模擬一起取消
    if crate::memgov::test_hooks(cfg) {
        warn!("設定開了 system.testHooks（只給測試用）：可以用 POST /api/memory/simulate 模擬記憶體不足；正式使用請關掉");
    } else if crate::memgov::SIM.stop() {
        warn!("system.testHooks 關掉了：取消進行中的記憶體模擬");
    }
    if governor_on || get(cfg, "system.memoryWatchdog").and_then(Value::as_bool).unwrap_or(true) {
        spawn_monitor(reserve.clone(), memgov.clone(), cdn.clone());
    }
    // 3.6.7：工作執行緒延遲 1 秒以上記一次（CR6608 第五輪分不出停頓是不是工作執行緒被佔住）
    crate::lagwatch::spawn();
    {
        let r = Arc::downgrade(&resolver);
        crate::lagwatch::set_context(move || {
            let tasks = tokio::runtime::Handle::try_current()
                .map(|h| h.metrics().num_alive_tasks())
                .unwrap_or(0);
            match r.upgrade() {
                Some(r) => {
                    let j = r.jobs_json();
                    format!(
                        "（正在問上游的工作 {}，上限 {}；記憶體 {}；進行中的工作 {tasks}）",
                        j["running"],
                        j["cap"],
                        j["pressure"].as_str().unwrap_or("")
                    )
                }
                None => format!("（進行中的工作 {tasks}）"),
            }
        });
    }
    let encrypted = start_encrypted(cfg, &resolver, &base_dir).await;
    let scheduler = Some(start_scheduler(cfg, &persister, &base_dir, cdn.as_ref(), Some(&access)));
    // 有自動上游「上線以來從未成功」先不用、可用的（含候補）又不夠時：提早評測，12 小時內最多一次（3.5.0 A7）。
    // 串接中由上游提供評測結果時不排
    if let Some(s) = &scheduler {
        let (m, s) = (Arc::downgrade(&resolver.upstreams), Arc::downgrade(s));
        resolver.upstreams.on_auto_benched(Arc::new(move || {
            let (Some(m), Some(s)) = (m.upgrade(), s.upgrade()) else { return };
            if m.auto_short() && !crate::chain::share_skips("dns-benchmark") {
                let r = s.request_with_gap("dns-benchmark", "自動上游不足", 720.0);
                if r["ok"] == json!(true) {
                    info!("可用的自動上游不夠（連候補都沒有），提早評測");
                }
            }
        }));
    }
    // 串接的共用結果（3.4.0，規格 10 第 3 節）：CDN、過濾、排程器都啟動之後。上游接上 ShareCache、
    // 下游建立／接回同步（工作開頭的 share_skips 只在共用結果新鮮、而且串接中時略過）
    crate::chain::share::start(cfg, &resolver, cdn.clone(), &persister, scheduler.as_ref());
    let ddns = crate::ddns::Config::from_cfg(cfg).map(crate::ddns::Ddns::new);
    if let Some(d) = &ddns {
        d.spawn();
    }
    set_ddr(cfg, &resolver, &encrypted);
    let acme_issued = acme.as_ref().map(|a| a.issued());
    let state = Arc::new(AppState {
        resolver: resolver.clone(),
        persister: persister.clone(),
        info: SysInfo::detect(),
        reserve,
        persist_dir: persist_dir(cfg),
        warm_names,
        filter,
        ddns,
        acme,
        community,
        snap_sources,
        webui: Arc::new(crate::webui::WebUi::new(cfg, &base_dir, &share_dir(cfg))),
        reload: Arc::new(tokio::sync::Notify::new()),
        scheduler,
        encrypted: encrypted.clone(),
        backup,
        cfg: Arc::new(cfg.clone()),
        memgov,
    });
    // 除錯網址（3.6.8）：DoH 監聽要用設定頁的 API（不持有，避免互相參照）
    let _ = resolver.debug.set(Arc::downgrade(&state));
    // 公開頁：需要整體狀態（唯讀 API），所以最後才建立；DoH 監聽之後才會開始轉給它
    if let Some(site) = crate::site::Site::new(cfg, state.clone(), resolver.presence.get().cloned()) {
        site.spawn();
        let _ = resolver.site.set(site);
    }
    // 設定頁直接註冊 deSEC（3.6.0 P7）：等待中的註冊接著等（狀態在檔案裡，重新載入、重新啟動都一樣）
    crate::dnsprov::desec_signup::Signup::from_cfg(cfg).spawn(state.cfg.clone(), state.reload.clone());
    // 憑證續期後自動重新匯入並更新綁定（只有 Windows）：IIS 站台（設定了 listen.doh.iisSite）、HTTP.sys 共用模式
    // 內建 ACME 在背景申請：拿到憑證時馬上同步一次，不等下一輪的 10 分鐘
    crate::iiscert::spawn_auto_sync(cfg, base_dir.clone(), persist_dir(cfg), encrypted.httpsys_port, acme_issued);
    let mut admin = None;
    if get(cfg, "admin.enabled").and_then(Value::as_bool).unwrap_or(true) {
        let host: IpAddr = get(cfg, "admin.host")
            .and_then(Value::as_str)
            .and_then(|h| h.parse().ok())
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        let port = get(cfg, "admin.port").and_then(Value::as_u64).unwrap_or(8054) as u16;
        match crate::admin::listen(state.clone(), SocketAddr::new(host, port)).await {
            Ok(a) => admin = Some(a),
            Err(e) => warn!("管理 API 無法監聽 {host}:{port}：{e}"),
        }
    }
    // 全部監聽都建立了：上一輪留著、這一輪沒用到的（設定換了位址或埠、關掉了某個協定）才關掉。
    // 啟動失敗時不會走到這裡：改回上一份設定的下一輪還用得到
    crate::listenbank::sweep();
    // 3.6.3：同上，上一輪交出的上游狀態與過濾清單到這裡才清掉（DNS 快取在綁好一般 DNS 時就處理了）
    commit_handoffs();
    // 3.6.1：讀狀態檔、快照、設定、合併匯入的備份都在這條執行緒上（`block_on` 的那一條，之後只等停止）：
    // 放掉的暫存留在它手上的 mimalloc 頁，整理一次（系統的配置器什麼都不做）
    crate::allocator::collect_thread("啟動（讀狀態檔與快照）");
    Ok(Started {
        encrypted,
        server,
        state,
        admin,
        resolver,
        bound,
        persister,
    })
}

#[cfg(test)]
mod tests {
    /// 3.6.6：寫入器正在用（寫快照、移出 CDN 冷資料）時，`system.persist` 不等鎖，馬上回 `busy`；
    /// 以前 `/api/status` 會卡住 tokio 的工作執行緒，連著卡住幾個就整個停住（CR6608 第三輪的停頓）
    #[test]
    fn persist_status_does_not_wait_for_the_writer() {
        use crate::persist::{Persister, Policy};
        use crate::sysinfo::StorageClass;
        use std::sync::Mutex;
        let dir = std::env::temp_dir().join(format!("kuroshio-persist-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Mutex::new(Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096)));
        let free = super::persist_status(&p);
        assert_eq!(free["busy"], false);
        assert!(free.get("bytesToday").is_some(), "沒在用時照常回完整內容");
        let held = p.lock().unwrap();
        let t0 = std::time::Instant::now();
        let busy = super::persist_status(&p);
        assert!(t0.elapsed() < std::time::Duration::from_millis(100), "不等鎖");
        assert_eq!(busy, serde_json::json!({ "busy": true }));
        drop(held);
        assert_eq!(super::persist_status(&p)["busy"], false, "寫完就恢復");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 3.6.1 D3：停止時寫快照空間不夠（3.5.3 沒有洪水也先刪了 777 KB 的清單副本）。CDN 有一次性網域可以讓時先讓位，
    /// 清單副本不刪（可重建的統計這次先不寫，留在記憶體）；沒有 CDN（或讓不出來）照原本的順序：刪清單副本、寫統計
    #[test]
    fn stop_with_low_space_yields_cdn_before_list_copies() {
        use crate::persist::{Opts, Persister, Policy, Snapshot};
        use std::sync::Mutex;
        // 回傳（清單副本還在、統計寫了沒）。`above`：可用空間在「保留 + 遲滯」之上多少（負的是之下）
        let run = |tag: &str, above: i64, cdn: Option<&kuroshio_cdn::Cdn>| -> (bool, bool) {
            let dir = std::env::temp_dir().join(format!("kuroshio-stop-yield-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
            let copy = dir.join("filter-lists/0a1b2c3d.txt.zst");
            std::fs::write(&copy, vec![0; 600_000]).unwrap();
            let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(0, 0, 1024));
            let now = 7_000 * 86_400;
            p.stage_with("stats.json", Snapshot::Bytes(vec![1; 20_000]), Opts::default(), now);
            let r = p.reserve();
            assert!(r.keep_line() > r.bytes + 100_000, "這個測試要「保留」與「保留 + 遲滯」之間有空間");
            let base = (r.keep_line() as i64 + above) as u64;
            assert!(base >= r.bytes, "都在保留量以上");
            // 檔案系統假裝只剩 base，加上被刪掉的清單副本
            let c2 = copy.clone();
            p.set_free_probe(move |_| Some(base + if c2.exists() { 0 } else { 600_000 }));
            let p = Mutex::new(p);
            let t0 = Instant::now();
            yield_cdn_for_write(&p, cdn, write_yield_deadline(WRITE_YIELD_MAX));
            assert!(t0.elapsed() < Duration::from_secs(2), "有時間上限");
            p.lock().unwrap().flush_for_shutdown_within(now, Duration::from_secs(10)).unwrap();
            let out = (copy.exists(), dir.join("stats.json").exists());
            std::fs::remove_dir_all(&dir).unwrap();
            out
        };
        let (c, _net) = crate::cdntest::cdn("stop-yield", json!({}));
        let flood = |c: &kuroshio_cdn::Cdn| {
            c.with_state(|st| {
                for i in 0..3000 {
                    st.db.touch(&format!("flood{i}.example.net"), "cloudflare", "ip", &[], &[], None);
                }
            })
        };
        flood(&c);
        // 線以下（保留與「保留 + 遲滯」之間）：CDN 讓位，清單副本留著、統計先不寫
        assert_eq!(run("below", -50_000, Some(&c)), (true, false), "CDN 先讓位");
        let forgot = c.status_lite()["yieldedForSpace"].as_u64().unwrap();
        assert!(forgot > 0, "忘掉了一次性網域");
        // 線上一點點、但寫統計會掉到線以下（3.5.3 D3 停止時的情況）：也先讓位
        assert_eq!(run("edge", 10_000, Some(&c)), (true, false), "寫統計之前先讓位");
        assert!(c.status_lite()["yieldedForSpace"].as_u64().unwrap() > forgot);
        // 沒有 CDN：照原本的順序（同 3.6.0）
        assert_eq!(run("nocdn", -50_000, None), (false, true), "沒有 CDN：刪清單副本、寫統計");
        assert_eq!(run("nocdn-edge", 10_000, None), (false, true));
        // CDN 沒有一次性網域可以讓：照原本的順序
        let (empty, _net) = crate::cdntest::cdn("stop-yield-empty", json!({}));
        assert_eq!(run("empty", -50_000, Some(&empty)), (false, true), "CDN 讓不出來：照原本的順序");
        // 空間夠：什麼都不刪、統計照寫，CDN 不動
        let before = c.status_lite()["yieldedForSpace"].clone();
        assert_eq!(run("plenty", 1 << 20, Some(&c)), (true, true));
        assert_eq!(c.status_lite()["yieldedForSpace"], before, "空間夠時不讓位");
    }

    /// 3.6.3（3.6.2 D3 停止時刪了 4 份、2.4 MB 的清單副本）：登記之前估「不缺」（可用空間在線上一點點），登記之後才看得到
    /// 這一輪的分片要長大。登記之後再讓位一次：CDN 有一次性網域時清單副本不刪、統計這次先不寫；沒有 CDN 照原本的順序
    #[test]
    fn stop_yields_again_after_staging() {
        use crate::persist::{Opts, Persister, Policy, Snapshot};
        use std::path::Path;
        use std::sync::Mutex;
        fn used(d: &Path) -> u64 {
            let mut n = 0;
            for e in std::fs::read_dir(d).unwrap().flatten() {
                let p = e.path();
                n += if p.is_dir() {
                    used(&p)
                } else {
                    p.metadata().map_or(0, |m| m.len())
                };
            }
            n
        }
        // 回傳（清單副本還在、統計寫了沒）
        let run = |tag: &str, cdn: Option<&kuroshio_cdn::Cdn>| -> (bool, bool) {
            let dir = std::env::temp_dir().join(format!("kuroshio-stop-pending-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("filter-lists")).unwrap();
            let copy = dir.join("filter-lists/0a1b2c3d.txt.zst");
            std::fs::write(&copy, vec![0; 600_000]).unwrap();
            let mut p = Persister::new(&dir, Policy::new(StorageClass::Flash, 0, 4096).with_storage_reserve(0, 0, 1024));
            let now = 7_000 * 86_400;
            let n = cdn.map_or(64, |c| c.shard_count());
            let shards: Vec<String> = (0..50).map(|i| kuroshio_cdn::db::shard_file(n, i)).collect();
            for s in &shards {
                p.stage_with(s, Snapshot::Bytes(vec![1; 8_000]), Opts::default(), now);
            }
            p.flush_all(now).unwrap();
            // 這一輪每片長 2 KB（洪水留下的新網域）
            for s in &shards {
                p.stage_with(s, Snapshot::Bytes(vec![2; 10_000]), Opts::default(), now);
            }
            p.stage_with("stats.json", Snapshot::Bytes(vec![3; 20_000]), Opts::default(), now);
            let cap = used(&dir) + p.reserve().keep_line() + 150_000;
            let d2 = dir.clone();
            p.set_free_probe(move |_| Some(cap.saturating_sub(used(&d2))));
            let p = Mutex::new(p);
            let deadline = write_yield_deadline(WRITE_YIELD_MAX);
            assert!(!yield_cdn_for_write(&p, cdn, deadline), "登記之前：估「不缺」，不讓位");
            yield_cdn_for_pending(&p, cdn, &[], deadline, true);
            p.lock().unwrap().flush_for_shutdown_within(now, Duration::from_secs(10)).unwrap();
            let out = (copy.exists(), dir.join("stats.json").exists());
            std::fs::remove_dir_all(&dir).unwrap();
            out
        };
        let (c, _net) = crate::cdntest::cdn("stop-pending", json!({}));
        c.with_state(|st| {
            for i in 0..3000 {
                st.db.touch(&format!("flood{i}.example.net"), "cloudflare", "ip", &[], &[], None);
            }
        });
        assert_eq!(run("cdn", Some(&c)), (true, false), "登記之後讓位：清單副本留著，統計先不寫");
        assert!(c.status_lite()["yieldedForSpace"].as_u64().unwrap() > 0);
        assert_eq!(run("nocdn", None), (false, true), "沒有 CDN：照原本的順序");
    }

    /// 3.5.1：預熱名單的檔案還是字串陣列，日子用 `@` 開頭的標記；3.5.0 以前的名單（沒有標記）是不知道哪一天。
    /// 舊版讀新的檔案時標記沒有 `|`，當成格式不對的一筆略過（`cap_per_site`），其他照舊預熱
    #[test]
    fn hot_names_file_format() {
        use crate::cache::UNKNOWN_DAY;
        let names = vec![
            ("1|a.example.com".to_string(), UNKNOWN_DAY),
            ("1|b.example.com".to_string(), 20_418),
            ("28|b.example.com".to_string(), 20_418),
            ("1|c.example.net".to_string(), 20_415),
        ];
        let enc = super::encode_hot_names(&names);
        assert_eq!(
            enc,
            [
                "@?",
                "1|a.example.com",
                "@20418",
                "1|b.example.com",
                "28|b.example.com",
                "@20415",
                "1|c.example.net"
            ]
        );
        assert_eq!(super::decode_hot_names(enc.clone()), names);
        let old = vec!["1|x.example.com".to_string(), "28|x.example.com".to_string()];
        assert!(super::decode_hot_names(old).iter().all(|x| x.1 == UNKNOWN_DAY));
        // 舊版的讀法：標記略過，名稱照讀
        assert_eq!(crate::cache::cap_per_site(enc, usize::MAX, false).len(), 4);
    }

    /// 3.5.0 C1：停止原因的日誌文字、主控台關閉／登出／關機時寫快照只給 3 秒
    #[test]
    fn stop_reason_labels() {
        use super::StopReason::*;
        assert_eq!(
            ConsoleClose.log_line(),
            "收到主控台關閉，正常停止（系統大約 5 秒後強制結束，快照最多寫 3 秒，小檔先寫）"
        );
        assert!(Logoff.log_line().starts_with("收到登出，正常停止"));
        assert!(SystemShutdown.log_line().starts_with("收到關機，正常停止"));
        assert_eq!(CtrlC.log_line(), "收到 Ctrl+C，正常停止");
        assert_eq!(CtrlBreak.log_line(), "收到 Ctrl+Break，正常停止");
        assert_eq!(Terminate.log_line(), "收到 SIGTERM，正常停止");
        for r in [ConsoleClose, Logoff, SystemShutdown] {
            assert!(r.time_limited());
            assert_eq!(r.flush_budget(), crate::persist::CONSOLE_SHUTDOWN_BUDGET);
        }
        for r in [Terminate, CtrlC, CtrlBreak, Service, Quit] {
            assert!(!r.time_limited(), "{r:?}");
            assert_eq!(r.flush_budget(), crate::persist::SHUTDOWN_BUDGET, "服務停止、Ctrl+C 照舊 10 秒");
        }
    }

    /// 3.5.0 F6／H12：「收到 服務停止」多一個空格；英文開頭的照舊空一格
    #[test]
    fn stop_line_has_no_double_space() {
        use super::StopReason::*;
        assert_eq!(Service.log_line(), "收到服務停止，正常停止");
        assert_eq!(Quit.log_line(), "收到 quit 指令，正常停止");
        assert_eq!(Terminate.log_line(), "收到 SIGTERM，正常停止");
        for r in [Terminate, CtrlC, CtrlBreak, ConsoleClose, Logoff, SystemShutdown, Service, Quit] {
            let l = r.log_line();
            assert!(!l.contains("  ") && !l.contains("收到 服") && !l.contains("收到 主"), "{l}");
        }
    }

    /// 3.7.0：預取與開機預熱的設定只決定什麼時候更新，改了照樣沿用快取
    #[test]
    fn fingerprint_ignores_prefetch_and_warmup_settings() {
        let a0 = answer_fingerprint(&kuroshio_config::build(&json!({})));
        for r in [
            json!({ "prefetch": false }),
            json!({ "warmRate": 0 }),
            json!({ "prefetchThresholdSec": 20 }),
            json!({ "prefetchRecentSec": 60 }),
        ] {
            assert_eq!(answer_fingerprint(&kuroshio_config::build(&json!({ "resolver": r }))), a0, "{r}");
        }
        let ttl = kuroshio_config::build(&json!({ "resolver": { "maxTtl": 60 } }));
        assert_ne!(answer_fingerprint(&ttl), a0, "會改變答案的照舊算");
    }

    /// 串接的設定（3.4.0）：`upstream.chain` 改了不沿用快取；清單的 `bypass`、`upstream.allowDownstream` 改了算過濾設定變了
    #[test]
    fn fingerprints_change_with_chain_settings() {
        let base = kuroshio_config::build(&json!({}));
        let with = |user: Value| kuroshio_config::build(&user);
        let (a0, f0) = (answer_fingerprint(&base), filter_fingerprint(&base));
        assert_eq!(answer_fingerprint(&with(json!({}))), a0, "同樣的設定：指紋相同");
        assert_eq!(filter_fingerprint(&with(json!({}))), f0);

        let off = with(json!({ "upstream": { "chain": false } }));
        assert_ne!(answer_fingerprint(&off), a0, "chain 改了：不沿用快取");

        let no_down = with(json!({ "upstream": { "allowDownstream": false } }));
        assert_ne!(filter_fingerprint(&no_down), f0, "allowDownstream 改了：過濾設定變了");

        let mut lists = kuroshio_config::get(&base, "filter.lists").unwrap().clone();
        let i = lists
            .as_array()
            .unwrap()
            .iter()
            .position(|l| l.get("bypass").is_some())
            .expect("預設清單裡有一筆 bypass");
        lists[i]["bypass"] = json!(false);
        let unmarked = with(json!({ "filter": { "lists": lists } }));
        assert_ne!(filter_fingerprint(&unmarked), f0, "清單的 bypass 改了：過濾設定變了");
        assert_eq!(answer_fingerprint(&unmarked), a0, "只改過濾：答案的指紋不變");
    }

    /// 3.5.0 F5（H6）：只改 `pool.*` 不清 DNS 快取（W3：只改 `pool.relativeSpeed`，快取被清空）
    #[test]
    fn pool_only_change_keeps_cache() {
        let base = kuroshio_config::build(&json!({}));
        let a0 = answer_fingerprint(&base);
        for user in [
            json!({ "pool": { "relativeSpeed": false } }),
            json!({ "pool": { "relativeSpeed": false, "someFutureKey": 3 } }),
        ] {
            assert_eq!(answer_fingerprint(&kuroshio_config::build(&user)), a0, "{user}");
        }
    }

    /// 3.7.0：自訂網域對應不進快取，改了不清 DNS 快取、不重新預熱，也不算過濾設定變了
    #[test]
    fn rewrites_change_keeps_cache() {
        let base = kuroshio_config::build(&json!({}));
        let user = json!({ "rewrites": [{ "domain": "nas.example.com", "answer": "192.168.1.2" }], "rewritesPublic": true });
        let c = kuroshio_config::build(&user);
        assert_eq!(answer_fingerprint(&c), answer_fingerprint(&base));
        assert_eq!(filter_fingerprint(&c), filter_fingerprint(&base));
    }

    /// 3.5.0 F5：只影響背景或觀測的 `cdn.*` 不清 DNS 快取
    #[test]
    fn background_only_cdn_keys_keep_cache() {
        let base = kuroshio_config::build(&json!({}));
        let a0 = answer_fingerprint(&base);
        for user in [
            json!({ "cdn": { "dbDiskBudgetKB": 1234 } }),
            json!({ "cdn": { "maxEntries": 999 } }),
            json!({ "cdn": { "popAudit": false } }),
            json!({ "cdn": { "verifyConcurrency": 1 } }),
            json!({ "cdn": { "verifyPacing": false } }),
            json!({ "cdn": { "verifyPerMin": 12 } }),
            json!({ "cdn": { "healthIntervalMin": 99 } }),
            json!({ "cdn": { "qualityIntervalMin": 99 } }),
            json!({ "cdn": { "cross": { "concurrency": 1, "requestScore": false, "recheckHours": 48 } } }),
        ] {
            assert_eq!(answer_fingerprint(&kuroshio_config::build(&user)), a0, "{user}");
        }
    }

    /// 3.5.0 F5：會改變回給裝置的答案的 `cdn.*` 照舊重來
    #[test]
    fn cdn_enabled_change_still_resets_cache() {
        let base = kuroshio_config::build(&json!({}));
        let a0 = answer_fingerprint(&base);
        for user in [
            json!({ "cdn": { "enabled": false } }),
            json!({ "cdn": { "lite": true } }),
            json!({ "cdn": { "slowerFallback": false } }),
            json!({ "cdn": { "cross": { "enabled": false } } }),
        ] {
            assert_ne!(answer_fingerprint(&kuroshio_config::build(&user)), a0, "{user}");
        }
    }

    #[test]
    fn low_pool_backoff_steps() {
        let t0 = Instant::now();
        let mut e = (0usize, t0);
        assert_eq!(low_pool_gap_min(&mut e, t0), 60.0);
        assert_eq!(low_pool_gap_min(&mut e, t0 + Duration::from_secs(3600)), 360.0);
        assert_eq!(low_pool_gap_min(&mut e, t0 + Duration::from_secs(7200)), 1440.0);
        assert_eq!(low_pool_gap_min(&mut e, t0 + Duration::from_secs(9000)), 1440.0);
        // 超過 26 小時沒再發生：回到 1 小時
        assert_eq!(low_pool_gap_min(&mut e, t0 + Duration::from_secs(9000 + 27 * 3600)), 60.0);
    }

    #[test]
    fn community_endpoints_from_listeners() {
        let base = std::path::Path::new("/tmp/k");
        let c = kuroshio_config::build(&json!({
            "domain": "dns.example.net",
            "tls": { "cert": "/c.pem", "key": "/k.pem" },
            "listen": { "doh": { "enabled": true, "port": 443, "tls": true }, "dot": { "enabled": true }, "doq": { "enabled": true } },
            "community": { "enabled": true }
        }));
        let s = community_section(&c, base).unwrap();
        assert_eq!(s["endpoints"]["doh"], json!("https://dns.example.net/.well-known/kuroshio"));
        assert_eq!(s["endpoints"]["dot"], json!("dot://dns.example.net:853"));
        assert_eq!(s["endpoints"]["doq"], json!("doq://dns.example.net:853"));
        let cc = kuroshio_community::Config::from_json(&s);
        assert_eq!(cc.endpoints.len(), 3);

        // 非 443 埠：網址帶埠號；DoT 沒開就不列
        let c = kuroshio_config::build(&json!({
            "domain": "dns.example.net",
            "tls": { "cert": "/c.pem", "key": "/k.pem" },
            "listen": { "doh": { "enabled": true, "port": 8443, "tls": true } }
        }));
        let s = community_section(&c, base).unwrap();
        assert_eq!(s["endpoints"]["doh"], json!("https://dns.example.net:8443/.well-known/kuroshio"));
        assert!(s["endpoints"].get("dot").is_none());

        // 明確填寫的不動；沒有網域不產生
        let c = kuroshio_config::build(&json!({
            "domain": "dns.example.net",
            "listen": { "dot": { "enabled": true } },
            "community": { "endpoints": { "dot": "dot://other.example.net:853" } }
        }));
        assert_eq!(
            community_section(&c, base).unwrap()["endpoints"]["dot"],
            json!("dot://other.example.net:853")
        );
        let c = kuroshio_config::build(&json!({ "listen": { "dot": { "enabled": true } } }));
        let e = &community_section(&c, base).unwrap()["endpoints"];
        assert!(e.get("dot").map(Value::is_null).unwrap_or(true));
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn low_priority_is_restored_on_drop() {
        // 3.5.1 K10：寫快照期間降低優先權，結束後恢復（blocking 執行緒會重複使用）
        std::thread::spawn(|| {
            // SAFETY: 只讀這條執行緒自己的優先權
            let get = || unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
            let before = get();
            {
                let _low = LowPriority::enter();
                assert_eq!(get(), (before + LowPriority::NICE).min(19));
            }
            // 沒有權限調回來（一般使用者）時維持低優先權：只檢查有權限的情況
            let after = get();
            assert!(after == before || after == (before + LowPriority::NICE).min(19));
        })
        .join()
        .unwrap();
    }
    use std::path::Path;

    fn cfg(over: Value) -> Value {
        kuroshio_config::with_overrides(&over)
    }

    #[test]
    fn cert_resolution_order() {
        let base = Path::new("/etc/kuroshio");
        let p = |a: &str, b: &str| Some((PathBuf::from(a), PathBuf::from(b)));
        // 什麼都沒設定
        let c = cfg(json!({}));
        for proto in ["dot", "doq", "doh", "doh3"] {
            assert_eq!(cert_for(&c, proto, base), None, "{proto}");
        }
        assert_eq!(cert_for(&c, "plain", base), None);
        // 只有共用憑證：全部協議都用它（相對路徑以設定目錄為基準）
        let c = cfg(json!({ "tls": { "cert": "tls/fullchain.pem", "key": "/certs/privkey.pem" } }));
        for proto in ["dot", "doq", "doh", "doh3"] {
            assert_eq!(
                cert_for(&c, proto, base),
                p("/etc/kuroshio/tls/fullchain.pem", "/certs/privkey.pem"),
                "{proto}"
            );
        }
        // 監聽自己的憑證優先；DoQ 沿用 DoT 的，DoH3 跟 DoH
        let c = cfg(json!({
            "tls": { "cert": "/t/c.pem", "key": "/t/k.pem" },
            "listen": { "dot": { "cert": "/d/c.pem", "key": "/d/k.pem" }, "doh": { "cert": "/h/c.pem", "key": "/h/k.pem" } },
        }));
        assert_eq!(cert_for(&c, "dot", base), p("/d/c.pem", "/d/k.pem"));
        assert_eq!(cert_for(&c, "doq", base), p("/d/c.pem", "/d/k.pem"));
        assert_eq!(cert_for(&c, "doh", base), p("/h/c.pem", "/h/k.pem"));
        assert_eq!(cert_for(&c, "doh3", base), p("/h/c.pem", "/h/k.pem"));
        // 只填一半不算
        let c = cfg(json!({ "tls": { "cert": "/t/c.pem", "key": "/t/k.pem" }, "listen": { "dot": { "cert": "/d/c.pem" } } }));
        assert_eq!(cert_for(&c, "dot", base), p("/t/c.pem", "/t/k.pem"));
        // 內建 ACME：沒有其他憑證時用它的輸出位置；ACME 關閉時不會冒出預設路徑
        let c = cfg(json!({ "domain": "dns.example.com", "acme": { "enabled": true, "apiToken": "t" } }));
        assert_eq!(cert_for(&c, "dot", base), p("/etc/kuroshio/cert.pem", "/etc/kuroshio/key.pem"));
        assert_eq!(cert_for(&c, "doh", base), Some(crate::acme::cert_paths(&c, base)));
        let c = cfg(json!({ "domain": "dns.example.com", "acme": { "enabled": false, "certFile": "/a/c.pem", "keyFile": "/a/k.pem" } }));
        assert_eq!(cert_for(&c, "dot", base), None);
    }

    #[test]
    fn public_ports_and_alt_svc() {
        let c = |doh: Value| json!({ "listen": { "doh": doh } });
        // DoH 自己做 TLS、聽 8443（443 被占用）：外面也是 8443，DoH3 同一個數字
        let cfg = c(json!({ "port": 8443 }));
        assert_eq!((public_doh_port(&cfg, true), public_doh3_port(&cfg, true)), (8443, 8443));
        assert_eq!(alt_svc_port(&cfg, Some(8443), 8443), 0, "沒指定：宣告實際綁定的埠");
        // DoH3 另外用 UDP 8444（UDP 8443 被占用）
        let cfg = c(json!({ "port": 8443, "http3Port": 8444 }));
        assert_eq!((public_doh_port(&cfg, true), public_doh3_port(&cfg, true)), (8443, 8444));
        // 埠號轉送：外面 443 → 本機 8443（TCP 與 UDP 一起轉）
        let cfg = c(json!({ "port": 8443, "publicPort": 443 }));
        assert_eq!((public_doh_port(&cfg, true), public_doh3_port(&cfg, true)), (443, 443));
        assert_eq!(alt_svc_port(&cfg, Some(8443), 8443), 443);
        assert_eq!(alt_svc_port(&cfg, Some(8444), 8443), 0, "DoH3 在別的埠：不套用 TCP 的對外埠號");
        // altSvcPort 優先
        let cfg = c(json!({ "port": 8443, "publicPort": 443, "altSvcPort": 9443 }));
        assert_eq!((alt_svc_port(&cfg, Some(8443), 8443), public_doh3_port(&cfg, true)), (9443, 9443));
        // 反向代理在前面（DoH 本身是明文）：外面是 443
        let cfg = c(json!({ "port": 8053 }));
        assert_eq!(public_doh_port(&cfg, false), 443);
        // 埠號超出範圍（70000、65536）：跟監聽一樣用 listen.doh.port 的預設值，不是 443、也不是截斷後的 4464 / 0
        let dflt = cfg_port(&kuroshio_config::defaults(), "listen.doh.port").unwrap();
        for bad in [70000, 65536] {
            let cfg = c(json!({ "port": bad }));
            assert_eq!(listen_port(&cfg, "doh", 8443), dflt, "{bad}");
            assert_eq!((public_doh_port(&cfg, true), public_doh3_port(&cfg, true)), (dflt, dflt), "{bad}");
        }
        // UCI 轉出來的設定：範圍外的 doh.port 已經換成 UCI 的預設 8443，公開的埠號也是 8443
        let uci = json!({ "values": { "doh": { ".type": "doh", "port": "70000" } } });
        let env = kuroshio_config::uci::Env::default();
        let cfg = kuroshio_config::build(&kuroshio_config::uci::overrides(&uci, &env));
        assert_eq!((listen_port(&cfg, "doh", 8443), public_doh_port(&cfg, true)), (8443, 8443));
        // 3.6.8：DoT／DoQ 的對外埠號
        let d = |v: Value| kuroshio_config::with_overrides(&json!({ "listen": { "dot": v.clone(), "doq": v } }));
        let cfg = d(json!({ "port": 853 }));
        assert_eq!((public_port(&cfg, "dot", 853), public_port(&cfg, "doq", 853)), (853, 853));
        let cfg = d(json!({ "port": 853, "publicPort": 8853 }));
        assert_eq!((public_port(&cfg, "dot", 853), public_port(&cfg, "doq", 853)), (8853, 8853));
        let cfg = d(json!({ "port": 8853, "publicPort": 0 }));
        assert_eq!(public_port(&cfg, "dot", 853), 8853, "0 = 跟監聽的一樣");
    }

    /// 3.6.5：DDNS 發布 AAAA、開著的加密 DNS 只聽 IPv4 時提醒；有聽 IPv6、只聽本機、沒開 IPv6 發布時不提醒
    #[test]
    fn ddns_v6_without_v6_listener_warns() {
        let w =
            |ddns6: bool, listen: Value| ddns_v6_listen_warning(&json!({ "ddns": { "enabled": true, "ipv6": ddns6 }, "listen": listen }));
        let dot4 = json!({ "dot": { "enabled": true, "host": "0.0.0.0" }, "doh": { "enabled": true, "binds": ["0.0.0.0", "::"] } });
        let msg = w(true, dot4.clone()).expect("DoT 只聽 IPv4");
        assert!(msg.contains("DoT") && !msg.contains("DoH"), "{msg}");
        assert_eq!(w(false, dot4), None, "沒有發布 IPv6");
        assert_eq!(w(true, json!({ "dot": { "enabled": true, "binds": ["0.0.0.0", "::"] } })), None);
        assert_eq!(
            w(true, json!({ "dot": { "enabled": true, "host": "127.0.0.1" } })),
            None,
            "只給本機用"
        );
        assert_eq!(w(true, json!({ "dot": { "enabled": false, "host": "0.0.0.0" } })), None, "沒開");
        assert!(w(true, json!({ "doh": { "enabled": true } })).is_some(), "沒寫 host = 0.0.0.0");
    }

    #[test]
    fn doh_tls_modes() {
        let base = Path::new("/etc/kuroshio");
        let tls = json!({ "cert": "/t/c.pem", "key": "/t/k.pem" });
        let t = |over: Value| doh_uses_tls(&cfg(over), base);
        // 預設（只聽本機、沒有憑證）：明文
        assert!(!t(json!({})));
        // 只聽本機＋共用憑證：前面有反向代理，明文
        assert!(!t(json!({ "tls": tls })));
        assert!(!t(json!({ "tls": tls, "listen": { "doh": { "binds": ["127.0.0.1", "::1"] } } })));
        // 只聽本機但明確寫了 DoH 自己的憑證：TLS
        assert!(t(json!({ "listen": { "doh": { "cert": "/h/c.pem", "key": "/h/k.pem" } } })));
        // 對外監聽：有憑證就 TLS，沒有就明文
        assert!(t(json!({ "tls": tls, "listen": { "doh": { "host": "0.0.0.0" } } })));
        assert!(t(
            json!({ "tls": tls, "listen": { "doh": { "binds": ["127.0.0.1", "192.0.2.1"] } } })
        ));
        assert!(!t(json!({ "listen": { "doh": { "host": "0.0.0.0" } } })));
        assert!(t(
            json!({ "domain": "dns.example.com", "acme": { "enabled": true }, "listen": { "doh": { "host": "::" } } })
        ));
        // IIS 在前面：一律明文
        assert!(!t(
            json!({ "tls": tls, "listen": { "doh": { "host": "0.0.0.0", "windowsMode": "iis-proxy" } } })
        ));
        // 明確指定
        assert!(t(json!({ "listen": { "doh": { "tls": true } } })));
        assert!(!t(json!({ "tls": tls, "listen": { "doh": { "host": "0.0.0.0", "tls": false } } })));
        assert!(t(
            json!({ "tls": tls, "listen": { "doh": { "tls": true, "windowsMode": "iis-proxy" } } })
        ));
        // OpenWrt（UCI 轉出來的設定一律有 listen.doh.cert / key，host 預設 0.0.0.0）：跟以前一樣是 TLS
        let uci = json!({ "listen": { "doh": { "enabled": true, "host": "0.0.0.0", "port": 8443, "cert": "/etc/kuroshio/cert.pem", "key": "/etc/kuroshio/key.pem" } } });
        assert!(t(uci));
    }

    #[test]
    fn paths_listing() {
        let dir = std::env::temp_dir().join(format!("kuroshio-paths-{}", std::process::id()));
        let state = dir.join("state");
        let c = cfg(json!({
            "domain": "dns.example.com",
            "system": { "persistDir": state, "runtimeDir": dir.join("run") },
            "admin": { "auth": true },
            "tls": { "cert": "tls/fullchain.pem", "key": "tls/privkey.pem" },
        }));
        let conf = dir.join("config.json");
        let p = paths_json(&c, Some(&conf));
        assert_eq!(p["configFile"], json!(conf));
        assert_eq!(p["configDir"], json!(dir));
        assert_eq!(p["stateDir"], json!(state));
        assert_eq!(p["runtimeDir"], json!(dir.join("run")));
        assert_eq!(p["tls"]["cert"], json!(dir.join("tls/fullchain.pem")));
        assert_eq!(p["tls"]["key"], json!(dir.join("tls/privkey.pem")));
        assert_eq!(p["tls"]["source"], "manual");
        assert_eq!(p["tls"]["exists"], false);
        assert_eq!(p["tls"]["info"], Value::Null);
        assert_eq!(p["acme"]["enabled"], false);
        assert_eq!(p["acme"]["domains"], json!(["dns.example.com"]));
        assert_eq!(p["acme"]["account"], json!(state.join("acme-account.json")));
        assert_eq!(p["adminToken"], json!(dir.join("admin.token")));
        assert_eq!(p["customRules"], json!(dir.join("custom-rules.txt")));
        assert_eq!(p["communityKeyDir"], json!(dir.join("state/community")));
        for k in ["shareDir", "benchmarkDir", "logFile"] {
            assert!(p.get(k).is_some(), "{k}");
        }
        // 內建 ACME：來源是 acme，位置照 ACME 的輸出順序
        let c = cfg(json!({ "domain": "dns.example.com", "system": { "persistDir": state }, "acme": { "enabled": true } }));
        let p = paths_json(&c, None);
        assert_eq!(p["tls"]["source"], "acme");
        assert_eq!(p["tls"]["cert"], json!(dir.join("cert.pem")));
        assert_eq!(p["configFile"], Value::Null);
        // 沒有憑證
        let c = cfg(json!({ "system": { "persistDir": state } }));
        let p = paths_json(&c, None);
        assert_eq!(p["tls"]["source"], "none");
        assert_eq!(p["tls"]["cert"], Value::Null);
    }

    /// 多位址監聽：其中一個綁不起來（不是這台機器的位址、格式錯誤）只記錄，其他照常
    #[tokio::test]
    async fn multiple_binds_and_one_failure() {
        let c = cfg(json!({
            "resolver": { "lastResort": [], "rankIps": false },
            "listen": { "doh": { "enabled": true, "port": 0, "binds": ["192.0.2.1", "127.0.0.1", "不是位址", "127.0.0.2"] } },
        }));
        let r = build_resolver(&c).unwrap();
        let e = start_encrypted(&c, &r, Path::new("/nonexistent")).await;
        let d = e.detail_json();
        let d = d.as_array().unwrap();
        assert_eq!(d.len(), 4);
        assert_eq!(d[0]["ok"], false);
        assert!(d[0]["error"].is_string());
        assert_eq!(d[1]["ok"], true);
        assert_eq!(d[1]["tls"], false);
        assert_eq!(d[1]["proto"], "doh");
        assert_eq!(d[1]["bind"], "127.0.0.1");
        assert_eq!(d[2]["ok"], false);
        assert_eq!(d[2]["error"], "位址格式錯誤");
        // 127.0.0.2：Linux 整個 127/8 都能綁；其他平台可能不行，只要求不影響前面的
        assert_eq!(e.doh.map(|a| a.ip().to_string()).as_deref(), Some("127.0.0.1"));
        // 要 TLS 卻沒有憑證：不啟動，每個位址都記下原因
        let c = cfg(json!({
            "resolver": { "lastResort": [], "rankIps": false },
            "listen": { "doh": { "enabled": true, "port": 0, "tls": true, "binds": ["127.0.0.1"] }, "dot": { "enabled": true, "port": 0 } },
        }));
        let e = start_encrypted(&c, &r, Path::new("/nonexistent")).await;
        assert!(e.doh.is_none() && e.dot.is_none());
        assert_eq!(e.detail.len(), 2);
        assert!(e.detail.iter().all(|l| l.error.is_some()));
    }

    /// 模式與 DoH3 的狀態一定會回報；Windows 以外的系統 httpsys 改成自己監聽
    #[cfg(not(windows))]
    #[tokio::test]
    async fn doh_mode_is_reported() {
        let c = cfg(json!({
            "resolver": { "lastResort": [], "rankIps": false },
            "domain": "dns.example.net",
            "listen": { "doh": { "enabled": true, "port": 0, "binds": ["127.0.0.1"], "windowsMode": "httpsys", "http3": true } },
        }));
        let r = build_resolver(&c).unwrap();
        let e = start_encrypted(&c, &r, Path::new("/nonexistent")).await;
        assert_eq!(e.doh_mode["configured"], "httpsys");
        assert_eq!(e.doh_mode["mode"], "standalone");
        assert!(e.doh_mode["reason"].as_str().unwrap().contains("只有 Windows"));
        assert!(e.httpsys.is_none() && e.httpsys_port.is_none());
        assert!(e.doh.is_some(), "照常自己監聽");
        // DoH3 要憑證，沒有：none + 原因；沒綁 UDP 就不宣告 Alt-Svc
        assert_eq!(e.doh3_provider["provider"], "none");
        assert!(e.doh3_provider["reason"].as_str().unwrap().contains("憑證"));
        assert_eq!(e.doh_mode["altSvc"], Value::Null);
        let c = cfg(json!({
            "resolver": { "lastResort": [], "rankIps": false },
            "listen": { "doh": { "enabled": true, "port": 0, "binds": ["127.0.0.1"] } },
        }));
        let e = start_encrypted(&c, &r, Path::new("/nonexistent")).await;
        assert_eq!(
            (e.doh_mode["mode"].as_str(), e.doh3_provider["provider"].as_str()),
            (Some("standalone"), Some("none"))
        );
    }

    /// 3.6.2：一般 DNS 一個位址都沒綁上時，錯誤訊息帶出位址與原因（有上限）；關掉、沒有位址時也講清楚
    #[test]
    fn no_listener_message_names_failures() {
        let e = anyhow::Error::from(crate::listensock::explain(std::io::Error::from(std::io::ErrorKind::AddrInUse)))
            .context("127.0.0.1:5399（UDP）綁不上");
        let text = bind_error_text(&e);
        assert!(text.starts_with("127.0.0.1:5399（UDP）綁不上：埠已被其他程式佔用（"), "{text}");
        let m = no_listener_message(true, std::slice::from_ref(&text));
        assert!(
            m.starts_with("沒有任何監聽位址（listen.plain.binds）：127.0.0.1:5399（UDP）綁不上：埠已被其他程式佔用"),
            "{m}"
        );
        let many: Vec<String> = (0..7).map(|i| format!("192.0.2.{i}:53（UDP）綁不上：x")).collect();
        let m = no_listener_message(true, &many);
        assert!(
            m.contains("192.0.2.3:53") && !m.contains("192.0.2.4:53"),
            "最多列 {NO_LISTENER_MAX} 個：{m}"
        );
        assert!(m.contains("另外 3 個位址也綁不上"), "{m}");
        assert!(no_listener_message(false, &[]).contains("listen.plain.enabled"));
        assert!(no_listener_message(true, &[]).contains("listen.plain.binds 是空的"));
    }

    /// 3.6.2：DoH 用純 HTTP 時啟動日誌講清楚
    #[test]
    fn plain_doh_note_says_how_to_get_https() {
        let n = plain_doh_note("127.0.0.1:8053".parse().unwrap());
        assert_eq!(
            n,
            "DoH 在 127.0.0.1:8053 用純 HTTP（給本機的反向代理）；要 HTTPS 請設 listen.doh.tls"
        );
        let n = plain_doh_note("192.168.1.1:8053".parse().unwrap());
        assert!(n.contains("純 HTTP") && n.contains("listen.doh.tls"), "{n}");
    }

    /// `0.0.0.0` 與 `::` 可以同時綁同一個埠（IPv6 設了 V6ONLY）
    #[tokio::test]
    async fn v4_and_v6_share_a_port() {
        let Ok(l6) = crate::netif::bind_tcp("[::]:0".parse().unwrap()) else {
            return; // 這台機器沒有 IPv6
        };
        let port = l6.local_addr().unwrap().port();
        crate::netif::bind_tcp(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port)).expect("IPv4 同一個埠");
        let u6 = crate::netif::bind_udp("[::]:0".parse().unwrap()).unwrap();
        let port = u6.local_addr().unwrap().port();
        crate::netif::bind_udp(SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port)).expect("IPv4 同一個 UDP 埠");
    }
}
