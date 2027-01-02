//! `Cdn`：CDN 子系統的進入點（狀態、載入、快照、背景工作排程）

use crate::config::CdnConfig;
use crate::db::{self, Db};
use crate::net::Net;
use crate::pace::{Cat, Transition};
use crate::pools::{self, Classifier, PoolNode, Pools, PoolsFile, ProvEntry};
use crate::util::{self, now_ms};
use crate::v6store::{self, V6Store};
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

/// 檔案位置
#[derive(Debug, Clone)]
pub struct Paths {
    /// 狀態目錄（`state/`）：快照與每週工作的輸出（`cdn/ranges`、`cdn/scan`）
    pub state_dir: PathBuf,
    /// 種子資料（`data/seed/`）：狀態是空的時候先用（同 2.x `lib/seed.js`）
    pub seed_dir: PathBuf,
    /// 隨程式附帶的 CDN 範圍與分類（`data/cdn/`）：`state/cdn/` 沒有的時候用
    pub cdn_data_dir: PathBuf,
}

impl Paths {
    /// `data_dir` 是程式附帶資料的根目錄（底下有 `seed/` 與 `cdn/`）
    pub fn new(state_dir: impl Into<PathBuf>, data_dir: impl AsRef<Path>) -> Paths {
        let d = data_dir.as_ref();
        Paths {
            state_dir: state_dir.into(),
            seed_dir: d.join("seed"),
            cdn_data_dir: d.join("cdn"),
        }
    }

    /// `cdn/` 底下的檔案：先找 state（每週工作產生），沒有再用 data（種子）
    pub fn cdn_file(&self, rel: &str) -> Option<PathBuf> {
        let s = self.state_dir.join("cdn").join(rel);
        if s.exists() {
            return Some(s);
        }
        let d = self.cdn_data_dir.join(rel);
        d.exists().then_some(d)
    }

    pub fn read_cdn_text(&self, rel: &str) -> Option<String> {
        self.cdn_file(rel).and_then(|p| std::fs::read(p).ok()).map(crate::net::into_text)
    }
}

/// 好友同步一次最多放進候選名單幾個節點（每家 CDN、每個家族；同分享檔）
pub const FRIEND_MAX_NODES: usize = crate::intake::CANDIDATE_BATCH_MAX;

/// 候選名單：執行中的節點池與網域資料庫
struct LiveCandidates<'a>(&'a mut State);

impl crate::intake::CandidateStore for LiveCandidates<'_> {
    fn in_ranges(&mut self, p: &str, ip: IpAddr) -> bool {
        self.0.pools.in_ranges(p, ip)
    }
    fn known(&self, p: &str, ip: IpAddr) -> bool {
        let fam = if ip.is_ipv6() { 6 } else { 4 };
        let in_pool = self.0.pools.p.get(p).is_some_and(|d| d.pool(fam).iter().any(|x| x.ip == ip));
        in_pool || self.0.db.is_harvested(p, ip)
    }
    fn add(&mut self, p: &str, ip: IpAddr) -> bool {
        self.0.db.add_harvest_candidate(p, ip)
    }
}

/// 社群提示：好友驗證過的 IP
#[derive(Debug, Clone, PartialEq)]
pub struct HintIp {
    pub ip: IpAddr,
    /// 哪位好友給的
    pub from: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CrossHint {
    pub to: String,
    pub ips: Vec<HintIp>,
}

/// 提示的種類（命中率分開算：網站提示準、跨 CDN 提示不準的好友，只暫停跨 CDN 那一種）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintKind {
    /// 網站驗證過的台灣節點
    Site,
    /// 跨 CDN 結果
    Cross,
}

/// 社群共享（規格 03）提供的提示；回報命中率
pub trait Hints: Send + Sync {
    fn domain_hint(&self, name: &str, provider: &str, family: u8) -> Vec<HintIp>;
    fn hint_result(&self, from: &str, kind: HintKind, ok: bool);
    fn cross_hint(&self, name: &str) -> Option<CrossHint>;
}

/// 改寫統計（同 2.x 的 `cdn.stats`）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub rewrites: u32,
    pub trials: u32,
    /// 小機器減量：只問過一次、這次先不驗證的（3.4.2）
    pub lite_waited: u32,
    /// 小機器減量：超過每分鐘上限、這次先不驗證的（3.4.2）
    pub lite_capped: u32,
    pub v6dropped: u32,
    pub ecs_rewrites: u32,
    pub cross_rewrites: u32,
    /// 來源變了而清掉跨 CDN／ECS／最佳策略的次數（3.5.0 B3）
    pub src_invalidated: u32,
    /// 多來源：這一家沒有格子、照原始答案回的次數（3.5.0 B3）
    pub multi_held: u32,
    /// 台灣節點驗證通過／沒通過的次數（3.5.0 E2 用；在 `verifier.rs` 的 `done()` 累加，各只算一次）
    pub verify_ok: u32,
    pub verify_fail: u32,
    /// 台灣節點確認比原本慢、暫時用原本答案的次數（3.5.0 E7；F9 起是握手連續兩次比原本慢；不算在 `verify_fail`）
    pub slower_fallback: u32,
    /// 第一次握手比原本慢（還沒確認、照常換台灣節點）的次數（3.5.0 F9）
    pub slower_first: u32,
    /// 退回之後重驗不慢、回到台灣節點的次數（3.5.0 F9）
    pub slower_returned: u32,
    /// 驗證時原本的答案已經在台灣機房、不換的次數（3.5.1；不算在 `verify_fail`）
    pub orig_tw: u32,
    /// 業者專用 IP（GitHub Pages 這類，只有那幾個位址服務它）照原本的答案回的次數（3.5.1 K2）
    pub dedicated: u32,
    /// 內建服務（時間同步、連線偵測、憑證撤銷、地震速報）照原本的答案回、不改寫的次數（3.5.0 F11；
    /// 計數在 `Cdn` 的原子計數器，查詢路徑不拿狀態鎖，讀的時候才填進來）
    pub essential_kept: u32,
    /// 不再收新網域的期間（記憶體不能長大、或筆數超過磁碟預算的 [`ADMIT_BUDGET_FACTOR`] 倍），新網域照上游答案回、
    /// 不記進資料庫的次數（3.5.1 K4）
    pub new_held: u32,
    /// 停止長大時還是收了的新網域：隔一段時間又有人問（3.6.9；每小時有上限）
    pub held_admitted: u32,
    /// 積極台灣節點（3.5.2，`cdn.twFirst`）：IPv6 不是台灣節點、IPv4 是，先不回 IPv6 的次數
    /// （AAAA 回空答案、或 HTTPS 記錄拿掉 `ipv6hint`；32 位元，到上限就停）
    pub aaaa_suppressed: u32,
    /// 同上，但 IPv4 台灣節點很塞（或剛開機還沒量過）、照常回 IPv6 的次數
    pub aaaa_kept_busy: u32,
    /// IPv6 比較慢時先走 IPv4（3.7.0，`cdn.v6SlowSkip`）：先不回 IPv6 的次數（計數在 `Cdn` 的原子計數器，讀的時候才填進來）
    pub aaaa_slow: u32,
}

/// 網域資料（記憶體＋移出的）超過磁碟預算換算筆數的這麼多倍時，先不收新網域（3.5.1 K4）：淘汰是一輪一輪做的，
/// 每秒上百個新網域時淘汰追不上（D3 壓測：預算 24,919 筆，漲到 84,131 筆）。記憶體多用一些保護 Flash 是設計，
/// 但不能無限長；淘汰追上之後自己恢復
pub const ADMIT_BUDGET_FACTOR: usize = 2;

/// 載入時清掉到期超過這麼久的 ECS、跨 CDN 結果（3.5.1 L2）：早就不用了，留著只會讓它看起來像有學習資料
pub const STALE_LEARNING_MS: u64 = 7 * 24 * 3600 * 1000;

/// 背景工作
#[derive(Debug, Clone, PartialEq)]
pub enum Task {
    /// 驗證換到台灣節點後能不能用
    Verify {
        name: String,
        provider: String,
        family: u8,
        orig: Option<IpAddr>,
    },
    /// ECS 突破
    Ecs {
        name: String,
        ips4: Vec<IpAddr>,
        ips6: Vec<IpAddr>,
    },
    /// 跨 CDN 探索
    Cross { name: String, from: String, orig: IpAddr },
    /// 新看到的 IPv6：運氣好就是台灣節點
    TryV6 { provider: String, ip: IpAddr },
    /// 先測個延遲（下次查詢時就有數字可比）
    Latency(IpAddr),
    /// 網段清單標成台灣的，這台量起來真的在台灣嗎（3.8.0，`farlabel.rs`）
    FarLabel { provider: String, ip: IpAddr },
}

pub struct State {
    pub db: Db,
    pub pools: Pools,
    pub v6: V6Store,
    /// 自己收集的 CDN 節點（3.7.0，`nodes.rs`）
    pub nodes: crate::nodes::Nodes,
    /// IPv6 的（3.8.1）：另外一個檔，退回舊版不會混進 IPv4 的答案
    pub nodes6: crate::nodes::Nodes,
    /// 同一個網站的 IPv4、IPv6 互比（3.8.1，`v6comp.rs`）
    pub v6comp: crate::v6comp::V6Comp,
    /// 離峰重新驗證最近一次的結果（3.8.1，狀態頁用）
    pub recheck: Option<crate::jobs::recheck::Report>,
    /// 網頁回應檢查的名額與否決紀錄（3.8.0，`webcheck.rs`）
    pub web: crate::webcheck::WebCheck,
    /// 清單標成台灣、這台量到不在台灣的網段（3.8.0，`farlabel.rs`）
    pub far: crate::farlabel::FarLabels,
    /// 正在用的節點還連得上嗎（3.7.0，`watch.rs`）
    pub watch: crate::watch::Watch,
    /// 線路與服務觀測（3.8.0，`linewatch.rs`）
    pub lw: crate::linewatch::LineWatch,
    pub stats: Stats,
    pub cross_explored: u32,
    pub cross_ok: u32,
    /// ECS 子網路：外層指定的優先網段（規格 06 第 3.1 節）
    pub ecs_preferred: Vec<String>,
    /// 其他網段（偵測到的 WAN 網段在前，接著是設定的台灣網段）
    pub ecs_subnets: Vec<String>,
    /// 每個網段成功找到更近節點的次數
    pub ecs_wins: HashMap<String, u32>,
    /// 線路感知（3.5.0 E3～E5、E7）：只在記憶體、有上限
    pub line: crate::reach::Line,
    /// 台灣 IP 範圍（`tw-ip.json` 全部群組的聯集，主程式用 [`Cdn::set_tw_ip`] 給；3.5.2 積極台灣節點判斷
    /// 「原本就在台灣」、Akamai 這類 ECS 型拿到的是不是台灣業者網路裡的節點）。跟著狀態鎖：查詢路徑在既有的鎖裡查，不另外加鎖
    pub tw_ip: Arc<crate::cidr::CidrSet>,
    /// 目前公布給查詢用的分類快照（跟 `Cdn::classifier` 是同一份；用來判斷範圍有沒有換過）
    classifier: Arc<Classifier>,
}

/// 拿著狀態鎖的期間。放開的時候如果節點池的範圍 / 分類換過，順便更新查詢用的分類快照
/// （不管是誰、用什麼方式改的都會被發現，不需要每個改的地方記得通知）
pub struct StateGuard<'a> {
    g: MutexGuard<'a, State>,
    cdn: &'a Cdn,
    mutated: bool,
}

impl Deref for StateGuard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.g
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.mutated = true;
        &mut self.g
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if self.mutated && !self.g.classifier.same_as(&self.g.pools) {
            let c = Arc::new(self.g.pools.classifier(Some(&self.g.classifier)));
            self.g.classifier = c.clone();
            *self.cdn.classifier.write().unwrap_or_else(|e| e.into_inner()) = c;
            // 先換內容、再加版本號（讀的那邊順序相反）：不會有人把舊內容記成新版本
            self.cdn.cls_gen.fetch_add(1, Ordering::Release);
        }
        // 節點池換過（節點池工作、串接匯入）：順便重算這條線到得了哪些機房（3.5.0 E3；背景工作才會換節點池）
        if self.mutated && self.g.pools.reach_dirty {
            let g = &mut *self.g;
            g.pools.reach_dirty = false;
            g.line.recompute_reach(&g.pools, now_ms());
        }
    }
}

struct Bg {
    record: Option<Vec<Task>>,
    verify: HashSet<String>,
    ecs: HashSet<String>,
    cross: HashSet<String>,
    /// 進行中的節點延遲量測（3.4.1：設上限）
    latency: usize,
    /// 排隊已滿、這次沒有排的背景工作數（3.4.1；之後的查詢會再排）
    deferred: u64,
    /// 驗證節流（3.5.0 F12；`cdn.verifyPacing` 關掉時只有 `cdn.lite` 用它的每分鐘上限）。
    /// 跟排隊的名單同一把鎖：`schedule()` 本來就拿，不另外加鎖（取代 3.4.2 的 `lite_rate`）
    pace: crate::pace::Pace,
}

/// 每種背景工作（驗證、ECS、跨 CDN）最多排幾個在等（含進行中）：同時可以做的數量 × 這個倍數，至少 [`QUEUE_MIN`]。
/// 3.4.1：以前每個工作先開好再等名額，MT7621 這種慢 CPU 一波查詢就能堆上千個（記憶體跟著漲，也都很晚才做完）。
/// 排不進的不記任何狀態：網域還是「驗證中」，下一次查詢會再排
const QUEUE_PER_PERMIT: usize = 16;
const QUEUE_MIN: usize = 32;
/// 同時進行的節點延遲量測上限
const LATENCY_MAX: usize = 64;

/// 驗證每分鐘上限 `Rmax`（3.5.0 F12）：`cdn.lite` 是 30（填的數字更小時用填的）；其他照 `cdn.verifyPerMin`
/// （`auto` 在設定載入時已經依核心數與 AES 換算）。`cdn.verifyPacing` 關掉時只有 `cdn.lite` 的 30 有作用
pub(crate) fn pace_rmax(c: &CdnConfig) -> u32 {
    if c.lite && c.verify_pacing {
        crate::config::LITE_VERIFY_PER_MIN.min(c.verify_per_min)
    } else if c.lite {
        crate::config::LITE_VERIFY_PER_MIN
    } else {
        c.verify_per_min
    }
}

fn queue_cap(concurrency: usize) -> usize {
    (concurrency.max(1) * QUEUE_PER_PERMIT).max(QUEUE_MIN)
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Verify,
    Ecs,
    Cross,
    Latency,
}

/// 背景工作結束時把名額還回去；工作被取消（重新載入時舊的 runtime 結束）也一樣，
/// 不然留在名單裡的鍵會一直佔著排隊上限
struct BgSlot(Arc<Cdn>, Kind, String);

impl Drop for BgSlot {
    fn drop(&mut self) {
        let mut bg = self.0.bg.lock().unwrap();
        match self.1 {
            Kind::Verify => {
                bg.verify.remove(&self.2);
            }
            Kind::Ecs => {
                bg.ecs.remove(&self.2);
            }
            Kind::Cross => {
                bg.cross.remove(&self.2);
            }
            Kind::Latency => bg.latency = bg.latency.saturating_sub(1),
        }
    }
}

pub struct Cdn {
    pub cfg: Arc<CdnConfig>,
    pub paths: Paths,
    pub(crate) net: Arc<dyn Net>,
    /// 附帶的節點庫（3.8.0，唯讀；沒有檔案或 `cdn.ecs.learn` 關掉時是 `None`）
    pub(crate) nodelib: Option<crate::nodelib::NodeLib>,
    pub(crate) nodelib6: Option<crate::nodelib::NodeLib>,
    state: Mutex<State>,
    /// IP 分類的唯讀快照：`apply()` 先用它判斷回應是不是 CDN，不是的話完全不碰 `state` 的鎖
    classifier: RwLock<Arc<Classifier>>,
    /// 分類快照的版本號（換一次加一）與這個 `Cdn` 的編號：每個執行緒記住自己上次拿到的那一份，
    /// 版本沒變就不必碰共用的鎖與參照計數（多核心同時查詢時不會互相拖慢）
    cls_gen: AtomicU32,
    cls_id: u32,
    bg: Mutex<Bg>,
    pub(crate) verify_sem: Arc<Semaphore>,
    pub(crate) ecs_sem: Arc<Semaphore>,
    /// 驗證速率被壓低時，ECS 探測再排這一條、一次只過一個（3.6.8，[`Cdn::ecs_permit`]）
    ecs_slow: Arc<Semaphore>,
    pub(crate) cross_sem: Arc<Semaphore>,
    hints: RwLock<Option<Arc<dyn Hints>>>,
    on_low_pool: RwLock<Option<LowPoolFn>>,
    /// 這台目前的情況（串接中、記憶體壓力；3.5.0 E4／E5，`set_line_env()`）
    pub(crate) line_env: RwLock<Option<LineEnvFn>>,
    /// 移出記憶體的冷資料筆數（`Db::evicted_count` 的副本）：0 時查詢路徑完全不必檢查
    evicted_n: AtomicU32,
    /// 可不可以收新網域（記憶體控制的「長大」開關；3.5.1 K4）
    admit_new: std::sync::atomic::AtomicBool,
    /// 磁碟預算換算的筆數（每一輪預算整理時更新；0 = 沒有預算）
    pub(crate) budget_cap: AtomicU32,
    /// 驗證節流的「減量中」（3.5.0 F12）：查詢路徑只讀這一個（`apply()` 判斷要不要先不排只問過一次的網域）
    paced: std::sync::atomic::AtomicBool,
    /// 減量中時，查詢路徑每分鐘最多一次順便檢查要不要離開（Unix 分鐘；沒有主程式的 CPU 讀數時也會自己恢復）
    pace_tick: AtomicU32,
    /// 減量中只問過一次、所以先不排的查詢數（3.5.0 F12 的 `pace.waited`）
    pace_waited: AtomicU32,
    /// 內建服務不改寫的次數（3.5.0 F11 的 `essentialKept`；查詢路徑不拿狀態鎖）
    essential_kept: AtomicU32,
    /// 「IPv6 比較慢，先不回」的次數（3.7.0）
    aaaa_slow: AtomicU32,
    /// 背景工作開始與完成的累計（3.5.0 F12 的 `cdn.bg`：驗證、ECS、跨 CDN、延遲量測）
    bg_started: [AtomicU32; 4],
    bg_done: [AtomicU32; 4],
    /// 磁碟預算（3.5.0 C5）：因為預算淘汰的網域累計筆數、上次量到分片目錄實際佔多少（KB；`u32::MAX` = 還沒量）
    budget_pruned: AtomicU32,
    /// 有淘汰的磁碟預算整理輪數（發現清單的次數用；3.5.1：以前用筆數，一下子就到 9999 的上限）
    budget_rounds: AtomicU32,
    /// 定期忘掉的一次性網域累計筆數（3.5.1 H2）
    forgot_one_shot: AtomicU32,
    /// 儲存空間不夠時讓位忘掉的累計筆數（3.6.1，[`Cdn::yield_space`]）
    yielded_for_space: AtomicU32,
    /// 筆數上限（`cdn.maxEntries`）淘汰的累計筆數，依組（[`db::prune_group`]）分（3.5.1 H1；啟動以來，含載入時）
    cap_pruned: [AtomicU32; db::PRUNE_GROUPS],
    disk_kb: AtomicU32,
    /// 分片目錄裡檔案長度的合計（KB；3.5.0 F8 之前的 `dbDiskKB`）、整個 `cdn/` 目錄實際佔用（KB，只顯示）。`u32::MAX` = 還沒量
    file_kb: AtomicU32,
    cdn_dir_kb: AtomicU32,
    /// 積極台灣節點（3.5.2）：各家 IPv4 台灣節點量過了沒、很塞嗎（每一輪健檢結束時更新；查詢路徑只讀）
    pub(crate) tw_flags: crate::twfirst::Flags,
    /// 有沒有停著的節點（`Pools::down` 不是空的；3.7.1）：查詢路徑平常只讀這一個，不必為了它拿狀態鎖
    pub(crate) any_down: std::sync::atomic::AtomicBool,
    /// 有沒有路線正在縮短有效時間（3.8.0，`linewatch.rs`）：查詢路徑平常只多讀這一個
    pub(crate) any_alert: std::sync::atomic::AtomicBool,
    /// 這一輪的完整檢查還在做（同時只做一個）
    pub(crate) lw_busy: std::sync::atomic::AtomicBool,
    /// 網域資料庫已經交給下一輪（3.6.0 F2，[`Cdn::hand_over_db`]）：這一輪不再寫網域資料庫的快照。
    /// 只在狀態鎖裡設定與讀取（寫快照、寫分片的時候）；查詢路徑不看
    db_handed: std::sync::atomic::AtomicBool,
    /// 網域資料庫是接手上一輪的（重新載入，3.6.0 F2），不是從磁碟讀的
    adopted: bool,
}

/// 一輪磁碟預算淘汰的結果（[`Cdn::budget_round`]）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BudgetRound {
    /// 淘汰幾筆
    pub dropped: usize,
    /// 整理了幾個分片，其中幾個是為了淘汰主動重寫的
    pub shards: usize,
    pub forced: usize,
    /// 忘掉幾個一次性網域（3.5.1 H2；不管有沒有預算）
    pub forgot: usize,
    /// 有忘掉的那一輪看了幾片（日誌用；沒有忘掉是 0）
    pub forgot_shards: usize,
}

/// 冷資料移出 / 讀回的結果（記憶體控制，規格 09）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ColdReport {
    pub entries: usize,
    /// 估計的記憶體（bytes）
    pub bytes: usize,
    /// 讀回時直接忘掉的一次性網域（[`db::forgettable`]；3.5.1 G1）
    pub forgotten: usize,
}

static NEXT_CLS_ID: AtomicU32 = AtomicU32::new(0);

thread_local! {
    /// （`Cdn` 編號，版本號，分類快照）
    static CLS: RefCell<Option<(u32, u32, Arc<Classifier>)>> = const { RefCell::new(None) };
}

type LowPoolFn = Arc<dyn Fn(&str) + Send + Sync>;
type LineEnvFn = Arc<dyn Fn() -> crate::reach::LineEnv + Send + Sync>;

/// 拿狀態鎖之前先空轉試幾次（一次幾奈秒；單核心的機器上最多白等幾微秒）
const SPIN_TRIES: u32 = 200;

/// 寫網域資料庫的快照時，每拿一次鎖寫幾筆（一筆約 0.5 KB、幾微秒）
const DUMP_CHUNK: usize = 256;

/// 大批處理（冷資料移出、筆數上限與磁碟預算淘汰、一次性網域清理）每拿一次狀態鎖最多看幾筆（3.5.1）。
/// 一批是幾個完整的分片（一片超過這個數也是一批）。查詢路徑（快取命中的也算）要拿同一把鎖，
/// 以前整件事一次做完：D3（MT7621）上冷資料移出、淘汰時查詢等了好幾秒，看門狗切到業者 DNS。
/// x86 實測每筆 0.1～0.3 µs（最重的是移出、刪除），2,048 筆一批約 0.2～0.6 ms；MT7621 慢 15～20 倍，約 3～12 ms
pub const BATCH_ENTRIES: usize = 1024;

/// 大批處理每批之間停多久（同 `dump_rest`：只 yield 的話，等著的查詢還沒被叫醒，這邊又把鎖拿走了）
const BATCH_PAUSE: std::time::Duration = std::time::Duration::from_micros(100);

/// 網域資料庫的變動（`snapshots_sharded`）
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DomainChanges {
    /// 分片數
    pub shards: usize,
    /// 有變動的分片：（編號，變動程度）
    pub changed: Vec<(usize, db::Mark)>,
    /// 要寫的分片清單：（內容，清單寫好之後要刪掉的舊檔）。清單要等所有分片都寫好才寫
    pub manifest: Option<(Vec<u8>, Vec<String>)>,
}

/// 狀態檔（相對於狀態目錄）
pub const STATE_FILES: [&str; 8] = [
    pools::FILE,
    v6store::FILE,
    db::FILE,
    db::HARVEST_FILE,
    pools::ZONE_FILE,
    crate::nodes::FILE,
    crate::nodes::FILE6,
    crate::webcheck::FILE,
];

impl Cdn {
    /// 從狀態目錄載入（沒有或是空的就用種子資料）
    pub fn load(cfg: &Value, paths: Paths, net: Arc<dyn Net>) -> Arc<Cdn> {
        let dir = paths.state_dir.clone();
        Cdn::load_with(cfg, paths, net, &|rel| crate::statefile::read(&dir.join(rel)))
    }

    /// 同 `load`，但狀態檔由 `read`（相對路徑 → 內容）提供，例如快照寫入器的 `load()`
    /// （這樣它會記住目前的內容，沒變就不重寫）
    pub fn load_with(cfg: &Value, paths: Paths, net: Arc<dyn Net>, read: &dyn Fn(&str) -> Option<Vec<u8>>) -> Arc<Cdn> {
        Cdn::load_adopting(cfg, paths, net, read, None)
    }

    /// 同 [`Cdn::load_with`]；`adopt` 是上一輪交出的網域資料庫（重新載入，3.6.0 F2，[`Cdn::hand_over_db`]）：
    /// 直接用，不讀網域資料庫的分片、舊版單一檔案、候選 IP（`cdn/harvest.json`），移出記憶體的冷資料照樣留在磁碟。
    /// 節點池、永久 IPv6 節點這些照舊讀。筆數上限、多來源照這一輪的設定（[`Db::adopt_settings`]）；
    /// 分片數因此改變、又有冷資料在磁碟上時不能接手，丟掉改從磁碟讀（同以前）
    pub fn load_adopting(
        cfg: &Value,
        paths: Paths,
        net: Arc<dyn Net>,
        read: &dyn Fn(&str) -> Option<Vec<u8>>,
        adopt: Option<Db>,
    ) -> Arc<Cdn> {
        let c = Arc::new(CdnConfig::from_value(cfg));
        let seed_ok = paths.seed_dir.join("meta.json").exists();
        let seed = |name: &str| -> Option<Vec<u8>> {
            if seed_ok {
                crate::statefile::read(&paths.seed_dir.join(name))
            } else {
                None
            }
        };
        let mut used: Vec<&str> = Vec::new();

        // 永久 IPv6 節點
        let mut v6 = read(v6store::FILE)
            .and_then(|b| {
                V6Store::from_json(&b, c.v6_max)
                    .map_err(|e| warn!("{} 讀取失敗：{e}", v6store::FILE))
                    .ok()
            })
            .unwrap_or_else(|| V6Store::new(c.v6_max));
        if v6.is_empty() {
            if let Some(mut s) = seed("v6-nodes.json")
                .and_then(|b| V6Store::from_json(&b, c.v6_max).ok())
                .filter(|s| !s.is_empty())
            {
                s.forget_measured();
                v6 = s;
                v6.dirty = true;
                used.push("永久 IPv6 節點");
            }
        }

        // 節點池
        let parse_pools = |b: Vec<u8>| {
            serde_json::from_slice::<PoolsFile>(&b)
                .map_err(|e| warn!("{} 讀取失敗：{e}", pools::FILE))
                .ok()
        };
        let mut pf = read(pools::FILE).and_then(parse_pools);
        let mut pools_seeded = false;
        if pf.as_ref().map(|p| p.is_empty()).unwrap_or(true) {
            if let Some(s) = seed("cdn-pools.json")
                .and_then(|b| serde_json::from_slice::<PoolsFile>(&b).ok())
                .filter(|p| !p.is_empty())
            {
                let mut s = s;
                s.forget_measured();
                pf = Some(s);
                pools_seeded = true;
                used.push("台灣節點池");
            }
        }
        let reader = |rel: &str| paths.read_cdn_text(rel);
        let mut pools = Pools::load(c.clone(), &reader, pf, &mut v6);
        pools.dirty = pools_seeded;
        if let Some(b) = read(pools::ZONE_FILE) {
            if let Err(e) = pools.load_zone(&b) {
                warn!("{} 讀取失敗：{e}", pools::ZONE_FILE);
            }
        }

        // 自己收集的節點（3.7.0）
        let nodes_of = |file: &str| {
            read(file)
                .and_then(|b| crate::nodes::Nodes::from_json(&b).map_err(|e| warn!("{file} 讀取失敗：{e}")).ok())
                .unwrap_or_default()
        };
        let (nodes, nodes6) = (nodes_of(crate::nodes::FILE), nodes_of(crate::nodes::FILE6));

        let web = read(crate::webcheck::FILE)
            .map(|b| crate::webcheck::WebCheck::restore(&b, c.lite, now_ms() / 1000))
            .unwrap_or_default();

        // 重新載入：上一輪交出的網域資料庫（3.6.0 F2）
        let adopted = adopt.and_then(|mut db| {
            let (shards, evicted) = (db.shards, db.evicted_count());
            if db.adopt_settings(c.max_entries, c.multi_cdn) {
                return Some(db);
            }
            info!(
                "重新載入：cdn.maxEntries 改了、分片數要從 {shards} 片改成 {} 片，而且有 {evicted} 筆冷資料在磁碟上，CDN 網域資料庫改從磁碟重新讀",
                db::shards_for(c.max_entries.max(100))
            );
            None
        });
        let is_adopted = adopted.is_some();
        let db = match adopted {
            Some(db) => {
                info!(
                    "重新載入：沿用上一輪的 CDN 網域資料庫（記憶體裡 {} 筆、磁碟上的冷資料 {} 筆，不重新讀檔）",
                    db.domains.len(),
                    db.evicted_count()
                );
                db
            }
            None => {
                // 網域資料庫：分片（舊版的單一檔案也讀，之後搬進分片）
                let mut db = Db::new(c.max_entries);
                db.multi_cdn = c.multi_cdn;
                let shard_dir = paths.state_dir.join(db::SHARD_DIR);
                let list = || -> Vec<String> {
                    std::fs::read_dir(&shard_dir)
                        .map(|rd| rd.flatten().filter_map(|e| e.file_name().into_string().ok()).collect())
                        .unwrap_or_default()
                };
                let store = db.load_store(read, &list);
                db.plan_after_load(&store);
                if store.legacy {
                    info!("CDN 網域資料庫搬進分片（{} 片、壓縮）：寫完之後刪掉舊的 {}", db.shards, db::FILE);
                }
                if let Some(b) = read(db::HARVEST_FILE) {
                    if let Err(e) = db.load_harvest(&b) {
                        warn!("{} 讀取失敗：{e}", db::HARVEST_FILE);
                    }
                }
                info!("CDN 網域資料庫：{} 筆", db.domains.len());
                db
            }
        };
        if !used.is_empty() {
            info!("第一次啟動，帶入種子資料：{}", used.join("、"));
        }

        let lib_of = |file: &str| {
            (c.enabled && c.ecs.learn)
                .then(|| crate::nodelib::NodeLib::open(&paths.seed_dir.join(file)))
                .flatten()
        };
        let (nodelib, nodelib6) = (lib_of(crate::nodelib::FILE), lib_of(crate::nodelib::FILE6));

        let classifier = Arc::new(pools.classifier(None));
        let mut line = crate::reach::Line::default();
        line.recompute_reach(&pools, now_ms());
        pools.reach_dirty = false;
        let rmax = pace_rmax(&c);
        let me = Cdn {
            classifier: RwLock::new(classifier.clone()),
            cls_gen: AtomicU32::new(0),
            cls_id: NEXT_CLS_ID.fetch_add(1, Ordering::Relaxed),
            verify_sem: Arc::new(Semaphore::new(c.verify_concurrency.max(1))),
            paced: std::sync::atomic::AtomicBool::new(false),
            pace_tick: AtomicU32::new(0),
            pace_waited: AtomicU32::new(0),
            essential_kept: AtomicU32::new(0),
            aaaa_slow: AtomicU32::new(0),
            tw_flags: Default::default(),
            any_down: Default::default(),
            any_alert: Default::default(),
            lw_busy: Default::default(),
            bg_started: Default::default(),
            bg_done: Default::default(),
            ecs_sem: Arc::new(Semaphore::new(c.ecs.concurrency.max(1))),
            ecs_slow: Arc::new(Semaphore::new(1)),
            cross_sem: Arc::new(Semaphore::new(c.cross.concurrency.max(1))),
            state: Mutex::new(State {
                db,
                pools,
                v6,
                nodes,
                nodes6,
                recheck: None,
                v6comp: Default::default(),
                web,
                far: Default::default(),
                watch: crate::watch::Watch::new(c.watch && c.enabled, c.lite),
                lw: crate::linewatch::LineWatch::new(&c.linewatch, c.lite, c.trial_ttl),
                stats: Stats::default(),
                cross_explored: 0,
                cross_ok: 0,
                ecs_preferred: Vec::new(),
                ecs_subnets: c.ecs.tw_subnets.clone(),
                ecs_wins: HashMap::new(),
                line,
                tw_ip: Arc::new(crate::cidr::CidrSet::new().done()),
                classifier,
            }),
            cfg: c,
            paths,
            net,
            nodelib,
            nodelib6,
            bg: Mutex::new(Bg {
                record: None,
                verify: HashSet::new(),
                ecs: HashSet::new(),
                cross: HashSet::new(),
                latency: 0,
                deferred: 0,
                pace: crate::pace::Pace::new(rmax),
            }),
            hints: RwLock::new(None),
            on_low_pool: RwLock::new(None),
            line_env: RwLock::new(None),
            evicted_n: AtomicU32::new(0),
            admit_new: std::sync::atomic::AtomicBool::new(true),
            budget_cap: AtomicU32::new(0),
            budget_pruned: AtomicU32::new(0),
            budget_rounds: AtomicU32::new(0),
            forgot_one_shot: AtomicU32::new(0),
            yielded_for_space: AtomicU32::new(0),
            cap_pruned: Default::default(),
            disk_kb: AtomicU32::new(u32::MAX),
            file_kb: AtomicU32::new(u32::MAX),
            cdn_dir_kb: AtomicU32::new(u32::MAX),
            db_handed: std::sync::atomic::AtomicBool::new(false),
            adopted: is_adopted,
        };
        // 冷資料（移出記憶體、還在磁碟上的）筆數：接手的資料庫可能有
        me.sync_evicted();
        me.report_cap_pruned("載入時");
        me.reset_octet_verdicts();
        me.clean_stale_learning();
        // 啟動時先量一次實際的磁碟用量（3.5.0 D3 回報：重新啟動後到第一輪預算之前 dbDiskKB 是 null，
        // 預算換算的筆數也沒辦法用實測校正）。只有設了預算（小 Flash）才量：讀分片目錄裡每個檔的大小
        if me.cfg.db_disk_budget.is_some() {
            me.measure_disk();
        }
        Arc::new(me)
    }

    /// 載入時清掉舊資料裡不成立的學習資料（3.5.1 L1、L2；啟動時一次，記一行 info）。這些會讓 `has_learning()` 誤判
    /// （淘汰、讀回時當成有學習資料），也會讓複驗、explain 用錯的資料：
    ///
    /// - 已經不收錄的業者（3.8.0：停止營運的 Edgio、StackPath）：業者與它的學習資料都拿掉，網域與手動策略留著，
    ///   下次有人查再照新的答案認。
    /// - 基準 IP 家族不對（IPv6，見 M2）或不在這一格業者的官方範圍裡（有範圍檔時才比）。
    /// - 到期超過 [`STALE_LEARNING_MS`] 的 ECS、跨 CDN 結果。
    /// - `best` 指向已經不成立的策略：`ecs`／`cross` 但那個結果沒有或不是 ok；`alias` 但 v4、v6 都沒有驗證結果。
    ///
    /// 回傳（不收錄的業者，基準，ECS，跨 CDN，最佳策略）各清掉幾筆
    pub(crate) fn clean_stale_learning(&self) -> [usize; 5] {
        let mut st = self.state();
        let st = &mut *st;
        let now = now_ms();
        let mut n = [0usize; 5];
        let mut touched: Vec<Arc<str>> = Vec::new();
        // 一格（業者、基準）的清理：回傳有沒有改
        let pools = &st.pools;
        let clean_slot = |provider: Option<&str>, base: &mut Option<Box<db::Base>>, n: &mut [usize; 5]| -> bool {
            let Some(p) = provider else { return false };
            let Some(ip) = base.as_ref().and_then(|b| b.ip) else { return false };
            if ip.is_ipv6() || !pools.fits_orig(p, ip) {
                *base = None;
                n[1] += 1;
                return true;
            }
            false
        };
        for e in st.db.domains.values_mut() {
            let retired = |p: Option<&str>| p.is_some_and(|p| crate::providers::get(p).is_none());
            let mut changed = false;
            if let Some(s) = e.src.as_mut() {
                if s.alt.as_deref().is_some_and(|a| retired(a.provider.val().map(|x| &**x))) {
                    s.alt = None;
                    n[0] += 1;
                    changed = true;
                }
            }
            if retired(e.provider()) {
                e.provider = Default::default();
                e.via = Default::default();
                (e.v4, e.v6, e.base, e.ecs, e.cross4, e.best) = (None, None, None, None, None, None);
                n[0] += 1;
                changed = true;
            }
            let p = e.provider.val().cloned();
            changed |= clean_slot(p.as_deref(), &mut e.base, &mut n);
            if let Some(a) = e.src.as_mut().and_then(|s| s.alt.as_deref_mut()) {
                let p = a.provider.val().map(|x| x.to_string());
                changed |= clean_slot(p.as_deref(), &mut a.base, &mut n);
            }
            let stale = |until: Option<u64>| until.unwrap_or(0).saturating_add(STALE_LEARNING_MS) < now;
            if e.ecs.as_ref().is_some_and(|x| stale(x.until)) {
                e.ecs = None;
                n[2] += 1;
                changed = true;
            }
            if e.cross4.as_ref().is_some_and(|x| stale(x.until)) {
                e.cross4 = None;
                n[3] += 1;
                changed = true;
            }
            let holds = match e.best {
                Some(db::Strategy::Ecs) => e.ecs.as_ref().is_some_and(|x| x.is("ok")),
                Some(db::Strategy::Cross) => e.cross4.as_ref().is_some_and(|x| x.is("ok")),
                Some(db::Strategy::Alias) => e.v4.is_some() || e.v6.is_some(),
                None => true,
            };
            if !holds {
                e.best = None;
                n[4] += 1;
                changed = true;
            }
            if changed {
                touched.push(e.name.clone());
            }
        }
        for name in &touched {
            st.db.mark(name);
        }
        if !touched.is_empty() {
            info!(
                "CDN 網域資料整理（舊資料）：{} 個網域，清掉不再收錄的業者 {} 筆、不對的基準 {} 筆、過期很久的 ECS {} 筆、跨 CDN {} 筆、不成立的最佳策略 {} 筆",
                touched.len(),
                n[0],
                n[1],
                n[2],
                n[3],
                n[4]
            );
        }
        n
    }

    /// 筆數上限的淘汰（[`Db::prune`]）回報：累計進 `prunedForCap`，記一行 info（刪了幾筆、各是哪一組）。
    /// 載入時呼叫一次；執行中的淘汰（新網域把筆數推到上限、寫分片之前）由每 5 分鐘的整理（[`Cdn::budget_round`]）
    /// 合併成一行，不在查詢路徑上記日誌。回傳這次回報的各組筆數（沒有淘汰是 None）
    pub(crate) fn report_cap_pruned(&self, when: &str) -> Option<[u32; db::PRUNE_GROUPS]> {
        let (g, rounds, left, max) = {
            let mut st = self.state();
            let (g, rounds) = st.db.take_cap_pruned()?;
            (g, rounds, st.db.total_entries(), st.db.max_entries)
        };
        for (a, n) in self.cap_pruned.iter().zip(g) {
            a.store(a.load(Ordering::Relaxed).saturating_add(n), Ordering::Relaxed);
        }
        let total = g.iter().fold(0u32, |a, n| a.saturating_add(*n));
        info!(
            "CDN 網域筆數到了上限（cdn.maxEntries {max}）：{when}淘汰 {total} 筆{}，剩 {left} 筆。\
             依組：沒有學習資料、只問過 1 次 {}；沒有學習資料、問過 2 次以上 {}；有學習資料、沒有通過 {}；有通過的 {}",
            if rounds > 1 { format!("（{rounds} 次）") } else { String::new() },
            g[0],
            g[1],
            g[2],
            g[3]
        );
        Some(g)
    }

    /// `prunedForCap`（累計筆數）與 `prunedForCapGroups`（依組，[`db::prune_group`] 的 0～3）
    fn cap_pruned_json(&self, v: &mut Value) {
        let g: Vec<u32> = self.cap_pruned.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        v["prunedForCap"] = json!(g.iter().fold(0u32, |a, n| a.saturating_add(*n)));
        v["prunedForCapGroups"] = json!(g);
    }

    /// 舊版用隨機 IP 驗證 Fastly 必然憑證不符；最後一段跟原始不同的失敗紀錄作廢，重新驗證
    fn reset_octet_verdicts(&self) {
        let mut st = self.state();
        let st = &mut *st;
        let mut reset = Vec::new();
        for e in st.db.domains.values_mut() {
            let Some(p) = e.provider() else { continue };
            if !st.pools.octet_mode(p) {
                continue;
            }
            if e.v4.as_ref().map(|v| v.is("fail") && v.algo.unwrap_or(0) < 2).unwrap_or(false) {
                e.v4 = None;
                reset.push(e.name.clone());
            }
        }
        let n = reset.len();
        for name in reset {
            st.db.mark(&name);
        }
        if n > 0 {
            info!("重新驗證 {n} 個 Fastly 網域（舊版只試了少數網段）");
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// 重新載入時把網域資料庫整個交給下一輪（3.6.0 F2；下一輪用 [`Cdn::load_adopting`] 接手，不重新讀檔）。
    /// 呼叫端要在這一輪停止收查詢之後呼叫（之後還進來的查詢、還在跑的背景工作碰到的是空的資料庫，答案照原本的回）。
    /// 交出之後這一輪不再寫網域資料庫的快照（[`Cdn::write_shard`] 回錯誤）。已經交過、或資料庫是空的（記憶體裡與磁碟上都沒有）時 None
    pub fn hand_over_db(&self) -> Option<Db> {
        let db = {
            let mut st = self.state();
            if self.db_handed.load(Ordering::Relaxed) || st.db.total_entries() == 0 {
                return None;
            }
            self.db_handed.store(true, Ordering::Relaxed);
            std::mem::replace(&mut st.db, Db::new(self.cfg.max_entries))
        };
        self.evicted_n.store(0, Ordering::Relaxed);
        Some(db)
    }

    /// 網域資料庫是接手上一輪的（重新載入，3.6.0 F2），沒有從磁碟讀
    pub fn adopted_db(&self) -> bool {
        self.adopted
    }

    pub fn net(&self) -> &Arc<dyn Net> {
        &self.net
    }

    /// 取得狀態（不要拿著鎖做網路操作）
    pub fn state(&self) -> StateGuard<'_> {
        // 鎖通常只被拿幾微秒：先空轉試幾次再排隊睡覺。多核心同時查 CDN 網域時，
        // 每次都睡覺、叫醒（各幾十微秒）比等鎖本身還久
        let mut g = None;
        for _ in 0..SPIN_TRIES {
            if let Ok(x) = self.state.try_lock() {
                g = Some(x);
                break;
            }
            std::hint::spin_loop();
        }
        StateGuard {
            g: g.unwrap_or_else(|| self.state.lock().unwrap()),
            cdn: self,
            mutated: false,
        }
    }

    /// IP 分類的唯讀快照（不拿狀態鎖）
    pub fn classifier(&self) -> Arc<Classifier> {
        self.classifier.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 用目前的分類快照做事（查詢路徑用）：這個執行緒上次拿到的那一份還是最新的就直接用
    pub(crate) fn with_classifier<R>(&self, f: impl FnOnce(&Classifier) -> R) -> R {
        let gen = self.cls_gen.load(Ordering::Acquire);
        CLS.with(|slot| {
            let mut slot = slot.borrow_mut();
            match &*slot {
                Some((id, g, c)) if *id == self.cls_id && *g == gen => f(c),
                _ => {
                    let c = self.classifier();
                    let r = f(&c);
                    *slot = Some((self.cls_id, gen, c));
                    r
                }
            }
        })
    }

    /// 改狀態；節點不足的通知在放開鎖之後才送出
    pub fn with_state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let (r, low) = {
            let mut st = self.state();
            let r = f(&mut st);
            (r, std::mem::take(&mut st.pools.low_pool))
        };
        if !low.is_empty() {
            if let Some(cb) = self.on_low_pool.read().unwrap().clone() {
                for p in low {
                    cb(p);
                }
            }
        }
        r
    }

    /// 節點不足時呼叫（2.x 的 `onLowPool`：排程重建節點池）
    pub fn set_on_low_pool(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        *self.on_low_pool.write().unwrap() = Some(Arc::new(f));
    }

    /// 好友給的台灣節點（社群同步）：只當候選，跟分享檔的節點同一段程式（[`crate::intake`]）——
    /// 落在那家 CDN 官方範圍內、我的節點池還沒有的，放進節點池工作的候選名單（`cdn/harvest.json`），
    /// 每家、每個家族一次最多 [`FRIEND_MAX_NODES`] 個，候選名單滿了就不放（不擠掉自己收集的）。
    /// 不會直接寫進節點池：每日節點池工作在本機量測、確認是台灣節點後才會使用。回傳新增幾個
    pub fn add_friend_nodes<'a>(&self, nodes: impl IntoIterator<Item = (&'a str, IpAddr)>) -> usize {
        self.add_friend_nodes_upto(nodes, FRIEND_MAX_NODES)
    }

    /// 同 [`Cdn::add_friend_nodes`]，每家、每個家族一次最多 `cap` 個（呼叫端保證不超過 [`FRIEND_MAX_NODES`]）
    pub(crate) fn add_friend_nodes_upto<'a>(&self, nodes: impl IntoIterator<Item = (&'a str, IpAddr)>, cap: usize) -> usize {
        self.with_state(|st| crate::intake::admit_candidates(&mut LiveCandidates(st), nodes, cap).added)
    }

    pub fn set_hints(&self, h: Option<Arc<dyn Hints>>) {
        *self.hints.write().unwrap() = h;
    }

    pub(crate) fn hints(&self) -> Option<Arc<dyn Hints>> {
        self.hints.read().unwrap().clone()
    }

    // ------------------------------------------------------------ 快照

    /// `stream` = 網域資料庫不序列化，只回報哪些分片有變動（由呼叫端用 `write_shard` 邊寫邊產生）
    fn collect(&self, all: bool, stream: bool) -> (Vec<(String, Vec<u8>)>, DomainChanges) {
        let mut out = Vec::new();
        // 網域資料庫（可能有 20 萬筆、上百 MB）分批寫：每批只拿一下鎖，查詢不會被整個擋住
        let mut dump = None;
        let mut changes = DomainChanges::default();
        {
            let mut st = self.state();
            let st = &mut *st;
            if all || st.pools.dirty {
                st.pools.dirty = false;
                out.push((pools::FILE.to_string(), st.pools.to_json()));
            }
            if all || st.v6.dirty {
                st.v6.dirty = false;
                out.push((v6store::FILE.to_string(), st.v6.to_json()));
            }
            // 網域資料庫已經交給下一輪（3.6.0 F2）：這一輪留著的是空的，不能拿它蓋掉磁碟上的分片
            let handed = self.db_handed.load(Ordering::Relaxed);
            if handed {
                // 不寫網域資料庫（分片、清單、單一檔案），候選 IP 也不寫（見下面）
            } else if stream {
                changes.shards = st.db.shards;
                changes.changed = st.db.take_marks(all);
                if let Some(retire) = st.db.manifest_pending.take() {
                    changes.manifest = Some((st.db.manifest_json(), retire));
                }
            } else if all {
                // 關機：一次寫完（已經沒有查詢了，內容也要是同一個時間點的）
                st.db.take_marks(true);
                out.push((db::FILE.to_string(), st.db.domains_json()));
            } else if st.db.changed() {
                st.db.take_marks(true);
                dump = Some((out.len(), st.db.dump_begin()));
            }
            if !handed && (all || st.db.harvest_dirty) {
                st.db.harvest_dirty = false;
                out.push((db::HARVEST_FILE.to_string(), st.db.harvest_json()));
            }
            if all || st.pools.zone_dirty {
                st.pools.zone_dirty = false;
                out.push((pools::ZONE_FILE.to_string(), st.pools.zone_json()));
            }
            if all || st.nodes.dirty {
                st.nodes.dirty = false;
                out.push((crate::nodes::FILE.to_string(), st.nodes.to_json()));
            }
            if all || st.nodes6.dirty {
                st.nodes6.dirty = false;
                out.push((crate::nodes::FILE6.to_string(), st.nodes6.to_json()));
            }
            if all || st.web.dirty {
                st.web.dirty = false;
                out.push((crate::webcheck::FILE.to_string(), st.web.snapshot(now_ms() / 1000)));
            }
        }
        if let Some((at, (mut buf, tail, keys))) = dump {
            let mut w = |b: &[u8]| -> std::io::Result<()> {
                buf.extend_from_slice(b);
                Ok(())
            };
            let _ = self.dump_rest(keys, &mut w);
            buf.extend_from_slice(&tail);
            out.insert(at, (db::FILE.to_string(), buf)); // 順序跟一次寫完時一樣
        }
        (out, changes)
    }

    /// 分批把網域接到後面（`dump_begin` 之後）：每批只拿一下鎖
    fn dump_rest(&self, mut keys: db::DumpKeys, w: &mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<()> {
        Db::dump_sort(&mut keys); // 不拿鎖
        let mut first = true;
        let mut buf = Vec::new();
        for chunk in keys.chunks(DUMP_CHUNK) {
            buf.clear();
            self.state().db.dump_chunk(chunk, &mut buf, &mut first);
            w(&buf)?;
            // 鎖已經放開：停一下讓等著的查詢先拿到鎖。只 yield 不夠——等的人被叫醒要幾十微秒，
            // 這邊馬上又把鎖拿走，查詢會一路等到整份寫完（實測 20 萬筆還是被擋 400 ms）
            std::thread::sleep(std::time::Duration::from_micros(100));
        }
        Ok(())
    }

    /// 上次取出之後有變動的狀態檔：（相對於狀態目錄的路徑，內容）。
    /// 內容是 2.x 相容的 JSON（不縮排）。網域資料庫可能很大（20 萬筆約 110 MB、要半秒）：分批序列化，
    /// 每批只拿一下鎖，查詢不會被擋住；但還是要花那麼多 CPU 與記憶體，不要太常呼叫（幾分鐘一次就好）。
    /// 分批期間有變動的網域，內容以寫到它的那一刻為準，下次呼叫會再寫一次。
    /// 正式執行時用 `snapshots_stream`（網域資料庫不整份放在記憶體）
    pub fn snapshots(&self) -> Vec<(String, Vec<u8>)> {
        // 整份寫成單一檔案：移出記憶體的冷資料先讀回來，不然會少
        self.restore_cold();
        self.collect(false, false).0
    }

    /// 全部的狀態檔（關機時）
    pub fn snapshots_all(&self) -> Vec<(String, Vec<u8>)> {
        self.restore_cold();
        self.collect(true, false).0
    }

    /// 正式執行用：同 `snapshots`，但網域資料庫不序列化，只回報哪些分片有變動（`all` = 全部都算重要變動）。
    /// 分片要寫的時候用 `write_shard` 直接寫進檔案，整份 JSON 不會放在記憶體裡
    pub fn snapshots_sharded(&self, all: bool) -> (Vec<(String, Vec<u8>)>, DomainChanges) {
        self.collect(all, true)
    }

    /// 把第 `i` 個分片（共 `n` 片，相對路徑 `db::shard_file(n, i)`）邊序列化邊寫出：分批拿鎖。
    /// 依名稱排序（內容沒變時寫出來的位元組也一樣）
    ///
    /// 這片有移出記憶體的冷資料（記憶體控制）時：從磁碟上的舊檔把它們接回去（依名稱排在一起），
    /// 所以寫出來的內容跟全部都在記憶體裡時一樣，磁碟上不會少
    pub fn write_shard(&self, n: usize, i: usize, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        let (mut keys, cold_hashes) = {
            let mut st = self.state();
            if self.db_handed.load(Ordering::Relaxed) {
                // 網域資料庫已經交給下一輪（3.6.0 F2）：不寫（寫出去的會是空的分片）。交出之前還沒寫的分片
                // 已經在交出的資料庫裡重新標成要寫（`Db::remark_unwritten`），由下一輪寫
                return Err(std::io::Error::other("CDN 網域資料庫已經交給下一輪"));
            }
            (st.db.shard_keys(n, i), st.db.evicted_hashes(n, i))
        };
        // 冷資料：舊檔裡雜湊對得上、記憶體裡沒有的
        let mut cold: HashMap<Arc<str>, db::Domain> = HashMap::new();
        if !cold_hashes.is_empty() {
            match self.read_shard(n, i) {
                Some(b) => {
                    let mut found = Vec::new();
                    let r = db::scan_shard(&b, &mut |d| {
                        if cold_hashes.binary_search(&db::name_hash(&d.name)).is_ok() {
                            found.push(d);
                        }
                    });
                    if let Err(e) = r {
                        warn!("CDN 網域分片 {} 讀不回來（{e}），移出記憶體的冷資料遺失", db::shard_file(n, i));
                    }
                    let st = self.state();
                    for d in found {
                        if st.db.get(&d.name).is_none() {
                            cold.insert(d.name.clone(), d);
                        }
                    }
                }
                None => {
                    warn!("CDN 網域分片 {} 不見了，移出記憶體的冷資料遺失", db::shard_file(n, i));
                    self.state().db.unevict_shard(i);
                    self.sync_evicted();
                }
            }
            keys.extend(cold.keys().cloned());
        }
        keys.sort_unstable();
        keys.dedup();
        let (head, tail) = Db::shard_frame(n, i);
        w.write_all(&head)?;
        let mut first = true;
        let mut buf = Vec::new();
        for (k, chunk) in keys.chunks(DUMP_CHUNK).enumerate() {
            if k > 0 {
                // 讓等著的查詢先拿到鎖（見 dump_rest）
                std::thread::sleep(std::time::Duration::from_micros(100));
            }
            buf.clear();
            if cold.is_empty() {
                self.state().db.dump_names(chunk, &mut buf, &mut first);
            } else {
                let st = self.state();
                for name in chunk {
                    match cold.get(name) {
                        Some(d) => {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            let _ = serde_json::to_writer(&mut buf, d);
                        }
                        None => st.db.dump_names(std::slice::from_ref(name), &mut buf, &mut first),
                    }
                }
            }
            w.write_all(&buf)?;
        }
        w.write_all(tail)
    }

    // ------------------------------------------------------------ 冷資料（記憶體控制，規格 09）

    /// 磁碟上的分片（一般 JSON 或 .zst）
    fn read_shard(&self, n: usize, i: usize) -> Option<Vec<u8>> {
        crate::statefile::read(&self.paths.state_dir.join(db::shard_file(n, i)))
    }

    fn sync_evicted(&self) {
        let n = self.state().db.evicted_count();
        self.evicted_n.store(n.min(u32::MAX as usize) as u32, Ordering::Relaxed);
    }

    /// 移出記憶體的冷資料筆數
    pub fn evicted_count(&self) -> usize {
        self.evicted_n.load(Ordering::Relaxed) as usize
    }

    /// 記憶體吃緊：把最後出現時間早於 `cold_ms` 毫秒以前的網域移出記憶體（磁碟上的分片保留）。
    /// `persisted(分片相對路徑)` = 這片已經寫進磁碟、沒有待寫內容；呼叫端要先讓快照寫入器把變動寫出去
    pub fn evict_cold(&self, cold_ms: u64, persisted: &dyn Fn(&str) -> bool) -> ColdReport {
        let r = {
            let mut st = self.state();
            let n = st.db.shards;
            let cutoff = now_ms().saturating_sub(cold_ms);
            st.db.evict_cold(cutoff, &|i| persisted(&db::shard_file(n, i)))
        };
        self.sync_evicted();
        ColdReport {
            entries: r.entries,
            bytes: r.bytes,
            forgotten: 0,
        }
    }

    /// 記憶體吃緊（3.5.1 G1）：從最冷的開始移出，估計釋出到 `target` bytes 就停（[`db::Db::evict_coldest`]；
    /// `usize::MAX` = 能移的全部）。最後出現在 `protect_ms` 以內的、正在排隊或正在做驗證、ECS、跨 CDN 的網域不移出
    pub fn evict_coldest(&self, target: usize, protect_ms: u64, persisted: &dyn Fn(&str) -> bool) -> ColdReport {
        let busy: HashSet<String> = {
            let bg = self.bg.lock().unwrap();
            bg.verify
                .iter()
                .map(|k| k.rsplit_once('|').map_or(k.as_str(), |(n, _)| n).to_string())
                .chain(bg.ecs.iter().cloned())
                .chain(bg.cross.iter().cloned())
                .collect()
        };
        let busy = |name: &str| busy.contains(name);
        // 3.5.1：分批做（[`db::ColdSweep`]），每批放開一次鎖；規則、目標量跟一次做完一樣
        let sw = {
            let st = self.state();
            let n = st.db.shards;
            st.db
                .cold_sweep(target, protect_ms, now_ms(), &|i| persisted(&db::shard_file(n, i)))
        };
        let Some(mut sw) = sw else {
            return ColdReport::default();
        };
        self.in_batches(|st, r| {
            st.db.cold_scan(&mut sw, r, &busy);
            true
        });
        if sw.plan() {
            self.in_batches(|st, r| {
                st.db.cold_take(&mut sw, r, &busy);
                true
            });
        }
        self.sync_evicted();
        ColdReport {
            entries: sw.out.entries,
            bytes: sw.out.bytes,
            forgotten: 0,
        }
    }

    /// 把所有分片依筆數切成好幾批（每批大約 [`BATCH_ENTRIES`] 筆、至少一片），每批拿一次狀態鎖呼叫
    /// `f(狀態, 這一批的分片)`，批與批之間放開鎖、停一下讓查詢先拿到鎖。`f` 回 false 就不做後面的（3.5.1）。
    /// 會停頓（`sleep`）：只在背景的 blocking 執行緒上用，不在 tokio 的工作執行緒上（那裡用 [`Cdn::in_batches_yield`]）
    pub(crate) fn in_batches(&self, mut f: impl FnMut(&mut State, std::ops::Range<usize>) -> bool) {
        self.batches(true, |g, r| f(&mut *g, r))
    }

    /// 同 [`Cdn::in_batches`]，但批與批之間只讓出執行緒、不停頓：給 tokio 的工作執行緒上的唯讀加總用（狀態頁）
    pub(crate) fn in_batches_yield(&self, mut f: impl FnMut(&State, std::ops::Range<usize>) -> bool) {
        self.batches(false, |g, r| f(g, r))
    }

    /// 唯讀地分批走過全部網域（3.5.1；統計、分享、定時複驗用）：每批約 [`BATCH_ENTRIES`] 筆拿一次狀態鎖，
    /// 批與批之間放開鎖、停 100 µs。順序跟 `st.db.domains.values()` 一次走完一樣（分片依序、片內依雜湊表的順序），
    /// 所以結果跟一次拿著鎖做完相同；放開鎖的期間別人改的，走到那一片時看到的是改過的。
    /// 會停頓：放在 blocking 執行緒上，或只給不常做的事用
    pub fn scan_domains(&self, mut f: impl FnMut(&State, &db::Domain)) {
        self.batches(true, |st, r| {
            for i in r {
                for d in st.db.domains.shard(i).values() {
                    f(st, d);
                }
            }
            true
        })
    }

    fn batches(&self, pause: bool, mut f: impl FnMut(&mut StateGuard<'_>, std::ops::Range<usize>) -> bool) {
        let mut i = 0;
        loop {
            let (more, done) = {
                let mut st = self.state();
                let n = st.db.shards;
                if i >= n {
                    return;
                }
                let start = i;
                let mut seen = 0;
                while i < n {
                    let len = st.db.domains.shard(i).len();
                    if i > start && seen + len > BATCH_ENTRIES {
                        break;
                    }
                    seen += len;
                    i += 1;
                }
                (f(&mut st, start..i), i >= n)
            };
            if !more || done {
                return;
            }
            if pause {
                std::thread::sleep(BATCH_PAUSE);
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// 依價值淘汰到剩 `keep` 筆（同 [`db::Db::shrink_to`] 的規則），分批做（[`db::CapSweep`]）。回傳各組刪了幾筆
    pub(crate) fn drop_cheapest_batched(&self, keep: usize) -> [u32; db::PRUNE_GROUPS] {
        let Some(mut sw) = self.state().db.cap_sweep(keep, now_ms()) else {
            return [0; db::PRUNE_GROUPS];
        };
        self.in_batches(|st, r| {
            st.db.cap_scan(&mut sw, r);
            true
        });
        let go = {
            let st = self.state();
            sw.plan(st.db.domains.len())
        };
        if !go {
            return sw.out;
        }
        self.in_batches(|st, r| {
            st.db.cap_take(&mut sw, r);
            true
        });
        // 最後那一格挑最舊的：不拿鎖
        sw.pick_edge();
        while self.state().db.cap_take_edge(&mut sw, BATCH_ENTRIES) {
            std::thread::sleep(BATCH_PAUSE);
        }
        sw.out
    }

    /// 筆數超過 `cdn.maxEntries`：分批淘汰到上限的 90%（背景的整理每一輪呼叫；查詢路徑只在超過硬上限時才當場做，
    /// [`db::Db::hard_cap`]）。淘汰的筆數由 [`Cdn::report_cap_pruned`] 合併成一行
    pub(crate) fn prune_cap(&self) {
        let keep = {
            let st = self.state();
            if !st.db.over_cap() {
                return;
            }
            st.db.prune_keep()
        };
        let g = self.drop_cheapest_batched(keep);
        self.state().db.note_cap_pruned(g);
    }

    /// 一次性網域清理（[`db::Db::forget_one_shot`]）分批做：（忘掉幾筆，這一輪看了幾片）
    fn forget_one_shot_batched(&self, now: u64, rotate: bool) -> (usize, usize) {
        let Some(pick) = self.state().db.forget_pick(rotate) else {
            return (0, 0);
        };
        let looked = pick.iter().filter(|p| **p).count();
        let mut left = db::FORGET_ONE_SHOT_MAX;
        let mut forgot = 0;
        self.in_batches(|st, r| {
            if !r.clone().any(|i| pick[i]) {
                return true;
            }
            forgot += st.db.forget_in(&pick, r, now, &mut left);
            left > 0
        });
        (forgot, looked)
    }

    /// 記憶體控制的「長大」開關（3.5.1 K4）：不能長大時新網域照上游的答案回、不記進資料庫（已經記著的照常）
    pub fn set_admit_new(&self, on: bool) {
        self.admit_new.store(on, Ordering::Relaxed);
    }

    /// 這個網域收不收（3.5.1 K4）：已經在資料庫（含移出記憶體的）一定收；新網域要記憶體能長大、
    /// （不能長大時只收一直有人問的，[`db::Db::admit_held`]），而且總筆數沒超過磁碟預算的 [`ADMIT_BUDGET_FACTOR`] 倍。不收的時候回傳原因（標籤用）。
    /// 3.5.1 H1：筆數到了 `cdn.maxEntries` 的 90% 以上，新網域問第二次才記（[`db::Db::admit_new`]；
    /// 沒有磁碟預算的大機器上 K4 不會擋，靠這個）
    pub(crate) fn admits(&self, st: &mut State, name: &str) -> Result<(), &'static str> {
        if st.db.get(name).is_some() || st.db.is_evicted(name) {
            return Ok(());
        }
        let cap = self.budget_cap.load(Ordering::Relaxed) as usize;
        if cap != 0 && st.db.total_entries() >= cap.saturating_mul(ADMIT_BUDGET_FACTOR) {
            return Err("新網域先不記:記憶體或磁碟預算");
        }
        // 3.6.9：停止長大時是減量、不是關掉：一直有人問的網域照收，每小時有上限
        if !self.admit_new.load(Ordering::Relaxed) {
            if !st.db.admit_held(name, now_ms()) {
                return Err("新網域先不記:記憶體或磁碟預算");
            }
            st.stats.held_admitted = st.stats.held_admitted.saturating_add(1);
            return Ok(());
        }
        if !st.db.admit_new(name) {
            return Err("新網域先不記:筆數接近上限，問第二次才記");
        }
        Ok(())
    }

    /// 移出記憶體的冷資料分佈在幾個分片（記憶體恢復時估計一次讀回一片要多少用）
    pub fn evicted_shard_count(&self) -> usize {
        if self.evicted_n.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        self.state().db.evicted_shards().len()
    }

    /// 查詢用到移出記憶體的網域：從磁碟的分片把那一筆讀回來（只解析、不保留整片）。回傳有沒有讀回來
    pub fn ensure_loaded(&self, name: &str) -> bool {
        if self.evicted_n.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let (n, i) = {
            let st = self.state();
            if st.db.get(name).is_some() || !st.db.is_evicted(name) {
                return false;
            }
            (st.db.shards, db::shard_of(name, st.db.shards))
        };
        let mut found = None;
        if let Some(b) = self.read_shard(n, i) {
            let _ = db::scan_shard(&b, &mut |d| {
                if found.is_none() && &*d.name == name {
                    found = Some(d);
                }
            });
        }
        let loaded = {
            let mut st = self.state();
            match found {
                Some(d) => st.db.insert_reloaded(d),
                None => {
                    st.db.unevict(name);
                    false
                }
            }
        };
        self.sync_evicted();
        loaded
    }

    /// 記憶體恢復：把移出的冷資料全部讀回記憶體（一次一片）。回傳讀回幾筆、多少記憶體
    pub fn restore_cold(&self) -> ColdReport {
        self.restore_cold_upto(usize::MAX)
    }

    /// 記憶體恢復（3.5.1 G1）：一次一片讀回移出的冷資料，讀回的估計用量到 `max_bytes` 就停（至少讀一片），
    /// 剩下的下一輪再讀。只問過一次、沒有任何結果的網域不讀回（[`db::forgettable`]）
    pub fn restore_cold_upto(&self, max_bytes: usize) -> ColdReport {
        let mut out = ColdReport::default();
        if self.evicted_n.load(Ordering::Relaxed) == 0 {
            return out;
        }
        let (n, shards) = {
            let st = self.state();
            (st.db.shards, st.db.evicted_shards())
        };
        for i in shards {
            let r = self.restore_shard_cold(n, i);
            out.entries += r.entries;
            out.bytes += r.bytes;
            out.forgotten += r.forgotten;
            if out.bytes >= max_bytes {
                break;
            }
        }
        self.sync_evicted();
        out
    }

    /// 把第 `i` 個分片移出記憶體的冷資料讀回來（讀不到的就從移出名單拿掉）
    pub(crate) fn restore_shard_cold(&self, n: usize, i: usize) -> ColdReport {
        let mut out = ColdReport::default();
        let hashes = self.state().db.evicted_hashes(n, i);
        if hashes.is_empty() {
            return out;
        }
        let mut found = Vec::new();
        if let Some(b) = self.read_shard(n, i) {
            let _ = db::scan_shard(&b, &mut |d| {
                if hashes.binary_search(&db::name_hash(&d.name)).is_ok() {
                    found.push(d);
                }
            });
        }
        let mut st = self.state();
        for d in found {
            if db::forgettable(&d) {
                // 一次性網域：不讀回、從移出名單拿掉；這片下次寫出時就不再帶它（之後再出現就當新網域）
                out.forgotten += 1;
                continue;
            }
            let bytes = d.approx_bytes();
            if st.db.insert_reloaded(d) {
                out.entries += 1;
                out.bytes += bytes;
            }
        }
        st.db.unevict_shard(i);
        if out.forgotten > 0 {
            // 只是計數等級：不單獨觸發寫入，等這片因為別的原因要寫、或到了最久未存的上限
            st.db.mark_counters(i);
        }
        out
    }

    // ------------------------------------------------------------ 磁碟預算（3.5.0 C5，規格 05 第 5.7 節）

    /// 分片目錄在磁碟上實際佔多少：（實際佔用的區塊，檔案長度的合計），bytes；目錄不存在是 0。
    /// 3.5.0 F8：以前只算長度，`du` 算的是佔用的區塊（D3：257 個小檔、4 KB 區塊，少算約兩成）
    fn shard_dir_bytes(&self) -> (u64, u64) {
        dir_usage(&self.paths.state_dir.join(db::SHARD_DIR), 0)
    }

    /// 量一次磁碟用量（3.5.0 F8）：網域分片（預算用實際佔用）、檔案長度合計、整個 `cdn/` 目錄（只顯示）。回分片的實際佔用
    fn measure_disk(&self) -> u64 {
        let kb = |b: u64| b.div_ceil(1024).min(u32::MAX as u64 - 1) as u32;
        let (alloc, len) = self.shard_dir_bytes();
        self.disk_kb.store(kb(alloc), Ordering::Relaxed);
        self.file_kb.store(kb(len), Ordering::Relaxed);
        let (all, _) = dir_usage(&self.paths.state_dir.join("cdn"), CDN_DIR_DEPTH);
        self.cdn_dir_kb.store(kb(all), Ordering::Relaxed);
        alloc
    }

    /// 磁碟預算換算的筆數上限（沒有預算時 None）。
    ///
    /// 先用估計模型（每筆 125 bytes、每片 1.1 KB）；量到實際的磁碟用量之後依實測校正（[`calibrated_limit`]），
    /// **只往上調**、最多到模型的 1.5 倍。3.5.0 D3 實測：模型比實際多估約 40%，照模型會多淘汰約三成其實放得下的網域。
    /// 磁碟上的檔案落後記憶體時會估得偏高，但檔案寫出後實際超過預算就會照「磁碟上也超過」開始淘汰，下一次量到就降回來
    pub fn budget_limit(&self) -> Option<usize> {
        let budget = self.cfg.db_disk_budget?;
        let (shards, total) = {
            let st = self.state();
            (st.db.shards, st.db.total_entries())
        };
        let model = db::budget_entries(Some(budget), shards)?;
        let disk_kb = self.disk_kb.load(Ordering::Relaxed);
        let disk = if disk_kb == u32::MAX { 0 } else { u64::from(disk_kb) * 1024 };
        Some(calibrated_limit(model, shards, total, disk, budget).min(self.cfg.max_entries.max(100)))
    }

    /// 磁碟預算的一輪（背景：每次定時登記快照之前呼叫一次，關機時不呼叫；不在查詢路徑上）。
    ///
    /// 小 Flash 上網域資料超過預算時，淘汰最不值得留的（[`Db::budget_rank`]）。為了不在一次重寫所有分片：
    /// 平常只順便整理「本來就要寫」的分片；超過預算 110%、磁碟上實際也超過時，才一輪主動重寫幾片（[`Db::budget_plan`]）。
    /// 沒有設定預算（大磁碟、`cdn.dbDiskBudgetKB: 0`）時只量一下實際大小給狀態頁，什麼都不刪
    pub fn budget_round(&self) -> BudgetRound {
        let mut out = BudgetRound::default();
        // 筆數超過 `cdn.maxEntries`：分批淘汰（3.5.1：以前在查詢路徑上一次做完）
        self.prune_cap();
        // 上一輪以來筆數上限的淘汰（這裡的、超過硬上限時查詢路徑上的）合併成一行
        self.report_cap_pruned("執行中（上次整理以來）");
        let disk = self.measure_disk();
        // 3.5.1 H2：一次性網域（只問過一次、沒有學習資料、3 天沒出現）不管有沒有預算都定期忘掉。
        // 有預算的小 Flash 只看本來就要寫的分片；沒有預算時另外輪流看幾片（分批、每輪有上限）
        let (forgot, looked) = self.forget_one_shot_batched(now_ms(), self.cfg.db_disk_budget.is_none());
        if forgot > 0 {
            out.forgot = forgot;
            out.forgot_shards = looked;
            let total = self
                .forgot_one_shot
                .load(Ordering::Relaxed)
                .saturating_add(forgot.min(u32::MAX as usize) as u32);
            self.forgot_one_shot.store(total, Ordering::Relaxed);
            info!("CDN：忘掉 {forgot} 筆 3 天沒出現的一次性網域（這一輪看了 {looked} 片）");
        }
        let (Some(limit), Some(budget)) = (self.budget_limit(), self.cfg.db_disk_budget) else {
            self.budget_cap.store(0, Ordering::Relaxed);
            return out;
        };
        self.budget_cap.store(limit.min(u32::MAX as usize) as u32, Ordering::Relaxed);
        let (plan, n) = {
            let mut st = self.state();
            (st.db.budget_plan(limit, disk > budget), st.db.shards)
        };
        if plan.sweep_started {
            warn!(
                "CDN 網域資料超過磁碟預算（{} 筆、磁碟上 {} KB；預算 {} KB ≈ {} 筆）：開始淘汰最久沒用的網域，\
                 每 5 分鐘最多重寫 {} 個分片，不會一次重寫全部{}。不想淘汰可以把 cdn.dbDiskBudgetKB 設成 0",
                plan.total,
                disk.div_ceil(1024),
                budget / 1024,
                plan.limit,
                (n / 16).max(1),
                if plan.total > plan.limit.saturating_mul(2) {
                    "（要淘汰的超過一半：升級後第一次套用預算時會這樣）"
                } else {
                    ""
                }
            );
        }
        if plan.shards.is_empty() {
            return out;
        }
        // 移出記憶體的冷資料先讀回來才比得出誰比較舊（一次一片；讀檔不拿鎖）
        if self.evicted_n.load(Ordering::Relaxed) > 0 {
            for (i, _) in &plan.shards {
                self.restore_shard_cold(n, *i);
            }
            self.sync_evicted();
        }
        // 分批淘汰：一次給幾片（每片各自決定，結果跟一次給全部一樣），批與批之間放開鎖
        let now = now_ms();
        let mut dropped = 0;
        let mut k = 0;
        while k < plan.shards.len() {
            if k > 0 {
                std::thread::sleep(BATCH_PAUSE);
            }
            let mut st = self.state();
            let start = k;
            let mut seen = 0;
            while k < plan.shards.len() {
                let len = st.db.domains.shard(plan.shards[k].0.min(n - 1)).len();
                if k > start && seen + len > BATCH_ENTRIES {
                    break;
                }
                seen += len;
                k += 1;
            }
            dropped += st.db.budget_prune(&plan.shards[start..k], now);
        }
        let (left, sweeping) = {
            let st = self.state();
            (st.db.total_entries(), st.db.budget_sweeping())
        };
        out.dropped = dropped;
        out.shards = plan.shards.len();
        out.forced = plan.forced;
        if dropped > 0 {
            let total = self
                .budget_pruned
                .load(Ordering::Relaxed)
                .saturating_add(dropped.min(u32::MAX as usize) as u32);
            self.budget_pruned.store(total, Ordering::Relaxed);
            self.budget_rounds.fetch_add(1, Ordering::Relaxed);
            if plan.forced > 0 || sweeping {
                info!(
                    "CDN 網域資料磁碟預算：淘汰 {dropped} 筆（整理 {} 個分片，其中 {} 個是為了淘汰重寫的），剩 {left} 筆（預算約 {} 筆）",
                    plan.shards.len(),
                    plan.forced,
                    plan.limit
                );
            } else {
                debug!(
                    "CDN 網域資料磁碟預算：順便淘汰 {dropped} 筆（{} 個本來就要寫的分片），剩 {left} 筆",
                    plan.shards.len()
                );
            }
        }
        out
    }

    /// 儲存空間不夠時讓位（3.6.1，規格 05 第 5.6 節）：狀態目錄的可用空間掉到「保留量＋遲滯」以下、還差 `short` bytes 時，
    /// 先忘掉「洪水垃圾」（[`db::space_junk`]：只問過 1 次、沒有任何成功結果的網域，不管多新），而不是讓空間管理刪掉
    /// 過濾清單的本機副本。背景：每次定時登記快照之前、[`Cdn::budget_round`] 之後呼叫一次，不在查詢路徑上。
    ///
    /// 有上限：一輪最多看「分片數 ÷ 8」片本來就要寫的、加上「分片數 ÷ 16」片為了讓位重寫的，最多 [`db::FORGET_ONE_SHOT_MAX`] 筆；
    /// 要忘幾筆照實際量到的每筆大小換算 `short`。分批拿鎖。驗證成功過的、問過 2 次以上的、手動策略的不動。
    /// 回傳（忘掉幾筆，改了幾片）
    pub fn yield_space(&self, short: u64) -> (usize, usize) {
        self.yield_space_within(short, None)
    }

    /// 同 [`Cdn::yield_space`]，最多做到 `deadline`（3.6.1：停止、重新載入時最多 1 秒，不讓關機變慢）。
    /// 到了就停在那一批（拿鎖的單位）：已經忘掉的照算，剩下的不做
    pub fn yield_space_within(&self, short: u64, deadline: Option<std::time::Instant>) -> (usize, usize) {
        self.yield_space_writing(short, deadline, &[])
    }

    /// 每一片在記憶體裡有幾筆（移出到磁碟的不算）；長度是 [`Cdn::shard_count`]。
    /// 記憶體控制移出冷資料時先寫最大的幾片用（3.6.7）
    pub fn shard_lens(&self) -> Vec<usize> {
        let st = self.state();
        (0..st.db.shards).map(|i| st.db.domains.shard(i).len()).collect()
    }

    /// 網域資料庫現在有幾片（[`Cdn::yield_space_writing`] 的 `writing` 照這個長度、[`db::shard_file`] 的名稱）
    pub fn shard_count(&self) -> usize {
        self.state().db.shards
    }

    /// 同 [`Cdn::yield_space_within`]，`writing[i]` = 第 i 片已經登記、這一輪會寫（3.6.3：寫快照的路登記之後再讓位一次時，
    /// 先挑這些，不多寫檔）
    pub fn yield_space_writing(&self, short: u64, deadline: Option<std::time::Instant>, writing: &[bool]) -> (usize, usize) {
        if short == 0 {
            return (0, 0);
        }
        let late = || deadline.is_some_and(|d| std::time::Instant::now() >= d);
        let (n, total) = {
            let st = self.state();
            (st.db.shards, st.db.total_entries())
        };
        // 每筆實際佔多少：量到的分片用量扣掉每片固定的部分；還沒量過照模型
        let disk_kb = self.disk_kb.load(Ordering::Relaxed);
        let per = match (disk_kb, total) {
            (u32::MAX, _) | (_, 0) => db::BUDGET_BYTES_PER_ENTRY,
            (kb, t) => (u64::from(kb) * 1024)
                .saturating_sub(n as u64 * db::BUDGET_SHARD_OVERHEAD)
                .checked_div(t as u64)
                .unwrap_or(0)
                .clamp(64, 1024),
        };
        let mut left = short.div_ceil(per).clamp(1, db::FORGET_ONE_SHOT_MAX as u64) as usize;
        let mut junk = vec![0usize; n];
        self.in_batches(|st, r| {
            for i in r {
                if let Some(j) = junk.get_mut(i) {
                    *j = st.db.space_junk_in(i);
                }
            }
            !late()
        });
        let pick = self.state().db.space_yield_pick_with(&junk, writing);
        if pick.is_empty() || late() {
            return (0, 0);
        }
        let mut forgot = 0;
        let mut touched = 0;
        self.in_batches(|st, r| {
            if !pick.iter().any(|i| r.contains(i)) {
                return !late();
            }
            let (f, k) = st.db.space_yield_in(&pick, r, &mut left);
            forgot += f;
            touched += k;
            left > 0 && !late()
        });
        if forgot > 0 {
            let total = self
                .yielded_for_space
                .load(Ordering::Relaxed)
                .saturating_add(forgot.min(u32::MAX as usize) as u32);
            self.yielded_for_space.store(total, Ordering::Relaxed);
            info!(
                "儲存空間不夠（還差 {} KB）：CDN 網域資料先忘掉 {forgot} 筆只問過一次、沒有驗證成功的網域（改寫 {touched} 個分片，約 {} KB），\
                 過濾清單的本機副本排在後面",
                short.div_ceil(1024),
                (forgot as u64 * per).div_ceil(1024)
            );
        }
        (forgot, touched)
    }

    /// `/api/status` 的 `cdn` 裡跟磁碟預算有關的欄位
    fn budget_json(&self, v: &mut Value) {
        let (total, shards) = {
            let st = self.state();
            (st.db.total_entries(), st.db.shards)
        };
        let disk = self.disk_kb.load(Ordering::Relaxed);
        v["dbBudgetKB"] = json!(self.cfg.db_disk_budget.map(|b| b / 1024));
        v["dbBudgetEntries"] = json!(self.budget_limit());
        v["dbEntries"] = json!(total);
        // 3.5.0 F8：dbDiskKB 是實際佔用的區塊（預算用它）；dbFileKB 是檔案長度合計（以前的 dbDiskKB）；
        // cdnDirKB 是整個 cdn/ 目錄（含節點池、範圍、掃描結果；各有自己的上限，只顯示，不算進預算）
        let opt = |x: u32| (x != u32::MAX).then_some(x);
        v["dbDiskKB"] = json!(opt(disk));
        v["dbFileKB"] = json!(opt(self.file_kb.load(Ordering::Relaxed)));
        v["cdnDirKB"] = json!(opt(self.cdn_dir_kb.load(Ordering::Relaxed)));
        v["dbDiskEstKB"] = json!(db::budget_disk_estimate(total, shards).div_ceil(1024));
        v["prunedForBudget"] = json!(self.budget_pruned.load(Ordering::Relaxed));
        v["prunedRounds"] = json!(self.budget_rounds.load(Ordering::Relaxed));
        v["forgotOneShot"] = json!(self.forgot_one_shot.load(Ordering::Relaxed));
        v["yieldedForSpace"] = json!(self.yielded_for_space.load(Ordering::Relaxed));
        self.cap_pruned_json(v);
    }

    /// 這條線路是哪些 AS 號碼（3.8.0，主程式依對外 IP 查）：附帶的節點庫是不是同一家電信量的。查不到給空的
    pub fn set_line_asns(&self, asns: &[u32]) {
        let same = |l: &Option<crate::nodelib::NodeLib>| l.as_ref().is_some_and(|l| asns.contains(&l.asn));
        let mut st = self.state();
        st.nodes.fit.same_isp = same(&self.nodelib);
        st.nodes6.fit.same_isp = same(&self.nodelib6);
    }

    /// 把網域資料庫（`cdn-domains.json`，內容同 `snapshots`）邊序列化邊寫出：分批拿鎖，
    /// 記憶體裡只有一批（256 筆）的內容
    pub fn write_domains(&self, w: &mut dyn std::io::Write) -> std::io::Result<()> {
        let (head, tail, keys) = self.state().db.dump_begin();
        w.write_all(&head)?;
        self.dump_rest(keys, &mut |b| w.write_all(b))?;
        w.write_all(&tail)
    }

    /// 每週工作更新了範圍或分類檔之後重新讀取
    pub fn reload_ranges(&self) {
        let paths = self.paths.clone();
        let reader = move |rel: &str| paths.read_cdn_text(rel);
        self.state().pools.reload_ranges(&reader);
        info!("CDN 範圍 / 網段分類已更新，重新載入");
    }

    // ------------------------------------------------------------ 背景工作

    /// 測試用：之後的背景工作只記錄、不執行
    pub fn record_tasks(&self) {
        self.bg.lock().unwrap().record = Some(Vec::new());
    }

    /// 測試用：驗證名額不分散放（`tests::cdn_with` 都會呼叫；3.6.8）
    #[cfg(test)]
    pub(crate) fn no_spread(&self) {
        self.bg.lock().unwrap().pace.spread = false;
    }

    /// 測試用：驗證速率直接回到上限（真的要 CPU 低好幾個 10 秒才會慢慢升回去；3.6.8）
    #[cfg(test)]
    pub(crate) fn unslow(&self) {
        let p = &mut self.bg.lock().unwrap().pace;
        p.rate = p.rmax;
    }

    /// 測試用：取出記錄的背景工作
    pub fn take_tasks(&self) -> Vec<Task> {
        self.bg.lock().unwrap().record.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// 排入背景（同一個網域同時只跑一個；沒有 tokio runtime 時略過）。
    /// 驗證算第 2 類名額（重驗、問過 2 次以上；3.5.0 F12）、跨 CDN 探索算跨 CDN 的名額
    pub fn schedule(self: &Arc<Self>, t: Task) {
        let cat = if matches!(t, Task::Cross { .. }) {
            Cat::Cross
        } else {
            Cat::Regular
        };
        self.schedule_cat(t, cat);
    }

    /// 要不要用一個驗證名額（3.5.0 F12；`cdn.verifyPacing` 關掉＝3.4.2：只有 `cdn.lite` 的每分鐘 30 個）。
    /// 回（排不排，狀態轉換，小機器減量的上限擋下）
    fn take_token(&self, bg: &mut Bg, kind: Option<Kind>, cat: Cat) -> (bool, Option<Transition>, bool) {
        let now = now_ms();
        let c = &self.cfg;
        // 只是這一分鐘的名額還沒放到（分散放，3.6.8）不算小機器的上限擋下
        let capped = bg.pace.capped;
        match kind {
            Some(Kind::Verify) if c.verify_pacing => {
                let (ok, tr) = bg.pace.take(cat, now);
                (ok, tr, !ok && c.lite && bg.pace.capped != capped)
            }
            Some(Kind::Verify) if c.lite => {
                let (ok, _) = bg.pace.take(Cat::Regular, now);
                (ok, None, !ok && bg.pace.capped != capped)
            }
            Some(Kind::Cross) if c.verify_pacing => {
                let (ok, tr) = bg.pace.take(Cat::Cross, now);
                (ok, tr, false)
            }
            _ => (true, None, false),
        }
    }

    pub(crate) fn schedule_cat(self: &Arc<Self>, t: Task, cat: Cat) {
        let mut lite_capped = false;
        let mut tr = None;
        self.schedule_locked(t, cat, &mut lite_capped, &mut tr);
        if lite_capped {
            self.state().stats.lite_capped += 1;
        }
        self.after_pace(tr);
    }

    fn schedule_locked(self: &Arc<Self>, t: Task, cat: Cat, lite_capped: &mut bool, tr: &mut Option<Transition>) {
        let mut bg = self.bg.lock().unwrap();
        if bg.record.is_some() {
            // 測試用的記錄模式：沒有去重與排隊，名額照算
            let kind = match t {
                Task::Verify { .. } => Some(Kind::Verify),
                Task::Cross { .. } => Some(Kind::Cross),
                _ => None,
            };
            let (ok, x, lc) = self.take_token(&mut bg, kind, cat);
            (*tr, *lite_capped) = (x, lc);
            if let (true, Some(r)) = (ok, bg.record.as_mut()) {
                if r.len() < 10_000 {
                    r.push(t);
                }
            }
            return;
        }
        // 系統時間沒對時：HTTPS 驗證、ECS 探測的結果帶著錯的時間，不做（之後查詢時會再排）
        if !kuroshio_net::clock::synced() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let me = self.clone();
        // 名額（3.5.0 F12）在去重與排隊上限之後才拿：同一個網域已經在排、排隊已滿的不用掉名額
        match t {
            Task::Verify {
                name,
                provider,
                family,
                orig,
            } => {
                let key = format!("{name}|{family}");
                if bg.verify.contains(&key) {
                    return;
                }
                if bg.verify.len() >= queue_cap(self.cfg.verify_concurrency) {
                    bg.deferred += 1;
                    return;
                }
                let (ok, x, lc) = self.take_token(&mut bg, Some(Kind::Verify), cat);
                (*tr, *lite_capped) = (x, lc);
                if !ok {
                    return;
                }
                bg.verify.insert(key.clone());
                rt.spawn(async move {
                    let g = BgSlot(me, Kind::Verify, key);
                    let _permit = g.0.verify_sem.clone().acquire_owned().await;
                    // 排隊期間被記憶體控制移出的話先讀回來，不然結果寫不回去（3.5.1 G1）
                    g.0.ensure_loaded(&name);
                    g.0.bg_count(Kind::Verify, false);
                    g.0.verify(&name, &provider, family, orig).await;
                    g.0.bg_count(Kind::Verify, true);
                });
            }
            Task::Ecs { name, ips4, ips6 } => {
                if bg.ecs.len() >= queue_cap(self.cfg.ecs.concurrency) && !bg.ecs.contains(&name) {
                    bg.deferred += 1;
                    return;
                }
                if !bg.ecs.insert(name.clone()) {
                    return;
                }
                rt.spawn(async move {
                    let g = BgSlot(me, Kind::Ecs, name);
                    let _permit = g.0.ecs_permit().await;
                    g.0.ensure_loaded(&g.2);
                    g.0.bg_count(Kind::Ecs, false);
                    g.0.ecs_probe(&g.2, &ips4, &ips6).await;
                    g.0.bg_count(Kind::Ecs, true);
                });
            }
            Task::Cross { name, from, orig } => {
                if !self.cfg.cross.enabled || bg.cross.contains(&name) {
                    return;
                }
                if bg.cross.len() >= queue_cap(self.cfg.cross.concurrency) {
                    bg.deferred += 1;
                    return;
                }
                let (ok, x, _) = self.take_token(&mut bg, Some(Kind::Cross), Cat::Cross);
                *tr = x;
                if !ok {
                    return;
                }
                bg.cross.insert(name.clone());
                rt.spawn(async move {
                    let g = BgSlot(me, Kind::Cross, name);
                    let _permit = g.0.cross_sem.clone().acquire_owned().await;
                    g.0.ensure_loaded(&g.2);
                    g.0.bg_count(Kind::Cross, false);
                    g.0.cross_explore(&g.2, &from, orig).await;
                    g.0.bg_count(Kind::Cross, true);
                });
            }
            Task::TryV6 { provider, ip } => {
                rt.spawn(async move { me.try_v6(&provider, ip).await });
            }
            Task::Latency(ip) => {
                if bg.latency >= LATENCY_MAX {
                    bg.deferred += 1;
                    return;
                }
                bg.latency += 1;
                rt.spawn(async move {
                    let g = BgSlot(me, Kind::Latency, String::new());
                    g.0.bg_count(Kind::Latency, false);
                    g.0.net.latency(ip).await;
                    g.0.bg_count(Kind::Latency, true);
                });
            }
            // 跟延遲量測共用名額
            Task::FarLabel { provider, ip } => {
                if bg.latency >= LATENCY_MAX {
                    bg.deferred += 1;
                    return;
                }
                bg.latency += 1;
                rt.spawn(async move {
                    let g = BgSlot(me, Kind::Latency, String::new());
                    g.0.bg_count(Kind::Latency, false);
                    g.0.far_label_check(&provider, ip).await;
                    g.0.bg_count(Kind::Latency, true);
                });
            }
        }
    }

    fn bg_count(&self, k: Kind, done: bool) {
        let a = if done { &self.bg_done } else { &self.bg_started };
        a[k as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// `apply()` 產生的背景工作（3.5.0 F12）：只問過一次的網域的驗證用「新網域」的名額（最多一半）
    pub(crate) fn schedule_from_apply(self: &Arc<Self>, tasks: Vec<Task>, first_seen: bool) {
        for t in tasks {
            let cat = match t {
                Task::Cross { .. } => Cat::Cross,
                Task::Verify { .. } if first_seen => Cat::FirstSeen,
                _ => Cat::Regular,
            };
            self.schedule_cat(t, cat);
        }
        // 減量中：每分鐘最多一次順便看要不要離開（沒有主程式交 CPU 讀數時也會自己恢復；平常只讀一個 AtomicBool）
        if self.paced.load(Ordering::Relaxed) {
            let m = (now_ms() / 60_000) as u32;
            if self.pace_tick.swap(m, Ordering::Relaxed) != m {
                let tr = self.bg.lock().unwrap().pace.roll(now_ms());
                self.after_pace(tr);
            }
        }
    }

    /// 減量中（3.5.0 F12）：查詢路徑用，只讀一個 AtomicBool
    pub(crate) fn pacing_first_seen(&self) -> bool {
        self.cfg.verify_pacing && (self.cfg.lite || self.paced.load(Ordering::Relaxed))
    }

    /// 本機忙（3.5.1 L6）：驗證減量中（新網域很多或 CPU 很忙；`cdn.lite` 固定的減量不算）、記憶體不能再長大。
    /// 這時好友給的節點連不上，不算到好友的品質分數上
    pub(crate) fn locally_strained(&self) -> bool {
        self.paced.load(Ordering::Relaxed) || !self.admit_new.load(Ordering::Relaxed)
    }

    pub(crate) fn note_pace_waited(&self) {
        self.pace_waited.fetch_add(1, Ordering::Relaxed);
    }

    /// 節流的狀態轉換：更新查詢路徑讀的旗標、寫日誌（進入、離開各一行；`cdn.lite` 永遠在減量，不寫）
    fn after_pace(&self, tr: Option<Transition>) {
        let Some(tr) = tr else { return };
        if !self.cfg.verify_pacing {
            return;
        }
        let rate = {
            let bg = self.bg.lock().unwrap();
            self.paced.store(bg.pace.paced, Ordering::Relaxed);
            bg.pace.rate
        };
        if self.cfg.lite {
            return;
        }
        match tr {
            Transition::Enter => {
                info!("CDN 驗證：新網域很多（或 CPU 很忙），先只驗證問過 2 次以上的網域，每分鐘最多 {rate} 個；還沒驗證的照常回原本的答案")
            }
            Transition::Leave => info!("CDN 驗證：恢復正常的速度"),
        }
    }

    /// 測試用：直接看或改節流的狀態
    #[cfg(test)]
    pub(crate) fn with_pace<R>(&self, f: impl FnOnce(&mut crate::pace::Pace) -> R) -> R {
        f(&mut self.bg.lock().unwrap().pace)
    }

    /// 手動驗證（`POST /api/cdn/verify`，3.5.0 F12）：不受名額限制，但算進用量
    pub(crate) fn pace_manual(&self) {
        let tr = {
            let mut bg = self.bg.lock().unwrap();
            if !self.cfg.verify_pacing {
                return;
            }
            bg.pace.take(Cat::Manual, now_ms()).1
        };
        self.after_pace(tr);
    }

    pub(crate) fn schedule_all(self: &Arc<Self>, tasks: Vec<Task>) {
        for t in tasks {
            self.schedule(t);
        }
    }

    /// 排隊已滿而沒有排的背景工作累計數（3.4.1）
    pub fn deferred(&self) -> u64 {
        self.bg.lock().unwrap().deferred
    }

    /// ECS 探測的並行名額。平常最多 `cdn.ecs.concurrency` 個；驗證速率被壓低時（CPU 高或記憶體吃緊）
    /// 一次只做 1 個，速率回到上限就恢復（3.6.8）。拿到名額的當下才判斷，已經在排的也馬上照新的做
    pub(crate) async fn ecs_permit(&self) -> (Option<OwnedSemaphorePermit>, Option<OwnedSemaphorePermit>) {
        let p = self.ecs_sem.clone().acquire_owned().await.ok();
        let slowed = self.bg.lock().unwrap().pace.slowed();
        let s = if slowed {
            self.ecs_slow.clone().acquire_owned().await.ok()
        } else {
            None
        };
        (p, s)
    }

    /// 背景工作中的數量（驗證，ECS，跨 CDN）
    pub fn inflight(&self) -> (usize, usize, usize) {
        let bg = self.bg.lock().unwrap();
        (bg.verify.len(), bg.ecs.len(), bg.cross.len())
    }

    /// 這台黑潮最近 10 秒用掉的 CPU 佔整台機器的百分比（3.5.0 F12，規格 11 第 6 節；主程式每 10 秒量一次交進來）。
    /// `None` = 量不到：速率不依 CPU 調（維持 `Rmax`）。記憶體壓力不是 Normal（[`Cdn::set_line_env`]）時速率是 `Rmin`。
    /// 從來沒有呼叫（主程式還沒接上、測試）時：速率一直是 `Rmax`，只有每分鐘上限與名額的順序；
    /// 減量中由查詢路徑每分鐘順便檢查一次，壓力解除後照樣自己離開
    pub fn set_load(&self, pct: Option<u8>) {
        let memory_normal = self.line_env().memory_normal;
        let now = now_ms();
        let tr = {
            let mut bg = self.bg.lock().unwrap();
            if self.cfg.verify_pacing {
                bg.pace.note_waited(self.pace_waited.load(Ordering::Relaxed), now);
                bg.pace.load(pct, memory_normal, now)
            } else {
                bg.pace.cpu = pct;
                None
            }
        };
        self.after_pace(tr);
    }

    /// `/api/status` 的 `cdn.pace`（3.5.0 F12：驗證節流的狀態；也放在 [`Cdn::status_lite`] 裡）
    pub fn pace_json(&self) -> Value {
        let now = now_ms();
        let bg = self.bg.lock().unwrap();
        let p = &bg.pace;
        let (last, this) = p.used(now);
        let on = self.cfg.verify_pacing;
        let limited = on || self.cfg.lite;
        json!({
            "enabled": on,
            "lite": self.cfg.lite,
            "perMin": limited.then_some(p.rate),
            "maxPerMin": limited.then_some(p.rmax),
            "minPerMin": on.then_some(p.rmin),
            "paced": on && (self.cfg.lite || p.paced),
            "usedLastMin": last,
            "usedThisMin": this,
            "cpuPct": p.cpu,
            "ecsMax": if p.slowed() { 1 } else { self.cfg.ecs.concurrency.max(1) },
            "waited": self.pace_waited.load(Ordering::Relaxed),
            "capped": p.capped,
            "spaced": p.spaced,
            "since": (on && p.paced && p.since > 0).then_some(p.since),
        })
    }

    /// `/api/status` 的 `cdn.bg`（3.5.0 F12，量測用）：驗證、ECS、跨 CDN、延遲量測各自開始幾個、完成幾個（累計）
    pub fn bg_json(&self) -> Value {
        let k =
            |i: usize| json!({ "started": self.bg_started[i].load(Ordering::Relaxed), "done": self.bg_done[i].load(Ordering::Relaxed) });
        json!({ "verify": k(0), "ecs": k(1), "cross": k(2), "latency": k(3) })
    }

    // ------------------------------------------------------------ 查詢（給解析流程與管理介面）

    /// IP 屬於哪家 CDN、哪一類
    pub fn classify(&self, ip: IpAddr) -> Option<crate::Class> {
        self.with_classifier(|c| c.classify(ip))
    }

    /// 這家是不是 IP 置換型（任播）CDN
    pub fn is_alias(provider: &str) -> bool {
        crate::providers::get(provider).map(|p| p.alias).unwrap_or(false)
    }

    /// 沒有台灣節點、改用最近節點的 CDN（Fastly）
    pub fn is_nearest(provider: &str) -> bool {
        crate::providers::get(provider).map(|p| p.nearest).unwrap_or(false)
    }

    pub fn stats(&self) -> Stats {
        let st = self.state();
        self.stats_of(&st)
    }

    /// 統計（狀態鎖裡的，加上查詢路徑不拿鎖的計數）
    fn stats_of(&self, st: &State) -> Stats {
        let mut s = st.stats;
        s.essential_kept = self.essential_kept.load(Ordering::Relaxed);
        s.aaaa_slow = self.aaaa_slow.load(Ordering::Relaxed);
        s
    }

    /// 3.5.0 F11：內建服務照原本的答案回（`apply()` 在已經判斷是 CDN 之後呼叫；不配置、沒有鎖）
    pub fn note_aaaa_slow(&self) {
        self.aaaa_slow.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn note_essential_kept(&self) {
        self.essential_kept.fetch_add(1, Ordering::Relaxed);
    }

    /// 記憶體裡的網域筆數（移出到磁碟的冷資料不算；記憶體控制的狀態用）
    pub fn domains_in_ram(&self) -> usize {
        self.state().db.domains.len()
    }

    /// 記憶體裡的網域資料庫大約多大（bytes；狀態頁分項用量用，不必精確）
    pub fn approx_ram_bytes(&self) -> usize {
        // 每筆的估計裡含雜湊表的一格；雜湊表實際配置的格數（容量）比筆數多，空格也佔記憶體（3.4.1 起算進去）
        // 3.5.1：分批加總（7 萬筆在 MT7621 上一次加完要拿著鎖幾十毫秒）
        let slot = std::mem::size_of::<(Arc<str>, crate::db::Domain)>();
        let mut items = 0usize;
        self.in_batches_yield(|st, r| {
            items += r
                .map(|i| st.db.domains.shard(i).values().map(|d| d.approx_bytes()).sum::<usize>())
                .sum::<usize>();
            true
        });
        let st = self.state();
        let m = &st.db.domains;
        items + m.capacity().saturating_sub(m.len()) * slot + m.capacity() + 16
    }

    /// `/api/status` 的 cdn 區塊
    pub fn status_lite(&self) -> Value {
        let st = self.state();
        let (verify, ecs, cross, deferred) = {
            let bg = self.bg.lock().unwrap();
            (bg.verify.len(), bg.ecs.len(), bg.cross.len(), bg.deferred)
        };
        let mut v = json!({ "enabled": self.cfg.enabled, "lite": self.cfg.lite, "stats": self.stats_of(&st), "domains": st.db.domains.len(),
                "background": { "verify": verify, "ecs": ecs, "cross": cross, "deferred": deferred }, "watch": st.watch.status() });
        drop(st);
        self.budget_json(&mut v);
        v["pace"] = self.pace_json();
        v["bg"] = self.bg_json();
        // 3.8.0：網段掃描、節點池最近一次有沒有因為線路變慢而放慢
        v["line"] = crate::jobs::linegate::status();
        // 3.5.2：積極台灣節點（開了沒、各家 IPv4 台灣節點塞不塞；背景算好的）
        v["twFirst"] = self.tw_first_json();
        // 3.5.0 E3～E5、E7：reach、popHealth、popSwitch、popAudit、slowerFuseUntil（背景算好的，這裡只複製）
        if let (Some(m), Value::Object(o)) = (v.as_object_mut(), self.observe_json()) {
            m.extend(o);
        }
        v
    }

    /// 狀態（同 2.x `optimizer.status()`）
    pub fn status(&self) -> Value {
        let st = self.state();
        let mut v = json!({
            "enabled": self.cfg.enabled, "stats": self.stats_of(&st), "pools": st.pools.status(), "domains": st.db.domains.len(),
            "cross": { "explored": st.cross_explored, "ok": st.cross_ok },
            "webCheck": st.web.status(self.cfg.lite, util::now_ms() / 1000),
            "ecsNodes": st.nodes.status(&st.nodes6, (util::now_ms() / 60_000) as u32),
            "v6Compare": st.v6comp.status(&st.web, self.cfg.lite, util::now_ms() / 1000),
            "recheck": st.recheck.as_ref().map(|r| r.json()),
            "watch": st.watch.status(), "down": st.watch.down_list(),
        });
        drop(st);
        // 3.5.1：筆數上限的淘汰統計（`/api/status` 的 `cdn` 也有）
        self.cap_pruned_json(&mut v);
        v
    }

    /// `/api/cdn/pools`
    pub fn pools_status(&self) -> Value {
        self.state().pools.status()
    }

    /// `/api/cdn/v6nodes`
    pub fn v6_nodes(&self) -> Value {
        self.state().v6.to_value()
    }

    /// `/api/cdn/summary`
    /// 3.5.1：分批走過全部網域（[`Cdn::scan_domains`]），結果跟一次拿著鎖做完一樣（`db::SummaryAcc`）
    pub fn summary(&self) -> Value {
        let mut acc = db::SummaryAcc::default();
        self.scan_domains(|_, e| acc.add(e));
        serde_json::to_value(acc.finish()).unwrap_or_default()
    }

    /// `/api/cdn/domains` 要列的網域（依排序、分頁之後）：分批走過全部網域只收排序鍵，排序不拿鎖（3.5.1）
    fn query_keys(&self, q: &db::Query) -> Vec<(u64, Arc<str>)> {
        let mut keys = Vec::new();
        self.scan_domains(|_, e| keys.extend(q.key(e)));
        db::Query::order(&mut keys, q);
        keys
    }

    /// 依排好的名稱分批取出內容（每批 [`DUMP_CHUNK`] 筆拿一次鎖；期間被刪掉的略過，同寫快照）
    fn query_rows(&self, keys: &[(u64, Arc<str>)], mut f: impl FnMut(&[&db::Domain])) {
        for (k, chunk) in keys.chunks(DUMP_CHUNK).enumerate() {
            if k > 0 {
                std::thread::sleep(BATCH_PAUSE);
            }
            let st = self.state();
            let rows: Vec<&db::Domain> = chunk.iter().filter_map(|(_, n)| st.db.get(n)).collect();
            f(&rows);
        }
    }

    /// `/api/cdn/domains`（JSON）。3.5.1：分批拿鎖（7 萬筆整份匯出時，以前一次拿著鎖走完、排序、序列化）。
    /// 會停頓：放在 blocking 執行緒上
    pub fn query(&self, q: &db::Query) -> Value {
        let keys = self.query_keys(q);
        let mut out = Vec::with_capacity(keys.len());
        self.query_rows(&keys, |rows| {
            out.extend(rows.iter().map(|d| serde_json::to_value(d).unwrap_or_default()))
        });
        Value::Array(out)
    }

    /// `/api/cdn/domains?format=csv`（同 [`Cdn::query`]，分批）
    pub fn query_csv(&self, q: &db::Query) -> String {
        let keys = self.query_keys(q);
        let mut out = String::new();
        db::Db::csv_into(&[], true, &mut out);
        self.query_rows(&keys, |rows| db::Db::csv_into(rows, false, &mut out));
        out
    }

    /// 某個網域的紀錄（`/api/trace` 的 cdnDb）。`note`（3.7.0）：網站回 403／451 時的說明
    pub fn domain(&self, name: &str) -> Option<Value> {
        self.ensure_loaded(&normalize(name));
        let st = self.state();
        st.db.get(&normalize(name)).map(|d| {
            let mut v = Self::domain_json(d);
            if let Some(n) = crate::twfirst::refused_note(d.v4.as_deref(), d.v6.as_deref(), now_ms()) {
                v["note"] = json!(n);
            }
            v
        })
    }

    /// 網域紀錄加上算出來的來源資訊（3.5.0 B3）：`multi`（多來源）、`provs`（最近看到的業者，最多 3 個）
    fn domain_json(d: &db::Domain) -> Value {
        let mut v = serde_json::to_value(d).unwrap_or_default();
        if d.src.is_some() {
            v["multi"] = json!(d.multi(now_ms()));
            v["provs"] = d
                .provs()
                .into_iter()
                .map(|(p, t, slot)| json!({ "provider": p, "lastSeen": t, "verified": slot }))
                .collect();
        }
        v
    }

    /// `/api/cdn/policy`：auto / always / never
    pub fn set_policy(&self, name: &str, policy: &str) -> Option<Value> {
        let p = db::Policy::parse(policy)?;
        self.ensure_loaded(&normalize(name));
        let mut st = self.state();
        Some(serde_json::to_value(st.db.set_policy(&normalize(name), p)).unwrap_or_default())
    }

    /// `/api/cdn/verify`：立即驗證（網域要先解析過一次）。回傳（結果，網域紀錄）；資料庫沒有這個網域回 None。
    /// 同 [`Cdn::verify_now_speed`]，不回握手的判斷
    pub async fn verify_now(self: &Arc<Self>, name: &str, family: u8) -> Option<(Option<&'static str>, Value)> {
        self.verify_now_speed(name, family).await.map(|(r, v, _)| (r, v))
    }

    /// 同 [`Cdn::verify_now`]，另外回這一次握手比原本慢的判斷（3.5.0 F9，`POST /api/cdn/verify` 的 `speed`）：
    /// `{ "score": 台灣握手, "origScore": 原本握手, "weighted": 台灣 × 0.7, "slower": 這一次慢不慢,
    ///    "state": "ok"｜"slow1"｜"slower", "confirmAfter": 毫秒 }`；沒有判（IPv6、最近節點型、一定換、只能用 HTTP、
    /// 量不到握手、保險絲）時是 None。手動驗證走同一套規則：跟第一次慢相隔不到 10 分鐘的不算確認。
    /// 不受驗證節流的名額限制，但算進用量（3.5.0 F12）
    pub async fn verify_now_speed(self: &Arc<Self>, name: &str, family: u8) -> Option<(Option<&'static str>, Value, Option<Value>)> {
        let name = normalize(name);
        self.ensure_loaded(&name);
        let (provider, orig) = {
            let st = self.state();
            let e = st.db.get(&name)?;
            let p = e.provider()?.to_string();
            let o = if family == 6 {
                e.ips6.first().copied()
            } else {
                e.ips4.first().copied()
            };
            (p, o)
        };
        self.pace_manual();
        let (r, speed) = self.verify_with_speed(&name, &provider, family, orig).await;
        Some((r, self.domain(&name).unwrap_or(Value::Null), speed))
    }

    /// `/api/cdn/ecs`：立即做一次 ECS 突破
    pub async fn ecs_now(self: &Arc<Self>, name: &str) -> Value {
        let name = normalize(name);
        let (i4, i6) = {
            let st = self.state();
            st.db.get(&name).map(|e| (e.ips4.clone(), e.ips6.clone())).unwrap_or_default()
        };
        if kuroshio_net::clock::synced() {
            self.ecs_probe(&name, &i4, &i6).await;
        }
        self.domain(&name).unwrap_or_else(|| json!({}))
    }

    /// 跨 CDN 統計
    pub fn cross_summary(&self) -> Value {
        // 3.5.1：分批加總（每批拿一次鎖；在 tokio 的工作執行緒上，批與批之間只讓出）
        let mut acc = db::CrossSummary::default();
        self.in_batches_yield(|st, r| {
            r.for_each(|i| st.db.domains.shard(i).values().for_each(|e| acc.add(e)));
            true
        });
        acc.json()
    }

    /// 每小時：熱門且即將到期的「驗證通過」網域先重新驗證，避免掉回 10 秒試用；
    /// 另外輪流抽一小批還在有效期內、最近真的有在改寫的網域複驗（見 `reverify_pick`）。回傳排入幾個。
    ///
    /// 3.5.1 M3：只複驗真的有在用的——`best` 是換節點（`Alias`，真的有在改寫），或問過 2 次以上的；
    /// 只問過一次的網域到期就讓它到期（以前「3 天內出現過＋通過＋1 小時內到期」全部重驗，大量一次性網域每天被重驗）。
    /// L13：多來源網域另一家的那一格（`src.alt`）用同樣的條件複驗（那一家最後回答在 3 天內）
    pub fn recheck(self: &Arc<Self>) -> usize {
        let now = now_ms();
        // 3.5.1 L3：相容性紀錄（ip-zone）的「不服務」7 天沒有新的就消退（每小時一次，跟複驗一起）
        self.with_state(|st| st.pools.decay_zone(now));
        self.schedule_all(self.far_label_recheck(now));
        let (tasks, sampled) = self.recheck_tasks(now);
        let n = tasks.len();
        if n > 0 {
            info!("定時複驗：{n} 個網域（其中輪流抽驗 {sampled} 個）");
        }
        self.schedule_all(tasks);
        n
    }

    /// 定時複驗要排的工作（快到期的在前、輪流抽驗的接在後面）與其中抽驗的個數。
    /// 3.5.1：分批走過全部網域（每批拿一次鎖），結果跟一次拿著鎖做完一樣
    pub(crate) fn recheck_tasks(&self, now: u64) -> (Vec<Task>, usize) {
        let mut tasks = Vec::new();
        let mut acc = ReverifyAcc::default();
        self.scan_domains(|st, e| {
            Self::recheck_one(st, e, now, &mut tasks);
            self.reverify_one(st, e, now, &mut acc);
        });
        let pick = self.reverify_finish(acc);
        let sampled = pick.len();
        tasks.extend(pick);
        (tasks, sampled)
    }

    /// 定時複驗看一個網域（[`Cdn::recheck`]）：快到期的驗證結果排進 `tasks`
    pub(crate) fn recheck_one(st: &State, e: &db::Domain, now: u64, tasks: &mut Vec<Task>) {
        let soon = now + util::HOUR_MS;
        let recent = now.saturating_sub(3 * util::DAY_MS);
        let due = |v: Option<&db::Verdict>| v.is_some_and(|v| v.is("ok") && v.until.unwrap_or(0) < soon);
        if e.best != Some(db::Strategy::Alias) && e.hits < 2 {
            return;
        }
        if e.last_seen >= recent {
            if let Some(p) = e.provider().filter(|p| st.pools.has(p)) {
                for fam in [4u8, 6] {
                    if due(e.verdict(fam)) {
                        tasks.push(Task::Verify {
                            name: e.name.to_string(),
                            provider: p.to_string(),
                            family: fam,
                            orig: e.orig_ip(fam),
                        });
                    }
                }
            }
        }
        // L13：另一家的那一格
        let Some(a) = e.src.as_ref().and_then(|s| s.alt.as_deref()) else {
            return;
        };
        if a.last < recent {
            return;
        }
        let Some(p) = a.provider.val().filter(|p| st.pools.has(p)) else {
            return;
        };
        for (fam, v) in [(4u8, a.v4.as_deref()), (6, a.v6.as_deref())] {
            if due(v) {
                let orig = if fam == 4 {
                    a.base
                        .as_ref()
                        .and_then(|b| b.ip)
                        .filter(IpAddr::is_ipv4)
                        .or_else(|| a.ips4.first().copied())
                } else {
                    a.ips6.first().copied()
                };
                tasks.push(Task::Verify {
                    name: e.name.to_string(),
                    provider: p.to_string(),
                    family: fam,
                    orig,
                });
            }
        }
    }

    /// 輪流抽驗：判定「通過」要 24 小時才到期，期間節點一直健康、但某個網站開始不服務它
    /// （例如 Cloudflare 1034）時，會一路回壞掉的節點到到期為止。
    /// 每小時從「最近一天內有改寫（`best` = 換節點）、判定還有效、上次驗證超過一小時」的網域中，
    /// 抽「改寫中網域數 × `reverifyRatio`」個（限制在 `reverifyMin`～`reverifyMax`）重新驗證：
    /// 熱門程度 × 距上次驗證的時間越大越先（熱門的先驗，冷門的放久了也會輪到）。
    /// 驗證失敗就跟判定過期一樣，馬上改回原始結果。即將到期的由 `recheck` 處理，這裡不重複。
    /// 這裡一次拿著鎖做完（測試比對用）；`recheck` 用同樣的步驟（`reverify_one` → `reverify_finish`）分批做
    #[cfg(test)]
    pub(crate) fn reverify_pick(&self, st: &State, now: u64) -> Vec<Task> {
        let mut acc = ReverifyAcc::default();
        for e in st.db.domains.values() {
            self.reverify_one(st, e, now, &mut acc);
        }
        self.reverify_finish(acc)
    }

    /// 輪流抽驗看一個網域：還有效的改寫算進 `active`，夠舊的列為候選
    fn reverify_one(&self, st: &State, e: &db::Domain, now: u64, acc: &mut ReverifyAcc) {
        let c = &self.cfg;
        if c.reverify_ratio <= 0.0 || c.reverify_max == 0 {
            return;
        }
        let active_since = now.saturating_sub(util::DAY_MS);
        let soon = now + util::HOUR_MS;
        if e.last_seen < active_since || e.best != Some(db::Strategy::Alias) || e.policy() != db::Policy::Auto {
            return;
        }
        let Some(p) = e.provider() else { return };
        if !st.pools.has(p) {
            return;
        }
        for fam in [4u8, 6] {
            let Some(v) = e.verdict(fam).filter(|v| v.is("ok") && v.valid(now)) else {
                continue;
            };
            acc.active += 1;
            let until = v.until.unwrap_or(0);
            let age = now.saturating_sub(v.at.unwrap_or(0));
            if until < soon || age < util::HOUR_MS {
                continue;
            }
            let score = (e.hits as f64 + 1.0) * (age as f64 / util::HOUR_MS as f64);
            acc.cand.push((
                score,
                Task::Verify {
                    name: e.name.to_string(),
                    provider: p.to_string(),
                    family: fam,
                    orig: e.orig_ip(fam),
                },
            ));
        }
    }

    /// 從候選裡抽（不拿鎖）
    fn reverify_finish(&self, acc: ReverifyAcc) -> Vec<Task> {
        let c = &self.cfg;
        let ReverifyAcc { active, mut cand } = acc;
        if cand.is_empty() {
            return vec![];
        }
        let want = ((active as f64 * c.reverify_ratio).ceil() as usize)
            .max(c.reverify_min)
            .min(c.reverify_max)
            .min(cand.len());
        if want == 0 {
            return vec![];
        }
        if want < cand.len() {
            cand.select_nth_unstable_by(want - 1, |a, b| b.0.total_cmp(&a.0));
            cand.truncate(want);
        }
        cand.sort_by(|a, b| b.0.total_cmp(&a.0));
        cand.into_iter().map(|(_, t)| t).collect()
    }
}

/// 輪流抽驗的累計（[`Cdn::reverify_pick`]）：還有效的改寫數、（優先度，要排的工作）
#[derive(Default)]
struct ReverifyAcc {
    active: usize,
    cand: Vec<(f64, Task)>,
}

// ------------------------------------------------------------ 共用結果（串接模式，3.4.0）

/// 上游黑潮給下游的 CDN 資料（規格 10 第 3.1 節）：節點池、永久 IPv6 節點、官方範圍
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedExport {
    /// `cdn/pools.json` 的內容（只有節點池工作建過的才有；全部是種子資料時是 None）
    pub pools: Option<Vec<u8>>,
    /// `cdn/v6-nodes.json` 的內容（沒有任何節點是 None）
    pub v6: Option<Vec<u8>>,
    /// `cdn/ranges/*.txt`（只有每週工作抓過、在狀態目錄裡的；檔名 → 內容，依檔名排序）
    pub ranges: BTreeMap<String, String>,
}

/// 範圍、分類用的 CIDR 字串的網路位址（`a.b.c.0/24`、`x::/48`）
fn cidr_base(s: &str) -> Option<IpAddr> {
    s.split('/').next()?.trim().parse().ok()
}

impl Cdn {
    /// 共用結果的匯出（上游）：內容只跟資料有關（不加產生時間），資料沒變時每次的位元組都一樣
    pub fn export_shared(&self) -> SharedExport {
        let st = self.state();
        // 節點池：至少有一家是節點池工作建的（有 updatedAt）才分享；種子資料下游自己也有
        let built = st.pools.p.values().any(|d| d.rest.get("updatedAt").is_some_and(Value::is_string));
        let pools = built.then(|| {
            let mut providers: IndexMap<String, ProvEntry> = IndexMap::new();
            // 上游宣稱的機房（3.5.0 E4 的 `upPop`）是這台的查核狀態，不是資料：不傳給下游
            let strip = |pool: &Vec<PoolNode>| {
                let mut v = pool.clone();
                for x in v.iter_mut() {
                    x.take_up_pop();
                }
                v
            };
            for (name, d) in &st.pools.p {
                providers.insert(
                    name.to_string(),
                    ProvEntry {
                        v4: (d.has_v4 || !d.pool4.is_empty()).then(|| strip(&d.pool4)),
                        v6: (d.has_v6 || !d.pool6.is_empty()).then(|| strip(&d.pool6)),
                        rest: d.rest.clone(),
                    },
                );
            }
            serde_json::to_vec(&PoolsFile {
                saved_at: None,
                providers,
                extra: Default::default(),
            })
            .unwrap_or_default()
        });
        let v6 = (!st.v6.is_empty()).then(|| st.v6.to_json());
        let names: Vec<&'static str> = st.pools.p.keys().copied().collect();
        drop(st);
        let mut ranges = BTreeMap::new();
        for name in names {
            for fam in ["ipv4", "ipv6"] {
                let file = format!("{name}-{fam}.txt");
                let p = self.paths.state_dir.join("cdn").join("ranges").join(&file);
                if let Ok(t) = std::fs::read_to_string(&p) {
                    if !t.trim().is_empty() {
                        ranges.insert(file, t);
                    }
                }
            }
        }
        SharedExport { pools, v6, ranges }
    }

    /// 共用結果的匯入（下游）：換掉節點池／永久 IPv6 節點（各自可以是 None）。
    ///
    /// - 節點一律要在那一家的官方範圍裡（不在的丟掉並記數），每家最多 `max_per_provider` 個
    /// - 全部被丟掉的那一家保留原本的池；這台沒有啟用的 CDN 不收
    /// - 換掉之後標成要寫檔（照平常的快照流程寫出）；重新量健康與品質由呼叫端排
    ///
    /// 回傳各家收了幾個節點
    /// 這些位址有多少比例落在這台目前的 `provider` 官方範圍裡；這台還沒有這家的範圍、或清單是空的 → None（3.4.3）
    pub fn ranges_overlap(&self, provider: &str, ips: &[IpAddr]) -> Option<f64> {
        if ips.is_empty() {
            return None;
        }
        let st = self.state();
        let p = st.pools.p.get(provider)?;
        if p.range4.is_empty() && p.range6.is_empty() {
            return None;
        }
        let inside = ips.iter().filter(|ip| st.pools.in_ranges(provider, **ip)).count();
        Some(inside as f64 / ips.len() as f64)
    }

    pub fn import_shared(&self, pools: Option<&[u8]>, v6: Option<&[u8]>, max_per_provider: usize) -> anyhow::Result<Vec<(String, usize)>> {
        let max = max_per_provider.max(1);
        let mut out: Vec<(String, usize)> = Vec::new();
        // 丟掉的節點分兩種：不在官方範圍裡（資料有問題）、超過每家的上限（只是太多）
        let (mut out_of_range, mut over_cap) = (0usize, 0usize);
        if let Some(b) = pools {
            let mut f: PoolsFile = serde_json::from_slice(b).map_err(|e| anyhow::anyhow!("節點池格式錯誤：{e}"))?;
            if f.is_empty() {
                anyhow::bail!("節點池是空的");
            }
            let mut st = self.state();
            let st = &mut *st;
            let names: Vec<&'static str> = st.pools.p.keys().copied().collect();
            for name in names {
                let Some(e) = f.providers.shift_remove(name) else { continue };
                let total = e.v4.as_ref().map_or(0, Vec::len) + e.v6.as_ref().map_or(0, Vec::len);
                let mut pool4: Vec<PoolNode> = e.v4.unwrap_or_default();
                pool4.retain(|x| x.ip.is_ipv4() && st.pools.in_ranges(name, x.ip));
                let mut pool6: Vec<PoolNode> = e.v6.unwrap_or_default();
                pool6.retain(|x| x.ip.is_ipv6() && st.pools.in_ranges(name, x.ip));
                let in_range = pool4.len() + pool6.len();
                pool4.truncate(max);
                pool6.truncate(max.saturating_sub(pool4.len()));
                let kept = pool4.len() + pool6.len();
                out_of_range += total.saturating_sub(in_range);
                over_cap += in_range - kept;
                if kept == 0 {
                    warn!("共用的節點池：{name} 的節點都不在官方範圍裡，保留原本的節點池");
                    continue;
                }
                // 上游宣稱的機房（3.5.0 E4）：記在 `upPop`，本機量到之前不算確認。上游帶來的 `upPop` 一律拿掉
                for (pool, fam) in [(&mut pool4, 4u8), (&mut pool6, 6u8)] {
                    for n in pool.iter_mut() {
                        if self.cfg.pop_audit {
                            let own = st.pools.p.get(name).and_then(|d| d.pool(fam).iter().find(|o| o.ip == n.ip));
                            crate::reach::mark_incoming(n, own);
                        } else {
                            n.take_up_pop();
                        }
                    }
                }
                // 這台永久紀錄的台灣 v6 節點一律併入（同節點池工作的做法）
                for k in st.v6.list(name) {
                    if !pool6.iter().any(|x| x.ip == k.ip) && st.pools.in_ranges(name, k.ip) {
                        let mut n = PoolNode::new(k.ip);
                        n.ms = k.node.ms;
                        n.pop = k.node.pop.as_deref().map(util::intern);
                        n.permanent = Some(true);
                        pool6.push(n);
                    }
                }
                // updatedAt、tw48、prefixes 用上游的（網段也要在官方範圍裡）；其他欄位照這台原本的
                let mut rest = st.pools.p.get(name).map(|d| d.rest.clone()).unwrap_or_default();
                if let Some(u) = e.rest.get("updatedAt").filter(|v| v.is_string()) {
                    rest.insert("updatedAt".into(), u.clone());
                }
                let in_range = |s: &str| cidr_base(s).is_some_and(|ip| st.pools.in_ranges(name, ip));
                if let Some(a) = e.rest.get("tw48").and_then(Value::as_array) {
                    let l: Vec<Value> = a.iter().filter(|v| v.as_str().is_some_and(in_range)).cloned().collect();
                    rest.insert("tw48".into(), Value::Array(l));
                }
                if let Some(m) = e.rest.get("prefixes").and_then(Value::as_object) {
                    let m: serde_json::Map<String, Value> = m
                        .iter()
                        .map(|(pop, l)| {
                            let l: Vec<Value> = l
                                .as_array()
                                .map(|a| a.iter().filter(|v| v.as_str().is_some_and(in_range)).cloned().collect())
                                .unwrap_or_default();
                            (pop.clone(), Value::Array(l))
                        })
                        .collect();
                    rest.insert("prefixes".into(), Value::Object(m));
                }
                // 合併（3.4.3）：上游的節點在前，這台自己的節點留著（每家上限照舊），自己記的壞節點也不清掉
                // （以前整個換掉：自己觀察到的壞節點紀錄被丟掉，規格 10 第 3.8 節寫的是「合併、兩邊都留著」）
                st.pools.merge_shared(name, pool4, pool6, rest, max);
                out.push((name.to_string(), kept));
            }
        }
        if let Some(b) = v6 {
            let incoming = V6Store::from_json(b, self.cfg.v6_max).map_err(|e| anyhow::anyhow!("IPv6 節點格式錯誤：{e}"))?;
            let have = incoming.provider_names();
            let mut st = self.state();
            let st = &mut *st;
            let names: Vec<&'static str> = st.pools.p.keys().copied().collect();
            for name in names {
                if !have.iter().any(|p| p == name) {
                    continue;
                }
                let list = incoming.list(name);
                let total = list.len();
                let mut keep: Vec<v6store::V6Entry> = list
                    .into_iter()
                    .filter(|e| e.ip.is_ipv6() && st.pools.in_ranges(name, e.ip))
                    .collect();
                out_of_range += total - keep.len();
                over_cap += keep.len().saturating_sub(max);
                keep.truncate(max);
                if keep.is_empty() {
                    warn!("共用的 IPv6 節點：{name} 的節點都不在官方範圍裡，保留原本的紀錄");
                    continue;
                }
                let n = keep.len();
                // 也併進目前的 IPv6 節點池（同載入時的做法）
                if let Some(d) = st.pools.p.get_mut(name) {
                    for k in &keep {
                        if !d.pool6.iter().any(|x| x.ip == k.ip) {
                            let mut p = PoolNode::new(k.ip);
                            p.ms = k.node.ms;
                            p.pop = k.node.pop.as_deref().map(util::intern);
                            p.permanent = Some(true);
                            // 上游的永久 IPv6 節點：機房也是上游量的（3.5.0 E4）
                            if self.cfg.pop_audit {
                                crate::reach::mark_incoming(&mut p, None);
                            }
                            d.pool6.push(p);
                        }
                    }
                }
                st.pools.dirty = true;
                st.pools.reach_dirty = true;
                st.v6.set_provider(name, keep);
                match out.iter_mut().find(|(p, _)| p == name) {
                    Some(x) => x.1 += n,
                    None => out.push((name.to_string(), n)),
                }
            }
        }
        if out_of_range > 0 {
            warn!("共用的 CDN 節點：{out_of_range} 個不在官方範圍裡，已丟掉");
        }
        if over_cap > 0 {
            info!("共用的 CDN 節點：{over_cap} 個超過每家 {max} 個的上限，沒有收");
        }
        Ok(out)
    }
}

/// 磁碟預算換算的筆數：用實測的「每筆實際佔多少磁碟」校正估計模型（[`Cdn::budget_limit`]）。
///
/// 每片固定的部分（模型的 1.1 KB）先扣掉，剩下的照實測換算。實測要夠多（2,000 筆以上、磁碟上 512 KB 以上）才採用；只往上調（不會因為校正而多刪）、最多到模型的 1.5 倍
/// （量錯或檔案落後記憶體時不會整個放開）。沒有實測（`disk_bytes` 是 0）就照模型
/// `cdn/` 目錄往下量幾層（`domains/`、`ranges/`、`scan/` 都在第一層）
const CDN_DIR_DEPTH: u32 = 2;

/// 一個檔案在磁碟上實際佔多少（3.5.0 F8）：有區塊數就用區塊數 × 512（`du` 的算法）；
/// 沒有（Windows）或是 0（有些壓縮型的 Flash 檔案系統、檔案內容放在 inode 裡）時用長度
pub(crate) fn alloc_bytes(len: u64, blocks: Option<u64>) -> u64 {
    match blocks {
        Some(b) if b > 0 => b.saturating_mul(512),
        _ => len,
    }
}

fn file_alloc(m: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        alloc_bytes(m.len(), Some(m.blocks()))
    }
    #[cfg(not(unix))]
    {
        // Windows 沒有區塊數：用長度（Windows 上沒有磁碟預算，只是顯示）
        alloc_bytes(m.len(), None)
    }
}

/// 目錄裡的檔案：（實際佔用，長度合計），往下 `depth` 層子目錄（目錄本身不算）
pub(crate) fn dir_usage(dir: &Path, depth: u32) -> (u64, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else { return (0, 0) };
    let mut out = (0u64, 0u64);
    for e in rd.flatten() {
        let Ok(m) = e.metadata() else { continue };
        if m.is_file() {
            out.0 = out.0.saturating_add(file_alloc(&m));
            out.1 = out.1.saturating_add(m.len());
        } else if m.is_dir() && depth > 0 {
            let (a, l) = dir_usage(&e.path(), depth - 1);
            out.0 = out.0.saturating_add(a);
            out.1 = out.1.saturating_add(l);
        }
    }
    out
}

pub(crate) fn calibrated_limit(model: usize, shards: usize, total: usize, disk_bytes: u64, budget_bytes: u64) -> usize {
    if total < db::BUDGET_MIN_ENTRIES || disk_bytes < db::BUDGET_MIN_BYTES {
        return model;
    }
    // 每片固定的部分照模型扣掉，剩下的照實測的每筆大小換算（只用比例換算的話，筆數少、固定部分佔比大時會估得太多）
    let overhead = shards as u64 * db::BUDGET_SHARD_OVERHEAD;
    let entry_bytes = disk_bytes.saturating_sub(overhead);
    if entry_bytes == 0 {
        return model;
    }
    let room = budget_bytes.saturating_sub(overhead) as u128;
    let measured = (room * total as u128 / entry_bytes as u128).min(usize::MAX as u128) as usize;
    measured.clamp(model, model.saturating_mul(3) / 2)
}

/// 內建的「不改寫 CDN 答案」服務（3.5.0 F11：時間同步、連線偵測、憑證撤銷、地震速報；`filter.protectComm` 關掉時不比對）。
/// 表在 `kuroshio_net::comm`；只在已經判斷是 CDN 的回應上呼叫，不配置、沒有鎖（使用者自己加的後綴不比對）
pub(crate) fn keep_untouched(name: &str) -> bool {
    kuroshio_net::comm::no_rewrite(name) || test_essential::matches(name)
}

pub(crate) fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// 測試專用的內建表（`*.example.com`）：內建表是真實網域，測試只用 example.com
#[cfg(test)]
pub(crate) mod test_essential {
    use std::cell::RefCell;

    thread_local! {
        static NAMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// 這個執行緒之後的 `keep_untouched()` 也把這些後綴當成「不改寫」（照樣受 `filter.protectComm` 的開關）
    pub fn set(names: &[&str]) {
        NAMES.with(|n| *n.borrow_mut() = names.iter().map(|s| s.to_string()).collect());
    }

    pub fn matches(name: &str) -> bool {
        if !kuroshio_net::comm::enabled() {
            return false;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        NAMES.with(|n| {
            n.borrow()
                .iter()
                .any(|s| name == *s || name.strip_suffix(s.as_str()).is_some_and(|p| p.ends_with('.')))
        })
    }
}

#[cfg(not(test))]
mod test_essential {
    #[inline(always)]
    pub fn matches(_: &str) -> bool {
        false
    }
}
