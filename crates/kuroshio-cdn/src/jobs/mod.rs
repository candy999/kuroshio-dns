//! CDN 背景工作（對齊 2.x `jobs/cdn-ranges.js`、`jobs/cdn-scan.js`、`jobs/cdn-pool.js`），由外層排程：
//!
//! | 工作 | 2.x 預設 | 輸出 |
//! |---|---|---|
//! | `ranges::run` | 每週日 03:10 | `state/cdn/ranges/<cdn>-ipv4.txt`、`-ipv6.txt`、`.done`（內容沒變不寫） |
//! | `scan::run` | 每週日 03:20（記憶體吃緊時延後） | `state/cdn/scan/<cdn>-ipv4-TW/Global/Dead.txt`、`.done`（內容沒變不寫） |
//! | `recheck::run` | 3.8.1：每天 04:45、21:10 | 自己收集的節點（快照由外層寫） |
//! | `pool::run` | 每天 05:30、節點不足時 | 直接換掉記憶體裡的節點池（快照由外層寫） |
//!
//! 範圍與分類檔每週才變一次，直接寫檔（先比對內容、暫存檔 + 改名）；寫完會通知 `Cdn` 重新讀取。

pub mod linegate;
pub mod pool;
pub mod ranges;
pub mod recheck;
pub mod scan;

use crate::cdn::Cdn;
use crate::config::JobsConfig;
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// 檢查點掛勾：工作每做完一小段就呼叫並等它結束。外層（排程器）在這裡讓出 CPU，
/// 系統吃緊（例如記憶體不足）時一直等到恢復才回來；沒有掛勾就直接繼續
pub type Checkpoint = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// 工作的執行環境
pub struct JobCtx {
    /// 完整設定（`cdn`、`scan`、`pool` 區塊）
    pub cfg: Value,
    /// 共用的 CDN 狀態（路徑、網路、節點池、永久 IPv6 節點、候選 IP）
    pub cdn: Arc<Cdn>,
    /// 只跑某一家（2.x 的命令列參數）
    pub only: Option<String>,
    /// 檢查點掛勾（由排程器接進來；單元測試、命令列沒有）
    pub checkpoint: Option<Checkpoint>,
    /// 有優先的工作在等（3.5.0：手動觸發的）：網段分類在「一家 CDN 掃完」的邊界讓出。None 不讓出
    pub yield_check: Option<YieldCheck>,
    /// 網段分類續跑時跳過的 CDN（讓出之前已經掃完的那幾家）
    pub scan_skip: Vec<String>,
    /// 線路守門（3.7.3）：量測的快慢
    pub gate: Arc<linegate::LineGate>,
}

/// 「要不要讓出」的檢查（由排程器接進來）
pub type YieldCheck = Arc<dyn Fn() -> bool + Send + Sync>;

impl JobCtx {
    pub fn new(cfg: Value, cdn: Arc<Cdn>) -> JobCtx {
        JobCtx {
            gate: linegate::LineGate::new(cdn.net().clone()),
            cfg,
            cdn,
            only: None,
            checkpoint: None,
            yield_check: None,
            scan_skip: Vec::new(),
        }
    }

    /// 接上「要不要讓出」的檢查（網段分類用）
    pub fn with_yield_check(mut self, f: YieldCheck) -> JobCtx {
        self.yield_check = Some(f);
        self
    }

    /// 開始量線路的延遲：最多 3 家 CDN 各拿一個目前在用的 IPv4 台灣節點當標準
    pub(crate) async fn watch_line(&self, job: &'static str, per_sec: u32) -> linegate::Watching {
        let targets: Vec<(std::net::IpAddr, f64)> = {
            let st = self.cdn.state();
            crate::providers::PROVIDERS
                .iter()
                .filter_map(|p| st.pools.first_v4(p.name))
                .take(3)
                .collect()
        };
        self.gate.watch(job, per_sec, targets).await
    }

    /// 有優先的工作在等
    pub(crate) fn should_yield(&self) -> bool {
        self.yield_check.as_ref().is_some_and(|f| f())
    }

    /// 接上檢查點掛勾
    pub fn with_checkpoint(mut self, f: Checkpoint) -> JobCtx {
        self.checkpoint = Some(f);
        self
    }

    /// 做完一小段：有掛勾就交給它（系統吃緊時在這裡暫停），沒有就直接繼續
    pub(crate) async fn checkpoint(&self) {
        if let Some(f) = &self.checkpoint {
            f().await;
        }
    }

    pub fn jobs_cfg(&self) -> JobsConfig {
        JobsConfig::from_value(&self.cfg)
    }

    /// 這次要處理的 CDN（設定有啟用、而且符合 `only`）
    pub(crate) fn wants(&self, name: &str) -> bool {
        self.cdn.cfg.provider(name).map(|p| p.enabled).unwrap_or(false) && self.only.as_deref().map(|o| o == name).unwrap_or(true)
    }
}

/// 簡單的偽亂數（抽樣用，不需要密碼學等級）
pub(crate) struct Rng(u64);

impl Rng {
    pub fn new() -> Rng {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        Rng(t | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// 0..n
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
}

/// 清單檔裡的 IPv4 CIDR（數字開頭的行）
pub(crate) fn v4_lines(text: Option<String>) -> Vec<String> {
    crate::util::read_list(&text.unwrap_or_default())
        .into_iter()
        .filter(|l| l.as_bytes().first().map(|c| c.is_ascii_digit()).unwrap_or(false))
        .collect()
}
