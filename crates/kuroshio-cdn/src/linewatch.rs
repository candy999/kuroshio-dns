//! 線路與服務觀測（3.8.0，規格 13）：「原本的節點」與「黑潮給的節點」在同一條線路、同一個時段各量一次，
//! 線路不穩時提早檢查、縮短答案的有效時間，確認有更好的才換。
//!
//! 好壞一律由自己量的決定；外部公開資料只會叫這裡提早檢查（[`ExtHint`]），不直接換節點

use crate::cdn::Cdn;
use crate::config::LineWatchCfg;
use serde_json::{json, Value};
use std::net::IpAddr;

/// 外部資料給的提示：只會排一次自己的確認，不改狀態
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtHint {
    /// 同一家電信有好幾台公開探測點同時出國變慢；`until` 是 Unix 秒
    IspSlow { until: u64 },
    /// 這一家的官方狀態從正常變差（`providers.rs` 的代號）
    ProviderStatus { provider: String },
}

/// 狀態檔（相對於狀態目錄；主程式讀寫，內容由 [`Cdn::linewatch_snapshot`] 給）
pub const FILE: &str = "cdn/linewatch.json";

/// 一條線在一個時段的狀態（`strip` 的字元就是這個數字）
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Slot {
    /// 沒有量到：不算可用也不算不可用
    #[default]
    NoData = 0,
    Up = 1,
    Slow = 2,
    Down = 3,
}

/// 一條路線（同一個 /24、/48 的節點）的狀態
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteState {
    #[default]
    Ok,
    /// 持續變慢，確認中（有效時間先縮短）
    Suspect,
    /// 確認變慢，但沒有更好的：留著
    Degraded,
    /// 已經換走，等它恢復
    Held,
}

/// 顯示的期間
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Day,
    Week,
    Month,
}

impl Range {
    /// `24h`、`7d`、`30d`；其他是 `None`
    pub fn parse(s: &str) -> Option<Range> {
        match s {
            "24h" => Some(Range::Day),
            "7d" => Some(Range::Week),
            "30d" => Some(Range::Month),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
        }
    }
}

/// 內建的常用服務（主程式從 `data/linewatch/sources.json` 讀進來）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineService {
    pub id: String,
    pub name: String,
    /// 主要網域；第一個是檢查用的首頁主機
    pub hosts: Vec<String>,
}

/// 最近有人用的內建服務（主程式定時給，見 [`Cdn::note_services_used`]）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUse {
    pub id: String,
    /// 最近一次有人查的時間（Unix 秒）
    pub last_used: u64,
    /// 最近一次答案裡的第一個位址（知道的話給；沒有就由這裡解析，一小時最多一次）
    pub ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct LineWatch {
    cfg: LineWatchCfg,
}

impl LineWatch {
    pub fn new(cfg: &LineWatchCfg, _trial_ttl: u32) -> LineWatch {
        LineWatch { cfg: cfg.clone() }
    }

    /// 這個節點的答案最多讓裝置記多久（正在縮短的才有值）
    pub(crate) fn ttl_cap(&self, _ip: IpAddr, _now: u64) -> Option<u32> {
        None
    }
}

impl Cdn {
    /// 內建服務的清單。啟動時、換資料檔時呼叫
    pub fn set_line_services(&self, _list: Vec<LineService>) {}

    /// 最近 24 小時有人用的內建服務。主程式大約每 10 分鐘給一次（查詢路徑不記，見規格 13）
    pub fn note_services_used(&self, _list: &[ServiceUse]) {}

    /// 外部資料的提示（[`ExtHint`]）
    pub fn linewatch_hint(&self, _hint: ExtHint) {}

    /// 公開的那一份：從頭組，不含位址、網段、沒達到門檻的網站名稱。`shown(服務代號)`＝達到匿名門檻
    pub fn linewatch_public(&self, _range: Range, _shown: &dyn Fn(&str) -> bool) -> Value {
        json!({ "enabled": false })
    }

    /// 後台的那一份（要登入）
    pub fn linewatch_admin(&self, _range: Range) -> Value {
        json!({ "enabled": false })
    }

    /// `/api/status` 的 `linewatch`
    pub fn linewatch_status(&self) -> Value {
        json!({ "enabled": self.state().lw.cfg.enabled })
    }

    /// [`FILE`] 的內容
    pub fn linewatch_snapshot(&self) -> Vec<u8> {
        b"{\"v\":1}".to_vec()
    }

    /// 啟動時讀回；不認得的版本、壞掉的內容整份不用
    pub fn linewatch_restore(&self, _bytes: &[u8]) {}

    /// 記憶體壓力到 Critical：放掉只給圖表用的明細（時段狀態與歷史留著）
    pub fn linewatch_release_memory(&self) {}
}
