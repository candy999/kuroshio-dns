//! 線路與服務觀測（3.8.0，規格 13）：「原本的節點」與「黑潮給的節點」在同一條線路、同一個時段各量一次，
//! 線路不穩時提早檢查、縮短答案的有效時間，確認有更好的才換。
//!
//! 好壞一律由自己量的決定；外部公開資料只會叫這裡提早檢查（[`ExtHint`]），不直接換節點

/// 外部資料給的提示：只會排一次自己的確認，不改狀態
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtHint {
    /// 同一家電信有好幾台公開探測點同時出國變慢；`until` 是 Unix 秒
    IspSlow { until: u64 },
    /// 這一家的官方狀態從正常變差（`providers.rs` 的代號）
    ProviderStatus { provider: String },
}
