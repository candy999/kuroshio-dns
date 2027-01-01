//! 線路與服務觀測（3.8.0，規格 13）裡屬於主程式的部分：讀外部公開資料。
//!
//! 量測、預警與換節點在 `kuroshio_cdn::linewatch`；這裡只把外部資料變成畫面上的參考數字與
//! [`ExtHint`](kuroshio_cdn::linewatch::ExtHint)（叫那一邊提早檢查，不直接換節點）

pub mod ext;

pub use ext::{ExtConfig, ExtState};
