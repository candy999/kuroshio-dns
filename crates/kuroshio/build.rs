//! 建置時間（`KUROSHIO_BUILD_EPOCH`，Unix 秒）：判斷系統時間有沒有對時用（見 `src/clock.rs`）。
//! 有 `SOURCE_DATE_EPOCH`（可重現建置）就用它，否則用現在時間。
//! 只有這個檔或 `SOURCE_DATE_EPOCH` 變了才重新執行：平常改程式碼時建置時間不會跟著變（比較舊只會更寬鬆）。
//!
//! 配置器（3.6.1，規格 09 第 15 節）：Windows 以外、沒有開 `sysalloc` 時設 `cfg(kuroshio_mimalloc)`，
//! 程式碼裡的 `#[global_allocator]` 與 mimalloc 的選項、整理都看這一個條件（feature 不能依目標平台決定預設值）。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    println!("cargo:rustc-env=KUROSHIO_BUILD_EPOCH={epoch}");

    println!("cargo::rustc-check-cfg=cfg(kuroshio_mimalloc)");
    let windows = std::env::var_os("CARGO_CFG_WINDOWS").is_some();
    let sysalloc = std::env::var_os("CARGO_FEATURE_SYSALLOC").is_some();
    if !windows && !sysalloc {
        println!("cargo::rustc-cfg=kuroshio_mimalloc");
    }
}
