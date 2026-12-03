//! 配置器（規格 09 第 15 節）。3.6.1 起 Windows 以外（Linux、OpenWrt、Padavan、Docker）預設用 mimalloc
//! （`cfg(kuroshio_mimalloc)`，由 build.rs 依目標平台與 `sysalloc` 決定）；Windows 與 `--features sysalloc`
//! 用系統內建的配置器，這裡全部是空的：[`ACTIVE`] 是 false，[`configure`] 什麼都不做，[`collect`] 不呼叫任何東西。
//!
//! - **不用透明大頁**（[`configure`]）：mimalloc 一次向系統保留一大塊位址（64 位元 1 GiB、32 位元 128 MiB），
//!   核心開著透明大頁時，碰到一點就給 2 MB 的大頁：x86_64 實測一開機就多 16 MB。編譯時用 libmimalloc-sys 的 `no_thp`
//!   （不要求大頁），啟動時再用 `prctl(PR_SET_THP_DISABLE)` 關掉這個行程的大頁（核心設成 `always` 時也不給）。
//!   使用者自己設了環境變數 `MIMALLOC_ALLOW_THP` 時照他的（不呼叫 `prctl`）。MIPS 沒有透明大頁，不受影響。
//! - **較快歸還空頁**（[`configure`]，啟動時、還沒有其他執行緒之前呼叫）：mimalloc 把整頁空出來的記憶體排進
//!   「延遲歸還」，預設 1 秒後、而且要等之後某個執行緒再配置／釋放整頁時才真的還給系統；閒置的時候就一直留著
//!   （3.5.1 壓測：閒置時不還）。實體記憶體 ≤ 256 MB 的機器縮短成 10 ms（幾乎立刻歸還；設成 0 時每次整頁空出來都要呼叫一次系統，
//!   大量進出時可能拖慢查詢），其他縮短成 100 ms。閒置時留著的由記憶體控制定時整理。
//!   使用者自己設了環境變數 `MIMALLOC_PURGE_DELAY` 時照他的。
//! - **整理**（[`collect`]）：`mi_collect(true)`，把這個執行緒手上的空頁與所有排隊中的延遲歸還一次做完。
//!   只在記憶體控制（背景工作）裡呼叫，不在查詢路徑上。
//! - **留著多少**：mimalloc 沒有便宜又不必停下其他執行緒的「已配置、正在用」的總量（正式建置不維護 `malloc` 的統計），
//!   所以「配置器留著、沒在用的」由記憶體控制用整理前後的量測估計（見 `memgov::allocator_retained`）。

/// 這個執行檔用的是不是 mimalloc（3.6.1 起 Windows 以外預設是；`--features sysalloc` 不是）
pub const ACTIVE: bool = cfg!(kuroshio_mimalloc);

// `--features sysalloc` 時用不到 mimalloc，但相依還在（feature 不能依目標平台決定預設值，見 Cargo.toml）：
// 明確標成不用，免得 Cargo 警告「unused dependency」。沒有呼叫任何東西，C 程式不會連結進來
#[cfg(all(not(windows), not(kuroshio_mimalloc)))]
use {libmimalloc_sys as _, mimalloc as _};

/// 配置器的名稱（`/api/status.memory.allocator.name`）
pub const NAME: &str = if ACTIVE { "mimalloc" } else { "system" };

/// 實體記憶體不超過這麼多的機器：空頁幾乎立刻還給系統（[`SMALL_PURGE_DELAY_MS`]）
pub const SMALL_MEM: u64 = 256 << 20;

/// 其他機器的延遲歸還時間（毫秒；mimalloc 3.3 預設 1000）
pub const PURGE_DELAY_MS: i64 = 100;

/// 小機器的延遲歸還時間（毫秒）：0 會讓每次整頁空出來都呼叫一次系統，MT7621 上可能拖慢查詢
pub const SMALL_PURGE_DELAY_MS: i64 = 10;

/// 依實體記憶體決定 mimalloc 的 `purge_delay`（毫秒）。量不到實體記憶體時照一般機器
pub fn purge_delay_for(total: Option<u64>) -> i64 {
    match total {
        Some(t) if t > 0 && t <= SMALL_MEM => SMALL_PURGE_DELAY_MS,
        _ => PURGE_DELAY_MS,
    }
}

/// [`configure`] 寫下的說明（啟動日誌用）
static DESCRIPTION: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// 啟動時設定配置器（只有 mimalloc 做事；第二次呼叫不再改）。`mi_option_set` 不是執行緒安全的：
/// 要在建立其他執行緒之前呼叫（`main` 的第一行）。說明留給啟動日誌（[`description`]）
pub fn configure() {
    if DESCRIPTION.get().is_some() {
        return;
    }
    #[cfg(kuroshio_mimalloc)]
    {
        let thp = mi::disable_thp();
        let delay = if std::env::var_os("MIMALLOC_PURGE_DELAY").is_some() {
            format!("空頁延遲歸還 {} ms（照環境變數 MIMALLOC_PURGE_DELAY）", mi::purge_delay())
        } else {
            let total = crate::sysinfo::mem_bytes().0;
            let delay = purge_delay_for(total);
            mi::set_purge_delay(delay);
            match total.map(|t| t.saturating_add(1 << 19) >> 20) {
                Some(m) if delay == SMALL_PURGE_DELAY_MS => format!("實體記憶體 {m} MB ≤ 256 MB，空頁 {delay} ms 後就還給系統"),
                Some(m) => format!("實體記憶體 {m} MB，空頁 {delay} ms 後還給系統"),
                None => format!("量不到實體記憶體，空頁 {delay} ms 後還給系統"),
            }
        };
        let _ = DESCRIPTION.set(format!("配置器：mimalloc，{delay}{thp}"));
    }
    // 自己用 `--features sysalloc` 編的對照版（Windows 本來就是系統的，不多寫）
    #[cfg(all(not(kuroshio_mimalloc), not(windows)))]
    {
        let _ = DESCRIPTION.set("配置器：系統內建（--features sysalloc 編的對照版）".to_string());
    }
}

/// 啟動日誌的一行說明（[`configure`] 之後；Windows 是 None）
pub fn description() -> Option<&'static str> {
    DESCRIPTION.get().map(String::as_str)
}

/// 整理一次：把空出來的記憶體還給系統（mimalloc：`mi_collect(true)`；系統的配置器什麼都不做）。
/// 只在背景工作裡呼叫（記憶體控制讓出之後、`kuroshio notify trim`），不在查詢路徑上
pub fn collect() {
    #[cfg(kuroshio_mimalloc)]
    mi::collect();
}

/// 目前的延遲歸還時間（毫秒；系統的配置器是 None）
pub fn purge_delay_ms() -> Option<i64> {
    #[cfg(kuroshio_mimalloc)]
    {
        Some(mi::purge_delay())
    }
    #[cfg(not(kuroshio_mimalloc))]
    {
        None
    }
}

#[cfg(kuroshio_mimalloc)]
mod mi {
    use libmimalloc_sys as sys;

    /// `mi_option_purge_delay`：mimalloc 2.x 與 3.x 的 `mimalloc.h` 都是 15（libmimalloc-sys 沒有匯出這個常數）
    const OPTION_PURGE_DELAY: sys::mi_option_t = 15;

    pub fn set_purge_delay(ms: i64) {
        let v = ms.clamp(-1, i32::MAX as i64) as std::os::raw::c_long;
        // SAFETY: 只改 mimalloc 的一個數字選項；啟動時、其他執行緒還沒建立前呼叫（[`super::configure`]）
        unsafe { sys::mi_option_set(OPTION_PURGE_DELAY, v) }
    }

    pub fn purge_delay() -> i64 {
        // SAFETY: 只讀選項的值（mimalloc 自己在每個執行緒的配置路徑上也這樣讀）
        unsafe { sys::mi_option_get(OPTION_PURGE_DELAY) as i64 }
    }

    pub fn collect() {
        // SAFETY: mi_collect 只整理 mimalloc 自己的空頁與排隊中的歸還，任何執行緒都可以呼叫
        unsafe { sys::mi_collect(true) }
    }

    /// 關掉這個行程的透明大頁（Linux）。回傳給啟動日誌接在後面的說明（沒做什麼時是空字串）。
    /// 核心沒有透明大頁（MIPS 等 32 位元的路由器、Padavan 的 3.4 核心）或設成 `never` 時不呼叫。
    /// 設定會繼承給子程序（每日評測的子程序也是黑潮自己），`execve`（原地重新啟動）之後照樣有效
    pub fn disable_thp() -> &'static str {
        if std::env::var_os("MIMALLOC_ALLOW_THP").is_some() {
            return "；透明大頁照環境變數 MIMALLOC_ALLOW_THP";
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            match std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled") {
                Err(_) => return "",
                Ok(s) if s.contains("[never]") => return "",
                Ok(_) => {}
            }
            // SAFETY: PR_SET_THP_DISABLE 只設定這個行程的旗標，不碰任何記憶體；失敗（很舊的核心）時照舊執行
            let r = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) };
            if r != 0 {
                return "；關不掉透明大頁（prctl 失敗），可能多用幾 MB";
            }
        }
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_machines_return_pages_quickly() {
        assert_eq!(purge_delay_for(Some(128 << 20)), SMALL_PURGE_DELAY_MS);
        assert_eq!(purge_delay_for(Some(SMALL_MEM)), SMALL_PURGE_DELAY_MS, "256 MB 也算小機器");
        assert_eq!(purge_delay_for(Some(SMALL_MEM + (1 << 20))), PURGE_DELAY_MS);
        assert_eq!(purge_delay_for(Some(512 << 20)), PURGE_DELAY_MS);
        assert_eq!(purge_delay_for(Some(16 << 30)), PURGE_DELAY_MS);
        // 量不到（或是 0）照一般機器：不在不知道的時候換成最耗 CPU 的設定
        assert_eq!(purge_delay_for(None), PURGE_DELAY_MS);
        assert_eq!(purge_delay_for(Some(0)), PURGE_DELAY_MS);
    }

    #[test]
    fn default_allocator_by_platform() {
        // 3.6.1：Windows 以外預設 mimalloc，`--features sysalloc` 與 Windows 是系統的
        let want = !cfg!(windows) && !cfg!(feature = "sysalloc");
        assert_eq!(ACTIVE, want);
        assert_eq!(NAME, if want { "mimalloc" } else { "system" });
    }

    #[cfg(not(kuroshio_mimalloc))]
    #[test]
    fn system_allocator_does_nothing() {
        configure();
        if cfg!(windows) {
            assert!(description().is_none(), "Windows 照 3.6.0，不多寫一行");
        } else {
            assert!(description().unwrap().contains("sysalloc"), "{:?}", description());
        }
        assert!(purge_delay_ms().is_none());
        collect();
    }

    /// 同一個測試裡做：configure 也會改 purge_delay，分成兩個測試會互相干擾
    #[cfg(kuroshio_mimalloc)]
    #[test]
    fn configure_and_purge_delay_option_round_trips() {
        configure();
        let d = description().unwrap();
        assert!(d.starts_with("配置器：mimalloc，"), "{d}");
        assert!(!d.contains("實驗"), "3.6.1 起是預設，不再寫實驗版：{d}");
        let old = mi::purge_delay();
        mi::set_purge_delay(0);
        assert_eq!(purge_delay_ms(), Some(0));
        mi::set_purge_delay(PURGE_DELAY_MS);
        assert_eq!(purge_delay_ms(), Some(PURGE_DELAY_MS));
        mi::set_purge_delay(old);
        // 整理不會出錯（測試的行程不是用 mimalloc 配置，但 mimalloc 的整理照樣可以呼叫）
        collect();
    }
}
