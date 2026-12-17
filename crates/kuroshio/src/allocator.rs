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
//! - **大工作做完的執行緒自己整理**（[`collect_thread`]，3.6.1）：`mi_collect` 只整理呼叫它的那一條，
//!   建過濾清單、讀快照這類工作放掉的頁留在做那件事的執行緒手上，所以在那條執行緒上、工作結束時呼叫一次。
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
        let can = mi::madvise_works();
        let _ = CAN_RETURN.set(can);
        let delay = if can {
            delay
        } else {
            // 還不回去：不要每次整頁空出來都試一次（每次都失敗，白花 CPU；CR6608 一開機就失敗 3,961 次）
            mi::set_purge_delay(-1);
            "核心沒有 madvise，空頁不歸還".to_string()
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

/// 配置器能不能把空出來的記憶體還給系統（[`configure`] 時試一次；3.6.6）。mimalloc 歸還空頁只用 `madvise`：
/// 核心沒有這個系統呼叫（韌體關掉 `CONFIG_ADVISE_SYSCALLS`，padavan 各機型的核心設定都是這樣）時一律失敗，
/// 讓出記憶體後 RSS 不會下降。系統的配置器、還沒試過時當成可以
static CAN_RETURN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// 配置器能不能把空出來的記憶體還給系統（`memory.allocator.canReturnMemory`）
pub fn can_return_memory() -> bool {
    CAN_RETURN.get().copied().unwrap_or(true)
}

/// 還不回系統時的提醒（啟動日誌、`/api/status` 的 `warnings`）
pub fn return_warning() -> Option<&'static str> {
    (!can_return_memory()).then_some(RETURN_WARNING)
}

/// [`return_warning`] 的內容
pub const RETURN_WARNING: &str = "記憶體還不回系統：這個核心沒有 madvise 系統呼叫（韌體的核心設定關掉了 CONFIG_ADVISE_SYSCALLS），\
     配置器沒辦法把空出來的記憶體還給系統。讓出記憶體後 RSS 不會下降，空出來的只會留在黑潮裡重複使用。\
     請韌體開啟這個核心選項（見 PORTING.md 第 1 節）";

/// 整理一次：把空出來的記憶體還給系統（mimalloc：`mi_collect(true)`；系統的配置器什麼都不做）。
/// 只在背景工作裡呼叫（記憶體控制讓出之後、`kuroshio notify trim`），不在查詢路徑上
pub fn collect() {
    #[cfg(kuroshio_mimalloc)]
    if can_return_memory() {
        mi::collect();
    }
}

/// 整理目前這條執行緒放掉的記憶體還給系統（3.6.1 D3；mimalloc：`mi_collect(true)`，系統的配置器什麼都不做）。
///
/// mimalloc 每條執行緒有自己的頁，`mi_collect` 只整理呼叫它的那一條（[`collect`] 在記憶體控制的執行緒上）：
/// 下載、解壓、建置過濾清單、讀快照與 CDN 網域資料庫這類「一次配置很多、做完就放掉」的工作，
/// 放掉的頁留在做那件事的執行緒手上。所以在**工作結束的同一條執行緒上**呼叫一次（`what` 是日誌用的工作名稱）。
/// 不在查詢路徑上、不在迴圈裡每筆呼叫。前後各讀一次 RSS（`/proc/self/statm`）量效果：
/// 還了 1 MB 以上記一行 info；量到的累計在 [`thread_released_bytes`]（`memory.allocator.threadReleasedTotalBytes`）
pub fn collect_thread(what: &str) {
    #[cfg(kuroshio_mimalloc)]
    if can_return_memory() {
        // tokio 的工作執行緒（下載、轉交在那裡做）下次閒下來時也各自整理一次（[`on_worker_park`]）
        IDLE_COLLECT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        THREAD_COLLECTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let before = crate::sysinfo::rss_bytes();
        mi::collect();
        let after = crate::sysinfo::rss_bytes();
        if let (Some(b), Some(a)) = (before, after) {
            let freed = b.saturating_sub(a);
            note_thread_released(freed);
            if freed >= THREAD_LOG_BYTES {
                tracing::info!("配置器：{what}做完，這條執行緒整理後還給系統約 {} KB", freed / 1024);
            } else {
                tracing::debug!("配置器：{what}做完，這條執行緒整理後還給系統約 {} KB", freed / 1024);
            }
        }
    }
    #[cfg(not(kuroshio_mimalloc))]
    let _ = what;
}

/// 要求工作執行緒閒下來時整理的次數（[`collect_thread`] 每次加一；32 位元，繞回也沒關係：只比「跟上次看到的一不一樣」）
#[cfg(kuroshio_mimalloc)]
static IDLE_COLLECT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(kuroshio_mimalloc)]
std::thread_local! {
    /// 這條工作執行緒上一次整理時看到的 [`IDLE_COLLECT`]
    static IDLE_SEEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// tokio 工作執行緒要睡的時候（`on_thread_park`，沒有工作可做時；3.6.1）：上一次之後有大工作做完（[`collect_thread`]），
/// 就整理這條執行緒一次。下載過濾清單這類非同步的工作在工作執行緒上配置、做完放掉，`collect_thread` 只整理得到
/// 剛好跑在上面的那一條。平常只多一次原子讀取與一次執行緒區域變數的比較（不配置、不拿鎖、不呼叫系統）；
/// 每次要求每條工作執行緒最多整理一次。系統的配置器什麼都不做
pub fn on_worker_park() {
    #[cfg(kuroshio_mimalloc)]
    {
        // 還不回系統時 collect_thread 不會要求，IDLE_COLLECT 不會變
        let want = IDLE_COLLECT.load(std::sync::atomic::Ordering::Relaxed);
        IDLE_SEEN.with(|seen| {
            if seen.get() != want {
                seen.set(want);
                mi::collect();
            }
        });
    }
}

/// [`collect_thread`] 還了這麼多以上才記 info（其他記 debug，不洗版）
pub const THREAD_LOG_BYTES: u64 = 1 << 20;

/// [`collect_thread`] 量到還給系統的累計（KB；32 位元 MIPS 沒有 64 位元原子操作，KB 的 u32 最多約 4 TB）
static THREAD_RELEASED_KB: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg_attr(not(kuroshio_mimalloc), allow(dead_code))]
fn note_thread_released(bytes: u64) {
    use std::sync::atomic::Ordering;
    let kb = (bytes / 1024).min(u32::MAX as u64) as u32;
    if kb > 0 {
        // 不會到上限；到了就停在上限（不繞回 0）
        let _ = THREAD_RELEASED_KB.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_add(kb)));
    }
}

/// [`collect_thread`] 呼叫了幾次（3.6.3：3.6.2 D3 上 `threadReleasedTotalBytes` 一直是 0、日誌也沒有整理的紀錄，
/// 分不出是沒有呼叫還是每次都還不了；還不到 1 MB 只記 debug）。32 位元，繞回也沒關係（只是診斷用的計數）
static THREAD_COLLECTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// [`collect_thread`] 呼叫了幾次（`memory.allocator.threadCollects`；系統的配置器是 0）
pub fn thread_collects() -> u32 {
    THREAD_COLLECTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// 執行緒自己整理（[`collect_thread`]）量到還給系統的累計（bytes）
pub fn thread_released_bytes() -> u64 {
    u64::from(THREAD_RELEASED_KB.load(std::sync::atomic::Ordering::Relaxed)) * 1024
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

/// `prctl(PR_SET_THP_DISABLE)` 失敗時接在啟動日誌後面的說明（3.6.2）。EINVAL／ENOSYS 是這個核心或環境不支援
/// （例如 CI 用的 QEMU user-mode：讀到的透明大頁設定是主機的檔案，但 QEMU 不支援這個 prctl），不是出錯
#[cfg(all(any(target_os = "linux", target_os = "android"), any(kuroshio_mimalloc, test)))]
fn thp_fail_note(errno: Option<i32>) -> &'static str {
    match errno {
        Some(libc::EINVAL) | Some(libc::ENOSYS) => "；這個核心或環境不支援關掉透明大頁，略過",
        _ => "；關不掉透明大頁（prctl 失敗），可能多用幾 MB",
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

    /// 核心有沒有 `madvise`：配一頁、`MADV_DONTNEED` 一次、放掉。只有回 ENOSYS（沒有這個系統呼叫）才算沒有；
    /// 其他錯誤（不太可能）當成有，不誤報
    pub fn madvise_works() -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            const LEN: usize = 4096;
            // SAFETY: 自己 mmap 一頁私有匿名記憶體，只對這一頁 madvise，最後 munmap；不碰其他記憶體
            unsafe {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    LEN,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if p == libc::MAP_FAILED {
                    return true;
                }
                let r = libc::madvise(p, LEN, libc::MADV_DONTNEED);
                let errno = std::io::Error::last_os_error().raw_os_error();
                libc::munmap(p, LEN);
                !(r != 0 && errno == Some(libc::ENOSYS))
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            true
        }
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
                return super::thp_fail_note(std::io::Error::last_os_error().raw_os_error());
            }
        }
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.6.6：一般的核心有 madvise，不提醒（padavan 關掉 CONFIG_ADVISE_SYSCALLS 的才會）
    #[test]
    fn madvise_is_available_here() {
        configure();
        assert!(can_return_memory());
        assert!(return_warning().is_none());
        #[cfg(kuroshio_mimalloc)]
        assert!(mi::madvise_works());
        assert!(RETURN_WARNING.contains("CONFIG_ADVISE_SYSCALLS"));
    }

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

    /// 3.6.2：QEMU user-mode（CI 的 aarch64、mipsel）不支援 PR_SET_THP_DISABLE，回 EINVAL：說不支援、略過，不說失敗
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn thp_unsupported_is_not_a_failure() {
        for errno in [libc::EINVAL, libc::ENOSYS] {
            let note = thp_fail_note(Some(errno));
            assert!(note.contains("不支援") && !note.contains("失敗"), "{note}");
        }
        assert!(thp_fail_note(Some(libc::EPERM)).contains("prctl 失敗"));
        assert!(thp_fail_note(None).contains("prctl 失敗"));
    }

    /// 3.6.1：執行緒自己整理的累計（KB 的 u32，不用 64 位元原子操作）；整理、工作執行緒閒下來的整理呼叫幾次都不會出錯
    #[test]
    fn thread_collect_is_counted_and_harmless() {
        let before = thread_released_bytes();
        note_thread_released(3 << 20);
        note_thread_released(512);
        assert!(thread_released_bytes() >= before + (3 << 20), "未滿 1 KB 的不算，其他照加");
        let calls = thread_collects();
        collect_thread("測試");
        on_worker_park();
        on_worker_park();
        assert!(thread_released_bytes() >= before + (3 << 20));
        // 3.6.3 診斷：呼叫次數（只有 mimalloc 會算）
        assert_eq!(thread_collects() > calls, ACTIVE, "mimalloc 時算一次，系統的配置器不算");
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
