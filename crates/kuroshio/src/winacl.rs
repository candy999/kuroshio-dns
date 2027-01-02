//! Windows：預設資料夾 `%ProgramData%\kuroshio` 的讀取權限（3.7.2，規格 07 第 1.3 節）
//!
//! `%ProgramData%` 底下的新資料夾，預設讓這台電腦的每個帳號都能讀、也能在裡面新增檔案。
//! 這裡放著設定（可能有 API Token）、除錯金鑰、社群金鑰、憑證，所以收緊成只有系統與系統管理員。
//!
//! - 只動預設位置；攜帶版、`-c` 或 `system.persistDir` 指到別處的資料夾都不動。
//! - 以系統管理員（含服務的 SYSTEM）執行時才做；一般權限執行時什麼都不改。
//! - **只做一次**：已經收緊過（不繼承上層、擁有者可信任）就不再碰，使用者之後自己用 `icacls` 加的權限會留著。
//!   `service install` 例外，每次都重新收緊。
//! - cmd 執行時另外留給目前的使用者，之後改用一般權限執行照樣能用。
//! - 裡面原有的檔案一併處理（連擁有者一起改，不然原本的擁有者隨時能把權限改回來）；
//!   捷徑類的項目（junction、符號連結）不跟進去，避免改到別的地方的檔案。
//! - 失敗只記警告，不影響啟動。

use std::path::Path;

/// 誰在執行
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// 主控台執行（`kuroshio run`）
    Cmd,
    /// Windows 服務啟動
    Service,
    /// `service install`：不管之前收緊過沒有，都重新來一次
    Install,
}

/// 收緊的結果
#[derive(Debug, Default)]
pub struct Report {
    /// 處理了幾個項目
    pub changed: usize,
    /// 處理失敗的（路徑：原因），最多記 [`LIST_MAX`] 個
    pub failed: Vec<String>,
    pub failed_total: usize,
    /// 原本屬於別的帳號的檔案：可能是別人先放進來的，要使用者看一眼
    pub foreign: Vec<String>,
    pub foreign_total: usize,
}

#[cfg(any(windows, test))]
const LIST_MAX: usize = 5;
/// 最多處理幾個項目、幾層（正常只有幾十個檔案、三層）
#[cfg(windows)]
const ENTRIES_MAX: usize = 20_000;
#[cfg(windows)]
const DEPTH_MAX: usize = 16;

#[cfg(any(windows, test))]
impl Report {
    fn fail(&mut self, p: &Path, e: impl std::fmt::Display) {
        self.failed_total += 1;
        if self.failed.len() < LIST_MAX {
            self.failed.push(format!("{}：{e}", p.display()));
        }
    }

    fn foreign(&mut self, p: &Path) {
        self.foreign_total += 1;
        if self.foreign.len() < LIST_MAX {
            self.foreign.push(p.display().to_string());
        }
    }
}

impl Report {
    /// 給人看的說明：（是不是警告, 內容）
    pub fn lines(&self, dir: &Path) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        if self.changed > 0 {
            out.push((
                false,
                format!(
                    "已收緊 {} 的權限（{} 個項目）：其他使用者不能再讀設定、金鑰，也不能在裡面新增檔案",
                    dir.display(),
                    self.changed
                ),
            ));
        }
        let more = |shown: usize, total: usize| {
            if total > shown {
                format!("……共 {total} 個")
            } else {
                String::new()
            }
        };
        if self.foreign_total > 0 {
            out.push((
                true,
                format!(
                    "{} 裡有不是系統管理員建立的檔案或連結，請確認內容是你自己放的（尤其是 config.json）：{}{}",
                    dir.display(),
                    self.foreign.join("、"),
                    more(self.foreign.len(), self.foreign_total)
                ),
            ));
        }
        if self.failed_total > 0 {
            out.push((
                true,
                format!(
                    "有檔案的權限沒有收緊，這台電腦的其他使用者可能讀得到：{}{}",
                    self.failed.join("；"),
                    more(self.failed.len(), self.failed_total)
                ),
            ));
        }
        out
    }
}

/// `p` 是不是 `dir` 或在它底下。Windows 的路徑不分大小寫，也可能帶 `\\?\` 前綴、用 `/` 分隔；有 `..` 的一律不算
#[cfg(any(windows, test))]
fn under(dir: &str, p: &str) -> bool {
    let norm = |s: &str| {
        let s = s.replace('/', "\\").to_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\').to_string()
    };
    let (d, p) = (norm(dir), norm(p));
    !d.is_empty() && !p.split('\\').any(|c| c == "..") && (p == d || p.strip_prefix(&d).is_some_and(|r| r.starts_with('\\')))
}

/// SDDL 的擁有者（`O:` 到下一段 `G:`／`D:`／`S:`）
#[cfg(any(windows, test))]
fn owner_of(sddl: &str) -> Option<&str> {
    let s = sddl.strip_prefix("O:")?;
    // SID 只有大寫字母、數字與 `-`，下一段的標籤是「一個字母加冒號」
    let end = s.find(':').map(|i| i.saturating_sub(1)).unwrap_or(s.len());
    Some(&s[..end])
}

/// 擁有者是系統或系統管理員（`LA`：這台電腦內建的 Administrator 帳號）
#[cfg(any(windows, test))]
fn trusted_owner(sddl: &str) -> bool {
    matches!(owner_of(sddl), Some("SY" | "BA" | "LA" | "S-1-5-18" | "S-1-5-32-544"))
}

/// 資料夾已經收緊過：不繼承上層的權限，擁有者也可信任
#[cfg(any(windows, test))]
fn settled(sddl: &str) -> bool {
    let flags = sddl.find("D:").map(|i| &sddl[i + 2..]).unwrap_or("");
    let flags = &flags[..flags.find('(').unwrap_or(flags.len())];
    // 旗標是 P、AR、AI 的組合；NO_ACCESS_CONTROL（沒有 DACL＝誰都能用）不算收緊
    trusted_owner(sddl) && flags != "NO_ACCESS_CONTROL" && flags.contains('P')
}

/// 要套用的權限：擁有者改成 Administrators；SYSTEM、Administrators（與 `user`）完整控制
#[cfg(any(windows, test))]
fn target_sddl(kind: Kind, user: Option<&str>) -> String {
    let (flags, ace) = match kind {
        Kind::Root => ("PAI", "OICI"),
        Kind::Dir => ("ARAI", "OICIID"),
        Kind::File => ("ARAI", "ID"),
    };
    let mut s = format!("O:BAD:{flags}");
    for sid in ["SY", "BA"].into_iter().chain(user) {
        s.push_str(&format!("(A;{ace};FA;;;{sid})"));
    }
    s
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Root,
    Dir,
    File,
}

/// 用到預設資料夾時收緊它（`used`：設定檔與快照目錄的位置）。沒有事要做時是 None
#[cfg(not(windows))]
pub fn secure(_used: &[&Path], _who: Who) -> Option<(std::path::PathBuf, Report)> {
    None
}

#[cfg(windows)]
pub use imp::secure;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::io::{Error, Result};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, LUID};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetKernelObjectSecurity, GetTokenInformation, LookupPrivilegeValueW, SetKernelObjectSecurity,
        TokenElevation, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const PARTS: u32 = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    pub fn secure(used: &[&Path], who: Who) -> Option<(PathBuf, Report)> {
        let dir = crate::app::program_data_dir();
        let text = dir.to_string_lossy();
        if crate::app::portable_dir().is_some() || !used.iter().any(|p| under(&text, &p.to_string_lossy())) {
            return None;
        }
        let token = Token::open()?;
        if !token.elevated() {
            return None;
        }
        // 還沒有這個資料夾：先建好再收緊，不要等之後寫檔時才用預設權限建立
        if let Err(e) = std::fs::create_dir_all(&dir) {
            let mut r = Report::default();
            r.fail(&dir, e);
            return Some((dir, r));
        }
        let user = if who == Who::Cmd {
            token.user().filter(|u| u != "S-1-5-18")
        } else {
            None
        };
        // 原本的擁有者把系統管理員的權限拿掉時，要這個特權才打得開；做完就關掉
        token.restore_privilege(true);
        let r = tighten(&dir, user.as_deref(), who == Who::Install);
        token.restore_privilege(false);
        r.map(|r| (dir, r))
    }

    /// 收緊 `root` 與裡面的所有項目；已經收緊過（而且不是 `force`）時是 None
    pub(super) fn tighten(root: &Path, user: Option<&str>, force: bool) -> Option<Report> {
        let mut r = Report::default();
        let mut stack: Vec<(PathBuf, Kind, usize)> = vec![(root.to_path_buf(), Kind::Root, 0)];
        let mut seen = 0usize;
        while let Some((p, kind, depth)) = stack.pop() {
            seen += 1;
            if seen > ENTRIES_MAX || depth > DEPTH_MAX {
                r.fail(&p, "檔案太多或太深，後面的沒有處理");
                break;
            }
            let one = (|| -> Result<Option<bool>> {
                let f = open(&p)?;
                let m = f.metadata()?;
                let h = f.as_raw_handle() as HANDLE;
                let old = read_sddl(h)?;
                if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    // 整個資料夾是連結：不知道會改到哪裡，交給使用者自己處理
                    return if kind == Kind::Root {
                        Err(Error::other("這個資料夾是連結，不自動改權限"))
                    } else {
                        // 裡面的連結一樣不改，但是別人放的要說出來（3.8.0）：指到的內容不在這個資料夾裡、別人還改得動
                        if !trusted_owner(&old) && owner_of(&old) != user {
                            r.foreign(&p);
                        }
                        Ok(None)
                    };
                }
                if kind == Kind::Root && !force && settled(&old) {
                    return Ok(None);
                }
                let is_dir = m.is_dir();
                let k = match kind {
                    Kind::Root => Kind::Root,
                    _ if is_dir => Kind::Dir,
                    _ => Kind::File,
                };
                write_sddl(h, &target_sddl(k, user))?;
                if !is_dir && !trusted_owner(&old) && owner_of(&old) != user {
                    r.foreign(&p);
                }
                Ok(Some(is_dir))
            })();
            match one {
                Ok(None) if kind == Kind::Root => return None,
                Ok(None) => {}
                Ok(Some(is_dir)) => {
                    r.changed += 1;
                    if is_dir {
                        match std::fs::read_dir(&p) {
                            Ok(rd) => stack.extend(rd.flatten().map(|e| (e.path(), Kind::File, depth + 1))),
                            Err(e) => r.fail(&p, e),
                        }
                    }
                }
                Err(e) => {
                    r.fail(&p, e);
                    if kind == Kind::Root {
                        break;
                    }
                }
            }
        }
        Some(r)
    }

    /// 只為了讀寫權限而打開；連結打開它自己，不跟過去
    fn open(p: &Path) -> Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
    }

    pub(super) fn sddl_of(p: &Path) -> Result<String> {
        read_sddl(open(p)?.as_raw_handle() as HANDLE)
    }

    fn read_sddl(h: HANDLE) -> Result<String> {
        // SAFETY: 緩衝區照系統回報的大小配置（8 位元組對齊）；轉出來的字串用完就 LocalFree
        unsafe {
            let mut need = 0u32;
            GetKernelObjectSecurity(h, PARTS, null_mut(), 0, &mut need);
            if need == 0 {
                return Err(Error::last_os_error());
            }
            let mut buf = vec![0u64; (need as usize).div_ceil(8)];
            let sd = buf.as_mut_ptr().cast();
            if GetKernelObjectSecurity(h, PARTS, sd, need, &mut need) == 0 {
                return Err(Error::last_os_error());
            }
            let mut s: *mut u16 = null_mut();
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, PARTS, &mut s, null_mut()) == 0 {
                return Err(Error::last_os_error());
            }
            Ok(take_wide(s))
        }
    }

    fn write_sddl(h: HANDLE, sddl: &str) -> Result<()> {
        let w = wide(sddl.as_ref());
        // SAFETY: `w` 以 0 結尾；系統配置的安全描述元用完就 LocalFree
        unsafe {
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                return Err(Error::last_os_error());
            }
            // 這個函式不會往下層傳（SetSecurityInfo 會），每個項目自己處理，才不會跟著連結跑到別的地方
            let ok = SetKernelObjectSecurity(h, PARTS, sd);
            let e = Error::last_os_error();
            LocalFree(sd.cast());
            if ok == 0 {
                return Err(e);
            }
        }
        Ok(())
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    /// 系統配置的寬字串 → String，並釋放
    unsafe fn take_wide(s: *mut u16) -> String {
        let mut n = 0;
        while *s.add(n) != 0 {
            n += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s.cast());
        out
    }

    pub(super) struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: 這個代碼是自己打開的，只關一次
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Token {
        pub(super) fn open() -> Option<Token> {
            let mut h: HANDLE = null_mut();
            // SAFETY: 目前行程的假代碼不用關；成功時 `h` 由 Token 負責關
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut h) };
            (ok != 0).then_some(Token(h))
        }

        /// 有沒有系統管理員權限（SYSTEM 也算）
        pub(super) fn elevated(&self) -> bool {
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut n = 0u32;
            // SAFETY: 大小照結構給
            let ok = unsafe {
                GetTokenInformation(
                    self.0,
                    TokenElevation,
                    (&mut e as *mut TOKEN_ELEVATION).cast(),
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut n,
                )
            };
            ok != 0 && e.TokenIsElevated != 0
        }

        /// 目前使用者的 SID（`S-1-5-…`）
        pub(super) fn user(&self) -> Option<String> {
            // SAFETY: 緩衝區照系統回報的大小配置（8 位元組對齊），SID 指標指在同一塊緩衝區裡
            unsafe {
                let mut need = 0u32;
                GetTokenInformation(self.0, TokenUser, null_mut(), 0, &mut need);
                if (need as usize) < std::mem::size_of::<TOKEN_USER>() {
                    return None;
                }
                let mut buf = vec![0u64; (need as usize).div_ceil(8)];
                if GetTokenInformation(self.0, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) == 0 {
                    return None;
                }
                let u = &*(buf.as_ptr() as *const TOKEN_USER);
                let mut s: *mut u16 = null_mut();
                (ConvertSidToStringSidW(u.User.Sid, &mut s) != 0).then(|| take_wide(s))
            }
        }

        fn restore_privilege(&self, on: bool) {
            let name = wide("SeRestorePrivilege".as_ref());
            // SAFETY: 名稱以 0 結尾；結構在堆疊上，只有一個特權
            unsafe {
                let mut p: TOKEN_PRIVILEGES = std::mem::zeroed();
                let mut id = LUID { LowPart: 0, HighPart: 0 };
                if LookupPrivilegeValueW(null(), name.as_ptr(), &mut id) == 0 {
                    return;
                }
                p.PrivilegeCount = 1;
                p.Privileges[0].Luid = id;
                p.Privileges[0].Attributes = if on { SE_PRIVILEGE_ENABLED } else { 0 };
                AdjustTokenPrivileges(self.0, 0, &p, 0, null_mut(), null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_default_folder_counts() {
        let d = r"C:\ProgramData\kuroshio";
        for p in [
            r"C:\ProgramData\kuroshio",
            r"C:\ProgramData\kuroshio\config.json",
            r"\\?\C:\ProgramData\kuroshio\config.json",
            r"c:\programdata\KUROSHIO\state",
            "C:/ProgramData/kuroshio/state",
        ] {
            assert!(under(d, p), "{p}");
        }
        for p in [
            r"C:\ProgramData\kuroshio2\config.json",
            r"C:\ProgramData",
            r"D:\kuroshio\config.json",
            r"C:\ProgramData\kuroshio\..\other\config.json",
            "config.json",
            "",
        ] {
            assert!(!under(d, p), "{p}");
        }
        assert!(!under("", "x"));
    }

    #[test]
    fn owner_and_settled_from_sddl() {
        // %ProgramData% 底下新資料夾的樣子：繼承、其他使用者可以讀與新增
        let open = "O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)";
        assert_eq!(owner_of(open), Some("BA"));
        assert!(trusted_owner(open) && !settled(open));
        // 收緊之後
        let done = target_sddl(Kind::Root, None);
        assert_eq!(done, "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert!(settled(&done));
        assert!(settled("O:SYD:P(A;OICI;FA;;;SY)"));
        // 別人先建好、自己設成不繼承：擁有者不可信任，還是要處理
        let planted = "O:S-1-5-21-1-2-3-1001D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-1001)";
        assert_eq!(owner_of(planted), Some("S-1-5-21-1-2-3-1001"));
        assert!(!trusted_owner(planted) && !settled(planted));
        // 沒有 DACL（誰都能用）、讀不懂的都不算收緊
        assert!(!settled("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!settled("O:BA"));
        assert!(!settled(""));
        assert_eq!(owner_of("O:BAG:SYD:P"), Some("BA"));
    }

    #[test]
    fn target_keeps_cmd_user() {
        assert_eq!(target_sddl(Kind::File, None), "O:BAD:ARAI(A;ID;FA;;;SY)(A;ID;FA;;;BA)");
        let u = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            target_sddl(Kind::Dir, Some(u)),
            format!("O:BAD:ARAI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{u})")
        );
    }

    #[test]
    fn report_lines_are_bounded() {
        let mut r = Report::default();
        assert!(r.lines(Path::new("d")).is_empty());
        r.changed = 3;
        for i in 0..9 {
            r.foreign(Path::new(&format!("f{i}")));
            r.fail(Path::new(&format!("x{i}")), "拒絕存取");
        }
        let l = r.lines(Path::new("d"));
        assert_eq!(l.iter().map(|x| x.0).collect::<Vec<_>>(), [false, true, true]);
        assert!(l[1].1.contains("f4") && !l[1].1.contains("f5") && l[1].1.contains("共 9 個"));
        assert!(l[2].1.contains("x0：拒絕存取") && l[2].1.contains("共 9 個"));
    }

    /// 真的改一次權限（CI 的 Windows 以系統管理員執行；一般權限時略過）
    #[cfg(windows)]
    #[test]
    fn tightens_a_real_folder() {
        let t = imp::Token::open().unwrap();
        if !t.elevated() {
            eprintln!("不是系統管理員，略過");
            return;
        }
        let base = std::env::temp_dir().join(format!("kuroshio-acl-{}", std::process::id()));
        let (root, outside) = (base.join("root"), base.join("outside"));
        std::fs::create_dir_all(root.join("state").join("community")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        for f in ["config.json", "state/debug-keys.json", "state/community/key.pem"] {
            std::fs::write(root.join(f), "{}").unwrap();
        }
        std::fs::write(outside.join("keep.txt"), "x").unwrap();
        let link = root.join("state").join("link");
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &outside])
            .output()
            .is_ok_and(|o| o.status.success())
            && std::fs::symlink_metadata(&link).is_ok_and(|m| !m.is_dir());
        let before = imp::sddl_of(&outside.join("keep.txt")).unwrap();

        let r = imp::tighten(&root, None, false).expect("第一次要處理");
        assert_eq!(r.failed_total, 0, "{:?}", r.failed);
        assert_eq!(r.changed, 6, "資料夾 3 個、檔案 3 個");
        if linked && !trusted_owner(&imp::sddl_of(&link).unwrap()) {
            assert!(
                r.foreign.iter().any(|f| f.ends_with("link")),
                "別人放的連結要列出來：{:?}",
                r.foreign
            );
        }
        let tight = |p: &Path| {
            let s = imp::sddl_of(p).unwrap();
            assert_eq!(s.matches("(A;").count(), 2, "{}：{s}", p.display());
            assert!(s.contains(";;;SY)") && s.contains(";;;BA)"), "{}：{s}", p.display());
        };
        for f in ["", "config.json", "state", "state/debug-keys.json", "state/community/key.pem"] {
            tight(&root.join(f));
            let s = imp::sddl_of(&root.join(f)).unwrap();
            assert!(trusted_owner(&s), "{f}：{s}");
        }
        if linked {
            assert_eq!(imp::sddl_of(&outside.join("keep.txt")).unwrap(), before, "連結指到的檔案不能動");
        }
        // 之後照黑潮的方式存檔（寫暫存檔再改名）、新增檔案，權限跟著資料夾
        crate::persist::write_atomic(&root.join("config.json"), b"{ }").unwrap();
        std::fs::write(root.join("state").join("new.json"), "{}").unwrap();
        tight(&root.join("config.json"));
        tight(&root.join("state").join("new.json"));
        // 只做一次；service install 才重來
        assert!(imp::tighten(&root, None, false).is_none());
        assert!(imp::tighten(&root, None, true).is_some());
        // cmd 執行：目前的使用者留著
        let me = t.user().unwrap();
        assert!(me.starts_with("S-1-5-"), "{me}");
        imp::tighten(&root, Some(&me), true).unwrap();
        assert_eq!(imp::sddl_of(&root).unwrap().matches("(A;").count(), 3);
        if linked {
            let _ = std::fs::remove_dir(&link);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
