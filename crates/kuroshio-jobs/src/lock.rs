//! 工作鎖檔（同 2.x 的 `state/locks/<工作>.lock`）：同一個工作同時只跑一份，
//! 服務裡的排程器與指令列 `kuroshio job <name>` 互斥。鎖檔內容是 PID。
//! 規格 05：鎖放在 RAM（`/tmp/kuroshio/`），不寫 Flash。

use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct JobLock {
    path: PathBuf,
}

impl JobLock {
    /// 取得鎖；已經有別的程序拿著就回傳那個 PID
    pub fn acquire(dir: &Path, name: &str) -> Result<JobLock, u32> {
        let path = dir.join(format!("{name}.lock"));
        let me = std::process::id();
        if let Some(pid) = std::fs::read_to_string(&path).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
            if pid != 0 && pid != me && pid_alive(pid) {
                return Err(pid);
            }
            // 舊程序已不存在：接手
        }
        let _ = std::fs::create_dir_all(dir);
        if let Err(e) = std::fs::write(&path, me.to_string()) {
            // 寫不了鎖（唯讀、權限）不擋工作，只是少了跨程序互斥
            tracing::debug!("無法寫入鎖檔 {}：{e}", path.display());
        }
        Ok(JobLock { path })
    }
}

impl Drop for JobLock {
    fn drop(&mut self) {
        let mine = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(|p| p == std::process::id())
            .unwrap_or(false);
        if mine {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// 程序是否還在。Linux 看 /proc；其他平台沒辦法便宜地確認，當成已結束（只靠同一程序內的「一次一個」）
fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        // 強制關機後 PID 會被別的程式用到（3.7.2）：確認是同一個程式才算還在跑。讀不到名稱時照舊當成還在
        let name = |p: u32| -> Option<Vec<u8>> {
            let b = std::fs::read(format!("/proc/{p}/cmdline")).ok()?;
            let first = b.split(|c| *c == 0).next()?.to_vec();
            let base = first.rsplit(|c| *c == b'/').next()?.to_vec();
            (!base.is_empty()).then_some(base)
        };
        if !Path::new("/proc").join(pid.to_string()).exists() {
            return false;
        }
        match (name(pid), name(std::process::id())) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_cycle() {
        let dir = std::env::temp_dir().join(format!("kuroshio-lock-{}", std::process::id()));
        let l = JobLock::acquire(&dir, "x").unwrap();
        assert!(dir.join("x.lock").exists());
        // 同一個程序再拿一次不會被自己擋住
        drop(JobLock::acquire(&dir, "x").unwrap());
        drop(l);
        assert!(!dir.join("x.lock").exists());
        #[cfg(target_os = "linux")]
        {
            // 另一份同樣的程式還在跑：被擋
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lock::tests::hold", "--ignored"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            std::fs::write(dir.join("y.lock"), child.id().to_string()).unwrap();
            let r = JobLock::acquire(&dir, "y").map(|_| ()).unwrap_err();
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(r, child.id());
            // PID 還在，但已經是別的程式（強制關機後號碼被用掉）：接手
            std::fs::write(dir.join("w.lock"), "1").unwrap();
            drop(JobLock::acquire(&dir, "w").unwrap());
            // 不存在的程序：接手
            std::fs::write(dir.join("z.lock"), "4000000000").unwrap();
            drop(JobLock::acquire(&dir, "z").unwrap());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `lock_cycle` 另外開的那一份：只是活著
    #[test]
    #[ignore]
    fn hold() {
        std::thread::sleep(std::time::Duration::from_secs(20));
    }
}
