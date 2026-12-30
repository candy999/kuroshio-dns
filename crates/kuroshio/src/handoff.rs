//! 重新載入設定時，上一輪交給下一輪的資料（3.7.2 集中到這裡；以前是六個各自的全域變數、六份「60 秒」）。
//!
//! | 交接區 | 下一輪怎麼拿 | 新設定啟動失敗時 |
//! |---|---|---|
//! | DNS 快取 `cache` | 答案相關設定相同就取走；不同就留到確認點 | `app::CacheBack` 交回來（照原本的時間） |
//! | 查詢紀錄 `qlog` | 取走 | 同上 |
//! | 自動上游狀態 `ups` | 先複製一份，留到確認點 | 還在 |
//! | 過濾清單 `lists` | 同上；清單有變時清單層當場放掉（不讓新舊兩份同時在記憶體） | 還在 |
//! | CDN 網域資料庫 `cdn` | 確認點之後取走 | 還沒走到，還在 |
//! | 背景工作 `jobs` | 確認點之後、系統時間對時後取走 | 還沒走到，還在 |
//!
//! 共同的規則：[`TTL`] 沒人接手就過期；快照目錄不同不接；下一次交接開始時（[`begin_give`]）先全部清掉。
//! 確認點（[`commit`]）只有一個：一般 DNS 的監聽綁好了，之後不會再啟動失敗。
//!
//! 鎖的規則：拿著這把鎖不呼叫別的模組、不拿別的鎖，只把值放進來、移出去或複製 `Arc`。只在交接與啟動時拿，不在查詢路徑上。
//!
//! 不在這裡、但也會跨重新載入留著的（加新的全域狀態時，想一下新的一輪要不要重設）：
//!
//! - 監聽 socket：`listenbank`（每一輪拿複製品，`begin`／`sweep`；確認點是全部監聽建立之後）
//! - 記憶體的壓力訊號、可不可以長大、好友資料上限：`memgov::begin_round`
//! - 串接的下游狀態與共用結果同步：`chain`（每一輪 `set_sink`，結束時 `detach_sink`）
//! - 檢查結果：`observe::reset_findings`；路徑檢查：`pathcheck::spawn` 每輪重新設定
//! - 重新載入的紀錄 `integration::note_reload`、從未成功的自動上游 `upstreams`：刻意留著

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 交出之後多久沒人接手就丟掉
pub const TTL: Duration = Duration::from_secs(60);

/// 從哪裡、什麼時候交出的
#[derive(Debug, Clone)]
pub struct From {
    dir: PathBuf,
    at: Instant,
}

impl From {
    pub fn age(&self) -> Duration {
        self.at.elapsed()
    }
}

/// 為什麼拿不到
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Miss {
    Empty,
    Expired,
    /// 快照目錄不同
    OtherDir,
    /// 條件不符（留著）
    Kept,
}

/// 一個交接區
pub struct Slot<T>(Option<(From, T)>);

impl<T> Slot<T> {
    const EMPTY: Slot<T> = Slot(None);

    pub fn empty() -> Slot<T> {
        Slot::EMPTY
    }

    /// 交出（蓋掉舊的）
    pub fn give(&mut self, dir: &Path, val: T) {
        self.give_at(dir, val, Instant::now());
    }

    fn give_at(&mut self, dir: &Path, val: T, at: Instant) {
        self.0 = Some((From { dir: dir.into(), at }, val));
    }

    /// 過期的丟掉；別的快照目錄的不給、留著（新設定換了目錄又啟動失敗時，改回來的那一輪還要用）
    fn check(&mut self, dir: &Path) -> Result<(), Miss> {
        match &self.0 {
            None => Err(Miss::Empty),
            Some((f, _)) if f.age() > TTL => {
                self.0 = None;
                Err(Miss::Expired)
            }
            Some((f, _)) if f.dir != dir => Err(Miss::OtherDir),
            Some(_) => Ok(()),
        }
    }

    /// 取走一次。`want` 說不要的留著
    pub fn take_if(&mut self, dir: &Path, want: impl FnOnce(&T) -> bool) -> Result<(From, T), Miss> {
        self.check(dir)?;
        match self.0.take() {
            Some(x) if want(&x.1) => Ok(x),
            x => {
                self.0 = x;
                Err(Miss::Kept)
            }
        }
    }

    pub fn take(&mut self, dir: &Path) -> Result<(From, T), Miss> {
        self.take_if(dir, |_| true)
    }

    /// 只看、不拿走（確認點才清）
    pub fn peek(&mut self, dir: &Path) -> Option<(&From, &mut T)> {
        self.check(dir).ok()?;
        self.0.as_mut().map(|(f, v)| (&*f, v))
    }

    /// 交回去（啟動失敗）：時間照原本的，期限不延長。已經有新的就不放，回傳有沒有放
    pub fn put_back(&mut self, from: From, val: T) -> bool {
        let empty = self.0.is_none();
        if empty {
            self.0 = Some((from, val));
        }
        empty
    }

    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }
}

/// DNS 快取，與它是在哪些設定下得到的
pub struct CacheData {
    /// 答案相關設定的指紋
    pub answers: String,
    /// 過濾設定的指紋
    pub filter: String,
    pub cache: crate::cache::Cache,
}

/// CDN 網域資料庫（3.6.0 F2），與快照寫入器對這些檔的紀錄（上次什麼時候寫、多大）。下一輪接手就不讀檔
/// （D3：每次重讀約 11 MB，musl 上每次多留約 0.45 MB）
pub struct CdnData {
    pub db: kuroshio_cdn::db::Db,
    pub files: Vec<(String, crate::persist::Written)>,
}

pub struct Handoff {
    pub cache: Slot<CacheData>,
    pub qlog: Slot<crate::querylog::Handoff>,
    pub jobs: Slot<kuroshio_jobs::scheduler::JobHandoff>,
    pub ups: Slot<crate::upstreams::UpHandoff>,
    pub cdn: Slot<CdnData>,
    pub(crate) lists: Slot<crate::filtering::ListsHandoff>,
}

static HANDOFF: Mutex<Handoff> = Mutex::new(Handoff {
    cache: Slot::EMPTY,
    qlog: Slot::EMPTY,
    jobs: Slot::EMPTY,
    ups: Slot::EMPTY,
    cdn: Slot::EMPTY,
    lists: Slot::EMPTY,
});

pub fn with<R>(f: impl FnOnce(&mut Handoff) -> R) -> R {
    f(&mut HANDOFF.lock().unwrap_or_else(|e| e.into_inner()))
}

fn clear(all: bool) {
    // 內容（網域資料庫、清單）可能很大：移出來，放開鎖之後才釋放
    let (cache, qlog, ups, lists, rest) = with(|h| {
        let rest = all.then(|| (h.cdn.0.take(), h.jobs.0.take()));
        (h.cache.0.take(), h.qlog.0.take(), h.ups.0.take(), h.lists.0.take(), rest)
    });
    drop((cache, qlog, ups, lists, rest));
}

/// 重新載入：舊的一輪開始交接。上一次留下來沒人拿的先清掉
pub fn begin_give() {
    clear(true);
}

/// 新的一輪：一般 DNS 綁好了，**這之後 `app::start` 不能再回傳錯誤**。這一輪沒拿走的、已經複製走的都清掉；
/// CDN 網域資料庫與背景工作在這之後才接手，留著
pub fn commit() {
    clear(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_rules() {
        let (a, b) = (Path::new("/a"), Path::new("/b"));
        let mut s = Slot::EMPTY;
        assert_eq!(s.take(a).unwrap_err(), Miss::Empty);
        s.give(a, 1);
        assert_eq!(s.peek(a).map(|x| *x.1), Some(1));
        assert_eq!(s.take_if(a, |_| false).unwrap_err(), Miss::Kept);
        assert_eq!(s.take(a).unwrap().1, 1, "看過、不符條件的都還在");
        assert!(!s.is_some(), "只能取走一次");
        s.give(a, 2);
        assert_eq!(s.take(b).unwrap_err(), Miss::OtherDir);
        assert!(s.is_some() && s.peek(b).is_none(), "別的快照目錄：不給，留到確認點");
        let Some(old) = Instant::now().checked_sub(TTL + Duration::from_secs(1)) else {
            return;
        };
        s.give_at(a, 3, old);
        assert!(s.peek(a).is_none() && !s.is_some(), "過期：丟掉");
        // 交回去：時間照原本的；已經有新的就不蓋
        let almost = old + Duration::from_secs(5);
        s.give_at(a, 4, almost);
        let (f, v) = s.take(a).unwrap();
        assert!(s.put_back(f.clone(), v));
        assert_eq!(s.0.as_ref().unwrap().0.at, almost, "期限不延長");
        s.give(a, 5);
        assert!(!s.put_back(f, 4));
        assert_eq!(s.take(a).unwrap().1, 5);
    }
}
