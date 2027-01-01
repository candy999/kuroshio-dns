//! 每個來源多久讀一次：固定間隔、失敗逐次拉長、大檔有變才讀。時間都由外面給，測試可以快轉

use kuroshio_net::fetch::Validators;

/// 一般失敗最長隔多久
pub const BACKOFF_MAX: u64 = 6 * 3600;
/// 連續 3 次 403：這條線路讀不到，隔一天再試
const FORBIDDEN: u32 = 3;
const FORBIDDEN_SECS: u64 = 86400;
/// 大檔兩次至少隔多久（一般、小機器）
const BIG_GAP: [u64; 2] = [1800, 7200];
/// 大檔一天最多幾次（一般、小機器）
pub const BIG_DAY: [u32; 2] = [24, 6];
/// 就算看起來沒變，隔這麼久也讀一次（帶 ETag，沒變是 304）
const BIG_MAX_AGE: u64 = 12 * 3600;

/// 一次讀取失敗的樣子
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// 連不上、逾時、中途斷掉
    Net,
    Http {
        status: u16,
        retry_after: Option<u64>,
    },
    /// 內容看不懂或超過大小上限
    Body,
}

#[derive(Debug, Clone, Default)]
pub struct Sched {
    pub next: u64,
    pub fails: u32,
    pub forbidden: u32,
    pub first_fail: u64,
    pub last_try: u64,
    pub last_ok: u64,
    pub validators: Validators,
    /// 今天的請求數與內容位元組
    pub reqs: u32,
    pub bytes: u32,
}

impl Sched {
    pub fn ok(&mut self, now: u64, every: u64) {
        (self.fails, self.forbidden, self.first_fail) = (0, 0, 0);
        self.last_ok = now;
        self.next = now + every;
    }

    /// `offline`：別的來源也都連不上，是自己的線路斷了，不算這個來源的
    pub fn fail(&mut self, now: u64, every: u64, f: Fail, offline: bool) {
        if offline && f == Fail::Net {
            self.next = now + every;
            return;
        }
        if self.fails == 0 {
            self.first_fail = now;
        }
        self.fails += 1;
        let double = every.saturating_mul(1 << self.fails.min(8)).min(BACKOFF_MAX).max(every);
        let wait = match f {
            Fail::Http {
                status: s @ (403 | 429),
                retry_after,
            } => {
                self.forbidden = if s == 403 { self.forbidden + 1 } else { 0 };
                let w = if self.forbidden >= FORBIDDEN { FORBIDDEN_SECS } else { BACKOFF_MAX };
                // 對方要求更久就照對方的，最多一天
                w.max(retry_after.unwrap_or(0).min(FORBIDDEN_SECS))
            }
            _ => {
                self.forbidden = 0;
                double
            }
        };
        self.next = now + wait;
    }

    pub fn blocked(&self) -> bool {
        self.forbidden >= FORBIDDEN
    }
}

/// 大檔（`components.json` 與 `incidents/unresolved.json`，一次讀兩個）
#[derive(Debug, Clone, Default)]
pub struct Big {
    /// 有變、還沒讀
    pub pending: bool,
    /// 狀態剛變差：不用平均分配名額，隔最短的時間就讀
    pub urgent: bool,
    /// 正在讀第二個
    pub second: bool,
    pub last: u64,
    pub last_ok: u64,
    pub today: u32,
    pub fails: u32,
    pub v: [Validators; 2],
}

impl Big {
    pub fn changed(&mut self, now: u64, changed: bool, worse: bool) {
        self.pending |= changed || now >= self.last_ok + BIG_MAX_AGE;
        self.urgent |= worse;
    }

    /// 什麼時候可以讀；`day_left` 是今天還剩幾秒。一直在變的來源（Cloudflare 有 489 個組件）把名額平均分到剩下的時間，
    /// 不會上午就用完
    pub fn due_at(&self, lite: bool, day_left: u64, now: u64) -> Option<u64> {
        if self.second {
            return Some(now);
        }
        let quota = BIG_DAY[lite as usize];
        if !self.pending || self.today >= quota {
            return None;
        }
        let min = BIG_GAP[lite as usize];
        let even = day_left / (quota - self.today) as u64;
        let gap = if self.urgent { min } else { min.max(even) };
        let gap = gap.saturating_mul(1 << self.fails.min(4)).min(BACKOFF_MAX.max(gap));
        Some(if self.last == 0 { now } else { self.last + gap })
    }

    /// 開始讀第一個
    pub fn begin(&mut self, now: u64) {
        (self.last, self.today) = (now, self.today + 1);
    }

    pub fn done(&mut self, now: u64) {
        *self = Big {
            last_ok: now,
            last: self.last,
            today: self.today,
            v: std::mem::take(&mut self.v),
            ..Default::default()
        };
    }

    pub fn failed(&mut self) {
        self.fails += 1;
        self.second = false;
    }
}

/// 抖動用的亂數（xorshift；只拿來錯開時間）
#[derive(Debug)]
pub struct Rng(pub u64);

impl Rng {
    pub fn below(&mut self, n: u64) -> u64 {
        let mut x = self.0 | 1;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 8) % n.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: Fail = Fail::Http {
        status: 403,
        retry_after: None,
    };

    #[test]
    fn backoff_doubles_to_6h_and_resets() {
        let mut s = Sched::default();
        let waits: Vec<u64> = (0..7)
            .map(|_| {
                s.fail(1000, 900, Fail::Body, false);
                s.next - 1000
            })
            .collect();
        assert_eq!(waits, [1800, 3600, 7200, 14400, 21600, 21600, 21600]);
        s.ok(1000, 900);
        assert_eq!((s.next, s.fails), (1900, 0));
        s.fail(1000, 900, Fail::Net, false);
        assert_eq!(s.next, 2800);
        // 自己斷線：照原本的間隔，不算在這個來源頭上
        s.fail(1000, 900, Fail::Net, true);
        assert_eq!((s.next, s.fails), (1900, 1));
    }

    #[test]
    fn three_403_parks_24h() {
        let mut s = Sched::default();
        s.fail(0, 900, H, false);
        assert_eq!(s.next, 21600);
        s.fail(0, 900, H, false);
        assert!(!s.blocked());
        s.fail(0, 900, H, false);
        assert!(s.blocked());
        assert_eq!(s.next, 86400);
        s.ok(0, 900);
        assert!(!s.blocked());
        let f = |ra| Fail::Http {
            status: 429,
            retry_after: Some(ra),
        };
        s.fail(0, 900, f(60), false);
        assert_eq!(s.next, 21600, "對方說 60 秒也等 6 小時");
        s.fail(0, 900, f(40000), false);
        assert_eq!(s.next, 40000);
        s.fail(0, 900, f(9_999_999), false);
        assert_eq!(s.next, 86400);
    }

    #[test]
    fn big_fetch_min_gap_and_daily_cap() {
        for (lite, gap, cap) in [(false, 1800, 24), (true, 7200, 6)] {
            let (mut b, mut times) = (Big::default(), Vec::new());
            // 一整天每 15 分鐘都有變
            for now in (0..86400u64).step_by(60) {
                if now % 900 == 0 {
                    b.changed(now + 1, true, false);
                }
                if b.due_at(lite, 86400 - now, now + 1).is_some_and(|t| t <= now + 1) {
                    b.begin(now + 1);
                    b.done(now + 1);
                    times.push(now);
                }
            }
            assert!(times.len() <= cap && times.len() + 2 >= cap, "{}", times.len());
            assert!(times.windows(2).all(|w| w[1] - w[0] >= gap));
            assert!(*times.last().unwrap() > 86400 * 3 / 4, "不會上午就用完：{times:?}");
        }
        // 剛變差：用最短的間隔
        let mut b = Big::default();
        b.begin(100);
        b.done(100);
        b.changed(200, true, true);
        assert_eq!(b.due_at(false, 86000, 200), Some(1900));
        b.failed();
        assert_eq!(b.due_at(false, 86000, 200), Some(3700), "失敗加倍");
    }

    #[test]
    fn unchanged_page_skips_big_until_12h() {
        let mut b = Big::default();
        b.begin(100);
        b.done(100);
        b.changed(200, false, false);
        assert_eq!(b.due_at(false, 86000, 200), None);
        b.changed(100 + BIG_MAX_AGE, false, false);
        assert!(b.pending);
    }
}
