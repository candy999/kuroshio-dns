//! RIPE Atlas：同一家電信裡別人家的公開探測點，出國是不是也一起變慢。
//!
//! 用內建的公開量測（到根伺服器的 ping，每 4 分鐘一次），不自己開量測、不用金鑰。哪一個量測在境內、哪一個要出國
//! 以這家電信量到的為準，每 7 天重新校準一次。這裡只有選擇與判斷，抓取在 [`ExtState`](super::ExtState)

use kuroshio_cdn::linewatch::ExtHint;
use serde_json::{json, Value};
use std::collections::VecDeque;

pub const API: &str = "https://atlas.ripe.net/api/v2";
/// 候選：根伺服器的內建 ping（2027-01-01 實測這 12 個在台灣都有回應）
const CANDIDATES: [u32; 12] = [1001, 1004, 1005, 1006, 1008, 1009, 1010, 1011, 1012, 1013, 1015, 1016];
const PROBES: usize = 6;
/// 少於這個台數就不用：只有一兩台時，看到的是那一家的線路，不是這家電信
pub const PROBES_MIN: usize = 3;
const DOMESTIC_MAX_MS: f32 = 15.0;
const OVERSEAS_MS: std::ops::Range<f32> = 20.0..90.0;
/// 超過這麼久以前的結果不用
const FRESH_SECS: u64 = 600;
pub const CALIBRATE_SECS: u64 = 7 * 86400;
/// 校準不成（台數不夠、找不到出國的量測）隔多久再試
const RETRY_SECS: u64 = 86400;
/// 換電信時兩次校準至少隔多久
const SWITCH_GAP_SECS: u64 = 3600;
/// 連續幾輪湊不到 3 台就重新校準（探測點關掉了）
const SHORT_ROUNDS: u32 = 6;
/// 變慢的條件跟自己量的一樣（規格 13 第 4.4 節）
const SLOW_RATIO: f32 = 1.5;
const SLOW_ABS_MS: f32 = 30.0;
/// 提示最多有效多久
const HINT_MAX_SECS: u64 = 1200;
/// 每台探測點自己的平常：最近 24 小時、每 15 分鐘一格，取第 25 百分位
const USUAL_STEP: u64 = 900;
const USUAL_MIN: usize = 6;
/// 畫面上的 24 小時折線
const SLOT: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    pub probe: u32,
    /// 三次 ping 的最低值；`None`＝三次都沒有回應
    pub ms: Option<f32>,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    List,
    Calibrate(u32),
    Round(u32),
}

/// 固定格數的環：一格 0.1 毫秒，0＝沒有資料
#[derive(Debug, Clone)]
struct Ring {
    step: u64,
    last: u64,
    v: Vec<u16>,
}

impl Ring {
    fn new(step: u64) -> Ring {
        Ring {
            step,
            last: 0,
            v: vec![0; (86400 / step) as usize],
        }
    }

    fn set(&mut self, now: u64, ms: f32) {
        let (slot, n) = (now / self.step, self.v.len() as u64);
        if slot < self.last {
            return; // 時間往回調：不回頭改
        }
        for s in (self.last + 1).max((slot + 1).saturating_sub(n))..=slot {
            self.v[(s % n) as usize] = 0;
        }
        self.last = slot;
        self.v[(slot % n) as usize] = ((ms * 10.0).round() as u16).max(1);
    }

    fn get(&self, slot: u64) -> Option<f32> {
        let n = self.v.len() as u64;
        if slot > self.last || slot + n <= self.last {
            return None;
        }
        Some(self.v[(slot % n) as usize]).filter(|&x| x > 0).map(|x| x as f32 / 10.0)
    }

    fn p25(&self, now: u64) -> Option<f32> {
        let slot = now / self.step;
        let from = (slot + 1).saturating_sub(self.v.len() as u64);
        let mut v: Vec<f32> = (from..=slot).filter_map(|s| self.get(s)).collect();
        if v.len() < USUAL_MIN {
            return None;
        }
        v.sort_by(f32::total_cmp);
        Some(v[(v.len() - 1) / 4])
    }
}

/// 一台探測點對一個量測
#[derive(Debug)]
struct Usual {
    msm: u32,
    probe: u32,
    ring: Ring,
}

/// 這一輪某個量測的結果
#[derive(Debug, Clone, Default)]
struct Last {
    msm: u32,
    median: Option<f32>,
    valid: u32,
    slow: u32,
}

#[derive(Debug)]
pub struct Atlas {
    isp: Option<String>,
    asn: Option<u32>,
    /// 目前不知道是哪一家電信（重新撥接的空檔）：先停著，校準結果留著
    away: bool,
    /// 上次抓名單的時間
    listed_at: u64,
    /// 這家電信的名單抓過了
    listed: bool,
    probes: Vec<u32>,
    cal: Vec<(u32, f32)>,
    domestic: Option<u32>,
    overseas: Vec<u32>,
    /// 下一次校準；0＝馬上
    recal_at: u64,
    calibrated_at: u64,
    pub queue: VecDeque<Job>,
    pub last_round: u64,
    usual: Vec<Usual>,
    /// 這一輪裡境內對照正常的探測點
    dom_ok: Vec<u32>,
    short: u32,
    lasts: Vec<Last>,
    series: Ring,
    slot_max: (u64, f32),
    slow_until: u64,
}

impl Default for Atlas {
    fn default() -> Self {
        Atlas {
            isp: None,
            asn: None,
            away: false,
            listed_at: 0,
            listed: false,
            probes: Vec::new(),
            cal: Vec::new(),
            domestic: None,
            overseas: Vec::new(),
            recal_at: 0,
            calibrated_at: 0,
            queue: VecDeque::new(),
            last_round: 0,
            usual: Vec::new(),
            dom_ok: Vec::new(),
            short: 0,
            lasts: Vec::new(),
            series: Ring::new(SLOT),
            slot_max: (0, 0.0),
            slow_until: 0,
        }
    }
}

fn median(mut v: Vec<f32>) -> Option<f32> {
    if v.len() < PROBES_MIN {
        return None;
    }
    v.sort_by(f32::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 })
}

impl Atlas {
    /// 換了電信就從頭來；一樣的不動；不知道是哪一家就先停著
    pub fn set_isp(&mut self, isp: Option<&str>, asn: Option<u32>) -> bool {
        self.away = isp.is_none();
        if self.away {
            if self.queue.iter().any(|j| matches!(j, Job::Calibrate(_))) {
                self.recal_at = self.listed_at + SWITCH_GAP_SECS;
            }
            self.queue.clear();
            return false;
        }
        if self.isp.as_deref() == isp && self.asn == asn {
            return false;
        }
        // 兩條線路輪流用時會一直換：校準一次要 13 個請求，兩次至少隔一小時
        let listed_at = self.listed_at;
        *self = Atlas {
            isp: isp.map(str::to_string),
            asn,
            listed_at,
            recal_at: if listed_at > 0 { listed_at + SWITCH_GAP_SECS } else { 0 },
            ..Default::default()
        };
        true
    }

    pub fn isp(&self) -> Option<&str> {
        self.isp.as_deref().filter(|_| !self.away)
    }

    /// 知道是哪一家電信才用
    pub fn usable(&self) -> bool {
        self.isp().is_some() && self.asn.is_some()
    }

    pub fn ready(&self) -> bool {
        self.probes.len() >= PROBES_MIN && !self.overseas.is_empty()
    }

    /// 時間到了：排出這一次要抓的幾個（一次抓一個，由外面一個一個拿）
    pub fn enqueue(&mut self, now: u64) {
        if !self.queue.is_empty() || !self.usable() {
            return;
        }
        if now >= self.recal_at {
            self.queue.push_back(Job::List);
        } else if self.ready() {
            self.last_round = now;
            self.dom_ok.clear();
            self.queue
                .extend(self.domestic.iter().chain(&self.overseas).map(|&m| Job::Round(m)));
        }
    }

    /// 校準沒成的時候不必每一輪都來看：回傳下一次要做事的時間
    pub fn idle_until(&self) -> Option<u64> {
        (!self.ready()).then_some(self.recal_at)
    }

    pub fn url(&self, job: Job) -> String {
        match job {
            Job::List => format!(
                "{API}/probes/?asn_v4={}&status=1&page_size=100&fields=id,asn_v4,status",
                self.asn.unwrap_or(0)
            ),
            Job::Calibrate(m) | Job::Round(m) => {
                let ids: Vec<String> = self.probes.iter().map(u32::to_string).collect();
                format!("{API}/measurements/{m}/latest/?probe_ids={}", ids.join(","))
            }
        }
    }

    /// 探測點名單：取編號最小的 6 台（舊的通常一直開著）
    pub fn on_list(&mut self, now: u64, mut ids: Vec<u32>) {
        (self.listed_at, self.listed) = (now, true);
        ids.sort_unstable();
        ids.dedup();
        ids.truncate(PROBES);
        self.cal.clear();
        self.short = 0;
        self.probes = ids;
        if self.probes.len() < PROBES_MIN {
            (self.domestic, self.recal_at) = (None, now + RETRY_SECS);
            self.overseas.clear();
            return;
        }
        // 下面 12 個抓完才算數；中間斷掉就明天再來
        self.recal_at = now + RETRY_SECS;
        self.queue.extend(CANDIDATES.map(Job::Calibrate));
    }

    pub fn on_samples(&mut self, now: u64, job: Job, samples: &[Sample]) -> Option<ExtHint> {
        let fresh: Vec<Sample> = samples
            .iter()
            .filter(|s| self.probes.contains(&s.probe) && s.at + FRESH_SECS >= now && s.at <= now + 120)
            .copied()
            .collect();
        match job {
            Job::List => None,
            Job::Calibrate(m) => {
                self.cal.extend(median(fresh.iter().filter_map(|s| s.ms).collect()).map(|v| (m, v)));
                if !self.queue.iter().any(|j| matches!(j, Job::Calibrate(_))) {
                    self.choose(now);
                }
                None
            }
            Job::Round(m) => self.on_round(now, m, &fresh),
        }
    }

    /// 一個校準的請求失敗：少一個候選，其他照做
    pub fn on_calibrate_failed(&mut self, now: u64) {
        if !self.queue.iter().any(|j| matches!(j, Job::Calibrate(_))) {
            self.choose(now);
        }
    }

    /// 校準到一半連不上：不等到明天，照失敗的間隔從名單重新來
    pub fn restart_calibration(&mut self) {
        self.recal_at = 0;
    }

    fn choose(&mut self, now: u64) {
        self.cal.sort_by(|a, b| a.1.total_cmp(&b.1));
        self.domestic = self.cal.first().filter(|c| c.1 < DOMESTIC_MAX_MS).map(|c| c.0);
        self.overseas = self
            .cal
            .iter()
            .filter(|c| OVERSEAS_MS.contains(&c.1))
            .take(2)
            .map(|c| c.0)
            .collect();
        if self.overseas.is_empty() {
            return; // recal_at 已經是明天
        }
        (self.calibrated_at, self.recal_at) = (now, now + CALIBRATE_SECS);
        let (p, d, o) = (&self.probes, self.domestic, &self.overseas);
        self.usual
            .retain(|u| p.contains(&u.probe) && (Some(u.msm) == d || o.contains(&u.msm)));
        self.lasts.clear();
    }

    fn on_round(&mut self, now: u64, msm: u32, fresh: &[Sample]) -> Option<ExtHint> {
        let domestic = Some(msm) == self.domestic;
        let (mut slow, mut both) = (0, 0);
        for s in fresh {
            let i = match self.usual.iter().position(|u| u.msm == msm && u.probe == s.probe) {
                Some(i) => i,
                None => {
                    self.usual.push(Usual {
                        msm,
                        probe: s.probe,
                        ring: Ring::new(USUAL_STEP),
                    });
                    self.usual.len() - 1
                }
            };
            let ring = &mut self.usual[i].ring;
            // 還沒有平常就不判
            let usual = ring.p25(now);
            if let Some(ms) = s.ms {
                ring.set(now, ms);
            }
            let is_slow = usual.is_some_and(|u| s.ms.is_none_or(|ms| ms >= u * SLOW_RATIO && ms - u >= SLOW_ABS_MS));
            slow += is_slow as u32;
            if domestic {
                if s.ms.is_some() && !is_slow {
                    self.dom_ok.push(s.probe);
                }
            } else if is_slow && self.dom_ok.contains(&s.probe) {
                both += 1;
            }
        }
        let med = median(fresh.iter().filter_map(|s| s.ms).collect());
        let last = Last {
            msm,
            median: med,
            valid: fresh.len() as u32,
            slow,
        };
        match self.lasts.iter_mut().find(|l| l.msm == msm) {
            Some(l) => *l = last,
            None => self.lasts.push(last),
        }
        if fresh.len() < PROBES_MIN {
            self.short += 1;
            if self.short >= SHORT_ROUNDS * 3 && now >= self.calibrated_at + RETRY_SECS {
                self.recal_at = now;
            }
        } else {
            self.short = 0;
        }
        if domestic {
            return None;
        }
        // 兩個出國的量測取比較慢的：合在一起取中位數會把只有一條路線變慢蓋掉
        if let Some(m) = med {
            let slot = now / SLOT;
            let top = if self.slot_max.0 == slot { self.slot_max.1.max(m) } else { m };
            self.slot_max = (slot, top);
            self.series.set(now, top);
        }
        if both < PROBES_MIN as u32 {
            return None;
        }
        let until = now + HINT_MAX_SECS;
        self.slow_until = until;
        Some(ExtHint::IspSlow { until })
    }

    /// `n` 格、每格 `step` 秒的延遲（毫秒），`t0` 起。非尖峰 12 分鐘（小機器 30 分鐘）才一筆，
    /// 中間的格子沿用前一筆，最多沿用 `hold` 秒
    pub fn series(&self, t0: u64, step: u64, n: usize, hold: u64) -> Vec<Option<f32>> {
        let step = step.max(1);
        let keep = hold / SLOT;
        (0..n as u64)
            .map(|i| {
                let (a, b) = (t0 + i * step, t0 + (i + 1) * step);
                let mut v: Vec<f32> = (a / SLOT..b.div_ceil(SLOT)).filter_map(|s| self.series.get(s)).collect();
                if v.is_empty() {
                    let s = a / SLOT;
                    // 還沒到的時間不填
                    let ahead = s > self.series.last + keep;
                    return (1..=keep).filter(|_| !ahead).find_map(|k| self.series.get(s.checked_sub(k)?));
                }
                v.sort_by(f32::total_cmp);
                Some(v[(v.len() - 1) / 2])
            })
            .collect()
    }

    /// 畫面用的狀態
    pub fn state(&self) -> &'static str {
        if !self.usable() {
            "no-isp"
        } else if self.ready() {
            "ok"
        } else if self.recal_at == 0 || !self.queue.is_empty() || !self.listed {
            "waiting"
        } else if self.probes.len() < PROBES_MIN {
            "too-few"
        } else {
            "no-route"
        }
    }

    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    /// 後台：只有台數與量測編號，沒有探測點的編號與位址
    pub fn admin(&self, now: u64) -> Value {
        let lasts: Vec<Value> = self
            .lasts
            .iter()
            .map(|l| {
                json!({ "measurement": l.msm, "domestic": Some(l.msm) == self.domestic,
                        "medianMs": l.median.map(super::one), "valid": l.valid, "slow": l.slow })
            })
            .collect();
        let ms: Vec<u32> = self.domestic.iter().chain(&self.overseas).copied().collect();
        json!({ "state": self.state(), "isp": self.isp(), "asn": self.asn, "probes": self.probes.len(), "measurements": ms,
                "calibratedAt": super::ms(self.calibrated_at), "slow": now < self.slow_until, "last": lasts })
    }

    pub fn snapshot(&self) -> Value {
        json!({ "isp": self.isp, "asn": self.asn, "listedAt": self.listed_at, "probes": self.probes, "domestic": self.domestic, "overseas": self.overseas,
                "calibratedAt": self.calibrated_at, "recalAt": self.recal_at })
    }

    pub fn restore(&mut self, v: &Value, now: u64) {
        let u = |k: &str| v[k].as_u64();
        let list = |k: &str, n: usize| -> Vec<u32> {
            let a = v[k].as_array().map(Vec::as_slice).unwrap_or_default();
            a.iter().filter_map(|x| u32::try_from(x.as_u64()?).ok()).take(n).collect()
        };
        let Some(isp) = v["isp"].as_str().filter(|s| crate::observe::valid_isp(s)) else {
            return;
        };
        self.set_isp(Some(isp), u("asn").and_then(|a| u32::try_from(a).ok()));
        let known = |m: &u32| CANDIDATES.contains(m);
        self.listed_at = u("listedAt").unwrap_or(0).min(now);
        self.probes = list("probes", PROBES);
        self.domestic = u("domestic").map(|m| m as u32).filter(known);
        self.overseas = list("overseas", 2).into_iter().filter(known).collect();
        self.calibrated_at = u("calibratedAt").unwrap_or(0).min(now);
        self.listed = u("recalAt").is_some_and(|t| t > 0);
        self.recal_at = u("recalAt").unwrap_or(0).min(now + CALIBRATE_SECS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(now: u64, v: &[(u32, f32)]) -> Vec<Sample> {
        v.iter()
            .map(|&(probe, ms)| Sample {
                probe,
                ms: (ms > 0.0).then_some(ms),
                at: now - 60,
            })
            .collect()
    }

    const T: u64 = 1_798_800_000;

    fn calibrated(medians: &[(u32, f32)]) -> Atlas {
        let mut a = Atlas::default();
        assert!(a.set_isp(Some("cht"), Some(3462)));
        a.enqueue(T);
        assert_eq!(a.queue.pop_front(), Some(Job::List));
        a.on_list(T, vec![6, 5, 4, 3, 2, 1, 9, 8]);
        assert_eq!(a.probes, [1, 2, 3, 4, 5, 6]);
        while let Some(j) = a.queue.pop_front() {
            let Job::Calibrate(m) = j else { panic!("{j:?}") };
            match medians.iter().find(|x| x.0 == m) {
                Some(x) => a.on_samples(T, j, &at(T, &[(1, x.1), (2, x.1), (3, x.1 + 1.0), (4, x.1 - 1.0)])),
                None => {
                    a.on_calibrate_failed(T);
                    None
                }
            };
        }
        a
    }

    #[test]
    fn atlas_calibration_picks_domestic_and_two_overseas() {
        // 2027-01-01 在中華電信的 6 台實測的中位數
        let real = [
            (1001, 4.0),
            (1004, 4.5),
            (1005, 34.5),
            (1006, 7.0),
            (1008, 4.2),
            (1009, 34.4),
            (1010, 68.7),
            (1011, 149.5),
            (1012, 32.4),
            (1013, 3.9),
            (1015, 32.3),
            (1016, 3.5),
        ];
        let a = calibrated(&real);
        assert_eq!((a.domestic, a.overseas.as_slice()), (Some(1016), &[1015, 1012][..]));
        assert_eq!(a.recal_at, T + CALIBRATE_SECS);
        // 最後一個剛好失敗也會選
        let a = calibrated(&real[..11]);
        assert_eq!((a.domestic, a.overseas.len()), (Some(1013), 2));
        // 找不到出國的：整個不用，明天再試
        let a = calibrated(&real[..2]);
        assert!(!a.ready() && a.recal_at == T + RETRY_SECS);
        assert_eq!(a.state(), "no-route");
    }

    #[test]
    fn atlas_fewer_than_3_probes_disabled() {
        let mut a = Atlas::default();
        a.enqueue(T);
        assert!(a.queue.is_empty(), "不知道是哪一家電信就不用");
        a.set_isp(Some("kbro"), Some(38841));
        a.enqueue(T);
        a.queue.clear();
        a.on_list(T, vec![1, 2]);
        a.enqueue(T + 600);
        assert!(a.queue.is_empty() && !a.ready());
        assert_eq!(a.state(), "too-few");
        a.enqueue(T + RETRY_SECS);
        assert_eq!(a.queue.front(), Some(&Job::List), "一天後再看一次名單");
    }

    /// 走一輪：境內、兩個出國
    fn round(a: &mut Atlas, now: u64, dom: &[(u32, f32)], over: &[(u32, f32)]) -> Option<ExtHint> {
        a.enqueue(now);
        let mut hint = None;
        while let Some(j) = a.queue.pop_front() {
            let Job::Round(m) = j else { panic!("{j:?}") };
            let v = if Some(m) == a.domestic { dom } else { over };
            hint = a.on_samples(now, j, &at(now, v)).or(hint);
        }
        hint
    }

    const DOM: [(u32, f32); 6] = [(1, 4.0), (2, 4.0), (3, 4.0), (4, 4.0), (5, 4.0), (6, 4.0)];
    const OK: [(u32, f32); 6] = [(1, 33.0), (2, 35.0), (3, 34.0), (4, 36.0), (5, 33.0), (6, 34.0)];

    fn warm() -> (Atlas, u64) {
        let mut a = calibrated(&[(1016, 4.0), (1012, 34.0)]);
        let mut now = T;
        for _ in 0..10 {
            now += 900;
            assert_eq!(round(&mut a, now, &DOM, &OK), None);
        }
        (a, now)
    }

    #[test]
    fn atlas_three_probes_slow_with_domestic_ok_emits_hint() {
        let (mut a, now) = warm();
        let slow3 = [(1, 73.0), (2, 75.0), (3, -1.0), (4, 36.0), (5, 33.0), (6, 34.0)];
        let slow2 = [(1, 73.0), (2, 75.0), (3, 34.0), (4, 36.0), (5, 33.0), (6, 34.0)];
        assert_eq!(round(&mut a, now + 240, &DOM, &slow2), None, "兩台不算");
        assert_eq!(
            round(&mut a, now + 480, &DOM, &slow3),
            Some(ExtHint::IspSlow { until: now + 480 + 1200 })
        );
        // 境內也一起慢：是探測點那邊或整條線，不是出國
        let dom_slow = [(1, 60.0), (2, 60.0), (3, 60.0), (4, 4.0), (5, 4.0), (6, 4.0)];
        assert_eq!(round(&mut a, now + 720, &dom_slow, &slow3), None);
        // 還沒有平常：不判
        let mut b = calibrated(&[(1016, 4.0), (1012, 34.0)]);
        assert_eq!(round(&mut b, T + 240, &DOM, &slow3), None);
    }

    #[test]
    fn atlas_ignores_stale_results() {
        let (mut a, now) = warm();
        a.enqueue(now + 240);
        let old: Vec<Sample> = at(now + 240 - 700, &[(1, 99.0), (2, 99.0), (3, 99.0)]);
        while let Some(j) = a.queue.pop_front() {
            assert_eq!(a.on_samples(now + 240, j, &old), None);
        }
        assert!(a.lasts.iter().all(|l| l.valid == 0 && l.median.is_none()));
    }

    #[test]
    fn series_holds_between_rounds_and_keeps_gaps() {
        let mut a = Atlas::default();
        let t = T / SLOT * SLOT;
        a.series.set(t, 30.0);
        a.series.set(t + 1200, 50.0);
        let v = a.series(t, 300, 8, 720);
        assert_eq!(
            v,
            [Some(30.0), Some(30.0), Some(30.0), None, Some(50.0), Some(50.0), Some(50.0), None]
        );
        assert_eq!(a.series(t, 1800, 2, 0), [Some(30.0), None]);
        // 超過 24 小時的格子清掉
        a.series.set(t + 86400 + 600, 9.0);
        assert_eq!(a.series(t, 300, 2, 0), [None, None]);
        assert_eq!(a.series(t + 1200, 300, 1, 0), [Some(50.0)]);
        a.series.set(t, 99.0);
        assert_eq!(a.series(t + 1200, 300, 1, 0), [Some(50.0)], "時間往回調不會弄亂");
    }

    #[test]
    fn restore_keeps_calibration_and_changing_isp_starts_over() {
        let a = calibrated(&[(1016, 4.0), (1012, 34.0)]);
        let mut b = Atlas::default();
        b.restore(&a.snapshot(), T + 60);
        assert!(b.ready());
        b.enqueue(T + 60);
        assert_eq!(b.queue.front(), Some(&Job::Round(1016)), "重新啟動不必重新校準");
        assert!(!b.set_isp(Some("cht"), Some(3462)));
        // 重新撥接的空檔不知道是哪一家：停著，回來之後接著用
        assert!(!b.set_isp(None, None) && !b.usable() && b.isp().is_none() && b.queue.is_empty());
        assert!(!b.set_isp(Some("cht"), Some(3462)) && b.usable() && b.ready());
        // 一直在兩家之間換：一小時最多校準一次
        let mut c = calibrated(&[(1016, 4.0), (1012, 34.0)]);
        c.set_isp(Some("fet"), Some(9674));
        c.enqueue(T + 60);
        assert!(c.queue.is_empty());
        c.enqueue(T + SWITCH_GAP_SECS);
        assert_eq!(c.queue.front(), Some(&Job::List));
        assert!(b.set_isp(Some("fet"), Some(9674)) && !b.ready() && b.queue.is_empty());
    }
}
