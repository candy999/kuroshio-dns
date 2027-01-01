//! CDNtest Step2（對齊 2.x `jobs/cdn-scan.js`）：把 CDN 範圍展開成 /24，每段抽樣探測 POP，
//! 分成 TW / Global / Dead 三類 → `state/cdn/scan/<cdn>-ipv4-TW.txt` 等。
//!
//! 同時數 `scan.concurrency`（預設依 CPU 核心數），用固定數量的工作者輪流取網段（不會一次開幾萬個 task）。
//! 網段分批跑，批與批之間過檢查點（系統吃緊時暫停，暫停時沒有進行中的探測）。
//! 結果依網段排序後寫檔（2.x 是完成順序），內容沒變就不寫。
//!
//! 3.5.0：有手動觸發的工作在等（`JobCtx::yield_check`）時，在「一家 CDN 掃完」的邊界讓出（`Report::yielded`）：
//! 已經掃完的那幾家照寫，由外層稍後續跑，續跑時跳過那幾家（`JobCtx::scan_skip`）。一家掃到一半不讓出
//! （中途的結果不能用，重掃才是浪費）；讓出幾次由外層決定上限。

use super::{linegate::LineGate, v4_lines, JobCtx};
use crate::net::Net;
use crate::providers::{self, is_tw_pop, Provider};
use crate::util::{self, write_if_changed};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::info;

/// 展開成 /24 的前綴（ip >> 8）
pub fn expand_to_24(cidr: &str) -> Vec<u32> {
    let (ip, len) = match cidr.split_once('/') {
        Some((a, b)) => (a, b.trim().parse::<u32>().ok()),
        None => (cidr, Some(32)),
    };
    let Ok(ip) = ip.trim().parse::<Ipv4Addr>() else { return vec![] };
    let Some(len) = len.filter(|l| *l <= 32) else { return vec![] };
    let v = u32::from(ip);
    if len >= 24 {
        return vec![v >> 8];
    }
    let start = v & (u32::MAX << (32 - len));
    let n = 1u64 << (32 - len);
    (0..n / 256).map(|i| ((start as u64 + i * 256) >> 8) as u32).collect()
}

/// 上次整段都沒回應的網段，這次抽幾個（3.7.3）。這種網段佔四成，每個位址都要等到逾時、在路由器的連線追蹤表裡
/// 留 2 分鐘，以前佔掃描的八成；每週換不同的位置，[`samples`] 的每個位置三週輪一遍，中途有回應就當一般網段
pub const DEAD_SAMPLES: usize = 2;

/// 這次要探測的位址：一般網段 `n` 個；上次沒回應的（`dead`）只取其中 [`DEAD_SAMPLES`] 個，位置依 `week` 輪替
pub fn plan_samples(prefix: u32, n: usize, dead: bool, week: u64) -> Vec<IpAddr> {
    let all = samples(prefix, n);
    if !dead || all.len() <= DEAD_SAMPLES {
        return all;
    }
    let groups = all.len().div_ceil(DEAD_SAMPLES);
    let k = (week % groups as u64) as usize;
    all.into_iter().skip(k).step_by(groups).collect()
}

/// 每個 /24 抽 n 個 IP（均勻分布）
pub fn samples(prefix: u32, n: usize) -> Vec<IpAddr> {
    let n = n.max(1);
    let step = 254 / n as u32;
    (0..n as u32)
        .map(|i| IpAddr::V4(Ipv4Addr::from((prefix << 8) + 1 + i * step)))
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProviderScan {
    pub provider: String,
    pub tw: usize,
    pub global: usize,
    pub dead: usize,
    /// 寫入了沒（安全檢查沒過就不覆蓋舊結果）
    pub written: bool,
    /// 檔案內容有變
    pub changed: bool,
    /// POP 分布前 10 名
    pub top_pops: Vec<(String, u32)>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub providers: Vec<ProviderScan>,
    pub changed: bool,
    /// 有優先的工作在等，掃完一家之後先讓出（還有沒掃的）
    pub yielded: bool,
    /// 這次掃完（照寫或因為安全檢查沒覆蓋）的 CDN
    pub done: Vec<String>,
}

/// 讓出最多幾次（之後跑到完）：手動的工作最多等一家 CDN 的時間，又不會一直讓出、一直續跑
pub const MAX_YIELDS: u32 = 3;
/// 續跑時，這麼久以內掃完的那幾家跳過（不重複掃同一批網段）
pub const RESUME_SKIP: Duration = Duration::from_secs(6 * 3600);

/// 讓出與續跑的狀態（外層保存，跨兩次執行；只在記憶體，重新啟動就從頭掃）
#[derive(Debug, Default)]
pub struct Resume {
    done: Vec<(String, std::time::Instant)>,
    yields: u32,
}

impl Resume {
    /// 這次執行：（要跳過的 CDN，可不可以讓出）
    pub fn prepare(&self, now: std::time::Instant) -> (Vec<String>, bool) {
        let skip = self
            .done
            .iter()
            .filter(|(_, t)| now.saturating_duration_since(*t) < RESUME_SKIP)
            .map(|(n, _)| n.clone())
            .collect();
        (skip, self.yields < MAX_YIELDS)
    }

    /// 這次執行的結果：讓出了就記下掃完的那幾家；跑到完就歸零
    pub fn finish(&mut self, r: &Report, now: std::time::Instant) {
        if r.yielded {
            self.yields += 1;
            self.done.extend(r.done.iter().map(|n| (n.clone(), now)));
        } else {
            *self = Resume::default();
        }
    }

    pub fn yields(&self) -> u32 {
        self.yields
    }
}

const TW: u8 = 1;
const GLOBAL: u8 = 2;
const DEAD: u8 = 3;

/// 每批的網段數 = 並行數 × 這個倍數（批次夠大，批尾工作者閒置的時間才少；
/// 批與批之間過檢查點，暫停時最多只有這一批還在跑完）
const BATCH_PER_WORKER: usize = 4;

/// 這一次掃描每秒最多開始幾個探測：設定值，小記憶體減量（`cdn.lite`）時砍半（至少 1）
pub fn effective_per_sec(max_per_sec: u32, lite: bool) -> u32 {
    if lite {
        (max_per_sec / 2).max(1)
    } else {
        max_per_sec.max(1)
    }
}

/// 一批網段的探測（`range` 是 `tasks` 的索引範圍）
struct ScanBatch {
    name: &'static str,
    prov: &'static Provider,
    host: &'static str,
    path: &'static str,
    n: usize,
    timeout: Duration,
    workers: usize,
    range: (usize, usize),
    tasks: Arc<Vec<u32>>,
    cls: Arc<Mutex<Vec<u8>>>,
    pops: Arc<Mutex<HashMap<String, u32>>>,
    done: Arc<AtomicUsize>,
    last_pct: Arc<Mutex<i64>>,
    net: Arc<dyn Net>,
    gate: Arc<LineGate>,
    /// 上次整段沒回應的網段（排序過）
    was_dead: Arc<Vec<u32>>,
    week: u64,
}

/// 用固定數量的工作者輪流取這一批的網段，全部探測完才回來
async fn scan_batch(b: ScanBatch) {
    let b = Arc::new(b);
    let idx = Arc::new(AtomicUsize::new(b.range.0));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..b.workers {
        let (b, idx) = (b.clone(), idx.clone());
        set.spawn(async move {
            let (name, prov, tasks) = (b.name, b.prov, &b.tasks);
            loop {
                let i = idx.fetch_add(1, Ordering::Relaxed);
                if i >= b.range.1 {
                    return;
                }
                let (mut live, mut tw) = (false, false);
                let dead = b.was_dead.binary_search(&tasks[i]).is_ok();
                let (first, rest) = (plan_samples(tasks[i], b.n, dead, b.week), samples(tasks[i], b.n));
                // 上次沒回應、這次有了：其餘位置也抽（同一般網段，找得到 POP 為止）
                let extra = rest.into_iter().filter(|ip| dead && !first.contains(ip)).collect::<Vec<_>>();
                let n_first = first.len();
                for (k, ip) in first.into_iter().chain(extra).enumerate() {
                    if k >= n_first && !live {
                        break;
                    }
                    b.gate.admit(1).await;
                    let r = b.net.http_probe(ip, b.host, b.path, b.timeout).await;
                    b.gate.done(1, u32::from(!r.ok));
                    if !r.ok {
                        continue;
                    }
                    live = true; // 有任何回應就算活著（同原本 Step2）
                    let pop = prov.pop(&r.headers, &r.body);
                    if pop.is_empty() {
                        continue; // 沒抓到 POP，繼續抽樣看看
                    }
                    *b.pops.lock().unwrap().entry(pop.clone()).or_default() += 1;
                    tw = is_tw_pop(&pop);
                    break; // 已確認 POP，不必再測
                }
                b.cls.lock().unwrap()[i] = if tw {
                    TW
                } else if live {
                    GLOBAL
                } else {
                    DEAD
                };
                let d = b.done.fetch_add(1, Ordering::Relaxed) + 1;
                let pct = (d * 20 / tasks.len()) as i64 * 5;
                let mut lp = b.last_pct.lock().unwrap();
                if pct != *lp {
                    *lp = pct;
                    let c = b.cls.lock().unwrap();
                    let count = |k: u8| c.iter().filter(|x| **x == k).count();
                    info!("[{name}] {pct}%  TW:{} Global:{} Dead:{}", count(TW), count(GLOBAL), count(DEAD));
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

pub async fn run(ctx: &JobCtx) -> Result<Report> {
    let jc = ctx.jobs_cfg();
    let n = jc.scan_samples;
    let conc = jc.scan_concurrency.max(1);
    let timeout = Duration::from_millis(jc.scan_timeout_ms);
    let out_dir = ctx.cdn.paths.state_dir.join("cdn").join("scan");
    let per_sec = effective_per_sec(jc.scan_max_per_sec, ctx.cdn.cfg.lite);
    // 每家 CDN 共用同一個守門：整個工作每秒最多開始 per_sec 個探測，線路變慢時再放慢（3.7.3）
    let _watching = ctx.watch_line("cdn-scan", per_sec).await;
    let week = util::now_ms() / (7 * 86_400_000);
    let mut report = Report::default();
    for prov in providers::PROVIDERS {
        let name = prov.name;
        if !ctx.wants(name) || !prov.alias {
            continue;
        }
        let Some((host, path)) = prov.probe else { continue };
        if ctx.scan_skip.iter().any(|s| s == name) {
            info!("[{name}] 讓出前已經掃完，這次跳過（續跑）");
            continue;
        }
        let cidrs = v4_lines(ctx.cdn.paths.read_cdn_text(&format!("ranges/{name}-ipv4.txt")));
        if cidrs.is_empty() {
            info!("[{name}] 沒有 IP 範圍，跳過（先執行 cdn-ranges）");
            continue;
        }
        // 一家 CDN 掃完的邊界：有優先的工作在等就先讓出（這次至少掃完一家才讓，一定有進度）
        if !report.done.is_empty() && ctx.should_yield() {
            info!(
                "有手動執行的工作在等，網段分類先讓出（已掃完 {}），稍後續跑",
                report.done.join("、")
            );
            report.yielded = true;
            break;
        }
        let mut seen = HashSet::new();
        let tasks: Arc<Vec<u32>> = Arc::new(cidrs.iter().flat_map(|c| expand_to_24(c)).filter(|p| seen.insert(*p)).collect());
        let mut was_dead: Vec<u32> = v4_lines(ctx.cdn.paths.read_cdn_text(&format!("scan/{name}-ipv4-Dead.txt")))
            .iter()
            .flat_map(|c| expand_to_24(c))
            .collect();
        was_dead.sort_unstable();
        let was_dead = Arc::new(was_dead);
        info!(
            "[{name}] 展開 {} 個 /24，每段抽樣 {n} 個 IP（上次沒回應的 {} 段抽 {} 個），並行 {conc}；每秒最多 {per_sec} 個探測，線路變慢時自動放慢",
            tasks.len(),
            was_dead.len(),
            DEAD_SAMPLES.min(n)
        );
        let cls: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(vec![0; tasks.len()]));
        let pops: Arc<Mutex<HashMap<String, u32>>> = Arc::new(Mutex::new(HashMap::new()));
        let done = Arc::new(AtomicUsize::new(0));
        let last_pct = Arc::new(Mutex::new(-1i64));
        // 分批跑：每批結束（手上沒有進行中的探測）才過檢查點，系統吃緊時在批與批之間暫停
        let batch = (conc * BATCH_PER_WORKER).max(1);
        let mut start = 0;
        while start < tasks.len() {
            ctx.checkpoint().await;
            let end = (start + batch).min(tasks.len());
            scan_batch(ScanBatch {
                name,
                prov,
                host,
                path,
                n,
                timeout,
                workers: conc.min(end - start),
                range: (start, end),
                tasks: tasks.clone(),
                cls: cls.clone(),
                pops: pops.clone(),
                done: done.clone(),
                last_pct: last_pct.clone(),
                net: ctx.cdn.net().clone(),
                gate: ctx.gate.clone(),
                was_dead: was_dead.clone(),
                week,
            })
            .await;
            start = end;
        }
        let cls = cls.lock().unwrap().clone();
        let pops = pops.lock().unwrap().clone();
        let mut lists: [Vec<u32>; 3] = [vec![], vec![], vec![]];
        for (i, c) in cls.iter().enumerate() {
            match *c {
                TW => lists[0].push(tasks[i]),
                GLOBAL => lists[1].push(tasks[i]),
                _ => lists[2].push(tasks[i]),
            }
        }
        let mut top: Vec<(String, u32)> = pops.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(10);
        let mut ps = ProviderScan {
            provider: name.to_string(),
            tw: lists[0].len(),
            global: lists[1].len(),
            dead: lists[2].len(),
            top_pops: top.clone(),
            ..Default::default()
        };
        // 安全檢查：完全沒抓到 POP（回應都不是這家 CDN，可能被中間設備攔截），不覆蓋舊結果
        if top.is_empty() {
            // 一個都沒回：別家掃得到的話，多半是探測用的網站停用了（3.8.0：Gcore 換過一次），不是網路被攔截
            let msg = if ps.global == 0 {
                format!(
                    "沒有任何節點回應 {} 的探測（{host}），不覆蓋舊結果；別家 CDN 正常的話，可能是這個網站停用了",
                    prov.label
                )
            } else {
                format!("沒有任何回應帶有 {} 的 POP 特徵，疑似網路被攔截，不覆蓋舊結果", prov.label)
            };
            info!("[{name}] {msg}");
            ps.note = Some(msg);
            report.providers.push(ps);
            report.done.push(name.to_string());
            continue;
        }
        // 安全檢查：若幾乎全部 Dead，多半是本機網路問題，不覆蓋舊結果
        if ((ps.tw + ps.global) as f64) < tasks.len() as f64 * 0.02 {
            let msg = format!("可用網段過少（{}），疑似網路異常，不覆蓋舊結果", ps.tw + ps.global);
            info!("[{name}] {msg}");
            ps.note = Some(msg);
            report.providers.push(ps);
            report.done.push(name.to_string());
            continue;
        }
        for (k, label) in [(0, "TW"), (1, "Global"), (2, "Dead")] {
            let mut l = lists[k].clone();
            l.sort_unstable();
            let body: String = l.iter().map(|p| format!("{}.0/24\n", util::prefix24_str(*p))).collect();
            let body = if body.is_empty() { "\n".to_string() } else { body };
            ps.changed |= write_if_changed(&out_dir.join(format!("{name}-ipv4-{label}.txt")), body.as_bytes())?;
        }
        ps.written = true;
        report.changed |= ps.changed;
        info!(
            "[{name}] 完成 TW {} / Global {} / Dead {}；POP 分布 {}",
            ps.tw,
            ps.global,
            ps.dead,
            top.iter().map(|(p, c)| format!("{p}:{c}")).collect::<Vec<_>>().join(" ")
        );
        report.providers.push(ps);
        report.done.push(name.to_string());
    }
    let done = out_dir.join(".done");
    if report.changed || !done.exists() {
        write_if_changed(&done, util::iso(util::now_ms()).as_bytes())?;
    }
    if report.changed {
        ctx.cdn.reload_ranges();
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn gate(per_sec: u32) -> Arc<LineGate> {
        let g = LineGate::new(crate::tests::MockNet::new());
        drop(g.watch("test", per_sec, vec![]).await);
        g
    }

    /// 3.7.3：上次沒回應的網段每週只抽兩個，三週把六個位置輪完
    #[test]
    fn dead_subnets_rotate_samples() {
        let p = expand_to_24("192.0.2.0/24")[0];
        assert_eq!(plan_samples(p, 6, false, 1), samples(p, 6), "一般網段不變");
        let mut seen = HashSet::new();
        for w in 0..3 {
            let v = plan_samples(p, 6, true, w);
            assert_eq!(v.len(), DEAD_SAMPLES);
            seen.extend(v);
        }
        assert_eq!(seen, samples(p, 6).into_iter().collect());
        assert_eq!(plan_samples(p, 1, true, 5), samples(p, 1), "只抽一個時照抽");
    }

    /// 暫停的時鐘下跑 `jobs` 個 `admit()`（`workers` 個同時），回傳每一秒開始了幾個
    async fn starts_per_second(p: Arc<LineGate>, jobs: usize, workers: usize, stall_first: Duration) -> Vec<usize> {
        let t0 = tokio::time::Instant::now();
        let idx = Arc::new(AtomicUsize::new(0));
        let times = Arc::new(Mutex::new(Vec::new()));
        let mut set = tokio::task::JoinSet::new();
        for w in 0..workers {
            let (p, idx, times) = (p.clone(), idx.clone(), times.clone());
            set.spawn(async move {
                loop {
                    let i = idx.fetch_add(1, Ordering::Relaxed);
                    if i >= jobs {
                        return;
                    }
                    p.admit(1).await;
                    p.done(1, 0);
                    times.lock().unwrap().push(t0.elapsed());
                    // 第一個工作者的第一個探測卡住（逾時），其他工作者的名額照常
                    if w == 0 && i == 0 {
                        tokio::time::sleep(stall_first).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(3)).await;
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
        let t = times.lock().unwrap();
        let secs = t.iter().map(|d| d.as_secs() as usize).max().unwrap_or(0) + 1;
        let mut out = vec![0; secs];
        for d in t.iter() {
            out[d.as_secs() as usize] += 1;
        }
        out
    }

    /// 3.5.0 B8：每秒開始的探測不超過上限（以前 400 個工作者同時打，每秒上千條新連線）
    #[tokio::test(start_paused = true)]
    async fn scan_paced_never_exceeds_per_sec() {
        let per = starts_per_second(gate(20).await, 200, 50, Duration::from_millis(3)).await;
        assert!(per.iter().all(|n| *n <= 20), "{per:?}");
        assert!(per.len() >= 10, "200 個、每秒 20 個要 10 秒：{per:?}");
    }

    /// 3.5.0 B8：前面的探測卡住 10 秒之後，不會一次補回落後的（拿到名額才登記）
    #[tokio::test(start_paused = true)]
    async fn scan_no_burst_after_stall() {
        let p = gate(10).await;
        // 先登記一些，然後整個停 10 秒（像所有工作者都在等逾時）
        for _ in 0..5 {
            p.admit(1).await;
            p.done(1, 0);
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        let per = starts_per_second(p, 60, 30, Duration::from_secs(10)).await;
        assert!(per.iter().all(|n| *n <= 10), "卡住之後不爆發：{per:?}");
    }

    #[test]
    fn lite_halves_rate() {
        assert_eq!(effective_per_sec(100, false), 100);
        assert_eq!(effective_per_sec(100, true), 50);
        assert_eq!(effective_per_sec(1, true), 1);
        assert_eq!(effective_per_sec(0, false), 1);
    }

    #[test]
    fn expand_and_sample() {
        assert_eq!(
            expand_to_24("104.16.0.0/22")
                .iter()
                .map(|p| util::prefix24_str(*p))
                .collect::<Vec<_>>(),
            vec!["104.16.0", "104.16.1", "104.16.2", "104.16.3"]
        );
        assert_eq!(expand_to_24("104.16.5.7/26").len(), 1);
        assert_eq!(expand_to_24("104.16.5.7").len(), 1);
        assert_eq!(expand_to_24("104.16.0.0/13").len(), 2048);
        assert!(expand_to_24("x/24").is_empty());
        let s: Vec<String> = samples(util::parse_prefix24("1.2.3").unwrap(), 6)
            .iter()
            .map(|i| i.to_string())
            .collect();
        assert_eq!(s, vec!["1.2.3.1", "1.2.3.43", "1.2.3.85", "1.2.3.127", "1.2.3.169", "1.2.3.211"]);
    }
}
