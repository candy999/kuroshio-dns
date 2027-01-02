//! 線路與服務觀測（3.8.0，規格 13）裡屬於主程式的部分：讀外部公開資料，並把兩邊接起來。
//!
//! 量測、預警與換節點在 `kuroshio_cdn::linewatch`；[`ext`] 只把外部資料變成畫面上的參考數字與
//! [`ExtHint`](kuroshio_cdn::linewatch::ExtHint)（叫那一邊提早檢查，不直接換節點）。[`LineHub`] 負責：
//! 定時讀外部資料、告訴 CDN 那一邊哪些常用服務有人用、存檔、把兩邊的 JSON 併成一份。

pub mod ext;

pub use ext::{ExtConfig, ExtState};

use crate::persist::{Opts, Persister, Snapshot};
use crate::resolver::Resolver;
use kuroshio_cdn::linewatch::{LineService, Range, ServiceUse, FILE as OWN_FILE};
use kuroshio_cdn::Cdn;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 多久看一次常用服務有沒有人用（秒）。只讀既有的統計，查詢路徑不為它多做事
const USED_EVERY_SECS: u64 = 600;
/// 存檔的時段（秒）：UTC 0、6、12、18 點之後第一次寫快照時寫，另外停止與手動儲存時也寫
const SAVE_EVERY_SECS: u64 = 6 * 3600;
/// 畫面上機房的順序
const POPS: [&str; 6] = ["TPE", "KHH", "HKG", "NRT", "KIX", "SIN"];

/// 線路與服務觀測（一輪一個；CDN 沒開、`cdn.watch` 關著、`linewatch.enabled` 關著就沒有）
pub struct LineHub {
    cdn: Arc<Cdn>,
    resolver: Arc<Resolver>,
    /// 快照目錄（後台顯示紀錄檔多大）
    dir: std::path::PathBuf,
    pub ext: ExtState,
    /// 常用服務的網域 → 第幾個
    hosts: HashMap<String, usize>,
    ids: Vec<String>,
    /// 上一次看到的次數（[`crate::stats::Stats::service_hits`]）
    hits: Mutex<Vec<u64>>,
    /// 上一輪正在「懷疑」的 CDN（剛開始懷疑的才去看官方公告）
    suspects: Mutex<Vec<&'static str>>,
    /// 上一次存檔是哪一個時段
    saved: AtomicU32,
    /// 下一次登記快照時一定要給（停止、手動儲存、匯出備份）
    save_now: AtomicBool,
}

fn now() -> u64 {
    crate::persist::now_secs()
}

impl LineHub {
    /// 讀回上次的紀錄、交代常用服務清單。不連外；定時的工作由 [`LineHub::spawn`] 開始
    pub fn new(cfg: &Value, resolver: &Arc<Resolver>, cdn: &Arc<Cdn>, persister: &Mutex<Persister>) -> Option<Arc<LineHub>> {
        if !cdn.cfg.linewatch.enabled {
            return None;
        }
        let (own, saved) = {
            let mut p = persister.lock().unwrap();
            (p.load(OWN_FILE), p.load(ext::FILE))
        };
        if let Some(b) = own {
            cdn.linewatch_restore(&b);
        }
        let saved: Option<Value> = saved.and_then(|b| serde_json::from_slice(&b).ok());
        let sources = ext::sources::load(&crate::app::share_dir(cfg));
        let ext = ExtState::new(ExtConfig::from_config(cfg, cdn.cfg.linewatch.lite), sources, saved.as_ref(), now());
        let list = ext.services();
        let mut hosts = HashMap::new();
        for (i, s) in list.iter().enumerate() {
            for h in &s.hosts {
                hosts.entry(h.clone()).or_insert(i);
            }
        }
        let ids = list.iter().map(|s| s.id.clone()).collect();
        cdn.set_line_services(
            list.into_iter()
                .map(|s| LineService {
                    id: s.id,
                    name: s.name,
                    hosts: s.hosts,
                })
                .collect(),
        );
        Some(Arc::new(LineHub {
            cdn: cdn.clone(),
            resolver: resolver.clone(),
            dir: crate::app::persist_dir(cfg),
            ext,
            hosts,
            ids,
            hits: Mutex::new(Vec::new()),
            suspects: Mutex::new(Vec::new()),
            saved: AtomicU32::new((now() / SAVE_EVERY_SECS) as u32),
            save_now: AtomicBool::new(false),
        }))
    }

    /// 開始定時的工作：每 [`ext::TICK_SECS`] 秒一次，記憶體吃緊、系統時間還沒對時就先不連外
    pub fn spawn(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            let (mut last_used, mut released) = (0u64, false);
            loop {
                tokio::time::sleep(Duration::from_secs(ext::TICK_SECS)).await;
                let p = crate::app::pressure();
                if p == crate::sysinfo::Pressure::Critical {
                    if !released {
                        me.cdn.linewatch_release_memory();
                    }
                    released = true;
                    continue;
                }
                if p != crate::sysinfo::Pressure::Normal || !crate::clock::synced() {
                    continue;
                }
                released = false;
                let t = now();
                if t.saturating_sub(last_used) >= USED_EVERY_SECS || t < last_used {
                    me.note_used(t);
                    last_used = t;
                }
                me.tick(t).await;
            }
        });
    }

    /// 一輪：交代電信與串接狀態、路線剛起疑的 CDN，讀一份到期的外部資料，把提示轉給 CDN 那一邊
    async fn tick(&self, t: u64) {
        let (group, asns) = crate::observe::isp_group_asns().map_or((None, Vec::new()), |(g, a)| (Some(g), a));
        self.ext.set_isp(group.as_deref(), &asns);
        // 串接中節點由上游選、這台不量：外部資料照讀（畫面還是看得到），但用小機器的間隔，也不發提示
        let chained = crate::chain::cdn_by_upstream();
        self.ext.set_chained(chained);
        // 每天的流量上限（`linewatch.dailyMB`）是全部加起來的：用到八成就先不讀外部資料，留給異常時的檢查
        self.ext.set_saving(!self.cdn.linewatch_ext_bytes(self.ext.bytes_today(t)));
        let cur = self.cdn.linewatch_suspects();
        let before = std::mem::replace(&mut *self.suspects.lock().unwrap(), cur.clone());
        for p in cur.iter().filter(|p| !before.contains(p)) {
            self.ext.note_alert(t, Some(p));
        }
        for h in self.ext.tick(t).await {
            if !chained {
                self.cdn.linewatch_hint(h);
            }
        }
    }

    /// 統計裡次數有增加（或第一次看就有）的常用服務：最近有人用
    fn note_used(&self, t: u64) {
        let new = self.resolver.stats.service_hits(&self.hosts, self.ids.len());
        let old = std::mem::replace(&mut *self.hits.lock().unwrap(), new.clone());
        let used: Vec<ServiceUse> = (self.ids.iter().zip(&new).enumerate())
            // 換日從 0 重來：比上次少就當成重新開始數
            .filter(|(i, (_, n))| **n > 0 && **n != old.get(*i).copied().unwrap_or(0))
            .map(|(_, (id, _))| ServiceUse {
                id: id.clone(),
                last_used: t,
                ip: None,
            })
            .collect();
        if !used.is_empty() {
            self.cdn.note_services_used(&used);
        }
    }

    /// WAN 變了：外部資料的連線失敗重新算、電信重新認
    pub fn wan_changed(&self) {
        self.ext.wan_changed(now());
    }

    // ------------------------------------------------------------ 存檔

    /// 下一次登記快照時一定給（停止、手動儲存、匯出備份時先呼叫）
    pub fn save_now(&self) {
        self.save_now.store(true, Ordering::Relaxed);
    }

    /// 快照來源：內容每分鐘都在變，照一般的方式登記會每幾分鐘寫一次 Flash；這裡只在換時段或 [`LineHub::save_now`] 時給
    pub fn snapshots(&self) -> Vec<(String, Snapshot, Opts)> {
        self.snapshots_at(now())
    }

    fn snapshots_at(&self, t: u64) -> Vec<(String, Snapshot, Opts)> {
        let slot = (t / SAVE_EVERY_SECS) as u32;
        let forced = self.save_now.swap(false, Ordering::Relaxed);
        if !forced && self.saved.load(Ordering::Relaxed) == slot {
            return Vec::new();
        }
        self.saved.store(slot, Ordering::Relaxed);
        // 沒寫到很快會再量到：停止時排在學到的資料後面
        let opts = || Opts {
            relearn: true,
            ..Opts::default()
        };
        let mut v = vec![(OWN_FILE.to_string(), Snapshot::Bytes(self.cdn.linewatch_snapshot()), opts())];
        if let Ok(b) = serde_json::to_vec(&self.ext.snapshot()) {
            v.push((ext::FILE.to_string(), Snapshot::Bytes(b), opts()));
        }
        v
    }

    // ------------------------------------------------------------ 給畫面的 JSON

    /// 公開的那一份（`/api/public/line`、詳細頁）：內容跟後台一樣；網站、常用服務達到 `min_clients` 位使用者
    /// （跟網站排行同一個門檻）才寫名稱與節點。門檻是 1（只給區網看）就全部都寫
    pub fn public_json(&self, range: Range, min_clients: u64) -> Value {
        let stats = &self.resolver.stats;
        let reached = stats.services_reached(&self.hosts, self.ids.len(), min_clients);
        let shown = |id: &str| self.ids.iter().position(|x| x == id).is_some_and(|i| reached[i]);
        let sites: HashMap<String, usize> = match min_clients {
            0 | 1 => HashMap::new(),
            _ => (self.cdn.linewatch_sites().iter().enumerate())
                .map(|(i, s)| (s.to_string(), i))
                .collect(),
        };
        let known = stats.services_reached(&sites, sites.len(), min_clients);
        // 門檻看的是主網域，寫的也是主網域：子網域可能是某個人專用的
        let named = |s: &str| match min_clients {
            0 | 1 => Some(s.to_string()),
            _ => sites.get(s).filter(|i| known[**i]).and_then(|_| crate::stats::site_of(s)),
        };
        let v = self.merged(self.cdn.linewatch_public(range, &shown, &named), range);
        self.with_usage(v, self.ext.report_json(now(), false))
    }

    /// 後台的那一份（`/api/linewatch`，要登入）
    pub fn admin_json(&self, range: Range) -> Value {
        let v = self.merged(self.cdn.linewatch_admin(range), range);
        self.with_usage(v, self.ext.report_json(now(), true))
    }

    /// 外部來源的狀況、今天的用量
    fn with_usage(&self, mut v: Value, ext: Value) -> Value {
        if v["enabled"] != true {
            return v;
        }
        v["budget"]["extBytesToday"] = ext["bytesToday"].clone();
        let size = |f: &str| {
            let (raw, zst) = (self.dir.join(f), self.dir.join(format!("{f}.zst")));
            std::fs::metadata(raw).or_else(|_| std::fs::metadata(zst)).map_or(0, |m| m.len())
        };
        v["budget"]["flashBytes"] = json!(size(OWN_FILE) + size(ext::FILE));
        v["ext"] = ext;
        v
    }

    /// `/api/status` 的 `linewatch`
    pub fn status_json(&self) -> Value {
        let mut v = self.cdn.linewatch_status();
        v["ext"] = self.ext.status_json(now());
        v
    }

    fn merged(&self, own: Value, range: Range) -> Value {
        let days = match range {
            Range::Day => 0,
            Range::Week => 7,
            Range::Month => 30,
        };
        let step = own["latency"]["stepSec"].as_u64().unwrap_or(300).max(1);
        let grid = ext::Grid {
            t0: own["latency"]["t0"].as_u64().unwrap_or(0) / 1000,
            step,
            n: match range {
                Range::Day => 86_400 / step,
                Range::Week => 168,
                Range::Month => 30,
            } as usize,
        };
        merge(own, self.ext.public_json(now(), grid, days), crate::chain::cdn_by_upstream())
    }
}

/// 把外部資料併進自己量到的那一份。兩邊各自只放可以公開的欄位，這裡不另外加內容
fn merge(mut own: Value, mut ext: Value, chained: bool) -> Value {
    if own["enabled"] != true || ext["enabled"] != true {
        return json!({ "enabled": false });
    }
    own["isp"] = ext["ispGroup"].take();
    own["chainedFromUpstream"] = json!(chained);
    own["latency"]["isp"] = ext["isp"].take();
    own["latency"]["ispNote"] = ext["ispNote"].take();
    own["sources"] = ext["sources"].take();
    let take = |v: &mut Value| match v.take() {
        Value::Array(a) => a,
        _ => Vec::new(),
    };
    // 服務：兩邊是同一份清單
    let mut list = take(&mut ext["services"]);
    for s in own["services"].as_array_mut().into_iter().flatten() {
        if let Some(e) = list.iter_mut().find(|e| e["id"] == s["id"]) {
            let mut o = e["official"].take();
            uptime(&mut o);
            s["official"] = o;
        }
    }
    // CDN：自己量到的在前，只有官方燈號的接在後面
    let mut mine = take(&mut own["cdn"]);
    for mut e in take(&mut ext["cdn"]) {
        uptime(&mut e["official"]);
        let i = mine.iter().position(|c| c["id"] == e["id"]).unwrap_or_else(|| {
            mine.push(json!({ "id": e["id"], "name": e["name"], "own": { "state": "nodata" }, "pops": [] }));
            mine.len() - 1
        });
        let c = &mut mine[i];
        c["official"] = e["official"].take();
        c["incidents"] = e["incidents"].take();
        let (a, mut b) = (take(&mut c["pops"]), take(&mut e["pops"]));
        let pops: Vec<Value> = POPS
            .iter()
            .filter_map(|code| {
                let own = a.iter().find(|p| p["code"] == *code);
                let off = b.iter_mut().find(|p| p["code"] == *code);
                if own.is_none() && off.is_none() {
                    return None;
                }
                let mut p = own.cloned().unwrap_or_else(|| json!({ "code": code, "own": "nodata" }));
                if let Some(o) = off {
                    uptime(o);
                    for k in ["official", "officialDays", "uptime"] {
                        if let Some(x) = o.get_mut(k) {
                            p[k] = x.take();
                        }
                    }
                }
                Some(p)
            })
            .collect();
        c["pops"] = Value::Array(pops);
    }
    own["cdn"] = Value::Array(mine);
    own
}

/// 官方每天的正常比例 → 一個數字（有資料的日子平均，滿 3 天才給）；每天的明細不送
fn uptime(o: &mut Value) {
    let Some(d) = o.as_object_mut().and_then(|o| o.remove("days")) else {
        return;
    };
    let v: Vec<f64> = d["ok"].as_array().into_iter().flatten().filter_map(Value::as_f64).collect();
    if v.len() >= 3 {
        o["uptime"] = json!((v.iter().sum::<f64>() / v.len() as f64 * 10_000.0).round() / 10_000.0);
    }
}

#[cfg(test)]
mod tests;
