//! 這筆查詢是哪一台裝置問的（3.7.0）：裝置清單（`clients`）與辨識。
//!
//! 查詢路徑上每筆呼叫一次 [`Clients::identify`]：沒設定時只搬一個 IP、比兩個 32 位元的原子變數，不配置記憶體、不拿鎖。
//!
//! 辨識的來源：
//! - 連進來的位址（一般情況）。
//! - 本機的 dnsmasq 附上的裝置 IP／MAC（OpenWrt 的 `dnsmasq-upstream` 模式）：**只有** `listen.plain.clientInfo` 開著、
//!   而且從 loopback 用一般 DNS 問的才相信；其他來源帶的一律不看，不然區網裝置可以冒充別台。
//! - 鄰居表（[`crate::neigh`]）：清單裡有填 MAC 才在背景讀，把 IP（含會換的 IPv6）對到 MAC。
//!
//! 這裡認出來的 IP 只給過濾規則、統計與查詢紀錄用。存取控制、串接的身分與豁免、`version.kuroshio` 這些安全判斷
//! 一律看連進來的真實位址（`Ctx::client`）。

use crate::neigh::{format_mac, parse_mac, Mac};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

/// 最多幾台
pub const MAX_CLIENTS: usize = 256;
/// 一台最多幾個 IP／網段／MAC
pub const MAX_IDS: usize = 64;
/// 一台最多幾個標籤
pub const MAX_TAGS: usize = 32;
/// 名稱、標籤最多幾個字
const NAME_MAX: usize = 64;

/// 鄰居表平常多久讀一次
const NEIGH_EVERY: Duration = Duration::from_secs(60);
/// 有認不出 MAC 的來源時，最快多久再讀一次
const NEIGH_MIN_GAP: Duration = Duration::from_secs(5);
/// 從系統的表裡消失後，再記多久（裝置安靜一陣子系統就會忘掉它）
const NEIGH_KEEP_SECS: u32 = 3600;

/// 連續幾筆都來自同一個位址，才談「是不是看不到個別裝置」
const RUN_MIN: u32 = 100;
const RUN_MAX: u32 = 100_000;

/// 裝置清單裡的一台
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub tags: Vec<String>,
}

/// 問這一筆的裝置
#[derive(Debug, Clone)]
pub struct Who {
    /// 裝置的 IP；認不出來時是連進來的位址
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    /// 在裝置清單裡才有
    pub known: Option<Arc<Known>>,
}

impl Who {
    pub fn ip_only(ip: IpAddr) -> Who {
        Who {
            ip,
            mac: None,
            known: None,
        }
    }

    /// 給過濾引擎比對 `$client`、`$ctag` 用
    pub fn as_filter(&self) -> kuroshio_filter::ClientRef<'_> {
        kuroshio_filter::ClientRef {
            ip: self.ip,
            mac: self.mac,
            name: self.known.as_ref().map(|k| k.name.as_str()),
            tags: self.known.as_ref().map(|k| k.tags.as_slice()).unwrap_or(&[]),
        }
    }
}

/// 同一個前綴長度的網段：遮罩後的位址 → 裝置
#[derive(Debug)]
struct Nets {
    v6: bool,
    bits: u8,
    map: HashMap<IpAddr, Arc<Known>>,
}

/// 裝置清單與辨識
#[derive(Debug, Default)]
pub struct Clients {
    ips: HashMap<IpAddr, Arc<Known>>,
    macs: HashMap<Mac, Arc<Known>>,
    /// 前綴長的在前面
    nets: Vec<Nets>,
    /// 清單照順序（管理 API 用）
    list: Vec<Arc<Known>>,
    /// 寫錯而略過的
    problems: Vec<String>,
    /// 相信本機 dnsmasq 附上的裝置資訊（`listen.plain.clientInfo`）
    trust: bool,
    /// OpenWrt：dnsmasq 在前面、沒有附上裝置資訊的原因（`listen.plain.clientInfoNote`，UCI 轉換填的）
    note: String,
    /// 要不要 MAC（清單裡有填，或規則要用）；要了之後背景才讀鄰居表
    mac_wanted: AtomicBool,
    neigh_task: OnceLock<()>,
    /// IP → （MAC, 最後一次在系統表裡看到的秒數）。寫的人只換掉整張表，讀的人不等
    neigh: RwLock<HashMap<IpAddr, (Mac, u32)>>,
    neigh_wake: AtomicBool,
    /// 最近的來源：位址的 32 位元摘要、連續幾筆都一樣、有沒有看過不同的
    last_src: AtomicU32,
    run: AtomicU32,
    varied: AtomicBool,
}

/// 遮掉主機位元
fn masked(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0)).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0)).into()),
    }
}

/// IP 或網段（`192.168.1.77/24` 照網段的意思，等於 `192.168.1.0/24`）
fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = match s.split_once('/') {
        Some((ip, b)) => (ip, Some(b.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    (bits <= max).then(|| (masked(ip, bits), bits))
}

fn fold(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v) => u32::from(v),
        IpAddr::V6(v) => {
            let s = v.octets();
            s.as_chunks::<4>()
                .0
                .iter()
                .fold(0x9e37_79b9u32, |h, c| h.rotate_left(7) ^ u32::from_be_bytes(*c))
        }
    }
}

fn strs(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s.split([',', '\n']).map(str::trim).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    }
}

impl Clients {
    /// 由設定建立（`clients`、`listen.plain.clientInfo`）。寫錯的略過，原因記在 [`Clients::status_json`] 的 `problems`
    pub fn from_cfg(cfg: &Value) -> Arc<Clients> {
        let get = |k: &str| kuroshio_config::get(cfg, k);
        let mut c = Clients {
            trust: get("listen.plain.clientInfo").and_then(Value::as_bool).unwrap_or(false),
            note: get("listen.plain.clientInfoNote").and_then(Value::as_str).unwrap_or("").to_string(),
            ..Default::default()
        };
        let empty = vec![];
        let rows = get("clients").and_then(Value::as_array).unwrap_or(&empty);
        let mut names = HashSet::new();
        for (i, row) in rows.iter().enumerate() {
            if c.list.len() >= MAX_CLIENTS {
                c.problems
                    .push(format!("裝置最多 {MAX_CLIENTS} 台，第 {} 台之後的沒有採用", MAX_CLIENTS + 1));
                break;
            }
            if let Err(e) = c.add(row, &mut names) {
                c.problems.push(format!("第 {} 台：{e}，這一台略過", i + 1));
            }
        }
        c.nets.sort_by_key(|n| std::cmp::Reverse(n.bits));
        for p in &c.problems {
            tracing::warn!("裝置清單：{p}");
        }
        c.mac_wanted = AtomicBool::new(!c.macs.is_empty());
        let c = Arc::new(c);
        if c.mac_wanted.load(Relaxed) {
            c.want_mac();
        }
        c
    }

    fn add(&mut self, row: &Value, names: &mut HashSet<String>) -> Result<(), String> {
        let name = row.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if name.is_empty() {
            return Err("沒有名稱".into());
        }
        if name.chars().count() > NAME_MAX || name.chars().any(char::is_control) {
            return Err(format!("名稱最多 {NAME_MAX} 個字、不能有控制字元"));
        }
        // 規則的 $client 用同一格寫 IP、網段或名稱，`~` 開頭是排除：名稱長得像這些就分不出來
        if parse_net(name).is_some() || parse_mac(name).is_some() || name.starts_with('~') {
            return Err(format!("名稱「{name}」不能是 IP、網段、MAC，也不能用 ~ 開頭"));
        }
        if names.contains(name) {
            return Err(format!("名稱「{name}」重複"));
        }
        let mut tags: Vec<String> = Vec::new();
        for t in strs(row.get("tags")) {
            let ok = t.len() <= NAME_MAX && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !ok {
                self.problems
                    .push(format!("「{name}」的標籤「{t}」只能用小寫英文、數字與底線，這個標籤略過"));
            } else if tags.len() >= MAX_TAGS {
                self.problems.push(format!("「{name}」的標籤最多 {MAX_TAGS} 個，多的略過"));
                break;
            } else if !tags.iter().any(|x| x == t) {
                tags.push(t.to_string());
            }
        }
        let known = Arc::new(Known {
            name: name.to_string(),
            tags,
        });
        let mut used = 0;
        for id in strs(row.get("ids")) {
            if used >= MAX_IDS {
                self.problems
                    .push(format!("「{name}」的 IP／網段／MAC 最多 {MAX_IDS} 個，多的略過"));
                break;
            }
            let slot = if let Some(m) = parse_mac(id) {
                self.macs.entry(m).or_insert_with(|| known.clone())
            } else if let Some((net, bits)) = parse_net(id) {
                let v6 = net.is_ipv6();
                if bits == if v6 { 128 } else { 32 } {
                    self.ips.entry(net).or_insert_with(|| known.clone())
                } else {
                    let i = self.nets.iter().position(|n| n.v6 == v6 && n.bits == bits).unwrap_or_else(|| {
                        self.nets.push(Nets {
                            v6,
                            bits,
                            map: HashMap::new(),
                        });
                        self.nets.len() - 1
                    });
                    self.nets[i].map.entry(net).or_insert_with(|| known.clone())
                }
            } else {
                self.problems.push(format!("「{name}」的「{id}」不是 IP、網段或 MAC，這一項略過"));
                continue;
            };
            if Arc::ptr_eq(slot, &known) {
                used += 1;
            } else {
                let other = slot.name.clone();
                self.problems.push(format!("「{name}」的「{id}」已經屬於「{other}」，這一項略過"));
            }
        }
        if used == 0 {
            return Err(format!("「{name}」沒有可以用的 IP、網段或 MAC"));
        }
        names.insert(name.to_string());
        self.list.push(known);
        Ok(())
    }

    /// 這筆查詢是哪一台裝置問的。每筆查詢呼叫一次
    pub fn identify(&self, ctx: &crate::resolver::Ctx, query: &kuroshio_proto::Message) -> Who {
        let mut who = Who::ip_only(ctx.client.to_canonical());
        let mut attached = false;
        if self.trust && who.ip.is_loopback() && matches!(ctx.proto, "udp" | "tcp") {
            let (ip, mac) = kuroshio_proto::logic::attached_client(query);
            attached = ip.is_some();
            who.ip = ip.unwrap_or(who.ip);
            who.mac = mac;
        }
        if ctx.proto != "internal" {
            self.note_source(who.ip, attached);
        }
        if who.mac.is_none() && self.mac_wanted.load(Relaxed) && !who.ip.is_loopback() {
            who.mac = self.mac_of(who.ip);
            if who.mac.is_none() && !self.neigh_wake.load(Relaxed) {
                self.neigh_wake.store(true, Relaxed);
            }
        }
        who.known = self.lookup(who.ip, who.mac);
        who
    }

    /// 精確 IP → MAC → 最長的網段
    fn lookup(&self, ip: IpAddr, mac: Option<Mac>) -> Option<Arc<Known>> {
        if self.list.is_empty() {
            return None;
        }
        self.ips
            .get(&ip)
            .or_else(|| mac.and_then(|m| self.macs.get(&m)))
            .or_else(|| {
                self.nets
                    .iter()
                    .filter(|n| n.v6 == ip.is_ipv6())
                    .find_map(|n| n.map.get(&masked(ip, n.bits)))
            })
            .cloned()
    }

    fn mac_of(&self, ip: IpAddr) -> Option<Mac> {
        self.neigh.read().unwrap().get(&ip).map(|(m, _)| *m)
    }

    /// 這個 IP 在裝置清單裡的名稱（顯示用；不在查詢路徑上）
    pub fn name_of(&self, ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        self.lookup(ip, self.mac_of(ip)).map(|k| k.name.clone())
    }

    /// 在 API 的每一筆加上裝置名稱：`from` 欄位是 IP，認得的寫進 `to`
    pub fn annotate(&self, rows: Option<&mut Value>, from: &str, to: &str) {
        if self.list.is_empty() {
            return;
        }
        for r in rows.and_then(Value::as_array_mut).into_iter().flatten() {
            let ip = r.get(from).and_then(Value::as_str).and_then(|s| s.parse().ok());
            if let Some(n) = ip.and_then(|ip| self.name_of(ip)) {
                r[to] = json!(n);
            }
        }
    }

    // ---------------- 看不看得到個別裝置 ----------------

    /// 只用讀取與單純寫入（多執行緒同時寫只會少算幾筆），不做讀改寫的原子操作
    fn note_source(&self, ip: IpAddr, attached: bool) {
        let h = fold(ip);
        let run = self.run.load(Relaxed);
        if !attached && run > 0 && self.last_src.load(Relaxed) == h {
            if run < RUN_MAX {
                self.run.store(run + 1, Relaxed);
            }
            return;
        }
        // 換了一個來源，或 dnsmasq 有附上裝置資訊（只有一台在用也算看得到）
        if (attached || run > 0) && !self.varied.load(Relaxed) {
            self.varied.store(true, Relaxed);
        }
        self.last_src.store(h, Relaxed);
        self.run.store(u32::from(!attached), Relaxed);
    }

    /// 看不看得到個別裝置。`state`：
    /// - `hidden`：確定看不到（`reason`、`text` 說明原因與怎麼解決）
    /// - `maybe`：最近的查詢全部來自這台機器自己或閘道；只有一台在用時是正常的，前面有另一套 DNS 時就是看不到
    /// - `single`：最近只有一個來源（不是上面那些），不算問題
    /// - `ok`：看得到；`unknown`：查詢還太少
    fn visibility(&self, place: &Place) -> Value {
        let out = |state: &str, reason: &str, source: Option<IpAddr>, text: String| json!({ "state": state, "reason": reason, "source": source.map(|s| s.to_string()), "text": text });
        const MODE: &str = "把「DNS 接管方式」改成「重定向」「積極劫持」或「取代 dnsmasq」，黑潮就能直接看到每一台";
        let why = match self.note.as_str() {
            "off" => Some(format!("dnsmasq 在黑潮前面，「dnsmasq 附上裝置資訊」關著。打開它，或{MODE}。")),
            "other-dns" => Some(format!(
                "dnsmasq 在黑潮前面，而且還設了別的 DNS 伺服器；為了不讓裝置的 IP 與 MAC 傳給它們，沒有附上裝置資訊。\
                 拿掉 dnsmasq 裡其他的 DNS 轉送，或{MODE}。"
            )),
            "unsupported" => Some(format!("dnsmasq 在黑潮前面，這個韌體的 dnsmasq 沒有附上裝置資訊的設定。{MODE}。")),
            _ => None,
        };
        if let Some(t) = why {
            return out(
                "hidden",
                &format!("dnsmasq-{}", self.note),
                None,
                format!("目前看不到個別裝置：{t}"),
            );
        }
        let last = self.last_src.load(Relaxed);
        if self.run.load(Relaxed) < RUN_MIN {
            let state = if self.varied.load(Relaxed) { "ok" } else { "unknown" };
            return out(state, "", None, String::new());
        }
        const FRONT: &str = "如果其他裝置也在用，代表黑潮前面還有另一套 DNS（例如 AdGuard Home、dnsmasq、Pi-hole）把查詢轉過來，\
                             這時看不到個別裝置，用裝置寫的規則不會生效。解法：讓裝置直接問黑潮";
        if let Some(ip) = place.own.iter().copied().find(|i| fold(*i) == last) {
            if ip.is_loopback() && self.trust {
                return out(
                    "hidden",
                    "not-attached",
                    Some(ip),
                    "目前看不到個別裝置：設定成相信本機 dnsmasq 附上的裝置資訊，但最近的查詢都沒有附上。\
                     請確認 dnsmasq 有 add-subnet=32,128、add-mac、strip-subnet、strip-mac。"
                        .into(),
                );
            }
            return out(
                "maybe",
                "self",
                Some(ip),
                format!("最近的查詢全部來自這台機器自己（{ip}）。只有這台在用的話是正常的。{FRONT}；前面是本機的 dnsmasq 時，也可以讓它附上裝置資訊。"),
            );
        }
        if let Some(ip) = place.gateway.filter(|g| fold(*g) == last) {
            return if place.container {
                out(
                    "hidden",
                    "container-gateway",
                    Some(ip),
                    format!(
                        "目前看不到個別裝置：最近的查詢全部來自容器的閘道（{ip}），Docker 把來源位址換掉了。\
                         Linux 主機改用 host 網路（network_mode: host）；Docker Desktop（Windows、Mac）看不到真正的來源，要改用直接安裝的版本。"
                    ),
                )
            } else {
                out(
                    "maybe",
                    "gateway",
                    Some(ip),
                    format!("最近的查詢全部來自路由器（{ip}），多半是路由器把大家的 DNS 轉過來。這時看不到個別裝置，用裝置寫的規則不會生效。解法：讓路由器的 DHCP 直接發黑潮的位址當 DNS。"),
                )
            };
        }
        out("single", "", None, String::new())
    }

    // ---------------- 鄰居表 ----------------

    /// 需要 MAC（清單裡有填，或規則要用）：第一次呼叫時開始在背景讀鄰居表；清單與查詢都不在了就自己結束
    pub fn want_mac(self: &Arc<Self>) {
        self.mac_wanted.store(true, Relaxed);
        if !crate::neigh::SUPPORTED {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.neigh_task.set(()).is_err() {
            return;
        }
        let me: Weak<Clients> = Arc::downgrade(self);
        rt.spawn(async move {
            let base = Instant::now();
            let mut last: Option<Instant> = None;
            let mut gap = NEIGH_MIN_GAP;
            loop {
                let Some(c) = me.upgrade() else { return };
                let since = last.map_or(NEIGH_EVERY, |t| t.elapsed());
                if since >= NEIGH_EVERY || (since >= gap && c.neigh_wake.load(Relaxed)) {
                    let fresh = tokio::task::spawn_blocking(crate::neigh::read).await.unwrap_or_default();
                    gap = c.next_gap(&fresh, gap);
                    c.merge_neigh(fresh, base.elapsed().as_secs() as u32);
                    c.neigh_wake.store(false, Relaxed);
                    last = Some(Instant::now());
                }
                drop(c);
                tokio::time::sleep(NEIGH_MIN_GAP).await;
            }
        });
    }

    /// 有認不出的來源時，多久後才再讀（3.7.1）：這次讀到新的位址就照最短的；沒有新的就加倍，最多跟平常一樣。
    /// 外面連進來的、隔著另一台路由器的來源永遠不會出現在鄰居表裡，不能為了它一直重讀
    fn next_gap(&self, fresh: &HashMap<IpAddr, Mac>, gap: Duration) -> Duration {
        let old = self.neigh.read().unwrap();
        if fresh.keys().any(|ip| !old.contains_key(ip)) {
            NEIGH_MIN_GAP
        } else {
            (gap * 2).min(NEIGH_EVERY)
        }
    }

    /// 新的表換掉舊的；剛從系統表裡消失的再留一陣子，總數不超過 [`crate::neigh::MAX`]
    fn merge_neigh(&self, fresh: HashMap<IpAddr, Mac>, now: u32) {
        let mut t: HashMap<IpAddr, (Mac, u32)> = fresh.into_iter().map(|(ip, m)| (ip, (m, now))).collect();
        {
            let old = self.neigh.read().unwrap();
            let mut keep: Vec<_> = old
                .iter()
                .filter(|(ip, (_, at))| !t.contains_key(ip) && now.saturating_sub(*at) <= NEIGH_KEEP_SECS)
                .map(|(ip, v)| (*ip, *v))
                .collect();
            keep.sort_by_key(|(_, (_, at))| std::cmp::Reverse(*at));
            keep.truncate(crate::neigh::MAX.saturating_sub(t.len()));
            t.extend(keep);
        }
        let old = std::mem::replace(&mut *self.neigh.write().unwrap(), t);
        drop(old); // 在鎖外面釋放
    }

    // ---------------- 管理 API ----------------

    /// `/api/status` 的 `clients`
    pub fn status_json(&self) -> Value {
        json!({
            "configured": self.list.len(),
            "max": MAX_CLIENTS,
            "problems": self.problems,
            "clientInfo": self.trust,
            "mac": {
                "supported": crate::neigh::SUPPORTED,
                "active": self.neigh_task.get().is_some(),
                "entries": self.neigh.read().unwrap().len(),
            },
            "visibility": self.visibility(&Place::cached()),
        })
    }

    /// `/api/clients`：狀態，以及今天查詢過的來源（`sources`：IP 與次數）加上名稱、MAC、DHCP 主機名稱，給設定頁挑來加入。
    /// 會讀系統的鄰居表與 DHCP 租約檔：放在 blocking 執行緒上呼叫
    pub fn api_json(&self, sources: Vec<(IpAddr, u64)>) -> Value {
        let table = crate::neigh::read();
        let hosts = lease_names();
        let recent: Vec<Value> = sources
            .into_iter()
            .filter(|(ip, _)| !ip.is_loopback())
            .map(|(ip, count)| {
                let mac = table.get(&ip).copied().or_else(|| self.mac_of(ip));
                json!({
                    "ip": ip.to_string(),
                    "count": count,
                    "mac": mac.map(|m| format_mac(&m)),
                    "host": hosts.get(&ip).or_else(|| mac.and_then(|m| hosts.iter().find(|(i, _)| table.get(i) == Some(&m)).map(|(_, h)| h))),
                    "name": self.lookup(ip, mac).map(|k| k.name.clone()),
                })
            })
            .collect();
        let mut v = self.status_json();
        v["recent"] = json!(recent);
        v
    }
}

/// 判斷「來源是不是這台自己、是不是閘道」要用的環境
#[derive(Debug, Clone, Default)]
struct Place {
    own: Vec<IpAddr>,
    gateway: Option<IpAddr>,
    container: bool,
}

impl Place {
    /// 狀態頁每幾秒讀一次：5 分鐘內用同一份（Windows 讀閘道要開外部程式）
    fn cached() -> Place {
        static CACHE: std::sync::Mutex<Option<(Instant, Place)>> = std::sync::Mutex::new(None);
        let mut g = CACHE.lock().unwrap();
        if let Some((at, p)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(300) {
                return p.clone();
            }
        }
        let p = Place::detect();
        *g = Some((Instant::now(), p.clone()));
        p
    }

    fn detect() -> Place {
        let mut own: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        own.extend(
            crate::netif::if_addrs_bounded()
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.ip.to_canonical()),
        );
        let has = |p: &str| std::path::Path::new(p).exists();
        Place {
            own,
            gateway: kuroshio_net::path::default_gateway(),
            container: cfg!(target_os = "linux") && (has("/.dockerenv") || has("/run/.containerenv")),
        }
    }
}

/// dnsmasq 的 DHCP 租約檔（OpenWrt）：IP → 主機名稱。沒有這個檔就是空的
fn lease_names() -> HashMap<IpAddr, String> {
    const FILE: &str = "/tmp/dhcp.leases";
    let small = std::fs::metadata(FILE).is_ok_and(|m| m.is_file() && m.len() <= 256 * 1024);
    if !cfg!(target_os = "linux") || !small {
        return HashMap::new();
    }
    parse_leases(&std::fs::read_to_string(FILE).unwrap_or_default())
}

/// 每行：到期時間、MAC、IP、主機名稱（`*` = 沒有）、用戶端 ID
fn parse_leases(text: &str) -> HashMap<IpAddr, String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (ip, host) = (f.get(2)?.parse::<IpAddr>().ok()?, *f.get(3)?);
            (host != "*" && host.len() <= NAME_MAX && !host.chars().any(char::is_control)).then(|| (ip, host.to_string()))
        })
        .take(crate::neigh::MAX)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::Ctx;
    use kuroshio_proto::message::{opt_code, Message, Opt};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn mk(clients: Value, info: bool) -> Arc<Clients> {
        Clients::from_cfg(&json!({ "clients": clients, "listen": { "plain": { "clientInfo": info } } }))
    }
    fn plain() -> Message {
        Message::parse(&kuroshio_proto::build_query(1, "www.example.com", 1)).unwrap()
    }
    fn attached(addr: &str, mac: Option<[u8; 6]>) -> Message {
        let mut q = plain();
        let a = ip(addr);
        let mut options = vec![(
            opt_code::ECS,
            kuroshio_proto::logic::ecs_option(a, if a.is_ipv4() { 32 } else { 128 }),
        )];
        options.extend(mac.map(|m| (opt_code::DNSMASQ_MAC, m.to_vec())));
        q.opt = Some(Opt {
            udp_size: 1232,
            options,
            ..Default::default()
        });
        q
    }
    fn from(c: &Clients, proto: &'static str, src: &str, q: &Message) -> Who {
        c.identify(&Ctx { proto, client: ip(src) }, q)
    }
    fn name(w: &Who) -> &str {
        w.known.as_ref().map_or("", |k| &k.name)
    }
    const TV: Mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    #[test]
    fn exact_ip_then_mac_then_longest_net() {
        let c = mk(
            json!([
                { "name": "整個客廳", "ids": ["192.168.1.0/24", "2001:db8:1::/64"] },
                { "name": "電視區", "ids": ["192.168.1.64/28"], "tags": ["device_tv"] },
                { "name": "電視", "ids": ["AA-BB-CC-DD-EE-FF"], "tags": ["device_tv", "device_tv", "my_tag2"] },
                { "name": "筆電", "ids": ["192.168.1.70"] },
            ]),
            false,
        );
        assert!(c.problems.is_empty(), "{:?}", c.problems);
        assert_eq!(c.lookup(ip("192.168.1.70"), Some(TV)).unwrap().name, "筆電");
        let tv = c.lookup(ip("192.168.1.71"), Some(TV)).unwrap();
        assert_eq!((tv.name.as_str(), tv.tags.len()), ("電視", 2));
        assert_eq!(c.lookup(ip("192.168.1.71"), None).unwrap().name, "電視區");
        assert_eq!(c.lookup(ip("192.168.1.90"), None).unwrap().name, "整個客廳");
        assert_eq!(c.lookup(ip("2001:db8:1::99"), None).unwrap().name, "整個客廳");
        assert!(c.lookup(ip("192.168.2.1"), None).is_none());
        // IPv4 對應位址（雙協定的監聽）照 IPv4 比
        let w = from(&c, "udp", "::ffff:192.168.1.70", &plain());
        assert_eq!((w.ip, name(&w)), (ip("192.168.1.70"), "筆電"));
        assert_eq!(w.as_filter().name, Some("筆電"));
    }

    #[test]
    fn bad_rows_are_skipped_and_explained() {
        let c = mk(
            json!([
                { "name": "", "ids": ["192.168.1.2"] },
                { "name": "甲", "ids": ["192.168.1.3", "不是位址", "192.168.1.0/33"], "tags": ["Device_TV", "ok_1"] },
                { "name": "甲", "ids": ["192.168.1.4"] },
                { "name": "乙", "ids": ["192.168.1.3"] },
                { "name": "192.168.1.9", "ids": ["192.168.1.9"] },
                { "name": "丙", "ids": [] },
                "亂寫",
                { "name": "丁", "ids": ["192.168.1.6"] },
            ]),
            false,
        );
        assert_eq!(c.list.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["甲", "丁"]);
        assert_eq!(c.list[0].tags, ["ok_1"]);
        let all = c.problems.join("\n");
        for want in [
            "第 1 台",
            "「甲」的「不是位址」",
            "Device_TV",
            "重複",
            "已經屬於「甲」",
            "不能是 IP",
            "「丙」沒有可以用的",
        ] {
            assert!(all.contains(want), "{want}：\n{all}");
        }
        assert!(c.lookup(ip("192.168.1.4"), None).is_none());
        // 上限
        let many: Vec<Value> = (0..300)
            .map(|i| json!({ "name": format!("d{i}"), "ids": [format!("10.0.{}.{}", i / 250, i % 250 + 1)] }))
            .collect();
        let c = mk(json!(many), false);
        assert_eq!(c.list.len(), MAX_CLIENTS);
        assert!(c.problems[0].contains("256"));
    }

    /// 只相信「從本機、一般 DNS、設定允許」的；其他來源帶的一律不看
    #[test]
    fn attached_info_is_only_trusted_from_loopback() {
        let list = json!([{ "name": "電視", "ids": ["192.168.1.50"] }, { "name": "手機", "ids": ["aa:bb:cc:dd:ee:ff"] }]);
        let c = mk(list.clone(), true);
        let q = attached("192.168.1.50", None);
        let w = from(&c, "udp", "127.0.0.1", &q);
        assert_eq!((w.ip, name(&w)), (ip("192.168.1.50"), "電視"));
        assert_eq!(name(&from(&c, "tcp", "::1", &q)), "電視");
        let w = from(&c, "udp", "127.0.0.1", &attached("2001:db8::77", Some(TV)));
        assert_eq!((w.mac, name(&w)), (Some(TV), "手機"), "會換的 IPv6 用 MAC 認");
        // 區網裝置自己帶的（想冒充電視）：看連進來的位址
        let w = from(&c, "udp", "192.168.1.99", &attached("192.168.1.50", Some(TV)));
        assert_eq!((w.ip, w.mac, name(&w)), (ip("192.168.1.99"), None, ""));
        // 本機的反向代理（DoH）轉來的不是 dnsmasq
        assert_eq!(from(&c, "doh", "127.0.0.1", &q).ip, ip("127.0.0.1"));
        // 沒開就不信
        let off = mk(list, false);
        assert_eq!(from(&off, "udp", "127.0.0.1", &q).ip, ip("127.0.0.1"));
    }

    #[test]
    fn neighbours_map_addresses_to_mac() {
        let c = mk(json!([{ "name": "電視", "ids": ["aa:bb:cc:dd:ee:ff"] }]), false);
        assert!(c.mac_wanted.load(Relaxed));
        assert_eq!(name(&from(&c, "udp", "2001:db8::7", &plain())), "");
        assert!(c.neigh_wake.load(Relaxed), "認不出來：請背景早點重讀");
        c.merge_neigh(HashMap::from([(ip("2001:db8::7"), TV)]), 10);
        assert_eq!(name(&from(&c, "udp", "2001:db8::7", &plain())), "電視");
        assert_eq!(c.name_of(ip("2001:db8::7")).as_deref(), Some("電視"));
        // 沒讀到新的位址：慢慢拉長再讀的間隔；有新的就恢復
        let seen = HashMap::from([(ip("2001:db8::7"), TV)]);
        assert_eq!(c.next_gap(&seen, NEIGH_MIN_GAP), NEIGH_MIN_GAP * 2);
        assert_eq!(c.next_gap(&seen, NEIGH_EVERY), NEIGH_EVERY);
        assert_eq!(c.next_gap(&HashMap::from([(ip("2001:db8::8"), TV)]), NEIGH_EVERY), NEIGH_MIN_GAP);
        // 系統忘掉它之後再留一陣子，久了才拿掉
        c.merge_neigh(HashMap::new(), 20);
        assert!(c.mac_of(ip("2001:db8::7")).is_some());
        c.merge_neigh(HashMap::new(), 11 + NEIGH_KEEP_SECS);
        assert!(c.mac_of(ip("2001:db8::7")).is_none());
        // 上限：新讀到的優先
        let full: HashMap<IpAddr, Mac> = (0..crate::neigh::MAX as u32)
            .map(|i| (IpAddr::V4((0x0a00_0000 + i).into()), TV))
            .collect();
        c.merge_neigh(HashMap::from([(ip("192.168.1.2"), TV)]), 5000);
        c.merge_neigh(full, 5001);
        assert_eq!(c.neigh.read().unwrap().len(), crate::neigh::MAX);
        assert!(c.mac_of(ip("192.168.1.2")).is_none());
        // 沒填 MAC：不讀鄰居表
        assert!(!mk(json!([{ "name": "a", "ids": ["192.168.1.2"] }]), false).mac_wanted.load(Relaxed));
    }

    #[test]
    fn visibility_does_not_cry_wolf() {
        let place = |container| Place {
            own: vec![ip("127.0.0.1"), ip("192.168.1.2")],
            gateway: Some(ip("192.168.1.1")),
            container,
        };
        let state = |c: &Clients, container| {
            let v = c.visibility(&place(container));
            (v["state"].as_str().unwrap().to_string(), v["reason"].as_str().unwrap().to_string())
        };
        let ask = |c: &Clients, src: &str, n: u32| (0..n).for_each(|_| drop(from(c, "udp", src, &plain())));
        let c = mk(json!([]), false);
        ask(&c, "127.0.0.1", 20);
        assert_eq!(state(&c, false).0, "unknown", "查詢還太少");
        ask(&c, "127.0.0.1", RUN_MIN);
        assert_eq!(state(&c, false), ("maybe".into(), "self".into()), "可能真的只有這台在用，不能說死");
        // 同一台主機上的另一套 DNS（例如 AdGuard Home）用區網位址轉過來也算
        ask(&c, "192.168.1.2", RUN_MIN);
        assert_eq!(state(&c, false).1, "self");
        assert!(c.visibility(&place(false))["text"].as_str().unwrap().contains("AdGuard Home"));
        ask(&c, "192.168.1.1", RUN_MIN);
        assert_eq!(state(&c, false), ("maybe".into(), "gateway".into()));
        assert_eq!(state(&c, true), ("hidden".into(), "container-gateway".into()));
        // 真的只有一台裝置在用：不說看不到
        ask(&c, "192.168.1.50", RUN_MIN);
        assert_eq!(state(&c, false).0, "single");
        // 兩台輪流問：看得到
        (0..200).for_each(|i| ask(&c, if i % 2 == 0 { "192.168.1.50" } else { "192.168.1.51" }, 1));
        assert_eq!(state(&c, false).0, "ok");

        // 相信 dnsmasq：有附上就算只有一台也看得到（路由器自己的查詢附的是 127.0.0.1）
        let c = mk(json!([]), true);
        for _ in 0..RUN_MIN * 2 {
            from(&c, "udp", "127.0.0.1", &attached("127.0.0.1", None));
        }
        assert_eq!(state(&c, false).0, "ok");
        ask(&c, "127.0.0.1", RUN_MIN + 1);
        assert_eq!(state(&c, false), ("hidden".into(), "not-attached".into()));

        // OpenWrt 說明了沒附上的原因：不用等查詢累積
        for note in ["off", "other-dns", "unsupported"] {
            let c = Clients::from_cfg(&json!({ "listen": { "plain": { "clientInfoNote": note } } }));
            assert_eq!(state(&c, false), ("hidden".into(), format!("dnsmasq-{note}")));
        }
    }

    #[test]
    fn leases_and_annotations() {
        let t = "1766600000 aa:bb:cc:dd:ee:ff 192.168.1.50 living-tv 01:aa:bb:cc:dd:ee:ff\n1766600000 aa:bb:cc:dd:ee:01 192.168.1.51 * *\nduid 00:01\n";
        assert_eq!(parse_leases(t), HashMap::from([(ip("192.168.1.50"), "living-tv".to_string())]));
        let c = mk(json!([{ "name": "電視", "ids": ["192.168.1.50"] }]), false);
        let mut v = json!([{ "client": "192.168.1.50" }, { "client": "192.168.1.51" }]);
        c.annotate(Some(&mut v), "client", "device");
        assert_eq!(
            v,
            json!([{ "client": "192.168.1.50", "device": "電視" }, { "client": "192.168.1.51" }])
        );
        let a = c.api_json(vec![(ip("127.0.0.1"), 9), (ip("192.168.1.50"), 3)]);
        assert_eq!(a["recent"].as_array().unwrap().len(), 1);
        assert_eq!(a["recent"][0]["name"], "電視");
    }

    /// 背景工作只在需要時啟動，清單沒人用了就結束
    #[tokio::test]
    async fn background_reader_starts_on_demand() {
        let c = mk(json!([{ "name": "a", "ids": ["192.168.1.2"] }]), false);
        assert!(c.neigh_task.get().is_none());
        c.want_mac();
        c.want_mac();
        assert_eq!(c.neigh_task.get().is_some(), crate::neigh::SUPPORTED);
        let w = Arc::downgrade(&c);
        drop(c);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(w.upgrade().is_none(), "背景工作不能把舊的清單留住");
    }
}
