//! ECS 突破（對齊 2.x `lib/cdn/ecs.js`）：對 DNS 分流型 CDN（Akamai 等），帶「台灣用戶子網路」去問支援 ECS 的解析器，
//! 找出比預設更近的節點。很多 CDN 會因成本把某些台灣網段導去香港 / 日本，換成其他台灣網段常能拿到台灣節點。
//!
//! 子網路順序（規格 06 第 3.1 節）：外層指定的優先網段（例如自己 ISP 的 /24）→ 偵測到的 WAN 網段 → 設定的台灣網段；
//! 優先網段以外的依「成功找到更近節點的次數」排序。
//!
//! 3.7.0 起（`cdn.ecs.learn`，規格 06 第 3.18 節）：台灣問不到夠近的，再問鄰近國家；找到的節點收起來給同一家的其他網站試；
//! 只認得的 CDN 也試（[`EcsMode::Trial`]）。

use crate::cdn::Cdn;
use crate::config::EcsMode;
use crate::cross::{cross_broken, same_site};
use crate::db::Ecs;
use crate::net::parse_subnet;
use crate::providers::{other_zone, OTHER, OTHER_KEY};
use crate::util::{self, intern, now_ms, Num, HOUR_MS};
use kuroshio_net::probe::{HttpsOpts, ProbeResult};
use kuroshio_proto::logic::ips_of;
use kuroshio_proto::message::rtype;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

fn fmt(v: f64) -> Num {
    if v.is_infinite() {
        Num::Inf
    } else {
        Num::V(util::round(v, 1))
    }
}

fn fmt_s(v: f64) -> String {
    if v.is_infinite() {
        "∞".into()
    } else {
        util::round(v, 1).to_string()
    }
}

/// 一個網站最多拿幾個其他網站找到的節點來量
const POOL_TRY: usize = 4;
/// 每個鄰近網段最多量幾個節點
const NEAR_IPS: usize = 2;
/// 沒有夠近的節點時，最快的這幾個來源再量品質（3.7.0）：連幾次
const QUALITY_N: u32 = 6;
/// 備用節點最多存幾個（3.7.0，`cdn.watch`）
const SPARE: usize = 2;
/// 有節點正連不上時，沒找到更近的結論最多用多久：節點恢復後不用等到平常的時間
const DOWN_RETRY_MS: u64 = 30 * 60_000;

/// 驗證用的選項；要比對內容時多收一點（標題）
fn ecs_opts(body: bool) -> HttpsOpts {
    let mut o = HttpsOpts {
        timeout: Duration::from_millis(5000),
        ..Default::default()
    };
    if body {
        o.max_body = 65536;
    }
    o
}

/// 公開的 IPv4（內網、保留位址不收進節點）
pub(crate) fn is_public4(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_multicast())
                && !(o[0] == 100 && (64..128).contains(&o[1]))
                && o[0] < 240
        }
        IpAddr::V6(_) => false,
    }
}

/// 節點記在哪一家：沒收錄的 CDN 依 CNAME 的主網域分開（`other:example.net`），其他就是那一家（回 None）
pub(crate) fn node_key(name: &str, provider: &str, cname: &str) -> Option<String> {
    if provider != OTHER {
        return None;
    }
    other_zone(name, cname).map(|z| format!("{OTHER_KEY}{}", z.to_ascii_lowercase()))
}

fn best(ms: &HashMap<IpAddr, f64>, ips: &[IpAddr]) -> f64 {
    ips.iter()
        .map(|ip| ms.get(ip).copied().unwrap_or(f64::INFINITY))
        .fold(f64::INFINITY, f64::min)
}

fn push_new<'a>(all: &mut Vec<IpAddr>, ips: impl IntoIterator<Item = &'a IpAddr>) {
    for ip in ips {
        if !all.contains(ip) {
            all.push(*ip);
        }
    }
}

impl Cdn {
    /// 目前的子網路順序
    pub fn ecs_subnets(&self) -> Vec<String> {
        let st = self.state();
        let mut rest: Vec<String> = st.ecs_subnets.iter().filter(|s| !st.ecs_preferred.contains(s)).cloned().collect();
        rest.sort_by_key(|s| std::cmp::Reverse(st.ecs_wins.get(s).copied().unwrap_or(0)));
        let mut out = st.ecs_preferred.clone();
        out.extend(rest);
        out
    }

    /// 加一個子網路到最前面（偵測到的 WAN 網段，同 2.x 的 `addSubnet`）
    pub fn ecs_add_subnet(&self, s: &str) {
        if s.is_empty() || parse_subnet(s).is_none() {
            return;
        }
        let mut st = self.state();
        if !st.ecs_subnets.iter().any(|x| x == s) {
            st.ecs_subnets.insert(0, s.to_string());
        }
    }

    /// 優先使用的子網路（例如自己 ISP 的網段；外層依 WAN IP / ASN 決定）
    pub fn ecs_set_preferred(&self, list: Vec<String>) {
        let mut st = self.state();
        st.ecs_preferred = list.into_iter().filter(|s| parse_subnet(s).is_some()).take(8).collect();
    }

    /// 帶 ECS 查詢（`subnet` 為 None 時不帶）；依序試每台解析器，第一個 NOERROR 的結果
    pub async fn resolve_with_ecs(&self, name: &str, qtype: u16, subnet: Option<&str>) -> Vec<IpAddr> {
        let ecs = subnet.and_then(parse_subnet);
        for r in &self.cfg.ecs.resolvers {
            match self.net.dns(r, name, qtype, ecs, Duration::from_millis(2000)).await {
                Ok(m) if m.rcode == 0 => {
                    return ips_of(&m, qtype)
                        .into_iter()
                        .filter(|ip| if qtype == rtype::A { ip.is_ipv4() } else { ip.is_ipv6() })
                        .collect();
                }
                _ => continue,
            }
        }
        vec![]
    }

    /// 問這幾個網段：每個網段一次 A 查詢，回（網段，IP）；沒有答案的不列
    async fn ask_subnets(&self, name: &str, subnets: &[String]) -> Vec<(String, Vec<IpAddr>)> {
        let mut out = Vec::new();
        for subnet in subnets {
            let ips = self.resolve_with_ecs(name, rtype::A, Some(subnet)).await;
            if !ips.is_empty() {
                out.push((subnet.clone(), ips));
            }
        }
        out
    }

    /// 用這個網站的名稱驗證一個節點：憑證要對、狀態不能是 5xx。`base`（原本節點的回應）有給就再比是不是同一個網站
    async fn ecs_check(&self, name: &str, provider: &str, ip: IpAddr, base: Option<&ProbeResult>) -> Result<ProbeResult, String> {
        let v = self.net.https_probe(ip, name, "/", ecs_opts(base.is_some())).await;
        if !v.ok {
            return Err(v.error.clone().unwrap_or_default());
        }
        // 這一家的機器人檢查頁（3.8.0，騰雲 CDN 的 978）：兩邊都是同一種檢查頁，而且憑證相符（上面驗證過），就是同一個網站。
        // 只有換過去的才是檢查頁：本來看得到的網站變成要檢查，不換
        if crate::providers::is_challenge(provider, v.status) {
            return match base {
                Some(b) if b.status == v.status => same_site(b, &v).map_or(Ok(v), Err),
                _ => Err(format!("HTTP {}（機器人檢查頁），原本的節點沒有", v.status)),
            };
        }
        if v.status >= 500 {
            return Err(format!("HTTP {}", v.status));
        }
        match base {
            Some(b) => cross_broken(provider, &v).or_else(|| same_site(b, &v)).map_or(Ok(v), Err),
            None => Ok(v),
        }
    }

    /// ECS 突破（同 2.x `EcsBreaker.probe`；3.7.0 起多了自己收集節點，規格 06 第 3.18 節）。候選依序：
    ///
    /// 1. 帶台灣各網段問到的節點。
    /// 2. 這家 CDN 其他網站找到、收在 [`crate::nodes`] 的節點。
    /// 3. 前兩種跟原本的都還不夠近（`cdn.cross.minOrigMs`）時，帶鄰近國家的網段再問一輪。
    ///
    /// 都用延遲比、都要明顯比原本快、都要用這個網站的名稱通過 HTTPS 驗證才換；一個都沒過就照原本的答案
    pub async fn ecs_probe(self: &Arc<Self>, name: &str, orig4: &[IpAddr], orig6: &[IpAddr]) {
        let cfg = &self.cfg.ecs;
        let ttl = (cfg.result_hours * HOUR_MS as f64) as u64;
        let now = (now_ms() / 60_000) as u32;
        let since = std::time::Instant::now();
        // 一個都連不上、而且確認過線路是斷的（3.8.0）：這次的「沒找到」不算數
        let offline = AtomicBool::new(false);
        // `key`：節點記在哪一家。沒收錄的 CDN 依 CNAME 的主網域分開
        let (provider, key, used, down) = {
            let st = self.state();
            let e = st.db.get(name);
            let p = e.and_then(|e| e.provider()).unwrap_or("").to_string();
            let k = e.and_then(|e| node_key(name, &p, e.cname.val()?)).unwrap_or_else(|| p.clone());
            (
                p,
                k,
                e.and_then(|e| e.ecs.as_ref()?.ips4.clone()).unwrap_or_default(),
                st.pools.down.clone(),
            )
        };
        if key != provider {
            self.with_state(|st| st.nodes.other_start(&key, now));
        }
        // 這次有沒有因為節點停著而少試（正在用的停著，或問到的停著）：只有這種「沒找到」才要早點重找（3.7.1）。
        // 以前只要有任何節點停著，每個網站的「沒找到」都改成 30 分鐘就重問，跟它沒有關係的也一樣
        let hit_down = AtomicBool::new(used.iter().any(|ip| down.contains(ip)));
        let not_down = |l: &mut Vec<IpAddr>| {
            let n = l.len();
            l.retain(|ip| !down.contains(ip));
            if l.len() != n {
                hit_down.store(true, Relaxed);
            }
        };
        let learn = cfg.learn && !provider.is_empty();
        let trial = self.cfg.ecs_mode(&provider) == EcsMode::Trial;
        // 結論：記到網域上，也記「這一家試了有沒有用」
        let set = |mut e: Ecs, near: Option<&str>| {
            let ok = e.is("ok");
            let offline = !ok && offline.load(Relaxed);
            self.with_state(|st| {
                // 等節點恢復的網站也一樣早點重找（3.8.0）：不然重新載入之後忘了它在等，要停用到 6～24 小時
                if !ok && (offline || hit_down.load(Relaxed) || st.watch.holding(name)) {
                    e.until = e.until.map(|u| u.min(now_ms() + DOWN_RETRY_MS));
                }
                if offline {
                    // 原本成功的照用，半小時後再試；沒有的就早點重找。不算「這一家試了沒用」
                    if let Some(mut x) = st.db.get(name).and_then(|d| d.ecs.as_deref()).filter(|x| x.is("ok")).cloned() {
                        x.until = Some(x.until.unwrap_or(0).max(now_ms() + DOWN_RETRY_MS));
                        e = x;
                    }
                    st.db.set_ecs(name, e);
                    return;
                }
                // 因為選中的、備用的都壞了才重找，又沒找到別的：原本成功的那筆留著，節點恢復就放回去（`watch.rs`）
                let old = st.db.get(name).and_then(|d| d.ecs.as_deref()).filter(|x| {
                    !ok && x.is("ok")
                        && x.until.unwrap_or(0) > now_ms()
                        && x.nodes4().next().is_some()
                        && x.nodes4().all(|ip| down.contains(&ip))
                });
                if old.is_some_and(|x| x.nodes4().any(|ip| !st.pools.is_down(ip))) {
                    return; // 探測途中就恢復了：照原本的
                }
                let old = old.cloned();
                st.db.set_ecs(name, e);
                let waiting = if ok {
                    st.watch.unhold(name);
                    false
                } else {
                    let at = st.db.get(name).and_then(|d| d.ecs.as_ref()?.at).unwrap_or(0);
                    st.watch.hold(name, old, at)
                };
                // 只認得的 CDN 才算「連續沒有用」（算夠了停一週）；本來就走 ECS 的不停。節點壞了才重找的不算
                if learn && (ok || (trial && !waiting)) {
                    st.nodes.tried(&key, name, ok, near, now);
                }
            })
        };

        // 1. 台灣網段
        let mut sets = self.ask_subnets(name, &self.ecs_subnets()).await;
        sets.iter_mut().for_each(|s| not_down(&mut s.1));
        sets.retain(|s| !s.1.is_empty());
        let mut all: Vec<IpAddr> = orig4.to_vec();
        push_new(&mut all, sets.iter().flat_map(|s| &s.1));
        // 2. 其他網站找到的節點
        // 每個網站用自己 IP 的那一家（3.8.0，騰雲 CDN）不借用：別的網站的節點不服務它
        let prov = crate::providers::get(&provider);
        let share = !prov.is_some_and(|p| p.own_ip);
        let pool = if learn && share && !orig4.is_empty() {
            let skip: Vec<IpAddr> = all.iter().chain(&down).copied().collect();
            self.with_state(|st| st.nodes.pick(&key, &used, &skip, POOL_TRY))
        } else {
            vec![]
        };
        push_new(&mut all, &pool);
        let mut ms: HashMap<IpAddr, f64> = HashMap::new();
        if !sets.is_empty() || learn {
            self.ecs_rank(&all, &mut ms).await;
        }
        let orig_best = best(&ms, orig4);
        // 3. 鄰近國家：原本的連得上、而且到現在還沒有夠近的才問
        let far = self.cfg.cross.min_orig_ms;
        let so_far = ms.values().copied().fold(f64::INFINITY, f64::min);
        let mut near_from = sets.len();
        // 問過鄰近國家還是沒有更近的：隔久一點再問（多問的那幾次不要每 6 小時重複）
        let mut idle_ttl = ttl;
        if learn && !cfg.near_subnets.is_empty() && orig_best.is_finite() && so_far >= far {
            let order = self.with_state(|st| st.nodes.near_order(&key, &cfg.near_subnets));
            let mut fresh: Vec<IpAddr> = Vec::new();
            near_from = sets.len();
            idle_ttl = ttl * 4;
            for (subnet, mut ips) in self.ask_subnets(name, &order).await {
                // 已經量過的不重量；每個網段最多量幾個
                ips.retain(|ip| !all.contains(ip) && !fresh.contains(ip));
                not_down(&mut ips);
                ips.truncate(NEAR_IPS);
                if !ips.is_empty() {
                    fresh.extend(&ips);
                    sets.push((subnet, ips));
                }
            }
            self.ecs_rank(&fresh, &mut ms).await;
            all.extend(fresh);
        }
        // 從來沒有 IPv4 的線路不算斷線（不然每半小時重找一次）
        let had4 = self.net.uplink().ok_ago_sec(false).is_some();
        if had4 && !ms.values().any(|m| m.is_finite()) && !self.line_ok(false, since).await {
            offline.store(true, Relaxed);
        } else if learn && share {
            self.note_nodes(&provider, &key, &all, &ms, now);
        }
        if sets.is_empty() && pool.is_empty() {
            let e = Ecs {
                verdict: Some(intern("none")),
                reason: Some("ECS 查無結果".into()),
                until: Some(now_ms() + ttl),
                ..Default::default()
            };
            return set(e, None);
        }

        // 每一種來源挑最快的幾組（同一批 IP 只算一組；第二組當備用）：（毫秒，網段；None = 其他網站找到的節點，IP，
        // 要不要跟原本的比是不是同一個網站）。沒收錄的 CDN 一律要比
        let mut picks: Vec<(f64, Option<String>, Vec<IpAddr>, bool)> = Vec::new();
        let near_sets = sets.split_off(near_from.min(sets.len()));
        let other = provider == OTHER;
        // 有機器人檢查頁的那一家（3.8.0）：台灣網段問到的也要跟原本的比，才知道檢查頁是不是兩邊都有
        let other_or_challenge = other || prov.is_some_and(|p| p.challenge != 0);
        for (group, compare, n) in [(sets, other_or_challenge, 2), (near_sets, true, 3)] {
            let mut group: Vec<_> = group.into_iter().map(|(s, ips)| (best(&ms, &ips), s, ips)).collect();
            group.sort_by(|a, b| a.0.total_cmp(&b.0));
            let from = picks.len();
            for (m, s, ips) in group {
                if picks.len() - from >= if learn { n } else { 1 } {
                    break;
                }
                if !picks[from..].iter().any(|p| p.2.iter().any(|ip| ips.contains(ip))) {
                    picks.push((m, Some(s), ips, compare));
                }
            }
        }
        if !pool.is_empty() {
            picks.push((best(&ms, &pool), None, pool, true));
        }
        picks.sort_by(|a, b| a.0.total_cmp(&b.0));
        let good_gain = |m: f64| {
            let gain = orig_best - m;
            m.is_finite() && gain >= cfg.min_gain_ms && (orig_best.is_infinite() || gain / orig_best >= cfg.min_gain_ratio)
        };
        if !good_gain(picks[0].0) {
            let e = Ecs {
                verdict: Some(intern("none")),
                reason: Some(format!("無明顯改善 (原 {}ms / ECS {}ms)", fmt_s(orig_best), fmt_s(picks[0].0))),
                subnet: picks[0].1.as_deref().map(intern),
                until: Some(now_ms() + idle_ttl),
                ..Default::default()
            };
            return set(e, None);
        }

        // 沒有夠近的（要走鄰近國家）：單次連線的快慢不準，最快的幾個來源連幾次看中位數、抖動、掉包，挑品質最好的
        if learn && picks[0].0 >= far {
            for p in picks.iter_mut().take_while(|p| good_gain(p.0)).take(4) {
                let top = p.2.iter().copied().min_by(|a, b| {
                    let m = |ip: &IpAddr| ms.get(ip).copied().unwrap_or(f64::INFINITY);
                    m(a).total_cmp(&m(b))
                });
                if let Some(ip) = top {
                    p.0 = self.node_quality(ip, now).await.max(p.0);
                }
            }
            picks.sort_by(|a, b| a.0.total_cmp(&b.0));
        }

        let tw_far = self.tw_far_ms();

        // 驗證：快的先試。每一種來源最快的那個不通過就換下一種（只有台灣網段時同 2.x：直接判失敗）；
        // 其餘要回給用戶端的 IP 也逐一驗證，沒通過的不列入
        let mut base: Option<ProbeResult> = None;
        let mut failed: Option<(String, Option<Arc<str>>)> = None;
        // 選中的（結果，鄰近網段）；之後再驗證一個來源當備用，最多試 2 個
        let mut won: Option<(Ecs, Option<String>)> = None;
        let mut spare_tries = 0;
        for (top, subnet, ips4, compare) in picks {
            if !good_gain(top) || spare_tries >= 2 || (won.is_some() && !(learn && self.cfg.watch)) {
                break;
            }
            spare_tries += won.is_some() as u32;
            let mut ips: Vec<IpAddr> = ips4
                .into_iter()
                .filter(|ip| ms.get(ip).is_some_and(|m| m.is_finite() && (!compare || good_gain(*m))))
                .collect();
            ips.sort_by(|a, b| ms[a].total_cmp(&ms[b]));
            if let Some((e, _)) = &won {
                ips.retain(|ip| !e.ips4.iter().flatten().any(|x| x == ip));
                ips.truncate(SPARE);
                if ips.is_empty() {
                    continue;
                }
            }
            ips.truncate(4);
            if compare && base.is_none() {
                let o = orig4.iter().copied().min_by(|a, b| {
                    let m = |ip: &IpAddr| ms.get(ip).copied().unwrap_or(f64::INFINITY);
                    m(a).total_cmp(&m(b))
                });
                if let Some(o) = o {
                    base = Some(self.net.https_probe(o, name, "/", ecs_opts(true)).await);
                }
            }
            // 沒有原本的回應可以比：其他來源的節點不採用。別的網站的節點另外要原本是正常的頁面（2xx／3xx）：
            // 「沒有這個網站」跟「首頁本來就不給看」都是 4xx，分不出來
            let base = match (compare, base.as_ref()) {
                (false, _) => None,
                (true, Some(b)) if b.ok && ((subnet.is_some() && !other) || b.status < 400) => Some(b),
                (true, _) => {
                    failed.get_or_insert_with(|| ("原本的節點沒有正常的頁面可以比對".into(), subnet.as_deref().map(intern)));
                    continue;
                }
            };
            let mut good = Vec::new();
            let mut why = String::new();
            let mut pop = String::new();
            for (i, &ip) in ips.iter().enumerate() {
                match self.ecs_check(name, &provider, ip, base).await {
                    Ok(r) => {
                        if good.is_empty() {
                            pop = crate::place::pop_of(&provider, &r);
                        }
                        good.push(ip);
                    }
                    // DNS 給的：最快的那個不行就整組不用。別的網站找到的：各自獨立，最多試 2 個
                    Err(e) => {
                        why = e;
                        if (subnet.is_some() && i == 0) || (subnet.is_none() && i >= 1) {
                            break;
                        }
                    }
                }
            }
            if learn && subnet.is_none() {
                self.with_state(|st| st.nodes.borrowed(&key, !good.is_empty()));
            }
            let Some(&first) = good.first() else {
                failed.get_or_insert_with(|| (why, subnet.as_deref().map(intern)));
                continue;
            };
            if let Some((e, _)) = won.as_mut() {
                e.alt4 = Some(good);
                break;
            }
            let ips6 = match subnet.as_deref() {
                Some(s) if !orig6.is_empty() && self.net.v6_usable() != Some(false) => self.ecs_v6(name, &provider, s, base).await,
                _ => vec![],
            };
            let top = ms[&first];
            let near_net = subnet.as_deref().filter(|s| cfg.near_subnets.iter().any(|x| x == s));
            // 換過去的不在台灣：鄰近網段問到的，或延遲不像台灣的（帶台灣網段去問，CDN 也可能給鄰近國家的節點）。
            // 單次連線會偶爾偏高，再看連幾次的品質分數，取小的
            let near = near_net.is_some() || (learn && top >= tw_far && top.min(self.node_quality(first, now).await) >= tw_far);
            let e = Ecs {
                verdict: Some(intern("ok")),
                reason: subnet.is_none().then(|| "同一家 CDN 其他網站找到的節點".to_string()),
                subnet: subnet.as_deref().map(intern),
                ips4: Some(good),
                ips6: Some(ips6),
                gain_ms: Num::of(util::round(orig_best - top, 1)),
                orig_ms: fmt(orig_best),
                ecs_ms: Num::of(util::round(top, 1)),
                near: near.then_some(true),
                pop: (!pop.is_empty()).then(|| intern(&pop)),
                until: Some(now_ms() + ttl),
                ..Default::default()
            };
            let near_net = near_net.map(str::to_string);
            won = Some((e, near_net));
            if let Some(s) = &subnet {
                self.with_state(|st| *st.ecs_wins.entry(s.clone()).or_default() += 1);
            }
            info!(
                "✔ {name} 透過 {} 找到更近節點 {first}（{}ms → {}ms）",
                subnet.as_deref().unwrap_or("同一家 CDN 的其他網站"),
                fmt_s(orig_best),
                util::round(top, 1)
            );
        }
        if let Some((e, near_net)) = won {
            return set(e, near_net.as_deref());
        }
        let (reason, subnet) = failed.unwrap_or_default();
        let e = Ecs {
            verdict: Some(intern("fail")),
            reason: Some(reason),
            subnet,
            until: Some(now_ms() + ttl),
            ..Default::default()
        };
        set(e, None);
    }

    /// IPv6：同一個網段再問一次 AAAA（取得的是 CDN 自己給那裡的用戶的 IPv6），一樣要驗證過才回
    async fn ecs_v6(&self, name: &str, provider: &str, subnet: &str, base: Option<&ProbeResult>) -> Vec<IpAddr> {
        let c6 = self.resolve_with_ecs(name, rtype::AAAA, Some(subnet)).await;
        let mut out = Vec::new();
        if c6.is_empty() {
            return out;
        }
        let cand: Vec<IpAddr> = self
            .net
            .rank(&c6)
            .await
            .into_iter()
            .filter(|x| x.1.ok)
            .take(2)
            .map(|x| x.0)
            .collect();
        for ip in cand {
            if self.ecs_check(name, provider, ip, base).await.is_ok() {
                out.push(ip);
            }
        }
        out
    }

    /// 多慢就不像在台灣（毫秒）：`cdn.cross.minOrigMs`；線路本來就慢的，照這條線到台灣節點池最快的往上加
    fn tw_far_ms(&self) -> f64 {
        let far = self.cfg.cross.min_orig_ms;
        let st = self.state();
        let tw = crate::providers::PROVIDERS
            .iter()
            .filter(|p| p.alias && !p.nearest)
            .filter_map(|p| st.pools.best_ms(p.name, 4))
            .fold(f64::INFINITY, f64::min);
        if tw.is_finite() {
            far.max(tw + far / 2.0)
        } else {
            far
        }
    }

    /// 節點的品質分數（中位數＋2×抖動＋掉包懲罰，越低越好；同節點池的算法）。一小時內量過的不重量
    async fn node_quality(&self, ip: IpAddr, now: u32) -> f64 {
        if let Some(s) = self.state().nodes.quality(ip, now) {
            return s;
        }
        let q = self
            .net
            .quality(ip, QUALITY_N, Duration::from_millis(1200), Duration::from_millis(120))
            .await;
        let s = crate::pools::qscore_of(Num::of(q.ms), Num::of(q.jitter), Num::of(q.loss), Num::Absent);
        self.with_state(|st| st.nodes.set_quality(ip, s, now));
        s
    }

    async fn ecs_rank(&self, ips: &[IpAddr], ms: &mut HashMap<IpAddr, f64>) {
        if ips.is_empty() {
            return;
        }
        for (ip, l) in self.net.rank(ips).await {
            ms.insert(ip, if l.ok { l.ms } else { f64::INFINITY });
        }
    }

    /// 這一輪量到的節點收起來（只收 IPv4）。一個都連不上（多半是本機網路）就不記；
    /// 落在別家 CDN 官方範圍裡的不收
    fn note_nodes(&self, provider: &str, key: &str, ips: &[IpAddr], ms: &HashMap<IpAddr, f64>, now: u32) {
        let fastest = ms.values().copied().fold(f64::INFINITY, f64::min);
        if !fastest.is_finite() {
            return;
        }
        self.with_state(|st| {
            for ip in ips.iter().filter(|ip| is_public4(ip)) {
                let Some(m) = ms.get(ip) else { continue };
                if st.pools.classify(*ip).is_none_or(|c| c.provider == provider) {
                    st.nodes.note(key, *ip, m.is_finite().then_some(*m), fastest, now);
                }
            }
        });
    }
}
