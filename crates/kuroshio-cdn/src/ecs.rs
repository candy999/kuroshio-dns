//! ECS 突破（對齊 2.x `lib/cdn/ecs.js`）：對 DNS 分流型 CDN（Akamai 等），帶「台灣用戶子網路」去問支援 ECS 的解析器，
//! 找出比預設更近的節點。很多 CDN 會因成本把某些台灣網段導去香港 / 日本，換成其他台灣網段常能拿到台灣節點。
//!
//! 子網路順序（規格 06 第 3.1 節）：外層指定的優先網段（例如自己 ISP 的 /24）→ 偵測到的 WAN 網段 → 設定的台灣網段；
//! 優先網段以外的依「成功找到更近節點的次數」排序。
//!
//! 3.7.0 起（`cdn.ecs.learn`，規格 06 第 3.18 節）：台灣問不到夠近的，再問鄰近國家；找到的節點收起來給同一家的其他網站試；
//! 只認得的 CDN 也試（[`EcsMode::Trial`]）。
//!
//! 3.8.0 起先試已知的節點（自己收過的、附帶的節點庫 [`crate::nodelib`]），都不行才問 DNS。

use crate::cdn::Cdn;
use crate::config::EcsMode;
use crate::cross::{cross_broken, same_site};
use crate::db::Ecs;
use crate::net::parse_subnet;
use crate::nodelib::{kind_of, resent, tune, InTaiwan};
use crate::providers::{other_zone, OTHER, OTHER_KEY};
use crate::util::{self, intern, now_ms, Num, HOUR_MS};
use crate::webcheck::{self, Check, Page, Shot, Side, Verdict};
use kuroshio_net::probe::{HttpsOpts, ProbeResult};
use kuroshio_proto::logic::ips_of;
use kuroshio_proto::message::rtype;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

pub(crate) fn fmt(v: f64) -> Num {
    if v.is_infinite() {
        Num::Inf
    } else {
        Num::V(util::round(v, 1))
    }
}

pub(crate) fn fmt_s(v: f64) -> String {
    if v.is_infinite() {
        "∞".into()
    } else {
        util::round(v, 1).to_string()
    }
}

/// 每個鄰近網段最多量幾個節點
const NEAR_IPS: usize = 2;
/// 沒有夠近的節點時，最快的這幾個來源再量品質（3.7.0）：連幾次
const QUALITY_N: u32 = 6;
/// 備用節點最多存幾個（3.7.0，`cdn.watch`）
const SPARE: usize = 2;
/// 有節點正連不上時，沒找到更近的結論最多用多久：節點恢復後不用等到平常的時間
const DOWN_RETRY_MS: u64 = 30 * 60_000;

/// 驗證用的選項；要比對內容時多收一點（標題）
pub(crate) fn ecs_opts(body: bool) -> HttpsOpts {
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

/// 公開的位址（3.8.1）：IPv6 只收全球單點傳播（`2000::/3`），文件用的、6to4、Teredo 不收
pub(crate) fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => is_public4(ip),
        IpAddr::V6(v) => {
            let s = v.segments();
            s[0] >> 13 == 1 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0) && (cfg!(test) || !(s[0] == 0x2001 && s[1] == 0xdb8))
        }
    }
}

/// 節點記在哪一家：沒收錄的 CDN 依 CNAME 的主網域分開（`other:example.net`），其他就是那一家（回 None）
pub(crate) fn node_key(name: &str, provider: &str, cname: &str) -> Option<String> {
    if provider != OTHER {
        return None;
    }
    other_zone(name, cname).map(|z| format!("{OTHER_KEY}{}", z.to_ascii_lowercase()))
}

pub(crate) fn best(ms: &HashMap<IpAddr, f64>, ips: &[IpAddr]) -> f64 {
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

/// 一組候選：（毫秒，網段；None = 已知的節點，IP，要不要跟原本的比是不是同一個網站）
type Pick = (f64, Option<String>, Vec<IpAddr>, bool);

/// 選中的：（結果，毫秒，鄰近網段）
type Won = (Ecs, f64, Option<String>);

/// 一個網站這一輪探測到目前為止的狀態
struct Probe<'a> {
    name: &'a str,
    provider: &'a str,
    orig4: &'a [IpAddr],
    learn: bool,
    tw_far: f64,
    /// 量到的延遲（連不上是無限大）
    ms: HashMap<IpAddr, f64>,
    /// 原本節點的回應（要比對時才問，只問一次）
    base: Option<ProbeResult>,
    base_ip: Option<IpAddr>,
    /// 還能做幾次 HTTPS、量幾個品質
    https_left: u32,
    quality_left: usize,
    /// 真的拿已知的節點驗證過（不是因為原本的沒有頁面可以比）
    tried_known: bool,
    /// 從節點庫拿來的
    from_lib: Vec<IpAddr>,
    /// 用這個網站驗證過的
    good: Vec<IpAddr>,
    /// 網頁回應還能重量幾個候選；有候選因為網頁比較慢沒用（節點是好的，不算借不到）
    web_left: u32,
    web_slow: bool,
    /// 已經換過去的
    used: &'a [IpAddr],
    /// 第一個沒通過的原因
    failed: Option<(String, Option<Arc<str>>)>,
}

impl Probe<'_> {
    fn orig_best(&self) -> f64 {
        best(&self.ms, self.orig4)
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
    pub(crate) async fn ecs_check(
        &self,
        name: &str,
        provider: &str,
        ip: IpAddr,
        base: Option<&ProbeResult>,
    ) -> Result<ProbeResult, String> {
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

    /// 找更近的節點（同 2.x `EcsBreaker.probe`；規格 06 第 3.18 節）。候選依序：
    ///
    /// 1. 已知的節點（3.8.0）：這台自己收過的（[`crate::nodes`]）、附帶的節點庫裡同一種 CNAME 類型的，合起來最多 3 個。
    ///    通過驗證而且像在台灣的，不問 DNS 了；不在台灣的先用著，照樣往下找，明顯更近才換。
    /// 2. 帶台灣各網段問 DNS 問到的節點。
    /// 3. 還是沒有夠近的（`cdn.cross.minOrigMs`），帶鄰近國家的網段再問一輪。
    ///
    /// 都用這條線路上量到的延遲比、都要明顯比原本快、都要用這個網站的名稱通過 HTTPS 驗證才換；一個都沒過就照原本的答案
    ///
    /// IPv6 接著自己走一輪（3.8.1，[`Cdn::ecs_probe6`]）。`orig4` 是空的 = 只找 IPv6（[`Cdn::want_v6`]）；
    /// 這時還沒有 IPv4 的結果、也不知道 IPv4 是不是本來就快，就兩個都做
    pub async fn ecs_probe(self: &Arc<Self>, name: &str, orig4: &[IpAddr], orig6: &[IpAddr]) {
        let mut seen4 = orig4.to_vec();
        if orig4.is_empty() {
            let st = self.state();
            let e = st.db.get(name);
            let live = e.and_then(|e| e.ecs.as_ref()).is_some_and(|x| x.until.unwrap_or(0) > now_ms());
            let ips = e.map(|e| e.ips4.to_vec()).unwrap_or_default();
            let fast = ips.first().and_then(|ip| self.net.cached(*ip));
            if !live && !fast.is_some_and(|c| c.ok && c.ms < self.cfg.cross.min_orig_ms) {
                seen4 = ips;
            }
        }
        if !seen4.is_empty() {
            self.ecs_probe4(name, &seen4).await;
        }
        let hint = self.state().db.get(name).and_then(|e| e.ecs.as_ref()?.subnet.clone());
        self.ecs_probe6(name, orig6, hint.as_deref()).await;
    }

    async fn ecs_probe4(self: &Arc<Self>, name: &str, orig4: &[IpAddr]) {
        let cfg = &self.cfg.ecs;
        let ttl = (cfg.result_hours * HOUR_MS as f64) as u64;
        let now = (now_ms() / 60_000) as u32;
        let since = std::time::Instant::now();
        // 一個都連不上、而且確認過線路是斷的（3.8.0）：這次的「沒找到」不算數
        let offline = AtomicBool::new(false);
        // `key`：節點記在哪一家。沒收錄的 CDN 依 CNAME 的主網域分開
        let (provider, key, kind, used, down, known_site) = {
            let st = self.state();
            let e = st.db.get(name);
            let p = e.and_then(|e| e.provider()).unwrap_or("").to_string();
            let k = e.and_then(|e| node_key(name, &p, e.cname.val()?)).unwrap_or_else(|| p.clone());
            (
                p,
                k,
                e.and_then(|e| e.cname.val()).map(|c| kind_of(c)).unwrap_or_default(),
                e.and_then(|e| e.ecs.as_ref()?.ips4.clone()).unwrap_or_default(),
                st.pools.down.clone(),
                e.is_some_and(|e| e.ecs.is_some()),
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
        // 已知的節點比較快、只是不服務這個網站（多半是憑證不符）：只算這個主網域沒有用，不讓整家停掉（3.8.0）
        let misfit = AtomicBool::new(false);
        // 結論：記到網域上，也記「這一家試了有沒有用」
        let set = |mut e: Ecs, near: Option<&str>| {
            let ok = e.is("ok");
            let offline = !ok && offline.load(Relaxed);
            self.with_state(|st| {
                // IPv6 接著才找：找到之前先沿用上次的
                if let Some(x) = st.db.get(name).and_then(|d| d.ecs.as_deref()) {
                    (e.ips6, e.orig6_ms, e.ecs6_ms, e.near6) = (x.ips6.clone(), x.orig6_ms, x.ecs6_ms, x.near6);
                }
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
                if learn && ok {
                    st.nodes.tried(&key, name, true, near, now);
                } else if learn && trial && !waiting {
                    st.nodes.missed(&key, name, !misfit.load(Relaxed), now);
                }
            })
        };

        // 每個網站用自己 IP 的那一家（3.8.0，騰雲 CDN）不借用：別的網站的節點不服務它
        let prov = crate::providers::get(&provider);
        let share = !prov.is_some_and(|p| p.own_ip);
        let far = self.cfg.cross.min_orig_ms;
        let mut p = Probe {
            name,
            provider: &provider,
            orig4,
            learn,
            tw_far: self.tw_far_ms(),
            ms: HashMap::new(),
            base: None,
            base_ip: None,
            https_left: tune::HTTPS_MAX,
            quality_left: 4,
            tried_known: false,
            from_lib: vec![],
            good: vec![],
            web_left: crate::webcheck::PER_PROBE,
            web_slow: false,
            used: &used,
            failed: None,
        };

        // 1. 已知的節點
        let mut all: Vec<IpAddr> = orig4.to_vec();
        let mut won: Option<Won> = None;
        if learn {
            self.ecs_rank(&all, &mut p.ms).await;
        }
        // 第一次看到的網站沒有先量就排進來（3.8.0，[`Cdn::ecs_trial_off`]）：原本就快，不用找
        if trial && !known_site && !orig4.is_empty() && p.orig_best() < far {
            return;
        }
        let lib = self.nodelib.as_ref().filter(|_| learn && share);
        // 這一家、或這一種類型，在台灣沒有節點（節點庫的起始值）
        let mut no_tw = lib.is_some_and(|l| l.in_taiwan(&provider) == InTaiwan::No);
        if learn && share && !orig4.is_empty() && self.with_state(|st| st.nodes.borrow_ready(&key, &kind)) {
            let picked = lib.and_then(|l| l.pick(&key, &kind));
            if let Some(l) = &picked {
                let typed = l.list.iter().filter(|c| c.typed).map(|c| c.ms as f64).fold(f64::INFINITY, f64::min);
                no_tw |= typed.is_finite() && typed >= far;
            }
            let orig = p.orig_best();
            let skip: Vec<IpAddr> = all.iter().chain(&down).copied().collect();
            let known = self.with_state(|st| {
                let good = |m: f64| self.good_gain(orig, m);
                st.nodes.known(&key, &kind, &used, &skip, picked.as_deref(), good)
            });
            let ips: Vec<IpAddr> = known.iter().map(|k| k.0).collect();
            self.ecs_rank(&ips, &mut p.ms).await;
            self.with_state(|st| {
                for (ip, lib_ms) in &known {
                    if let (Some(l), Some(m)) = (lib_ms, p.ms.get(ip)) {
                        st.nodes.fit.seen(*l, *m);
                    }
                }
            });
            p.from_lib = known.iter().filter(|k| k.1.is_some()).map(|k| k.0).collect();
            all.extend(&ips);
            let m = best(&p.ms, &ips);
            if self.good_gain(orig, m) {
                won = self.ecs_verify(&mut p, vec![(m, None, ips, true)], None).await;
                // 原本的節點沒有正常的頁面可以比對：不是已知的節點不合用，不算
                if won.is_some() || (p.tried_known && !p.web_slow) {
                    self.with_state(|st| st.nodes.borrowed(&key, &kind, won.is_some()));
                    misfit.store(won.is_none(), Relaxed);
                }
            }
            // 還要往下找：先用驗證過的，不用等整輪跑完（本來就有結果的照舊，不來回換）
            if let Some((e, ..)) = won.as_ref().filter(|w| w.1 >= p.tw_far) {
                self.with_state(|st| {
                    if st.db.get(name).is_some_and(|d| !d.ecs.as_ref().is_some_and(|x| x.is("ok"))) {
                        st.db.set_ecs(name, e.clone());
                    }
                });
            }
        }
        let tried_known = all.len() > orig4.len();
        let orig_best = p.orig_best();

        // 2. 台灣網段。台灣沒有節點的只帶少數幾個網段去問，每週全部問一次，它進台灣就會發現（3.8.0）
        let mut sets: Vec<(String, Vec<IpAddr>)> = vec![];
        let mut near_from = 0;
        // 問過鄰近國家還是沒有更近的：隔久一點再問（多問的那幾次不要每 6 小時重複）
        let mut idle_ttl = ttl;
        if won.as_ref().is_none_or(|w| w.1 >= p.tw_far) {
            let mut nets = self.ecs_subnets();
            if no_tw && !self.with_state(|st| st.nodes.tw_full(&key, now)) {
                nets.truncate(tune::TW_FEW);
            }
            sets = self.ask_subnets(name, &nets).await;
            sets.iter_mut().for_each(|s| not_down(&mut s.1));
            sets.retain(|s| !s.1.is_empty());
            let mut fresh: Vec<IpAddr> = Vec::new();
            push_new(&mut fresh, sets.iter().flat_map(|s| &s.1));
            fresh.retain(|ip| !p.ms.contains_key(ip));
            if !learn {
                // 3.6.x 的行為：問到了才量，原本的一起量
                fresh = if sets.is_empty() {
                    vec![]
                } else {
                    all.iter().chain(&fresh).copied().collect()
                };
            }
            self.ecs_rank(&fresh, &mut p.ms).await;
            push_new(&mut all, &fresh);
            if no_tw && sets.iter().flat_map(|s| &s.1).any(|ip| p.ms.get(ip).is_some_and(|m| *m < far)) {
                self.with_state(|st| st.nodes.tw_seen(&key));
            }
            // 3. 鄰近國家：原本的連得上、而且到現在還沒有夠近的才問（已知的節點要驗證過才算）
            let so_far = orig4
                .iter()
                .chain(sets.iter().flat_map(|s| &s.1))
                .chain(&p.good)
                .filter_map(|ip| p.ms.get(ip).copied())
                .fold(f64::INFINITY, f64::min);
            near_from = sets.len();
            if learn && !cfg.near_subnets.is_empty() && orig_best.is_finite() && so_far >= far {
                let order = self.with_state(|st| st.nodes.near_order(&key, &cfg.near_subnets));
                let mut fresh: Vec<IpAddr> = Vec::new();
                idle_ttl = ttl * 4;
                let max = tune::NEAR_CONNECTS;
                for (subnet, mut ips) in self.ask_subnets(name, &order).await {
                    // 已經量過的不重量；每個網段最多量幾個
                    ips.retain(|ip| !all.contains(ip) && !fresh.contains(ip));
                    not_down(&mut ips);
                    ips.truncate(NEAR_IPS.min(max - fresh.len()));
                    if !ips.is_empty() {
                        fresh.extend(&ips);
                        sets.push((subnet, ips));
                    }
                }
                self.ecs_rank(&fresh, &mut p.ms).await;
                all.extend(fresh);
            }
        }
        let orig_best = if learn { orig_best } else { p.orig_best() };

        // 每一種來源挑最快的幾組（同一批 IP 只算一組；第二組當備用）。沒收錄的 CDN 一律要比
        let mut picks: Vec<Pick> = Vec::new();
        let asked: Vec<IpAddr> = sets.iter().flat_map(|s| &s.1).copied().collect();
        let near_sets = sets.split_off(near_from.min(sets.len()));
        // 有機器人檢查頁的那一家（3.8.0）：台灣網段問到的也要跟原本的比，才知道檢查頁是不是兩邊都有
        let compare_tw = provider == OTHER || prov.is_some_and(|p| p.challenge != 0);
        for (group, compare, n) in [(sets, compare_tw, 2), (near_sets, true, 3)] {
            let mut group: Vec<_> = group.into_iter().map(|(s, ips)| (best(&p.ms, &ips), s, ips)).collect();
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
        picks.sort_by(|a, b| a.0.total_cmp(&b.0));
        let first = picks.first().map(|x| (x.0, x.1.clone()));
        won = self.ecs_verify(&mut p, picks, won).await;
        // 從來沒有 IPv4 的線路不算斷線（不然每半小時重找一次）
        let had4 = self.net.uplink().ok_ago_sec(false).is_some();
        if had4 && !p.ms.values().any(|m| m.is_finite()) && !self.line_ok(false, since).await {
            offline.store(true, Relaxed);
        } else if learn && share {
            // 節點庫裡拿來的，要驗證過才算這台自己的
            let keep: Vec<IpAddr> = all
                .iter()
                .filter(|ip| !p.from_lib.contains(ip) || p.good.contains(ip))
                .copied()
                .collect();
            self.note_nodes(&provider, &key, &keep, &p.ms, now);
            let served: Vec<IpAddr> = orig4.iter().chain(&asked).chain(&p.good).copied().collect();
            self.with_state(|st| st.nodes.set_kind(&key, &kind, &served));
        }

        if let Some((e, _, near_net)) = won {
            return set(e, near_net.as_deref());
        }
        let none = |reason: String, subnet: Option<Arc<str>>, ttl: u64| Ecs {
            verdict: Some(intern("none")),
            reason: Some(reason),
            subnet,
            until: Some(now_ms() + ttl),
            ..Default::default()
        };
        if first.is_none() && !tried_known {
            return set(none("ECS 查無結果".into(), None, ttl), None);
        }
        let Some((reason, subnet)) = p.failed.take() else {
            let known = best(&p.ms, &all[orig4.len()..]);
            let (m, s) = first.unwrap_or((known, None));
            let text = format!("無明顯改善 (原 {}ms / ECS {}ms)", fmt_s(orig_best), fmt_s(m.min(known)));
            return set(none(text, s.as_deref().map(intern), idle_ttl), None);
        };
        let e = Ecs {
            verdict: Some(intern("fail")),
            reason: Some(reason),
            subnet,
            until: Some(now_ms() + ttl),
            ..Default::default()
        };
        set(e, None);
    }

    /// `m` 比原本的明顯快（`minGainMs`、`minGainRatio`）
    pub(crate) fn good_gain(&self, orig: f64, m: f64) -> bool {
        let gain = orig - m;
        m.is_finite() && gain >= self.cfg.ecs.min_gain_ms && (orig.is_infinite() || gain / orig >= self.cfg.ecs.min_gain_ratio)
    }

    /// 驗證幾組候選，快的先試；每一組最快的那個不通過就換下一組，其餘要回給用戶端的 IP 也逐一驗證。
    /// 選中之後再驗證一組當備用，最多試 2 組。`won`：已經選中的（已知的節點）；明顯比它快的才換，它就當備用。
    ///
    /// 要比對原本節點的，通過之後再看網頁有沒有跟著變快（3.8.0，[`Cdn::web_slow`]）
    async fn ecs_verify(&self, p: &mut Probe<'_>, mut picks: Vec<Pick>, mut won: Option<Won>) -> Option<Won> {
        let cfg = &self.cfg.ecs;
        let orig_best = p.orig_best();
        let now = (now_ms() / 60_000) as u32;
        // 沒有夠近的（要走鄰近國家）：單次連線的快慢不準，最快的幾個來源連幾次看中位數、抖動、掉包，挑品質最好的
        if p.learn && picks.first().is_some_and(|x| x.0 >= self.cfg.cross.min_orig_ms) {
            for x in picks.iter_mut().take_while(|x| self.good_gain(orig_best, x.0)).take(p.quality_left) {
                let top = x.2.iter().copied().min_by(|a, b| {
                    let m = |ip: &IpAddr| p.ms.get(ip).copied().unwrap_or(f64::INFINITY);
                    m(a).total_cmp(&m(b))
                });
                if let Some(ip) = top {
                    x.0 = self.node_quality(ip, now).await.max(x.0);
                    p.quality_left -= 1;
                }
            }
            picks.sort_by(|a, b| a.0.total_cmp(&b.0));
        }
        let spare_ok = p.learn && self.cfg.watch;
        let mut spare_tries = 0;
        for (top, subnet, ips4, compare) in picks {
            let better = won.as_ref().is_none_or(|w| self.good_gain(w.1, top));
            let want_spare = spare_ok && won.as_ref().is_some_and(|w| w.0.alt4.is_none());
            if !self.good_gain(orig_best, top) || spare_tries >= 2 || !(better || want_spare) {
                break;
            }
            spare_tries += won.is_some() as u32;
            let mut ips: Vec<IpAddr> = ips4
                .into_iter()
                .filter(|ip| {
                    p.ms.get(ip)
                        .is_some_and(|m| m.is_finite() && (!compare || self.good_gain(orig_best, *m)))
                })
                .collect();
            // 網頁比較慢、先不用的；原本的連不上就照用，不會因此沒有答案
            if orig_best.is_finite() {
                let (n, now) = (ips.len(), now_ms() / 1000);
                let st = self.state();
                ips.retain(|ip| !st.web.blocked(p.name, *ip, now));
                drop(st);
                if ips.is_empty() && n > 0 {
                    p.web_slow = true;
                    p.failed = Some(("延遲比較低，但之前比過網頁沒有變快，先不換".into(), subnet.as_deref().map(intern)));
                    continue;
                }
            }
            ips.sort_by(|a, b| p.ms[a].total_cmp(&p.ms[b]));
            if let Some((e, ..)) = won.as_ref().filter(|_| !better) {
                ips.retain(|ip| !e.ips4.iter().flatten().any(|x| x == ip));
                ips.truncate(SPARE);
                if ips.is_empty() {
                    continue;
                }
            }
            ips.truncate(if subnet.is_none() { tune::KNOWN_HTTPS } else { 4 });
            if compare && p.base.is_none() && p.https_left > 0 {
                let o = p.orig4.iter().copied().min_by(|a, b| {
                    let m = |ip: &IpAddr| p.ms.get(ip).copied().unwrap_or(f64::INFINITY);
                    m(a).total_cmp(&m(b))
                });
                if let Some(o) = o {
                    p.https_left -= 1;
                    p.base_ip = Some(o);
                    p.base = Some(self.net.https_probe(o, p.name, "/", ecs_opts(true)).await);
                }
            }
            // 沒有原本的回應可以比：其他來源的節點不採用。別的網站的節點另外要原本是正常的頁面（2xx／3xx）：
            // 「沒有這個網站」跟「首頁本來就不給看」都是 4xx，分不出來
            let other = p.provider == OTHER;
            let base = match (compare, p.base.as_ref()) {
                (false, _) => None,
                (true, Some(b)) if b.ok && ((subnet.is_some() && !other) || b.status < 400) => Some(b),
                (true, _) => {
                    p.failed
                        .get_or_insert_with(|| ("原本的節點沒有正常的頁面可以比對".into(), subnet.as_deref().map(intern)));
                    continue;
                }
            };
            p.tried_known |= subnet.is_none();
            let mut good = Vec::new();
            let mut shots = Vec::new();
            let mut why = String::new();
            for (i, &ip) in ips.iter().enumerate() {
                if p.https_left == 0 {
                    why = "這一輪驗證的次數用完了".into();
                    break;
                }
                p.https_left -= 1;
                match self.ecs_check(p.name, p.provider, ip, base).await {
                    Ok(r) => {
                        good.push(ip);
                        shots.push((Shot::from(&r), crate::place::pop_of(p.provider, &r)));
                    }
                    // DNS 給的：最快的那個不行就整組不用。已知的節點：各自獨立，逐一試；憑證不符的話同類的多半都不行，不試了
                    Err(e) => {
                        let stop = if subnet.is_some() { i == 0 } else { e.contains("CERT") };
                        why = e;
                        if stop {
                            break;
                        }
                    }
                }
            }
            if good.is_empty() {
                p.failed.get_or_insert_with(|| (why, subnet.as_deref().map(intern)));
                continue;
            }
            // 要給裝置的那一個：網頁有沒有跟著變快。備用的不比（用到時原本的已經壞了）
            while let (Some(&ip), Some(b), Some(o), true) = (good.first(), base, p.base_ip, better && orig_best.is_finite()) {
                let taiwan = p.ms[&ip] < p.tw_far;
                let file = webcheck::static_path(p.name, &b.body);
                let Some(text) = self
                    .web_slow(
                        p.name,
                        (o, b),
                        (ip, shots[0].0),
                        taiwan,
                        file,
                        p.used.contains(&ip),
                        &mut p.web_left,
                    )
                    .await
                else {
                    break;
                };
                p.web_slow = true;
                p.failed = Some((
                    format!(
                        "延遲 {} → {}ms，但網頁沒有變快（{text}），先不換",
                        fmt_s(orig_best),
                        fmt_s(p.ms[&ip])
                    ),
                    subnet.as_deref().map(intern),
                ));
                // 同一段的也一樣，不用再比
                let net = crate::pools::net_key(ip);
                let keep: Vec<bool> = good.iter().map(|x| crate::pools::net_key(*x) != net).collect();
                let (mut a, mut b) = (keep.iter(), keep.iter());
                good.retain(|_| a.next() == Some(&true));
                shots.retain(|_| b.next() == Some(&true));
            }
            let Some(&first) = good.first() else { continue };
            p.good.extend(&good);
            if let Some((e, ..)) = won.as_mut().filter(|_| !better) {
                e.alt4 = Some(good);
                break;
            }
            // 備用的：原本選中的那一組；已知的節點各自獨立，第二個就是
            let alt4 = match won.take() {
                Some((e, ..)) if spare_ok => e.ips4,
                _ if spare_ok && subnet.is_none() && good.len() > 1 => Some(good.split_off(1)),
                _ => None,
            };
            let top = p.ms[&first];
            let near_net = subnet.as_deref().filter(|s| cfg.near_subnets.iter().any(|x| x == s));
            // 換過去的不在台灣：鄰近網段問到的，或延遲不像台灣的（帶台灣網段去問，CDN 也可能給鄰近國家的節點）。
            // 單次連線會偶爾偏高，再看連幾次的品質分數，取小的
            let near = near_net.is_some() || (p.learn && top >= p.tw_far && top.min(self.node_quality(first, now).await) >= p.tw_far);
            let from = match &subnet {
                Some(s) => s.as_str(),
                None if p.from_lib.contains(&first) => "附帶的節點庫",
                None => "同一家 CDN 的其他網站",
            };
            let e = Ecs {
                verdict: Some(intern("ok")),
                reason: subnet.is_none().then(|| {
                    if p.from_lib.contains(&first) {
                        "附帶的節點庫裡同一家 CDN 的節點".to_string()
                    } else {
                        "同一家 CDN 其他網站找到的節點".to_string()
                    }
                }),
                subnet: subnet.as_deref().map(intern),
                ips4: Some(good),
                alt4,
                gain_ms: Num::of(util::round(orig_best - top, 1)),
                orig_ms: fmt(orig_best),
                ecs_ms: Num::of(util::round(top, 1)),
                near: near.then_some(true),
                pop: shots.first().map(|x| &x.1).filter(|x| !x.is_empty()).map(|x| intern(x)),
                until: Some(now_ms() + (cfg.result_hours * HOUR_MS as f64) as u64),
                ..Default::default()
            };
            info!(
                "✔ {} 透過 {from} 找到更近節點 {first}（{}ms → {}ms）",
                p.name,
                fmt_s(orig_best),
                util::round(top, 1)
            );
            if let Some(s) = &subnet {
                self.with_state(|st| *st.ecs_wins.entry(s.clone()).or_default() += 1);
            }
            won = Some((e, top, near_net.map(str::to_string)));
        }
        won
    }

    /// 候選節點的網頁是不是比原本的慢（[`crate::webcheck`]）：慢回說明，不慢、比不出來、名額用完回 None（照只看延遲的方式用）。
    /// `orig`、`cand`：驗證時各連過的那一次；大部分的網站用它們就有結論，不多連線。`file`：可以比的靜態檔路徑
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn web_slow(
        &self,
        name: &str,
        (orig_ip, base): (IpAddr, &ProbeResult),
        (ip, cand): (IpAddr, Shot),
        taiwan: bool,
        file: Option<String>,
        serving: bool,
        left: &mut u32,
    ) -> Option<String> {
        let lite = self.cfg.lite;
        let mut c = Check::new(Shot::from(base), cand, taiwan, file.is_some());
        let mut started = false;
        while let Some(s) = c.next() {
            if !started && (*left == 0 || !self.with_state(|st| st.web.start(lite, now_ms() / 1000))) {
                c.stop();
                break;
            }
            *left -= u32::from(!started);
            started = true;
            tokio::time::sleep(Duration::from_millis(s.wait_ms)).await;
            let path = match s.page {
                Page::Home => "/",
                Page::Static => file.as_deref().unwrap_or("/"),
            };
            let mut bytes = 0;
            for side in s.order {
                let to = if side == Side::Orig { orig_ip } else { ip };
                let o = HttpsOpts {
                    max_body: 0,
                    ..ecs_opts(false)
                };
                let r = self.net.https_probe(to, name, path, o).await;
                bytes += u64::from(r.bytes);
                c.add(s.page, side, Shot::from(&r));
            }
            self.with_state(|st| st.web.spend(bytes, now_ms() / 1000));
        }
        let out = c.outcome();
        let now = now_ms() / 1000;
        match out.verdict {
            Verdict::Unknown => None,
            Verdict::Pass => {
                self.with_state(|st| st.web.passed(name, ip, now));
                None
            }
            Verdict::Veto => {
                let (o, k) = out.home?;
                let text = format!(
                    "開始回應 {} → {}ms，合計 {} → {}ms",
                    fmt_s(o.ttfb_ms),
                    fmt_s(k.ttfb_ms),
                    fmt_s(o.total_ms),
                    fmt_s(k.total_ms)
                );
                self.with_state(|st| st.web.slow(name, ip, serving, lite, now)).then_some(text)
            }
        }
    }

    /// 多慢就不像在台灣（毫秒）：`cdn.cross.minOrigMs`；線路本來就慢的，照這條線到台灣節點池最快的往上加
    pub(crate) fn tw_far_ms(&self) -> f64 {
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
    pub(crate) async fn node_quality(&self, ip: IpAddr, now: u32) -> f64 {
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

    pub(crate) async fn ecs_rank(&self, ips: &[IpAddr], ms: &mut HashMap<IpAddr, f64>) {
        if ips.is_empty() {
            return;
        }
        for (ip, l) in self.net.rank(ips).await {
            ms.insert(ip, if l.ok { l.ms } else { f64::INFINITY });
        }
    }

    /// 這一輪量到的節點收起來（一次只有一種位址）。一個都連不上（多半是本機網路）就不記；
    /// 落在別家 CDN 官方範圍裡的不收
    pub(crate) fn note_nodes(&self, provider: &str, key: &str, ips: &[IpAddr], ms: &HashMap<IpAddr, f64>, now: u32) {
        let fastest = ms.values().copied().fold(f64::INFINITY, f64::min);
        if !fastest.is_finite() {
            return;
        }
        self.with_state(|st| {
            for ip in ips.iter().filter(|ip| is_public(ip)) {
                let Some(m) = ms.get(ip).filter(|m| !resent(**m)) else { continue };
                if st.pools.classify(*ip).is_none_or(|c| c.provider == provider) {
                    let n = if ip.is_ipv6() { &mut st.nodes6 } else { &mut st.nodes };
                    n.note(key, *ip, m.is_finite().then_some(*m), fastest, now);
                }
            }
        });
    }
}
