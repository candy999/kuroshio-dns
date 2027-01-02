//! 「這個網域會怎麼回」的判斷（3.7.2）：查詢路徑、說明頁（`explain.rs`）、「先不回 IPv6」（`twfirst.rs`）共用同一份。
//!
//! 只有判斷：不改答案、不排背景工作、不改統計（簽章裡沒有 `&mut`）。查詢路徑拿結果去做動作；
//! 說明頁拿同一個結果轉成白話。以前兩邊各寫一份，常常說的跟做的不一樣。

use crate::cdn::{Cdn, State};
use crate::config::EcsMode;
use crate::db::{Domain, Policy, Strategy, Verdict};
use crate::optimizer::VState;
use crate::pools::Pools;
use crate::providers::{self, OTHER};
use crate::util;
use crate::Cls;
use kuroshio_proto::message::rtype;
use std::net::IpAddr;

/// 答案裡的位址，照「是不是這家 CDN 的」分開
#[derive(Default)]
pub(crate) struct Split {
    /// 這家的、要換的（節點池的分類是國外或還沒掃描）
    pub needs: Vec<IpAddr>,
    /// 不是這家的
    pub others: Vec<IpAddr>,
    /// 有這家的位址（含已經在台灣的）
    pub mine: bool,
}

pub(crate) fn split(pools: &Pools, ips: &[IpAddr], provider: &str) -> Split {
    let mut s = Split::default();
    for ip in ips {
        match pools.classify(*ip).filter(|c| c.provider == provider) {
            None => s.others.push(*ip),
            Some(c) => {
                s.mine = true;
                if matches!(c.cls, Cls::Global | Cls::Unknown) {
                    s.needs.push(*ip);
                }
            }
        }
    }
    s
}

/// 看答案之前就決定的：這個網域要不要走改寫流程
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    /// 手動「不換」
    Never,
    /// 台灣本地的 CDN（3.5.1）
    TwNative,
    /// 業者專用 IP（3.5.1 K2，GitHub Pages）：別的節點不服務它
    Dedicated,
    Go,
}

/// 可以用的跨 CDN 結果
pub(crate) struct CrossReady {
    pub ips: Vec<IpAddr>,
    pub to: String,
    pub orig_ms: Option<f64>,
    pub ms: Option<f64>,
}

/// 要給裝置的節點（IP 置換型）
pub(crate) struct Swap {
    /// 空的 = 現在沒有能用的，先回原本的答案
    pub serve: Vec<IpAddr>,
    /// 驗證過的節點都不能用了：要重新驗證（複驗用存著的原始位址）
    pub lost: bool,
    /// 這次答案裡的原始位址
    pub orig: IpAddr,
    /// 還沒驗證過（試用期）
    pub trial: bool,
    /// 試用期：剛驗證過但沒有結論，先不用再排
    pub pending: bool,
    /// 上一次驗證握手比原本慢、到了再確認的時間（3.5.0 F9）
    pub reconfirm: bool,
}

/// IP 置換型（任播 CDN）的一個家族
pub(crate) enum AliasPlan {
    /// 答案裡沒有這家的位址
    NotMine,
    AlreadyTw,
    /// 同一個答案裡別家 CDN 更快（毫秒）：拿掉這家的
    OtherFaster(f64),
    NoPool {
        drop_v6: bool,
    },
    /// 最近節點型：最近的節點沒有明顯比較快。有值 = 原本的還沒量過，要先量
    NotNearer(Option<IpAddr>),
    Failed {
        drop_v6: bool,
    },
    Swap(Swap),
}

/// 為什麼這次不帶位置去問（ECS）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EcsOff {
    /// 這家不這樣做、或這次不是 A 查詢
    NotUsed,
    /// 推播這類長連線
    Comm,
    /// 這一家（或這個 CNAME）試了沒有用，先停一段時間
    Paused,
    /// 原本的節點不慢
    Fast,
    /// 原本的節點還沒量過。有值 = 這裡要負責排量測
    Unmeasured(Option<IpAddr>),
}

/// ECS 突破型（DNS 分流 CDN）
pub(crate) enum EcsPlan {
    Off(EcsOff),
    /// 有找到過。`ips` 空的 = 現在沒有能給的（`gone` = 找到的都連不上，要馬上重找）；`stale` = 過期了，重新檢查的這段時間先沿用
    Found {
        ips: Vec<IpAddr>,
        gone: bool,
        stale: bool,
        near: bool,
        gain_ms: Option<f64>,
    },
    /// 試過、沒有比較好的
    Negative {
        fail: bool,
    },
    /// 還沒有結果
    Pending,
}

/// 整個 A 查詢會怎麼回
pub(crate) enum Plan4 {
    Gate(Gate),
    Cross(CrossReady),
    Alias(AliasPlan),
    Ecs(EcsPlan),
    /// 自己家沒有辦法換，跨 CDN 也（還）沒有
    Nothing(EcsOff),
}

impl Cdn {
    pub(crate) fn gate(&self, e: &Domain, provider: &str, ips4: &[IpAddr], ips6: &[IpAddr]) -> Gate {
        let policy = e.policy();
        if policy == Policy::Never {
            return Gate::Never;
        }
        // 手動「一定換」的照使用者的
        if policy == Policy::Always {
            return Gate::Go;
        }
        let prov = providers::get(provider);
        if prov.is_some_and(|p| p.tw_native) {
            return Gate::TwNative;
        }
        // 只有有這種規則的業者（Fastly）才逐一比答案裡的 IP（幾個整數比較）
        if providers::has_dedicated(provider)
            && (!ips4.is_empty() || !ips6.is_empty())
            && ips4.iter().chain(ips6).all(|ip| providers::dedicated_ip(provider, *ip))
        {
            return Gate::Dedicated;
        }
        Gate::Go
    }

    /// 這次用節點池換（IP 置換型）嗎。節點池沒有台灣節點的（3.7.0）：跟只認得的 CDN 一樣，帶台灣、鄰近國家的網段去找
    pub(crate) fn uses_pool(&self, pools: &Pools, provider: &str, qtype: u16) -> bool {
        let Some(p) = providers::get(provider).filter(|p| p.alias) else {
            return false;
        };
        let no_tw = qtype != rtype::HTTPS
            && p.ecs_trial
            && pools.pool_size(provider, 4) == 0
            && (qtype == rtype::A || pools.pool_size(provider, 6) == 0)
            && self.cfg.ecs_mode(provider) != EcsMode::Off;
        pools.has(provider) && !no_tw
    }

    /// 這個網域可以換到別家 CDN 嗎。通訊類（推播，3.5.0）不換：長連線重連的代價高
    pub(crate) fn cross_allowed(&self, name: &str) -> bool {
        self.cfg.cross.enabled && !kuroshio_net::comm::is_comm(name)
    }

    /// 驗證過、現在還能用的跨 CDN 結果
    pub(crate) fn cross_node(pools: &Pools, e: &Domain, now: u64) -> Option<CrossReady> {
        if !matches!(Self::cross_state(Some(e), now), "ok" | "ok-recheck") {
            return None;
        }
        let ips = Self::cross_serve_ips(pools, e);
        let x = e.cross4.as_deref().filter(|_| !ips.is_empty())?;
        Some(CrossReady {
            ips,
            to: x.to.as_deref().unwrap_or("").to_string(),
            orig_ms: x.orig_ms.get(),
            ms: x.ms.get(),
        })
    }

    /// IP 置換型的一個家族。`recs` = 這次答案裡這個家族的位址
    pub(crate) fn alias_plan(&self, pools: &Pools, e: Option<&Domain>, provider: &str, family: u8, recs: &[IpAddr], now: u64) -> AliasPlan {
        let Split { needs, others, mine } = split(pools, recs, provider);
        if !mine {
            return AliasPlan::NotMine;
        }
        // 只置換「國外」與「還沒掃描」的位址；已是台灣節點或沒有回應的不動
        let Some(&orig) = needs.first() else {
            return AliasPlan::AlreadyTw;
        };
        // 多家 CDN：同一個答案裡已經有別家而且更快，就不換節點，直接把這家較慢的 IP 拿掉
        if !others.is_empty() {
            let own = [self.served_ms_in(pools, provider, &needs), pools.best_ms(provider, family)]
                .into_iter()
                .flatten()
                .fold(f64::INFINITY, f64::min);
            if let Some(om) = self.served_ms_in(pools, provider, &others) {
                if own.is_finite() && om + self.cfg.nearest_min_gain_ms <= own {
                    return AliasPlan::OtherFaster(om);
                }
            }
        }
        let pool = pools.map_ips(provider, family, &needs);
        let nearest = pools.is_nearest(provider);
        let drop_policy = family == 6 && self.cfg.v6_policy_of(provider) == "drop";
        // 保留最後一段的 CDN：這組憑證還沒找到可用網段時 pool 是空的，但仍要走驗證流程
        let octet = pools.octet_mode(provider) && family == 4 && !pools.pop_view(provider).pops.is_empty();
        if pool.is_empty() && !octet {
            // 沒有台灣 v6 節點：只有在這家 CDN 的 v4 正在被導向台灣時才丟棄 v6，避免用戶端走 v6 繞出國。
            // 最近節點型（Fastly）：只有這個網域的 v4 已驗證能換到好節點時才丟
            let drop_v6 = drop_policy && pools.pool_size(provider, 4) > 0 && (!nearest || Self::vstate(pools, e, 4, now) == VState::Ok);
            return AliasPlan::NoPool { drop_v6 };
        }
        // 沒有台灣節點的 CDN（例如 Fastly）：只有在「最近節點」明顯比原本快時才換
        if nearest {
            let (enough, known) = self.nearest_gain(pools, provider, family, &needs, &pool);
            if !enough {
                return AliasPlan::NotNearer((!known).then_some(orig));
            }
        }
        let state = Self::vstate(pools, e, family, now);
        if state == VState::Fail {
            return AliasPlan::Failed {
                drop_v6: drop_policy && !nearest,
            };
        }
        let v = e.and_then(|e| e.verdict(family));
        let (serve, lost) = Self::serve_of(pools, provider, family, v, &pool, Some(&needs));
        let trial = state == VState::Trial;
        AliasPlan::Swap(Swap {
            serve,
            lost,
            orig,
            trial,
            pending: trial && v.is_some_and(|v| v.is("unknown") && v.valid(now)),
            // 3.5.0 F9：上一次驗證握手比原本慢（`slow1`）、已經過了 10 分鐘（24 小時內）→ 照常回台灣節點，同時再驗證一次。
            // 幾乎所有網域的 `extra` 是空的（一個指標比較）
            reconfirm: !trial
                && v.and_then(crate::verifier::slow1_at).is_some_and(|at| {
                    (crate::reach::SLOWER_CONFIRM_GAP_MS..=crate::reach::SLOWER_FIRST_TTL_MS).contains(&now.saturating_sub(at))
                }),
        })
    }

    /// 要給裝置的節點，跟「驗證過的都不能用了、要重新驗證」。驗證通過時用的那個排第一（確定能服務這個網站），其餘當備援
    pub(crate) fn serve_of(
        pools: &Pools,
        provider: &str,
        family: u8,
        v: Option<&Verdict>,
        pool: &[IpAddr],
        orig: Option<&[IpAddr]>,
    ) -> (Vec<IpAddr>, bool) {
        let Some(v) = v.filter(|v| v.is("ok")) else {
            return (pool.to_vec(), false);
        };
        let mut l = Self::verified_ips(pools, provider, family, v, orig);
        if pools.octet_mode(provider) && family == 4 {
            l.truncate(pool.len().max(1));
            return (l, false);
        }
        let lost = l.is_empty() && v.ip.is_some();
        l.truncate(if pool.is_empty() { 4 } else { pool.len() });
        (l, lost)
    }

    /// ECS 突破型。`ips4` = 這次答案裡的 IPv4
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ecs_plan(
        &self,
        st: &State,
        e: &Domain,
        name: &str,
        provider: &str,
        cname: &str,
        qtype: u16,
        ips4: &[IpAddr],
        no_cross: bool,
        now: u64,
    ) -> EcsPlan {
        let x = e.ecs.as_deref();
        let live = x.is_some_and(|x| x.until.unwrap_or(0) > now);
        // IPv4 沒有換、只有 IPv6 換了（3.8.1）。已經換到別家 CDN 的照那邊的
        let six = qtype == rtype::AAAA;
        let has6 = six && x.is_some_and(|x| x.has6()) && !e.cross4.as_ref().is_some_and(|c| c.is("ok"));
        let ok = |x: &crate::db::Ecs| x.is("ok") || has6;
        // 只認得的 CDN（3.7.0）：有結果就照結果；沒有結果時，原本就慢、而且這一家沒有停著才去試
        match self.cfg.ecs_mode(provider) {
            _ if qtype == rtype::HTTPS => return EcsPlan::Off(EcsOff::NotUsed),
            EcsMode::Off => return EcsPlan::Off(EcsOff::NotUsed),
            EcsMode::Trial if !live => {
                if six && has6 {
                    // 過期了也先沿用，下面再看過期多久
                } else if qtype != rtype::A {
                    return EcsPlan::Off(EcsOff::NotUsed);
                }
                let why = if six {
                    None
                } else {
                    self.ecs_trial_off(st, name, provider, cname, ips4, no_cross, now)
                };
                if let Some(why) = why {
                    return EcsPlan::Off(why);
                }
            }
            _ => {}
        }
        // 結果過期（3.7.2）：重新檢查的這段時間先沿用上次找到的，不先回遠的節點再換回來。
        // 最多再一個有效期，太久沒用的不沿用
        let grace = (self.cfg.ecs.result_hours * util::HOUR_MS as f64) as u64;
        let stale = x.is_some_and(|x| ok(x) && x.until.is_some_and(|u| u <= now && now - u < grace));
        let Some(x) = x.filter(|_| live || stale) else {
            return EcsPlan::Pending;
        };
        if !ok(x) {
            return EcsPlan::Negative { fail: x.is("fail") };
        }
        let ips: Vec<IpAddr> = if qtype == rtype::A {
            x.live4(&st.pools)
        } else {
            x.ips6.iter().flatten().copied().filter(|ip| !st.pools.is_down(*ip)).collect()
        };
        EcsPlan::Found {
            // 選中的、備用的都連不上（3.7.0）
            gone: ips.is_empty() && qtype == rtype::A && x.ips4.as_ref().is_some_and(|l| !l.is_empty()),
            ips,
            stale,
            near: x.near6.filter(|_| six).or(x.near) == Some(true),
            gain_ms: match (six, x.orig6_ms.get(), x.ecs6_ms.get()) {
                (true, Some(a), Some(b)) => Some(util::round(a - b, 1)),
                _ => x.gain_ms.get(),
            }
            .filter(|g| *g != 0.0 && g.is_finite()),
        }
    }

    /// 只認得的 CDN 這次為什麼不去找更近的節點（3.7.0）；`None` = 要找：
    /// 沒有停著、不是推播這類長連線、原本的節點量過而且慢
    #[allow(clippy::too_many_arguments)]
    fn ecs_trial_off(
        &self,
        st: &State,
        name: &str,
        provider: &str,
        cname: &str,
        ips4: &[IpAddr],
        no_cross: bool,
        now: u64,
    ) -> Option<EcsOff> {
        let Some(&ip) = ips4.first() else {
            return Some(EcsOff::NotUsed);
        };
        let now = (now / 60_000) as u32;
        let ready = match crate::ecs::node_key(name, provider, cname) {
            Some(k) => st.nodes.other_ready(&k, now),
            None => !st.nodes.paused(provider, now),
        };
        if !ready {
            return Some(EcsOff::Paused);
        }
        if kuroshio_net::comm::is_comm(name) {
            return Some(EcsOff::Comm);
        }
        // 同一個主網域最近試了很多次都沒有用（3.8.0）：這個主網域先停，同一家的其他網站照試
        let zone_off = || {
            let key = crate::ecs::node_key(name, provider, cname);
            st.nodes.zone_paused(key.as_deref().unwrap_or(provider), name, now)
        };
        match self.net.cached(ip) {
            Some(c) if c.ok && c.ms >= self.cfg.cross.min_orig_ms => zone_off().then_some(EcsOff::Paused),
            Some(_) => Some(EcsOff::Fast),
            // 附帶的節點庫有這一家（3.8.0）：不必先量一次、等下一次查詢，探測時原本的也一起量（原本就快就不找了）
            None if self.nodelib.as_ref().is_some_and(|l| l.has(provider)) => zone_off().then_some(EcsOff::Paused),
            // 會走跨 CDN 的，那邊本來就會排一次量測
            None => Some(EcsOff::Unmeasured((no_cross || !self.cfg.cross.enabled).then_some(ip))),
        }
    }

    /// 這個網域不換到別家 CDN：網站自己在多家之間選，或沒收錄的（多半不在收錄的那幾家上）
    pub(crate) fn no_cross_of(e: &Domain, provider: &str, now: u64) -> bool {
        provider == OTHER || e.no_cross(now)
    }

    /// 整個 A 查詢會怎麼回，用最近一次答案的 `ips4`。順序跟 `apply_locked()` 一樣（`tests/explainsync.rs` 逐項對照）
    pub(crate) fn plan4(&self, st: &State, e: &Domain, name: &str, provider: &str, now: u64) -> Plan4 {
        let pools = &st.pools;
        let gate = self.gate(e, provider, &e.ips4, &e.ips6);
        if gate != Gate::Go {
            return Plan4::Gate(gate);
        }
        let no_cross = Self::no_cross_of(e, provider, now);
        let cross = || {
            if no_cross || !self.cross_allowed(name) {
                return None;
            }
            Self::cross_node(pools, e, now)
        };
        let nearest = pools.is_nearest(provider);
        // 這個網站上次是跨 CDN 成功的：先用跨 CDN
        if e.best == Some(Strategy::Cross) && !nearest {
            if let Some(c) = cross() {
                return Plan4::Cross(c);
            }
        }
        if self.uses_pool(pools, provider, rtype::A) {
            // 沒有台灣節點的 CDN（Fastly）：先看這個網站是不是也放在別家有台灣節點的 CDN 上
            if nearest {
                if let Some(c) = cross() {
                    return Plan4::Cross(c);
                }
            }
            return Plan4::Alias(self.alias_plan(pools, Some(e), provider, 4, &e.ips4, now));
        }
        let cname = e.cname.val().map_or("", |c| c);
        let ecs = self.ecs_plan(st, e, name, provider, cname, rtype::A, &e.ips4, no_cross, now);
        if matches!(ecs, EcsPlan::Off(_) | EcsPlan::Negative { .. }) {
            if let Some(c) = cross() {
                return Plan4::Cross(c);
            }
        }
        match ecs {
            EcsPlan::Off(why) => Plan4::Nothing(why),
            p => Plan4::Ecs(p),
        }
    }
}
