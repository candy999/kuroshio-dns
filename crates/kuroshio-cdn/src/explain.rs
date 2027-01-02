//! 「為什麼沒換到台灣」說明（3.5.0，規格 11 B7）：管理 API 查一個網域：哪家 CDN、換或不換的原因、驗證結果。
//!
//! **只讀**：不 `touch()`、不增加 `hits`、不排任何背景工作、不發網路請求（要重新驗證用 `POST /api/cdn/verify`）。
//! 被記憶體控制移到磁碟的冷資料會讀回來再回答（這是管理 API，不是查詢路徑）。

use crate::cdn::{Cdn, State};
use crate::db::{Domain, Policy, Verdict};
use crate::plan::{AliasPlan, EcsOff, EcsPlan, Gate, Plan4};
use crate::providers::{self, OTHER};
use crate::util::now_ms;
use kuroshio_proto::message::rtype;
use serde_json::{json, Value};

/// 決定的代碼（介面依代碼顯示；`text` 是核心給的白話）
pub mod decision {
    pub const REWRITTEN: &str = "rewritten";
    pub const ALREADY_TW: &str = "already-tw";
    pub const TRIAL: &str = "trial";
    pub const LITE_WAITING: &str = "lite-waiting";
    /// 新網域很多（驗證減量中）：只問過一次的網域先不驗證（3.5.0 F12）
    pub const PACED_WAITING: &str = "paced-waiting";
    pub const VERIFY_FAILED: &str = "verify-failed";
    /// 驗證通過過，但驗證過的節點已經不在節點池（或被暫停）：先回原本的答案（TTL 10 秒），下次查詢重新驗證（3.5.1 M1）
    pub const POOL_CHANGED: &str = "pool-changed";
    /// 台灣節點能用，但握手連續兩次比原本的答案慢：暫時用原本的答案（3.5.0 E7；F9 起比握手時間）
    pub const SLOWER: &str = "slower";
    pub const NO_TW_NODE: &str = "no-tw-node";
    pub const NO_POOL: &str = "no-pool";
    /// 最近節點型（Fastly，在台灣沒有節點）：已經換成驗證過、比原本快的最近節點（3.5.1 M5）
    pub const NEAREST: &str = "nearest";
    pub const CROSS: &str = "cross";
    pub const ECS: &str = "ecs";
    pub const POLICY_NEVER: &str = "policy-never";
    pub const POLICY_ALWAYS: &str = "policy-always";
    /// 網站自己在多家 CDN 之間分流：不替它換到別家（3.5.0 B3）
    pub const MULTI_CDN: &str = "multi-cdn";
    /// 內建一定通過的服務（時間同步、連線偵測、憑證撤銷、地震速報）：不改寫、不擋（3.5.0 F11）
    pub const ESSENTIAL: &str = "essential";
    /// 業者專用 IP（GitHub Pages 這類）：只有那幾個位址服務它，照原本的答案（3.5.1 K2）
    pub const DEDICATED: &str = "dedicated-ip";
    pub const CHAINED: &str = "chained";
    pub const CDN_DISABLED: &str = "cdn-disabled";
    pub const MEMORY_FLOOR: &str = "memory-floor";
    pub const NOT_CDN: &str = "not-cdn";
    pub const UNKNOWN: &str = "unknown";
}
use decision as d;

/// 積極台灣節點（3.5.2）的說明代碼（`twFirst.decision`）
pub mod tw_first {
    /// IPv6 不是台灣節點、IPv4 是：先不回 AAAA
    pub const SUPPRESS: &str = "suppress";
    /// IPv6 也是台灣節點：照常回
    pub const V6_TW: &str = "v6-tw";
    /// 兩邊都是台灣節點，但這家的 IPv6 明顯比 IPv4 差：先不回 AAAA（3.7.0，`cdn.v6SlowSkip`）
    pub const V6_SLOW: &str = "v6-slow";
    /// 這家沒有台灣 IPv6 節點，照 `cdn.v6Policy`（`drop`）本來就不回這家的 IPv6
    pub const V6_DROPPED: &str = "v6-dropped";
    /// IPv4 台灣節點很塞：照常回 IPv6
    pub const V4_BUSY: &str = "v4-busy";
    /// 剛開機、這家的 IPv4 台灣節點還沒量過：照常回 IPv6
    pub const UNMEASURED: &str = "unmeasured";
    /// IPv4 還在驗證中：照常回 IPv6
    pub const V4_TRIAL: &str = "v4-trial";
    /// IPv4 也換不到台灣：照常回 IPv6
    pub const V4_NOT_TW: &str = "v4-not-tw";
    /// 這個網域最近的答案本來就沒有 IPv6（上游沒有 AAAA）：沒有東西要捨棄
    pub const NO_V6: &str = "no-v6";
    /// 這個網域不做 CDN 改寫（手動不換、業者專用 IP、台灣本地 CDN、記憶體最低限度）
    pub const NOT_APPLICABLE: &str = "not-applicable";
    /// 串接中：由上游黑潮照這台的設定處理
    pub const CHAINED: &str = "chained";
}
use tw_first as tf;

/// 這台目前的情況（由呼叫端給：串接中、記憶體最低限度暫停 CDN）
#[derive(Debug, Clone, Copy, Default)]
pub struct Context {
    /// 串接中：答案由上游黑潮換好，這台不做 CDN 處理（3.4.1）
    pub chained: bool,
    /// 記憶體控制的最低限度：暫停 CDN 調整
    pub suspended: bool,
}

/// 一句白話（文字集中在這裡，之後跟介面一起調）
pub fn text_of(decision: &str, label: &str, detail: &str) -> String {
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!("（{detail}）")
    };
    match decision {
        d::REWRITTEN => format!("這個網域用 {label}，已經換成驗證過的台灣節點{detail}。"),
        d::ALREADY_TW => format!("這個網域用 {label}，原本的答案就是台灣節點，不用換{detail}。"),
        d::TRIAL => format!("這個網域用 {label}，台灣節點還在驗證中（試用期先回原本的答案，TTL 10 秒）{detail}。"),
        d::LITE_WAITING => format!("這個網域用 {label}；這台是小記憶體減量模式，問過 2 次以上才驗證台灣節點，現在先回原本的答案。"),
        d::PACED_WAITING => format!("這個網域用 {label}；新網域很多（或 CPU 很忙），CDN 驗證減量中，問過 2 次以上才驗證台灣節點，現在先回原本的答案。"),
        d::POOL_CHANGED => format!("這個網域用 {label}，驗證過的節點已不在節點池，下次查詢重新驗證（這段期間先回原本的答案，TTL 10 秒）{detail}。"),
        d::VERIFY_FAILED => format!("這個網域用 {label}，台灣節點驗證沒通過，暫時用原本的答案{detail}；到期後會重新驗證。"),
        d::SLOWER => slower_text(label, &detail, crate::reach::SLOWER_RETEST_MS / 60_000),
        d::NO_TW_NODE => format!("這個網域用 {label}，找不到可用的台灣節點，跨 CDN 也沒有可用的替代{detail}。"),
        d::NO_POOL if !detail.is_empty() => format!("這個網域用 {label}，但這台的 {label} 台灣節點池{detail}，先用原本的答案。"),
        d::NO_POOL => format!("這個網域用 {label}，但這台還沒有 {label} 的台灣節點池（節點池工作還沒跑完），先用原本的答案。"),
        d::NEAREST => format!("這個網域用 {label}（在台灣沒有節點），已經換成驗證過、比原本快的最近節點{detail}。"),
        d::CROSS => format!("這個網域用 {label}，同一個網站也放在別家 CDN 上，已經換成那家的台灣節點{detail}。"),
        d::ECS => format!("這個網域用 {label}（依查詢來源分流），已經換成驗證過的台灣節點{detail}。"),
        d::POLICY_NEVER => "這個網域被手動設成「不換」，照原本的答案。".into(),
        d::POLICY_ALWAYS => format!("這個網域被手動設成「一定換」，有 {label} 的台灣節點就換。"),
        d::MULTI_CDN => format!("這個網站自己在多家 CDN 之間分流（這次是 {label}）{detail}。黑潮不替它換到別家；回答來自驗證過的那一家時照常換成那一家的台灣節點。"),
        d::ESSENTIAL => format!("這個網域是內建的{label}服務：不改寫、不擋。"),
        d::DEDICATED => format!("這個網域用 {label} 的業者專用 IP（例如 GitHub Pages），別的節點不服務它，照原本的答案。"),
        d::CHAINED => "串接中：答案由上游黑潮換好台灣節點，這台不再做 CDN 處理。".into(),
        d::CDN_DISABLED => "這台沒有開 CDN 台灣節點。".into(),
        d::MEMORY_FLOOR => "記憶體控制的最低限度：暫停 CDN 調整，照原本的答案。".into(),
        d::NOT_CDN => "資料庫裡有這個網域，但不是認得的 CDN。".into(),
        _ => "沒有這個網域的 CDN 紀錄：剛查過的話，就是它沒有用黑潮認得的 CDN，不用換；還沒有人查過的，查一次之後再看。".into(),
    }
}

/// `slower` 的白話（3.5.0 F9；`cdn.lite` 是 60 分鐘）。`detail` 已經加上括號
fn slower_text(label: &str, detail: &str, minutes: u64) -> String {
    format!("這個網域用 {label}，台灣節點能用，但握手連續兩次比原本的答案慢{detail}，暫時用原本的答案；{minutes} 分鐘後有人查再重驗。")
}

/// 上一次驗證握手比原本慢、還沒確認時，`rewritten` 多的一句（3.5.0 F9）
pub const SLOW1_NOTE: &str = "上一次驗證握手比原本慢，再確認一次才會退回。";

/// 內建服務的類別（3.5.0 F11）
fn essential_label(kind: Option<kuroshio_net::comm::CommKind>) -> &'static str {
    use kuroshio_net::comm::CommKind as K;
    match kind {
        Some(K::Ntp) => "時間同步",
        Some(K::NetCheck) => "連線偵測",
        Some(K::Revocation) => "憑證撤銷",
        Some(K::Quake) => "地震速報",
        Some(K::Update) => "系統與安全更新",
        _ => "一定通過的",
    }
}

/// 驗證結果的一步（`v4`／`v6`）
fn verdict_step(what: &str, v: Option<&Verdict>, now: u64) -> Value {
    match v {
        None => json!({ "what": what, "result": "none" }),
        Some(v) => {
            let mut j = json!({
                "what": what,
                "result": if !v.valid(now) { "expired" } else { v.verdict.as_deref().unwrap_or("none") },
                "verdict": v.verdict.as_deref(),
                "pop": v.pop.as_deref(), "ms": v.ms.get(), "reason": v.reason, "at": v.at, "until": v.until,
            });
            // 比原本慢（3.5.0 E7）：兩邊的握手時間（毫秒；3.5.0 F9 起不含 TTFB）
            if is_slower(v) {
                j["slower"] = json!(true);
                if v.extra.get(crate::verifier::WEB_SLOW).is_some() {
                    j["webSlow"] = json!(true);
                }
                j["score"] = v.extra.get("score").cloned().unwrap_or(Value::Null);
                j["origScore"] = v.extra.get("origScore").cloned().unwrap_or(Value::Null);
            }
            // 第一次慢、還沒確認（3.5.0 F9）：`{ at, score, origScore }`
            if let Some(x) = v.extra.get(crate::verifier::SLOW1) {
                j["slow1"] = x.clone();
            }
            // 原本的答案已經在台灣機房、不換（3.5.1）：那時量到的 POP
            if let Some(p) = crate::verifier::orig_tw_pop(v) {
                j["origTw"] = json!(p);
            }
            // 最近節點型換到同一個 POP 不算改善、不換（3.5.1 L11）
            if let Some(p) = crate::verifier::same_pop_of(v) {
                j["samePop"] = json!(p);
            }
            j
        }
    }
}

fn is_slower(v: &Verdict) -> bool {
    v.extra.get(crate::verifier::SLOWER).and_then(Value::as_bool) == Some(true)
}

/// 說明頁的結論：代碼、括號裡的補充，或整句自己寫（固定的那句話跟實際情況對不上時）
struct Said {
    code: &'static str,
    detail: String,
    text: Option<String>,
}

impl From<(&'static str, String)> for Said {
    fn from((code, detail): (&'static str, String)) -> Said {
        Said { code, detail, text: None }
    }
}

impl Said {
    fn text(code: &'static str, text: String) -> Said {
        Said {
            code,
            detail: String::new(),
            text: Some(text),
        }
    }
    fn full(&self, label: &str) -> String {
        self.text.clone().unwrap_or_else(|| text_of(self.code, label, &self.detail))
    }
}

impl Cdn {
    /// `GET /api/cdn/explain?name=`：這個網域換或不換台灣節點、為什麼（只讀）
    pub fn explain(&self, name: &str, ctx: Context) -> Value {
        let name = crate::cdn::normalize(name);
        let now = now_ms();
        let base = |decision: &str, label: &str, detail: &str| json!({ "name": name, "decision": decision, "text": text_of(decision, label, detail) });
        if !self.cfg.enabled {
            return base(d::CDN_DISABLED, "", "");
        }
        // 內建服務（3.5.0 F11）：apply() 不記進資料庫，這裡也不看資料庫
        if crate::cdn::keep_untouched(&name) {
            let kind = kuroshio_net::comm::kind_of(&name);
            let mut v = base(d::ESSENTIAL, essential_label(kind), "");
            v["known"] = json!(true);
            v["essential"] = json!(kind.map(|k| k.as_str()));
            return v;
        }
        // 冷資料讀回來（只讀：讀回來不算「用過」）
        self.ensure_loaded(&name);
        let st = self.state();
        let Some(e) = st.db.get(&name) else {
            let mut v = base(d::UNKNOWN, "", "");
            v["known"] = json!(false);
            return v;
        };
        let Some(provider) = e.provider().map(str::to_string) else {
            let mut v = base(d::NOT_CDN, "", "");
            v["known"] = json!(true);
            return v;
        };
        let prov = providers::get(&provider);
        let label = prov.map(|p| p.label.to_string()).unwrap_or_else(|| provider.clone());
        let said = if ctx.chained {
            (d::CHAINED, String::new()).into()
        } else if ctx.suspended {
            (d::MEMORY_FLOOR, String::new()).into()
        } else {
            self.decide(&st, e, &name, &provider, &label, now)
        };
        let (decision, detail) = (said.code, &said.detail);
        let mut v = json!({ "name": name, "decision": decision, "text": said.full(&label) });
        if decision == d::SLOWER && self.cfg.lite && said.text.is_none() {
            let detail = if detail.is_empty() {
                String::new()
            } else {
                format!("（{detail}）")
            };
            v["text"] = json!(slower_text(&label, &detail, crate::reach::SLOWER_RETEST_LITE_MS / 60_000));
        }
        // 第一次慢、還沒確認：決定照舊是換台灣節點，多一句說明（3.5.0 F9）
        if decision == d::REWRITTEN
            && e.v4
                .as_deref()
                .and_then(crate::verifier::slow1_at)
                .is_some_and(|at| now.saturating_sub(at) <= crate::reach::SLOWER_FIRST_TTL_MS)
        {
            v["text"] = json!(format!("{}{SLOW1_NOTE}", v["text"].as_str().unwrap_or("")));
        }
        v["known"] = json!(true);
        v["provider"] = json!(provider);
        v["providerLabel"] = json!(label);
        v["via"] = json!(e.via.val().map(|a| &**a));
        v["cname"] = json!(e.cname.val());
        v["policy"] = json!(e.policy().as_str());
        v["hits"] = json!(e.hits);
        v["best"] = json!(e.best.map(|s| s.as_str()));
        v["c1"] = json!(e.c1.as_deref());
        v["multi"] = json!(e.multi(now));
        v["provs"] = e
            .provs()
            .into_iter()
            .map(|(p, t, slot)| json!({ "provider": p, "lastSeen": t, "verified": slot }))
            .collect();
        let mut steps = vec![verdict_step("v4", e.v4.as_deref(), now), verdict_step("v6", e.v6.as_deref(), now)];
        if let Some(x) = e.ecs.as_deref() {
            steps.push(
                json!({ "what": "ecs", "result": x.verdict.as_deref().unwrap_or("none"), "reason": x.reason,
                               "gainMs": x.gain_ms.get(), "ms": x.ecs_ms.get(), "origMs": x.orig_ms.get(),
                               "subnet": x.subnet.as_deref(), "near": x.near == Some(true),
                               "ms6": x.ecs6_ms.get(), "origMs6": x.orig6_ms.get(), "at": x.at, "until": x.until }),
            );
        }
        if let Some(x) = e.cross4.as_deref() {
            steps.push(
                json!({ "what": "cross", "result": Cdn::cross_state(Some(e), now), "to": x.to.as_deref(),
                               "ms": x.ms.get(), "origMs": x.orig_ms.get(), "score": x.score.get(), "origScore": x.orig_score.get(),
                               "reason": x.reason, "at": x.at, "until": x.until }),
            );
        }
        v["steps"] = Value::Array(steps);
        // 積極台灣節點（3.5.2）、IPv6 比較慢時先走 IPv4（3.7.0）：開了才說明 AAAA 會不會先不回
        if self.cfg.tw_first || self.cfg.v6_slow_skip {
            let tf = self.tw_first_explain(&st, e, &name, &provider, decision, ctx, now);
            // 只開後者時，只有真的因為它先不回才說明
            if self.cfg.tw_first || tf.0 == tf::V6_SLOW {
                if matches!(tf.0, tf::SUPPRESS | tf::V4_BUSY | tf::V6_SLOW) {
                    v["text"] = json!(format!("{}{}", v["text"].as_str().unwrap_or(""), tf.1));
                }
                v["twFirst"] = json!({ "decision": tf.0, "text": tf.1 });
            }
        }
        // 多來源（3.5.1 M5）：另一家的那一格也說明——查詢路徑依這次回答的業者用那一家的驗證結果
        // （以前只看目前這一格，例如這一格是只辨識的業者，就說「只辨識不改寫」，回答換成另一家時其實會換）
        if !ctx.chained && !ctx.suspended {
            if let Some(alt) = e.alt_view().filter(|a| now.saturating_sub(a.last_seen) < crate::db::MULTI_KEEP_MS) {
                if let Some(ap) = alt.provider().map(str::to_string) {
                    let alabel = providers::get(&ap).map(|p| p.label.to_string()).unwrap_or_else(|| ap.clone());
                    let said = self.decide(&st, &alt, &name, &ap, &alabel, now);
                    let (ad, atext) = (said.code, said.full(&alabel));
                    if ad != decision {
                        v["text"] = json!(format!("{}回答來自 {alabel} 時：{atext}", v["text"].as_str().unwrap_or("")));
                    }
                    v["alt"] = json!({
                        "provider": ap, "providerLabel": alabel, "decision": ad, "text": atext, "lastSeen": alt.last_seen,
                        "steps": [verdict_step("v4", alt.v4.as_deref(), now), verdict_step("v6", alt.v6.as_deref(), now)],
                    });
                }
            }
        }
        v
    }

    /// 積極台灣節點（3.5.2）：這個網域的 AAAA 會不會先不回、為什麼（同查詢路徑 `tw_first_locked()` 的判斷；
    /// IPv6 用最近一次答案的 `ips6` 與 IPv6 的驗證結果）。回傳（代碼，白話）
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tw_first_explain(
        &self,
        st: &crate::cdn::State,
        e: &Domain,
        name: &str,
        provider: &str,
        decision: &str,
        ctx: Context,
        now: u64,
    ) -> (&'static str, String) {
        use crate::twfirst::{tw6, V4};
        let pools = &st.pools;
        let pre = "積極台灣節點：";
        if ctx.chained {
            return (
                tf::CHAINED,
                format!("{pre}串接中，IPv6 要不要先不回由上游黑潮照這台的設定判斷（上游要 3.5.2 以上）。"),
            );
        }
        let skip = ctx.suspended
            || matches!(decision, d::POLICY_NEVER | d::DEDICATED | d::ESSENTIAL)
            || providers::get(provider).is_some_and(|p| p.tw_native);
        if skip {
            return (tf::NOT_APPLICABLE, format!("{pre}這個網域不做 CDN 改寫，IPv6 照常回。"));
        }
        if self.cfg.v6_slow_skip && crate::twfirst::v6_refused(e.v4.as_deref(), e.v6.as_deref(), now) {
            let text = format!(
                "這個網站用 IPv6 開會被拒絕（403）、IPv4 正常：先不回 AAAA，讓裝置走 IPv4（TTL {} 秒）。",
                crate::twfirst::TW_FIRST_TTL
            );
            return (tf::V6_SLOW, text);
        }
        if self.cfg.v6_slow_skip && crate::v6comp::site_slow(&st.web, name, now / 1000) {
            let text = format!(
                "這個網站用 IPv6 開，網頁比 IPv4 慢（連續量到兩次）：先不回 AAAA，讓裝置走 IPv4（TTL {} 秒），之後會再比一次。",
                crate::twfirst::TW_FIRST_TTL
            );
            return (tf::V6_SLOW, text);
        }
        // 這次 AAAA 會怎麼回（同查詢路徑）：用節點池換、用 ECS 找到的，或原本的答案
        let by_pool = self.uses_pool(pools, provider, rtype::AAAA);
        let (mut swapped, mut dropped, mut ecs6) = (false, None, None);
        if by_pool {
            match self.alias_plan(pools, Some(e), provider, 6, &e.ips6, now) {
                AliasPlan::Swap(s) => swapped = !s.serve.is_empty() && !(s.trial && self.cfg.trial_original) && !pools.is_nearest(provider),
                AliasPlan::NoPool { drop_v6: true } => dropped = Some("沒有台灣 IPv6 節點"),
                AliasPlan::Failed { drop_v6: true } => dropped = Some("台灣 IPv6 節點驗證沒通過"),
                _ => {}
            }
        } else {
            let cname = e.cname.val().map_or("", |c| c);
            let no_cross = Cdn::no_cross_of(e, provider, now);
            if let EcsPlan::Found { ips, .. } = self.ecs_plan(st, e, name, provider, cname, rtype::AAAA, &e.ips4, no_cross, now) {
                ecs6 = Some(ips).filter(|l| !l.is_empty());
            }
        }
        let v6_tw = swapped || ecs6.as_deref().unwrap_or(&e.ips6).iter().any(|ip| tw6(st, *ip));
        if v6_tw {
            if self.cfg.v6_slow_skip
                && self.tw_flags.v6_worse(provider)
                && Cdn::own_v6(st, provider, e.ips6.iter().copied())
                && matches!(self.tw_first_v4(st, e, name, provider, now), V4::Tw { .. })
            {
                let w = st
                    .line
                    .tw
                    .get(provider)
                    .and_then(|p| p.v6_worse)
                    .unwrap_or(crate::twfirst::V6Worse::Slower);
                return (
                    tf::V6_SLOW,
                    format!(
                        "IPv6 比較慢時先走 IPv4：{}，先不回 AAAA，讓裝置走 IPv4 的台灣節點（TTL {} 秒）。",
                        w.text(),
                        crate::twfirst::TW_FIRST_TTL
                    ),
                );
            }
            return (tf::V6_TW, format!("{pre}IPv6 也是台灣節點，照常回 AAAA。"));
        }
        // 上游本來就沒有 AAAA（最近的答案沒有 IPv6、也沒有驗證過 IPv6）：回的是上游的空答案，不是這個功能捨棄的
        if ecs6.is_none() && e.ips6.is_empty() && e.v6.is_none() {
            return (tf::NO_V6, format!("{pre}這個網域本來就沒有 IPv6（上游沒有 AAAA），沒有要捨棄的。"));
        }
        if let Some(why) = dropped {
            return (
                tf::V6_DROPPED,
                format!("{pre}這家 CDN {why}，照「沒有台灣 IPv6 節點時丟棄」本來就不回這家的 IPv6。"),
            );
        }
        match self.tw_first_v4(st, e, name, provider, now) {
            V4::Tw { isp: true, .. } => (
                tf::SUPPRESS,
                format!(
                    "{pre}IPv4 是台灣業者網路裡的 {} 節點、IPv6 不是台灣節點，先不回 AAAA（HTTPS 記錄也拿掉 ipv6hint），讓裝置走 IPv4（TTL {} 秒）。",
                    providers::label(provider),
                    crate::twfirst::TW_FIRST_TTL
                ),
            ),
            V4::Tw { .. } => (
                tf::SUPPRESS,
                format!(
                    "{pre}IPv6 不是台灣節點，先不回 AAAA（HTTPS 記錄也拿掉 ipv6hint），讓裝置走 IPv4 的台灣節點（TTL {} 秒）。",
                    crate::twfirst::TW_FIRST_TTL
                ),
            ),
            V4::Busy(b) => (tf::V4_BUSY, format!("{pre}{}，IPv4 很塞，照常回 IPv6。", b.text())),
            V4::Unmeasured => (
                tf::UNMEASURED,
                format!("{pre}這家的 IPv4 台灣節點還沒量過塞不塞（開機後的第一輪健檢還沒跑完），先照常回 IPv6。"),
            ),
            V4::Trial => (tf::V4_TRIAL, format!("{pre}IPv4 的台灣節點還在驗證中，先照常回 IPv6。")),
            // 節點驗證過、也換了（或原本就很近），但 IP 不在台灣 IP 清單裡（3.7.3）：以前跟 IPv4 的說明互相矛盾
            V4::NotTw if matches!(decision, d::REWRITTEN | d::ALREADY_TW | d::ECS | d::CROSS) => (
                tf::V4_NOT_TW,
                format!("{pre}IPv4 的節點驗證過、連得快，但 IP 不在台灣 IP 清單裡，不能確定在台灣，照常回 IPv6。"),
            ),
            V4::NotTw => (
                tf::V4_NOT_TW,
                format!("{pre}IPv4 也沒有換到台灣節點，照常回 IPv6（捨棄了也沒有好處）。"),
            ),
        }
    }

    /// 這個網域現在會怎麼回，轉成代碼與白話。判斷全部在 `plan.rs`（查詢路徑用同一份），這裡只負責說明
    fn decide(&self, st: &State, e: &Domain, name: &str, provider: &str, label: &str, now: u64) -> Said {
        if e.policy() == Policy::Always {
            return (d::POLICY_ALWAYS, String::new()).into();
        }
        let mut said = match self.plan4(st, e, name, provider, now) {
            Plan4::Gate(g) => {
                let (code, detail) = match g {
                    Gate::Never => (d::POLICY_NEVER, ""),
                    Gate::Dedicated => (d::DEDICATED, ""),
                    Gate::TwNative | Gate::Go => (d::ALREADY_TW, "台灣本地的 CDN"),
                };
                return (code, detail.to_string()).into();
            }
            Plan4::Cross(c) => return (d::CROSS, format!("換到 {}", providers::label(&c.to))).into(),
            Plan4::Alias(p) => self.say_alias(st, e, provider, label, p, now),
            Plan4::Ecs(p) => self.say_ecs(e, provider, label, p, now),
            Plan4::Nothing(why) => self.say_nothing(st, e, name, provider, label, why, now),
        };
        // 照原本的答案回時，查詢路徑會拿掉已經確定連不上的（3.7.1）
        let swapped = matches!(said.code, d::REWRITTEN | d::NEAREST | d::ECS);
        if !swapped && e.ips4.iter().any(|ip| st.pools.is_down(*ip)) && e.ips4.iter().any(|ip| !st.pools.is_down(*ip)) {
            said.text = Some(format!("{}原本的答案裡連不上的節點先拿掉。", said.full(label)));
        }
        said
    }

    /// 還沒驗證、下次查詢會排：第一次問的可能要等問過第二次（同 `apply_with`）
    fn say_trial(&self, e: &Domain, text: Option<String>) -> Said {
        if e.hits < 2 && self.cfg.lite {
            return (d::LITE_WAITING, String::new()).into();
        }
        if e.hits < 2 && self.pacing_first_seen() {
            return (d::PACED_WAITING, String::new()).into();
        }
        Said {
            code: d::TRIAL,
            detail: String::new(),
            text,
        }
    }

    /// 要靠跨 CDN 才換得到台灣，但網站自己在多家之間選
    fn say_multi(e: &Domain, provider: &str) -> Said {
        let others: Vec<String> = e
            .provs()
            .into_iter()
            .filter(|x| x.0 != provider)
            .map(|x| providers::label(&x.0).to_string())
            .collect();
        let detail = if others.is_empty() {
            String::new()
        } else {
            format!("另外看過 {}", others.join("、"))
        };
        (d::MULTI_CDN, detail).into()
    }

    fn say_alias(&self, st: &State, e: &Domain, provider: &str, label: &str, plan: AliasPlan, now: u64) -> Said {
        let pools = &st.pools;
        let nearest = pools.is_nearest(provider);
        let v = e.v4.as_deref();
        match plan {
            // 最近一次答案裡沒有這家的位址（舊資料、別家的答案）：用存著的基準位址說明
            AliasPlan::NotMine => {
                if let Some(ip) = e.base_ip4() {
                    let p = self.alias_plan(pools, Some(e), provider, 4, &[ip], now);
                    let base_tw = e.base.as_deref().and_then(|b| b.pop.as_deref()).is_some_and(providers::is_tw_pop);
                    match p {
                        AliasPlan::Swap(s) if s.trial && base_tw => return (d::ALREADY_TW, String::new()).into(),
                        AliasPlan::NotMine => {}
                        p => return self.say_alias(st, e, provider, label, p, now),
                    }
                }
                self.say_trial(e, None)
            }
            AliasPlan::AlreadyTw => (d::ALREADY_TW, String::new()).into(),
            AliasPlan::OtherFaster(ms) => Said::text(
                d::NO_TW_NODE,
                format!("這個網域用 {label}，同一個答案裡還有別家 CDN、而且比較快（約 {ms:.0} ms），只回那一家的。"),
            ),
            // 最近節點型要回台灣只能靠跨 CDN：多來源時是因為多來源才沒有換
            AliasPlan::NoPool { .. } | AliasPlan::NotNearer(_) if nearest && e.no_cross(now) => Self::say_multi(e, provider),
            AliasPlan::NoPool { .. } => (d::NO_POOL, "目前沒有可用的節點".into()).into(),
            AliasPlan::NotNearer(None) => (d::NO_TW_NODE, "原本的答案已經是最近的節點".into()).into(),
            AliasPlan::NotNearer(Some(_)) => (d::NO_TW_NODE, "還沒量過原本的節點，量過才知道最近的節點有沒有比較快".into()).into(),
            AliasPlan::Failed { .. } => match v {
                Some(v) => Self::say_failed(v, label),
                None => (d::VERIFY_FAILED, String::new()).into(),
            },
            AliasPlan::Swap(s) if s.trial => {
                let early = !self.cfg.trial_original && !s.serve.is_empty();
                let text = early.then(|| format!("這個網域用 {label}，先換成台灣節點試用（TTL 10 秒），同時在背景驗證。"));
                if early {
                    return Said {
                        code: d::TRIAL,
                        detail: String::new(),
                        text,
                    };
                }
                self.say_trial(e, None)
            }
            // 驗證過的現在都不能用：查詢路徑先回原本的答案（TTL 10 秒）、重新驗證（3.5.1 M1）
            AliasPlan::Swap(s) if s.serve.is_empty() => (d::POOL_CHANGED, String::new()).into(),
            // - 最近節點型：寫判斷用的那兩個數字（同一種量法：連線延遲），新的對原本的。
            // - 台灣節點：驗證時一次 HTTPS 請求的時間（連線＋握手＋網站回應），寫清楚，免得跟連線延遲混在一起
            AliasPlan::Swap(_) => {
                let pop = v.and_then(|v| v.pop.as_deref()).filter(|p| !p.is_empty());
                if nearest {
                    let needs = crate::plan::split(pools, &e.ips4, provider).needs;
                    let pool = pools.map_ips(provider, 4, &needs);
                    let lat = match self.nearest_ms(pools, provider, 4, &needs, &pool) {
                        (Some(o), Some(p)) => Some(format!("連線延遲約 {p:.0} ms，原本的答案約 {o:.0} ms")),
                        _ => None,
                    };
                    let detail: Vec<String> = [pop.map(str::to_string), lat].into_iter().flatten().collect();
                    return (d::NEAREST, detail.join("；")).into();
                }
                let detail = match (pop, v.and_then(|v| v.ms.get())) {
                    (Some(p), Some(ms)) => format!("{p}，驗證的 HTTPS 請求 {ms:.0} ms"),
                    (Some(p), None) => p.to_string(),
                    _ => String::new(),
                };
                (d::REWRITTEN, detail).into()
            }
        }
    }

    /// 驗證沒通過的原因
    fn say_failed(v: &Verdict, label: &str) -> Said {
        if is_slower(v) && v.extra.get(crate::verifier::WEB_SLOW).is_some() {
            return Said {
                code: d::SLOWER,
                detail: String::new(),
                text: Some(format!(
                    "這個網域用 {label}，{}；過一段時間有人查再重驗。",
                    v.reason.as_deref().unwrap_or("節點連得到，但網頁比原本慢，暫時用原本的答案")
                )),
            };
        }
        if is_slower(v) {
            let n = |k: &str| {
                let x = v.extra.get(k).and_then(Value::as_f64);
                x.map_or_else(|| "?".into(), |x| format!("{x:.0}"))
            };
            return (d::SLOWER, format!("{} 對 {} 毫秒", n("score"), n("origScore"))).into();
        }
        // 驗證時原本的答案已經落在台灣機房（3.5.1，例如 Azure 原本就是 TPE）：不換
        if let Some(pop) = crate::verifier::orig_tw_pop(v) {
            return (d::ALREADY_TW, format!("驗證時原本的答案在 {pop}")).into();
        }
        // 最近節點型：原本的答案跟最近的節點在同一個 POP（3.5.1 L11）
        if let Some(pop) = crate::verifier::same_pop_of(v) {
            return (d::NO_TW_NODE, format!("原本的答案已經在 {pop}，換到同一個 POP 不會比較近")).into();
        }
        (d::VERIFY_FAILED, v.reason.clone().unwrap_or_default()).into()
    }

    fn say_ecs(&self, e: &Domain, provider: &str, label: &str, plan: EcsPlan, now: u64) -> Said {
        let reason = || e.ecs.as_deref().and_then(|x| x.reason.clone());
        match plan {
            EcsPlan::Found { gone: true, .. } => (d::NO_TW_NODE, "找到的節點目前連不上，先回原本的答案，恢復後換回去".into()).into(),
            EcsPlan::Found {
                ips, near, gain_ms, stale, ..
            } if !ips.is_empty() => {
                let detail: Vec<String> = [
                    // 換到鄰近國家的節點（3.7.0）：代碼自己說明了
                    reason().filter(|_| !near),
                    gain_ms.filter(|g| *g > 0.0).map(|g| format!("連線延遲快 {g:.0} ms")),
                    stale.then(|| "結果過期，正在重新檢查，先沿用".to_string()),
                ]
                .into_iter()
                .flatten()
                .collect();
                (if near { d::NEAREST } else { d::ECS }, detail.join("，")).into()
            }
            EcsPlan::Pending => {
                let text = format!("這個網域用 {label}，正在背景找比較近的節點，現在先回原本的答案。");
                self.say_trial(e, Some(text))
            }
            _ if e.no_cross(now) => Self::say_multi(e, provider),
            _ => (d::NO_TW_NODE, reason().unwrap_or_default()).into(),
        }
    }

    /// 自己家沒有辦法換、跨 CDN 也沒有現成的結果：說明在等什麼，或為什麼不找
    #[allow(clippy::too_many_arguments)]
    fn say_nothing(&self, st: &State, e: &Domain, name: &str, provider: &str, label: &str, why: EcsOff, now: u64) -> Said {
        if providers::get(provider).is_some_and(|p| p.alias) && !st.pools.has(provider) {
            return (d::NO_POOL, String::new()).into();
        }
        if e.no_cross(now) {
            return Self::say_multi(e, provider);
        }
        let as_is = |why: &str| Said::text(d::NO_TW_NODE, format!("這個網域用 {label}，{why}，照原本的答案。"));
        let trial = || {
            let text = format!("這個網域用 {label}，正在背景找比較近的節點，現在先回原本的答案。");
            self.say_trial(e, Some(text))
        };
        const FAST: &str = "原本的節點不慢，不另外找";
        const UNMEASURED: &str = "還沒量過原本的節點，量過而且慢才會另外找";
        if provider == OTHER || !self.cross_allowed(name) {
            return match why {
                EcsOff::Paused => as_is("找過更近的節點但沒有用，先停一段時間"),
                EcsOff::Fast => as_is(FAST),
                EcsOff::Unmeasured(_) => as_is(UNMEASURED),
                EcsOff::Comm => as_is("這是推播這類長時間連線的服務，不換節點"),
                EcsOff::NotUsed => as_is("這家 CDN 不另外找節點"),
            };
        }
        match Cdn::cross_state(Some(e), now) {
            "ok" | "ok-recheck" => (d::NO_TW_NODE, "換到別家 CDN 的節點目前不能用，先回原本的答案".into()).into(),
            "wait" => {
                let reason = e.cross4.as_deref().and_then(|x| x.reason.clone());
                (d::NO_TW_NODE, reason.unwrap_or_default()).into()
            }
            _ => match e.ips4.first().map(|ip| self.net.cached(*ip)) {
                Some(Some(c)) if c.ok && c.ms >= self.cfg.cross.min_orig_ms => trial(),
                Some(Some(_)) => as_is(FAST),
                _ => as_is(UNMEASURED),
            },
        }
    }
}
