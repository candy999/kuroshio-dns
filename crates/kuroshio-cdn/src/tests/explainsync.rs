//! 說明頁說的，跟查詢路徑實際做的要一樣（3.7.2）：先看說明頁（只讀），再拿最近一次的答案真的查一次，逐項對照

use super::selftest::setup;
use super::*;
use crate::cdn::Task;
use crate::db::{Base, Cross, Ecs, Policy, Strategy};
use crate::explain::Context;
use crate::pools::PoolNode;
use crate::util::{intern, now_ms, Num, HOUR_MS};
use crate::{Check, Rewrite};

const SITE: &str = "www.example.com";
const ABROAD: &str = "104.21.0.5";
const NODE: &str = "104.16.161.36";

fn ask(c: &Arc<Cdn>, name: &str, addrs: &[&str], to: Option<&str>) -> crate::ApplyResult {
    let pre = to.map(|t| cname(name, t, 300)).into_iter().collect();
    c.apply(&mut msg(name, 1, addrs, pre), name, 1)
}

/// 問兩次（第一次問的可能先不排工作），丟掉排好的工作
fn seen(c: &Arc<Cdn>, name: &str, addrs: &[&str], to: Option<&str>) {
    for _ in 0..2 {
        ask(c, name, addrs, to);
    }
    c.take_tasks();
}

fn verdict(c: &Cdn, family: u8, v: &str, node: Option<&str>) {
    c.with_state(|st| {
        st.db.set_verdict(SITE, family, |x| {
            x.verdict = Some(intern(v));
            x.until = Some(now_ms() + HOUR_MS);
            x.ip = node.map(ip);
            x.pop = Some("TPE".into());
        })
    });
}

fn ecs(c: &Cdn, v: &str, until: u64, ips4: &[&str]) {
    c.with_state(|st| {
        st.db.set_ecs(
            SITE,
            Ecs {
                verdict: Some(intern(v)),
                until: Some(until),
                ips4: Some(ips(ips4)),
                ..Default::default()
            },
        )
    });
}

fn cross(c: &Cdn, to: &str, node: &str) {
    c.with_state(|st| {
        st.db.set_cross(
            SITE,
            Cross {
                verdict: Some("ok".into()),
                to: Some(intern(to)),
                ips: Some(ips(&[node])),
                until: Some(now_ms() + HOUR_MS),
                recheck_at: Some(now_ms() + HOUR_MS),
                ..Default::default()
            },
        );
        st.db.set_best(SITE, Strategy::Cross);
    });
}

/// 說明頁說的代碼，跟馬上查一次的結果對得起來。回傳（代碼，整句話）
fn same(c: &Arc<Cdn>) -> (String, String) {
    let (addrs, to, hits) = c.with_state(|st| {
        let e = st.db.get(SITE).unwrap();
        let a: Vec<String> = e.ips4.iter().map(|i| i.to_string()).collect();
        (a, e.cname.val().filter(|t| t.as_str() != SITE).cloned(), e.hits)
    });
    let stats = format!("{:?}", c.state().stats);
    let v = c.explain(SITE, Context::default());
    assert_eq!(c.state().db.get(SITE).unwrap().hits, hits, "只讀");
    assert_eq!(format!("{:?}", c.state().stats), stats, "不改統計");
    assert!(c.take_tasks().is_empty(), "不排工作");
    let (code, text) = (v["decision"].as_str().unwrap().to_string(), v["text"].as_str().unwrap().to_string());
    let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    let r = ask(c, SITE, &addrs, to.as_deref());
    let tasks = c.take_tasks();
    let probing = tasks
        .iter()
        .any(|t| matches!(t, Task::Verify { .. } | Task::Ecs { .. } | Task::Cross { .. }));
    let why = format!("{code}：{text}\n{r:?}\n{tasks:?}");
    let ok = match code.as_str() {
        "rewritten" => r.rewritten == Some(Rewrite::Alias) && r.check == Check::Verified,
        "nearest" => matches!(r.rewritten, Some(Rewrite::Alias)) || (r.rewritten == Some(Rewrite::Ecs) && r.near),
        "policy-always" => r.rewritten.is_none() || r.check == Check::Forced,
        "cross" => r.rewritten == Some(Rewrite::Cross),
        "ecs" => r.rewritten == Some(Rewrite::Ecs) && !r.near,
        "trial" => matches!(r.check, Check::Pending | Check::Trial) || (probing && r.rewritten.is_none()),
        "verify-failed" | "slower" => r.rewritten.is_none() && r.check == Check::Failed,
        "pool-changed" => r.rewritten.is_none() && r.check == Check::NoNode && r.ttl_cap == Some(10) && probing,
        "lite-waiting" | "paced-waiting" | "no-pool" | "multi-cdn" => r.rewritten.is_none(),
        "no-tw-node" => r.rewritten.is_none() && !matches!(r.check, Check::Pending | Check::Trial),
        "already-tw" => r.rewritten.is_none() && r.check == Check::None && !probing,
        "policy-never" => r.manual_off && !probing,
        "app-layer" | "dedicated-ip" => r.rewritten.is_none() && !probing && r.ttl_cap.is_none(),
        _ => panic!("沒有列出的代碼：{why}"),
    };
    assert!(ok, "說明跟實際不一樣：{why}");
    // 「TTL 10 秒」只有真的縮短才說
    assert!(!text.contains("TTL 10 秒") || r.ttl_cap == Some(10), "{why}");
    (code, text)
}

fn code(c: &Arc<Cdn>) -> String {
    same(c).0
}

#[test]
fn pool_type() {
    let (c, _) = setup(json!({}));
    seen(&c, SITE, &[ABROAD], None);
    assert_eq!(code(&c), "trial");
    verdict(&c, 4, "ok", Some(NODE));
    assert_eq!(code(&c), "rewritten");
    // 節點暫停：先回原本的、重新驗證
    c.with_state(|st| st.pools.mark_bad("cloudflare", ip(NODE), "x"));
    assert_eq!(code(&c), "pool-changed");
    verdict(&c, 4, "fail", None);
    assert_eq!(code(&c), "verify-failed");
    for (p, want) in [
        (Policy::Always, "policy-always"),
        (Policy::Never, "policy-never"),
        (Policy::Auto, "verify-failed"),
    ] {
        c.with_state(|st| {
            st.db.set_policy(SITE, p);
        });
        assert_eq!(code(&c), want);
    }
    seen(&c, SITE, &["104.16.161.5"], None);
    assert_eq!(code(&c), "already-tw");
}

/// 舊的驗證結果查詢路徑不採用（要重新驗證）：說明頁也說驗證中，不說已經換好
#[test]
fn stale_verdict_is_trial() {
    let (c, _) = setup(json!({}));
    seen(&c, SITE, &[ABROAD], None);
    verdict(&c, 4, "fail", Some(NODE));
    // 當時驗證用的那個節點，後來知道是特定產品專用
    c.with_state(|st| {
        for i in 0..40 {
            st.pools.zone_note_site("cloudflare", ip(NODE), false, &format!("s{i}.example.net"));
        }
        assert!(st.pools.is_restricted("cloudflare", ip(NODE)));
    });
    assert_eq!(code(&c), "trial");
}

#[test]
fn early_trial_says_it_already_swapped() {
    let (c, _) = setup(json!({ "trialMode": "taiwan" }));
    seen(&c, SITE, &[ABROAD], None);
    let (k, text) = same(&c);
    assert_eq!(k, "trial");
    assert!(text.contains("先換成台灣節點試用"), "{text}");
}

#[test]
fn faster_other_cdn_in_the_same_answer() {
    let (c, net) = setup(json!({}));
    net.set_cached("203.0.113.9", 1.0);
    net.set_cached(ABROAD, 90.0);
    c.with_state(|st| {
        for n in &mut st.pools.p.get_mut("cloudflare").unwrap().pool4 {
            n.ms = Num::V(60.0);
        }
    });
    seen(&c, SITE, &[ABROAD, "203.0.113.9"], None);
    let (k, text) = same(&c);
    assert_eq!(k, "no-tw-node");
    assert!(text.contains("別家 CDN"), "{text}");
}

#[test]
fn first_time_seen_waits() {
    let (c, net) = setup(json!({ "lite": true }));
    ask(&c, SITE, &[ABROAD], None);
    c.take_tasks();
    // 對照會再問一次，那次就會排了：這裡只看說明
    let d = |c: &Cdn| c.explain(SITE, Context::default())["decision"].as_str().unwrap().to_string();
    assert_eq!(d(&c), "lite-waiting");
    assert_eq!(code(&c), "lite-waiting");
    // ECS 型第一次問也一樣
    let (c, _) = setup(json!({ "lite": true }));
    net.set_cached("203.0.113.9", 90.0);
    ask(&c, SITE, &["203.0.113.9"], Some("www.example.com.edgekey.net"));
    c.take_tasks();
    assert_eq!(d(&c), "lite-waiting");
}

#[test]
fn cross_node_must_be_usable() {
    let (c, _) = setup(json!({}));
    seen(&c, SITE, &["203.0.113.9"], Some("www.example.com.edgekey.net"));
    cross(&c, "cloudflare", NODE);
    assert_eq!(code(&c), "cross");
    // 換過去的節點暫停了：查詢路徑回自己家的流程，不再說已經換過去
    c.with_state(|st| st.pools.mark_bad("cloudflare", ip(NODE), "x"));
    assert_eq!(code(&c), "trial", "Akamai：找自己的節點");
    c.with_state(|st| st.pools.unpause("cloudflare", ip(NODE), now_ms(), true));
    ecs(&c, "none", now_ms() + HOUR_MS, &[]);
    assert_eq!(code(&c), "cross");
    // 跨 CDN 關掉：不管以前的結果
    let (c, _) = setup(json!({ "cross": { "enabled": false } }));
    seen(&c, SITE, &["203.0.113.9"], Some("www.example.com.edgekey.net"));
    cross(&c, "cloudflare", NODE);
    ecs(&c, "none", now_ms() + HOUR_MS, &[]);
    assert_eq!(code(&c), "no-tw-node");
}

#[test]
fn ecs_type() {
    let (c, _) = setup(json!({}));
    seen(&c, SITE, &["203.0.113.9"], Some("www.example.com.edgekey.net"));
    assert_eq!(code(&c), "trial");
    ecs(&c, "ok", now_ms() + HOUR_MS, &["192.0.2.7"]);
    assert_eq!(code(&c), "ecs");
    // 過期、還在沿用
    ecs(&c, "ok", now_ms() - 60_000, &["192.0.2.7"]);
    let (k, text) = same(&c);
    assert_eq!(k, "ecs");
    assert!(text.contains("先沿用"), "{text}");
    // 找到的連不上；原本的答案裡連不上的也拿掉
    seen(&c, SITE, &["203.0.113.9", "192.0.2.7"], Some("www.example.com.edgekey.net"));
    c.with_state(|st| st.pools.down.insert(ip("192.0.2.7")));
    let (k, text) = same(&c);
    assert_eq!(k, "no-tw-node");
    assert!(text.contains("連不上的節點先拿掉"), "{text}");
}

/// 只認得 CNAME 的：沒有在找的時候，不說「驗證中」
#[test]
fn cname_only_says_why_it_does_nothing() {
    for learn in [false, true] {
        let (c, net) = setup(json!({ "ecs": { "learn": learn } }));
        seen(&c, SITE, &["203.0.113.9"], Some("example.b-cdn.net"));
        assert_eq!(c.state().db.get(SITE).unwrap().provider(), Some("bunny"));
        let (k, text) = same(&c);
        assert_eq!(k, "no-tw-node", "{text}");
        assert!(text.contains("還沒量過"), "{text}");
        net.set_cached("203.0.113.9", 5.0);
        let (k, text) = same(&c);
        assert_eq!(k, "no-tw-node");
        assert!(text.contains("不慢"), "{text}");
        net.set_cached("203.0.113.9", 200.0);
        assert_eq!(code(&c), "trial");
    }
}

/// 沒收錄的 CDN：不試跨 CDN，也不說成「多來源」
#[test]
fn unlisted_cdn() {
    let (c, net) = setup(json!({ "ecs": { "learn": true } }));
    net.set_cached("203.0.113.9", 200.0);
    seen(&c, SITE, &["203.0.113.9"], Some("edge.example.net"));
    assert_eq!(c.state().db.get(SITE).unwrap().provider(), Some("other"));
    assert_eq!(code(&c), "trial");
    ecs(&c, "none", now_ms() + HOUR_MS, &[]);
    assert_eq!(code(&c), "no-tw-node");
}

/// 這台沒有這家的節點池：說沒有節點池，查詢路徑也沒有換
#[test]
fn provider_without_pool() {
    let (c, _) = setup(json!({}));
    seen(&c, SITE, &[ABROAD], None);
    c.with_state(|st| {
        let d = st.pools.p.get_mut("cloudflare").unwrap();
        d.pool4.clear();
        st.db.set_base(SITE, Base::default());
    });
    assert_eq!(code(&c), "no-pool");
}

/// 結果過期、還在沿用時，AAAA 的「先不回 IPv6」看 A 實際在回的節點
#[test]
fn stale_ecs_result_drives_aaaa_decision() {
    let (c, _) = setup(json!({ "twFirst": true, "v6Policy": "keep" }));
    c.set_tw_ip(["192.0.2.0/25"]);
    let to = "www.example.com.edgekey.net";
    seen(&c, SITE, &["203.0.113.9"], Some(to));
    for until in [now_ms() + HOUR_MS, now_ms() - 60_000] {
        ecs(&c, "ok", until, &["192.0.2.7"]);
        let mut m = msg(SITE, 28, &["2001:db8::9"], vec![cname(SITE, to, 300)]);
        let r = c.apply(&mut m, SITE, 28);
        assert!(answer_ips(&m, 28).is_empty(), "{:?}", r.tags);
        assert_eq!(c.explain(SITE, Context::default())["twFirst"]["decision"], "suppress");
        c.take_tasks();
    }
}

/// IPv6 驗證沒過、設定成丟棄：說明頁也說不回這家的 IPv6
#[test]
fn failed_v6_is_reported_as_dropped() {
    let (c, _) = setup(json!({ "twFirst": true, "v6Policy": "drop" }));
    c.with_state(|st| st.pools.p.get_mut("cloudflare").unwrap().pool6 = vec![PoolNode::new(ip("2606:4700:10::1"))]);
    seen(&c, SITE, &[ABROAD], None);
    verdict(&c, 6, "fail", None);
    let mut m = msg(SITE, 28, &["2606:4700:99::1"], vec![]);
    let r = c.apply(&mut m, SITE, 28);
    assert!(
        answer_ips(&m, 28).is_empty() && r.tags.iter().any(|t| t.contains("V6丟棄")),
        "{:?}",
        r.tags
    );
    let v = c.explain(SITE, Context::default());
    assert_eq!(v["twFirst"]["decision"], "v6-dropped", "{v}");
}
