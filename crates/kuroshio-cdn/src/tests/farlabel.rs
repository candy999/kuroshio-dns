//! 附帶資料只當參考（3.8.0）：清單標成台灣的要自己確認、別條線路量到的數字不用

use super::selftest::setup;
use super::*;
use crate::cdn::Task;
use crate::Cls;

const TW: &str = "104.16.161.99";

/// 查一次，回傳（標記，排進去的查證）
fn ask(c: &Arc<Cdn>, name: &str, a: &str) -> (Vec<String>, Vec<IpAddr>) {
    c.take_tasks();
    let mut m = msg(name, 1, &[a], vec![]);
    let r = c.apply(&mut m, name, 1);
    let t = c.take_tasks().into_iter().filter_map(|t| match t {
        Task::FarLabel { ip, .. } => Some(ip),
        _ => None,
    });
    (r.tags, t.collect())
}

fn cls(c: &Arc<Cdn>, a: &str) -> Option<Cls> {
    let p = c.state().pools.classify(ip(a)).map(|c| c.cls);
    // 查詢用的快照要跟節點池一致
    assert_eq!(c.with_classifier(|k| k.classify(ip(a)).map(|c| c.cls)), p);
    p
}

fn pop(net: &MockNet, colo: &'static str) {
    net.on_http(move |_, _| resp(200, &[("cf-ray", &format!("x-{colo}")), ("server", "cloudflare")], "ok"));
}

#[tokio::test]
async fn wrong_taiwan_label_is_replaced_by_own_measurement() {
    let (c, net) = setup(json!({}));
    net.on_ping(|_| lat(38.0));
    pop(&net, "KIX");
    let (tags, t) = ask(&c, "a.test", TW);
    assert!(tags.iter().any(|t| t.contains("已是台灣")), "{tags:?}");
    assert_eq!(t, ips(&[TW]), "標成台灣的要自己確認");
    // 同一個網段不重複排，別的網站也一樣
    assert!(ask(&c, "b.test", "104.16.161.7").1.is_empty());

    c.far_label_check("cloudflare", ip(TW)).await;
    assert_eq!(cls(&c, "104.16.161.7"), Some(Cls::Global), "整個 /24");
    c.take_tasks();
    let mut m = msg("a.test", 1, &[TW], vec![]);
    let r = c.apply(&mut m, "a.test", 1);
    assert!(!r.tags.iter().any(|t| t.contains("已是台灣")), "{:?}", r.tags);
    assert_eq!(answer_ips(&m, 1), [TW], "驗證過才換");
    assert!(
        c.take_tasks().iter().any(|t| matches!(t, Task::Verify { .. })),
        "照一般流程找近的節點"
    );

    // 路線回到台灣：改回來
    pop(&net, "TPE");
    c.far_label_check("cloudflare", ip(TW)).await;
    assert_eq!(cls(&c, TW), Some(Cls::Tw));
}

#[tokio::test]
async fn slow_line_alone_does_not_change_the_label() {
    let (c, net) = setup(json!({}));
    // 慢，但機房在台灣（例如線路很忙）
    net.on_ping(|_| lat(80.0));
    pop(&net, "TPE");
    ask(&c, "a.test", TW);
    c.far_label_check("cloudflare", ip(TW)).await;
    assert_eq!(cls(&c, TW), Some(Cls::Tw));
    // 問不到機房：不算
    net.on_http(|_, _| fail("ECONNREFUSED"));
    c.far_label_check("cloudflare", ip(TW)).await;
    assert_eq!(cls(&c, TW), Some(Cls::Tw));
}

#[tokio::test]
async fn near_node_costs_one_connection() {
    let (c, net) = setup(json!({}));
    net.on_ping(|_| lat(4.0));
    ask(&c, "a.test", TW);
    c.far_label_check("cloudflare", ip(TW)).await;
    assert!(net.calls("http ").is_empty(), "夠近就不必再問機房");
    assert!(ask(&c, "a.test", TW).1.is_empty(), "一天內不再查");
}

/// 標成沒有回應、其實連得上又在國外的：以前當成不用換
#[tokio::test]
async fn dead_label_is_checked_too() {
    let (c, net) = setup(json!({}));
    c.with_state(|st| {
        let d = st.pools.p.get_mut("cloudflare").unwrap();
        d.dead = crate::pools::cidr(&["104.16.200.0/24"]);
    });
    net.on_ping(|_| lat(50.0));
    pop(&net, "SIN");
    assert_eq!(ask(&c, "a.test", "104.16.200.1").1.len(), 1);
    c.far_label_check("cloudflare", ip("104.16.200.1")).await;
    assert_eq!(cls(&c, "104.16.200.1"), Some(Cls::Global));
}

#[tokio::test]
async fn new_line_forgets_what_the_old_one_measured() {
    let (c, net) = setup(json!({}));
    net.on_ping(|_| lat(38.0));
    pop(&net, "HKG");
    ask(&c, "a.test", TW);
    c.far_label_check("cloudflare", ip(TW)).await;
    assert_eq!(cls(&c, TW), Some(Cls::Global));
    c.on_wan_changed();
    assert_eq!(cls(&c, TW), Some(Cls::Tw));
    assert_eq!(ask(&c, "a.test", TW).1.len(), 1, "在新線路上重新確認");
}

/// 附帶的節點池：別條線路量到的延遲、速度、分數不帶進來，健檢量過才有
#[tokio::test]
async fn seeded_pool_has_no_borrowed_numbers() {
    let d = tmpdir("seed-unmeasured");
    let net = MockNet::new();
    let c = Cdn::load(
        &json!({ "cdn": { "enabled": true, "providers": { "cloudflare": { "enabled": true }, "fastly": { "enabled": true } } } }),
        Paths::new(d.join("state"), repo().join("data")),
        net.clone(),
    );
    c.record_tasks();
    {
        let st = c.state();
        for n in ["cloudflare", "fastly"] {
            let p = &st.pools.p[n];
            assert!(!p.pool4.is_empty() && p.pool4.iter().all(|x| x.pop.is_some()), "{n}");
            for x in p.pool4.iter().chain(&p.pool6) {
                assert!(!x.ms.truthy() && !x.score.truthy() && !x.speed.truthy(), "{n} {x:?}");
                assert!(x.checked_at.is_none() && x.sample.is_none() && x.slow.is_none(), "{n} {x:?}");
            }
            assert_eq!(st.pools.best_ms(n, 4), None);
        }
    }
    net.on_ping(|_| lat(6.0));
    pop(&net, "TPE");
    c.health_check().await;
    assert_eq!(c.state().pools.best_ms("cloudflare", 4), Some(6.0));
}
