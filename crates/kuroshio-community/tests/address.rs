//! 3.6.7：好友換了對外的埠、身分文件卻還寫 443（對方忘了設「對外埠號」）時，
//! 用「網域:埠」加好友或「更改位址」都會記住這個埠；不是好友的紀錄可以整筆刪掉

mod common;

use common::*;
use kuroshio_community::envelope::{to_cbor, PokeBody};
use kuroshio_community::peers::Rel;
use kuroshio_community::transport::{call, Timeouts};
use kuroshio_community::util::{now_ms, random_bytes};
use kuroshio_community::Scheme;
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;

fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_port_is_remembered_and_records_can_be_forgotten() {
    let r = resolver(&[]);
    let a = node("pa.test", &r, Spec::default()).await;
    let b = node(
        "pb.test",
        &r,
        Spec {
            rules: vec![json!({ "action": "accept", "domain_suffix": ["test"] })],
            ..Default::default()
        },
    )
    .await;
    // B 的身分文件只寫 https://pb.test（443，本機沒有在聽），實際上在別的埠
    let mut cfg = b.c.config();
    cfg.endpoints = vec!["https://pb.test".into()];
    b.c.set_config(cfg);

    // 用「網域:埠」加好友：身分文件沒列出這個埠 → 記下來，請求與同步都先走它
    let res = a.c.send_request(&b.input(), true).await;
    assert_eq!(res["status"], "accepted", "{res}");
    let here = format!("https://pb.test:{}", b.https);
    assert_eq!(a.peer("pb.test").manual_endpoints, vec![here.clone()]);
    let res = sync(&a, "pb.test").await;
    assert_eq!(res["ok"], true, "{res}");

    let addr = |v: &str| q(&[("domain", "pb.test"), ("address", v)]);
    // 連不上的位址：不儲存，原本的照用
    let res = a.c.admin("/api/community/address", &addr("1")).await.unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert!(res["reason"].as_str().unwrap().contains("沒有儲存"), "{res}");
    assert_eq!(a.peer("pb.test").manual_endpoints, vec![here.clone()]);
    // 別的網域、看不懂的格式、超過範圍的埠、太多個：不儲存
    for bad in ["https://evil.test:8443", "abc", "70000", "1 2 3 4"] {
        let res = a.c.admin("/api/community/address", &addr(bad)).await.unwrap();
        assert_eq!(res["ok"], false, "{bad}：{res}");
    }
    assert_eq!(a.peer("pb.test").manual_endpoints, vec![here.clone()]);

    // 改回身分文件的位址（443）→ 連不上；再改回正確的埠（確認連得到才存）→ 立刻同步成功
    let res = a.c.admin("/api/community/address", &addr("")).await.unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert!(a.peer("pb.test").manual_endpoints.is_empty());
    let port = b.https.to_string();
    let res = a.c.admin("/api/community/address", &addr(&port)).await.unwrap();
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(a.peer("pb.test").manual_endpoints, vec![here.clone()]);

    // 好友不能直接刪紀錄；刪除好友之後才能整筆刪掉
    let res = a.c.admin("/api/community/forget", &q(&[("domain", "pb.test")])).await.unwrap();
    assert_eq!(res["ok"], false, "{res}");
    let res = a.c.remove_friend("pb.test", false).await;
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(a.peer("pb.test").rel, Rel::None);
    let res = a.c.admin("/api/community/forget", &q(&[("domain", "pb.test")])).await.unwrap();
    assert_eq!(res["ok"], true, "{res}");
    assert!(a.c.peer("pb.test").is_none(), "紀錄整筆刪掉");
}

/// 好友改了自己的端點（例如改對外埠號、關掉 DoT）→ 下一次 tick 主動通知；
/// 收到的一方從新位址重新讀身分文件、確認是已知的金鑰才換
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn friends_are_told_when_my_endpoints_change() {
    let r = resolver(&[]);
    let a = node("na.test", &r, Spec::default()).await;
    let b = node(
        "nb.test",
        &r,
        Spec {
            rules: vec![json!({ "action": "accept", "domain_suffix": ["test"] })],
            ..Default::default()
        },
    )
    .await;
    let res = a.c.send_request(&b.input(), true).await;
    assert_eq!(res["status"], "accepted", "{res}");
    wait_for("成為好友", || b.peer("na.test").rel == Rel::Friend).await;

    // 第一次 tick：還沒告訴過 A → 通知一次
    b.c.check().await;
    b.c.tick().await;
    let first = b.c.config().endpoints.len();
    wait_for("B 記下已通知 A", || !b.peer("na.test").told_endpoints.is_empty()).await;
    assert_eq!(b.peer("na.test").told_endpoints.len(), first);

    // B 只留 HTTPS → 通知 A，A 從新位址讀到 B 的身分文件（同一把金鑰）後換掉
    let mut cfg = b.c.config();
    cfg.endpoints = vec![format!("https://nb.test:{}", b.https)];
    b.c.set_config(cfg);
    b.c.tick().await;
    wait_for("A 換成 B 的新端點", || {
        a.peer("nb.test").endpoints == vec![format!("https://nb.test:{}", b.https)]
    })
    .await;
    wait_for("B 記下新的已通知端點", || {
        b.peer("na.test").told_endpoints == vec![format!("https://nb.test:{}", b.https)]
    })
    .await;
    assert!(a.c.events_json().to_string().contains("對方更改通訊位址"));
}

/// 防冒名替換：通知裡的新端點是別的網域 → 不理；新位址上的身分文件不是已知金鑰簽的 → 不換
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_notice_cannot_redirect_to_someone_else() {
    let r = resolver(&[]);
    let a = node("xa.test", &r, Spec::default()).await;
    let b = node(
        "xb.test",
        &r,
        Spec {
            rules: vec![json!({ "action": "accept", "domain_suffix": ["test"] })],
            ..Default::default()
        },
    )
    .await;
    let res = a.c.send_request(&b.input(), true).await;
    assert_eq!(res["status"], "accepted", "{res}");
    wait_for("成為好友", || b.peer("xa.test").rel == Rel::Friend).await;
    let before = a.peer("xb.test").endpoints;
    // 冒充者：同一個網域名稱、不同的金鑰，在別的埠上
    let fake = node("xb.test", &r, Spec::default()).await;
    let evil = node("evil.test", &r, Spec::default()).await;
    let pair = b.peer("xa.test").pair_id;
    let notify = |eps: Vec<String>| {
        let body = to_cbor(&PokeBody {
            t: "poke".into(),
            from: "xb.test".into(),
            to: "xa.test".into(),
            ts: now_ms(),
            nonce: random_bytes::<12>().to_vec(),
            pair_id: pair.clone(),
            what: "address".into(),
            seq: None,
            endpoints: eps,
        });
        b.c.seal_envelope("poke", body, None)
    };
    let t = Timeouts {
        connect: Duration::from_secs(3),
        total: Duration::from_secs(10),
        max_wire: 1 << 20,
    };
    for eps in [
        vec![format!("https://evil.test:{}", evil.https)],
        vec![format!("https://xb.test:{}", fake.https)],
    ] {
        let rep = call(&*r, &a.endpoint(Scheme::Https), "poke", Some(&notify(eps)), t).await.unwrap();
        assert_eq!(rep.status, 204);
    }
    wait_for("A 記下不採用", || a.c.events_json().to_string().contains("不採用新位址")).await;
    assert_eq!(a.peer("xb.test").endpoints, before, "端點沒被換掉");
}

/// 我這邊因為長期連不上把好友自動刪掉、對方還當我是好友：對方換位址的通知照收，用新位址重新請求就恢復；
/// 雙方都自動刪掉時，對方用同一把金鑰送請求 → 自動同意（沒有自動規則也一樣），不用人工介入
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_friends_come_back_by_themselves() {
    let r = resolver(&[]);
    let a = node("la.test", &r, Spec::default()).await;
    let b = node(
        "lb.test",
        &r,
        Spec {
            rules: vec![json!({ "action": "accept", "domain_suffix": ["test"] })],
            ..Default::default()
        },
    )
    .await;
    let res = a.c.send_request(&b.input(), true).await;
    assert_eq!(res["status"], "accepted", "{res}");
    wait_for("成為好友", || b.peer("la.test").rel == Rel::Friend).await;
    let later = now_ms() + 400 * 86_400_000;

    // A 很久沒連上 B → 自動刪除（不留墓碑）；B 還當 A 是好友
    a.c.maintain(later);
    assert_eq!(a.peer("lb.test").rel, Rel::None);
    assert!(a.peer("lb.test").is_lost());
    // B 改了端點 → 通知 A → A 從新位址確認是同一把金鑰 → 重新請求 → B 直接同意
    let mut cfg = b.c.config();
    cfg.endpoints = vec![format!("https://lb.test:{}", b.https)];
    b.c.set_config(cfg);
    b.c.check().await;
    b.c.tick().await;
    wait_for("A 恢復成好友", || a.peer("lb.test").rel == Rel::Friend).await;

    // 雙方都自動刪除 → B 送請求 → A 沒有自動規則也直接同意（同一把金鑰的老朋友）
    // 剛恢復時排的背景同步可能還在跑，會把其中一邊又接回來：都停了再繼續
    wait_for("雙方都自動刪除", || {
        a.c.maintain(later * 2);
        b.c.maintain(later * 2);
        a.peer("lb.test").is_lost() && b.peer("la.test").is_lost()
    })
    .await;
    let res = b.c.send_request(&a.input(), false).await;
    assert_eq!(res["status"], "accepted", "{res}");
    wait_for("A 也恢復成好友", || a.peer("lb.test").rel == Rel::Friend).await;
}
