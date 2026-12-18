//! 3.6.7：同步回應帶回應方的黑潮版本（`ver`），好友卡片看得出對方有沒有升級。
//! 只在同步回應（已經是好友才拿得到），身分文件不放；舊版不送、不認得的欄位略過

mod common;

use common::*;
use kuroshio_community::envelope::SyncResponse;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn friends_learn_each_others_version() {
    let r = resolver(&[]);
    let a = node("va.test", &r, Spec::default()).await;
    let b = node(
        "vb.test",
        &r,
        Spec {
            rules: vec![json!({ "action": "accept", "domain_suffix": ["test"] })],
            ..Default::default()
        },
    )
    .await;
    let res = a.c.send_request(&b.input(), true).await;
    assert_eq!(res["status"], "accepted", "{res}");
    wait_for("第一次同步", || a.peer("vb.test").info.ver.is_some()).await;
    assert_eq!(a.peer("vb.test").info.ver.as_deref(), Some(kuroshio_community::node::VERSION));
}

/// 舊版（3.6.6 以前）的同步回應沒有 `ver`：照樣解得開，版本是 `None`
#[test]
fn old_sync_response_without_version_still_decodes() {
    let old = SyncResponse {
        t: "sync".into(),
        status: "unchanged".into(),
        ..Default::default()
    };
    let b = kuroshio_community::envelope::to_cbor(&old);
    let back: SyncResponse = kuroshio_community::envelope::from_cbor(&b).unwrap();
    assert_eq!(back.ver, None);
}
