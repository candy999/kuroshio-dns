//! 背景工作的排隊上限（3.4.1）：慢 CPU 上一波查詢不能堆出上千個在等名額的驗證工作

use super::*;
use crate::cdn::Task;

/// 真的排背景工作（`cdn_with` 只記錄、不執行）
fn real(cfg: Value, tag: &str) -> Arc<Cdn> {
    let c = Cdn::load(&json!({ "cdn": cfg }), paths_no_seed(tag), MockNet::new());
    // 一次排上百個、要測排隊上限：名額不分散放（3.6.8）
    c.no_spread();
    c
}

fn verify(i: usize) -> Task {
    Task::Verify {
        name: format!("q{i}.example.com"),
        provider: "cloudflare".into(),
        family: 4,
        orig: None,
    }
}

#[test]
fn verify_queue_is_capped_and_slots_return_when_cancelled() {
    let c = real(
        json!({ "verifyConcurrency": 1, "providers": { "cloudflare": { "enabled": true } } }),
        "queue",
    );
    let cap = 32; // queue_cap(1) = max(1 × 16, 32)
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 名額全部先拿走：排進去的工作都停在等名額
        let _held = c.verify_sem.clone().acquire_many_owned(1).await.unwrap();
        for i in 0..100 {
            c.schedule(verify(i));
        }
        assert_eq!(c.inflight().0, cap, "最多排 {cap} 個");
        assert_eq!(c.deferred(), 100 - cap as u64, "排不進的記成延後");
        // 已經在排的同一個網域：不算延後（本來就會去重）
        c.schedule(verify(0));
        assert_eq!(c.deferred(), 100 - cap as u64);
        let st = c.status_lite();
        assert_eq!(st["background"]["verify"], cap);
        assert_eq!(st["background"]["deferred"], 100 - cap as u64);
    });
    // 重新載入時舊的 runtime 結束：等名額的工作被取消，佔的位置要還回去（不然之後永遠排不進）
    drop(rt);
    assert_eq!(c.inflight().0, 0);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let _held = c.verify_sem.clone().acquire_many_owned(1).await.unwrap();
        c.schedule(verify(500));
        assert_eq!(c.inflight().0, 1, "新的 runtime 可以再排");
    });
}

/// 3.6.8（CR6608 第九、十輪）：驗證速率被壓低時 ECS 一次只做 1 個，恢復後回到原本的上限
#[tokio::test(start_paused = true)]
async fn ecs_runs_one_at_a_time_while_slowed() {
    let c = real(
        json!({ "lite": true, "ecs": { "concurrency": 4 }, "providers": { "cloudflare": { "enabled": true } } }),
        "queue-ecs",
    );
    let wait = std::time::Duration::from_millis(50);
    // 現在還能再拿到幾個（最多試 10 個）；拿到的都留著
    async fn grab(c: &Arc<Cdn>, wait: std::time::Duration) -> Vec<impl Sized> {
        let mut v = Vec::new();
        for _ in 0..10 {
            match tokio::time::timeout(wait, c.ecs_permit()).await {
                Ok(p) => v.push(p),
                Err(_) => break,
            }
        }
        v
    }
    assert_eq!(c.pace_json()["ecsMax"], 4, "小機器平常不減（`paced` 是 true 也一樣）");
    assert_eq!(c.pace_json()["paced"], true);
    let held = grab(&c, wait).await;
    assert_eq!(held.len(), 4);
    // 第 5 個在排隊時機器忙起來：前面的做完之後，它跟後面的一次只過一個
    let c2 = c.clone();
    let queued = tokio::spawn(async move { c2.ecs_permit().await });
    tokio::time::sleep(wait).await;
    c.set_load(Some(90));
    assert_eq!(c.pace_json()["ecsMax"], 1);
    drop(held);
    let first = queued.await.unwrap();
    assert_eq!(grab(&c, wait).await.len(), 0, "已經有 1 個在做");
    drop(first);
    let one = grab(&c, wait).await;
    assert_eq!(one.len(), 1, "減量，不是關掉");
    drop(one);
    // 速率回到上限：回到 4 個
    c.unslow();
    assert_eq!(c.pace_json()["ecsMax"], 4);
    assert_eq!(grab(&c, wait).await.len(), 4);
}

#[test]
fn latency_probes_are_capped() {
    let c = real(json!({ "providers": { "cloudflare": { "enabled": true } } }), "queue-lat");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        // current_thread：spawn 出去的量測在這個 block_on 讓出之前都還沒跑完
        for i in 0..200u32 {
            c.schedule(Task::Latency(IpAddr::from(std::net::Ipv4Addr::from(0xC633_6400 + i))));
        }
        assert_eq!(c.deferred(), 200 - 64, "同時最多 64 個量測");
        // 讓量測跑完：名額還回去，之後又可以排
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        c.schedule(Task::Latency(IpAddr::from([198, 51, 100, 250])));
        assert_eq!(c.deferred(), 200 - 64);
    });
}

/// 3.4.2：主要 POP 的遲滯。新的第一名只好一點點（15% + 5 分以內）不換；好很多才換；原本的 POP 壞掉就換
#[test]
fn main_pop_hysteresis() {
    use crate::health::keep_pop;
    use crate::pools::PoolNode;
    use crate::util::Num;
    use std::collections::HashMap;
    let node = |ip: &str, pop: &str, score: f64| {
        let mut n = PoolNode::new(ip.parse().unwrap());
        n.pop = Some(crate::util::intern(pop));
        n.score = Num::V(score);
        n
    };
    let none = HashMap::new();
    // 重新排序後 ICN 30 分排第一，原本的 HKG 33 分：差不到 15% + 5 → 放回 HKG
    let mut p = vec![node("198.51.100.1", "ICN", 30.0), node("198.51.100.2", "HKG", 33.0)];
    keep_pop(&mut p, &none, Some("HKG"));
    assert_eq!(p[0].pop_str(), "HKG");
    // HKG 50 分：差很多 → 換成 ICN
    let mut p = vec![node("198.51.100.1", "ICN", 30.0), node("198.51.100.2", "HKG", 50.0)];
    keep_pop(&mut p, &none, Some("HKG"));
    assert_eq!(p[0].pop_str(), "ICN");
    // HKG 被標成不能用：照新的排序
    let mut p = vec![node("198.51.100.1", "ICN", 30.0), node("198.51.100.2", "HKG", 31.0)];
    let mut bad = HashMap::new();
    bad.insert(
        "198.51.100.2".parse().unwrap(),
        crate::pools::Bad {
            at: 0,
            reason: "品質檢查連不上".into(),
            quality: true,
        },
    );
    keep_pop(&mut p, &bad, Some("HKG"));
    assert_eq!(p[0].pop_str(), "ICN");
}
