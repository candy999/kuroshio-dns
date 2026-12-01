//! 記憶體控制做到最深（含保護清單）時，區網的明文 DNS 照樣轉送、回答（規格 09 底線）。
//!
//! 獨立一個測試檔（獨立的行程）：這個測試把記憶體控制壓到「不足」，會改到整個行程共用的「可以長大」旗標
//! （`memgov::growth_allowed`）。以前放在 `filtering.rs`，同一個行程裡並行、要存過濾清單副本的測試
//! 剛好同時跑時看到「不能長大」、不存副本而失敗（3.5.2 發布 CI 的 Windows job）

use kuroshio_proto::message::{Message, RData};
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

async fn list_server(body: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn upstream() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let (len, peer) = s.recv_from(&mut buf).await.unwrap();
            let q = Message::parse(&buf[..len]).unwrap();
            let mut r = Message::response_to(&q, 0);
            r.opt = None;
            r.answers.push(kuroshio_proto::message::Record::a(
                &q.questions[0].name,
                60,
                Ipv4Addr::new(1, 2, 3, 4),
            ));
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    addr
}

async fn udp_query(addr: SocketAddr, id: u16, name: &str) -> Option<Message> {
    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.send_to(&kuroshio_proto::build_query(id, name, 1), addr).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), c.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Message::parse(&buf[..n]).ok()
}

#[tokio::test]
async fn deepest_shed_state_still_forwards_plain_dns() {
    // 底線（規格 09）：記憶體控制做到最深（含保護清單），區網的明文 DNS 照樣轉送到上游、回答
    let lists = list_server("||ads.example^\n||evil.example^\n").await;
    let up = upstream().await;
    let dir = std::env::temp_dir().join(format!("kuroshio-floor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let cfg = kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": dir.join("state").to_string_lossy(), "memoryReserveMB": 64 },
        "admin": { "port": 0, "auth": false },
        "listen": { "plain": { "binds": ["127.0.0.1"], "port": 0 } },
        "upstream": { "pinned": [format!("udp://{up}")], "fallback": [] },
        "resolver": { "specialUse": false, "lastResort": [], "rankIps": false },
        "filter": { "lists": [
            { "name": "廣告", "url": format!("http://{lists}/ads.txt"), "category": "ads" },
            { "name": "惡意", "url": format!("http://{lists}/mal.txt"), "category": "malware" }
        ] }
    }));
    let started = kuroshio::app::start(&cfg).await.unwrap();
    let g = started.state.memgov.clone().expect("記憶體控制預設開啟");
    let addr = started.bound[0];
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let f = started.state.filter.clone().unwrap();
    assert!(f.list_rules() > 0, "清單載入了");
    let m = udp_query(addr, 1, "ads.example").await.unwrap();
    assert_eq!(m.answers[0].data, RData::A(Ipv4Addr::UNSPECIFIED), "清單有效");
    // 注入：系統可用記憶體只剩 4 MB（保留 64 MB 的 1/16）。黑潮自己 40 MB：用量 × 2 ≥ 缺口 60 MB，
    // 讓得出來（不是「於事無補」，3.5.0）——記憶體監看也用這個量測判斷，自己用量太小會整段不讓
    let low = kuroshio::memgov::Reading {
        rss: Some(40 << 20),
        total: Some(128 << 20),
        avail: Some(4 << 20),
        psi: None,
    };
    g.set_reader(move || low);
    let mut now = kuroshio::persist::now_secs();
    for _ in 0..10 {
        g.tick(low, now).await;
        now += 10;
    }
    let st = g.status_json();
    assert_eq!(st["state"], "critical");
    assert_eq!(st["floor"], true, "到了最低限度");
    assert_eq!(st["protectedSuspended"], true, "連保護清單都暫停（不讓出來連轉送都會失敗）");
    assert!(f.all_suspended());
    assert_eq!(f.list_rules(), 0);
    assert!(started.resolver.cache.lock().unwrap().max <= kuroshio::memgov::FLOOR_CACHE);
    started.resolver.flush();
    // 還是要轉送、回答：原本被清單擋的名稱也照上游回答（只剩轉送）
    for (i, n) in ["www.example.org", "ads.example", "x.evil.example"].iter().enumerate() {
        let m = udp_query(addr, 100 + i as u16, n)
            .await
            .unwrap_or_else(|| panic!("{n}：最深的狀態也要回答"));
        assert_eq!(m.answers[0].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)), "{n}");
    }
    // TCP 也一樣
    let mut t = tokio::net::TcpStream::connect(started.bound[1]).await.unwrap();
    let q = kuroshio_proto::build_query(9, "tcp.example.org", 1);
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(&q);
    t.write_all(&msg).await.unwrap();
    let len = t.read_u16().await.unwrap() as usize;
    let mut r = vec![0u8; len];
    t.read_exact(&mut r).await.unwrap();
    assert_eq!(Message::parse(&r).unwrap().answers[0].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)));
    // 不會比底線更低：再跑一輪也沒有可以釋出的
    assert!(g.tick(low, now).await.is_none());
    // 管理 API 看得到
    let api = kuroshio::admin::route(&started.state, "/api/status", &Default::default())
        .await
        .body;
    assert_eq!(api["memory"]["floor"], true);
    assert_eq!(api["memory"]["protectedSuspended"], true);
    let _ = std::fs::remove_dir_all(&dir);
}
