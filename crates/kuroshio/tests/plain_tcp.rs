//! 一般 DNS 的 TCP 連線有上限（3.7.0）：滿了只關掉新的，UDP 與已經建立的照常，放掉之後又接得到

use kuroshio::server::{tcp_limits, Server, TCP_MAX};
use kuroshio_proto::message::{Message, Record};
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

async fn upstream() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((len, peer)) = s.recv_from(&mut buf).await {
            let q = Message::parse(&buf[..len]).unwrap();
            let mut r = Message::response_to(&q, 0);
            r.opt = None;
            r.answers.push(Record::a(&q.questions[0].name, 120, Ipv4Addr::new(192, 0, 2, 7)));
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    addr
}

/// 查一次；連線被關掉回 false
async fn ask(s: &mut TcpStream, name: &str) -> bool {
    let q = kuroshio_proto::build_query(7, name, 1);
    let msg = [&(q.len() as u16).to_be_bytes()[..], &q].concat();
    if s.write_all(&msg).await.is_err() {
        return false;
    }
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), s.read_u16()).await else {
        return false;
    };
    let mut b = vec![0u8; n as usize];
    s.read_exact(&mut b).await.is_ok() && Message::parse(&b).unwrap().answers.len() == 1
}

#[tokio::test]
async fn tcp_connections_are_bounded() {
    let cfg = kuroshio_config::with_overrides(&json!({
        "upstream": { "pinned": [format!("udp://{}", upstream().await)], "fallback": [] },
        "resolver": { "specialUse": false, "lastResort": [], "rankIps": false }
    }));
    let server = Arc::new(Server {
        resolver: kuroshio::app::build_resolver(&cfg).unwrap(),
        acl: Arc::new(kuroshio::acl::Acl::new(["127.0.0.0/8"])),
        tcp: tcp_limits(),
    });
    let addr = server.listen("127.0.0.1:0".parse().unwrap(), true).await.unwrap()[1];
    let mut held = Vec::new();
    for _ in 0..TCP_MAX {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    let t0 = std::time::Instant::now();
    while server.tcp.in_use() < TCP_MAX {
        assert!(t0.elapsed() < Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!ask(&mut TcpStream::connect(addr).await.unwrap(), "a.test").await, "滿了：關掉新的");
    assert!(ask(&mut held[0], "b.test").await, "已經建立的照常");
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    u.send_to(&kuroshio_proto::build_query(8, "c.test", 1), addr).await.unwrap();
    let mut b = [0u8; 1500];
    let got = tokio::time::timeout(Duration::from_secs(3), u.recv(&mut b)).await;
    assert!(got.is_ok(), "UDP 不受影響");
    drop(held);
    let t0 = std::time::Instant::now();
    while server.tcp.in_use() > 0 {
        assert!(t0.elapsed() < Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        ask(&mut TcpStream::connect(addr).await.unwrap(), "d.test").await,
        "放掉之後又接得到"
    );
}
