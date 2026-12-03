//! 內建 ACME 開著、還沒有憑證時，啟動（開機、重新載入）不等申請（3.6.1）：
//! 管理介面、DNS、DoT 的監聽先起來，申請在背景跑；憑證檔出現後 10 秒內 DoT 自動換上

use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

#[tokio::test]
async fn startup_does_not_wait_for_acme() {
    let dir = std::env::temp_dir().join(format!("kuroshio-acme-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    std::fs::create_dir_all(dir.join("share")).unwrap();
    // 不回應的 ACME 伺服器：接受連線、什麼都不送（有內建 ACME 的版本會一直等 TLS 握手）
    let hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_addr = hang.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hang.accept().await {
            held.push(s);
        }
    });
    let cfg = kuroshio_config::with_overrides(&json!({
        "domain": "dns.example.com",
        "system": { "persistDir": dir.join("state").to_string_lossy(), "dataDir": dir.join("share").to_string_lossy() },
        "admin": { "port": 0, "auth": false }, "filter": { "enabled": false },
        "listen": {
            "plain": { "binds": ["127.0.0.1"], "port": 0 },
            "dot": { "enabled": true, "binds": ["127.0.0.1"], "port": 0 }
        },
        "upstream": { "pinned": ["udp://127.0.0.1:9"], "fallback": [] },
        "resolver": { "lastResort": [], "rankIps": false },
        "acme": { "enabled": true, "server": format!("https://{hang_addr}/directory"), "apiToken": "t", "propagationSec": 1 },
        "ddns": { "api": "http://127.0.0.1:9" }
    }));
    let t0 = Instant::now();
    let started = tokio::time::timeout(Duration::from_secs(30), kuroshio::app::start(&cfg))
        .await
        .expect("啟動不能等 ACME 申請")
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(15), "啟動花了 {:?}", t0.elapsed());
    assert!(started.admin.is_some(), "管理介面先起來");
    let dot = started.encrypted.dot.expect("還沒有憑證，DoT 也照樣監聽（等憑證出現）");

    // 申請在背景跑：有內建 ACME 的版本卡在不回應的伺服器（running），沒有的版本馬上失敗（lastRun ＋ error）
    let acme = started.state.acme.clone().expect("ACME 開著");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = acme.status();
        if st["running"] == json!(true) || st["lastRun"].is_u64() {
            break;
        }
        assert!(Instant::now() < deadline, "背景沒有開始申請：{st}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 憑證檔出現（例如背景申請完成）：10 秒內 DoT 換上，不用重新啟動
    let ck = rcgen::generate_simple_self_signed(vec!["dns.example.com".to_string()]).unwrap();
    std::fs::write(dir.join("key.pem"), ck.key_pair.serialize_pem()).unwrap();
    std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ck.cert.der().to_vec())).unwrap();
    let cc = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cc));
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let tcp = tokio::net::TcpStream::connect(dot).await.unwrap();
        let name = ServerName::try_from("dns.example.com").unwrap();
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), connector.connect(name, tcp)).await {
            break;
        }
        assert!(Instant::now() < deadline, "憑證出現後 DoT 沒有換上");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    started.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
