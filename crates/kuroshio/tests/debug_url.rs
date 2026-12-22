//! 帶金鑰的除錯網址（3.6.8）：走真的 DoH 監聽（明文，給本機反向代理那種），
//! 新增／作廢金鑰、除錯頁、唯讀與可以操作的權限、錯誤金鑰限流、標頭
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn data_file() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../data/geo/tw-ip.json")
        .to_string_lossy()
        .into_owned()
}

async fn http(addr: SocketAddr, method: &str, target: &str) -> (u16, String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (code, head.to_ascii_lowercase(), body.to_string())
}

fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[tokio::test]
async fn debug_url_over_doh() {
    let dir = std::env::temp_dir().join(format!("kuroshio-debugurl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": dir.join("state").to_string_lossy() },
        "admin": { "port": 0, "auth": false }, "filter": { "enabled": false }, "cdn": { "enabled": false },
        "listen": {
            "plain": { "binds": ["127.0.0.1"], "port": 0 },
            "doh": { "enabled": true, "host": "127.0.0.1", "port": 0, "trustProxy": true },
        },
        "log": { "queryLog": true },
        "upstream": { "pinned": ["udp://127.0.0.1:9"], "fallback": [] },
        "resolver": { "specialUse": false, "lastResort": [], "rankIps": false, "fastPath": false },
        "access": { "dataFile": data_file() },
    }));
    let s = kuroshio::app::start(&cfg).await.unwrap();
    let doh = s.encrypted.doh.unwrap();
    let st = &s.state;

    // 後台新增兩組：可以操作、唯讀
    let add = |name: &'static str, act: &'static str| async move {
        let r = kuroshio::admin::route(st, "/api/debug/keys/add", &q(&[("name", name), ("days", "7"), ("act", act)])).await;
        assert_eq!(r.code, 200, "{}", r.body);
        r.body
    };
    let full = add("手機", "1").await;
    let ro = add("朋友", "0").await;
    assert!(full["key"].as_str().unwrap().len() >= 32, "{full}");
    assert_eq!(full["act"], json!(true));
    assert_eq!(ro["act"], json!(false));
    assert!(full["expires"].as_u64().unwrap() > full["created"].as_u64().unwrap());
    let list = kuroshio::admin::route(st, "/api/debug/keys", &HashMap::new()).await.body;
    assert_eq!(list["keys"].as_array().unwrap().len(), 2);
    assert!(
        !list.to_string().contains(full["key"].as_str().unwrap()),
        "列表不含金鑰本身：{list}"
    );
    let fp = full["path"].as_str().unwrap().to_string();
    let rp = ro["path"].as_str().unwrap().to_string();

    // 頁面、共用邏輯、標頭
    let (code, head, body) = http(doh, "GET", fp.trim_end_matches('/')).await;
    assert_eq!(code, 302, "沒有結尾斜線時轉到有斜線的網址");
    assert!(head.contains(&format!("location: {fp}")), "{head}");
    let (code, head, body2) = http(doh, "GET", &fp).await;
    assert_eq!(code, 200, "{body}");
    assert!(body2.contains("黑潮除錯"));
    for h in [
        "cache-control: no-store",
        "referrer-policy: no-referrer",
        "x-robots-tag: noindex",
        "content-security-policy:",
    ] {
        assert!(head.contains(h), "少了 {h}：{head}");
    }
    assert_eq!(http(doh, "GET", &format!("{fp}ui-core.js")).await.0, 200);
    assert_eq!(http(doh, "GET", &format!("{fp}debug.js")).await.0, 200);
    let (_, _, sess) = http(doh, "GET", &format!("{fp}api/session")).await;
    let sess: Value = serde_json::from_str(&sess).unwrap();
    assert_eq!(sess["act"], json!(true));

    // 讀取：兩組都可以
    for p in [&fp, &rp] {
        let (code, _, body) = http(doh, "GET", &format!("{p}api/querylog?limit=10")).await;
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"entries\""));
    }
    // 白名單以外的 API 一律不行（設定、備份、金鑰管理）
    for api in ["config", "backup/export", "debug/keys", "debug/keys/add"] {
        assert_eq!(http(doh, "GET", &format!("{fp}api/{api}")).await.0, 403, "{api}");
    }
    // 動作要 POST
    assert_eq!(http(doh, "GET", &format!("{fp}api/cache/flush?name=a.example.com")).await.0, 405);
    // 可以操作：清快取、暫時放行；唯讀：只能「出問題了」
    assert_eq!(http(doh, "POST", &format!("{fp}api/cache/flush?name=a.example.com")).await.0, 200);
    assert_eq!(
        http(doh, "POST", &format!("{fp}api/filter/allow-temp?name=a.example.com&minutes=5"))
            .await
            .0,
        200
    );
    assert_eq!(http(doh, "POST", &format!("{rp}api/cache/flush?name=a.example.com")).await.0, 403);
    let (code, _, body) = http(doh, "POST", &format!("{rp}api/querylog/mark/add?note=x")).await;
    assert_eq!(code, 200, "唯讀也可以按「出問題了」：{body}");

    // 作廢之後就不能用
    let id = ro["id"].as_str().unwrap();
    assert_eq!(
        kuroshio::admin::route(st, "/api/debug/keys/revoke", &q(&[("id", id)])).await.code,
        200
    );
    assert_eq!(http(doh, "GET", &format!("{rp}api/session")).await.0, 404);

    // 錯誤的金鑰：一分鐘內太多次就整個擋掉（同一個來源）
    let mut codes = Vec::new();
    for i in 0..12 {
        codes.push(http(doh, "GET", &format!("/debug/{i:032x}/")).await.0);
    }
    assert!(codes.contains(&429), "{codes:?}");
    assert!(codes.iter().all(|c| *c == 404 || *c == 429), "{codes:?}");

    // 金鑰檔只存雜湊
    let raw = std::fs::read_to_string(kuroshio::debugurl::path(&cfg)).unwrap();
    assert!(!raw.contains(full["key"].as_str().unwrap()));
    let _ = std::fs::remove_dir_all(&dir);
}
