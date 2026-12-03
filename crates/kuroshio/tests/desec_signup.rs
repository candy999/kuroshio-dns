//! 在設定頁直接註冊 deSEC（3.6.0 P7，規格 12 第 7A.6 節）：本機模擬的 deSEC
//!
//! - 驗證碼、註冊 202、400（驗證碼錯、`registration_denied`）、名稱已經被用走
//! - 啟用前登入失敗、啟用後登入成功 → 建 token（`kuroshio`）→ 登出；放棄的時間點；429
//! - 重新載入（重新啟動）後接著等；還沒套用時 DDNS 與 ACME 用檔裡的 token；設定的 token 一樣時刪檔
//! - 管理 API：只收 POST、跨站擋下、名稱用自己的解析查 NS、`apply` 才回 token
//! - 密碼與 token 不出現在任何回應（`apply` 除外）、日誌、錯誤訊息

use kuroshio::dnsprov::desec_signup::{self as su, Form, Outcome, Signup};
use kuroshio_proto::message::{Message, RData, Record};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

type Handler = Arc<dyn Fn(&str, &str, &str, &[u8]) -> (u16, String, String) + Send + Sync>;

/// 最簡單的 HTTP/1.1 伺服器：每個請求交給 `h(方法, 路徑, 標頭, 內容)`，回（狀態碼, 另外的標頭, 內容）
async fn serve(h: Handler) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    buf.push(b[0]);
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).await.unwrap();
                let mut p = head.split_whitespace();
                let (method, path) = (p.next().unwrap().to_string(), p.next().unwrap().to_string());
                let (code, extra, resp) = h(&method, &path, &head, &body);
                let out = format!("HTTP/1.1 {code} X\r\n{extra}Content-Length: {}\r\n\r\n{resp}", resp.len());
                let _ = s.write_all(out.as_bytes()).await;
            });
        }
    });
    addr
}

struct Account {
    password: String,
    active: bool,
}

/// 模擬的 deSEC（只有帳號類的 API）
#[derive(Default)]
struct Desec {
    /// 驗證碼 id → 答案（用過一次就失效）
    captchas: HashMap<String, String>,
    n: u32,
    accounts: HashMap<String, Account>,
    login_tokens: HashSet<String>,
    /// 建立的 token：（名稱, token）
    tokens: Vec<(String, String)>,
    calls: Vec<String>,
    /// 登入回 429（帶這個 Retry-After）
    throttle_login: Option<u32>,
    /// 驗證碼回不是 base64 的東西
    bad_image: bool,
}

const IMAGE: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGNgYGD4DwABBAEAwS2OUAAAAABJRU5ErkJggg==";
const LOGIN_TOKEN: &str = "LOGIN-dG9rZW4tZm9yLWxvZ2lu";
const FINAL_TOKEN: &str = "FINAL-a3Vyb3NoaW8tdG9rZW4";
const EMAIL: &str = "user@example.com";

impl Desec {
    fn captcha(&mut self) -> String {
        self.n += 1;
        let id = format!("00000000-0000-4000-8000-{:012}", self.n);
        self.captchas.insert(id.clone(), format!("abc{}", self.n));
        id
    }
    fn password(&self, email: &str) -> String {
        self.accounts[email].password.clone()
    }
}

async fn desec_mock(st: Arc<Mutex<Desec>>) -> SocketAddr {
    serve(Arc::new(move |method, path, head, body| {
        let mut st = st.lock().unwrap();
        st.calls.push(format!("{method} {path}"));
        assert_eq!(method, "POST", "{path}");
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let auth = head
            .lines()
            .find_map(|l| l.strip_prefix("Authorization: Token "))
            .map(str::to_string);
        let j = |code: u16, v: Value| (code, String::new(), v.to_string());
        match path {
            "/captcha/" => {
                assert!(auth.is_none(), "驗證碼不帶 token");
                let id = st.captcha();
                let image = if st.bad_image { "<svg onload=alert(1)>".to_string() } else { IMAGE.to_string() };
                j(201, json!({ "id": id, "challenge": image, "kind": "image" }))
            }
            "/auth/" => {
                assert!(auth.is_none(), "註冊不帶 token");
                assert_eq!(v["outreach_preference"], false, "不收 deSEC 的公告信");
                let pw = v["password"].as_str().unwrap().to_string();
                assert_eq!(pw.len(), 32, "黑潮產生 32 字元的密碼");
                assert!(v["domain"].as_str().unwrap().ends_with(".dedyn.io"));
                let id = v["captcha"]["id"].as_str().unwrap_or("").to_string();
                let sol = v["captcha"]["solution"].as_str().unwrap_or("");
                // 驗證碼用過一次就失效
                if st.captchas.remove(&id).as_deref() != Some(sol) {
                    return j(
                        400,
                        json!({ "captcha": { "non_field_errors": ["CAPTCHA could not be validated. Please obtain a new one and try again."] } }),
                    );
                }
                // 2026-09-21 起 deSEC 暫停新的 dedyn.io 註冊：名稱沒人用也回這個欄位錯誤
                if v["domain"] == "paused.dedyn.io" {
                    return j(
                        400,
                        json!({ "domain": ["This domain name conflicts with an existing domain, or is disallowed by policy."] }),
                    );
                }
                let email = v["email"].as_str().unwrap().to_string();
                if email == "denied@example.com" {
                    return j(
                        400,
                        json!({ "detail": "Registration denied. If you believe this is an error, please contact support.", "code": "registration_denied" }),
                    );
                }
                // email 已經註冊過：一樣回 202，什麼都不做
                st.accounts.entry(email).or_insert(Account {
                    password: pw,
                    active: false,
                });
                j(202, json!({ "detail": "Welcome! Please check your mailbox." }))
            }
            "/auth/login/" => {
                if let Some(t) = st.throttle_login {
                    return (
                        429,
                        format!("Retry-After: {t}\r\n"),
                        json!({ "detail": "Request was throttled." }).to_string(),
                    );
                }
                let ok = st
                    .accounts
                    .get(v["email"].as_str().unwrap_or(""))
                    .is_some_and(|a| a.active && v["password"].as_str() == Some(&a.password));
                if !ok {
                    return j(403, json!({ "detail": "Invalid username/password." }));
                }
                st.login_tokens.insert(LOGIN_TOKEN.into());
                j(
                    200,
                    json!({ "id": "login-id", "name": "login", "perm_manage_tokens": true, "max_age": "7 00:00:00", "token": LOGIN_TOKEN }),
                )
            }
            "/auth/tokens/" => {
                let a = auth.expect("建 token 要帶登入的 token");
                if !st.login_tokens.contains(&a) {
                    return j(403, json!({ "detail": "Invalid token." }));
                }
                let name = v["name"].as_str().unwrap_or("").to_string();
                st.tokens.push((name.clone(), FINAL_TOKEN.into()));
                j(
                    201,
                    json!({ "id": "tok-id-1", "name": name, "token": FINAL_TOKEN, "perm_manage_tokens": false,
                            "perm_create_domain": false, "perm_delete_domain": false, "max_age": null }),
                )
            }
            "/auth/logout/" => {
                let a = auth.expect("登出要帶登入的 token");
                st.login_tokens.remove(&a);
                (204, String::new(), String::new())
            }
            p => panic!("{p}"),
        }
    }))
    .await
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kuroshio-desec-signup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("state")).unwrap();
    std::fs::create_dir_all(d.join("share")).unwrap();
    d
}

fn now() -> u64 {
    kuroshio::fetch::now_ms()
}

fn form(id: &str, sol: &str, name: &str) -> Form {
    Form {
        email: EMAIL.into(),
        name: name.into(),
        captcha_id: id.into(),
        solution: sol.into(),
        agree: true,
    }
}

fn read_file(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join(su::FILE)).unwrap()).unwrap()
}

fn edit_file(dir: &Path, f: impl FnOnce(&mut Value)) {
    let mut v = read_file(dir);
    f(&mut v);
    std::fs::write(dir.join(su::FILE), serde_json::to_vec(&v).unwrap()).unwrap();
}

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 收集所有回應與錯誤訊息，最後一起檢查有沒有密鑰
#[derive(Default)]
struct Seen(Vec<String>);

impl Seen {
    fn ok(&mut self, r: &Result<Value, su::Refusal>) {
        self.0.push(match r {
            Ok(v) => v.to_string(),
            Err(e) => e.json().to_string(),
        });
    }
    fn none_of(&self, secrets: &[&str]) {
        for s in &self.0 {
            for x in secrets {
                assert!(!s.contains(x), "密鑰出現在回應裡：{s}");
            }
        }
    }
}

/// 註冊的整個流程：驗證碼 → 註冊 → 啟用前登入失敗 → 啟用後登入、建 token、登出 → 套用 → 取消
#[tokio::test]
async fn signup_flow_and_no_secrets_anywhere() {
    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || Writer(sink.clone()))
            .with_ansi(false)
            .finish(),
    );
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let api = format!("http://{addr}");
    let d = tmp("flow");
    let dir = d.join("state");
    let s = Signup::new(&dir, &api);
    let mut seen = Seen::default();

    // 驗證碼：{ id, image }；10 秒內最多一張
    let c = s.captcha().await;
    seen.ok(&c);
    let c = c.unwrap();
    assert_eq!(c["image"], IMAGE);
    let id = c["id"].as_str().unwrap().to_string();
    let e = s.captcha().await.unwrap_err();
    assert_eq!((e.code, e.retry_after.is_some()), (429, true), "{e:?}");
    assert_eq!(st.lock().unwrap().n, 1, "第二張沒有問 deSEC");

    // 還沒有任何註冊
    assert_eq!(s.status()["state"], "none");

    // 沒勾同意、名稱格式不對：不送出
    let mut f = form(&id, "abc1", "example");
    f.agree = false;
    assert_eq!(s.start(&f, None, now()).await.unwrap_err().code, 400);
    for bad in ["-example", "ex_ample", "Ex ample", ""] {
        let e = s.start(&form(&id, "abc1", bad), None, now()).await.unwrap_err();
        assert_eq!(e.code, 400, "{bad}");
    }
    // 用自己的解析查到 NS：已經被用走，不送出（驗證碼還能用）
    let e = s.start(&form(&id, "abc1", "example"), Some(true), now()).await.unwrap_err();
    assert!(e.msg.contains("example.dedyn.io 已經有人用了"), "{e:?}");
    assert!(!st.lock().unwrap().calls.iter().any(|c| c == "POST /auth/"));

    // 驗證碼錯：400，要換一張；沒有留下狀態檔
    let r = s.start(&form(&id, "wrong", "example"), None, now()).await;
    seen.ok(&r);
    let e = r.unwrap_err();
    assert_eq!((e.code, e.new_captcha), (400, true));
    assert!(e.msg.contains("驗證碼不對"), "{e:?}");
    assert!(!dir.join(su::FILE).exists());

    // deSEC 防濫用拒絕
    let id2 = st.lock().unwrap().captcha();
    let mut f = form(&id2, "abc2", "example");
    f.email = "denied@example.com".into();
    let e = s.start(&f, None, now()).await.unwrap_err();
    assert_eq!(e.msg, "deSEC 拒絕這次註冊（防濫用），請稍後再試或到 desec.io 註冊");
    assert!(!dir.join(su::FILE).exists());

    // 送出：202 → 等待中
    let id3 = st.lock().unwrap().captcha();
    let t0 = now();
    let r = s.start(&form(&id3, "abc3", "Example"), Some(false), t0).await;
    seen.ok(&r);
    let v = r.unwrap();
    assert_eq!(v["state"], "pending");
    assert_eq!(v["domain"], "example.dedyn.io");
    assert_eq!(v["email"], EMAIL);
    assert_eq!(v["startedAt"], t0);
    assert_eq!(v["nextCheckAt"], t0 + 60_000, "前 15 分鐘每 1 分鐘");
    assert_eq!(v["tries"], 0);
    let pw = st.lock().unwrap().password(EMAIL);
    let file = read_file(&dir);
    assert_eq!(file["password"], pw.as_str(), "等待中的狀態檔有密碼");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(su::FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "狀態檔只有擁有者能讀");
    }
    // 同時只有一個註冊
    let id4 = st.lock().unwrap().captcha();
    let e = s.start(&form(&id4, "abc4", "other"), None, now()).await.unwrap_err();
    assert_eq!(e.code, 409);
    assert!(e.msg.contains("要重新註冊請先取消"));

    // 啟用前：登入失敗，接著等
    assert_eq!(s.check(t0 + 60_000).await.unwrap(), Outcome::Pending);
    let v = s.status();
    seen.0.push(v.to_string());
    assert_eq!(v["tries"], 1);
    assert_eq!(v["nextCheckAt"], t0 + 120_000);
    assert!(v["error"].as_str().unwrap().contains("還沒完成信箱驗證"));
    // 「我已經點了驗證連結」：馬上檢查；30 秒內最多一次
    assert_eq!(s.check_now(now()).await.unwrap(), Outcome::Pending);
    let e = s.check_now(now()).await.unwrap_err();
    assert_eq!(e.code, 429);
    assert!(e.retry_after.unwrap() <= 30);
    assert!(s.status()["checkAfterMs"].as_u64().unwrap() > 0);

    // 重新載入（新的一輪、新的物件）：狀態在檔案裡，照樣接著等
    let s = Signup::new(&dir, "http://127.0.0.1:9");
    assert_eq!(s.status()["state"], "pending");

    // 使用者點了連結：登入 → 建 token（kuroshio）→ 登出 → 丟掉密碼
    st.lock().unwrap().accounts.get_mut(EMAIL).unwrap().active = true;
    assert_eq!(s.check(t0 + 30 * 60_000).await.unwrap(), Outcome::Done, "用註冊時的網址");
    {
        let m = st.lock().unwrap();
        assert_eq!(m.tokens, vec![("kuroshio".to_string(), FINAL_TOKEN.to_string())]);
        assert!(m.login_tokens.is_empty(), "登出了");
        assert_eq!(m.calls.last().unwrap(), "POST /auth/logout/");
    }
    let file = read_file(&dir);
    assert_eq!(file["state"], "done");
    assert_eq!(file["token"], FINAL_TOKEN);
    assert_eq!(file["tokenId"], "tok-id-1");
    assert!(file.get("password").is_none(), "完成後沒有密碼：{file}");
    assert!(!file.to_string().contains(&pw));
    let v = s.status();
    seen.0.push(v.to_string());
    assert_eq!(v["state"], "done");
    assert_eq!(v["domain"], "example.dedyn.io");
    // 完成之後不能再檢查
    assert_eq!(s.check_now(now()).await.unwrap_err().code, 409);

    // 套用：唯一回 token 的地方
    let a = s.apply().await.unwrap();
    assert_eq!(a, json!({ "domain": "example.dedyn.io", "token": FINAL_TOKEN }));

    // 取消：刪檔
    let v = s.cancel().await;
    seen.0.push(v.to_string());
    assert_eq!(v["state"], "none");
    assert!(!dir.join(su::FILE).exists());
    assert_eq!(s.apply().await.unwrap_err().code, 409);

    // 密碼、登入用的 token、拿到的 token：不在任何回應（apply 除外）、錯誤訊息、日誌
    let secrets = [pw.as_str(), LOGIN_TOKEN, FINAL_TOKEN];
    seen.none_of(&secrets);
    let log = String::from_utf8_lossy(&logs.lock().unwrap()).to_string();
    assert!(log.contains("deSEC 註冊已送出：example.dedyn.io"), "{log}");
    assert!(log.contains("deSEC 註冊完成：example.dedyn.io"), "{log}");
    for x in secrets {
        assert!(!log.contains(x), "密鑰出現在日誌裡：{log}");
    }
    assert!(!log.contains(EMAIL), "email 不寫進日誌：{log}");
    let _ = std::fs::remove_dir_all(&d);
}

/// 驗證碼圖片只收 base64（不是的話不交給設定頁）
#[tokio::test]
async fn captcha_must_be_base64() {
    let st = Arc::new(Mutex::new(Desec {
        bad_image: true,
        ..Default::default()
    }));
    let addr = desec_mock(st).await;
    let d = tmp("img");
    let e = Signup::new(&d.join("state"), &format!("http://{addr}"))
        .captcha()
        .await
        .unwrap_err();
    assert_eq!(e.code, 502);
    assert!(!e.msg.contains("svg"));
    let _ = std::fs::remove_dir_all(&d);
}

/// 放棄的時間點：第 13 小時還登入不了就放棄，刪檔、寫出可能的原因
#[tokio::test]
async fn gives_up_after_13_hours() {
    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = logs.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || Writer(sink.clone()))
            .with_ansi(false)
            .finish(),
    );
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let d = tmp("giveup");
    let dir = d.join("state");
    let s = Signup::new(&dir, &format!("http://{addr}"));
    let id = st.lock().unwrap().captcha();
    let t0 = now();
    s.start(&form(&id, "abc1", "example"), None, t0).await.unwrap();
    // 12 小時 59 分：還在等（下一次就是第 13 小時）
    let at = t0 + su::GIVE_UP_MS - 60_000;
    assert_eq!(s.check(at).await.unwrap(), Outcome::Pending);
    assert_eq!(s.status()["nextCheckAt"], t0 + su::GIVE_UP_MS);
    // 第 13 小時：最後一次也登入不了 → 放棄
    assert_eq!(s.check(t0 + su::GIVE_UP_MS).await.unwrap(), Outcome::Failed);
    assert!(!dir.join(su::FILE).exists(), "放棄就刪檔");
    let v = s.status();
    assert_eq!(v["state"], "failed");
    assert_eq!(v["domain"], "example.dedyn.io");
    assert_eq!(v["reasons"].as_array().unwrap().len(), 3);
    let err = v["error"].as_str().unwrap();
    for x in ["沒有點驗證信裡的連結", "已經註冊過 deSEC", "名稱已經被用走"] {
        assert!(err.contains(x), "{err}");
    }
    let pw = st.lock().unwrap().password(EMAIL);
    assert!(!v.to_string().contains(&pw));
    let log = String::from_utf8_lossy(&logs.lock().unwrap()).to_string();
    assert!(log.contains("deSEC 註冊放棄：example.dedyn.io"), "{log}");
    assert!(!log.contains(&pw));
    // 可以重新註冊（放棄的原因跟著清掉）
    let id = st.lock().unwrap().captcha();
    s.start(&form(&id, "abc2", "example2"), None, now()).await.unwrap();
    assert_eq!(s.status()["state"], "pending");
    s.cancel().await;
    assert_eq!(s.status()["state"], "none");
    let _ = std::fs::remove_dir_all(&d);
}

/// 被限制請求頻率（429）：照 Retry-After 延後，不算一次
#[tokio::test]
async fn throttled_login_waits_for_retry_after() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let d = tmp("429");
    let dir = d.join("state");
    let s = Signup::new(&dir, &format!("http://{addr}"));
    let id = st.lock().unwrap().captcha();
    let t0 = now();
    s.start(&form(&id, "abc1", "example"), None, t0).await.unwrap();
    st.lock().unwrap().throttle_login = Some(120);
    assert_eq!(s.check(t0 + 60_000).await.unwrap(), Outcome::Pending);
    let v = s.status();
    assert!(v["nextCheckAt"].as_u64().unwrap() >= t0 + 60_000 + 120_000, "{v}");
    assert_eq!(v["tries"], 0);
    assert!(v["error"].as_str().unwrap().contains("限制請求頻率"), "{v}");
    // 限制期間不連線
    let n = st.lock().unwrap().calls.len();
    let e = s.check_now(now()).await;
    assert_eq!(e.unwrap(), Outcome::Pending);
    assert_eq!(st.lock().unwrap().calls.len(), n, "限制期間沒有請求");
    let _ = std::fs::remove_dir_all(&d);
}

fn cfg_for(d: &Path, api: &str, token: &str, records: Value) -> Value {
    kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": d.join("state").to_string_lossy(), "dataDir": d.join("share").to_string_lossy() },
        "ddns": { "enabled": true, "provider": "desec", "api": api, "apiToken": token, "records": records },
        "acme": { "enabled": true, "email": EMAIL },
    }))
}

/// 重新啟動後背景工作接著等；拿到 token 而設定正等著用它時重新載入一次
#[tokio::test]
async fn background_resumes_and_requests_reload() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let addr = desec_mock(st.clone()).await;
    let api = format!("http://{addr}");
    let d = tmp("bg");
    let dir = d.join("state");
    let id = st.lock().unwrap().captcha();
    Signup::new(&dir, &api)
        .start(&form(&id, "abc1", "example"), None, now())
        .await
        .unwrap();
    st.lock().unwrap().accounts.get_mut(EMAIL).unwrap().active = true;
    // 模擬重新啟動：時間已經到了
    edit_file(&dir, |v| v["nextCheckAt"] = json!(0));
    let cfg = Arc::new(cfg_for(&d, &api, "", json!(["example.dedyn.io"])));
    let reload = Arc::new(tokio::sync::Notify::new());
    Signup::from_cfg(&cfg).spawn(cfg.clone(), reload.clone());
    tokio::time::timeout(Duration::from_secs(20), reload.notified())
        .await
        .expect("拿到 token 後重新載入");
    assert_eq!(read_file(&dir)["state"], "done");
    let _ = std::fs::remove_dir_all(&d);
}

/// 還沒套用時 DDNS 與 ACME 用檔裡的 token；設定的 token 一樣時刪檔
#[tokio::test]
async fn ddns_and_acme_use_the_signup_token_until_applied() {
    let d = tmp("fallback");
    let dir = d.join("state");
    std::fs::write(
        dir.join(su::FILE),
        json!({ "state": "done", "email": EMAIL, "domain": "example.dedyn.io", "token": FINAL_TOKEN, "tokenId": "x" }).to_string(),
    )
    .unwrap();
    let cfg = cfg_for(&d, "", "", json!(["example.dedyn.io"]));
    assert_eq!(kuroshio::ddns::Config::from_cfg(&cfg).unwrap().api_token, FINAL_TOKEN);
    let acme = kuroshio::acme::AcmeConfig::from_cfg(&cfg, &d, &dir).unwrap();
    assert_eq!((acme.provider.as_str(), acme.token.as_str()), ("desec", FINAL_TOKEN));
    assert!(su::waiting_for_token(&cfg));
    // 名稱對不上：不用
    let other = cfg_for(&d, "", "", json!(["other.dedyn.io"]));
    assert_eq!(kuroshio::ddns::Config::from_cfg(&other).unwrap().api_token, "");
    // 業者不是 deSEC：不用
    let mut cf = cfg.clone();
    cf["ddns"]["provider"] = json!("cloudflare");
    assert_eq!(kuroshio::ddns::Config::from_cfg(&cf).unwrap().api_token, "");
    assert!(dir.join(su::FILE).exists());
    // 套用了（設定的 token 一樣）：刪檔
    let applied = cfg_for(&d, "", FINAL_TOKEN, json!(["example.dedyn.io"]));
    assert_eq!(kuroshio::ddns::Config::from_cfg(&applied).unwrap().api_token, FINAL_TOKEN);
    assert!(!dir.join(su::FILE).exists());
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------- 管理 API ----------------

/// 模擬上游 DNS：`taken.dedyn.io` 的 NS 有答案，其他都不存在
async fn dns_mock() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = s.recv_from(&mut buf).await else { return };
            let Ok(q) = Message::parse(&buf[..n]) else { continue };
            let Some(qq) = q.questions.first() else { continue };
            let name = qq.name.trim_end_matches('.').to_ascii_lowercase();
            let mut r = Message::response_to(&q, if name == "taken.dedyn.io" { 0 } else { 3 });
            if name == "taken.dedyn.io" && qq.qtype == 2 {
                r.answers.push(Record {
                    name: qq.name.clone(),
                    rtype: 2,
                    class: 1,
                    ttl: 300,
                    data: RData::Name("ns1.example.net".into()),
                });
            }
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    addr
}

async fn http(addr: SocketAddr, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, String, Value) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let h = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let code = h.split_whitespace().nth(1).unwrap().parse().unwrap();
    (code, h, serde_json::from_slice(&buf[end + 4..]).unwrap_or(Value::Null))
}

#[tokio::test]
async fn admin_api() {
    let st = Arc::new(Mutex::new(Desec::default()));
    let api = format!("http://{}", desec_mock(st.clone()).await);
    let dns = dns_mock().await;
    let d = tmp("admin");
    let cfg = kuroshio_config::with_overrides(&json!({
        "system": { "persistDir": d.join("state").to_string_lossy(), "dataDir": d.join("share").to_string_lossy() },
        "admin": { "port": 0, "auth": false }, "filter": { "enabled": false },
        "listen": { "plain": { "binds": ["127.0.0.1"], "port": 0 } },
        "upstream": { "pinned": [format!("udp://{dns}")], "fallback": [] },
        "resolver": { "lastResort": [], "rankIps": false },
        "ddns": { "provider": "desec", "api": api }
    }));
    let started = kuroshio::app::start(&cfg).await.unwrap();
    let admin = started.admin.unwrap();
    let origin = format!("http://{admin}");
    let o = [("Origin", origin.as_str())];
    let mut seen: Vec<String> = Vec::new();

    // 會改東西的只收 POST；跨站擋下
    for p in [
        "/api/ddns/desec/captcha",
        "/api/ddns/desec/signup/check",
        "/api/ddns/desec/signup/apply",
        "/api/ddns/desec/signup/cancel",
        "/api/ddns/desec/signup?email=user%40example.com&name=example",
    ] {
        let (code, h, _) = http(admin, "GET", p, &[], b"").await;
        assert_eq!(code, 405, "{p}");
        assert!(h.contains("allow: post"), "{p}");
    }
    assert_eq!(st.lock().unwrap().calls.len(), 0, "GET 什麼都沒做");
    let (code, _, _) = http(admin, "POST", "/api/ddns/desec/captcha", &[("Origin", "http://evil.example")], b"").await;
    assert_eq!(code, 403);
    assert_eq!(http(admin, "GET", "/api/ddns/desec/nothing", &[], b"").await.0, 404);

    // 驗證碼
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/captcha", &o, b"").await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["image"], IMAGE);
    let id = v["id"].as_str().unwrap().to_string();
    let (code, h, v) = http(admin, "POST", "/api/ddns/desec/captcha", &o, b"").await;
    assert_eq!(code, 429, "{v}");
    assert!(h.contains("retry-after:"));
    assert!(v["retryAfter"].as_u64().is_some());

    // 狀態：還沒有
    let (code, _, v) = http(admin, "GET", "/api/ddns/desec/signup", &[], b"").await;
    assert_eq!((code, v["state"].clone()), (200, json!("none")));

    // 名稱用自己的解析查 NS：已經有人用
    let body = json!({ "email": EMAIL, "name": "taken", "captchaId": id, "solution": "abc1", "agree": true });
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup", &o, body.to_string().as_bytes()).await;
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("taken.dedyn.io 已經有人用了"), "{v}");
    // 沒同意
    let body = json!({ "email": EMAIL, "name": "example", "captchaId": id, "solution": "abc1", "agree": false });
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup", &o, body.to_string().as_bytes()).await;
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("同意"));

    // deSEC 暫停 dedyn.io 註冊：名稱沒人用（自己查 NS 不存在）卻被拒 → 白話說明＋原文，要換一張驗證碼
    let body = json!({ "email": EMAIL, "name": "paused", "captchaId": id, "solution": "abc1", "agree": true });
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup", &o, body.to_string().as_bytes()).await;
    assert_eq!(code, 400, "{v}");
    let e = v["error"].as_str().unwrap();
    assert!(e.starts_with("deSEC 目前暫停新的 dedyn.io 註冊"), "{v}");
    assert!(e.contains("DuckDNS") && e.contains("disallowed by policy"), "{v}");
    assert_eq!(v["newCaptcha"], true, "{v}");
    assert!(!d.join("state").join(su::FILE).exists(), "沒有留下狀態檔");
    let id = st.lock().unwrap().captcha();

    // 送出（JSON 內容）
    let body = json!({ "email": EMAIL, "name": "example", "captchaId": id, "solution": "abc2", "agree": true });
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup", &o, body.to_string().as_bytes()).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["state"], "pending");
    assert_eq!(v["domain"], "example.dedyn.io");
    seen.push(v.to_string());
    // LuCI（rpcd）的寫法：參數在網址、內容也是同一串
    let id2 = st.lock().unwrap().captcha();
    let q = format!("email=user%40example.com&name=other&captchaId={id2}&solution=abc2&agree=1");
    let (code, _, v) = http(admin, "POST", &format!("/api/ddns/desec/signup?{q}"), &o, q.as_bytes()).await;
    assert_eq!(code, 409, "同時只有一個註冊：{v}");
    // rpcd=1：uclient-fetch 碰到 4xx 不輸出內容，錯誤一律回 200、原本的狀態碼放在 status
    let q = format!("{q}&rpcd=1");
    let (code, _, v) = http(admin, "POST", &format!("/api/ddns/desec/signup?{q}"), &o, q.as_bytes()).await;
    assert_eq!((code, v["status"].clone()), (200, json!(409)), "{v}");
    assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");

    let (_, _, v) = http(admin, "GET", "/api/ddns/desec/signup", &[], b"").await;
    seen.push(v.to_string());
    assert_eq!(v["state"], "pending");
    // 馬上檢查（還沒點連結）；30 秒內第二次 429
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup/check", &o, b"").await;
    assert_eq!((code, v["tries"].clone()), (200, json!(1)), "{v}");
    seen.push(v.to_string());
    let (code, _, _) = http(admin, "POST", "/api/ddns/desec/signup/check", &o, b"").await;
    assert_eq!(code, 429);
    // 還沒完成不能套用
    assert_eq!(http(admin, "POST", "/api/ddns/desec/signup/apply", &o, b"").await.0, 409);

    // 完成（背景工作拿到 token）之後：GET 不含 token，apply 才回
    let dir = d.join("state");
    edit_file(&dir, |v| {
        *v = json!({ "state": "done", "email": EMAIL, "domain": "example.dedyn.io", "token": FINAL_TOKEN, "tokenId": "x", "startedAt": 1 });
    });
    let (_, _, v) = http(admin, "GET", "/api/ddns/desec/signup", &[], b"").await;
    assert_eq!(v["state"], "done");
    seen.push(v.to_string());
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup/apply", &o, b"").await;
    assert_eq!(code, 200);
    assert_eq!(v, json!({ "domain": "example.dedyn.io", "token": FINAL_TOKEN }));
    // 取消
    let (code, _, v) = http(admin, "POST", "/api/ddns/desec/signup/cancel", &o, b"").await;
    assert_eq!((code, v["state"].clone()), (200, json!("none")));
    assert!(!dir.join(su::FILE).exists());

    let pw = st.lock().unwrap().password(EMAIL);
    for s in &seen {
        assert!(!s.contains(&pw) && !s.contains(FINAL_TOKEN) && !s.contains(LOGIN_TOKEN), "{s}");
    }
    let _ = std::fs::remove_dir_all(&d);
}
