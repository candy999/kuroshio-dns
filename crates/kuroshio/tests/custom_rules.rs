//! 自訂規則的 AdGuard Home 寫法（3.7.0）接上解析流程：裝置規則不混進共用快取、`$dnsrewrite`、擋掉時的回答方式、規則檢查。
//! 上游是本機的假伺服器，不連外。

use kuroshio::filtering::FilterService;
use kuroshio::resolver::{Ctx, FilterCheck, Resolver};
use kuroshio_proto::logic;
use kuroshio_proto::message::{rtype, Message, Opt, RData, Record};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const REAL: [u8; 4] = [192, 0, 2, 10];
const TV: &str = "192.168.1.50";
const PC: &str = "192.168.1.10";

/// `alias.example.com` 是指到 `cdn.example.net` 的 CNAME；其他名稱直接回 [`REAL`]
async fn upstream(ttl: u32) -> (SocketAddr, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((len, peer)) = s.recv_from(&mut buf).await {
            n2.fetch_add(1, Ordering::SeqCst);
            let q = Message::parse(&buf[..len]).unwrap();
            let mut r = Message::response_to(&q, 0);
            let mut name = q.questions[0].name.to_lowercase();
            if name.starts_with("alias") {
                r.answers.push(Record {
                    name: name.clone(),
                    rtype: rtype::CNAME,
                    class: 1,
                    ttl,
                    data: RData::Name("cdn.example.net".into()),
                });
                name = "cdn.example.net".into();
            }
            r.answers.push(Record::a(&name, ttl, REAL.into()));
            let _ = s.send_to(&r.encode(), peer).await;
        }
    });
    (addr, n)
}

struct Box2 {
    dir: PathBuf,
    r: Arc<Resolver>,
    f: Arc<FilterService>,
}
impl Drop for Box2 {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cfg(dir: &std::path::Path, ups: &[SocketAddr], extra: Value) -> Value {
    let mut c = kuroshio_config::with_overrides(&json!({
        "admin": { "port": 0, "auth": false },
        "system": { "persistDir": dir.join("state").to_string_lossy() },
        "upstream": { "pinned": ups.iter().map(|u| format!("udp://{u}")).collect::<Vec<_>>(), "fallback": [] },
        "resolver": { "timeoutMs": 800, "collectWindowMs": 100, "lastResort": [], "rankIps": false },
        "filter": { "customRules": ["./custom-rules.txt"], "lists": [] }
    }));
    kuroshio_config::merge(&mut c, &extra);
    c
}

fn mk(tag: &str, ups: &[SocketAddr], rules: &str, extra: Value) -> Box2 {
    let dir = std::env::temp_dir().join(format!("kuroshio-rules-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    std::fs::write(dir.join("custom-rules.txt"), rules).unwrap();
    let c = cfg(&dir, ups, extra);
    let r = kuroshio::app::build_resolver(&c).unwrap();
    let f = FilterService::from_cfg(&c, &dir).unwrap();
    f.reload_custom(true);
    r.set_filter(Some(f.clone()));
    Box2 { dir, r, f }
}

async fn ask(r: &Arc<Resolver>, client: &str, name: &str, t: u16) -> Message {
    let mut q = Message::parse(&kuroshio_proto::build_query(7, name, t)).unwrap();
    q.opt = Some(Opt {
        udp_size: 1232,
        ..Default::default()
    });
    let ctx = Ctx {
        proto: "udp",
        client: client.parse::<IpAddr>().unwrap(),
    };
    Message::parse(&r.handle(&q.encode(), &ctx).await.unwrap()).unwrap()
}

fn ips(m: &Message) -> Vec<Ipv4Addr> {
    m.answers
        .iter()
        .filter_map(|a| if let RData::A(ip) = a.data { Some(ip) } else { None })
        .collect()
}
fn real() -> Vec<Ipv4Addr> {
    vec![REAL.into()]
}
fn zero() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::UNSPECIFIED]
}

/// 同一個網域：一台被擋、另一台正常；誰先問都一樣，快取到期重新整理之後也不混
#[tokio::test]
async fn device_rules_never_leak_into_the_shared_cache() {
    let (up, n) = upstream(1).await;
    let rules = format!("||*^$client={TV}\n@@||ok.example.com^$client={TV}\n");
    let b = mk("device", &[up], &rules, json!({}));
    // 正常的先問、被擋的後問
    assert_eq!(ips(&ask(&b.r, PC, "one.example.com", 1).await), real());
    assert_eq!(ips(&ask(&b.r, TV, "one.example.com", 1).await), zero());
    assert_eq!(ips(&ask(&b.r, PC, "one.example.com", 1).await), real());
    // 被擋的先問
    assert_eq!(ips(&ask(&b.r, TV, "two.example.com", 1).await), zero());
    let asked = n.load(Ordering::SeqCst);
    assert_eq!(ips(&ask(&b.r, PC, "two.example.com", 1).await), real());
    assert_eq!(asked, 1, "被擋的不問上游");
    // 只留一個網站
    assert_eq!(ips(&ask(&b.r, TV, "www.ok.example.com", 1).await), real());
    // 到期後先回舊資料、背景重新整理
    tokio::time::sleep(Duration::from_millis(1200)).await;
    for _ in 0..2 {
        assert_eq!(ips(&ask(&b.r, TV, "one.example.com", 1).await), zero());
        assert_eq!(ips(&ask(&b.r, PC, "one.example.com", 1).await), real());
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let s = b.r.stats.summary();
    assert_eq!(s["today"]["blockedCustom"], 4, "{}", s["today"]);
}

/// 裝置規則命中的是 CNAME 目標：回答那一刻依裝置判斷，共用快取裡不留結果
#[tokio::test]
async fn cname_target_is_judged_per_device() {
    let (up, _) = upstream(300).await;
    let b = mk("cname", &[up], &format!("||cdn.example.net^$client={TV}\n"), json!({}));
    for (name, first, second) in [("alias1.example.com", PC, TV), ("alias2.example.com", TV, PC)] {
        for c in [first, second, first, second] {
            let want = if c == TV { zero() } else { real() };
            assert_eq!(ips(&ask(&b.r, c, name, 1).await), want, "{name} {c}");
        }
        let e = b.r.cache.lock().unwrap().peek(&format!("1|{name}")).unwrap();
        assert!(e.blocked.is_none(), "共用快取不記裝置規則的結果");
    }
    // 大家都擋的目標，只放行一台（放行查詢的名稱、或放行目標都可以）
    for rule in ["@@||alias.example.com^", "@@||cdn.example.net^"] {
        let b = mk("cname2", &[up], &format!("||cdn.example.net^\n{rule}$client={PC}\n"), json!({}));
        for c in [TV, PC, TV, PC] {
            let want = if c == TV { zero() } else { real() };
            assert_eq!(ips(&ask(&b.r, c, "alias.example.com", 1).await), want, "{rule} {c}");
        }
    }
    // CNAME 目標有 $dnsrewrite：不算被擋（只改寫被問的名稱）
    let b = mk("cname3", &[up], "||cdn.example.net^$dnsrewrite=NXDOMAIN\n", json!({}));
    assert_eq!(ips(&ask(&b.r, PC, "alias.example.com", 1).await), real());
    assert_eq!(ask(&b.r, PC, "cdn.example.net", 1).await.rcode, 3);
}

/// 自己寫的規則對自訂網域對應也有效：只擋某一台的 A 時照回 AAAA；別台、訂閱清單以外的情況照對應回答
#[tokio::test]
async fn own_rules_win_over_mappings() {
    let (up, n) = upstream(300).await;
    let rules = format!(
        "||nas.example.com^$client={TV},dnstype=A\n||off.example.com^$client={TV}\n||other.example.com^$client={TV},dnsrewrite=192.168.1.9\n"
    );
    let map = json!({ "rewrites": [
        { "domain": "nas.example.com", "answer": "192.168.1.2" },
        { "domain": "nas.example.com", "answer": "2001:db8::2" },
        { "domain": "off.example.com", "answer": "192.168.1.3" },
        { "domain": "other.example.com", "answer": "192.168.1.4" },
        { "domain": "link.example.com", "answer": "nas.example.com" },
    ] });
    let b = mk("mapping", &[up], &rules, map);
    let v6 = |m: &Message| m.answers.iter().any(|a| matches!(a.data, RData::Aaaa(_)));
    let m = ask(&b.r, TV, "nas.example.com", 1).await;
    assert_eq!((m.rcode, m.answers.len(), m.authorities.len()), (0, 0, 1), "空答案，不是 0.0.0.0");
    assert!(logic::blocked_by_ede(&m));
    assert!(v6(&ask(&b.r, TV, "nas.example.com", 28).await), "AAAA 照回");
    assert_eq!(
        ips(&ask(&b.r, PC, "nas.example.com", 1).await),
        [Ipv4Addr::new(192, 168, 1, 2)],
        "別台照常"
    );
    for t in [1, 28] {
        assert!(ask(&b.r, TV, "off.example.com", t).await.answers.is_empty());
    }
    assert_eq!(ips(&ask(&b.r, TV, "other.example.com", 1).await), [Ipv4Addr::new(192, 168, 1, 9)]);
    assert_eq!(ips(&ask(&b.r, PC, "other.example.com", 1).await), [Ipv4Addr::new(192, 168, 1, 4)]);
    // 對應到另一筆對應：目標也照規則
    assert!(!ips(&ask(&b.r, PC, "link.example.com", 1).await).is_empty());
    let m = ask(&b.r, TV, "link.example.com", 1).await;
    assert!(ips(&m).iter().all(|ip| ip.is_unspecified()), "{:?}", m.answers);
    assert!(v6(&ask(&b.r, TV, "link.example.com", 28).await));
    assert_eq!(n.load(Ordering::SeqCst), 0, "都不問上游");
}

/// `||^` 是全部網域、`||ntp.^` 是名稱裡有一段 `ntp`、`|` 可以寫好幾台；同一台有擋也有放行時，放行優先（跟寫的順序無關）
#[tokio::test]
async fn block_everything_but_one_label_for_two_devices() {
    let (up, _) = upstream(300).await;
    let block = format!("||^$client={TV}|{PC}");
    let allow = format!("@@||ntp.^$client={TV}|{PC}");
    for rules in [format!("{block}\n{allow}\n"), format!("{allow}\n{block}\n")] {
        let b = mk("label", &[up], &rules, json!({}));
        for c in [TV, PC] {
            for ok in ["ntp.example.com", "tw.pool.ntp.example.org", "alias.ntp.example.com"] {
                assert_eq!(ips(&ask(&b.r, c, ok, 1).await), real(), "{c} {ok}");
            }
            for no in ["www.example.com", "ntpx.example.com", "my-ntp.example.com"] {
                assert_eq!(ips(&ask(&b.r, c, no, 1).await), zero(), "{c} {no}");
            }
        }
        assert_eq!(ips(&ask(&b.r, "192.168.1.77", "www.example.com", 1).await), real(), "別台不受影響");
    }
}

#[tokio::test]
async fn dnsrewrite_answers() {
    let (up, n) = upstream(300).await;
    let rules = format!(
        "|nas.example.com^$dnsrewrite=192.168.1.2\n|nas.example.com^$dnsrewrite=192.168.1.3\n\
         ||old.example.com^$dnsrewrite=www.example.net\n||*^$client={TV},dnsrewrite=NXDOMAIN\n\
         @@||ok.example.com^$client={TV},dnsrewrite\n||empty.example.com^$dnsrewrite=NOERROR;;\n||no.example.com^$dnsrewrite=REFUSED\n"
    );
    let b = mk("rewrite", &[up], &rules, json!({}));
    b.r.querylog.configure(kuroshio::querylog::Config {
        keep: true,
        keep_cap: 100,
        keep_minutes: 10,
        temp_cap: 100,
        mark_max: 1,
        mark_recs: 10,
    });
    let m = ask(&b.r, PC, "nas.example.com", 1).await;
    assert_eq!(ips(&m), vec![Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 3)]);
    // 沒有 IPv6：空答案附 SOA，不去問上游
    let m = ask(&b.r, PC, "nas.example.com", 28).await;
    assert_eq!((m.rcode, m.answers.len(), m.authorities.len()), (0, 0, 1));
    // 改成另一個網域：CNAME，再接上目標的答案
    let m = ask(&b.r, PC, "old.example.com", 1).await;
    assert_eq!(m.answers[0].data, RData::Name("www.example.net".into()));
    assert_eq!(ips(&m), real());
    let asked = n.load(Ordering::SeqCst);
    assert_eq!(asked, 1, "只問目標");
    let blocked = || b.r.stats.summary()["today"]["blockedCustom"].as_u64().unwrap();
    assert_eq!(blocked(), 0, "有答案的改寫不算擋掉");
    // 整台回「不存在」，只留一個網站；別台不受影響
    let m = ask(&b.r, TV, "www.example.com", 1).await;
    assert_eq!((m.rcode, m.authorities[0].rtype), (3, rtype::SOA));
    assert_eq!(logic::negative_ttl(&m), 60, "跟 filter.blockedTtl 一樣");
    assert!(logic::blocked_by_ede(&m), "下游認得是上游擋的");
    assert_eq!(n.load(Ordering::SeqCst), asked);
    assert_eq!(ips(&ask(&b.r, TV, "ok.example.com", 1).await), real());
    assert_eq!(ips(&ask(&b.r, PC, "www.example.com", 1).await), real());
    let m = ask(&b.r, PC, "empty.example.com", 1).await;
    assert_eq!((m.rcode, m.answers.len(), m.authorities.len()), (0, 0, 1));
    assert_eq!(ask(&b.r, PC, "no.example.com", 1).await.rcode, 5);
    assert_eq!(blocked(), 3);
    // 查詢紀錄寫得出是哪一條規則
    let log = b.r.querylog.read(
        kuroshio::querylog::now(),
        kuroshio::querylog::Filter {
            limit: 100,
            ..Default::default()
        },
    );
    let text = log.to_string();
    assert!(text.contains("dnsrewrite=192.168.1.2"), "{text}");
}

/// `filter.blockingMode`：查詢名稱被擋、CNAME 被擋、快取命中都一致
#[tokio::test]
async fn blocking_mode_is_the_same_everywhere() {
    let (up, _) = upstream(300).await;
    let rules = "||ads.example.com^\n||cdn.example.net^\n";
    for (set, rcode, v4, v6) in [
        (json!({}), 0, Some("0.0.0.0"), 1),
        (json!({ "blockingMode": "nxdomain" }), 3, None, 0),
        (json!({ "blockingMode": "refused" }), 5, None, 0),
        (
            json!({ "blockingMode": "custom_ip", "blockingIpv4": "192.168.1.2" }),
            0,
            Some("192.168.1.2"),
            0,
        ),
        // 填錯：照預設
        (json!({ "blockingMode": "what" }), 0, Some("0.0.0.0"), 1),
        (json!({ "blockingMode": "custom_ip" }), 0, Some("0.0.0.0"), 1),
    ] {
        let b = mk("mode", &[up], rules, json!({ "filter": set }));
        for name in ["ads.example.com", "alias.example.com", "alias.example.com"] {
            let m = ask(&b.r, PC, name, 1).await;
            let want: Vec<Ipv4Addr> = v4.iter().map(|x| x.parse().unwrap()).collect();
            assert_eq!((m.rcode, ips(&m)), (rcode, want), "{set} {name}");
            assert_eq!(m.authorities.len(), usize::from(rcode == 3), "{set} {name}");
            assert!(logic::blocked_by_ede(&m), "{set} {name}：下游認得");
        }
        let m = ask(&b.r, PC, "ads.example.com", 28).await;
        assert_eq!((m.rcode, m.answers.len()), (rcode, v6), "{set} AAAA");
        assert_eq!(m.authorities.len(), usize::from(rcode != 5 && v6 == 0), "{set}：空答案附 SOA");
        let m = ask(&b.r, PC, "ads.example.com", 65).await;
        assert_eq!((m.answers.len(), m.authorities.len()), (0, usize::from(rcode != 5)), "{set} HTTPS");
    }
}

/// 上游的黑潮用各種方式回「被擋」：有別家的答案時下游都用別家的（要不要擋由下游自己決定）
#[tokio::test]
async fn upstream_block_is_recognised_in_every_mode() {
    async fn blocking_upstream(mode: logic::BlockMode) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((len, peer)) = s.recv_from(&mut buf).await {
                let q = Message::parse(&buf[..len]).unwrap();
                let r = logic::blocked_response_as(&q, mode, 60, logic::ede::FILTERED, "ads");
                let _ = s.send_to(&r.encode(), peer).await;
            }
        });
        addr
    }
    let (good, _) = upstream(300).await;
    for mode in [
        logic::BlockMode::Default,
        logic::BlockMode::NxDomain,
        logic::BlockMode::Refused,
        logic::BlockMode::CustomIp {
            v4: Some(Ipv4Addr::new(192, 0, 2, 66)),
            v6: None,
        },
    ] {
        let bad = blocking_upstream(mode).await;
        let b = mk("down", &[good], "", json!({}));
        let chain = kuroshio::upstream::Upstream::parse(&format!("udp://{bad}")).unwrap();
        b.r.upstreams.set_chain(Some(chain));
        assert_eq!(ips(&ask(&b.r, PC, "www.example.com", 1).await), real(), "{mode:?}");
    }
    // 公共 DNS（例如防惡意網站的）回「不存在」：就是不存在，不改用別家的答案
    let bad = blocking_upstream(logic::BlockMode::NxDomain).await;
    let b = mk("public", &[bad], "", json!({}));
    assert_eq!(ask(&b.r, PC, "www.example.com", 1).await.rcode, 3);
    assert_eq!(
        b.r.cache.lock().unwrap().peek("1|www.example.com").unwrap().class,
        logic::Class::NxDomain
    );
}

fn q(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// 規則檢查 API：指定裝置、會回什麼；逐行檢查自訂規則檔
#[tokio::test]
async fn check_apis() {
    let (up, _) = upstream(300).await;
    let dir = std::env::temp_dir().join(format!("kuroshio-rules-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    std::fs::write(
        dir.join("custom-rules.txt"),
        "||*^$client=客廳電視\n||tag.example.com^$ctag=device_pc\n||nas.example.com^$dnsrewrite=192.168.1.2\n||ads.example.com^\n\
         example.com##.banner\n||x.example.com^$client=沒有這台\n||y.example.com^$client=AA-BB-CC-DD-EE-FF\n",
    )
    .unwrap();
    let mut c = cfg(
        &dir,
        &[up],
        json!({ "filter": { "blockingMode": "nxdomain" }, "jobs": { "enabled": false } }),
    );
    c["filter"]["customRules"] = json!([dir.join("custom-rules.txt")]);
    c["clients"] = json!([
        { "name": "客廳電視", "ids": [TV, "aa:bb:cc:dd:ee:ff"], "tags": ["device_tv"] },
        { "name": "桌機", "ids": [PC], "tags": ["device_pc"] }
    ]);
    c["listen"]["plain"] = json!({ "binds": ["127.0.0.1"], "port": 0 });
    let s = kuroshio::app::start(&c).await.unwrap();
    let check = |p: &[(&str, &str)]| {
        let (st, p) = (s.state.clone(), q(p));
        async move { kuroshio::admin::route(&st, "/api/filter/check", &p).await.body }
    };
    let v = check(&[("name", "www.example.com")]).await;
    assert_eq!(
        (v["action"].as_str(), v["deviceRules"].as_bool()),
        (Some("none"), Some(true)),
        "{v}"
    );
    let v = check(&[("name", "www.example.com"), ("client", "客廳電視")]).await;
    assert_eq!(
        (v["action"].as_str(), v["client"]["name"].as_str()),
        (Some("block"), Some("客廳電視")),
        "{v}"
    );
    assert_eq!(
        (v["rule"].as_str(), v["answer"].as_str()),
        (Some("||*^$client=客廳電視"), Some("不存在（NXDOMAIN）"))
    );
    assert_eq!(check(&[("name", "www.example.com"), ("client", "桌機")]).await["action"], "none");
    assert_eq!(check(&[("name", "tag.example.com"), ("client", "桌機")]).await["action"], "block");
    // 用 MAC 指定
    let v = check(&[("name", "y.example.com"), ("client", "aa:bb:cc:dd:ee:ff")]).await;
    assert_eq!(v["action"], "block");
    let v = check(&[("name", "nas.example.com"), ("client", PC)]).await;
    assert_eq!(
        (v["action"].as_str(), v["answer"].as_str()),
        (Some("rewrite"), Some("192.168.1.2")),
        "{v}"
    );
    let v = check(&[("name", "nas.example.com"), ("type", "AAAA")]).await;
    assert!(v["answer"].as_str().unwrap().contains("空答案"), "{v}");
    let bad = kuroshio::admin::route(&s.state, "/api/filter/check", &q(&[("name", "a.example.com"), ("client", "冰箱")])).await;
    assert_eq!(bad.code, 400);
    // 逐行檢查
    let v = kuroshio::admin::route(&s.state, "/api/filter/rules-check", &q(&[])).await.body;
    assert_eq!((v["errors"].as_u64(), v["warnings"].as_u64()), (Some(1), Some(1)), "{v}");
    let lines: Vec<u64> = v["files"][0]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [5, 6]);
    assert!(s.state.filter.as_ref().unwrap().needs_mac());
    let mac = s.state.resolver.clients.get().unwrap().status_json()["mac"].clone();
    assert_eq!(mac["active"], mac["supported"], "規則用到 MAC：開始讀鄰居表");
    let st = kuroshio::admin::route(&s.state, "/api/status", &q(&[])).await.body;
    assert_eq!(
        st["filter"]["customRules"],
        json!({ "extra": 5, "device": 4, "skipped": 0, "dropped": 0 })
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 沒有裝置規則時不走逐裝置的判斷；規則改掉之後跟著變
#[tokio::test]
async fn device_flag_follows_the_file() {
    use kuroshio::resolver::FilterCheck;
    let (up, _) = upstream(300).await;
    let b = mk("flag", &[up], "||a.example.com^\n||b.example.com^$dnsrewrite=NXDOMAIN\n", json!({}));
    assert!(!b.f.device_rules() && !b.f.needs_mac());
    std::fs::write(b.dir.join("custom-rules.txt"), format!("||*^$client={TV}\n")).unwrap();
    b.f.reload_custom(true);
    assert!(b.f.device_rules());
}
