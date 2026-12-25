//! AdGuard Home 的規則寫法（3.7.0）：官方文件「DNS filtering rules syntax」的範例逐條對照。
//! 網域與 IP 換成文件用的（`example.*`、`192.0.2.0/24`、`2001:db8::/32`、`192.168.x.x`）。

use kuroshio_filter::{Action, BuildOptions, Category, ClientRef, Filter, FilterBuilder, ListSpec, MatchKind, TierKind};
use kuroshio_proto::message::RData;

const A: u16 = 1;
const CNAME: u16 = 5;
const PTR: u16 = 12;
const AAAA: u16 = 28;

fn custom(rules: &str) -> Filter {
    let mut b = FilterBuilder::new(BuildOptions::default());
    b.add_custom(rules.as_bytes());
    b.finish()
}

fn with_list(rules: &str, list: &str) -> Filter {
    let mut b = FilterBuilder::new(BuildOptions::default());
    b.add_custom(rules.as_bytes());
    b.add_list(ListSpec::new("清單", Category::Ads), list.as_bytes()).unwrap();
    b.finish()
}

struct Dev {
    ip: &'static str,
    mac: Option<[u8; 6]>,
    name: Option<&'static str>,
    tags: Vec<String>,
}

fn ip(ip: &'static str) -> Dev {
    Dev {
        ip,
        mac: None,
        name: None,
        tags: vec![],
    }
}
fn named(name: &'static str) -> Dev {
    Dev {
        name: Some(name),
        ..ip("192.168.1.99")
    }
}
fn tagged(t: &str) -> Dev {
    Dev {
        tags: vec![t.into()],
        ..ip("192.168.1.99")
    }
}

/// block / allow / rewrite / none
fn on(f: &Filter, name: &str, t: u16, d: &Dev) -> &'static str {
    let c = ClientRef {
        ip: d.ip.parse().unwrap(),
        mac: d.mac,
        name: d.name,
        tags: &d.tags,
    };
    act(f.check_client(name, t, &c).map(|v| v.action))
}
fn act(a: Option<Action>) -> &'static str {
    match a {
        Some(Action::Block) => "block",
        Some(Action::Allow) => "allow",
        Some(Action::Rewrite) => "rewrite",
        None => "none",
    }
}
fn any(f: &Filter, name: &str, t: u16) -> &'static str {
    act(f.check(name, t).map(|v| v.action))
}

#[test]
fn basic_examples() {
    let f = custom("||example.org^");
    assert_eq!((any(&f, "example.org", A), any(&f, "a.example.org", A)), ("block", "block"));
    let f = custom("||example.net^\n@@||example.org^");
    assert_eq!(any(&f, "example.org", A), "allow");
    let f = custom("example.org\n0.0.0.0 example.com\nexample.net # 這也是註解");
    for n in ["example.org", "example.com", "example.net"] {
        assert_eq!(any(&f, n, A), "block", "{n}");
    }
    let f = custom("/example.*/");
    assert_eq!(any(&f, "my.example.org", A), "block");
}

#[test]
fn client() {
    let f = custom("@@||*^$client=192.168.0.1");
    assert_eq!(on(&f, "any.example.net", A, &ip("192.168.0.1")), "allow");
    assert_eq!(on(&f, "any.example.net", A, &ip("192.168.0.2")), "none");
    // 三種跳脫寫法
    let f = custom("||example.org^$client='Frank\\'s laptop'");
    assert_eq!(on(&f, "example.org", A, &named("Frank's laptop")), "block");
    assert_eq!(on(&f, "example.org", A, &named("Frank")), "none");
    let f = custom(r"||example.org^$client=~'Mary\'s\, John\'s\, and Boris\'s laptops'");
    assert_eq!(on(&f, "example.org", A, &named("Mary's, John's, and Boris's laptops")), "none");
    assert_eq!(on(&f, "example.org", A, &named("Frank's laptop")), "block");
    let f = custom("||example.org^$client=~Mom|~Dad|Kids");
    assert_eq!(on(&f, "example.org", A, &named("Kids")), "block");
    assert_eq!(on(&f, "example.org", A, &named("Mom")), "none");
    let f = custom("||example.org^$client=192.168.0.0/24");
    assert_eq!(on(&f, "example.org", A, &ip("192.168.0.77")), "block");
    assert_eq!(on(&f, "example.org", A, &ip("192.168.1.77")), "none");
    // MAC
    let f = custom("||*^$client=aa:bb:cc:dd:ee:ff");
    let d = Dev {
        mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        ..ip("192.168.1.3")
    };
    assert_eq!(on(&f, "example.org", A, &d), "block");
    assert_eq!(on(&f, "example.org", A, &ip("192.168.1.3")), "none");
}

#[test]
fn ctag() {
    let f = custom("||example.org^$ctag=device_pc|device_phone");
    assert_eq!(on(&f, "example.org", A, &tagged("device_pc")), "block");
    assert_eq!(on(&f, "example.org", A, &tagged("device_tv")), "none");
    let f = custom("||example.org^$ctag=~device_phone");
    assert_eq!(on(&f, "example.org", A, &tagged("device_phone")), "none");
    assert_eq!(on(&f, "example.org", A, &tagged("device_pc")), "block");
    // 沒有裝置資訊的判定（寫共用快取）：連 `~` 的也不套用
    assert_eq!(any(&f, "example.org", A), "none");
    assert!(f.has_device_rules());
}

#[test]
fn denyallow() {
    let f = custom("*$denyallow=com|net");
    assert_eq!(any(&f, "example.org", A), "block");
    assert_eq!((any(&f, "example.com", A), any(&f, "a.example.net", A)), ("none", "none"));
    let f = custom("@@*$denyallow=com|net");
    assert_eq!((any(&f, "example.org", A), any(&f, "example.com", A)), ("allow", "none"));
    let f = custom("||example.org^$denyallow=sub.example.org");
    assert_eq!(any(&f, "example.org", A), "block");
    assert_eq!((any(&f, "sub.example.org", A), any(&f, "a.sub.example.org", A)), ("none", "none"));
    assert!(!f.has_device_rules());
}

#[test]
fn dnstype() {
    let f = custom("||example.org^$dnstype=AAAA");
    assert_eq!((any(&f, "example.org", AAAA), any(&f, "example.org", A)), ("block", "none"));
    let f = custom("||example.org^$dnstype=~A|~CNAME");
    assert_eq!((any(&f, "example.org", A), any(&f, "example.org", AAAA)), ("none", "block"));
    // 官方範例 `$dnstype=~CNAME`：直接問會擋，別的網域的 CNAME 指過來不擋
    let f = custom("||example.org^$dnstype=~CNAME");
    assert_eq!(any(&f, "example.org", A), "block");
    assert!(f.check_target("example.org", A, None).is_none());
    // 沒提到 CNAME 的照查詢類型
    let f = custom("||example.org^$dnstype=AAAA");
    assert!(f.check_target("example.org", AAAA, None).is_some());
    let f = custom("*$dnstype=AAAA");
    assert_eq!((any(&f, "x.example.com", AAAA), any(&f, "x.example.com", A)), ("block", "none"));
}

/// 改寫的結果：（回應碼, 記錄, CNAME）
fn rw(f: &Filter, name: &str) -> (u16, Vec<(u16, RData)>, Option<String>) {
    let v = f.check(name, A).unwrap_or_else(|| panic!("{name} 沒有命中"));
    assert_eq!(v.action, Action::Rewrite);
    let r = v.rewrite.as_deref().unwrap().clone();
    (r.rcode, r.records, r.cname)
}
fn a(ip: &str) -> (u16, RData) {
    (A, RData::A(ip.parse().unwrap()))
}

#[test]
fn dnsrewrite_examples() {
    let f = custom("||4.3.2.1.in-addr.arpa^$dnsrewrite=NOERROR;PTR;example.net.");
    assert_eq!(
        rw(&f, "4.3.2.1.in-addr.arpa"),
        (0, vec![(PTR, RData::Name("example.net".into()))], None)
    );
    let f = custom("||example.com^$dnsrewrite=NOERROR;A;192.0.2.4");
    assert_eq!(rw(&f, "a.example.com"), (0, vec![a("192.0.2.4")], None));
    // 兩條合併
    let f = custom("|example.com^$dnsrewrite=192.0.2.4\n|example.com^$dnsrewrite=192.0.2.5\n|example.com^$dnsrewrite=2001:db8::1");
    assert_eq!(rw(&f, "example.com").1.len(), 3);
    assert_eq!(any(&f, "a.example.com", A), "none", "|example.com^ 只有網域本身");
    let f = custom("||example.com^$dnsrewrite=example.org");
    assert_eq!(rw(&f, "example.com").2.as_deref(), Some("example.org"));
    // CNAME 遇到就用它；回應碼也是
    let f = custom("||example.com^$dnsrewrite=192.0.2.4\n||example.com^$dnsrewrite=example.org");
    assert_eq!(rw(&f, "example.com").2.as_deref(), Some("example.org"));
    let f = custom("||example.com^$dnsrewrite=192.0.2.4\n||example.com^$dnsrewrite=REFUSED");
    assert_eq!(rw(&f, "example.com").0, 5);
    // 指到自己：等於沒有改寫，其他規則照看
    let f = custom("||example.com^$dnsrewrite=www.example.com");
    assert_eq!(any(&f, "www.example.com", A), "none");
    assert_eq!(any(&f, "example.com", A), "rewrite");
    // 官方範例：AAAA 一律空答案，除了 example.org
    let f = custom("$dnstype=AAAA,denyallow=example.org,dnsrewrite=NOERROR;;");
    let v = f.check("example.com", AAAA).unwrap();
    assert_eq!(*v.rewrite.unwrap(), Default::default());
    assert_eq!((any(&f, "example.org", AAAA), any(&f, "example.com", A)), ("none", "none"));
}

#[test]
fn dnsrewrite_exceptions() {
    // 沒有值的例外：取消全部
    let f = custom("||example.com^$dnsrewrite=192.0.2.4\n||example.com^$dnsrewrite=192.0.2.5\n@@||example.com^$dnsrewrite");
    assert_eq!(any(&f, "example.com", A), "none");
    // 有值的例外：只取消相同的
    let f = custom("||example.com^$dnsrewrite=192.0.2.4\n||example.com^$dnsrewrite=192.0.2.5\n@@||example.com^$dnsrewrite=192.0.2.4");
    assert_eq!(rw(&f, "example.com").1, vec![a("192.0.2.5")]);
    // 一般的例外不影響改寫
    let f = custom("||example.com^$dnsrewrite=192.0.2.4\n@@||example.com^");
    assert_eq!(any(&f, "example.com", A), "rewrite");
    // $important 的改寫只有帶 $important 的例外取消得了
    let f = custom("||example.com^$dnsrewrite=192.0.2.4,important\n@@||example.com^$dnsrewrite");
    assert_eq!(any(&f, "example.com", A), "rewrite");
    let f = custom("||example.com^$dnsrewrite=192.0.2.4,important\n@@||example.com^$dnsrewrite,important");
    assert_eq!(any(&f, "example.com", A), "none");
    // 改寫先於封鎖
    let f = custom("||example.com^$important\n||example.com^$dnsrewrite=192.0.2.4");
    assert_eq!(any(&f, "example.com", A), "rewrite");
    // 取消之後，其他規則照看
    let f = custom("||example.com^\n||example.com^$dnsrewrite=192.0.2.4\n@@||example.com^$dnsrewrite");
    assert_eq!(any(&f, "example.com", A), "block");
}

#[test]
fn important_and_badfilter() {
    let tv = ip("192.168.1.50");
    let f = custom("||example.org^$client=192.168.1.50,important\n@@||example.org^");
    assert_eq!(on(&f, "example.org", A, &tv), "block");
    let f = custom("||example.org^$client=192.168.1.50,important\n@@||example.org^$important");
    assert_eq!(on(&f, "example.org", A, &tv), "allow");
    // $badfilter：修飾詞順序不影響
    let f = custom(
        "||example.org^$client=192.168.1.50,important\n||example.org^$important,badfilter,client=192.168.1.50\n\
         ||example.com^$dnsrewrite=192.0.2.4\n||example.com^$dnsrewrite=192.0.2.4,badfilter\n||*^\n||*^$badfilter\n",
    );
    assert_eq!((on(&f, "example.org", A, &tv), any(&f, "example.com", A)), ("none", "none"));
    assert_eq!((f.stats().badfilter_removed, f.stats().custom), (3, 0));
    // 不同裝置的不會被取消
    let f = custom("||example.org^$client=192.168.1.50\n||example.org^$client=192.168.1.51,badfilter");
    assert_eq!(on(&f, "example.org", A, &tv), "block");
}

/// 文件裡的四個用法：整台擋、整台擋但回不存在、整台擋只留一個網站、只擋某台的某個網站
#[test]
fn whole_device() {
    let (tv, pc) = (ip("192.168.1.50"), ip("192.168.1.10"));
    let f = custom("||*^$client=192.168.1.50");
    assert_eq!(
        (on(&f, "a.example.com", A, &tv), on(&f, "a.example.com", A, &pc)),
        ("block", "none")
    );
    let v = f.check_client(
        "a.example.com",
        A,
        &ClientRef {
            ip: "192.168.1.50".parse().unwrap(),
            mac: None,
            name: None,
            tags: &[],
        },
    );
    let v = v.unwrap();
    assert_eq!(
        (v.tier, v.kind, v.rule().as_ref()),
        (TierKind::Custom, MatchKind::Pattern, "||*^$client=192.168.1.50")
    );
    let f = custom("||*^$client=192.168.1.50,dnsrewrite=NXDOMAIN");
    assert_eq!(
        (on(&f, "a.example.com", A, &tv), on(&f, "a.example.com", A, &pc)),
        ("rewrite", "none")
    );
    let f = custom("||*^$client=192.168.1.50\n@@||example.com^$client=192.168.1.50");
    assert_eq!((on(&f, "a.example.com", A, &tv), on(&f, "example.net", A, &tv)), ("allow", "block"));
    let f = custom("||*^$client=192.168.1.50,denyallow=example.com");
    assert_eq!((on(&f, "a.example.com", A, &tv), on(&f, "example.net", A, &tv)), ("none", "block"));
    let f = custom("||*^$client=192.168.1.50,dnsrewrite=NXDOMAIN\n@@||example.com^$client=192.168.1.50,dnsrewrite");
    assert_eq!(
        (on(&f, "a.example.com", A, &tv), on(&f, "example.net", A, &tv)),
        ("none", "rewrite")
    );
    let f = custom("||video.example.com^$client=192.168.1.50");
    assert_eq!(
        (
            on(&f, "video.example.com", A, &tv),
            on(&f, "video.example.com", A, &pc),
            on(&f, "example.com", A, &tv)
        ),
        ("block", "none", "none")
    );
}

/// 訂閱清單不能改寫答案、不能指定裝置、不能用這幾個修飾詞
#[test]
fn lists_cannot_use_them() {
    let rules = "||a.example.com^$dnsrewrite=192.0.2.66\n||b.example.com^$client=192.168.1.50\n||c.example.com^$ctag=device_pc\n\
                 *$denyallow=com\n@@||*^$client=192.168.1.50\n||d.example.com^\n";
    let f = with_list("", rules);
    let tv = Dev {
        tags: vec!["device_pc".into()],
        ..ip("192.168.1.50")
    };
    for n in ["a.example.com", "b.example.com", "c.example.com", "x.example.org"] {
        assert_eq!((on(&f, n, A, &tv), any(&f, n, A)), ("none", "none"), "{n}");
    }
    assert_eq!(on(&f, "d.example.com", A, &tv), "block");
    assert!(!f.has_device_rules());
    let s = f.stats();
    assert_eq!((s.skipped, s.lists, s.custom_extra), (5, 1, 0), "整條略過，照舊計數");
}

#[test]
fn hosts_never_give_an_ip() {
    let f = custom("192.168.1.2 nas.example.com");
    let v = f.check("nas.example.com", A).unwrap();
    assert_eq!((v.action, v.rewrite.is_none()), (Action::Block, true));
}

/// 沒有裝置的判定（寫共用快取用）不受裝置規則影響；CNAME 目標不看改寫
#[test]
fn shared_and_target_checks() {
    let f = with_list(
        "||cdn.example.net^$client=192.168.1.50\n||t.example.net^$dnsrewrite=192.0.2.4\n@@||ads.example.com^$client=192.168.1.10",
        "||ads.example.com^\n",
    );
    assert_eq!(any(&f, "cdn.example.net", A), "none");
    assert!(f.check_target("cdn.example.net", A, None).is_none());
    assert!(f.check_target("t.example.net", A, None).is_none());
    assert_eq!(any(&f, "ads.example.com", A), "block", "只放行某一台：別台與共用的照擋");
    assert_eq!(on(&f, "ads.example.com", A, &ip("192.168.1.10")), "allow");
    let tv = ["x".to_string()];
    let c = ClientRef {
        ip: "192.168.1.50".parse().unwrap(),
        mac: None,
        name: None,
        tags: &tv,
    };
    assert!(f.check_target("cdn.example.net", A, Some(&c)).unwrap().is_block());
    assert_eq!(f.check_target("cdn.example.net", CNAME, Some(&c)).unwrap().action, Action::Block);
}

#[test]
fn caps_and_reset() {
    let n = kuroshio_filter::MAX_CUSTOM_SCAN;
    let many: String = (0..n + 3).map(|i| format!("/^[ab]{{{}}}$/\n", i % 900 + 1)).collect();
    let f = custom(&many);
    assert_eq!((f.stats().custom, f.stats().custom_dropped), (n as u64, 3));
    // 指定網域的不佔逐條比對的額度
    let many: String = (0..n + 3).map(|i| format!("||a{i}.example.com^$client=192.168.1.5\n")).collect();
    let f = custom(&many);
    assert_eq!((f.stats().custom_extra, f.stats().custom_dropped), (n as u64 + 3, 0));
    let mut b = FilterBuilder::new(BuildOptions::default());
    let mut w = b.custom();
    w.feed(b"||*^$client=192.168.1.5\n||example.com^$dnsrewrite=192.0.2.1,badfilter\n");
    w.reset();
    w.feed(b"||example.com^$dnsrewrite=192.0.2.1\n");
    w.end();
    let f = b.finish();
    assert_eq!((f.stats().custom_extra, any(&f, "example.com", A)), (1, "rewrite"));
    assert_eq!(on(&f, "example.net", A, &ip("192.168.1.5")), "none");
}

/// 內建的自訂規則檔：全部有效、不會走到擴充
#[test]
fn default_custom_rules_are_clean() {
    let text = include_str!("../../../rules/default-custom-rules.txt");
    let r = kuroshio_filter::lint(text, None);
    assert_eq!((r.errors, r.warnings), (0, 0), "{:#?}", r.issues);
    assert_eq!(custom(text).stats().custom_extra, 0);
}
