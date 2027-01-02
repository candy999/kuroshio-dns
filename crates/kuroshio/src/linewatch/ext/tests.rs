use super::atlas::Sample;
use super::formats::*;
use super::*;
use std::collections::BTreeMap;

pub fn sample_path(f: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/linewatch")
        .join(f)
}

fn sample(f: &str) -> Vec<u8> {
    std::fs::read(sample_path(f)).unwrap()
}

fn source(id: &str) -> Source {
    sources::builtin().into_iter().find(|s| s.id == id).unwrap()
}

/// 2027-01-01 18:00（UTC），樣本是這一天抓的
const NOW: u64 = 1_798_826_400;

/// 整份一次、一個位元組一個位元組，結果要一樣
fn read(id: &str, d: &[u8], now: u64) -> anyhow::Result<Reading> {
    let s = source(id);
    let a = parse_bytes(status_parser(&s, now), d)?;
    let mut p = status_parser(&s, now);
    for c in d.chunks(1) {
        if p.feed(c)? == Flow::Stop {
            break;
        }
    }
    assert_eq!(p.finish()?, a);
    match a {
        Out::Status(r) => Ok(r),
        o => panic!("{o:?}"),
    }
}

// ---- 解析 ----

#[test]
fn status_json_parsed() {
    let r = read("cloudflare", &sample("status-cloudflare.json"), NOW).unwrap();
    assert_eq!((r.state, r.text.as_str()), (State::Minor, "Partially Degraded Service"));
    assert_eq!(r.updated_at, "2027-01-01T17:13:14.748Z");
    let r = read("openai", &sample("status-openai.json"), NOW).unwrap();
    assert_eq!(r.state, State::Ok);
    for bad in [
        "",
        "{}",
        "<html>",
        r#"{"status":{"indicator":"weird"}}"#,
        r#"{"status":{"indicator":"none"}"#,
    ] {
        assert!(read("github", bad.as_bytes(), NOW).is_err(), "{bad}");
    }
}

fn pops(id: &str, d: &[u8]) -> Vec<Pop> {
    match parse_bytes(components(source(id).pop_list()), d).unwrap() {
        Out::Pops(p) => p,
        o => panic!("{o:?}"),
    }
}

#[test]
fn components_stream_keeps_only_wanted_and_caps_16() {
    let p = pops("cloudflare", &sample("components.json"));
    assert_eq!(p.len(), 10);
    let hkg = p.iter().find(|x| x.code == "HKG").unwrap();
    assert_eq!((hkg.state, hkg.since), (State::Maint, parse_iso("2026-12-21T21:34:53.018Z")));
    assert!(p
        .iter()
        .filter(|x| !matches!(x.code.as_str(), "HKG" | "MNL"))
        .all(|x| x.state == State::Ok));
    let p = pops("imperva", &sample("components-imperva.json"));
    assert_eq!(p.len(), 7, "{p:?}");

    let many: Vec<Value> = (0..40)
        .map(|i| json!({"name": format!("x ({i:02})"), "status": "major_outage"}))
        .collect();
    let want = (0..40).map(|i| (format!("P{i}"), format!("({i:02})"))).collect();
    let d = json!({ "components": many }).to_string();
    let Out::Pops(p) = parse_bytes(components(want), d.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!((p.len(), p[0].state), (POPS_MAX, State::Critical));
    assert!(parse_bytes(components(vec![]), b"{}").is_err());
}

#[test]
fn unresolved_incidents_parsed() {
    let Out::Incidents(i) = parse_bytes(incidents(), &sample("unresolved.json")).unwrap() else {
        panic!()
    };
    assert_eq!(i.len(), 2);
    assert_eq!(i[0].title, "Elevated R2 Latency");
    assert_eq!(i[0].since, parse_iso("2027-01-01T17:12:57Z"));
}

#[test]
fn aws_utf16_events() {
    // 實測的兩件大範圍事件在中東、還沒結束；牽連到的 CloudFront 已經恢復（`current` 是 0），鄰近機房沒事
    let r = read("aws", &sample("aws.bin"), NOW).unwrap();
    assert_eq!((r.state, r.incidents.len(), r.pops.len()), (State::Ok, 0, 6));
    assert!(r.pops.iter().all(|p| p.state == State::Ok));
    let enc = |v: Value| -> Vec<u8> { v.to_string().encode_utf16().flat_map(u16::to_be_bytes).collect() };
    assert_eq!(read("aws", &enc(json!([])), NOW).unwrap().state, State::Ok, "空的就是正常");
    let t = String::from_utf16_lossy(
        &sample("aws.bin")
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    assert!(t.contains(r#""cloudfront":{"service_name":"Amazon CloudFront","current":"0""#));
    let ev = json!([
        { "date": "1798800000", "arn": "arn:aws:health:ap-northeast-1::event/EC2/x", "status": "3", "service": "ec2-ap-northeast-1",
          "summary": "Increased Error Rates", "impacted_services": { "cloudfront": { "current": "1" }, "ec2": { "current": "3" } } },
        { "date": "1798800100", "arn": "arn:aws:health:global::event/CLOUDFRONT/y", "status": "3", "service": "cloudfront", "summary": "DNS" },
    ]);
    let r = read("aws", &enc(ev), NOW).unwrap();
    assert_eq!((r.state, r.incidents.len()), (State::Major, 2));
    assert_eq!(r.text, "Increased Error Rates");
    let tokyo = r.pops.iter().find(|p| p.code == "NRT").unwrap();
    assert_eq!((tokyo.state, tokyo.since), (State::Major, Some(1_798_800_000)));
    assert_eq!(r.pops.iter().filter(|p| p.state == State::Ok).count(), 5);
}

#[test]
fn google_reads_only_recent_open_incidents() {
    // 樣本最新的一件是 10 月、已經結束：看到第一個 begin 就停
    let s = source("gcp");
    let mut p = status_parser(&s, NOW);
    assert_eq!(p.feed(&sample("gcp.json")[..300]).unwrap(), Flow::Stop);
    assert!(matches!(p.finish().unwrap(), Out::Status(r) if r.state == State::Ok));
    assert_eq!(read("gws", &sample("gws.json"), NOW).unwrap().state, State::Ok);

    // 把樣本的時間點拉回事件進行中，並拿掉結束時間
    let now = parse_iso("2026-10-20T10:00:00Z").unwrap();
    let mut v: Value = serde_json::from_slice(&sample("gcp.json")).unwrap();
    v[0].as_object_mut().unwrap().remove("end");
    let r = read("gcp", v.to_string().as_bytes(), now).unwrap();
    assert_eq!(r.state, State::Minor);
    assert!(r.text.starts_with("Multiple services were experiencing"), "{}", r.text);
    // 跟 CDN 無關的產品不算
    v[0]["affected_products"] = json!([{ "title": "BigQuery" }]);
    assert_eq!(read("gcp", v.to_string().as_bytes(), now).unwrap().state, State::Ok);

    let now = parse_iso("2026-12-05T00:00:00Z").unwrap();
    let mut v: Value = serde_json::from_slice(&sample("gws.json")).unwrap();
    v[0]["end"] = Value::Null;
    let r = read("gws", v.to_string().as_bytes(), now).unwrap();
    // 只是說明（SERVICE_INFORMATION）：列出來，不算異常
    assert_eq!(r.state, State::Ok);
    assert_eq!(
        r.incidents[0].title,
        "ChromeOS customers are experiencing issues installing version-pinned apps and extensions."
    );
    v[0]["status_impact"] = json!("SERVICE_OUTAGE");
    assert_eq!(read("gws", v.to_string().as_bytes(), now).unwrap().state, State::Major);
    assert_eq!(read("gws", b"[]", now).unwrap().state, State::Ok);
    assert!(read("gws", b"{}x", now).is_err());
}

#[test]
fn azure_rss() {
    let d = String::from_utf8(sample("azure.xml")).unwrap();
    assert_eq!(read("azure", d.as_bytes(), NOW).unwrap().state, State::Ok);
    let item = "<item><title><![CDATA[Front Door & CDN]]></title><pubDate>Fri, 01 Jan 2027 17:42:00 Z</pubDate></item><item><title>A &amp; B</title></item>";
    let r = read("azure", d.replace("</channel>", &format!("{item}</channel>")).as_bytes(), NOW).unwrap();
    assert_eq!((r.state, r.text.as_str()), (State::Minor, "Front Door & CDN"));
    assert_eq!(r.incidents[0].since, parse_iso("2027-01-01T17:42:00Z"));
    assert_eq!(r.incidents[1].title, "A & B");
    assert!(read("azure", b"<html>sorry</html>", NOW).is_err());
    assert!(
        read("azure", d.replace("</channel>", "").as_bytes(), NOW).is_err(),
        "斷在中間不能當成正常"
    );
}

#[test]
fn gcore_instatus() {
    let r = read("gcore", &sample("gcore.json"), NOW).unwrap();
    assert_eq!((r.state, r.incidents.len()), (State::Ok, 0), "還沒開始的維護不算");
    let mut v: Value = serde_json::from_slice(&sample("gcore.json")).unwrap();
    v["page"]["status"] = json!("HASISSUES");
    v["activeIncidents"] = json!([{ "name": "CDN errors", "started": "2027-01-01T10:00:00.000Z", "impact": "MAJOROUTAGE" }]);
    let r = read("gcore", v.to_string().as_bytes(), NOW).unwrap();
    assert_eq!((r.state, r.text.as_str()), (State::Major, "CDN errors"));
    v["page"]["status"] = json!("UNDERMAINTENANCE");
    assert_eq!(read("gcore", v.to_string().as_bytes(), NOW).unwrap().state, State::Maint);
    assert!(read("gcore", b"{\"page\":{}}", NOW).is_err());
}

#[test]
fn apple_events() {
    let d = sample("apple.json");
    assert_eq!(read("apple", &d, NOW).unwrap().state, State::Ok, "已經結束的不算");
    let mut v: Value = serde_json::from_slice(&d).unwrap();
    let svc = v["services"].as_array_mut().unwrap();
    let ev = svc.iter_mut().find(|s| s["events"][0].is_object()).unwrap();
    ev["events"][0]["epochEndDate"] = Value::Null;
    ev["events"][0]["eventStatus"] = json!("ongoing");
    let r = read("apple", v.to_string().as_bytes(), NOW).unwrap();
    assert_eq!(r.state, State::Minor, "部分使用者");
    assert_eq!(r.text, "Subscription Purchase：This service may have been slow or unavailable.");
    assert_eq!(r.incidents[0].since, Some(1_798_732_800));
}

#[test]
fn atlas_samples_parsed_and_private_fields_never_stored() {
    let Out::Probes(ids) = parse_bytes(probes(), &sample("probes.json")).unwrap() else {
        panic!()
    };
    assert_eq!(ids, [101, 102, 103, 104, 105, 106, 107, 108]);
    let d = sample("atlas-1013.json");
    let Out::Latest(v) = parse_bytes(latest(), &d).unwrap() else {
        panic!()
    };
    assert_eq!(v.len(), 6);
    assert_eq!(
        v[0],
        Sample {
            probe: 101,
            ms: Some(5.819941),
            at: 1_798_825_336
        }
    );
    // 樣本裡有 from／src_addr；讀出來的東西裡沒有
    assert!(String::from_utf8_lossy(&d).contains("192.0.2.101"));
    assert!(!format!("{v:?}").contains("192.0.2"));
}

#[test]
fn untrusted_text_truncated_and_control_chars_removed() {
    assert_eq!(clean("a\u{0}b\r\n\tc \u{202E}d\u{200B}e"), "a b c d e");
    let long = clean(&"好".repeat(500));
    assert_eq!(long.chars().count(), TEXT_MAX);
    assert!(long.ends_with('…'));
    assert_eq!(
        clean("DNS 192.0.2.1:53, (2001:db8::1) 198.51.100.7. v1.2 12:30 UTC"),
        "DNS （位址）, (（位址）) （位址） v1.2 12:30 UTC"
    );
    assert_eq!(clean("<b>x</b>"), "<b>x</b>", "標籤原樣給，前端用 textContent");
}

#[test]
fn times_parsed() {
    assert_eq!(parse_iso("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_iso("2027-01-01T09:04:28.773-08:00"), parse_iso("2027-01-01T17:04:28Z"));
    assert_eq!(parse_iso("2024-02-29T12:00:00+00:00"), Some(1_709_208_000));
    for bad in [
        "",
        "2027-01-01",
        "x-01-01T00:00:00Z",
        "2027-13-01T00:00:00Z",
        "2027-01-01T25:00:00Z",
        "1969-01-01T00:00:00Z",
    ] {
        assert_eq!(parse_iso(bad), None, "{bad}");
    }
}

#[test]
fn builtin_sources_are_complete() {
    let v = sources::builtin();
    let cdn: Vec<&Source> = v.iter().filter(|s| s.kind == Kind::Cdn).collect();
    assert_eq!((cdn.len(), v.len() - cdn.len()), (11, 32));
    for s in &cdn {
        if let Some(p) = &s.provider {
            assert!(kuroshio_cdn::providers::PROVIDERS.iter().any(|x| x.name == p), "{p}");
        }
        assert!(s.pops.len() <= POPS_MAX);
    }
    for s in v.iter().filter(|s| s.kind == Kind::Svc) {
        assert!(!s.hosts.is_empty(), "{}", s.id);
        assert!(s
            .hosts
            .iter()
            .all(|h| h.contains('.') && !h.contains('/') && *h == h.to_lowercase()));
    }
    let hosts: Vec<&String> = v.iter().flat_map(|s| &s.hosts).collect();
    let set: std::collections::HashSet<_> = hosts.iter().collect();
    assert_eq!(set.len(), hosts.len(), "同一個網域只屬於一個服務");
    // 資料目錄沒有檔案、檔案壞掉都用內建的
    let dir = std::env::temp_dir().join(format!("kuroshio-lw-src-{}", std::process::id()));
    assert_eq!(sources::load(&dir).len(), v.len());
    std::fs::create_dir_all(dir.join("linewatch")).unwrap();
    std::fs::write(dir.join("linewatch/sources.json"), "{").unwrap();
    assert_eq!(sources::load(&dir).len(), v.len());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- 排程（假的抓取器、假的時間） ----

type Reply = Box<dyn Fn(&str, &Validators) -> (Got, Vec<u8>) + Send + Sync>;

struct Fake {
    log: Mutex<Vec<(u64, String)>>,
    now: Mutex<u64>,
    reply: Mutex<Reply>,
    /// 實際交給解析器的位元組
    sent: Mutex<u64>,
}

impl Fetcher for Fake {
    fn fetch<'a>(&'a self, req: Req<'a>, sink: Sink<'a>) -> BoxFut<'a, Got> {
        self.log.lock().unwrap().push((*self.now.lock().unwrap(), req.url.to_string()));
        let (got, body) = (self.reply.lock().unwrap())(req.url, req.validators);
        for c in body.chunks(1000) {
            *self.sent.lock().unwrap() += c.len() as u64;
            if sink(c) == Flow::Stop {
                break;
            }
        }
        Box::pin(async move { got })
    }
}

fn etag(t: &str) -> Got {
    Got::Done(Validators {
        etag: Some(t.into()),
        last_modified: None,
    })
}

fn http(status: u16) -> (Got, Vec<u8>) {
    let f = Fail::Http { status, retry_after: None };
    (Got::Failed(f, format!("HTTP {status}")), vec![])
}

fn net_down() -> (Got, Vec<u8>) {
    (Got::Failed(Fail::Net, "連線逾時".into()), vec![])
}

/// 每個來源都正常；Atlas 的時間跟著 `now`
fn healthy(now: u64) -> impl Fn(&str, &Validators) -> (Got, Vec<u8>) {
    move |u: &str, _: &Validators| {
        let f = match u {
            _ if u.contains("/probes/") => "probes.json",
            _ if u.contains("/measurements/") => {
                let m: u32 = u.split('/').nth(6).unwrap().parse().unwrap();
                let base = match m {
                    1012 | 1015 => 32.0,
                    1005 | 1009 => 34.0,
                    1011 => 149.0,
                    _ => 4.0,
                };
                let v: Vec<Value> = (101..107)
                    .map(|p| json!({ "prb_id": p, "min": base + (p - 101) as f32, "timestamp": now - 100, "from": "192.0.2.9" }))
                    .collect();
                return (etag("a"), json!(v).to_string().into_bytes());
            }
            _ if u.contains("status.json") => "status-openai.json",
            _ if u.contains("components.json") && u.contains("imperva") => "components-imperva.json",
            _ if u.contains("components.json") => "components.json",
            _ if u.contains("unresolved.json") => "unresolved.json",
            _ if u.contains("aws") => "aws.bin",
            _ if u.contains("cloud.google") => "gcp.json",
            _ if u.contains("appsstatus") => "gws.json",
            _ if u.contains("azure") => "azure.xml",
            _ if u.contains("gcore") => "gcore.json",
            _ if u.contains("apple") => "apple.json",
            _ => panic!("沒有這個網址：{u}"),
        };
        (etag("a"), sample(f))
    }
}

struct Sim {
    ext: ExtState,
    fake: Arc<Fake>,
    rt: tokio::runtime::Runtime,
    now: u64,
    hints: Vec<(u64, ExtHint)>,
    step: u64,
}

/// 台灣時間 2027-01-02 00:00
const MIDNIGHT: u64 = 1_798_819_200;

fn cfg() -> ExtConfig {
    ExtConfig::from_config(&json!({}), false)
}

impl Sim {
    fn new(cfg: ExtConfig, state: Option<&Value>, now: u64) -> Sim {
        Sim::with(cfg, sources::builtin(), state, now)
    }

    fn with(cfg: ExtConfig, src: Vec<Source>, state: Option<&Value>, now: u64) -> Sim {
        let fake = Arc::new(Fake {
            log: Mutex::default(),
            now: Mutex::new(now),
            reply: Mutex::new(Box::new(|_, _| net_down())),
            sent: Mutex::new(0),
        });
        Sim {
            ext: ExtState::with_fetcher(cfg, src, state, now, fake.clone(), 42),
            fake,
            rt: tokio::runtime::Builder::new_current_thread().build().unwrap(),
            now,
            hints: vec![],
            step: TICK_SECS,
        }
    }

    /// 走 `secs` 秒，每 `step` 秒一次（預設 `TICK_SECS`）；`f` 依時間給回應
    fn run<R>(&mut self, secs: u64, f: impl Fn(u64) -> R)
    where
        R: Fn(&str, &Validators) -> (Got, Vec<u8>) + Send + Sync + 'static,
    {
        let end = self.now + secs;
        while self.now < end {
            *self.fake.now.lock().unwrap() = self.now;
            *self.fake.reply.lock().unwrap() = Box::new(f(self.now));
            let before = self.count("");
            let h = self.rt.block_on(self.ext.tick(self.now));
            assert!(self.count("") <= before + 1, "一次最多一個請求");
            self.hints.extend(h.into_iter().map(|h| (self.now, h)));
            self.now += self.step;
        }
    }

    fn count(&self, part: &str) -> usize {
        self.fake.log.lock().unwrap().iter().filter(|x| x.1.contains(part)).count()
    }

    fn times(&self, part: &str) -> Vec<u64> {
        let l = self.fake.log.lock().unwrap();
        l.iter().filter(|x| x.1.contains(part)).map(|x| x.0).collect()
    }

    fn src<'a>(&self, v: &'a Value, id: &str) -> &'a Value {
        let id = format!("status:{id}");
        v["sources"].as_array().unwrap().iter().find(|s| s["id"] == json!(id)).unwrap()
    }
}

fn cdn_of<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["cdn"].as_array().unwrap().iter().find(|s| s["id"] == id).unwrap()
}

const CHT: &[u32] = &[3462, 17421];

/// 照規劃 3.3 的表與實際的來源算一天的上限（不含補抓）
fn table(lite: bool) -> BTreeMap<&'static str, usize> {
    let (day, e) = (86400usize, |v: [u64; 2]| v[lite as usize] as usize);
    let v = sources::builtin();
    let every = |s: &Source| {
        let m = if lite { s.every_min_lite } else { s.every_min };
        let d = if s.kind == Kind::Cdn { e(EVERY_CDN) } else { e(EVERY_SVC) };
        m.map_or(d, |m| m as usize * 60)
    };
    let status: usize = v.iter().filter(|s| s.status_url().is_some()).map(|s| day / every(s)).sum();
    let big = v.iter().filter(|s| s.components).count() * 2 * sched::BIG_DAY[lite as usize] as usize;
    let atlas = (3 * 3600 / e(EVERY_PEAK) + 21 * 3600 / e(EVERY_OFF)) * 3;
    BTreeMap::from([("status", status), ("big", big), ("atlas", atlas)])
}

#[test]
fn daily_request_count_within_table() {
    for lite in [false, true] {
        let mut s = Sim::new(ExtConfig { lite, ..cfg() }, None, MIDNIGHT);
        s.ext.set_isp(Some("cht"), CHT);
        // 最忙的情況：Cloudflare 與 Imperva 每次看都有變
        let busy = |now: u64| {
            let h = healthy(now);
            move |u: &str, v: &Validators| match u.contains("status.json") {
                true => {
                    let b = json!({ "page": { "updated_at": now.to_string() }, "status": { "indicator": "none", "description": "" } });
                    (etag("a"), b.to_string().into_bytes())
                }
                false => h(u, v),
            }
        };
        s.run(86400, busy);
        let t = table(lite);
        let atlas = s.count("measurements") + s.count("/probes/");
        let big = s.count("components.json") + s.count("unresolved.json");
        let status = s.count("") - atlas - big;
        println!(
            "lite={lite} 一天：狀態 {status}／{t:?}，大檔 {big}，Atlas {atlas}，合計 {}",
            s.count("")
        );
        // 第一天多 13 個校準；第二次讀取提前一點，所以每個來源最多多 1 次
        assert!(status <= t["status"] + 24 && status + 60 >= t["status"], "{status}");
        assert!(big <= t["big"] && big * 10 >= t["big"] * 8, "{big}");
        assert!(atlas <= t["atlas"] + 13 && atlas + 20 >= t["atlas"], "{atlas}");
        assert!(s.count("") <= DAY_MAX[lite as usize] as usize);
        assert!(t.values().sum::<usize>() + ALERT_DAY[lite as usize] as usize * 4 <= DAY_MAX[lite as usize] as usize);
        // 每天的計數跟實際一樣，換日歸零
        let a = s.ext.report_json(s.now - 1, true);
        assert_eq!(a["requestsToday"], s.count(""));
        s.run(TICK_SECS, healthy);
        assert!(s.ext.report_json(s.now, true)["requestsToday"].as_u64().unwrap() <= 1);
    }
}

#[test]
fn everything_off_makes_no_request_for_24h() {
    let off = |v: Value| ExtConfig::from_config(&json!({ "linewatch": v }), false);
    for c in [
        off(json!({ "external": { "status": false, "atlas": false } })),
        off(json!({ "enabled": false })),
    ] {
        let on = c.enabled;
        let mut s = Sim::new(c, None, MIDNIGHT);
        s.ext.set_isp(Some("cht"), CHT);
        s.ext.note_alert(MIDNIGHT, Some("cloudflare"));
        s.ext.wan_changed(MIDNIGHT);
        s.run(86400, healthy);
        assert_eq!(s.count(""), 0);
        let v = s.ext.public_json(s.now, Grid::default(), 0);
        assert_eq!(v["enabled"], on);
        if on {
            assert!(v["sources"].as_array().unwrap().iter().all(|x| x["state"] == "off"));
            assert!(v["cdn"][0]["official"].is_null());
            assert_eq!(v["services"].as_array().unwrap().len(), 32, "服務清單還在，只由黑潮自己量");
        }
    }
    // 各關一個
    let mut s = Sim::new(off(json!({ "external": { "status": false } })), None, MIDNIGHT);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(7200, healthy);
    assert!(s.count("atlas.ripe.net") > 0 && s.count("") == s.count("atlas.ripe.net"));
    let mut s = Sim::new(
        off(json!({ "external": { "atlas": false, "skip": ["zoom", "aws"] } })),
        None,
        MIDNIGHT,
    );
    s.ext.set_isp(Some("cht"), CHT);
    s.run(7200, healthy);
    assert_eq!(s.count("atlas.ripe.net") + s.count("zoom") + s.count("aws"), 0);
    assert!(s.count("github") > 0);
}

#[test]
fn lite_intervals() {
    let gaps = |s: &Sim, part: &str| -> Vec<u64> { s.times(part).windows(2).skip(1).map(|w| w[1] - w[0]).collect() };
    for lite in [false, true] {
        let mut s = Sim::new(ExtConfig { lite, ..cfg() }, None, MIDNIGHT);
        s.run(6 * 3600, healthy);
        for (part, base) in [("akamaistatus", EVERY_CDN), ("githubstatus", EVERY_SVC)] {
            let g = gaps(&s, part);
            let e = base[lite as usize];
            assert!(!g.is_empty() && g.iter().all(|&x| x >= e && x <= e + 120), "{part} {g:?}");
        }
    }
    // 串接中：照小機器的間隔
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.ext.set_chained(true);
    s.run(6 * 3600, healthy);
    assert!(gaps(&s, "akamaistatus").iter().all(|&x| x >= EVERY_CDN[1]));
    assert_eq!(s.ext.report_json(s.now, true)["chained"], true);
}

#[test]
fn peak_and_offpeak_intervals() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT + 15 * 3600);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(8 * 3600, healthy);
    let peak = MIDNIGHT + 20 * 3600;
    // 境內對照每一輪一次；跳過校準的第一次
    let t: Vec<u64> = s.times("measurements/1001/").into_iter().skip(1).collect();
    let g = |a: u64, b: u64| -> Vec<u64> {
        let v: Vec<u64> = t.iter().copied().filter(|x| (a..b).contains(x)).collect();
        v.windows(2).map(|w| w[1] - w[0]).collect()
    };
    assert!(g(0, peak).iter().all(|&x| (1800..1900).contains(&x)), "{:?}", g(0, peak));
    let p = g(peak + 1800, peak + 3 * 3600);
    assert!(p.len() > 12 && p.iter().all(|&x| (600..680).contains(&x)), "{p:?}");
}

#[test]
fn jitter_spreads_first_run() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.run(FIRST_SPREAD + 300, healthy);
    let l = s.fake.log.lock().unwrap();
    let first: BTreeMap<&str, u64> = l.iter().rev().map(|(t, u)| (u.as_str(), *t)).collect();
    let on = sources::builtin().iter().filter(|s| s.status_url().is_some()).count();
    assert!(first.len() >= on, "15 分鐘內每個來源都讀過一次");
    assert!(l.iter().filter(|x| x.0 < MIDNIGHT + 120).count() < 7, "不會一開始就全部抓");
}

#[test]
fn etag_304_skips_parse() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.run(1200, healthy);
    let sent = *s.fake.sent.lock().unwrap();
    s.run(7200, |_| {
        |u: &str, v: &Validators| {
            assert_eq!(v.etag.as_deref(), Some("a"), "{u}");
            (Got::NotModified, vec![])
        }
    });
    assert_eq!(*s.fake.sent.lock().unwrap(), sent);
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    assert_eq!(s.src(&v, "cloudflare")["state"], "ok");
    assert_eq!(cdn_of(&v, "cloudflare")["official"]["state"], "ok");
    // 手上沒有資料卻說沒變：算失敗，下次不帶 ETag
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.run(1200, |_| |_: &str, _: &Validators| (Got::NotModified, vec![]));
    assert_eq!(
        s.ext.public_json(s.now, Grid::default(), 0)["services"][1]["official"]["state"],
        "unknown"
    );
}

#[test]
fn updated_at_unchanged_skips_big_fetch() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.run(6 * 3600, healthy);
    assert_eq!(
        (
            s.count("cloudflarestatus.com/api/v2/components"),
            s.count("cloudflarestatus.com/api/v2/incidents")
        ),
        (1, 1)
    );
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    let cf = cdn_of(&v, "cloudflare");
    assert_eq!(cf["pops"].as_array().unwrap().len(), 10);
    let hkg = cf["pops"].as_array().unwrap().iter().find(|p| p["code"] == "HKG").unwrap();
    assert_eq!((hkg["official"].as_str(), hkg["officialDays"].as_u64()), (Some("maint"), Some(11)));
    assert_eq!(cf["incidents"][0]["title"], "Elevated R2 Latency");
}

#[test]
fn body_over_limit_aborts() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.run(1200, |_| {
        |_: &str, _: &Validators| (etag("a"), format!("[{}", " ".repeat(2_000_000)).into_bytes())
    });
    let max: u64 = sources::builtin()
        .iter()
        .filter(|s| s.status_url().is_some())
        .map(|s| s.max_bytes() + 1000)
        .sum();
    assert!(*s.fake.sent.lock().unwrap() <= max);
    let a = s.ext.report_json(s.now, true);
    assert!(a["sources"][1]["error"].as_str().unwrap().contains("上限"), "{a}");
    assert_eq!(a["sources"][1]["fails"], 1);
}

#[test]
fn one_blocked_source_backs_off_and_others_go_on() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    let f = |now: u64| {
        let h = healthy(now);
        move |u: &str, v: &Validators| if u.contains("vercel") { http(403) } else { h(u, v) }
    };
    s.run(86400, f);
    assert_eq!(s.count("vercel"), 3, "6 小時、6 小時、之後一天");
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    let vc = s.src(&v, "vercel");
    assert_eq!((&vc["state"], &vc["note"]), (&json!("failing"), &json!(BLOCKED_NOTE)));
    assert!(vc["nextTry"].as_u64().unwrap() > s.now * 1000);
    assert_eq!(cdn_of(&v, "vercel")["official"]["state"], "unknown");
    assert_eq!(s.src(&v, "netlify")["state"], "ok");
    assert_eq!(s.ext.status_json(s.now)["failing"], 1);
    s.run(7200, f);
    assert_eq!(s.ext.failing_over_a_day(s.now), ["Vercel"]);
    // 換了線路就再試
    s.ext.wan_changed(s.now);
    s.run(1200, healthy);
    assert_eq!(s.src(&s.ext.public_json(s.now, Grid::default(), 0), "vercel")["state"], "ok");
}

#[test]
fn line_down_probes_one_at_a_time_and_recovers_fast() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(3600, healthy);
    let n = s.count("");
    s.run(8 * 3600, |_| |_: &str, _: &Validators| net_down());
    let tries = s.count("") - n;
    assert!((60..110).contains(&tries), "斷線 8 小時試了 {tries} 次");
    assert_eq!(s.ext.report_json(s.now, true)["offline"], true);
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    assert_eq!(cdn_of(&v, "akamai")["official"]["state"], "unknown");
    // 線路回來：不用等 6 小時
    s.run(3600, healthy);
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    let bad: Vec<&Value> = v["sources"].as_array().unwrap().iter().filter(|x| x["state"] != "ok").collect();
    assert!(bad.len() <= 3, "{bad:?}");
    s.run(3600, healthy);
    assert_eq!(s.ext.status_json(s.now)["failing"], 0);
}

/// 只有 `github` 與 `cloudflare` 兩個來源，方便控制內容
fn small() -> Vec<Source> {
    sources::builtin()
        .into_iter()
        .filter(|s| matches!(s.id.as_str(), "github" | "cloudflare"))
        .collect()
}

fn status_body(ind: &str, upd: u64) -> Vec<u8> {
    json!({ "page": { "updated_at": upd.to_string() }, "status": { "indicator": ind, "description": ind } })
        .to_string()
        .into_bytes()
}

#[test]
fn provider_getting_worse_emits_one_hint() {
    let mut s = Sim::with(cfg(), small(), None, MIDNIGHT);
    let t0 = MIDNIGHT + 7200;
    // 一開始就是 minor：不算變差（官方長期掛著）；兩小時後台北從正常變成中斷
    let f = move |now: u64| {
        move |u: &str, _: &Validators| {
            let bad = now >= t0;
            if u.contains("status.json") {
                return (etag("a"), status_body("minor", bad as u64));
            }
            if u.contains("unresolved") {
                return (etag("a"), sample("unresolved.json"));
            }
            let mut v: Value = serde_json::from_slice(&sample("components.json")).unwrap();
            if bad {
                let c = v["components"].as_array_mut().unwrap();
                let c = c.iter_mut().find(|c| c["name"].as_str().unwrap().contains("(TPE)")).unwrap();
                c["status"] = json!("partial_outage");
            }
            (etag("a"), v.to_string().into_bytes())
        }
    };
    s.run(7200, f);
    assert_eq!(s.hints, []);
    s.run(7200, f);
    let want = ExtHint::ProviderStatus {
        provider: "cloudflare".into(),
    };
    assert_eq!(s.hints.len(), 1, "{:?}", s.hints);
    assert_eq!(s.hints[0].1, want);
    assert!(s.hints[0].0 < t0 + 3600, "大檔最慢一小時內看到");
    // 服務（不是 CDN）變差不給提示
    let mut s = Sim::with(cfg(), small(), None, MIDNIGHT);
    s.run(1200, healthy);
    s.run(7200, |now| {
        let h = healthy(now);
        move |u: &str, v: &Validators| {
            if u.contains("github") {
                (etag("b"), status_body("major", 1))
            } else {
                h(u, v)
            }
        }
    });
    assert_eq!(s.hints, []);
    assert_eq!(
        s.ext.public_json(s.now, Grid::default(), 0)["services"][0]["official"]["state"],
        "major"
    );
}

#[test]
fn alert_fetches_one_round_with_daily_cap() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(3600, healthy);
    let mut extra = 0;
    for _ in 0..10 {
        s.run(260, healthy);
        let (a, c, t) = (s.count("measurements"), s.count("akamaistatus"), s.now);
        s.ext.note_alert(t, Some("akamai"));
        s.ext.note_alert(t, Some("akamai")); // 重複的不算
        s.run(100, healthy);
        extra += (s.count("measurements") >= a + 3 && s.count("akamaistatus") > c) as u32;
    }
    assert!((4..=6).contains(&extra), "{extra}");
    assert_eq!(s.ext.report_json(s.now, true)["alertsToday"], 6);
}

#[test]
fn isp_slow_hint_reaches_caller_and_series_is_filled() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT + 12 * 3600);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(6 * 3600, healthy);
    assert_eq!(s.hints, []);
    s.run(1800, |now| {
        let h = healthy(now);
        move |u: &str, v: &Validators| {
            let (g, b) = h(u, v);
            if !u.contains("measurements/1012") && !u.contains("measurements/1015") {
                return (g, b);
            }
            let mut v: Value = serde_json::from_slice(&b).unwrap();
            for r in v.as_array_mut().unwrap() {
                r["min"] = json!(r["min"].as_f64().unwrap() + 60.0);
            }
            (g, v.to_string().into_bytes())
        }
    });
    assert!(
        matches!(s.hints[0].1, ExtHint::IspSlow { until } if until == s.hints[0].0 + 1200),
        "{:?}",
        s.hints
    );
    let end = s.now / 300 * 300;
    let grid = |t0, n| Grid { t0, step: 300, n };
    let v = s.ext.public_json(s.now, grid(end - 288 * 300, 288), 0);
    let v = v["isp"].as_array().unwrap();
    assert_eq!(v.len(), 288);
    assert_eq!(v[287], 94.5);
    assert!(v[..200].iter().all(Value::is_null));
    assert!(v[220..].iter().all(Value::is_f64), "每一輪之間沿用前一筆");
    // 換電信：全部從頭來
    s.ext.set_isp(Some("fet"), &[9674]);
    assert_eq!(s.ext.public_json(s.now, grid(end - 300, 1), 0)["isp"], json!([null]));
    s.run(60, healthy);
    assert!(s.count("asn_v4=9674") == 1);
}

#[test]
fn public_json_has_no_ip_and_no_probe_id() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    s.ext.set_isp(Some("cht"), CHT);
    s.run(2 * 3600, |now| {
        let h = healthy(now);
        move |u: &str, v: &Validators| {
            let (g, b) = h(u, v);
            // 官方標題裡有位址與控制字元
            let t = String::from_utf8_lossy(&b).replace("Elevated R2 Latency", "R2\\u0000 192.0.2.77 2001:db8::7 slow");
            (g, if u.contains("unresolved") { t.into_bytes() } else { b })
        }
    });
    for v in [
        s.ext.public_json(s.now, Grid::default(), 30),
        s.ext.report_json(s.now, true),
        s.ext.status_json(s.now),
    ] {
        let t = v.to_string();
        for w in t.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')) {
            assert!(w.trim_matches([':', '.']).parse::<std::net::IpAddr>().is_err(), "{w}");
        }
        assert!(!t.contains("192.0.2") && !t.contains("2001:db8"));
    }
    let v = s.ext.public_json(s.now, Grid::default(), 30);
    let t = v.to_string();
    for k in ["probe", "measurement", "etag", "fails", "\"next\"", "asn", "3462"] {
        assert!(!t.contains(k), "{k}");
    }
    assert!(
        (101..109).all(|p| !t.contains(&format!("{p},")) && !t.contains(&format!(":{p}}}"))),
        "探測點編號"
    );
    assert_eq!(v["ispGroup"], "cht");
    assert!(v["ispNote"].as_str().unwrap().contains("6 台"));
    assert_eq!(cdn_of(&v, "cloudflare")["incidents"][0]["title"], "R2 （位址） （位址） slow");
    let gh = v["services"].as_array().unwrap().iter().find(|x| x["id"] == "github").unwrap();
    let mut keys: Vec<&String> = gh["official"].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["ageSec", "days", "since", "state", "text", "url"]);
    assert_eq!(gh["official"]["days"]["ok"].as_array().unwrap().len(), 30);
    assert_eq!(cdn_of(&v, "fastly")["official"], Value::Null);
}

#[test]
fn days_split_at_midnight_and_gaps_are_unknown() {
    let mut d = Days::default();
    d.add(MIDNIGHT - 600, MIDNIGHT + 1200, State::Ok);
    d.add(MIDNIGHT + 1200, MIDNIGHT + 2400, State::Major);
    d.add(MIDNIGHT + 2400, MIDNIGHT + 9000, State::Unknown);
    let today = day_of(MIDNIGHT);
    assert_eq!(d.0, [(today - 1, [10, 0, 0, 0, 0]), (today, [20, 0, 20, 0, 110])]);
    assert_eq!(d.ratios(today - 2, 3), [None, Some(1.0), Some(0.5)]);
    assert_eq!(Days::from_json(&d.to_json(), today).0, d.0);
    assert!(Days::from_json(&json!([[1, 2], "x", [99999999, 1, 1, 1, 1, 1]]), today)
        .0
        .is_empty());
    for i in 0..40 {
        d.add(MIDNIGHT + i * 86400, MIDNIGHT + i * 86400 + 60, State::Ok);
    }
    assert_eq!(d.0.len(), DAYS);
}

#[test]
fn snapshot_roundtrip_keeps_history_and_schedule() {
    let mut a = Sim::new(cfg(), None, MIDNIGHT);
    a.ext.set_isp(Some("cht"), CHT);
    a.run(6 * 3600, healthy);
    let snap: Value = serde_json::from_str(&a.ext.snapshot().to_string()).unwrap();
    let mut b = Sim::new(cfg(), Some(&snap), a.now);
    b.ext.set_isp(Some("cht"), CHT);
    assert_eq!(b.ext.snapshot()["sources"][0]["days"], snap["sources"][0]["days"]);
    assert_eq!(
        a.ext.public_json(a.now, Grid::default(), 7)["cdn"],
        b.ext.public_json(a.now, Grid::default(), 7)["cdn"]
    );
    b.run(300, healthy);
    assert_eq!(b.count("/probes/") + b.count("components.json"), 0, "重新啟動不必重抓");
    assert!(b.count("") < 10, "還沒到期的照舊：{}", b.count(""));
    // 壞掉的內容不會出錯
    for v in [
        json!(null),
        json!({ "version": 1, "sources": [1, { "id": "aws", "days": 3, "pops": [[]] }], "atlas": [] }),
    ] {
        let s = Sim::new(cfg(), Some(&v), MIDNIGHT);
        s.ext.public_json(MIDNIGHT, Grid::default(), 31);
    }
    // 大小：每個來源與機房都有 31 天
    let mut s = Sim::new(ExtConfig { lite: true, ..cfg() }, None, MIDNIGHT);
    s.ext.set_isp(Some("cht"), CHT);
    s.step = 120; // 天數多，走快一點
    s.run(33 * 86400, healthy);
    let n = s.ext.snapshot().to_string().len();
    println!(
        "33 天後的存檔 {} KB；公開 JSON（31 天）{} KB",
        n / 1024,
        s.ext.public_json(s.now, Grid::default(), 31).to_string().len() / 1024
    );
    assert!(n < 64 * 1024, "{n}");
}

#[test]
fn cancelled_tick_does_not_block_later_ones() {
    struct Hang;
    impl Fetcher for Hang {
        fn fetch<'a>(&'a self, _: Req<'a>, _: Sink<'a>) -> BoxFut<'a, Got> {
            Box::pin(std::future::pending())
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
    let e = ExtState::with_fetcher(cfg(), sources::builtin(), None, MIDNIGHT, Arc::new(Hang), 1);
    rt.block_on(async {
        let t = MIDNIGHT + 1000;
        for _ in 0..2 {
            let r = tokio::time::timeout(Duration::from_millis(5), e.tick(t)).await;
            assert!(r.is_err(), "每次都真的有開始抓");
        }
        let (a, b) = tokio::join!(tokio::time::timeout(Duration::from_millis(5), e.tick(t)), e.tick(t));
        assert!(a.is_err() && b.is_empty(), "同時只抓一個");
    });
}

#[test]
fn services_list_for_cdn_side() {
    let e = ExtState::new(cfg(), sources::builtin(), None, MIDNIGHT);
    let v = e.services();
    assert_eq!(v.len(), 32);
    let y = v.iter().find(|s| s.id == "youtube").unwrap();
    assert_eq!((y.name.as_str(), y.hosts[0].as_str()), ("YouTube", "www.youtube.com"));
}

#[test]
fn public_shape_matches_page() {
    let mut s = Sim::new(cfg(), None, MIDNIGHT);
    // 剛啟動：還沒讀過就沒有 ageSec，來源是 pending
    let v = s.ext.public_json(MIDNIGHT, Grid::default(), 0);
    let a = &cdn_of(&v, "akamai")["official"];
    assert_eq!(
        (a["state"].as_str(), a.get("ageSec"), a.get("since")),
        (Some("unknown"), None, None)
    );
    let atlas = &v["sources"][0];
    assert_eq!((atlas["state"].as_str(), atlas["kind"].as_str()), (Some("pending"), Some("line")));
    assert!(atlas["note"].as_str().unwrap().contains("哪一家電信"));
    s.run(7200, healthy);
    let v = s.ext.public_json(s.now, Grid::default(), 0);
    assert_eq!(
        cdn_of(&v, "cloudfront")["pops"].as_array().unwrap().len(),
        6,
        "跟 CDN 那一邊用同一個代號"
    );
    // 官方連結的主機都在來源清單裡，頁面才會做成連結
    let host = |u: &Value| u.as_str().unwrap().split('/').nth(2).unwrap().to_string();
    let known: Vec<String> = v["sources"].as_array().unwrap().iter().map(|s| host(&s["url"])).collect();
    let all = v["cdn"].as_array().unwrap().iter().chain(v["services"].as_array().unwrap());
    let mut n = 0;
    for o in all.filter(|o| !o["official"].is_null()) {
        assert!(known.contains(&host(&o["official"]["url"])), "{o}");
        assert!(o["official"]["ageSec"].is_u64());
        n += 1;
    }
    assert_eq!(n, 24);
    for x in v["sources"].as_array().unwrap() {
        assert!(matches!(x["kind"].as_str(), Some("line" | "cdn" | "svc")));
        assert!(matches!(x["state"].as_str(), Some("ok" | "pending" | "failing" | "off")), "{x}");
        assert!(!x["url"].as_str().unwrap().contains(".json"), "給人看的網址：{x}");
    }
    // 太舊：unknown，但還有 ageSec
    let v = s.ext.public_json(s.now + 86400, Grid::default(), 0);
    let a = &cdn_of(&v, "akamai")["official"];
    assert_eq!(a["state"], "unknown");
    assert!(a["ageSec"].as_u64().unwrap() > 80000 && a.get("since").is_none());
}

/// 真的抓取器對著本機的假伺服器：狀態碼、ETag、說夠了就停
#[test]
fn real_fetcher_maps_results() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 2048];
            let n = s.read(&mut b).unwrap_or(0);
            let q = String::from_utf8_lossy(&b[..n]).to_string();
            let big = "x".repeat(300_000);
            let r = if q.starts_with("GET /403") {
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_string()
            } else if q.contains("If-None-Match: \"v1\"") {
                "HTTP/1.1 304 Not Modified\r\n\r\n".to_string()
            } else if q.starts_with("GET /big") {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}", big.len())
            } else {
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 2\r\n\r\n[]".to_string()
            };
            let _ = s.write_all(r.as_bytes());
        }
    });
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let go = |path: &str, v: &Validators, max: u64, stop: bool| {
        let (url, mut n) = (format!("http://{at}{path}"), 0);
        let mut sink = |c: &[u8]| {
            n += c.len();
            if stop {
                Flow::Stop
            } else {
                Flow::More
            }
        };
        let req = Req {
            url: &url,
            validators: v,
            max,
        };
        (rt.block_on(NetFetcher.fetch(req, &mut sink)), n)
    };
    let none = Validators::default();
    let (got, n) = go("/a", &none, 100, false);
    assert_eq!((&got, n), (&etag("\"v1\""), 2));
    let Got::Done(v) = got else { panic!() };
    assert_eq!(go("/a", &v, 100, false).0, Got::NotModified);
    assert_eq!(go("/403", &none, 100, false).0, http(403).0);
    let (got, n) = go("/big", &none, 1_000_000, true);
    assert!(got == Got::Done(none.clone()) && n < 20_000, "說夠了就不再收：{n}");
    assert!(matches!(go("/big", &none, 1000, false).0, Got::Failed(..)));
    drop(rt);
}
