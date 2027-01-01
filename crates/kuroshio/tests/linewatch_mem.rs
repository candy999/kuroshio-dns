//! 讀官方狀態頁的大檔時記憶體的高峰（3.8.0）：邊收邊讀，不把整份放進記憶體，也不建成 `serde_json::Value`。
//!
//! 這個檔案有自己的配置器（記錄高峰），所以獨立成一個測試執行檔，而且只有一個測試（同時跑會互相影響）

use kuroshio::linewatch::ext::{formats, sources, Flow};
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

struct Peak;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static TOP: AtomicIsize = AtomicIsize::new(0);

fn add(n: isize) {
    let v = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    TOP.fetch_max(v, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Peak {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(l.size() as isize);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        add(-(l.size() as isize));
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        // 搬家時新舊兩塊可能同時存在
        add(n as isize);
        add(-(l.size() as isize));
        System.realloc(p, l, n)
    }
}

#[global_allocator]
static A: Peak = Peak;

/// 跑 `f`，回傳過程中最多多用了幾個位元組
fn peak<T>(f: impl FnOnce() -> T) -> (T, isize) {
    let base = LIVE.load(Ordering::Relaxed);
    TOP.store(base, Ordering::Relaxed);
    let r = f();
    (r, TOP.load(Ordering::Relaxed) - base)
}

fn parse(mut p: Box<dyn formats::Parse>, d: &[u8]) -> formats::Out {
    for c in d.chunks(16384) {
        if p.feed(c).unwrap() == Flow::Stop {
            break;
        }
    }
    p.finish().unwrap()
}

fn sample(f: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/linewatch")
        .join(f);
    std::fs::read(p).unwrap()
}

#[test]
fn components_200k_does_not_build_value() {
    // Cloudflare 的樣本重複到約 200 KB
    let mut v: Value = serde_json::from_slice(&sample("components.json")).unwrap();
    let one = v["components"].as_array().unwrap().clone();
    while v["components"].as_array().unwrap().len() < 550 {
        v["components"].as_array_mut().unwrap().extend(one.clone());
    }
    let big = v.to_string().into_bytes();
    drop(v);
    assert!(big.len() > 190_000, "{}", big.len());
    let src = |id: &str| sources::builtin().into_iter().find(|s| s.id == id).unwrap();
    let want = src("cloudflare").pop_list();

    let (out, used) = peak(|| parse(formats::components(want), &big));
    assert!(matches!(&out, formats::Out::Pops(p) if p.len() == 10));
    let (_, value) = peak(|| serde_json::from_slice::<Value>(&big).unwrap());
    println!(
        "組件 {} KB：邊收邊讀 {used} 位元組，建成 Value {} KB",
        big.len() / 1024,
        value / 1024
    );
    assert!(used < 16 * 1024, "{used}");

    // AWS：UTF-16，一件事件的紀錄很長
    let long = "無法連線".repeat(20_000);
    let ev = json!([{ "date": "1798800000", "arn": "arn:aws:health:ap-east-2::event/x", "status": "3", "service": "ec2", "summary": long,
                      "event_log": [{ "message": long }] }]);
    let d: Vec<u8> = ev.to_string().encode_utf16().flat_map(u16::to_be_bytes).collect();
    let aws = src("aws");
    let (out, used) = peak(|| parse(formats::status_parser(&aws, 1_798_826_400), &d));
    assert!(matches!(&out, formats::Out::Status(r) if r.pops.iter().any(|p| p.code == "TPE" && p.state == formats::State::Major)));
    println!("AWS {} KB：邊收邊讀 {used} 位元組", d.len() / 1024);
    assert!(used < 16 * 1024, "{used}");

    // Google：最新的一件很舊，讀一段就停
    let gcp = src("gcp");
    let (_, used) = peak(|| parse(formats::status_parser(&gcp, 1_798_826_400), &sample("gcp.json")));
    assert!(used < 24 * 1024, "{used}");
}
