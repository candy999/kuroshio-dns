//! 匯出備份的記憶體用量（3.7.2）：網域資料庫很大時，多用的要跟資料庫大小無關。
//! 以前整份讀進來組成一個 JSON 再壓，128 MB 的機器每天備份時多用 20～30 MB

use kuroshio::backup::{export, Bundle, Data, Kind, Locations};
use serde_json::json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};

struct Counting;
static CUR: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let n = CUR.fetch_add(l.size() as isize, Relaxed) + l.size() as isize;
            PEAK.fetch_max(n, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size() as isize, Relaxed);
    }
}

#[global_allocator]
static A: Counting = Counting;

fn peak<T>(f: impl FnOnce() -> T) -> (T, isize) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let r = f();
    (r, PEAK.load(Relaxed) - base)
}

#[test]
fn export_peak_does_not_grow_with_the_database() {
    let dir = std::env::temp_dir().join(format!("kuroshio-export-mem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(kuroshio_cdn::db::SHARD_DIR)).unwrap();
    let (n, total) = (32usize, 20_000usize);
    let mut shards: Vec<Vec<serde_json::Value>> = vec![Vec::new(); n];
    for i in 0..total {
        let name = format!("site{i}.example.com");
        shards[kuroshio_cdn::db::shard_of(&name, n)].push(json!({
            "name": name, "provider": "cloudflare", "cname": format!("site{i}.example.com.cdn.example.net"),
            "firstSeen": 1_800_000_000_000u64 + i as u64, "lastSeen": 1_800_000_100_000u64, "hits": i % 977,
            "ips4": [format!("192.0.2.{}", i % 250), format!("198.51.100.{}", i % 250)],
            "v4": { "verdict": "ok", "at": 1_800_000_000_000u64, "ip": format!("203.0.113.{}", i % 250), "status": 200, "ms": 12.5 }
        }));
    }
    let mut plain = 0;
    for (i, d) in shards.iter().enumerate() {
        let b = serde_json::to_vec(&json!({ "shard": i, "of": n, "domains": d })).unwrap();
        plain += b.len();
        std::fs::write(dir.join(kuroshio_cdn::db::shard_file(n, i)), b).unwrap();
    }
    std::fs::write(
        dir.join(kuroshio_cdn::db::MANIFEST),
        serde_json::to_vec(&json!({ "shards": n })).unwrap(),
    )
    .unwrap();
    // 一片壞掉：略過那一片，其他照樣匯出
    std::fs::write(dir.join(kuroshio_cdn::db::shard_file(n, 0)), b"{\"domains\":[{\"name\":\"x\"},").unwrap();
    let want = total - shards[0].len();
    drop(shards);
    let loc = Locations::in_dir(&dir);
    let (b, p) = peak(|| export(&loc, Kind::Full).unwrap());
    let (l, pl) = peak(|| Bundle::decode_light(&b).unwrap().preview());
    println!(
        "資料庫 {} KB，匯出多用 {} KB（檔案 {} KB），讀摘要多用 {} KB",
        plain / 1024,
        p / 1024,
        b.len() / 1024,
        pl / 1024
    );
    assert!(p < 2 * 1024 * 1024, "匯出多用 {p} bytes");
    assert!(pl < 2 * 1024 * 1024, "讀摘要多用 {pl} bytes");
    assert_eq!(l["files"][0]["count"], want);
    let Data::Json(j) = &Bundle::decode(&b).unwrap().files["cdn-domains.json"] else {
        panic!()
    };
    assert_eq!(j["domains"].as_array().unwrap().len(), want);
    std::fs::remove_dir_all(&dir).unwrap();
}
