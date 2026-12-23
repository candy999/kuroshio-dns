//! 重新載入時網域資料庫直接交給下一輪（3.6.0 F2）：內容一樣、不讀檔、冷資料留在磁碟、交出之後舊的一輪不寫分片

use super::*;
use crate::db::{self, Db};
use crate::util::now_ms;
use std::sync::atomic::{AtomicUsize, Ordering};

fn full_cfg() -> Value {
    kuroshio_config::defaults()
}

/// 模擬快照寫入器：把變動的分片（與清單）寫進狀態目錄
fn write_changes(c: &Cdn, dir: &std::path::Path, ch: &crate::cdn::DomainChanges) {
    for (i, _) in &ch.changed {
        let mut raw = Vec::new();
        c.write_shard(ch.shards, *i, &mut raw).unwrap();
        let p = crate::statefile::zst_path(&dir.join(db::shard_file(ch.shards, *i)));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, crate::statefile::compress(&raw)).unwrap();
    }
    if let Some((m, retire)) = &ch.manifest {
        std::fs::write(dir.join(db::MANIFEST), m).unwrap();
        for r in retire {
            crate::statefile::remove(&dir.join(r));
        }
    }
}

/// 種子資料寫成分片、全部寫進磁碟之後的 `Cdn`
fn persisted(tag: &str, cfg: &Value) -> (Paths, Arc<Cdn>) {
    let paths = paths_no_seed(tag);
    let dir = paths.state_dir.clone();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(repo().join("data/seed/cdn-domains.json"), dir.join(db::FILE)).unwrap();
    let c = Cdn::load(cfg, paths.clone(), MockNet::new());
    let (_, ch) = c.snapshots_sharded(false);
    write_changes(&c, &dir, &ch);
    (paths, c)
}

/// 讀檔的計數：只算網域資料庫的檔（分片、清單、舊版單一檔案、候選 IP）
fn counting_reader(dir: PathBuf, n: Arc<AtomicUsize>) -> impl Fn(&str) -> Option<Vec<u8>> {
    move |rel: &str| {
        if rel.starts_with("cdn/domains") || rel == db::FILE || rel == db::HARVEST_FILE {
            n.fetch_add(1, Ordering::SeqCst);
        }
        crate::statefile::read(&dir.join(rel))
    }
}

/// 每一筆的內容（排序）
fn content(c: &Cdn) -> Vec<String> {
    let st = c.state();
    let mut v: Vec<String> = st.db.domains.values().map(|d| serde_json::to_string(d).unwrap()).collect();
    v.sort();
    v
}

fn shard_files(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(dir.join(db::SHARD_DIR))
        .unwrap()
        .flatten()
        .map(|e| (e.path(), std::fs::read(e.path()).unwrap()))
        .collect();
    v.sort();
    v
}

#[test]
fn handed_over_db_is_the_same_and_not_read_again() {
    let cfg = full_cfg();
    let (paths, c) = persisted("handoff", &cfg);
    let dir = paths.state_dir.clone();
    let n = c.state().db.domains.len();
    assert!(n > 1000);
    // 一半移出記憶體（冷資料，留在磁碟），再加一筆還沒寫的變動
    let now = now_ms();
    let mut names: Vec<String> = c.state().db.domains.keys().map(|k| k.to_string()).collect();
    names.sort();
    c.with_state(|st| {
        for (k, d) in st.db.domains.values_mut().enumerate() {
            d.last_seen = if k % 2 == 0 { now } else { now - 7 * 24 * 3600 * 1000 };
        }
    });
    let (_, ch) = c.snapshots_sharded(false);
    write_changes(&c, &dir, &ch);
    let ev = c.evict_cold(3_600_000, &|_| true);
    assert!(ev.entries > 0, "有冷資料移出記憶體");
    let changed = names.iter().find(|x| c.state().db.get(x).is_some()).unwrap().clone();
    c.with_state(|st| {
        st.db.set_policy(&changed, db::Policy::Never);
    });
    let before = content(&c);
    let keys: Vec<Arc<str>> = c.state().db.domains.keys().cloned().collect();
    let on_disk = shard_files(&dir);

    let handed = c.hand_over_db().expect("交出");
    assert!(c.hand_over_db().is_none(), "只交一次");
    assert_eq!(c.state().db.domains.len(), 0, "舊的一輪留著的是空的");
    assert_eq!(c.evicted_count(), 0);
    // 交出之後舊的一輪不寫網域資料庫：之後還有查詢碰到它也一樣
    c.with_state(|st| {
        st.db.touch("late.example.com", "cloudflare", "ip", &[], &[], None);
    });
    let (small, ch) = c.snapshots_sharded(true);
    assert!(ch.changed.is_empty() && ch.manifest.is_none(), "{ch:?}");
    assert!(small.iter().all(|(n, _)| n != db::HARVEST_FILE && n != db::FILE));
    assert!(c.write_shard(1, 0, &mut Vec::new()).is_err(), "不寫分片");

    // 下一輪接手：不讀網域資料庫的任何檔，內容一樣（同一份記憶體）
    let reads = Arc::new(AtomicUsize::new(0));
    let read = counting_reader(dir.clone(), reads.clone());
    let c2 = Cdn::load_adopting(&cfg, paths.clone(), MockNet::new(), &read, Some(handed));
    assert!(c2.adopted_db());
    assert_eq!(reads.load(Ordering::SeqCst), 0, "沒有讀檔");
    assert_eq!(content(&c2), before);
    assert_eq!(c2.evicted_count(), ev.entries, "冷資料還在磁碟上、沒有讀回來");
    {
        let st = c2.state();
        for k in &keys {
            let (kk, _) = st.db.domains.shard(db::shard_of(k, st.db.shards)).get_key_value(k).unwrap();
            assert!(Arc::ptr_eq(kk, k), "同一份記憶體：{k}");
        }
    }
    assert_eq!(shard_files(&dir), on_disk, "交接不碰磁碟");
    // 還沒寫的變動照樣要寫
    let (_, ch) = c2.snapshots_sharded(false);
    assert_eq!(ch.changed, vec![(db::shard_of(&changed, ch.shards), db::Mark::Important)]);
    // 冷資料查到時照樣從磁碟讀回
    let cold = names.iter().find(|x| c2.state().db.is_evicted(x)).unwrap().clone();
    assert!(c2.ensure_loaded(&cold));
    // 寫有冷資料的分片：冷資料從舊檔接回去，磁碟上一筆不少
    write_changes(&c2, &dir, &ch);
    let c3 = Cdn::load(&cfg, paths, MockNet::new());
    assert_eq!(c3.state().db.domains.len(), n, "磁碟上一筆不少");
    assert_eq!(c3.state().db.get(&changed).map(|d| d.policy()), Some(db::Policy::Never));
}

#[test]
fn empty_db_is_not_handed_over() {
    let c = Cdn::load(&full_cfg(), paths_no_seed("handoff-empty"), MockNet::new());
    assert!(c.hand_over_db().is_none());
}

#[test]
fn adopt_with_other_shard_count() {
    // 筆數上限改了、分片數跟著變：沒有冷資料時在記憶體裡重新分片、整個重寫成新的一組（清單寫好之後刪掉舊的一組）
    let mut cfg = full_cfg();
    cfg["cdn"]["maxEntries"] = json!(200000);
    let (paths, c) = persisted("handoff-reshard", &cfg);
    let dir = paths.state_dir.clone();
    let n = c.state().db.domains.len();
    let old_n = c.state().db.shards;
    let before = content(&c);
    let handed = c.hand_over_db().unwrap();
    cfg["cdn"]["maxEntries"] = json!(20000);
    let reads = Arc::new(AtomicUsize::new(0));
    let read = counting_reader(dir.clone(), reads.clone());
    let c2 = Cdn::load_adopting(&cfg, paths.clone(), MockNet::new(), &read, Some(handed));
    assert!(c2.adopted_db());
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(c2.state().db.max_entries, 20000);
    let new_n = c2.state().db.shards;
    assert!(new_n < old_n, "{new_n} < {old_n}");
    assert_eq!(content(&c2), before);
    let (_, ch) = c2.snapshots_sharded(false);
    assert_eq!((ch.shards, ch.changed.len()), (new_n, new_n), "整個重寫");
    let (_, retire) = ch.manifest.clone().expect("寫新的分片清單");
    assert!(retire.contains(&db::shard_file(old_n, 0)) && retire.contains(&db::shard_file(old_n, old_n - 1)));
    write_changes(&c2, &dir, &ch);
    assert!(!crate::statefile::exists(&dir.join(db::shard_file(old_n, 0))), "舊的一組刪掉");
    let c3 = Cdn::load(&cfg, paths.clone(), MockNet::new());
    assert_eq!(c3.state().db.domains.len(), n);

    // 有冷資料在磁碟上（在舊的一組檔案裡）：不能在記憶體裡重新分片，改從磁碟讀
    let now = now_ms();
    c3.with_state(|st| st.db.domains.values_mut().for_each(|d| d.last_seen = now - 7 * 24 * 3600 * 1000));
    let (_, ch) = c3.snapshots_sharded(false);
    write_changes(&c3, &dir, &ch);
    assert!(c3.evict_cold(3_600_000, &|_| true).entries > 0);
    let handed = c3.hand_over_db().unwrap();
    cfg["cdn"]["maxEntries"] = json!(200000);
    let reads = Arc::new(AtomicUsize::new(0));
    let read = counting_reader(dir, reads.clone());
    let c4 = Cdn::load_adopting(&cfg, paths, MockNet::new(), &read, Some(handed));
    assert!(!c4.adopted_db());
    assert!(reads.load(Ordering::SeqCst) > 0, "改從磁碟讀");
    assert_eq!(c4.state().db.domains.len(), n);
}

#[test]
fn unwritten_files_are_marked_again() {
    // 舊的一輪的快照寫入器裡還沒寫出去的檔：交出的資料庫裡重新標成要寫，下一輪寫
    let mut d = Db::new(20000);
    let n = d.shards;
    d.remark_unwritten(&db::shard_file(n, 1), false, &[]);
    d.remark_unwritten(&db::shard_file(n, 2), true, &[]);
    d.remark_unwritten(db::HARVEST_FILE, false, &[]);
    d.remark_unwritten(db::MANIFEST, false, &["cdn/domains/1-000.json".to_string()]);
    d.remark_unwritten("cdn/pools.json", false, &[]);
    assert_eq!(d.take_marks(false), vec![(1, db::Mark::Important), (2, db::Mark::Counters)]);
    assert!(d.harvest_dirty);
    assert_eq!(d.manifest_pending, Some(vec!["cdn/domains/1-000.json".to_string()]));
    assert_eq!(db::parse_shard_file(&db::shard_file(16, 3)), Some((16, 3)));
    assert_eq!(db::parse_shard_file("cdn/domains/16-016.json"), None);
    assert_eq!(db::parse_shard_file("cdn/domains/manifest.json"), None);
    assert_eq!(db::parse_shard_file("cdn/domains-x/16-003.json"), None);
}
