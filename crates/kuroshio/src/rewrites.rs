//! 自訂網域對應（3.7.0，`rewrites`）：`nas.example.com → 192.168.1.2`、`*.lab.example.com`。
//!
//! - 精確的名稱優先於萬用字元，比較長的萬用字元優先；`*.lab.example.com` 不含 `lab.example.com` 本身。
//! - 萬用字元不含底線開頭的名稱（`_acme-challenge.nas.example.com` 這類）：那是服務用的記錄，不是主機，
//!   蓋掉會讓 Let's Encrypt 的 DNS 驗證查不到自己的 TXT。
//! - 對應到自己（`www.example.com → www.example.com`）＝例外：不套用萬用字元，照平常的方式解析。
//! - 載入時建好、之後唯讀：查詢路徑不加鎖、不配置記憶體；沒設定時整張表不存在（`Resolver::rewrites` 沒有值）。

use kuroshio_config::chain::flex_bool;
use kuroshio_proto::message::{rtype, RData};
use kuroshio_proto::rewrite::Rewrite;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// 最多幾筆（設定裡的列數，含停用的）
pub const MAX: usize = 256;
/// 對應到另一個網域時，最多一路跟幾層（自訂對應之間、`$dnsrewrite` 之間）
pub const MAX_DEPTH: usize = 8;

/// 狀態頁提醒的開頭（對外開放的詳細頁靠它認出來、拿掉）
pub const WARNING: &str = "自訂網域對應有設定沒有生效";

/// 對應表
#[derive(Debug, Default)]
pub struct Table {
    exact: HashMap<String, Arc<Rewrite>>,
    /// 鍵不含 `*.`
    wild: HashMap<String, Arc<Rewrite>>,
    /// 從外面用加密 DNS 連進來的也套用（`rewritesPublic`）；預設只回答區網與本機
    pub public: bool,
    /// 沒有生效的設定（第幾筆、為什麼）：日誌與狀態頁的提醒用
    problems: Vec<String>,
}

impl Table {
    /// 由設定建立；沒有設定任何一筆時是 None
    pub fn from_cfg(cfg: &Value) -> Option<Table> {
        let mut t = Table {
            public: flex_bool(cfg.get("rewritesPublic"), false).0,
            ..Default::default()
        };
        let list = match cfg.get("rewrites") {
            None | Some(Value::Null) => return None,
            Some(Value::Array(a)) if a.is_empty() => return None,
            Some(Value::Array(a)) => a,
            Some(_) => {
                t.problems.push("rewrites 要是清單，整段沒有套用".into());
                return Some(t);
            }
        };
        // 名稱（含 `*.`）→ 第幾筆先設定的（說明衝突、迴圈時用）
        let mut from: HashMap<String, usize> = HashMap::new();
        let mut built: HashMap<String, Rewrite> = HashMap::new();
        for (i, e) in list.iter().take(MAX).enumerate() {
            if !flex_bool(e.get("enabled"), true).0 {
                continue;
            }
            let text = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
            let (raw, answer) = (text("domain"), text("answer"));
            if let Err(why) = add(&mut built, &mut from, i + 1, &raw, &answer) {
                let name = if raw.is_empty() { String::new() } else { format!("（{raw}）") };
                t.problems.push(format!("第 {} 筆{name}：{why}", i + 1));
            }
        }
        if list.len() > MAX {
            t.problems.push(format!("最多 {MAX} 筆，第 {} 筆以後沒有套用", MAX + 1));
        }
        for (k, r) in built {
            match k.strip_prefix("*.") {
                Some(w) => t.wild.insert(w.to_string(), Arc::new(r)),
                None => t.exact.insert(k, Arc::new(r)),
            };
        }
        t.drop_loops(&from);
        Some(t)
    }

    /// `name`：小寫、不含結尾的點
    pub fn lookup(&self, name: &str) -> Option<Arc<Rewrite>> {
        let hit = self.exact.get(name).or_else(|| {
            if self.wild.is_empty() || name.starts_with('_') {
                return None;
            }
            // 由長到短：先中的就是最長的
            let mut rest = name;
            while let Some((_, parent)) = rest.split_once('.') {
                if let Some(r) = self.wild.get(parent) {
                    return Some(r);
                }
                rest = parent;
            }
            None
        })?;
        // 對應到自己 = 例外：照平常的方式解析
        (hit.cname.as_deref() != Some(name)).then(|| hit.clone())
    }

    /// 生效的名稱有幾個
    pub fn len(&self) -> usize {
        self.exact.len() + self.wild.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 沒有生效的設定（每筆一句）
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// 狀態頁的提醒：全部合成一句，最多列 3 筆
    pub fn warning(&self) -> Option<String> {
        let n = self.problems.len();
        if n == 0 {
            return None;
        }
        let more = if n > 3 {
            format!("；另外還有 {} 筆，見日誌", n - 3)
        } else {
            String::new()
        };
        Some(format!("{WARNING}：{}{more}", self.problems[..n.min(3)].join("；")))
    }

    /// 互相指來指去的（A → B → A）拿掉：一筆的目標固定，所以跟著目標走一遍就知道會不會繞回來
    fn drop_loops(&mut self, from: &HashMap<String, usize>) {
        let mut bad: Vec<String> = Vec::new();
        let all = self
            .exact
            .iter()
            .map(|(k, r)| (k.clone(), r))
            .chain(self.wild.iter().map(|(k, r)| (format!("*.{k}"), r)));
        for (key, start) in all {
            let mut seen: HashSet<*const Rewrite> = HashSet::new();
            let mut cur = start.clone();
            while let Some(next) = cur.cname.as_deref().and_then(|c| self.lookup(c)) {
                if Arc::ptr_eq(&next, start) {
                    bad.push(key);
                    break;
                }
                if !seen.insert(Arc::as_ptr(&next)) {
                    break; // 繞的是別人的圈，由那一圈自己拿掉
                }
                cur = next;
            }
        }
        bad.sort_by_key(|k| from.get(k).copied().unwrap_or(0));
        for k in &bad {
            match k.strip_prefix("*.") {
                Some(w) => self.wild.remove(w),
                None => self.exact.remove(k),
            };
            let i = from.get(k).copied().unwrap_or(0);
            self.problems.push(format!("第 {i} 筆（{k}）：跟其他對應互相指來指去，沒有終點"));
        }
    }
}

fn add(
    built: &mut HashMap<String, Rewrite>,
    from: &mut HashMap<String, usize>,
    i: usize,
    domain: &str,
    answer: &str,
) -> Result<(), String> {
    let (star, base) = match domain.strip_prefix("*.") {
        Some(b) => ("*.", b),
        None => ("", domain),
    };
    if domain.parse::<IpAddr>().is_ok() {
        return Err("網域欄要填網域，不是 IP".into());
    }
    let key = format!("{star}{}", host(base, "網域")?);
    let data = match answer.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => Some((rtype::A, RData::A(v))),
        Ok(IpAddr::V6(v)) => Some((rtype::AAAA, RData::Aaaa(v))),
        Err(_) => None,
    };
    let cname = match &data {
        Some(_) => None,
        None => Some(host(answer, "對應到")?),
    };
    match built.get_mut(&key) {
        None => {
            from.insert(key.clone(), i);
            let r = Rewrite {
                records: data.into_iter().collect(),
                cname,
                ..Default::default()
            };
            built.insert(key, r);
        }
        // 同一個名稱多個 IP：合在一起；重複的不管
        Some(r) => match data {
            Some(d) if r.cname.is_none() => {
                if !r.records.contains(&d) {
                    r.records.push(d);
                }
            }
            None if r.cname == cname => {}
            _ => {
                return Err(format!(
                    "跟第 {} 筆衝突（對應到另一個網域時，同一個名稱只能有那一筆）",
                    from.get(&key).copied().unwrap_or(0)
                ))
            }
        },
    }
    Ok(())
}

/// 整理並檢查主機名稱：小寫、去掉結尾的點；寫錯時說明怎麼改
fn host(s: &str, what: &str) -> Result<String, String> {
    let n = s.trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() {
        return Err(format!("「{what}」是空的"));
    }
    if n.contains("://") || n.contains('/') {
        return Err(format!("「{what}」只填網域或 IP，不要加 https:// 或路徑"));
    }
    if n.contains(':') || n.contains('[') {
        return Err(format!("「{what}」不能指定埠號：DNS 只能對應 IP"));
    }
    if !n.is_ascii() {
        return Err(format!("「{what}」有中文或全形字：中文網域請填 xn-- 開頭的寫法"));
    }
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let numeric = n.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if n.len() > 253 || !n.split('.').all(label) || numeric {
        return Err(format!("「{what}」的格式不對：{s}"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn table(list: Value) -> Table {
        Table::from_cfg(&json!({ "rewrites": list })).unwrap()
    }

    fn ips(t: &Table, name: &str) -> Vec<String> {
        let Some(r) = t.lookup(name) else { return vec![] };
        let ip = |d: &RData| match d {
            RData::A(a) => a.to_string(),
            RData::Aaaa(a) => a.to_string(),
            x => format!("{x:?}"),
        };
        r.records.iter().map(|(_, d)| ip(d)).chain(r.cname.clone()).collect()
    }

    #[test]
    fn nothing_configured_is_none() {
        assert!(Table::from_cfg(&json!({})).is_none());
        assert!(Table::from_cfg(&kuroshio_config::defaults()).is_none(), "預設沒有對應：不設定表");
    }

    #[test]
    fn exact_beats_wildcard_and_longest_wildcard_wins() {
        let t = table(json!([
            { "domain": "*.example.com", "answer": "192.168.1.2" },
            { "domain": "*.lab.example.com", "answer": "192.168.1.3" },
            { "domain": "NAS.lab.Example.com.", "answer": "192.168.1.4" },
            { "domain": "nas.lab.example.com", "answer": "2001:db8::4" },
            { "domain": "nas.lab.example.com", "answer": "192.168.1.5" },
            { "domain": "nas.lab.example.com", "answer": "192.168.1.5" },
            { "domain": "off.example.net", "answer": "192.168.1.9", "enabled": false },
        ]));
        assert_eq!(t.problems(), &[] as &[String]);
        assert_eq!(
            ips(&t, "nas.lab.example.com"),
            ["192.168.1.4", "2001:db8::4", "192.168.1.5"],
            "多個 IP 合在一起"
        );
        assert_eq!(ips(&t, "a.b.lab.example.com"), ["192.168.1.3"], "所有子網域；長的優先");
        assert_eq!(
            ips(&t, "lab.example.com"),
            ["192.168.1.2"],
            "*.lab 不含 lab 本身，由上一層的萬用字元接手"
        );
        assert!(ips(&t, "example.com").is_empty(), "萬用字元不含本身");
        assert!(ips(&t, "notexample.com").is_empty());
        assert!(ips(&t, "off.example.net").is_empty(), "停用的不生效");
        assert!(
            ips(&t, "_acme-challenge.nas.example.com").is_empty(),
            "底線開頭的服務記錄不套萬用字元"
        );
    }

    #[test]
    fn self_mapping_is_an_exception() {
        let t = table(json!([
            { "domain": "*.example.com", "answer": "www.example.com" },
            { "domain": "mail.example.com", "answer": "mail.example.com" },
        ]));
        assert_eq!(ips(&t, "a.example.com"), ["www.example.com"]);
        assert!(t.lookup("www.example.com").is_none(), "目標自己照平常解析，不會繞圈");
        assert!(t.lookup("mail.example.com").is_none(), "例外不會落到萬用字元");
        assert!(t.problems().is_empty());
    }

    #[test]
    fn loops_are_removed_and_reported() {
        let t = table(json!([
            { "domain": "a.example.com", "answer": "b.example.com" },
            { "domain": "b.example.com", "answer": "c.lab.example.com" },
            { "domain": "*.lab.example.com", "answer": "a.example.com" },
            { "domain": "in.example.com", "answer": "a.example.com" },
        ]));
        assert_eq!(t.problems().len(), 3, "{:?}", t.problems());
        assert!(t.problems()[0].starts_with("第 1 筆（a.example.com）"), "{:?}", t.problems());
        assert!(t.lookup("a.example.com").is_none());
        assert_eq!(ips(&t, "in.example.com"), ["a.example.com"], "只是指進圈裡的留著，目標照平常解析");
    }

    /// 寫錯的只略過那一筆，說明是第幾筆、為什麼
    #[test]
    fn bad_entries_are_skipped_with_a_reason() {
        let t = table(json!([
            { "domain": "nas.example.com", "answer": "192.168.1.2:8080" },
            { "domain": "", "answer": "192.168.1.2" },
            { "domain": "*", "answer": "192.168.1.2" },
            { "domain": "web.example.com", "answer": "http://192.168.1.2/" },
            { "domain": "192.168.1.1", "answer": "192.168.1.2" },
            { "domain": "x.example.com", "answer": "192.168.1.999" },
            { "domain": "y.example.com" },
            "bad",
            { "domain": "ok.example.com", "answer": "192.168.1.2" },
            { "domain": "ok.example.com", "answer": "nas.example.net" },
            { "domain": "內網.example.com", "answer": "192.168.1.2" },
        ]));
        assert_eq!(t.len(), 1);
        assert_eq!(ips(&t, "ok.example.com"), ["192.168.1.2"]);
        let p = t.problems();
        assert_eq!(p.len(), 10, "{p:?}");
        assert!(p[0].starts_with("第 1 筆（nas.example.com）") && p[0].contains("埠號"), "{p:?}");
        assert!(p[8].starts_with("第 10 筆") && p[8].contains("跟第 9 筆衝突"), "{p:?}");
        let w = t.warning().unwrap();
        assert!(w.contains("另外還有 7 筆"), "{w}");
        assert!(Table::from_cfg(&json!({ "rewrites": "x" })).unwrap().is_empty());
    }

    #[test]
    fn at_most_256_entries() {
        let list: Vec<Value> = (0..300)
            .map(|i| json!({ "domain": format!("n{i}.example.com"), "answer": "192.168.1.2" }))
            .collect();
        let t = table(json!(list));
        assert_eq!(t.len(), MAX);
        assert!(t.lookup("n255.example.com").is_some() && t.lookup("n256.example.com").is_none());
        assert_eq!(t.problems(), ["最多 256 筆，第 257 筆以後沒有套用"]);
    }
}
