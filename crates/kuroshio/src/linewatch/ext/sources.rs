//! 內建的來源與服務清單（`data/linewatch/sources.json`）

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use tracing::warn;

/// 跟執行檔一起編進去的一份：資料目錄沒有這個檔（舊的套件內容）時照樣能用
const BUILTIN: &str = include_str!("../../../../../data/linewatch/sources.json");
const FILE: &str = "linewatch/sources.json";
/// 最多收幾筆（檔案壞掉或被改大時不會排出一大堆工作）
const MAX: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// 黑潮會換節點的 CDN 業者
    Cdn,
    /// 常用的網路服務
    Svc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Statuspage,
    Aws,
    Google,
    Rss,
    Instatus,
    Apple,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Source {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    /// `kuroshio_cdn::providers` 的代號
    #[serde(default)]
    pub provider: Option<String>,
    /// 給人看的狀態頁；Statuspage 也是讀取的起點。沒有就是沒有官方來源，只由黑潮自己量
    #[serde(default)]
    pub base: Option<String>,
    /// 實際讀取的網址（Statuspage 不用寫）
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub format: Format,
    /// 另外讀 `components.json` 與 `incidents/unresolved.json`
    #[serde(default)]
    pub components: bool,
    /// 地點代號 → 組件名稱裡要有的字串，或區域代號（AWS）
    #[serde(default)]
    pub pops: BTreeMap<String, String>,
    /// 只看這些產品的事件
    #[serde(default)]
    pub products: Vec<String>,
    /// 多久讀一次（分鐘）；沒寫用這一類的預設
    #[serde(default)]
    pub every_min: Option<u32>,
    #[serde(default)]
    pub every_min_lite: Option<u32>,
    /// 服務的網域（自己或子網域）；第一個是檢查用的首頁主機
    #[serde(default)]
    pub hosts: Vec<String>,
}

#[derive(Deserialize)]
struct File {
    status: Vec<Source>,
}

impl Source {
    /// 狀態檔的網址；`None`＝沒有官方來源
    pub fn status_url(&self) -> Option<String> {
        match (self.format, &self.base, &self.url) {
            (Format::Statuspage, Some(b), _) => Some(format!("{b}/api/v2/status.json")),
            (_, _, Some(u)) => Some(u.clone()),
            _ => None,
        }
    }

    pub fn pop_list(&self) -> Vec<(String, String)> {
        self.pops.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    /// 狀態檔的大小上限（位元組）；2027-01-01 實測的大小寫在後面
    pub fn max_bytes(&self) -> u64 {
        1024 * match self.format {
            Format::Statuspage => 8, // 0.2 KB
            Format::Aws => 1024,     // 231 KB（UTF-16，兩件事件）
            Format::Google => 512,   // 292 KB、267 KB；平常只讀前面一小段
            Format::Rss => 64,       // 0.6 KB
            Format::Instatus => 64,  // 3.5 KB
            Format::Apple => 64,     // 5.5 KB
        }
    }

    fn valid(&self) -> bool {
        let https = |u: &Option<String>| {
            u.as_ref()
                .is_none_or(|u| u.starts_with("https://") && !u.contains(char::is_whitespace))
        };
        !self.id.is_empty() && self.id.len() <= 32 && !self.name.is_empty() && https(&self.base) && https(&self.url)
    }
}

/// 讀 `<資料目錄>/linewatch/sources.json`；沒有或壞掉就用編進執行檔的那一份
pub fn load(data_dir: &Path) -> Vec<Source> {
    let p = data_dir.join(FILE);
    let text = std::fs::read_to_string(&p).unwrap_or_default();
    if !text.is_empty() {
        match parse(&text) {
            Ok(v) => return v,
            Err(e) => warn!("線路與服務觀測：{} 讀不懂（{e}），改用內建的清單", p.display()),
        }
    }
    builtin()
}

pub fn builtin() -> Vec<Source> {
    parse(BUILTIN).unwrap_or_default()
}

fn parse(text: &str) -> serde_json::Result<Vec<Source>> {
    let f: File = serde_json::from_str(text)?;
    let mut seen = std::collections::HashSet::new();
    let ok = |s: &Source| s.valid() && seen.insert(s.id.clone());
    Ok(f.status.into_iter().filter(ok).take(MAX).collect())
}
