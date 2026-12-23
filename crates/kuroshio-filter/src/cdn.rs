//! 整個 CDN 的網域後綴（3.6.9）：清單寫了擋掉整個後綴的規則（`||cloudfront.net^`）就不採用。
//!
//! 2026-12-23 傍晚，`*.cloudfront.net` 疑似整個進了台灣的 DNS 封鎖名單，很多正常網站的圖片、付款、App 一起打不開；
//! 黑潮預設也訂閱停止解析名單，而且一天才更新一次，照收的話會比業者的 DNS 恢復得更慢。
//!
//! 只收「很多互不相關的網站共用的 CDN 主機名稱」，擋掉整個後綴一定是誤擋。這些不收：
//! - 清單故意整個擋的平台（免費架站、IPFS 閘道、CDN 自己的遙測）：擋不擋是清單的選擇
//! - CDN 業者的官網
//!
//! 只在建置過濾器時比對，查詢時沒有成本。清單擋某一個子網域（`||d111.cloudfront.net^`）照樣有效；
//! 自訂規則不受限（使用者明確要擋就擋）。

/// 依字母順序（二分搜尋）
const SHARED: &[&str] = &[
    "aaplimg.com",
    "akadns.net",
    "akamai.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaized.net",
    "azureedge.net",
    "azurefd.net",
    "azurewebsites.net",
    "b-cdn.net",
    "cdn-apple.com",
    "cdn.cloudflare.net",
    "cdn.hinet.net",
    "cdn77.org",
    "cloudflare.net",
    "cloudfront.net",
    "edgecastcdn.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "fastlylb.net",
    "gcdn.co",
    "global.ssl.fastly.net",
    "googleusercontent.com",
    "gvt1.com",
    "msecnd.net",
    "trafficmanager.net",
    "vo.msecnd.net",
];

/// 這個網域後綴（小寫）是不是整個 CDN
pub(crate) fn shared_suffix(d: &str) -> Option<&'static str> {
    SHARED.binary_search(&d).ok().map(|i| SHARED[i])
}

/// 萬用字元、正規表示式：會不會擋掉整個 CDN。規則文字裡要有那個後綴才試，所以絕大多數的規則只做字串搜尋。
/// 用兩個長得不一樣的子網域試，擋得到任何一個就算
pub(crate) fn shared_pattern(text: &str, is_match: impl Fn(&str) -> bool) -> Option<&'static str> {
    let plain = text.replace('\\', "").to_ascii_lowercase();
    SHARED
        .iter()
        .copied()
        .find(|s| plain.contains(s) && (is_match(&format!("kuroshio-7x.{s}")) || is_match(&format!("d0k1u2r3o4s5h6.{s}"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        assert!(SHARED.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(shared_suffix("cloudfront.net"), Some("cloudfront.net"));
        assert_eq!(shared_suffix("d111.cloudfront.net"), None);
        assert_eq!(shared_suffix("net"), None);
    }
}
