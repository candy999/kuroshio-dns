//! 自訂規則檢查（3.7.0）：逐行指出寫錯、不支援、或不會生效的規則，附白話原因。
//!
//! 只給設定介面用，不在查詢路徑上；解析跟建置用同一份程式（[`crate::custom`]、[`crate::parse`]），結論不會不一致。

use std::collections::HashSet;

use crate::custom::{self, Cond, ExtBody, ExtRule, Line, MAX_CUSTOM_EXTRA, MAX_CUSTOM_SCAN};
use crate::js;
use crate::parse::{badfilter_target, hosts_domain, is_cosmetic, parse_rule, Body, Parsed};

/// 最多列幾筆（之後只計數）
pub const MAX_ISSUES: usize = 200;
/// 列出來的規則文字最長幾個字
const MAX_TEXT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// 整條沒有採用
    Error,
    /// 有採用，但多半不是你要的
    Warn,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// 從 1 開始
    pub line: usize,
    pub level: Level,
    pub text: String,
    pub message: String,
}

/// 檢查結果
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// 有採用的規則數
    pub rules: usize,
    pub errors: usize,
    pub warnings: usize,
    /// 最多 [`MAX_ISSUES`] 筆；`errors`、`warnings` 是全部的數量
    pub issues: Vec<Issue>,
}

/// 裝置清單裡有的名稱與標籤（檢查 `$client`、`$ctag` 寫的在不在清單裡）；沒有就是 None，不檢查
#[derive(Debug, Clone, Copy)]
pub struct Devices<'a> {
    pub names: &'a [String],
    pub tags: &'a [String],
}

impl Report {
    fn add(&mut self, line: usize, level: Level, text: &str, message: impl Into<String>) {
        match level {
            Level::Error => self.errors += 1,
            Level::Warn => self.warnings += 1,
        }
        if self.issues.len() < MAX_ISSUES {
            self.issues.push(Issue {
                line,
                level,
                text: text.chars().take(MAX_TEXT).collect(),
                message: message.into(),
            });
        }
    }
}

/// 檢查一份自訂規則檔
pub fn lint(content: &str, devices: Option<Devices<'_>>) -> Report {
    let mut r = Report::default();
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    // `$badfilter` 要取消的規則在不在這份檔案裡：先收集全部有效的規則文字
    let mut plain: HashSet<&str> = HashSet::new();
    let mut ext: HashSet<String> = HashSet::new();
    let (mut n_ext, mut n_scan) = (0usize, 0usize);
    let mut bad: Vec<(usize, &str, String, bool)> = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let n = i + 1;
        let s = js::trim(custom::strip_comment(raw));
        if s.is_empty() || s.starts_with(['!', '#']) {
            continue;
        }
        if s.starts_with('[') {
            // `[Adblock Plus 2.0]` 這種檔頭
            if !s.ends_with(']') {
                r.add(n, Level::Error, s, "開頭是 [ 的行會被當成檔頭，不是規則");
            }
            continue;
        }
        if is_cosmetic(s) {
            r.add(n, Level::Error, s, "這是隱藏網頁元素的規則，瀏覽器外掛才用得到，DNS 沒辦法套用");
            continue;
        }
        if let Some(d) = hosts_domain(s) {
            hosts(&mut r, n, s, d);
            if matches!(parse_rule(s, false), Parsed::Rule(_)) {
                r.rules += 1;
                plain.insert(s);
            }
            continue;
        }
        match custom::parse(s, 0) {
            Line::Bad(e) => r.add(n, Level::Error, s, e),
            Line::Rule { rule, badfilter } => {
                if badfilter {
                    bad.push((n, s, custom::canonical(s), true));
                    continue;
                }
                if n_ext >= MAX_CUSTOM_EXTRA {
                    r.add(
                        n,
                        Level::Error,
                        s,
                        format!("帶這類修飾詞的規則最多 {MAX_CUSTOM_EXTRA} 條，超過的不採用"),
                    );
                    continue;
                }
                if rule.scan() {
                    if n_scan >= MAX_CUSTOM_SCAN {
                        r.add(n, Level::Error, s, over_scan());
                        continue;
                    }
                    n_scan += 1;
                }
                n_ext += 1;
                r.rules += 1;
                ext.insert(custom::canonical(s));
                ext_warnings(&mut r, n, s, &rule, devices);
            }
            Line::Plain => match parse_rule(s, false) {
                Parsed::Rule(p) => {
                    if p.badfilter {
                        bad.push((n, s, badfilter_target(s), false));
                        continue;
                    }
                    if let Some(t) = p
                        .dnstype
                        .as_ref()
                        .and_then(|d| d.include.iter().chain(&d.exclude).find(|t| crate::qtype_from_name(t).is_none()))
                    {
                        r.add(n, Level::Warn, s, format!("$dnstype 不認得類型「{t}」，這一項不會命中"));
                    }
                    if let Body::Pattern { lit, .. } = &p.body {
                        if lit.is_none() {
                            if n_scan >= MAX_CUSTOM_SCAN {
                                r.add(n, Level::Error, s, over_scan());
                                continue;
                            }
                            n_scan += 1;
                        }
                        if let Some(m) = never_matches(s) {
                            r.add(n, Level::Error, s, m);
                            continue;
                        }
                    }
                    r.rules += 1;
                    plain.insert(s);
                }
                Parsed::Unsupported { regex_feature } => r.add(n, Level::Error, s, unsupported(s, regex_feature)),
                Parsed::Skip => r.add(n, Level::Error, s, "寫錯了，不是有效的規則（正規表示式的括號、中括號有沒有成對？）"),
            },
        }
    }
    for (n, s, target, is_ext) in bad {
        let found = if is_ext { ext.contains(&target) } else { plain.contains(&*target) };
        if found {
            r.rules += 1;
        } else {
            r.add(
                n,
                Level::Warn,
                s,
                "$badfilter 找不到要取消的規則：除了 badfilter 以外要跟那一條寫得一樣（只對自訂規則有效，要取消清單的規則請用 @@）",
            );
        }
    }
    r.issues.sort_by_key(|i| i.line);
    r
}

fn over_scan() -> String {
    format!("這種規則（正規表示式、萬用字元、全部網域）每次查詢都要逐條比對，最多 {MAX_CUSTOM_SCAN} 條，超過的不採用")
}

/// hosts 寫法：擋掉、不採用 IP
fn hosts(r: &mut Report, n: usize, s: &str, d: &str) {
    let ip = s.split(js::is_space).next().unwrap_or("");
    let blocking = ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_unspecified() || a.is_loopback());
    if !matches!(parse_rule(s, false), Parsed::Rule(_)) {
        if !js::is_domain(&js::lower(d)) {
            r.add(n, Level::Error, s, format!("「{d}」不是正確的網域"));
        }
        return;
    }
    if !blocking {
        let kind = if ip.contains(':') { "2001:db8::2" } else { "192.168.1.2" };
        r.add(
            n,
            Level::Warn,
            s,
            format!(
                "這樣寫是「擋掉 {d}」，不會回 {ip}。要讓它指到某個 IP，請用「自訂網域對應」，或改寫成 |{d}^$dnsrewrite=IP（例如 $dnsrewrite={kind}）"
            ),
        );
    }
    let more = s
        .split('#')
        .next()
        .unwrap_or("")
        .split(js::is_space)
        .filter(|x| !x.is_empty())
        .count();
    if more > 2 {
        r.add(n, Level::Warn, s, format!("一行只看第一個網域（{d}），後面的請另外寫一行"));
    }
}

/// 命中不了任何名稱的樣式
fn never_matches(s: &str) -> Option<String> {
    let (p, _) = custom::split_rule(s.strip_prefix("@@").unwrap_or(s));
    if p.starts_with('/') {
        return None;
    }
    if p.chars().any(js::is_space) {
        return Some("網域裡有空白，不會命中（要加註解請另起一行，用 ! 開頭）".into());
    }
    if !p.is_ascii() {
        return Some("網域裡有中文或其他非英文字元，不會命中：請改用 xn-- 開頭的寫法".into());
    }
    if let Some(c) = p.chars().find(|c| !(c.is_ascii_alphanumeric() || "|^*.-_".contains(*c))) {
        return Some(format!("網域裡不會有「{c}」，不會命中"));
    }
    None
}

fn unsupported(s: &str, regex_feature: bool) -> String {
    if regex_feature {
        return "正規表示式用了不支援的語法（反向參照、後顧）".into();
    }
    let rest = s.strip_prefix("@@").unwrap_or(s);
    let (p, opts) = custom::split_rule(rest);
    if let Some(k) = opts.and_then(custom::first_unsupported) {
        return custom::unsupported_key(&k);
    }
    if p.starts_with('/') && !p.ends_with('/') {
        return "以 / 開頭但沒有以 / 結尾：正規表示式要寫成 /…/".into();
    }
    if p.starts_with('/') {
        return "正規表示式規則不能用這個修飾詞".into();
    }
    "有網址路徑，DNS 只看得到網域；要擋整個網域請寫 ||網域^".into()
}

fn ext_warnings(r: &mut Report, n: usize, s: &str, rule: &ExtRule, devices: Option<Devices<'_>>) {
    if matches!(rule.body, ExtBody::All) && rule.unrestricted() {
        let m = match (&rule.rewrite, rule.allow) {
            (Some(_), true) => "這會取消全部的 $dnsrewrite",
            (Some(_), false) => "這會改寫每一台裝置的每一個網域；只要某一台請加 $client=",
            (None, true) => "這會放行每一個網域，過濾清單等於沒有作用；只要某一台請加 $client=",
            (None, false) => "這會擋掉每一台裝置的每一個網域（等於全部斷網）；只要擋某一台請加 $client=",
        };
        r.add(n, Level::Warn, s, m);
    }
    if !rule.scan() {
        // 指定網域的已經確認過是正確的網域
    } else if let Some(m) = never_matches(s) {
        r.add(n, Level::Warn, s, m);
    }
    let Some(d) = devices else { return };
    fn unknown<'a, T>(c: &'a Option<Box<Cond<T>>>, f: impl Fn(&'a T) -> Option<&'a str>, known: &[String]) -> Vec<&'a str> {
        let it = c.iter().flat_map(|c| c.include.iter().chain(&c.exclude));
        it.filter_map(f).filter(|x| !known.iter().any(|k| k == x)).collect()
    }
    let names = unknown(
        &rule.client,
        |c| match c {
            custom::ClientId::Name(n) => Some(&**n),
            _ => None,
        },
        d.names,
    );
    if !names.is_empty() {
        r.add(
            n,
            Level::Warn,
            s,
            format!(
                "裝置清單裡沒有「{}」：名稱要完全相同（大小寫也算），或改用 IP、網段、MAC",
                names.join("」「")
            ),
        );
    }
    let tags = unknown(&rule.ctag, |t| Some(&**t), d.tags);
    if !tags.is_empty() {
        r.add(n, Level::Warn, s, format!("裝置清單裡沒有一台有標籤「{}」", tags.join("」「")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// （行號, 等級, 訊息裡要有的字）
    fn check(content: &str, want: &[(usize, Level, &str)]) -> Report {
        let r = lint(content, None);
        let got: Vec<_> = r.issues.iter().map(|i| (i.line, i.level, &*i.message)).collect();
        assert_eq!(got.len(), want.len(), "{got:#?}");
        for (g, w) in got.iter().zip(want) {
            assert_eq!((g.0, g.1), (w.0, w.1), "{got:#?}");
            assert!(g.2.contains(w.2), "{} 裡要有 {}", g.2, w.2);
        }
        r
    }

    #[test]
    fn good_rules_have_no_issue() {
        let r = check(
            "! 註解\n# 註解\n\n||ads.example.com^\n@@||ok.example.com^$important\n0.0.0.0 bad.example.com # x\nexample.net # 說明\n\
             /^ad[0-9]+\\./\n||*^$client=192.168.1.50\n||example.com^$dnsrewrite=NXDOMAIN\n*$denyallow=com|net\n\
             ||old.example.com^\n||old.example.com^$badfilter\n",
            &[],
        );
        assert_eq!((r.rules, r.errors, r.warnings), (10, 0, 0));
    }

    #[test]
    fn explains_what_is_wrong() {
        use Level::{Error, Warn};
        check(
            &[
                "example.com##.ad",
                "||example.com^$third-party",
                "||example.com/ads.js",
                "/ads[/",
                "/(a)\\1/",
                "||*^",
                "@@||*^",
                "*",
                "192.168.1.2 nas.example.com",
                "0.0.0.0 a.example.com b.example.com",
                "||例子.example.com^",
                "||example.com^ # 說明",
                "||example.com^$client=",
                "||example.com^$dnsrewrite=NXDOMAIN;",
                "||example.com^$dnstype=FOO",
                "||nothere.example.com^$badfilter",
                "||example.com^$respgeo=TW",
                "||example.com^$dnstype=FOO,client=192.168.1.5",
                "/ads",
            ]
            .join("\n"),
            &[
                (1, Error, "網頁元素"),
                (2, Error, "third-party"),
                (3, Error, "網址路徑"),
                (4, Error, "寫錯"),
                (5, Error, "反向參照"),
                (6, Warn, "全部斷網"),
                (7, Warn, "清單等於沒有作用"),
                (8, Error, "範圍太大"),
                (9, Warn, "自訂網域對應"),
                (10, Warn, "第一個網域"),
                (11, Error, "xn--"),
                (12, Error, "空白"),
                (13, Error, "沒有值"),
                (14, Error, "三段"),
                (15, Warn, "FOO"),
                (16, Warn, "找不到"),
                (17, Error, "respgeo"),
                (18, Error, "FOO"),
                (19, Error, "/…/"),
            ],
        );
    }

    #[test]
    fn unknown_devices() {
        let names = ["客廳電視".to_string()];
        let tags = ["device_tv".to_string()];
        let d = Devices {
            names: &names,
            tags: &tags,
        };
        let r = lint(
            "||*^$client=客廳電視|192.168.1.9\n||*^$client=客聽電視\n||*^$ctag=device_tv\n||*^$ctag=device_pc\n",
            Some(d),
        );
        let got: Vec<_> = r.issues.iter().map(|i| i.line).collect();
        assert_eq!(got, [2, 4]);
        assert!(r.issues[0].message.contains("客聽電視"));
    }

    #[test]
    fn caps() {
        let many: String = (0..MAX_CUSTOM_SCAN + 5).map(|i| format!("/^a{i}$/$client=192.168.1.5\n")).collect();
        let r = lint(&many, None);
        assert_eq!((r.rules, r.errors), (MAX_CUSTOM_SCAN, 5));
        let r = lint(&"example.com##x\n".repeat(MAX_ISSUES + 7), None);
        assert_eq!((r.issues.len(), r.errors), (MAX_ISSUES, MAX_ISSUES + 7));
    }
}
