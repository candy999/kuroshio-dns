//! 外來文字（DNS TXT 的版本字串、好友回的錯誤原因…）進到狀態、API 與日誌之前的整理。
//!
//! 只做縱深防禦：去掉控制字元與看不見的格式字元、限制長度。`<`、`>` 這類字元保留，
//! 錯誤原因才看得懂；放進頁面時當純文字顯示是前端的責任。

/// 看不見、會改變顯示方向或斷行的格式字元（Unicode Cf／Zl／Zp 裡常見的幾段）
fn invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0xE0000..=0xE0FFF)
}

/// 整理外來文字：tab、換行換成空白，其他控制字元與看不見的格式字元去掉，連續空白合成一個，
/// 去掉頭尾空白，最多 `max` 個字元
pub fn clean_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut n = 0;
    let mut space = false;
    for c in s.chars() {
        if n >= max {
            break;
        }
        let c = if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c };
        if c.is_control() || invisible(c) {
            continue;
        }
        if c.is_whitespace() {
            // 開頭的空白不留；中間連續的空白只留一個
            space = n > 0;
            continue;
        }
        if space {
            if n + 1 >= max {
                break;
            }
            out.push(' ');
            n += 1;
            space = false;
        }
        out.push(c);
        n += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_control_and_invisible() {
        assert_eq!(clean_text("dnsmasq-2.90", 64), "dnsmasq-2.90");
        assert_eq!(clean_text("a\u{0}b\u{7}c\u{1b}[31md", 64), "abc[31md");
        assert_eq!(clean_text("a\r\nb\tc", 64), "a b c");
        assert_eq!(clean_text("  x   y  ", 64), "x y");
        assert_eq!(clean_text("ab\u{202E}cd\u{200B}e\u{FEFF}\u{2028}f", 64), "abcdef");
        assert_eq!(clean_text("\u{7f}\u{85}", 64), "");
    }

    #[test]
    fn keeps_markup_characters_and_unicode() {
        // 「<」「>」「&」「"」保留（錯誤原因才看得懂），放進頁面時由前端當純文字
        assert_eq!(clean_text("<img src=x onerror=1>", 64), "<img src=x onerror=1>");
        assert_eq!(
            clean_text("對方回應 403 \"forbidden\" & 'x'", 64),
            "對方回應 403 \"forbidden\" & 'x'"
        );
    }

    #[test]
    fn limits_length_in_chars() {
        assert_eq!(clean_text(&"x".repeat(100), 64).chars().count(), 64);
        assert_eq!(clean_text(&"台".repeat(100), 10), "台".repeat(10));
        // 空白不會讓長度超過上限
        assert_eq!(clean_text("abc def", 4), "abc");
        assert_eq!(clean_text("abc def", 5), "abc d");
        assert_eq!(clean_text("abc", 0), "");
    }
}
