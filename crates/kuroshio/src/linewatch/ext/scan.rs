//! 邊收邊讀的 JSON：收到一段就往前走一段，只把走到的值交給 [`Visit`]，不留整份內容。
//!
//! 官方狀態頁的檔案大（2027-01-01 實測：AWS 231 KB、Google Cloud 292 KB、Cloudflare 的組件 178 KB），要的只有幾個欄位。
//! 整份收進記憶體再解析，在 128 MB 的路由器上每次都要多佔幾百 KB；這裡固定只用幾 KB，
//! 而且讀到夠了可以叫下載停下來（[`Flow::Stop`]）

use anyhow::{bail, Result};

/// 一個字串最多留幾個位元組（後面的照樣走過、不留）
const STR_MAX: usize = 1024;
/// 鍵最多留幾個位元組
const KEY_MAX: usize = 96;
/// 最多幾層（外部內容，不能讓對方決定我們要記多少層）
const DEPTH_MAX: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    More,
    /// 夠了：後面的不必再下載
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Val<'a> {
    Str(&'a str),
    /// 數字、true、false、null 的原文
    Lit(&'a str),
}

impl<'a> Val<'a> {
    pub fn str(self) -> Option<&'a str> {
        match self {
            Val::Str(s) => Some(s),
            Val::Lit(_) => None,
        }
    }

    /// 數字，或內容是數字的字串
    pub fn num(self) -> Option<f64> {
        let (Val::Str(s) | Val::Lit(s)) = self;
        s.trim().parse::<f64>().ok().filter(|n| n.is_finite())
    }
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    arr: bool,
    /// 目前的鍵在 `keys` 裡的起點（到下一層的起點或結尾）
    start: usize,
}

/// 目前走到哪裡
#[derive(Debug, Default)]
pub struct Path {
    keys: String,
    frames: Vec<Frame>,
}

impl Path {
    /// 第 `d` 層的鍵；陣列是空字串
    pub fn key(&self, d: usize) -> &str {
        let Some(f) = self.frames.get(d) else { return "" };
        let end = self.frames.get(d + 1).map_or(self.keys.len(), |n| n.start);
        &self.keys[f.start..end]
    }

    /// 跟樣式比對：`*` 是陣列的一個元素、`?` 是任何一個鍵，其他是鍵的名稱
    pub fn is(&self, pat: &[&str]) -> bool {
        self.frames.len() == pat.len()
            && self.frames.iter().enumerate().zip(pat).all(|((d, f), p)| match *p {
                "*" => f.arr,
                "?" => !f.arr,
                k => !f.arr && self.key(d) == k,
            })
    }

    /// 在 `pat` 這個物件裡的一個欄位上（欄位名稱用 [`key`](Path::key) 拿）
    pub fn in_obj(&self, pat: &[&str]) -> bool {
        self.frames.len() == pat.len() + 1
            && pat
                .iter()
                .enumerate()
                .all(|(d, p)| if *p == "*" { self.frames[d].arr } else { self.key(d) == *p })
    }

    fn set_key(&mut self, k: &str) {
        if let Some(f) = self.frames.last() {
            self.keys.truncate(f.start);
            self.keys.push_str(k);
        }
    }
}

/// 收值的一端。`open`／`close` 的路徑是那個物件或陣列自己的位置（最外層是空的）
pub trait Visit {
    fn open(&mut self, _p: &Path) {}
    fn value(&mut self, _p: &Path, _v: Val) -> Flow {
        Flow::More
    }
    fn close(&mut self, _p: &Path) -> Flow {
        Flow::More
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Value,
    /// `[` 之後：值或 `]`
    First,
    /// `{` 之後：鍵或 `}`
    FirstKey,
    Key,
    Colon,
    Comma,
    Str,
    Esc,
    Uni(u8),
    Lit,
    Done,
}

pub struct Scanner {
    st: St,
    path: Path,
    buf: Vec<u8>,
    in_key: bool,
    uni: u32,
    /// `\uD8xx` 之後等另一半
    hi: u32,
    bom: u8,
}

impl Default for Scanner {
    fn default() -> Self {
        Scanner {
            st: St::Value,
            path: Path::default(),
            buf: Vec::new(),
            in_key: false,
            uni: 0,
            hi: 0,
            bom: 0,
        }
    }
}

impl Scanner {
    pub fn feed(&mut self, d: &[u8], v: &mut dyn Visit) -> Result<Flow> {
        let mut i = 0;
        while i < d.len() {
            let b = d[i];
            match self.st {
                St::Str => {
                    let j = d[i..].iter().position(|c| matches!(c, b'"' | b'\\')).map_or(d.len(), |n| i + n);
                    if j > i {
                        self.lone();
                        self.push(&d[i..j]);
                    }
                    i = j + 1;
                    match d.get(j) {
                        Some(b'"') => {
                            self.lone();
                            if self.end_str(v) == Flow::Stop {
                                return Ok(Flow::Stop);
                            }
                        }
                        Some(_) => self.st = St::Esc,
                        None => break,
                    }
                    continue;
                }
                St::Esc => {
                    if b == b'u' {
                        (self.uni, self.st) = (0, St::Uni(0));
                    } else {
                        let c = match b {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'r' => b'\r',
                            b'b' => 8,
                            b'f' => 12,
                            b'"' | b'\\' | b'/' => b,
                            _ => bail!("JSON 的跳脫字元不對"),
                        };
                        self.lone();
                        self.push(&[c]);
                        self.st = St::Str;
                    }
                }
                St::Uni(n) => {
                    let Some(h) = (b as char).to_digit(16) else {
                        bail!("JSON 的 \\u 不對")
                    };
                    self.uni = self.uni << 4 | h;
                    self.st = if n < 3 {
                        St::Uni(n + 1)
                    } else {
                        self.unicode();
                        St::Str
                    };
                }
                St::Lit => {
                    if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                        self.push(&[b]);
                    } else {
                        if self.end_lit(v)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                        continue; // 這個字元還沒處理
                    }
                }
                _ if b.is_ascii_whitespace() => {}
                St::Value if self.path.frames.is_empty() && self.bom < 3 && b == [0xEF, 0xBB, 0xBF][self.bom as usize] => self.bom += 1,
                St::First if b == b']' => {
                    if self.end_box(v, true)? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
                St::Value | St::First => match b {
                    b'{' | b'[' => {
                        if self.path.frames.len() >= DEPTH_MAX {
                            bail!("JSON 太多層");
                        }
                        v.open(&self.path);
                        self.path.frames.push(Frame {
                            arr: b == b'[',
                            start: self.path.keys.len(),
                        });
                        self.st = if b == b'[' { St::First } else { St::FirstKey };
                    }
                    b'"' => self.begin(St::Str, false),
                    b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
                        self.begin(St::Lit, false);
                        self.push(&[b]);
                    }
                    _ => bail!("JSON 格式錯誤"),
                },
                St::FirstKey if b == b'}' => {
                    if self.end_box(v, false)? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
                St::FirstKey | St::Key => match b {
                    b'"' => self.begin(St::Str, true),
                    _ => bail!("JSON 缺少鍵"),
                },
                St::Colon => match b {
                    b':' => self.st = St::Value,
                    _ => bail!("JSON 缺少冒號"),
                },
                St::Comma => match b {
                    b',' => self.st = if self.in_arr() { St::Value } else { St::Key },
                    b']' | b'}' => {
                        if self.end_box(v, b == b']')? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    }
                    _ => bail!("JSON 缺少逗號"),
                },
                St::Done => bail!("JSON 後面還有內容"),
            }
            i += 1;
        }
        Ok(Flow::More)
    }

    /// 內容收完：沒有走到最外層的結尾就是不完整
    pub fn finish(&self) -> Result<()> {
        if self.st != St::Done {
            bail!("JSON 不完整");
        }
        Ok(())
    }

    fn in_arr(&self) -> bool {
        self.path.frames.last().is_some_and(|f| f.arr)
    }

    fn begin(&mut self, st: St, key: bool) {
        self.buf.clear();
        (self.st, self.in_key) = (st, key);
    }

    fn push(&mut self, d: &[u8]) {
        let max = if self.in_key { KEY_MAX } else { STR_MAX };
        let n = d.len().min(max.saturating_sub(self.buf.len()));
        self.buf.extend_from_slice(&d[..n]);
    }

    fn push_char(&mut self, c: char) {
        let mut b = [0; 4];
        self.push(c.encode_utf8(&mut b).as_bytes());
    }

    /// 只有前半、等不到後半的代理字元：補一個替代字元
    fn lone(&mut self) {
        if self.hi != 0 {
            self.hi = 0;
            self.push_char(char::REPLACEMENT_CHARACTER);
        }
    }

    fn unicode(&mut self) {
        let u = self.uni;
        if (0xDC00..0xE000).contains(&u) && self.hi != 0 {
            let c = 0x10000 + ((self.hi - 0xD800) << 10) + (u - 0xDC00);
            self.hi = 0;
            self.push_char(char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER));
            return;
        }
        self.lone();
        if (0xD800..0xDC00).contains(&u) {
            self.hi = u;
        } else {
            self.push_char(char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER));
        }
    }

    fn after(&mut self) {
        self.st = if self.path.frames.is_empty() { St::Done } else { St::Comma };
    }

    fn end_str(&mut self, v: &mut dyn Visit) -> Flow {
        let s = utf8_head(&self.buf);
        if self.in_key {
            self.path.set_key(&s);
            self.st = St::Colon;
            return Flow::More;
        }
        let f = v.value(&self.path, Val::Str(&s));
        self.after();
        f
    }

    fn end_lit(&mut self, v: &mut dyn Visit) -> Result<Flow> {
        let s = utf8_head(&self.buf);
        if !matches!(&*s, "true" | "false" | "null") && s.parse::<f64>().is_err() {
            bail!("JSON 的值不對");
        }
        let f = v.value(&self.path, Val::Lit(&s));
        self.after();
        Ok(f)
    }

    fn end_box(&mut self, v: &mut dyn Visit, arr: bool) -> Result<Flow> {
        match self.path.frames.pop() {
            Some(f) if f.arr == arr => self.path.keys.truncate(f.start),
            _ => bail!("JSON 的括號不成對"),
        }
        let f = v.close(&self.path);
        self.after();
        Ok(f)
    }
}

/// 位元組轉文字；截在一個字中間時丟掉那半個字
fn utf8_head(b: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(b) {
        Ok(s) => s.into(),
        Err(e) if e.error_len().is_none() => String::from_utf8_lossy(&b[..e.valid_up_to()]),
        Err(_) => String::from_utf8_lossy(b),
    }
}

/// UTF-16（AWS 的公開事件）邊收邊轉成 UTF-8；不是 UTF-16 就照原樣交出去
#[derive(Debug, Default)]
pub struct Utf16 {
    /// 還不知道是哪一種時先留著的前兩個位元組
    head: Vec<u8>,
    kind: Option<Enc>,
    odd: Option<u8>,
    hi: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enc {
    Utf8,
    Le,
    Be,
}

impl Utf16 {
    /// 把 `d` 轉好交給 `out`（一次最多約 1 KB，不另外存整份）
    pub fn feed(&mut self, mut d: &[u8], out: &mut dyn FnMut(&[u8]) -> Result<Flow>) -> Result<Flow> {
        let head;
        if self.kind.is_none() {
            let n = (2 - self.head.len()).min(d.len());
            self.head.extend_from_slice(&d[..n]);
            d = &d[n..];
            if self.head.len() < 2 {
                return Ok(Flow::More);
            }
            let (k, bom) = match (self.head[0], self.head[1]) {
                (0xFF, 0xFE) => (Enc::Le, true),
                (0xFE, 0xFF) => (Enc::Be, true),
                (_, 0) => (Enc::Le, false),
                (0, _) => (Enc::Be, false),
                _ => (Enc::Utf8, false),
            };
            self.kind = Some(k);
            head = std::mem::take(&mut self.head);
            if !bom && self.conv(&head, k, out)? == Flow::Stop {
                return Ok(Flow::Stop);
            }
        }
        self.conv(d, self.kind.unwrap_or(Enc::Utf8), out)
    }

    fn conv(&mut self, d: &[u8], k: Enc, out: &mut dyn FnMut(&[u8]) -> Result<Flow>) -> Result<Flow> {
        if k == Enc::Utf8 {
            return out(d);
        }
        let mut buf = String::with_capacity(1024);
        for &b in d {
            let Some(a) = self.odd.take() else {
                self.odd = Some(b);
                continue;
            };
            let u = if k == Enc::Be {
                u16::from_be_bytes([a, b])
            } else {
                u16::from_le_bytes([a, b])
            };
            match (self.hi.take(), u) {
                (Some(h), 0xDC00..=0xDFFF) => buf.extend(char::decode_utf16([h, u]).flatten()),
                (h, _) => {
                    if h.is_some() {
                        buf.push(char::REPLACEMENT_CHARACTER);
                    }
                    match u {
                        0xD800..=0xDBFF => self.hi = Some(u),
                        _ => buf.push(char::from_u32(u as u32).unwrap_or(char::REPLACEMENT_CHARACTER)),
                    }
                }
            }
            if buf.len() >= 1000 {
                if out(buf.as_bytes())? == Flow::Stop {
                    return Ok(Flow::Stop);
                }
                buf.clear();
            }
        }
        out(buf.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, Value};

    /// 把走到的東西拼回 `Value`，跟 serde_json 的結果比
    #[derive(Default)]
    struct Build {
        stack: Vec<Value>,
        root: Option<Value>,
    }

    impl Build {
        fn put(&mut self, p: &Path, v: Value) {
            let k = p.key(p.frames.len().saturating_sub(1)).to_string();
            match self.stack.last_mut() {
                None => self.root = Some(v),
                Some(Value::Array(a)) => a.push(v),
                Some(o) => o[k] = v,
            }
        }
    }

    impl Visit for Build {
        fn open(&mut self, p: &Path) {
            self.fix(p);
            self.stack.push(Value::Null);
        }
        fn value(&mut self, p: &Path, v: Val) -> Flow {
            self.fix(p);
            self.put(
                p,
                match v {
                    Val::Str(s) => Value::String(s.into()),
                    Val::Lit(s) => serde_json::from_str(s).unwrap(),
                },
            );
            Flow::More
        }
        fn close(&mut self, p: &Path) -> Flow {
            let v = self.stack.pop().unwrap();
            self.put(p, v);
            Flow::More
        }
    }

    impl Build {
        /// 第一個值進來時才知道外面那層是陣列還是物件
        fn fix(&mut self, p: &Path) {
            if let Some(v) = self.stack.last_mut() {
                if v.is_null() {
                    *v = if p.frames.last().unwrap().arr {
                        Value::Array(vec![])
                    } else {
                        Value::Object(Map::new())
                    };
                }
            }
        }
    }

    /// 空的物件與陣列分不出來（`Build` 沒有記），比對前都當成 null
    fn norm(v: Value) -> Value {
        match v {
            Value::Array(a) if a.is_empty() => Value::Null,
            Value::Object(o) if o.is_empty() => Value::Null,
            Value::Array(a) => Value::Array(a.into_iter().map(norm).collect()),
            Value::Object(o) => Value::Object(o.into_iter().map(|(k, v)| (k, norm(v))).collect()),
            v => v,
        }
    }

    fn scan(d: &[u8], step: usize) -> Result<Value> {
        let (mut s, mut b) = (Scanner::default(), Build::default());
        for c in d.chunks(step) {
            s.feed(c, &mut b)?;
        }
        s.finish()?;
        Ok(b.root.unwrap())
    }

    #[test]
    fn same_as_serde_json_at_any_chunk_size() {
        let t = r#" {"a":[1,-2.5e3,true,false,null,"x\"\\\/\n\u4f60\ud83d\ude00好"],"b":{"c":{"d":[[],{},[{"e":""}]]}},"":"空鍵","f":[{"g":1},{"g":2}]} "#;
        let want = norm(serde_json::from_str(t).unwrap());
        for step in 1..40 {
            assert_eq!(norm(scan(t.as_bytes(), step).unwrap()), want, "每段 {step} 個位元組");
        }
        for f in [
            "status-cloudflare.json",
            "components.json",
            "atlas-1013.json",
            "gcp.json",
            "apple.json",
            "gcore.json",
        ] {
            let d = std::fs::read(super::super::tests::sample_path(f)).unwrap();
            let want: Value = serde_json::from_slice(&d).unwrap();
            assert_eq!(norm(scan(&d, 77).unwrap()), norm(want), "{f}");
        }
    }

    #[test]
    fn broken_json_is_an_error_not_a_panic() {
        for t in [
            "",
            "{",
            "[1,",
            "{\"a\"}",
            "{\"a\":}",
            "[1 2]",
            "[}",
            "{]",
            "nope",
            "[1]x",
            "\"abc",
            "[\"\\q\"]",
            "[\"\\u12g4\"]",
            "{1:2}",
        ] {
            assert!(scan(t.as_bytes(), 3).is_err(), "{t}");
        }
        assert!(scan("[".repeat(100).as_bytes(), 7).is_err(), "太多層");
        // 只有一半的代理字元、截在字中間都不會壞
        assert_eq!(scan(br#"["\ud83dA"]"#, 2).unwrap()[0], "\u{fffd}A");
        let long = format!("[\"{}\"]", "好".repeat(2000));
        let v = scan(long.as_bytes(), 50).unwrap();
        let s = v[0].as_str().unwrap();
        assert!(s.len() <= STR_MAX && s.chars().all(|c| c == '好'));
    }

    #[test]
    fn utf16_both_orders_with_and_without_bom() {
        let t = "[{\"a\":\"你好😀\"}]";
        for (be, bom) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut d = Vec::new();
            for u in bom.then_some(0xFEFF).into_iter().chain(t.encode_utf16()) {
                d.extend(if be { u.to_be_bytes() } else { u.to_le_bytes() });
            }
            for step in [1, 2, 3, 7, 100] {
                let (mut u, mut out) = (Utf16::default(), Vec::new());
                for c in d.chunks(step) {
                    u.feed(c, &mut |x| {
                        out.extend_from_slice(x);
                        Ok(Flow::More)
                    })
                    .unwrap();
                }
                assert_eq!(String::from_utf8(out).unwrap(), t, "be={be} bom={bom} step={step}");
            }
        }
        let (mut u, mut out) = (Utf16::default(), Vec::new());
        u.feed(b"[]", &mut |x| {
            out.extend_from_slice(x);
            Ok(Flow::More)
        })
        .unwrap();
        assert_eq!(out, b"[]", "原本就是 UTF-8 也能讀");
    }
}
