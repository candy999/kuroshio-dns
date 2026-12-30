//! 用戶端：加好友、通知、同步、poke、金鑰輪替、定時工作；收到資料後的檢查與品質分數（規格 03 第 6–8 節）

use crate::envelope::*;
use crate::identity::KeyInfo;
use crate::node::{Community, Job, OldVersion, PeerIdentity, State};
use crate::peers::{Rel, View};
use crate::provider::{CrossHint, NodeCandidate, RangeCheck, Received, SiteHint, UpstreamCandidate};
use crate::score::{self, Kind, Outcome};
use crate::share::{limit_of, validate, Check};
use crate::transport::{Endpoint, Reply};
use crate::util::{hex, now_ms, random_bytes, site_hash, valid_domain, DAY, HOUR};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// 回應的問題
#[derive(Debug)]
pub(crate) enum ReplyErr {
    /// 對方回錯誤（狀態碼、代碼、要求的 PoW 位元）
    Status(u16, String, Option<u8>),
    /// 已知金鑰、簽名卻不符
    Forged,
    /// 格式錯誤、超過上限
    Malformed(String),
    /// 內容沒問題，但超過這台放得下的大小（3.7.2）
    NoRoom(String),
    /// 不認得的金鑰（可能輪替了、還沒拿到）
    UnknownKey,
}

impl std::fmt::Display for ReplyErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplyErr::Status(s, c, _) => write!(f, "對方回應 {s} {c}"),
            ReplyErr::Forged => f.write_str("回應簽名不符"),
            ReplyErr::Malformed(e) => write!(f, "回應格式錯誤：{e}"),
            ReplyErr::NoRoom(e) => write!(f, "對方的資料{e}，這台放不下，先不收"),
            ReplyErr::UnknownKey => f.write_str("回應的金鑰不認得"),
        }
    }
}

/// 動作失敗的回應：原因可能帶著好友回的文字，整理過才放進 API（3.5.3）
fn fail(reason: impl std::fmt::Display) -> Value {
    json!({ "ok": false, "reason": crate::util::clean(&reason.to_string(), crate::util::REASON_MAX) })
}

/// 好友給的上游候選，全部好友合計最多幾個（每日評測要一個一個測，不能讓好友一多就放大）
pub const MAX_UPSTREAM_CANDIDATES: usize = 100;

/// 收到的上游候選（所有好友合併）：越多好友提到的越前面，同樣多的照網址排（每次結果一樣），最多
/// [`MAX_UPSTREAM_CANDIDATES`] 個。`use_upstreams` 關掉時一個都不給（設定 `community.useUpstreams`）
pub(crate) fn upstream_ids(st: &State, use_upstreams: bool) -> Vec<String> {
    if !use_upstreams {
        return vec![];
    }
    merge_upstreams(
        st.remote
            .iter()
            .filter(|(d, _)| {
                st.store
                    .get(d)
                    .map(|p| p.rel == Rel::Friend && !score::is_paused(&p.score, Kind::Upstream))
                    .unwrap_or(false)
            })
            .map(|(_, r)| {
                r.recs
                    .values()
                    .filter(|x| x.kind == "upstream")
                    .filter_map(|x| x.url.as_deref())
                    .collect()
            }),
    )
}

/// 合併每個好友的上游清單：（提到的好友數由多到少, 網址）排序，取前 [`MAX_UPSTREAM_CANDIDATES`] 個
pub(crate) fn merge_upstreams<'a>(lists: impl IntoIterator<Item = Vec<&'a str>>) -> Vec<String> {
    let mut n: HashMap<&'a str, u32> = HashMap::new();
    for mut l in lists {
        l.sort_unstable();
        l.dedup();
        for u in l {
            *n.entry(u).or_default() += 1;
        }
    }
    let mut v: Vec<(&str, u32)> = n.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v.into_iter().take(MAX_UPSTREAM_CANDIDATES).map(|(u, _)| u.to_string()).collect()
}

/// 收到的記錄先處理哪一種（全部好友的資料有總量上限，滿了之後的新記錄不收）：
/// 節點、上游筆數少又最有用，先收；網站提示最多，最後
fn kind_rank(r: &crate::envelope::Lenient) -> u8 {
    match r.0.as_ref().map(|x| x.kind.as_str()) {
        Some("node") => 0,
        Some("upstream") => 1,
        Some("cross") => 2,
        Some("site") => 3,
        _ => 4,
    }
}

/// 好友提示的一個 IP，與提到它的好友
#[derive(Debug, Clone, PartialEq)]
pub struct Hint {
    pub ip: IpAddr,
    pub from: Vec<String>,
}

impl Community {
    // ---------------- 送出與驗證 ----------------

    /// 送一個簽好名的信封給對方：依管道順序試，成功的管道記下來
    pub(crate) async fn post_env(&self, domain: &str, action: &str, env: &Envelope, max_wire: usize) -> Result<Reply> {
        self.post_each(domain, action, max_wire, || env.clone()).await
    }

    /// 依序試每個端點；`make` 每試一個端點就叫一次。
    /// 前一個端點可能已經收下訊息、只是回應沒傳回來，同一個 nonce 再送會被對方當成重放，
    /// 所以能重做的訊息（sync、relation、poke）每個端點都用新的 nonce 重新簽。
    async fn post_each(&self, domain: &str, action: &str, max_wire: usize, make: impl Fn() -> Envelope) -> Result<Reply> {
        let eps = self.peer_endpoints(domain);
        // 3.6.7：每個管道的錯誤都記下來，全部失敗時一起回報（以前只留最後一個：HTTPS 的埠被別的服務接走、
        // 憑證不符，卡片上卻只看到 DoT 的「Connection refused」）
        let mut errs: Vec<String> = Vec::new();
        // 不是黑潮回的錯誤（例如埠被別的網站接走回 404）：先記著、繼續試下一個管道；都不通才交給呼叫端判斷（舊版 v1）
        let mut foreign: Option<Reply> = None;
        for ep in eps {
            let env = make();
            let name = channel_name(ep.scheme);
            match crate::transport::call(&*self.resolver, &ep, action, Some(&env), self.timeouts(max_wire)).await {
                // 3.7.2：回 200 的也算（埠被別的網站接走，回一頁 HTML）。以前當成好友的格式錯誤，3 次就永久封鎖
                Ok(r) if Envelope::decode(&r.body).is_err() => {
                    tracing::debug!("社群 {domain} {action} 經 {ep}：HTTP {}，不是黑潮的回應，換下一個管道", r.status);
                    errs.push(format!("{name}：HTTP {}，不是黑潮的回應", r.status));
                    foreign.get_or_insert(r);
                }
                Ok(r) => {
                    let mut st = self.lock();
                    if let Some(p) = st.store.get_mut(domain) {
                        let ch = ep.scheme.as_str();
                        if p.rel == Rel::Friend {
                            // 3.6.11：連線品質用平常跟好友連線的時間算，不另外送查詢；換管道就重新累積
                            let same = p.channel.as_deref() == Some(ch);
                            p.info.note_connect(r.connect_ms, same);
                        }
                        p.channel = Some(ch.to_string());
                    }
                    return Ok(r);
                }
                // 回應超過上限：對方有回應、只是內容不對，換管道只會再收一次大檔；原樣交給呼叫端記錄
                Err(e) if e.downcast_ref::<crate::transport::TooLarge>().is_some() => return Err(e),
                Err(e) => {
                    tracing::debug!("社群 {domain} {action} 經 {ep} 失敗：{e}");
                    errs.push(format!("{name}：{e}"));
                }
            }
        }
        if let Some(r) = foreign {
            return Ok(r);
        }
        if errs.is_empty() {
            return Err(anyhow!("沒有可用的端點"));
        }
        Err(anyhow!("{}", errs.join("；")))
    }

    pub(crate) async fn post(&self, domain: &str, action: &str, body: Vec<u8>, max_wire: usize) -> Result<Reply> {
        let env = self.seal_envelope(action, body, None);
        self.post_env(domain, action, &env, max_wire).await
    }

    /// 同 `post`，但每個端點各自產生內容（新的 nonce）
    pub(crate) async fn post_fresh(&self, domain: &str, action: &str, max_wire: usize, body: impl Fn() -> Vec<u8>) -> Result<Reply> {
        self.post_each(domain, action, max_wire, || self.seal_envelope(action, body(), None))
            .await
    }

    /// 驗證回應：簽名（對方的金鑰）、寄件者、收件者；回傳明文 body
    pub(crate) async fn open_reply(
        &self,
        domain: &str,
        r: &Reply,
        action: &str,
        max_plain: usize,
    ) -> std::result::Result<Vec<u8>, ReplyErr> {
        if r.status != 200 {
            let e = Envelope::decode(&r.body).ok();
            return Err(ReplyErr::Status(
                r.status,
                e.as_ref()
                    .and_then(|e| e.error.as_deref())
                    .map(|s| crate::util::clean(s, 64))
                    .unwrap_or_default(),
                e.and_then(|e| e.pow_bits),
            ));
        }
        let Ok(env) = Envelope::decode(&r.body) else {
            return Err(ReplyErr::Status(r.status, "不是黑潮的回應".into(), None));
        };
        let kid = env.kid().ok_or_else(|| ReplyErr::Malformed("沒有 kid".into()))?;
        let key = self.peer_key(domain, &kid, true, false).await.ok_or(ReplyErr::UnknownKey)?;
        if !env.verify_with(action, &key) {
            return Err(ReplyErr::Forged);
        }
        let plain = env.plain_body(max_plain).map_err(|e| {
            // 超過的是這台自己的上限（記憶體小，或 `maxBundleMB` 調低）：不是對方的錯
            if e.is::<crate::envelope::TooBig>() {
                ReplyErr::NoRoom(e.to_string())
            } else {
                ReplyErr::Malformed(e.to_string())
            }
        })?;
        let head: Head = from_cbor(&plain).map_err(|e| ReplyErr::Malformed(e.to_string()))?;
        if head.t != action || head.from != domain || head.to.as_deref() != Some(self.domain().as_str()) {
            return Err(ReplyErr::Malformed("回應的動作或收件者不符".into()));
        }
        Ok(plain)
    }

    /// 連線失敗：對方回 404 而且 v1 路徑在 → 標記「對方版本較舊」，每 6 小時重試，不算連不上
    async fn note_error(&self, domain: &str, err: &str, maybe_v1: bool) {
        let now = now_ms();
        if maybe_v1 {
            let ep = self
                .peer_endpoints(domain)
                .into_iter()
                .find(|e| e.scheme == crate::transport::Scheme::Https);
            if let Some(ep) = ep {
                if crate::transport::is_v1(&*self.resolver, &ep, self.timeouts(MAX_REQUEST)).await {
                    self.mark_old_version(domain, now);
                    return;
                }
            }
        }
        self.lock().store.note_failure(domain, err, now);
    }

    fn mark_old_version(&self, domain: &str, now: u64) {
        let mut st = self.lock();
        let first = st.store.get(domain).map(|p| p.old_version_since == 0).unwrap_or(false);
        if let Some(p) = st.store.get_mut(domain) {
            if p.old_version_since == 0 {
                p.old_version_since = now;
            }
            p.last_error = Some("對方版本較舊（v1）".into());
            p.next_try = now + 6 * HOUR;
        }
        if first {
            st.store.event(domain, "對方版本較舊（v1）", "每 6 小時重試，最多等 30 天");
        }
    }

    /// 24 小時內 3 次格式完全錯誤 / 超過上限的回應 → 封鎖（只對好友）
    fn note_malformed(&self, domain: &str, why: &str) {
        let now = now_ms();
        let mut st = self.lock();
        let Some(p) = st.store.get_mut(domain) else { return };
        p.malformed.retain(|t| now.saturating_sub(*t) < DAY);
        p.malformed.push(now);
        let n = p.malformed.len();
        let friend = p.rel == Rel::Friend;
        st.store.note_failure(domain, why, now);
        if friend && n >= 3 {
            p_block(&mut st, domain, "24 小時內 3 次格式錯誤或超過上限的回應");
        }
    }

    // ---------------- 好友請求 ----------------

    /// 送出（或重送）好友請求；`input` = 網域或「網域:埠」。回傳 v1 的 `{ok, status, reason}`
    pub async fn send_request(&self, input: &str, manual: bool) -> Value {
        if !self.is_ready() {
            let p = self.lock().check.problems.join("；");
            return fail(format!("社群模式未就緒：{p}"));
        }
        let s = input.trim().to_ascii_lowercase();
        let s = s.strip_prefix("https://").unwrap_or(&s);
        let s = s.split('/').next().unwrap_or("");
        let (domain, port) = match s.rsplit_once(':') {
            Some((d, p)) => (d.to_string(), p.parse::<u16>().ok()),
            None => (s.to_string(), None),
        };
        if !valid_domain(&domain) || domain == self.domain() || (s.contains(':') && port.is_none()) {
            return fail("網域格式錯誤");
        }
        self.request_start(&domain, port, manual, None).await
    }

    /// 送出請求（網域已檢查過）；`invite` = 邀請碼流程：已經驗過指紋的身分文件與邀請密鑰
    pub(crate) async fn request_start(
        &self,
        domain: &str,
        port: Option<u16>,
        manual: bool,
        invite: Option<(PeerIdentity, [u8; 16])>,
    ) -> Value {
        let now = now_ms();
        let st = self.lock().store.start_request(domain, manual, now);
        if !st.ok {
            return fail(st.reason);
        }
        if st.accept_incoming {
            return self.decide(domain, "accept").await;
        }
        if !self.lock().busy.insert(format!("req:{domain}")) {
            return json!({ "ok": true, "status": "pending" });
        }
        let r = self.request_inner(domain, port, invite).await;
        self.lock().busy.remove(&format!("req:{domain}"));
        r
    }

    async fn request_inner(&self, domain: &str, port: Option<u16>, invite: Option<(PeerIdentity, [u8; 16])>) -> Value {
        let now = now_ms();
        let (pre, secret) = match invite {
            Some((i, s)) => (Some(i), Some(s)),
            None => (None, None),
        };
        let idn = match pre {
            Some(i) => i,
            None => {
                let mut cands = match port {
                    Some(p) => Endpoint::defaults(domain, Some(p)),
                    None => self.peer_endpoints(domain),
                };
                for e in Endpoint::defaults(domain, port) {
                    if !cands.contains(&e) {
                        cands.push(e);
                    }
                }
                match self.fetch_identity(domain, cands, false, true).await {
                    Ok(x) => x,
                    Err(e) if e.downcast_ref::<OldVersion>().is_some() => {
                        self.mark_old_version(domain, now);
                        return fail("對方版本較舊（v1），每 6 小時重試");
                    }
                    Err(e) => {
                        self.lock().store.note_failure(domain, &e.to_string(), now);
                        return fail(e);
                    }
                }
            }
        };
        if let Err(e) = self.reconcile_keys(domain, &idn, now) {
            self.lock().store.note_failure(domain, &e, now);
            return fail(e);
        }
        {
            let mut st = self.lock();
            if let Some(p) = st.store.get_mut(domain) {
                p.endpoints = idn.endpoints.clone();
                // 使用者指定的埠：身分文件已經列出就不用另外記；沒列出（對方忘了設對外埠號）就記下來，之後都先試它
                if let Some(port) = port {
                    let listed = idn.endpoints.iter().filter_map(|e| Endpoint::parse(e)).any(|e| e.port == port);
                    let mine = format!("https://{domain}:{port}");
                    if !listed && idn.channel == crate::transport::Scheme::Https && !p.manual_endpoints.contains(&mine) {
                        p.manual_endpoints = vec![mine];
                    }
                }
                p.manual_endpoints.retain(|m| !idn.endpoints.contains(m));
                p.info.colo = idn.net.colo.clone();
                p.info.proto = idn.proto.clone();
                p.info.caps = idn.caps.clone();
                p.info.has_txt = Some(idn.has_txt);
                p.old_version_since = 0;
            }
        }
        // 對方收到請求會馬上回連這台核對身分：先放行，不然存取控制套用在社群共享時會把它擋掉
        self.expect_from(domain).await;
        let mut bits = {
            let st = self.lock();
            self.cfg.read().unwrap().pow_bits.max(st.pow_need.get(domain).copied().unwrap_or(0))
        };
        for attempt in 0..2 {
            let (req_id, friend) = {
                let st = self.lock();
                let p = st.store.get(domain);
                (p.and_then(|p| p.out_req_id.clone()), p.is_some_and(|p| p.rel == Rel::Friend))
            };
            // 準備送的時候，對方的請求剛好先到、已經成為好友：不用再送（沒有請求編號，對方會回格式錯誤）
            let req_id = match req_id {
                None if friend => return json!({ "ok": true, "status": "accepted" }),
                x => x.unwrap_or_default(),
            };
            let (from, nonce) = (self.domain(), random_bytes::<12>().to_vec());
            let invite = secret
                .as_ref()
                .map(|s| serde_bytes::ByteBuf::from(crate::invite::proof(s, &from, domain, &nonce, &req_id)));
            let body = RequestBody {
                t: "request".into(),
                from,
                to: domain.to_string(),
                ts: now_ms(),
                nonce,
                kid: self.kid().to_vec(),
                endpoints: self.my_endpoints(),
                req_id,
                invite,
                pow: vec![0; 8],
            };
            let raw = to_cbor(&body);
            let solved = tokio::task::spawn_blocking(move || solve_pow(raw, bits)).await.unwrap_or_default();
            let reply = match self.post(domain, "request", solved, MAX_REQUEST).await {
                Ok(r) => r,
                Err(e) => {
                    self.note_error(domain, &e.to_string(), false).await;
                    return fail(e);
                }
            };
            let plain = match self.open_reply(domain, &reply, "relation", MAX_REQUEST).await {
                Ok(p) => p,
                Err(ReplyErr::Status(400, code, Some(need))) if code == "pow" && need > bits && attempt == 0 => {
                    // 對方請求太多、提高了難度：照對方要求的位元重算一次
                    self.lock().pow_need.insert(domain.to_string(), need);
                    bits = need;
                    continue;
                }
                Err(e) => {
                    self.note_error(domain, &e.to_string(), matches!(e, ReplyErr::Status(404, ..)))
                        .await;
                    return fail(e);
                }
            };
            let Ok(rb) = from_cbor::<RelationBody>(&plain) else {
                return fail("回應格式錯誤");
            };
            let now = now_ms();
            let accepted = rb.status == "accepted";
            {
                let mut st = self.lock();
                match rb.status.as_str() {
                    "accepted" | "pending" | "rejected" | "blocked" => {
                        let v = View {
                            status: rb.status.clone(),
                            pair_id: rb.pair_id.clone(),
                            until: rb.until,
                            req_id: rb.req_id.clone(),
                        };
                        st.store.apply_response(domain, &v, now);
                        if let Some(p) = st.store.get_mut(domain) {
                            p.last_error = None;
                            p.fail_count = 0;
                        }
                    }
                    "unverified" => st.store.note_failure(
                        domain,
                        &format!("對方無法驗證我的身分：{}", rb.error.clone().unwrap_or_default()),
                        now,
                    ),
                    "key-mismatch" => st.store.note_failure(domain, "對方記得的金鑰跟我現在的不一樣，請對方人工確認", now),
                    other => st
                        .store
                        .note_failure(domain, &format!("對方回應 {}", crate::util::clean(other, 32)), now),
                }
            }
            if accepted {
                self.later(self.tuning.follow_up_ms, Job::Sync(domain.to_string()));
            }
            let error = rb.error.as_deref().map(|s| crate::util::clean(s, crate::util::ERROR_MAX));
            return json!({ "ok": true, "status": crate::util::clean(&rb.status, 32), "error": error });
        }
        fail("工作量證明失敗")
    }

    /// 送 relation（通知同意 / 拒絕 / 封鎖 / 刪除）；回傳對方的看法
    pub(crate) async fn send_relation(&self, domain: &str, v: &View) -> Option<View> {
        let body = RelationBody {
            t: "relation".into(),
            from: self.domain(),
            to: domain.to_string(),
            ts: now_ms(),
            nonce: random_bytes::<12>().to_vec(),
            pair_id: v.pair_id.clone(),
            status: v.status.clone(),
            req_id: v.req_id.clone(),
            until: v.until,
            error: None,
        };
        let r = self
            .post_fresh(domain, "relation", MAX_REQUEST, || {
                let mut b = body.clone();
                b.nonce = random_bytes::<12>().to_vec();
                to_cbor(&b)
            })
            .await
            .ok()?;
        let plain = self.open_reply(domain, &r, "relation", MAX_REQUEST).await.ok()?;
        let rb: RelationBody = from_cbor(&plain).ok()?;
        Some(View {
            status: rb.status,
            pair_id: rb.pair_id,
            until: rb.until,
            req_id: rb.req_id,
        })
    }

    /// 我處理對方的請求：accept / reject / block
    pub async fn decide(&self, domain: &str, action: &str) -> Value {
        let now = now_ms();
        let (req_id, v) = {
            let mut st = self.lock();
            let Some(p) = st.store.get(domain) else {
                return fail("沒有這個對象");
            };
            let req_id = p.in_req_id.clone();
            let v = match action {
                "accept" => st.store.accept(domain, "手動同意", now),
                "reject" => st.store.reject(domain, "手動拒絕", now),
                "block" => st.store.block(domain, "手動封鎖"),
                _ => return fail("未知動作"),
            };
            (req_id, v)
        };
        if v.status == "error" {
            return fail("沒有待處理的請求");
        }
        let n = View { req_id, ..v.clone() };
        if v.status == "accepted" {
            self.expect_from(domain).await;
        }
        self.send_relation(domain, &n).await;
        if v.status == "accepted" {
            self.later(self.tuning.follow_up_ms, Job::Sync(domain.to_string()));
        }
        json!({ "ok": true, "status": v.status })
    }

    /// 刪除好友（block = 同時封鎖）；也用來取消送出的請求
    /// 更改對方的通訊位址（3.6.7）。`input` = 一個或多個位址（空白或逗號分隔，最多 3 個）：
    /// `8443`（HTTPS 埠）、`網域:8443`、`https://網域:8443`、`dot://網域:8853`、`doq://網域:8853`；空白 = 用對方身分文件寫的位址。
    /// 先逐一連過去讀身分文件、確認是對方的黑潮（好友還要是已知的金鑰）才儲存；都連不上就不改。
    /// 好友 → 儲存後立刻同步；不是好友 → 用新位址重新送好友請求
    pub async fn change_address(&self, domain: &str, input: &str) -> Value {
        let eps = match parse_address_input(domain, input) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        let (friend, known) = {
            let st = self.lock();
            let Some(p) = st.store.get(domain) else {
                return fail("沒有這個對象");
            };
            if p.my_block {
                return fail("已封鎖，先解除封鎖");
            }
            let now = now_ms();
            let known: Vec<String> = p.active_keys(now).map(|k| k.kid.clone()).collect();
            (p.rel == Rel::Friend, known)
        };
        let mut ok: Vec<Endpoint> = Vec::new();
        let mut errs: Vec<String> = Vec::new();
        let mut doc: Option<PeerIdentity> = None;
        for ep in &eps {
            match self.fetch_identity(domain, vec![ep.clone()], false, true).await {
                Ok(idn) if friend && !known.is_empty() && !known.contains(&hex(&idn.signer)) => {
                    errs.push(format!("{ep}：身分文件的金鑰跟記住的不一樣"));
                }
                Ok(idn) => {
                    ok.push(ep.clone());
                    doc.get_or_insert(idn);
                }
                Err(e) => errs.push(format!("{ep}：{e}")),
            }
        }
        if !eps.is_empty() && ok.is_empty() {
            return fail(format!("新位址連不上，沒有儲存：{}", errs.join("；")));
        }
        {
            let mut st = self.lock();
            let Some(p) = st.store.get_mut(domain) else {
                return fail("沒有這個對象");
            };
            if let Some(idn) = &doc {
                p.endpoints = idn.endpoints.clone();
            }
            let listed = p.endpoints.clone();
            p.manual_endpoints = ok.iter().map(|e| e.to_string()).filter(|e| !listed.contains(e)).collect();
            p.next_try = 0;
            let what = if eps.is_empty() {
                "改回對方身分文件的位址".to_string()
            } else {
                ok.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("、")
            };
            st.store.event(domain, "更改通訊位址", &what);
        }
        let mut r = if friend {
            self.sync_peer(domain).await
        } else {
            self.send_request(domain, true).await
        };
        if !errs.is_empty() {
            r["skipped"] = json!(errs);
        }
        r
    }

    /// 整筆刪掉沒有關係的紀錄（好友、請求中、我封鎖的不行，要先刪除或解除封鎖）
    pub fn forget(&self, domain: &str) -> Value {
        let mut st = self.lock();
        if !st.store.forget(domain) {
            return fail("只能刪除沒有好友關係、也沒有封鎖的紀錄");
        }
        st.remote.remove(domain);
        st.id_cache.remove(domain);
        tracing::info!("社群：刪除 {domain} 的紀錄");
        json!({ "ok": true })
    }

    pub async fn remove_friend(&self, domain: &str, block: bool) -> Value {
        let now = now_ms();
        let old = {
            let mut st = self.lock();
            let Some(old) = st.store.remove(domain, true, if block { "刪除並封鎖" } else { "手動刪除" }, now) else {
                return fail("沒有這個對象");
            };
            if block {
                st.store.block(domain, "刪除並封鎖");
            }
            st.remote.remove(domain);
            old
        };
        let v = View {
            status: if block { "blocked" } else { "deleted" }.into(),
            pair_id: old,
            ..Default::default()
        };
        self.send_relation(domain, &v).await;
        json!({ "ok": true })
    }

    pub fn unblock(&self, domain: &str) -> Value {
        let ok = self.lock().store.unblock(domain);
        json!({ "ok": ok })
    }

    /// 人工接受未經舊金鑰簽名的金鑰變更（保留原本的好友狀態）
    pub fn accept_key(&self, domain: &str) -> Value {
        let mut st = self.lock();
        let Some(p) = st.store.get_mut(domain) else {
            return fail("沒有這個對象");
        };
        let Some(k) = p.pending_key.take() else {
            return fail("沒有待確認的金鑰");
        };
        let kid = k.kid.clone();
        p.keys = vec![k];
        let friend = p.rel == Rel::Friend;
        st.id_cache.remove(domain);
        st.store.event(domain, "人工接受新金鑰", &kid);
        drop(st);
        if friend {
            self.later(0, Job::Sync(domain.to_string()));
        }
        json!({ "ok": true, "kid": kid })
    }

    /// 指定管道（doq / dot / https；auto = 自動）
    pub fn set_channel(&self, domain: &str, ch: &str) -> Value {
        let mut st = self.lock();
        let Some(p) = st.store.get_mut(domain) else {
            return fail("沒有這個對象");
        };
        if ch.is_empty() || ch == "auto" {
            p.prefer_channel = None;
        } else if let Some(s) = crate::transport::Scheme::parse(ch) {
            p.prefer_channel = Some(s.as_str().to_string());
        } else {
            return fail("管道只能是 doq / dot / https / auto");
        }
        json!({ "ok": true, "channel": p.channel, "prefer": p.prefer_channel })
    }

    // ---------------- 同步 ----------------

    /// 向好友拉資料（增量）；狀態不是 ok 時用 relation 對一次狀態，再同步一次
    pub async fn sync_peer(&self, domain: &str) -> Value {
        let key = format!("sync:{domain}");
        if !self.lock().busy.insert(key.clone()) {
            return json!({ "ok": true, "status": "busy" });
        }
        let r = self.sync_inner(domain).await;
        self.lock().busy.remove(&key);
        r
    }

    async fn sync_inner(&self, domain: &str) -> Value {
        let max_plain = self.config().max_plain_bytes();
        for attempt in 0..2 {
            let (pair_id, epoch, since) = {
                let st = self.lock();
                let Some(p) = st.store.get(domain).filter(|p| p.rel == Rel::Friend) else {
                    return fail("不是好友");
                };
                let r = st.remote.get(domain).filter(|r| !r.epoch.is_empty());
                (p.pair_id.clone(), r.map(|r| r.epoch.clone()), r.map(|r| r.seq))
            };
            let body = SyncRequest {
                t: "sync".into(),
                from: self.domain(),
                to: domain.to_string(),
                ts: now_ms(),
                nonce: random_bytes::<12>().to_vec(),
                pair_id: pair_id.clone(),
                epoch: epoch.map(serde_bytes::ByteBuf::from),
                since,
            };
            let reply = match self
                .post_fresh(domain, "sync", MAX_RESPONSE_WIRE, || {
                    let mut b = body.clone();
                    b.nonce = random_bytes::<12>().to_vec();
                    to_cbor(&b)
                })
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let msg = e.to_string();
                    if e.downcast_ref::<crate::transport::TooLarge>().is_some() {
                        self.note_malformed(domain, &msg);
                    } else {
                        self.note_error(domain, &msg, false).await;
                    }
                    return fail(msg);
                }
            };
            let plain = match self.open_reply(domain, &reply, "sync", max_plain).await {
                Ok(p) => p,
                Err(ReplyErr::Forged) => {
                    // 已驗證的好友管道上收到簽名錯誤的訊息：不可能是正常系統
                    let mut st = self.lock();
                    p_block(&mut st, domain, "回應簽名不符（可能被冒用）");
                    return fail("回應簽名不符，已封鎖");
                }
                Err(ReplyErr::Malformed(e)) => {
                    self.note_malformed(domain, &e);
                    return fail(e);
                }
                Err(e @ ReplyErr::NoRoom(_)) => {
                    // 以前算格式錯誤，小機器 3 次就把正常的好友永久封鎖。照退避重試；聯絡得上，不算失聯
                    let (mut st, now) = (self.lock(), now_ms());
                    st.store.note_failure(domain, &e.to_string(), now);
                    if let Some(p) = st.store.get_mut(domain) {
                        p.last_contact = now;
                    }
                    return fail(e);
                }
                Err(e) => {
                    self.note_error(domain, &e.to_string(), matches!(e, ReplyErr::Status(404, ..)))
                        .await;
                    return fail(e);
                }
            };
            let resp: SyncResponse = match from_cbor(&plain) {
                Ok(r) => r,
                Err(e) => {
                    self.note_malformed(domain, &e.to_string());
                    return fail(e);
                }
            };
            let now = now_ms();
            match resp.status.as_str() {
                "ok" => {
                    let out = self.ingest(domain, resp, now);
                    return out;
                }
                "unchanged" => {
                    let mut st = self.lock();
                    st.store.note_success(domain, now);
                    // 3.6.7：資料沒變動也更新對方的版本（對方升級後第一次同步多半是「沒變動」）
                    if let Some(p) = st.store.get_mut(domain) {
                        p.info.ver = peer_version(&resp);
                    }
                    drop(st);
                    return json!({ "ok": true, "status": "unchanged" });
                }
                other => {
                    // 互相檢查狀態（2.1.5）：我說是好友，問對方怎麼看；問不到就照 sync 的狀態處理
                    let mine = View {
                        status: "accepted".into(),
                        pair_id: pair_id.clone(),
                        ..Default::default()
                    };
                    let theirs = if attempt == 0 {
                        self.send_relation(domain, &mine).await
                    } else {
                        None
                    };
                    let v = theirs.unwrap_or(View {
                        status: other.to_string(),
                        pair_id: resp.pair_id.clone(),
                        until: resp.until,
                        req_id: None,
                    });
                    let (follow, still) = {
                        let mut st = self.lock();
                        let f = st.store.apply_response(domain, &v, now);
                        let still = st.store.get(domain).map(|p| p.rel == Rel::Friend).unwrap_or(false);
                        if !still {
                            st.remote.remove(domain);
                        }
                        (f, still)
                    };
                    if follow.re_request {
                        self.later(self.tuning.rerequest_ms, Job::Request(domain.to_string()));
                    }
                    if still && attempt == 0 && v.status == "accepted" {
                        continue;
                    }
                    let other = crate::util::clean(other, 32);
                    return json!({ "ok": false, "status": other, "reason": format!("對方回應 {other}") });
                }
            }
        }
        fail("同步失敗")
    }

    /// 套用好友的同步回應：檢查每筆、存起來、把候選交給 DataProvider、更新分數
    fn ingest(&self, domain: &str, resp: SyncResponse, now: u64) -> Value {
        let r = {
            let mut g = self.lock();
            self.ingest_locked(&mut g, domain, resp, now)
        };
        match r {
            Ok((summary, batch)) => {
                // DataProvider 在鎖外面呼叫
                self.provider.on_received(&batch);
                summary
            }
            Err(v) => v,
        }
    }

    fn ingest_locked(
        &self,
        st: &mut State,
        domain: &str,
        mut resp: SyncResponse,
        now: u64,
    ) -> std::result::Result<(Value, Received), Value> {
        let full = resp.full.unwrap_or(true);
        let cfg = self.config();
        // 3.5.0 E10：這台沒開 shareIspGroup 時，收到的 ISP 群組也不看（不存、不用）
        if !cfg.share_isp_group {
            if let Some(c) = resp.ctx.as_mut() {
                c.isp = None;
            }
        }
        let ver = peer_version(&resp);
        // 全部好友的資料合計有上限（跟著記憶體縮放），每個好友平分；滿了之後新的記錄不收（舊的照常更新），
        // 等記錄過期或對方下次給完整集合時自己恢復
        let budget = crate::share::friend_budget(crate::share::record_budget(cfg.max_plain_bytes()), st.store.friends().count());
        let remote = st.remote.entry(domain.to_string()).or_default();
        let epoch = resp.epoch.as_ref().map(|e| e.to_vec()).unwrap_or_default();
        if !full && remote.epoch != epoch {
            // 增量的基準不符：清掉，下次拿完整集合
            remote.epoch.clear();
            return Err(fail("增量同步的 epoch 不符，下次改拿完整集合"));
        }
        if full {
            remote.recs.clear();
        }
        let mut invalid: BTreeMap<Kind, u32> = BTreeMap::new();
        let mut invalid_total = 0u32;
        // 格式正確的筆數（含超過上限沒收的）、不認得的種類（對方版本比較新）
        let (mut well_formed, mut unknown) = (0u32, 0u32);
        let mut fresh = vec![];
        let mut counts: HashMap<Kind, usize> = Kind::ALL.iter().map(|k| (*k, remote.count(*k))).collect();
        let mut out_of_range = 0usize;
        let mut over_budget = 0u32;
        let mut nodes = vec![];
        // 刪除先套用（同一個增量裡同一筆不會又刪又加）：空出來的位置給這次新增的記錄
        let mut deleted = vec![];
        for (kind, key) in resp.deletes {
            if remote.delete(&kind, &key) {
                deleted.push((kind, key));
            }
        }
        resp.upserts.sort_by_key(kind_rank);
        for x in resp.upserts {
            let Some(r) = x.0 else {
                invalid_total += 1;
                continue;
            };
            match validate(&r, now) {
                Check::Unknown => unknown += 1,
                Check::Valid(k, rec) => {
                    well_formed += 1;
                    let rec = *rec;
                    let exists = remote.get(&rec.kind, &rec.key).is_some();
                    let c = counts.get_mut(&k).unwrap();
                    if !exists && *c >= limit_of(k) {
                        continue;
                    }
                    if !exists && remote.recs.len() >= budget {
                        over_budget += 1;
                        continue;
                    }
                    if k == Kind::Node {
                        // 不在我的官方範圍內、或我不認識的 CDN：每次同步最多收 100 筆當「待驗證」候選
                        let ip: IpAddr = rec.ip.as_deref().unwrap_or("").parse().unwrap();
                        let in_range = self.provider.in_range(rec.p.as_deref().unwrap_or(""), ip) == RangeCheck::InRange;
                        if !in_range {
                            out_of_range += 1;
                            if out_of_range > 100 {
                                continue;
                            }
                        }
                        nodes.push((in_range, rec.clone()));
                    }
                    if !exists {
                        *c += 1;
                    }
                    remote.upsert(rec.clone());
                    fresh.push((k, rec));
                }
                Check::Expired => {
                    remote.delete(&r.kind, &r.key);
                }
                Check::Invalid(k) => {
                    invalid_total += 1;
                    if let Some(k) = k {
                        *invalid.entry(k).or_default() += 1;
                    }
                }
            }
        }
        remote.epoch = epoch;
        remote.seq = resp.seq.unwrap_or(0);
        remote.ctx = resp.ctx.clone().unwrap_or_default();
        remote.updated = now;
        let valid = fresh.len() as u32;

        // 品質分數：格式錯誤算 invalid；被暫停的 kind 只放一小批
        let p = st.store.get_mut(domain).unwrap();
        p.info.isp = resp.ctx.as_ref().and_then(|c| c.isp.clone());
        // 3.6.7：對方的版本（對方給的文字，只留短的一段純文字；沒給的是舊版）
        p.info.ver = ver;
        for (k, n) in &invalid {
            score::entry(&mut p.score, *k).add(Outcome::Invalid, *n, now);
        }
        let mut allow: HashMap<Kind, Option<usize>> = HashMap::new();
        for k in Kind::ALL {
            allow.insert(
                k,
                if score::is_paused(&p.score, k) {
                    score::entry(&mut p.score, k).allowance(now)
                } else {
                    None
                },
            );
        }
        p.stats.offered = valid;
        p.stats.invalid = invalid_total;
        let mut take = |k: Kind| match allow.get_mut(&k).unwrap() {
            None => true,
            Some(0) => false,
            Some(n) => {
                *n -= 1;
                true
            }
        };
        let mut batch = Received {
            from: domain.to_string(),
            ctx: resp.ctx.unwrap_or_default(),
            full,
            deleted: deleted.clone(),
            ..Default::default()
        };
        // 使用者選擇不用好友的 CDN 資料 / 上游（`useHints`、`useUpstreams`）：照常存（有上限），不交出去
        if !cfg.use_hints {
            nodes.clear();
        }
        for (in_range, r) in nodes {
            if take(Kind::Node) {
                batch.nodes.push(NodeCandidate {
                    p: r.p.unwrap_or_default(),
                    ip: r.ip.as_deref().unwrap_or("").parse().unwrap(),
                    pop: r.pop.unwrap_or_default(),
                    ms: r.ms,
                    in_range,
                    obs: r.obs,
                    exp: r.exp,
                });
            }
        }
        let ips = |v: &Option<Vec<String>>| v.iter().flatten().filter_map(|s| s.parse().ok()).collect::<Vec<IpAddr>>();
        for (k, r) in &fresh {
            match k {
                Kind::Site | Kind::Cross if !cfg.use_hints => {}
                Kind::Upstream if !cfg.use_upstreams => {}
                Kind::Site if take(Kind::Site) => batch.sites.push(SiteHint {
                    h: r.h.as_ref().map(|h| h.as_slice().try_into().unwrap()).unwrap(),
                    p: r.p.clone().unwrap_or_default(),
                    fam: r.fam.unwrap_or(4),
                    ips: ips(&r.ips),
                    pop: r.pop.clone().unwrap_or_default(),
                    obs: r.obs,
                }),
                Kind::Cross if take(Kind::Cross) => batch.cross.push(CrossHint {
                    h: r.h.as_ref().map(|h| h.as_slice().try_into().unwrap()).unwrap(),
                    from: r.from.clone().unwrap_or_default(),
                    to: r.to.clone().unwrap_or_default(),
                    ips: ips(&r.ips),
                    obs: r.obs,
                }),
                Kind::Upstream if take(Kind::Upstream) => batch.upstreams.push(UpstreamCandidate {
                    url: r.url.clone().unwrap_or_default(),
                    proto: r.proto.clone().unwrap_or_default(),
                    ms: r.ms,
                    ok: r.ok.unwrap_or(0.0),
                }),
                _ => {}
            }
        }
        st.store.note_success(domain, now);
        if invalid_total > 0 {
            st.store
                .event(domain, "資料有問題", &format!("{invalid_total} 筆格式錯誤或私有位址"));
        }
        // 同一次同步裡 invalid ≥ 20 筆、而且超過有效筆數 → 封鎖（同 2.1.4）
        if invalid_total >= 20 && invalid_total > well_formed {
            p_block(st, domain, &format!("同一次同步有 {invalid_total} 筆格式錯誤"));
            return Err(json!({ "ok": false, "status": "blocked", "reason": "資料格式錯誤太多，已封鎖" }));
        }
        let seq = remote_seq(st, domain);
        if over_budget > 0 {
            tracing::debug!("社群：{domain} 的資料超過存放上限（每個好友 {budget} 筆），{over_budget} 筆新記錄沒有收");
        }
        if unknown > 0 {
            tracing::debug!("社群：{domain} 有 {unknown} 筆這個版本不認得的資料種類，略過");
        }
        let summary = json!({
            "ok": true, "status": "ok", "full": full, "upserts": valid, "deletes": batch.deleted.len(),
            "invalid": invalid_total, "seq": seq, "overBudget": over_budget,
        });
        Ok((summary, batch))
    }

    // ---------------- 通知與輪替 ----------------

    /// poke 好友（只通知「有變化」，不帶資料）；資料類每個好友最多每 10 分鐘一次
    pub async fn poke(&self, domain: &str, what: &str) -> bool {
        let now = now_ms();
        let pair_id = {
            let mut st = self.lock();
            let Some(pid) = st
                .store
                .get(domain)
                .filter(|p| p.rel == Rel::Friend)
                .and_then(|p| p.pair_id.clone())
            else {
                return false;
            };
            if what == "data" {
                let last = st.poke_last.get(domain).copied().unwrap_or(0);
                if last != 0 && now.saturating_sub(last) < self.tuning.poke_interval_ms {
                    return false;
                }
                st.poke_last.insert(domain.to_string(), now);
            }
            pid
        };
        let seq = self.lock().share.seq;
        let body = PokeBody {
            t: "poke".into(),
            from: self.domain(),
            to: domain.to_string(),
            ts: now,
            nonce: random_bytes::<12>().to_vec(),
            pair_id: Some(pair_id),
            what: what.to_string(),
            seq: (what == "data").then_some(seq),
            endpoints: if what == "address" { self.my_endpoints() } else { vec![] },
        };
        self.post_fresh(domain, "poke", MAX_REQUEST, || {
            let mut b = body.clone();
            b.nonce = random_bytes::<12>().to_vec();
            to_cbor(&b)
        })
        .await
        .is_ok()
    }

    /// 產生新金鑰、用舊金鑰簽輪替聲明，通知所有好友
    pub fn rotate(&self) -> Value {
        let now = now_ms();
        let me = self.domain();
        let r = self.ident.write().unwrap().rotate(now, |old, new, now| {
            to_cbor(&RotateBody {
                t: "rotate".into(),
                from: me.clone(),
                ts: now,
                nonce: random_bytes::<12>().to_vec(),
                old: old.kid.to_vec(),
                new: KeyInfo {
                    kid: new.kid.to_vec(),
                    public: new.public.to_vec(),
                    since: now,
                },
            })
        });
        if let Err(e) = r {
            return fail(format!("更換金鑰失敗：{e}"));
        }
        let friends: Vec<String> = {
            let mut st = self.lock();
            st.doc = None;
            st.store.event(&me, "更換金鑰", &format!("新金鑰 {}", hex(&self.kid())));
            st.store.friends().map(|p| p.domain.clone()).collect()
        };
        for d in friends {
            self.later(0, Job::Rotate(d));
        }
        json!({ "ok": true, "kid": hex(&self.kid()), "fingerprint": self.fingerprint() })
    }

    /// 把輪替聲明送給一個好友（舊金鑰簽的原始 body）
    pub(crate) async fn send_rotate(&self, domain: &str) {
        let env = {
            let id = self.ident.read().unwrap();
            let Some(r) = id.rotation.as_ref() else { return };
            let (Some(kid), Some(body), Some(sig)) = (
                crate::util::unhex(&r.old_kid),
                crate::util::unb64(&r.body),
                crate::util::unb64(&r.sig),
            ) else {
                return;
            };
            Envelope {
                v: PROTO,
                kid: Some(serde_bytes::ByteBuf::from(kid)),
                body: Some(serde_bytes::ByteBuf::from(body)),
                sig: Some(serde_bytes::ByteBuf::from(sig)),
                ..Default::default()
            }
        };
        match self.post_env(domain, "rotate", &env, MAX_REQUEST).await {
            Ok(r) if r.status == 204 || r.status == 200 => {}
            Ok(r) => {
                // 聲明太舊（超過時間誤差）或對方沒收到：改 poke，請對方讀身分文件（裡面有聲明）
                tracing::debug!("社群：{domain} 沒收下輪替通知（{}），改用 poke", r.status);
                self.poke(domain, "rotate").await;
            }
            Err(_) => {}
        }
    }

    // ---------------- 收到的資料：查詢與回饋 ----------------

    /// 這個網站好友驗證過的 IP（越多好友提到、分數越高的排越前面）
    pub fn site_hints(&self, name: &str, provider: &str, fam: u8) -> Vec<Hint> {
        if !self.cfg.read().unwrap().use_hints {
            return vec![];
        }
        let key = format!("{}/{fam}", hex(&site_hash(name)));
        self.collect_hints("site", &key, Kind::Site, |r| r.p.as_deref() == Some(provider))
    }

    /// 跨 CDN 提示：（換到哪一家, IP）
    pub fn cross_hint(&self, name: &str) -> Option<(String, Vec<Hint>)> {
        if !self.cfg.read().unwrap().use_hints {
            return None;
        }
        let key = hex(&site_hash(name));
        let to = {
            let st = self.lock();
            let mut to = None;
            for (d, r) in &st.remote {
                if !usable(&st, d, Kind::Cross) {
                    continue;
                }
                if let Some(x) = r.get("cross", &key) {
                    to = x.to.clone();
                    break;
                }
            }
            to?
        };
        let v = self.collect_hints("cross", &key, Kind::Cross, |r| r.to.as_deref() == Some(to.as_str()));
        (!v.is_empty()).then_some((to, v))
    }

    fn collect_hints(&self, kind: &str, key: &str, k: Kind, filter: impl Fn(&WireRecord) -> bool) -> Vec<Hint> {
        let now = now_ms();
        // 3.5.0 E10：同一個 ISP 群組的好友給的 IP 排在前面（只改先後，回傳幾個、驗證幾個照舊）；
        // 這台沒開 shareIspGroup、或偵測不到自己的群組時不做
        let mine = self.my_isp();
        let st = self.lock();
        let mut m: HashMap<IpAddr, (Vec<String>, f64, bool)> = HashMap::new();
        for (d, r) in &st.remote {
            if !usable(&st, d, k) {
                continue;
            }
            let Some(rec) = r.get(kind, key).filter(|x| x.exp > now && filter(x)) else {
                continue;
            };
            let s = st.store.get(d).map(|p| score::score_of(&p.score, k, now)).unwrap_or(0.5);
            let same = mine.is_some() && r.ctx.isp == mine;
            for ip in rec.ips.iter().flatten().filter_map(|s| s.parse::<IpAddr>().ok()) {
                let e = m.entry(ip).or_insert((vec![], 0.0, false));
                e.0.push(d.clone());
                e.1 = e.1.max(s);
                e.2 |= same;
            }
        }
        let mut v: Vec<(IpAddr, Vec<String>, f64, bool)> = m.into_iter().map(|(ip, (f, s, g))| (ip, f, s, g)).collect();
        v.sort_by(|a, b| {
            b.3.cmp(&a.3)
                .then(b.1.len().cmp(&a.1.len()))
                .then(b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal))
                .then(a.0.cmp(&b.0))
        });
        v.into_iter()
            .map(|(ip, mut from, _, _)| {
                from.sort();
                Hint { ip, from }
            })
            .collect()
    }

    /// 好友提供的上游（每日評測的候選）
    pub fn upstream_candidates(&self) -> Vec<String> {
        let on = self.cfg.read().unwrap().use_upstreams;
        upstream_ids(&self.lock(), on)
    }

    /// 本機驗證結果回饋到好友的資料品質分數（例如網站提示的 IP 實際可用 / 不可用）
    pub fn report(&self, froms: &[String], kind: Kind, outcome: Outcome) {
        let now = now_ms();
        let min = self.config().min_hit_rate;
        let mut st = self.lock();
        let mut evs = vec![];
        for d in froms {
            let Some(p) = st.store.get_mut(d) else { continue };
            let e = score::entry(&mut p.score, kind);
            e.add(outcome, 1, now);
            if e.evaluate(min, now) {
                evs.push((d.clone(), e.paused));
            }
        }
        for (d, paused) in evs {
            st.store
                .event(&d, if paused { "暫停採用資料" } else { "恢復採用資料" }, kind.as_str());
        }
    }

    // ---------------- 定時工作 ----------------

    /// 每分鐘呼叫一次：重建分享集合（有變動就 poke 好友）、到期的同步與請求、每小時的維護
    pub async fn tick(&self) {
        let cfg = self.config();
        if !cfg.enabled {
            return;
        }
        if !self.lock().check.ready {
            self.check().await;
            if !self.lock().check.ready {
                return;
            }
        }
        let now = now_ms();
        if self.refresh_share(now, false) {
            let friends: Vec<String> = self.lock().store.friends().map(|p| p.domain.clone()).collect();
            for d in friends {
                self.later(0, Job::Poke(d, "data"));
            }
        }
        // 3.6.7：我的端點跟上次告訴好友的不一樣（改了對外埠號、開關 DoT / DoQ）→ 通知好友；
        // 送不到的好友每小時最多再試一次
        let mine = self.my_endpoints();
        if !mine.is_empty() {
            let tell: Vec<String> = {
                let mut st = self.lock();
                let list: Vec<String> = st
                    .store
                    .friends()
                    .filter(|p| p.told_endpoints != mine)
                    .map(|p| p.domain.clone())
                    .collect();
                list.into_iter()
                    .filter(|d| {
                        let k = format!("addr:{d}");
                        let last = st.poke_last.get(&k).copied().unwrap_or(0);
                        let go = last == 0 || now.saturating_sub(last) >= HOUR;
                        if go {
                            st.poke_last.insert(k, now);
                        }
                        go
                    })
                    .collect()
            };
            for d in tell {
                self.later(0, Job::Poke(d, "address"));
            }
        }
        let due: Vec<(String, Rel)> = {
            let st = self.lock();
            st.store
                .peers
                .values()
                .filter(|p| p.next_try == 0 || now >= p.next_try)
                .filter(|p| {
                    (p.rel == Rel::Friend && now.saturating_sub(p.last_sync_ok) >= cfg.sync_interval_min as u64 * 60_000)
                        || p.rel == Rel::Out
                })
                .map(|p| (p.domain.clone(), p.rel))
                .collect()
        };
        for (d, rel) in due {
            if rel == Rel::Friend {
                self.sync_peer(&d).await;
            } else {
                self.send_request(&d, false).await;
            }
        }
        let hourly = {
            let mut st = self.lock();
            let due = now.saturating_sub(st.last_hourly) >= HOUR;
            if due {
                st.last_hourly = now;
            }
            due
        };
        if hourly {
            self.maintain(now);
        }
    }

    /// 每小時：長期連不上的好友、品質分數、過期資料、nonce、輪替後的舊金鑰
    pub fn maintain(&self, now: u64) {
        let cfg = self.config();
        let mut st = self.lock();
        for d in st.store.expire_stale(cfg.stale_days, now) {
            st.remote.remove(&d);
        }
        st.store.expire_auto_blocks(now);
        let mut evs = vec![];
        let mut drop_peers = vec![];
        for p in st.store.peers.values_mut() {
            p.keys.retain(|k| k.until.map(|u| now < u).unwrap_or(true));
            p.malformed.retain(|t| now.saturating_sub(*t) < DAY);
            if p.rel != Rel::Friend {
                continue;
            }
            for k in Kind::ALL {
                let e = score::entry(&mut p.score, k);
                e.prune(now);
                if e.evaluate(cfg.min_hit_rate, now) {
                    evs.push((p.domain.clone(), if e.paused { "暫停採用資料" } else { "恢復採用資料" }, k));
                }
                if e.paused && cfg.auto_delete_low_hit_rate {
                    drop_peers.push((p.domain.clone(), k, e.score(now)));
                }
            }
        }
        for (d, t, k) in evs {
            st.store.event(&d, t, k.as_str());
        }
        drop_peers.dedup_by(|a, b| a.0 == b.0);
        for (d, k, s) in drop_peers {
            st.store
                .remove(&d, false, &format!("{} 資料品質 {:.0}% 太低", k.as_str(), s * 100.0), now);
            // 資料品質太低刪的不是「失聯」：對方回來照一般請求處理，不自動恢復（不然會刪了又加、加了又刪）
            if let Some(p) = st.store.get_mut(&d) {
                p.lost_at = 0;
                p.last_error = None;
            }
            st.remote.remove(&d);
        }
        for r in st.remote.values_mut() {
            r.expire(now);
        }
        st.share.prune(now);
        st.nonces.prune(now);
        st.id_cache
            .retain(|_, (_, at)| now.saturating_sub(*at) < crate::node::IDENTITY_CACHE_MS);
        st.poke_last.retain(|_, t| now.saturating_sub(*t) < HOUR);
    }
}

fn usable(st: &State, domain: &str, k: Kind) -> bool {
    st.store
        .get(domain)
        .map(|p| p.rel == Rel::Friend && !score::is_paused(&p.score, k))
        .unwrap_or(false)
}

fn remote_seq(st: &State, domain: &str) -> u64 {
    st.remote.get(domain).map(|r| r.seq).unwrap_or(0)
}

/// 封鎖並丟掉對方的資料
pub(crate) fn p_block(st: &mut State, domain: &str, why: &str) {
    st.store.block(domain, why);
    st.remote.remove(domain);
}

/// 管道在錯誤訊息裡的名稱
fn channel_name(s: crate::transport::Scheme) -> &'static str {
    match s {
        crate::transport::Scheme::Https => "HTTPS",
        crate::transport::Scheme::Dot => "DoT",
        crate::transport::Scheme::Doq => "DoQ",
    }
}

/// 對方在同步回應裡給的黑潮版本（3.6.7）：對方給的文字，只留短的一段純文字；沒給的（3.6.6 以前）是 `None`
fn peer_version(resp: &SyncResponse) -> Option<String> {
    resp.ver.as_deref().map(|v| crate::util::clean(v, 24)).filter(|v| !v.is_empty())
}

/// 「更改位址」的輸入：空白、逗號、頓號分隔，最多 3 個；只填埠號或「網域:埠」= HTTPS。主機一定要是對方的網域
pub(crate) fn parse_address_input(domain: &str, input: &str) -> std::result::Result<Vec<Endpoint>, String> {
    let mut out: Vec<Endpoint> = Vec::new();
    for item in input
        .split(|c: char| c.is_whitespace() || c == ',' || c == '，' || c == '、')
        .filter(|s| !s.is_empty())
    {
        let item = item.trim().to_ascii_lowercase();
        let e = if item.contains("://") {
            Endpoint::parse(&item)
        } else if let Ok(port) = item.parse::<u16>() {
            (port > 0).then(|| Endpoint {
                scheme: crate::transport::Scheme::Https,
                host: domain.to_string(),
                port,
            })
        } else {
            Endpoint::parse(&format!("https://{item}"))
        };
        let Some(e) = e else {
            return Err(format!(
                "看不懂「{}」：填埠號（例如 8443）或 https:// dot:// doq:// 開頭的位址",
                crate::util::clean(&item, 64)
            ));
        };
        if e.host != domain {
            return Err(format!("位址的主機要是 {domain}，不能換成別的網域"));
        }
        if !out.contains(&e) {
            out.push(e);
        }
    }
    if out.len() > 3 {
        return Err("最多填 3 個位址（HTTPS、DoT、DoQ 各一個）".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 3.5.3：動作失敗的原因（可能帶著好友回的文字）整理過才放進 API
    #[test]
    fn fail_reason_is_cleaned() {
        let e = ReplyErr::Status(403, "<b>no</b>".into(), None);
        assert_eq!(fail(e)["reason"], "對方回應 403 <b>no</b>");
        let v = fail(format!("x\u{0}\r\ny{}", "z".repeat(5000)));
        assert_eq!(v["reason"].as_str().unwrap().chars().count(), crate::util::REASON_MAX);
        assert!(v["reason"].as_str().unwrap().starts_with("x y"));
    }

    #[test]
    fn upstream_candidates_total_cap_prefers_shared() {
        // 很多好友、每個都給滿 100 個：合計最多 100 個，越多好友提到的越前面，同樣多的照網址排
        let urls: Vec<Vec<String>> = (0..30)
            .map(|f| (0..100).map(|i| format!("https://f{f}-{i:03}.example.net/dns-query")).collect())
            .collect();
        let common = "https://common.example.com/dns-query";
        let two = "https://two.example.com/dns-query";
        let lists = urls.iter().enumerate().map(|(f, l)| {
            let mut v: Vec<&str> = l.iter().map(String::as_str).collect();
            v.push(common);
            v.push(common); // 同一個好友重複列也只算一次
            if f < 2 {
                v.push(two);
            }
            v
        });
        let out = merge_upstreams(lists);
        assert_eq!(out.len(), MAX_UPSTREAM_CANDIDATES);
        assert_eq!(out[0], common);
        assert_eq!(out[1], two);
        assert_eq!(out[2], "https://f0-000.example.net/dns-query");
        let mut sorted = out[2..].to_vec();
        sorted.sort();
        assert_eq!(sorted, out[2..].to_vec(), "其他的照網址排，每次結果一樣");
        assert!(merge_upstreams(Vec::<Vec<&str>>::new()).is_empty());
    }
}
