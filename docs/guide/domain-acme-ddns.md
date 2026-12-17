# 網域、憑證與 DDNS

[← 使用者指南](README.md)

要對外提供加密 DNS（DoT / DoH / DoQ / DoH3）、公開頁或社群共享，需要一個網域與涵蓋它的憑證。

- **固定網域**：只填 `domain` 就能用，不需要 DDNS。
- **憑證**：內建 Let's Encrypt（DNS 驗證，不用開 80 埠），或用自己的憑證。
- **浮動 IP**：用內建的 DDNS。
- **沒有自己的網域**（3.6.0 起）：用 DuckDNS（免費的 `<名稱>.duckdns.org`，用 GitHub 或 Google 帳號登入就能拿到名稱），DDNS 與憑證都能用。要多出口（同一個名稱多個 IP），用 Dynu（3.6.1 起；免費帳號不能加 HTTPS 記錄；免費的 `<名稱>.freeddns.org` 等，用 email 註冊）。deSEC（免費的 `<名稱>.dedyn.io`）**自 2026 年 9 月 21 日起暫停新的 `dedyn.io` 註冊**（恢復時間未定），已經有 deSEC 帳號的照常可以用。

## 設定

| 設定鍵 | 預設 | 說明 |
|---|---|---|
| `domain` | 空 | 這台的網域，例如 `dns.example.net` |
| `tls.cert` / `tls.key` | 空 | 自己的憑證與私鑰（程式只讀不寫） |
| `ddns.enabled` | `false` | 內建 DDNS |
| `ddns.provider` | `cloudflare` | DNS 業者：`cloudflare`（自己的網域）／`desec`／`duckdns`／`dynu`（3.6.1）。其他值會記錯誤並停用 DDNS |
| `ddns.apiId` | 空 | 除了 token 還要的 ID：Dynu 的 OAuth2 Client ID（3.6.1；其他業者不用） |
| `ddns.apiToken` | 空 | 選到的業者的 token（Dynu 是 OAuth2 的 Secret） |
| `ddns.ttl` | `1` | `1` = 業者自動（Cloudflare 自動、deSEC 用網域的最小 TTL、DuckDNS 固定、Dynu 用網域的 TTL）；其他值照填，但不低於業者的最小值 |
| `ddns.ipv4` / `ddns.ipv6` | `true` / `false` | 發布 A／AAAA；IPv6 預設不發布，要用再開 |
| `ddns.httpsRecord` | `true` | 順便發布 HTTPS 記錄（DuckDNS 不支援） |
| `ddns.proxied` | `false` | Cloudflare 代理（只有 Cloudflare 有） |
| `ddns.interfaces` | 空 | 多網卡、多出口：每張網卡各自偵測 IP |
| `ddns.zone` | 空 | 只有 Cloudflare 用；其他業者自己找所屬的網域 |
| `acme.enabled` | `false` | 內建 ACME（Let's Encrypt，DNS 驗證） |
| `acme.provider` | 空 | 驗證用的 DNS 業者；空白 = 跟 DDNS 同一家。可以另外選，例如 DDNS 用 DuckDNS、憑證用 Cloudflare 的自己網域 |
| `acme.apiId` | 空 | Dynu 的 Client ID；空白 = 跟 DDNS 同一家時用 `ddns.apiId`；另外選 Dynu 時一定要填 |
| `acme.apiToken` | 空 | 空白 = 跟 DDNS 同一家時用 `ddns.apiToken`；另外選業者時一定要填那一家的 token |
| `acme.propagationSec` | `0` | 加完驗證記錄後等幾秒；`0` = 業者預設（Cloudflare 15 秒，deSEC、DuckDNS 與 Dynu 60 秒） |
| `acme.renewDays` | `0` | 剩幾天續期；`0` = 自動，剩下的天數少於這張憑證效期的 1/3 就續期（見下面「續期時間」） |

## 選哪一家

沒有自己的網域時，三條路（免費子網域、免費網域＋Cloudflare、便宜網域＋Cloudflare）的比較與步驟見[沒有網域怎麼辦](free-domain.md)。

| 能力 | Cloudflare | DuckDNS | Dynu（3.6.1） | deSEC |
|---|---|---|---|---|
| 網域 | 自己買的網域 | 免費 `<名稱>.duckdns.org` | 免費 `<名稱>.freeddns.org` 等（也可以管自己的網域） | 免費 `<名稱>.dedyn.io`（也可以管自己的網域；2026-09-21 起暫停新的註冊） |
| 註冊 | — | GitHub 或 Google 帳號 | email | email（暫停中） |
| 認證 | API Token | Token | OAuth2 Client ID＋Secret | Token |
| 多出口（同一個名稱多個 IP） | ✅ | ❌ 只放一個 IPv4、一個 IPv6 | ✅（網域本身多個 IP 時全部用同名記錄；Dynu 不接受時自動改成一個） | ✅ |
| HTTPS 記錄（瀏覽器第一次連線就用 HTTP/3） | ✅ | ❌ 第一次連線先走 HTTP/2，之後照常換成 HTTP/3 | 免費帳號 ❌（Dynu 回 Quota Exception，自動略過） | ✅ |
| 憑證的 DNS 驗證 | ✅ | ✅ 一次只能放一筆驗證記錄 | ✅ | ✅ |
| 分辨「黑潮建立的記錄」 | ✅（記錄的註解） | ❌ | ❌ 整組由黑潮管理 | ❌ 整組由黑潮管理 |
| 代理 | ✅ | ❌ | ❌ | ❌ |

- **Cloudflare**：API Token 要有 Zone → DNS → Edit、Zone → Zone → Read 權限。只更新、刪除自己建立（註解有 `kuroshio-ddns`）的記錄，別人手動加的不動。
- **DuckDNS**（沒有自己的網域時建議用這家）：
  1. 到 duckdns.org 用 GitHub 或 Google 帳號登入；
  2. 輸入想要的名稱，按 add domain；
  3. 複製頁面上方的 token 貼到 `ddns.apiToken`。

  名稱必須是 `<名稱>.duckdns.org`（更深一層的 `a.<名稱>.duckdns.org` 在 DuckDNS 上跟 `<名稱>.duckdns.org` 是同一個）。多出口時只發布系統預設路由的那個出口（有指定 `ddns.interfaces` 時用清單裡第一個偵測成功的），其他出口寫在狀態的「略過」。同一張憑證不能同時申請 `<名稱>.duckdns.org` 與 `*.<名稱>.duckdns.org`（DuckDNS 一個名稱一次只能放一筆驗證記錄），申請前就會提示。
- **Dynu**（3.6.1 起；要多出口時用這家）：
  1. 到 [dynu.com](https://www.dynu.com/) 註冊（email），收信啟用帳號；
  2. 控制台「DDNS Services」新增，選一個免費的網域（例如 `<名稱>.freeddns.org`）。免費帳號能選的（2026-12 實測）：accesscam.org、camdvr.org、ddnsfree.com、ddnsgeek.com、ezgateway.net、freeddns.org、gleeze.com、loseyourip.com、mywire.org、theworkpc.com、webredirect.org、xubi.org；`dynu.net`、`dynu.org` 只給企業帳號，其他標「Members only」的要付費；
  3. 控制台「API Credentials」複製 OAuth2 的 **Client ID** 與 **Secret**，分別貼到 `ddns.apiId`、`ddns.apiToken`（設定頁的「Dynu Client ID」「Dynu Secret」）。

  OpenWrt 的 acme.sh（`dns_dynu`）也用這一組，只要找一個地方的資料。黑潮用它們跟 Dynu 換一個 8 小時有效的登入憑據（只記在記憶體，到期前 10 分鐘重拿）；Secret 與登入憑據不會出現在日誌、狀態、錯誤訊息。

  - 網域本身（`<名稱>.freeddns.org`）只有一個 IP 時寫在 Dynu 的「主要 IP」；多出口時每個 IP 一筆同名的 A／AAAA 記錄（Dynu 有同名記錄時只發布記錄，主要 IP 會被蓋掉，所以不混用）；子名稱（`home.<名稱>.freeddns.org`）全部用記錄。Dynu 不接受同一個名稱多筆時，那一族自動改成只發布一個 IP（同 DuckDNS，寫在狀態的「略過」），24 小時後再試一次多筆。
  - Dynu 的記錄沒有註解可以標記，所以 `ddns.records` 裡的名稱，它的 A／AAAA **整組由黑潮管理**：別人手動加在同一組的 IP 會被換掉。其他名稱、其他類型（例如 TXT、MX）不會碰。
  - **免費帳號不能加 HTTPS 記錄**（Dynu 回 `Quota Exception`）：黑潮寫在狀態的「略過」，24 小時後再試，A／AAAA 照常更新。瀏覽器第一次連線先走 HTTP/2，之後照常換成 HTTP/3。
  - Dynu 自己的更新程式（或路由器內建的 Dynu DDNS）不要同時更新同一個名稱，不然會互相蓋掉。
  - Dynu 也能管自己的網域：名稱不在 Dynu 常見的免費網域底下只提示、不擋。
- **deSEC**：**自 2026 年 9 月 21 日起暫停新的 `dedyn.io` 註冊**（因為大量濫用註冊，恢復時間未定），暫停期間在 desec.io 或黑潮的設定頁註冊都會被拒絕（見下面「[在設定頁註冊 deSEC](#在設定頁註冊-desec)」）。已經有 deSEC 帳號、或自己的網域放在 deSEC 的，照下面的步驟手動貼 token：
  1. 登入 desec.io（還沒有帳號的：等 deSEC 恢復註冊之後，選 dynDNS 註冊，填 email 與想要的名稱，輸入驗證碼，到信箱點驗證連結）；
  2. 建立 token 貼到 `ddns.apiToken`。

  deSEC 的記錄沒有註解可以標記，所以 `ddns.records` 裡的名稱，它的 A／AAAA **整組由黑潮管理**：別人手動加在同一組的 IP 會被換掉。其他名稱、其他類型（例如 TXT、MX）不會碰。

### 在設定頁註冊 deSEC

3.6.0 起，選 deSEC 時設定頁（LuCI 也一樣）多一個「還沒有帳號？在這裡註冊」區塊，黑潮替你跟 deSEC 註冊、收到驗證之後自己拿 token。

> **deSEC 從 2026 年 9 月 21 日起暫停新的 `dedyn.io` 註冊**（因為大量濫用註冊；什麼時候恢復 deSEC 還沒說）。註冊區塊上方有一行提醒「deSEC 自 2026 年 9 月起暫停新的 dedyn.io 註冊，送出可能被拒；已有帳號的照常貼 token」。暫停期間送出註冊會被拒絕，換什麼名稱都一樣。3.6.1 起，名稱格式正確、黑潮自己查 NS 也確定沒人用，deSEC 卻回「This domain name conflicts with an existing domain, or is disallowed by policy.」時，畫面直接寫白話：「deSEC 目前暫停新的 dedyn.io 註冊（因為大量濫用註冊，恢復時間未定）。請改用 DuckDNS 或 Dynu（都免費），或已經有 deSEC 帳號、自己的網域放在 deSEC 的，到 desec.io 建 token 貼上。」後面附 deSEC 的原文（3.6.0 只寫「deSEC 不接受這個名稱：」加原文）。只有真的收到這個錯誤時才這樣寫，deSEC 恢復註冊之後就不會出現。恢復之前請用 DuckDNS 或自己的網域；已經有 deSEC 帳號的不受影響，照上面的步驟手動貼 token。

1. 填 email、想要的名稱（後面固定是 `.dedyn.io`），輸入驗證碼圖片裡的字（看不清楚可以換一張，10 秒內最多換一張），勾選同意 deSEC 的使用條款，送出。
   - 名稱只能用小寫英文、數字與 `-`，1～63 字元，不能以 `-` 開頭或結尾。
   - 送出前黑潮會用自己的解析查一次 `<名稱>.dedyn.io` 的 NS，已經有人用就直接提示換一個（這只是提早提示，真正的檢查在 deSEC）。
2. 到信箱點 deSEC 寄來的驗證連結（12 小時內有效）。
3. 黑潮試著登入 deSEC 確認你點了連結：前 15 分鐘每 1 分鐘一次，之後每 10 分鐘一次。點完連結可以按「我已經點了驗證連結」馬上檢查（30 秒內最多一次）。
4. 登入成功後，黑潮建立一個名稱叫 `kuroshio` 的 token（不會過期、能管這個帳號的記錄、不能建立或刪除網域），接著登出。設定頁顯示「註冊完成：`<名稱>.dedyn.io`」。
5. 按「套用」：DNS 業者改成 deSEC，記錄名稱、綁定網域改成這個名稱，token 填進設定，再照平常的方式存檔。
   - 還沒按「套用」時，只要設定已經選了 deSEC、token 是空的、記錄名稱（或憑證的網域、綁定網域）是這個名稱，DDNS 與內建 ACME 就先用註冊拿到的 token（OpenWrt 的 acme.sh 讀的是 UCI，要按「套用」才用得到）。
   - 設定裡的 token 跟註冊拿到的一樣之後，黑潮刪掉註冊的狀態檔。

**畫面怎麼操作**（Windows／Linux 是「設定 → DDNS」，LuCI 是「基本設定」的 DDNS 區塊；DNS 業者要先選 deSEC）：

- 「註冊步驟」下面有收起來的「還沒有帳號？在這裡註冊」。打開它才會跟 deSEC 拿驗證碼圖片（不打開就不會呼叫 deSEC）。
- 填 email、想要的名稱（旁邊固定是 `.dedyn.io`）、驗證碼，勾「我同意 deSEC 的使用條款」（連到 deSEC 網站的條款）之後，「送出註冊」才按得下去。格式不對的欄位在送出前就會提示。
- 送出失敗（驗證碼錯、名稱已經有人用、deSEC 拒絕、暫停註冊、太頻繁…）時寫出原因，並自動換一張新的驗證碼（驗證碼用過一次就失效）。之後改了名稱、按「換一張」、或把表單收起再打開，上一次的失敗訊息就清掉（3.6.1）。
- 等待中：顯示「已經寄驗證信到 <email>，請在 12 小時內點信裡的連結」、下次自動檢查的時間、已經檢查幾次、什麼時候放棄。點完連結可以按「我已經點了驗證連結」；按過之後要等 30 秒才能再按（按鈕上有倒數）。「取消註冊」會丟掉這次註冊。畫面每 20 秒自己更新一次。
- 完成：顯示「註冊完成：<名稱>.dedyn.io」與「套用」。按「套用」會把 DNS 業者改成 deSEC、打開 DDNS、記錄名稱與綁定網域改成這個名稱、token 填進設定，接著照平常的方式儲存（LuCI 是「儲存並套用」，token 存在 `dns_account.desec_token`；畫面上其他還沒存的修改也會一起存）。
  - 完成但還沒套用時，設定頁最上面會有醒目的提示與「套用」按鈕。**OpenWrt 一定要按**：憑證用的 acme.sh 讀的是 UCI，沒套用就拿不到 token。
  - Windows／Linux：憑證跟著 DDNS 的業者（「驗證用的 DNS 業者」是「跟 DDNS 同一家」）時，原本那一家的憑證 token（`acme.apiToken`）不再適用，套用時一起清掉。
- 放棄：寫出原因，可能的原因逐條列出，「重新註冊」的表單直接打開。

**密碼**：註冊用的密碼是黑潮產生的 32 字元隨機密碼，只在等驗證信時存在狀態目錄的 `desec-signup.json`（Linux 只有擁有者能讀），拿到 token 就丟掉，不會顯示給你。之後要用 deSEC 網站（例如管理其他記錄），在 desec.io 用「忘記密碼」（Forgot password）設定自己的密碼。

**限制**：

- 同時只有一個註冊在進行；要換名稱或 email，先按「取消」。
- 註冊時不訂閱 deSEC 的公告信。
- 密碼與 token 不會出現在日誌、錯誤訊息與狀態裡；只有「套用」時設定頁拿一次 token。
- `desec-signup.json` 不進備份、不進分享檔；空間不足時也不會被自動刪掉。
- 重新載入設定、重新啟動之後照樣接著等。系統時間還沒對時時延後。deSEC 回「請求太頻繁」時照它要求的時間再試。

**放棄**：到第 13 小時還登不進去，黑潮就放棄這次註冊、刪掉狀態檔，設定頁寫出可能的原因：

- 沒有點驗證信裡的連結（連結已經過期）：重新註冊一次。
- 這個 email 已經註冊過 deSEC：deSEC 為了不透露 email 有沒有人用，這種情況一樣回「已寄出」、但什麼都不做。請用原本的帳號登入 desec.io 建立 token，貼到設定裡。
- 名稱已經被用走：deSEC 在驗證時才真正建立網域，名稱不能用的話會刪掉這次的帳號。請換一個名稱重新註冊。

送出時 deSEC 直接拒絕的情況：驗證碼不對或過期（換一張重新輸入）；deSEC 的防濫用拒絕（稍後再試，或到 desec.io 註冊）；名稱不能用（畫面照 deSEC 的原文寫出原因）；deSEC 暫停 `dedyn.io` 註冊（名稱沒人用卻被拒，寫成白話並附原文，見上面的說明）。黑潮查 NS 查得到的名稱，送出前就提示「已經有人用了」。

## 憑證

- **內建 ACME**：Windows 版用內建的（`kuroshio acme issue [--force]` 立即申請 / 續期）；OpenWrt 用 acme.sh；其他平台自備憑證，或交給前面的反向代理（見 [Docker 使用說明](../docker.md)）。
- **自備憑證**：放在 `tls.cert` / `tls.key`，程式只讀不寫。
- 設定頁顯示憑證主體、到期日、是否涵蓋網域；指令列是 `kuroshio cert-info <憑證檔>`（輸出 JSON，`cert` 裡有剩幾天 `daysLeft` 與效期天數 `lifetimeDays`）。
- **申請不擋啟動**（3.6.1 起）：開了內建 ACME、還沒有憑證（或要續期）時，開機或重新載入設定不再等申請完（以前最多等 3 分鐘，設定頁要等大約 70 秒才開）。管理介面、DNS 先起來，申請在背景跑；DoT／DoQ／DoH／DoH3 照常先監聽，憑證檔出現後 10 秒內自動換上，不用重新啟動。Windows 的 IIS／HTTP.sys 共用模式也一樣：網址照常先登記，申請到憑證時馬上匯入並綁定（不等 10 分鐘一次的檢查）。申請到一半就重新載入設定的話，新的一輪等到離上一次開始滿 3 分鐘才再申請，連續重新載入不會一直重送。
- **測試環境換成正式環境**（3.6.1 起）：`acme.server` 從 `staging` 改回正式環境（`letsencrypt` 或空白）之後，手上的憑證如果是 Let's Encrypt 測試環境發的（發行者名稱有 `(STAGING)`，更早的叫 `Fake LE`），不等續期時間就重新申請，日誌寫「申請憑證 …（憑證是測試環境發的）」。3.6.0 只會重建 ACME 帳號，還沒到續期時間的測試憑證會一直用下去。申請失敗照一般的 1 小時後再試；拿到正式環境的憑證之後就不會再申請。
- Windows 的 IIS／HTTP.sys 憑證匯入與綁定見 [Windows 使用說明](../windows.md)。

### 續期時間

Let's Encrypt 的憑證效期會變短（2027 年 2 月起 64 天、2028 年 2 月起 45 天）。`acme.renewDays = 0`（預設）時，續期時間跟著憑證自己的效期走：剩下的天數少於效期的 1/3（無條件捨去，至少 1 天）就續期。

| 效期 | 剩幾天續期 |
|---|---|
| 90 天 | 30 天（跟以前一樣） |
| 64 天 | 21 天 |
| 45 天 | 15 天 |

`acme.renewDays` 填數字就照填。續期失敗 1 小時後再試。

OpenWrt 的 acme.sh 用同一套規則（3.6.0 起）：每天的檢查由黑潮的腳本用 `kuroshio cert-info` 讀剩幾天與效期，到了才叫 acme.sh 續期，沒到就不呼叫（不再用 acme.sh 自己的「發出後 60 天」）。要固定天數時設 `tls.acme_renew_days`（UCI，沒寫 = 自動）。換過驗證用的業者時，續期照現在的業者重新申請。

## 在設定頁選業者（3.6.0 起）

Windows／Linux 的設定頁（「設定 → DDNS」）與 OpenWrt 的 LuCI（「服務 → 黑潮 DNS → 基本設定」的 DDNS 區塊）用法一樣：

1. **DNS 業者**：DDNS 區塊最上面的下拉選單，選 Cloudflare（自己的網域）、DuckDNS（免費 `<名稱>.duckdns.org`）、Dynu（免費 `<名稱>.freeddns.org` 等，3.6.1 起）或 deSEC（免費 `<名稱>.dedyn.io`，2026-09-21 起暫停新的註冊）。3.6.1 起免費子網域 DuckDNS 排在前面、Dynu 第二。
2. 選了之後下面會列出：
   - **註冊步驟**與官網連結；
   - 要特別注意的（例如 deSEC、Dynu「這個名稱的 A／AAAA 整組由黑潮管理」）；
   - **這家沒有的功能**與原因。DuckDNS 的 HTTPS 記錄、代理，deSEC、Dynu 的代理，在設定頁會停用（LuCI 不顯示）；DuckDNS 的「要發布的出口」還是可以勾（決定用哪一個出口，有勾好幾個時用第一個偵測成功的），旁邊寫著只能放一個 IP。
3. **token**：欄位標題跟著業者換（「Cloudflare API Token」「deSEC Token」「DuckDNS Token」）；Dynu 是兩個欄位「Dynu Client ID」「Dynu Secret」。
   - LuCI 每家的 token 分開存（`cf_account.api_token`、`dns_account.desec_token`、`dns_account.duckdns_token`、`dns_account.dynu_client_id`＋`dns_account.dynu_secret`），換業者時不會蓋掉另一家的，換回來也不用重填。
   - Windows／Linux 的設定檔只有一個 `ddns.apiToken`：換了業者、token 還是原本那一家的時候設定頁不讓你存，要改填新的業者的 token（或清空），原本那一家的 token 不會被送到別家。Dynu 的 Client ID（`ddns.apiId`）只有選 Dynu 時才顯示、才會用，不會送給別家。
4. **記錄名稱**：選 DuckDNS 時，不在 `duckdns.org` 底下的名稱不能存；選 deSEC、Dynu 時，不在 `dedyn.io`／Dynu 常見的免費網域底下的名稱只提示（這兩家也能管自己的網域）；選 Cloudflare 卻填了 `dedyn.io`／`duckdns.org`／`freeddns.org` 等 Dynu 網域的名稱時提示要換業者。
5. **憑證**（Windows 是「設定 → 憑證」，LuCI 是「網域與憑證」區塊）：「驗證用的 DNS 業者」預設「跟 DDNS 同一家」。另外選時要填那一家的 token（另外選 Dynu 時 Client ID 也要填；Windows 沒填不能存；LuCI 會多出那一家的欄位，跟 DDNS 區塊的是同一個）。DuckDNS 的網域本身與萬用字元不能放在同一張憑證。
6. **狀態**：DDNS 區塊的「目前發布的結果」多顯示目前用哪一家、因為業者能力不足而略過的功能（例如「多出口：DuckDNS 只能放一個 IPv4，其他出口沒有發布」），以及業者限制請求頻率時要等到什麼時候。

## DDNS

- 多網卡、多出口：每張網卡各自偵測 IP，同一個名稱可以發布多個 IP（DuckDNS 只能放一個；Dynu 不接受同名多筆時也只放一個）。
- IPv6（AAAA）預設不發布，要用再開。關掉之後會刪掉黑潮發布的 AAAA；DuckDNS 不能只清 AAAA，會先清掉兩筆、緊接著寫回 IPv4（每次啟動檢查一次）。
  - DuckDNS 上的 AAAA 不是這台記得發布過的（例如以前留下的）：查一次公共 DNS，還查得到就一樣清掉（3.6.5）。這台還沒發布過 IPv4 時不清（不然會連 IPv4 一起清掉），只在日誌提醒一次。
- 問不到公網 IP（例如連不上查詢的網站）時保留上次的記錄。**確定沒有**時才刪（3.6.5）：網卡在、只是沒有公網位址（IPv6 另外看整台機器：沒有公網 IPv6、也沒有 IPv6 的對外路由才算；容器或 NAT66 後面只有 ULA 但連得出去的，問不到只當成問不到，3.6.6），連續 3 次就刪掉黑潮發布的那一族（例如線路沒有 IPv6 了，就刪掉 AAAA，免得裝置一直連失效的 IPv6）。位址回來時自動重新發布。別人手動加的記錄照舊不動。
- 打開 IPv6 發布時，外面的裝置會用 IPv6 連 DoT／DoH。OpenWrt 的「同時處理 IPv6」開著時加密 DNS 預設也聽 IPv6（3.6.5）；手寫設定檔的要在 `listen.<協議>.binds` 加上 `::`，沒加時狀態頁會提醒。
- 可以順便發布 HTTPS 記錄，讓瀏覽器第一次連線就用 HTTP/3（Cloudflare、deSEC；Dynu 免費帳號不能加，自動略過）。
- 只在 IP 變了、或距上次確認超過 `ddns.forceHours` 才呼叫業者的 API。
- WAN 變了時，`kuroshio notify wan-changed` 讓 DDNS 立即檢查。
- **不對業者大量寫入**：
  - 業者回「請求太頻繁」（HTTP 429）時，照業者要求的時間（沒給就 60 秒，最多 1 小時）暫停呼叫這家的 API，狀態寫「業者限制請求頻率，N 秒後再試」；
  - 連續失敗第 3 次起間隔加倍（10、20、40 分鐘，最多 1 小時），成功一次就回到 `ddns.intervalMin`；
  - 每個名稱每一族一輪的寫入次數有上限，超過的留到下一輪。
- token 不會出現在日誌、錯誤訊息與狀態裡。

## 存放位置一覽

設定頁與 `kuroshio paths` 列出設定、狀態、憑證、token 等檔案的位置，方便其他服務共用憑證（不顯示密鑰內容）。
