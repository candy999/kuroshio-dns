# 網域、憑證與 DDNS

[← 使用者指南](README.md)

要對外提供加密 DNS（DoT / DoH / DoQ / DoH3）、公開頁或社群共享，需要一個網域與涵蓋它的憑證。

- **固定網域**：只填 `domain` 就能用，不需要 DDNS。
- **憑證**：內建 Let's Encrypt（DNS 驗證，不用開 80 埠），或用自己的憑證。
- **浮動 IP**：用內建的 DDNS。
- **沒有自己的網域**（3.6.0 起）：用 deSEC（免費的 `<名稱>.dedyn.io`）或 DuckDNS（免費的 `<名稱>.duckdns.org`），DDNS 與憑證都能用。

## 設定

| 設定鍵 | 預設 | 說明 |
|---|---|---|
| `domain` | 空 | 這台的網域，例如 `dns.example.net` |
| `tls.cert` / `tls.key` | 空 | 自己的憑證與私鑰（程式只讀不寫） |
| `ddns.enabled` | `false` | 內建 DDNS |
| `ddns.provider` | `cloudflare` | DNS 業者：`cloudflare`（自己的網域）／`desec`／`duckdns`。其他值會記錯誤並停用 DDNS |
| `ddns.apiToken` | 空 | 選到的業者的 token |
| `ddns.ttl` | `1` | `1` = 業者自動（Cloudflare 自動、deSEC 用網域的最小 TTL、DuckDNS 固定）；其他值照填，但不低於業者的最小值 |
| `ddns.ipv4` / `ddns.ipv6` | `true` / `false` | 發布 A／AAAA；IPv6 預設不發布，要用再開 |
| `ddns.httpsRecord` | `true` | 順便發布 HTTPS 記錄（DuckDNS 不支援） |
| `ddns.proxied` | `false` | Cloudflare 代理（只有 Cloudflare 有） |
| `ddns.interfaces` | 空 | 多網卡、多出口：每張網卡各自偵測 IP |
| `ddns.zone` | 空 | 只有 Cloudflare 用；其他業者自己找所屬的網域 |
| `acme.enabled` | `false` | 內建 ACME（Let's Encrypt，DNS 驗證） |
| `acme.provider` | 空 | 驗證用的 DNS 業者；空白 = 跟 DDNS 同一家。可以另外選，例如 DDNS 用 DuckDNS、憑證用 Cloudflare 的自己網域 |
| `acme.apiToken` | 空 | 空白 = 跟 DDNS 同一家時用 `ddns.apiToken`；另外選業者時一定要填那一家的 token |
| `acme.propagationSec` | `0` | 加完驗證記錄後等幾秒；`0` = 業者預設（Cloudflare 15 秒、deSEC 與 DuckDNS 60 秒） |
| `acme.renewDays` | `0` | 剩幾天續期；`0` = 自動，剩下的天數少於這張憑證效期的 1/3 就續期（見下面「續期時間」） |

## 選哪一家

| 能力 | Cloudflare | deSEC | DuckDNS |
|---|---|---|---|
| 網域 | 自己買的網域 | 免費 `<名稱>.dedyn.io`（也可以管自己的網域） | 免費 `<名稱>.duckdns.org` |
| 多出口（同一個名稱多個 IP） | ✅ | ✅ | ❌ 只放一個 IPv4、一個 IPv6 |
| HTTPS 記錄（瀏覽器第一次連線就用 HTTP/3） | ✅ | ✅ | ❌ 第一次連線先走 HTTP/2，之後照常換成 HTTP/3 |
| 憑證的 DNS 驗證 | ✅ | ✅ | ✅ 一次只能放一筆驗證記錄 |
| 分辨「黑潮建立的記錄」 | ✅（記錄的註解） | ❌ 整組由黑潮管理 | ❌ |
| 代理 | ✅ | ❌ | ❌ |

- **Cloudflare**：API Token 要有 Zone → DNS → Edit、Zone → Zone → Read 權限。只更新、刪除自己建立（註解有 `kuroshio-ddns`）的記錄，別人手動加的不動。
- **deSEC**：
  1. 到 desec.io 選 dynDNS 註冊，填 email 與想要的名稱，輸入驗證碼；
  2. 到信箱點驗證連結；
  3. 建立 token 貼到 `ddns.apiToken`。

  deSEC 的記錄沒有註解可以標記，所以 `ddns.records` 裡的名稱，它的 A／AAAA **整組由黑潮管理**：別人手動加在同一組的 IP 會被換掉。其他名稱、其他類型（例如 TXT、MX）不會碰。
- **DuckDNS**：
  1. 到 duckdns.org 用 GitHub 或 Google 帳號登入；
  2. 輸入想要的名稱，按 add domain；
  3. 複製頁面上方的 token 貼到 `ddns.apiToken`。

  名稱必須是 `<名稱>.duckdns.org`（更深一層的 `a.<名稱>.duckdns.org` 在 DuckDNS 上跟 `<名稱>.duckdns.org` 是同一個）。多出口時只發布系統預設路由的那個出口（有指定 `ddns.interfaces` 時用清單裡第一個偵測成功的），其他出口寫在狀態的「略過」。同一張憑證不能同時申請 `<名稱>.duckdns.org` 與 `*.<名稱>.duckdns.org`（DuckDNS 一個名稱一次只能放一筆驗證記錄），申請前就會提示。

## 憑證

- **內建 ACME**：Windows 版用內建的（`kuroshio acme issue [--force]` 立即申請 / 續期）；OpenWrt 用 acme.sh；其他平台自備憑證，或交給前面的反向代理（見 [Docker 使用說明](../docker.md)）。
- **自備憑證**：放在 `tls.cert` / `tls.key`，程式只讀不寫。
- 設定頁顯示憑證主體、到期日、是否涵蓋網域；指令列是 `kuroshio cert-info <憑證檔>`（輸出 JSON，`cert` 裡有剩幾天 `daysLeft` 與效期天數 `lifetimeDays`）。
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

1. **DNS 業者**：DDNS 區塊最上面的下拉選單，選 Cloudflare（自己的網域）、deSEC（免費 `<名稱>.dedyn.io`）或 DuckDNS（免費 `<名稱>.duckdns.org`）。
2. 選了之後下面會列出：
   - **註冊步驟**與官網連結；
   - 要特別注意的（例如 deSEC「這個名稱的 A／AAAA 整組由黑潮管理」）；
   - **這家沒有的功能**與原因。DuckDNS 的 HTTPS 記錄、代理，deSEC 的代理，在設定頁會停用（LuCI 不顯示）；DuckDNS 的「要發布的出口」還是可以勾（決定用哪一個出口，有勾好幾個時用第一個偵測成功的），旁邊寫著只能放一個 IP。
3. **token**：欄位標題跟著業者換（「Cloudflare API Token」「deSEC Token」「DuckDNS Token」）。
   - LuCI 每家的 token 分開存（`cf_account.api_token`、`dns_account.desec_token`、`dns_account.duckdns_token`），換業者時不會蓋掉另一家的，換回來也不用重填。
   - Windows／Linux 的設定檔只有一個 `ddns.apiToken`：換了業者、token 還是原本那一家的時候設定頁不讓你存，要改填新的業者的 token（或清空），原本那一家的 token 不會被送到別家。
4. **記錄名稱**：選 DuckDNS 時，不在 `duckdns.org` 底下的名稱不能存；選 deSEC 時，不在 `dedyn.io` 底下的名稱只提示（deSEC 也能管自己的網域）；選 Cloudflare 卻填了 `dedyn.io`／`duckdns.org` 的名稱時提示要換業者。
5. **憑證**（Windows 是「設定 → 憑證」，LuCI 是「網域與憑證」區塊）：「驗證用的 DNS 業者」預設「跟 DDNS 同一家」。另外選時要填那一家的 token（Windows 沒填不能存；LuCI 會多出那一家的 token 欄位，跟 DDNS 區塊的是同一個）。DuckDNS 的網域本身與萬用字元不能放在同一張憑證。
6. **狀態**：DDNS 區塊的「目前發布的結果」多顯示目前用哪一家、因為業者能力不足而略過的功能（例如「多出口：DuckDNS 只能放一個 IPv4，其他出口沒有發布」），以及業者限制請求頻率時要等到什麼時候。

## DDNS

- 多網卡、多出口：每張網卡各自偵測 IP，同一個名稱可以發布多個 IP（DuckDNS 只能放一個）。
- IPv6（AAAA）預設不發布，要用再開。關掉之後會刪掉黑潮發布的 AAAA；DuckDNS 不能只清 AAAA，會先清掉兩筆、緊接著寫回 IPv4（只在上次是黑潮發布的 AAAA 時做一次）。
- 可以順便發布 HTTPS 記錄，讓瀏覽器第一次連線就用 HTTP/3（Cloudflare、deSEC）。
- 只在 IP 變了、或距上次確認超過 `ddns.forceHours` 才呼叫業者的 API。
- WAN 變了時，`kuroshio notify wan-changed` 讓 DDNS 立即檢查。
- **不對業者大量寫入**：
  - 業者回「請求太頻繁」（HTTP 429）時，照業者要求的時間（沒給就 60 秒，最多 1 小時）暫停呼叫這家的 API，狀態寫「業者限制請求頻率，N 秒後再試」；
  - 連續失敗第 3 次起間隔加倍（10、20、40 分鐘，最多 1 小時），成功一次就回到 `ddns.intervalMin`；
  - 每個名稱每一族一輪的寫入次數有上限，超過的留到下一輪。
- token 不會出現在日誌、錯誤訊息與狀態裡。

## 存放位置一覽

設定頁與 `kuroshio paths` 列出設定、狀態、憑證、token 等檔案的位置，方便其他服務共用憑證（不顯示密鑰內容）。
