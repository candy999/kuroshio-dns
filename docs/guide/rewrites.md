# 自訂網域對應

[← 使用者指南](README.md)

自己決定某個網域要回什麼 IP（DNS rewrite）：家裡的 NAS、Docker、印表機用名字開，不用記 IP。

- **預設**：沒有任何對應。
- **只給區網**：從外面用 DoH／DoT 連進來的，當作沒有這些對應、照一般流程解析。
- **什麼時候要用**：內網服務想用網域開；或同一個網域在家裡要直接連內網、在外面照走公網。

> **DNS 只能對應 IP，不能指定埠號。** `192.168.1.2:8080` 這種寫法不收。要讓不同埠號的服務各有各的網址，請看下面的[反向代理](#docker一台機器好幾個服務)。

## 設定

設定頁：LuCI「黑潮 DNS → 廣告過濾 → 自訂網域對應」、Windows／Linux 設定頁「設定 → 過濾 → 自訂網域對應」。可以新增、修改、刪除，或取消勾選「啟用」先停用。儲存後立刻生效，DNS 快取沿用，不會重新預熱。

| 設定鍵 | 預設 | 說明 |
|---|---|---|
| `rewrites` | `[]` | 對應的清單，最多 256 筆；每一筆是 `domain`、`answer`、`enabled` |
| `rewritesPublic` | `false` | 也開放給外面（OpenWrt：`main.rewrites_public`）。預設時，對外開放的詳細頁也不顯示這些對應（3.8.0） |

JSON：

```json
{
  "rewrites": [
    { "domain": "nas.example.com", "answer": "192.168.1.2" },
    { "domain": "*.lab.example.com", "answer": "192.168.1.2" },
    { "domain": "tv.example.com", "answer": "nas.example.com", "enabled": false }
  ]
}
```

OpenWrt（`/etc/config/kuroshio`）：

```
config rewrite
	option enabled '1'
	option domain 'nas.example.com'
	option answer '192.168.1.2'
```

### 寫法

| 欄位 | 可以寫 |
|---|---|
| `domain` | `nas.example.com`；或 `*.lab.example.com`，涵蓋所有子網域（幾層都算），**不含** `lab.example.com` 本身，要的話另外加一筆 |
| `answer` | IPv4、IPv6，或另一個網域 |

- **同一個網域可以寫好幾筆**：多個 IP 會一起回；IPv4 與 IPv6 各寫一筆。
- **精確的優先**：`nas.lab.example.com` 優先於 `*.lab.example.com`；兩個 `*.` 都符合時，比較長的優先。
- **只設了 IPv4 時**，IPv6 與其他類型回空答案，不拿去問上游。不然裝置會拿到公網的 IPv6，繞過你設的對應。
- **對應到另一個網域**：回 CNAME，再往下查那個網域、接上它的答案。目標也可以是另一筆對應，或 dnsmasq 管的 `.lan` 名稱；目標被過濾擋掉時照擋。最多跟 8 層。
- **對應到自己**（`www.lab.example.com` → `www.lab.example.com`）是例外：讓它不套用 `*.lab.example.com`，照一般流程解析。
- **寫錯的那一筆略過**，其他照用；日誌與狀態頁的提醒會說是第幾筆、哪裡不對。互相指來指去的也略過。
- 底線開頭的名稱（`_dns`、`_acme-challenge` 這類系統用的記錄）不套用 `*.`，要的話寫完整名稱。
- 中文網域請填 `xn--` 開頭的寫法。

## 例子

### NAS

| 網域 | 對應到 |
|---|---|
| `nas.example.com` | `192.168.1.2` |

之後在區網用 `http://nas.example.com:5000` 就連得到，埠號照樣寫在網址上。如果 `nas.example.com` 在外面本來就指到家裡的公網 IP，在外面照走公網，在家直接連內網，網址不用換。

請先把 NAS 的 IP 固定（路由器的 DHCP 靜態租約），不然換 IP 之後對應就錯了。

### Docker：一台機器好幾個服務

DNS 只管「名字 → IP」，分不出埠號。要讓 `photo.lab.example.com` 與 `wiki.lab.example.com` 開到同一台機器的不同服務，中間放一個反向代理（Nginx Proxy Manager、Caddy、Traefik…）：

1. 反向代理裝在 `192.168.1.2`，聽 80 與 443。
2. 黑潮加一筆 `*.lab.example.com` → `192.168.1.2`，所有子網域都送到反向代理。
3. 在反向代理設定每個名稱要轉到哪個埠號，例如 `photo.lab.example.com` → `192.168.1.2:2283`。

之後新增服務只要改反向代理，不用再動 DNS。

## 先後順序

一筆查詢進來，依序看：

1. **自訂網域對應**（自己寫的過濾規則也有命中這個名稱時，照規則）
2. OpenWrt 的區網名稱（`resolver.localForward`，交給 dnsmasq）
3. 特殊用途網域（`.invalid`、`localhost` 等）
4. 過濾（自訂規則、訂閱清單）
5. 快取、上游

所以被訂閱清單擋掉的網域，只要自己設了對應，就照對應回答。

**自己寫的規則比對應優先**，可以用來讓某一台裝置拿到不一樣的結果。例如 `nas.example.com` 對應到一個 IPv4 與一個 IPv6，下面這條讓「客廳電視」查不到 IPv4、只拿到 IPv6：

```text
||nas.example.com^$client=客廳電視,dnstype=A
```

- 被規則擋掉的對應回空答案，不是 `0.0.0.0`，裝置會改用另一種位址。
- `$dnsrewrite` 規則也一樣：`||nas.example.com^$client=客廳電視,dnsrewrite=192.168.1.3` 讓那一台拿到另一個 IP。
- 放行規則（`@@`）不影響對應。

對應的答案 TTL 跟被擋的答案一樣（`filter.blockedTtl`，預設 60 秒）：改了對應，裝置最多一分鐘後就會重新問。不進 DNS 快取、不算進熱門網域與網站排行、不分享給好友。查詢紀錄標「自訂對應」，見[除錯](debugging.md)。

## OpenWrt：跟 dnsmasq 的關係

| 接管方式 | 誰先回答 |
|---|---|
| 重定向、積極劫持、取代 dnsmasq | 黑潮先：自訂對應沒有的 `.lan` 名稱才交給 dnsmasq |
| dnsmasq 上游（預設） | dnsmasq 先：DHCP 主機名稱、`/etc/hosts`、dnsmasq 自己的設定都先回答，其他才轉給黑潮 |

「dnsmasq 上游」模式下，黑潮會自動幫有對應的網域在 dnsmasq 加兩種設定，停用或換模式時移除，你自己加的不動：

- `rebind_domain`：dnsmasq 的「重綁定保護」（預設開）會丟掉上游回的內網 IP，有對應的網域要放行。
- `server=/nas.lan/…`：dnsmasq 自己管的網域（預設 `.lan`）不會往上游問，底下有對應的名稱才指定轉給黑潮。

**`.lan`**：裝置用 DHCP 拿 IP 時回報的主機名稱，本來就能用 `主機名稱.lan` 開，不用另外設對應。要自己取名字、或裝置不回報主機名稱時才需要。在「dnsmasq 上游」模式下，自訂對應跟 DHCP 主機名稱同名時，以 dnsmasq 的為準；換一個名字就好。

只有一段的名稱（例如 `nas`）不建議：很多裝置不會拿去問 DNS，或會自動接上 `.lan`。請用 `nas.lan` 或 `nas.example.com`。

## 只給區網，怎麼判斷

看是誰來問的：內網 IP、本機，以及跟路由器的介面在同一個網段的 IPv6 都算區網。其他的當作外面。

- **前面有反向代理**（DoH 經過 Nginx、IIS 再轉給黑潮）：黑潮看到的來源是代理的內網 IP，會把外面來的也當成區網。請打開「信任 X-Forwarded-For」（`listen.doh.trustProxy`），黑潮才看得到真正的來源。
- **打開「也開放給外面」**：外面的裝置也會拿到這些答案，包括區網的 IP。除了透露內網的位址，人在外面時也連不到那個 IP；通常只有搭配 VPN 才需要。
- **串接的下游黑潮**在同一個區網時，也會拿到這些對應，照上游的答案使用；只留在它自己的快取裡，不拿來學習 CDN 節點。

## 備份

自訂網域對應在設定檔裡：Windows／Linux 是 `config.json`，OpenWrt 是 `/etc/config/kuroshio`（LuCI「系統 → 備份／升級」的備份與保留設定升級都會帶著走）。`.kuroshio` [完整備份](backup.md)只有學習資料、自訂規則與社群身分，不含設定檔，換機時請一起複製設定檔。

## 對應沒有生效

1. 看[查詢紀錄](debugging.md)：有標「自訂對應」，就是黑潮已經照對應回答，問題在裝置記住的舊答案（最多等一分鐘，或關掉 Wi-Fi 再開）或連線本身。
2. 查詢紀錄裡根本沒有這個網域：裝置沒有來問黑潮。手機的「私人 DNS」、瀏覽器的「安全 DNS」會繞過路由器。
3. 查到了但不是「自訂對應」：看狀態頁有沒有「自訂網域對應」的提醒（那一筆寫錯被略過），或裝置是不是從外面連進來的。
4. 網頁開得到但憑證有警告：DNS 只換 IP，那台機器要有這個網域的憑證。
