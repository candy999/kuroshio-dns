# 裝置：認得出是哪一台

[← 使用者指南](README.md) ｜ [首頁](../../README.md)

黑潮可以知道每一筆查詢是家裡哪一台裝置問的（3.7.0 起）。幫裝置取名字、貼標籤之後：

- 查詢紀錄、熱門用戶端、除錯頁會顯示名稱，不用記 IP。
- 自訂規則可以只套用在某幾台：`$client` 寫名稱、IP 或網段，`$ctag` 寫標籤。例如 `||example.com^$ctag=user_child` 只擋小孩的裝置。規則寫法見[過濾](filtering.md)。

不設定也沒關係：沒有裝置清單時，黑潮照舊運作，查詢紀錄顯示裝置的 IP。

## 裝置清單

設定頁的「裝置」，OpenWrt 在「基本設定」的「裝置」。可以自己填，也可以從「今天查詢過的來源」挑一台直接加入（會帶出 IP；看得到的話也帶出 MAC 與 DHCP 主機名稱）。

設定檔的寫法：

```json
"clients": [
  { "name": "客廳電視", "ids": ["192.168.1.50", "aa:bb:cc:dd:ee:ff"], "tags": ["device_tv"] },
  { "name": "小孩的裝置", "ids": ["192.168.1.64/28"], "tags": ["user_child"] }
]
```

OpenWrt（`/etc/config/kuroshio`）：

```
config client
	option name '客廳電視'
	list id '192.168.1.50'
	list id 'aa:bb:cc:dd:ee:ff'
	list tag 'device_tv'
```

| 欄位 | 說明 |
|---|---|
| 名稱 | 不能重複、最多 64 個字；不能長得像 IP、網段或 MAC，也不能用 `~` 開頭（規則裡會分不清楚） |
| IP／網段／MAC | 一台最多 64 個，IPv4 與 IPv6 都可以 |
| 標籤 | 小寫英文、數字、底線，一台最多 32 個。沿用 AdGuard Home 的名稱（下面列出），也可以自己取 |

- 最多 256 台。寫錯的那一台或那一項會略過，其他照常生效；略過了什麼會寫在狀態頁與裝置頁。
- 一筆查詢只算一台。同時符合好幾台時的順序：**寫明的 IP → MAC → 範圍最小的網段**。

AdGuard Home 的標籤：`device_audio`、`device_camera`、`device_gameconsole`、`device_laptop`、`device_nas`、`device_pc`、`device_phone`、`device_printer`、`device_tablet`、`device_tv`、`device_other`、`os_android`、`os_ios`、`os_linux`、`os_macos`、`os_windows`、`os_other`、`user_admin`、`user_regular`、`user_child`。

### 用 IP 還是 MAC

- 最穩的是在路由器把裝置的 IP 固定下來（DHCP 靜態租約），清單裡寫 IP。
- IPv6 位址會一直換，只寫 IPv4 的話，那台裝置用 IPv6 來查詢時會認不出來。這時加上 MAC：黑潮會在背景讀系統的鄰居表，把 IPv6 位址對回同一台。
- 手機預設開著「私人 Wi-Fi 位址」（隨機 MAC），換網路或過一陣子可能會換。要用 MAC 的話，請在手機上對家裡的 Wi-Fi 關掉它，或設成固定。
- MAC 只有黑潮跟裝置在同一個區網時才看得到，隔著另一台路由器就看不到。**Windows 版目前不支援 MAC**，請填 IP 或網段。
- 只有清單裡有寫 MAC，黑潮才會去讀鄰居表（最快 5 秒、平常 60 秒一次，最多記 1,024 筆，只放記憶體）。

## 看得到個別裝置嗎

黑潮看到的是「誰把查詢交給它」。前面如果還有別的 DNS 或路由器轉一手，看到的就只有那一台。狀態頁與裝置頁會直接寫出目前的情況。

| 怎麼用 | 看得到個別裝置嗎 |
|---|---|
| OpenWrt「作為 dnsmasq 的上游」（預設） | 可以：黑潮會讓 dnsmasq 附上裝置的 IP 與 MAC（下面說明） |
| OpenWrt「重定向」「積極劫持」「取代 dnsmasq」 | 可以：裝置的查詢直接到黑潮 |
| 裝置的 DNS 直接指到黑潮（Windows、Linux、NAS） | 可以 |
| 加密 DNS（DoT、DoH、DoQ） | 可以，看到的是連進來的位址；從外面連回家的是當時的公網 IP |
| Docker，host 網路（`network_mode: host`） | 可以 |
| Docker，一般的橋接網路（Linux） | 通常看得到 IP，看不到 MAC。看到的如果都是容器的閘道，請改用 host 網路 |
| Docker Desktop（Windows、Mac） | 看不到，來源都變成閘道。請改用直接安裝的版本 |
| 前面有 AdGuard Home、Pi-hole 這類 DNS，黑潮當它的上游 | 看不到，見下面 |
| 路由器把大家的 DNS 收下來再轉給黑潮 | 看不到：請讓路由器的 DHCP 直接發黑潮的位址當 DNS |

> Docker 與 Windows 這幾列是依程式與各平台的網路行為整理的，實際情況以狀態頁顯示的為準。

只有一台裝置在用的時候，來源本來就只有一個，這是正常的。所以「可能看不到」只寫在裝置頁；設定了裝置清單，才會同時寫在狀態頁。

### 前面還有另一套 DNS（AdGuard Home、Pi-hole…）

這時所有查詢都是那一套 DNS 送來的，黑潮分不出是誰問的，用裝置寫的規則也不會生效。解法是**讓裝置直接問黑潮**：把 DHCP 發的 DNS 改成黑潮的位址。跟黑潮裝在同一台機器時 53 埠只能給一個用，要先把前面那一套停掉，或讓它改用別的埠。

AdGuard Home 的「EDNS Client Subnet」選項幫不上忙：它只對公網位址附上網段（而且只到 /24、/56），`192.168.x.x` 這類區網位址不會附。

## OpenWrt：dnsmasq 在前面

預設的接管方式是裝置問 dnsmasq、dnsmasq 再問黑潮。黑潮啟用時會請 dnsmasq 在查詢裡附上裝置的 IP 與 MAC（`addsubnet`、`addmac`），同時拿掉裝置自己帶來的（`stripsubnet`、`stripmac`），避免裝置冒充別台。停用黑潮或改用其他接管方式時，這四個選項會還原成原本的樣子。

- 開關：「基本設定」的「dnsmasq 附上裝置資訊」（`option client_info`，預設開）。
- **裝置資訊只到這台路由器上的黑潮為止**。黑潮問任何上游之前都會拿掉。
- OpenWrt 上你後來在 dnsmasq 加了別的上游時，黑潮一分鐘內會發現，自動停止附上（3.7.1；「DNS 備援」要開著，預設開）。
- dnsmasq 如果另外設了別的 DNS 伺服器（例如某個網域轉給公司的 DNS），裝置資訊也會跟著送給它，所以黑潮**不會打開**，狀態頁會寫明原因。要認得出裝置，請拿掉那些轉送，或改用「重定向」「積極劫持」「取代 dnsmasq」。
- 黑潮重新啟動、dnsmasq 暫時直接問外面的那段時間，也不會附上。
- 好幾台裝置在同一瞬間問同一個網域時，dnsmasq 可能只問黑潮一次，把答案給每一台。這時那幾台會拿到同一個結果，不分裝置規則。要嚴格區分每一台，請用其他三種接管方式。

## 自己在黑潮前面放 dnsmasq（Padavan 等韌體）

在同一台機器上，兩邊都要設：

1. dnsmasq 加上這四個選項，缺一不可（2.90 以後的版本都有；更舊的先用 `dnsmasq --help` 確認）：

   ```
   add-subnet=32,128
   add-mac
   strip-subnet
   strip-mac
   ```

2. 黑潮的設定打開 `listen.plain.clientInfo`（設定頁：專業模式的「裝置」→「相信本機 dnsmasq 附上的裝置資訊」）：

   ```json
   "listen": { "plain": { "clientInfo": true } }
   ```

   用 UCI 設定檔（`--uci`）的韌體：接管方式是 `dnsmasq-upstream` 時，啟動黑潮前設定環境變數 `KUROSHIO_CLIENT_INFO=1`。

注意：

- 少了 `strip-subnet`、`strip-mac` 時，裝置可以在查詢裡自己寫別台的位址，借用那一台的規則。
- dnsmasq 只能有黑潮這一個上游。還有別的 `server=` 時，裝置的 IP 與 MAC 會一起送過去。
- 黑潮只相信**從同一台機器（127.0.0.1、::1）用一般 DNS** 送來的附加資訊，其他來源帶的一律不看。所以 dnsmasq 裝在另一台機器時，這個方法不能用。
- **讓 dnsmasq 改問別的 DNS（例如黑潮停掉時改回業者的）之前，先拿掉這四行**，不然區網裝置的 IP 與 MAC 會送到業者那邊。改完要重新啟動 dnsmasq，只送 SIGHUP 不會重讀設定檔。
- 環境變數 `KUROSHIO_CLIENT_INFO` 只在黑潮啟動時給得進去：開關裝置資訊後要重新啟動黑潮，重新載入設定沒有用。
- 前面是 AdGuard Home 時不要打開：它會把裝置自己帶的位址原樣送過來。

## 哪些地方不看裝置資訊

附上的 IP 只用在過濾規則、統計與查詢紀錄。能不能連進來（[只開放台灣](access.md)）、[串接](chain.md)的身分這些跟安全有關的判斷，一律看實際連進來的位址。

公開頁不會出現裝置名稱。裝置清單寫在設定檔裡，不在 `.kuroshio` [備份檔](backup.md)裡，換機時要另外帶設定檔。查詢紀錄的隱私見[隱私與安全](privacy.md)。
