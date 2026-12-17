# 移植指南

把黑潮 DNS 裝到 OpenWrt、Windows 以外的地方：一般 Linux、NAS、Docker、第三方路由器韌體（Asuswrt-Merlin、Padavan、DD-WRT、FreshTomato……）。

## 先選路線

| 你的環境 | 建議 | 誰負責測試 |
|---|---|---|
| OpenWrt 24.10 / 25.12 | 官方套件（Releases 的 `kuroshio-openwrt-*.zip`），見 [安裝與升級](docs/guide/install.md#openwrt) | 我們（CI） |
| Windows 10 / 11、Windows Server | Windows 版，見 [Windows 使用說明](docs/windows.md) | 我們（CI） |
| 能跑 Docker 的 Linux、NAS（群暉、威聯通、Unraid）、VPS | **Docker 映像**，見 [Docker 說明](docs/docker.md) | 我們（CI） |
| 第三方路由器韌體、不能跑 Docker 的 Linux | **通用 Linux 包**＋本文件，整合腳本由平台維護者撰寫 | 平台維護者 |

能用 Docker 就用 Docker：執行檔與資料的版本一定一致、自動重啟、健康檢查、升級只要換映像，我們每次發布都會實際測試。

第三方韌體我們沒有實機，所以不提供各家專屬的腳本；我們提供的是**穩定的指令介面**（[整合介面](docs/integration.md)）、**通用 Linux 包**，以及下面的做法。平台維護者用自己的實機整合、測試，有問題回報給我們。

## 1. 執行需求

- **CPU**：x86_64、aarch64（ARMv8）、armv7（硬體浮點）、mipsel（MIPS 小端序）、mips（MIPS 大端序）。MIPS 版是軟體浮點，沒有 FPU 的晶片也能跑。
- **連結方式**：musl 靜態連結，不依賴任何系統函式庫；也不需要系統的 CA 憑證清單（根憑證已經編進執行檔）。
- **核心**：Rust 標準函式庫要求 Linux 3.2 以上。我們的 CI 只測新核心（QEMU 使用者模式用的是主機的核心）；3.x / 4.x 舊核心由平台維護者實機回報。已知在 4.4（MT7621）可以執行。
- **系統功能**：`/proc/meminfo`、`/proc/mounts`、`/proc/self/status`、`/proc/net/if_inet6`；`/proc/pressure/memory` 有就用、沒有就略過；`/dev/urandom`（舊核心沒有 `getrandom` 系統呼叫時使用）；epoll。
- **權限**：監聽 53 埠需要 root（或 `CAP_NET_BIND_SERVICE`）；程式會把自己的 `oom_score_adj` 設成 -500（需要 root，做不到只記警告）。其他都不需要 root。
- **檔案描述元**：背景工作會同時開很多連線，建議 `ulimit -n 65535`。
- **記憶體與 Flash**：見 [選硬體](docs/hardware.md)；128 MB 記憶體可以用，64 MB 以下不支援。
- **用記憶體 cgroup 限制黑潮時**：上限要設在這台**實際給得起**的範圍內，不要只用實體記憶體的百分比。核心、Wi-Fi 驅動、其他常駐程式開機後就佔掉一大塊，256 MB 的機器上「實體記憶體 × 80%」常常比黑潮真正能用的還多，上限就管不到：整台機器會比 cgroup 先不夠。padavan-tw 的做法是上限 = min(實體記憶體 × 80%, 黑潮啟動前的系統可用記憶體 − 48 MB)（2026-12 在 256 MB 的機器上實測）。上限比「黑潮已用 + 系統可用」高時，黑潮照整台機器的標準保留記憶體，日誌與 `/api/status` 的 `warnings` 會提醒（3.6.6）。上限也不要太低：帶著學習資料（CDN 網域資料等）啟動時有一段尖峰，2026-12 在 MT7621 上 74 MB 的上限會在啟動時被 cgroup 砍掉，100 MB 左右可以。

## 2. 通用 Linux 包

Releases 的 `kuroshio-linux-<CPU>.tar.gz`（例如 `kuroshio-linux-mipsel-unknown-linux-musl.tar.gz`）：

```
kuroshio/
  kuroshio              執行檔
  data/                 唯讀資料：種子、評測名單、CDN 範圍、台灣 IP 清單、設定頁、公開頁、儀表板、介面共用邏輯
  data/kuroshio.config  預設的 UCI 文字設定（跟 OpenWrt 套件的 /etc/config/kuroshio 同一份）
  config.example.json   最小的 JSON 設定範例
  LICENSE
  README-linux.txt
```

升級時只要換這一個 tar.gz（版本號與一個 SHA256），預設設定已經在裡面，不必另外下載。

- **`data/` 一定要用同一版**，而且要讓程式找得到：放在執行檔旁邊（自動使用），或用 `KUROSHIO_SHARE` / `system.dataDir` 指定。少了 `data/`，DNS 仍然能用，但「只開放台灣」會因為讀不到台灣 IP 清單而放行所有來源、設定頁與公開頁也打不開。版本不一致時，啟動日誌與 `kuroshio status --json` 會有警告。
- 只要單一執行檔（例如韌體自己打包資料）的話，Releases 也有 `kuroshio-<target>` 執行檔，檔名與 `SHA256SUMS` 格式維持不變。

## 3. 設定

兩種格式，功能相同：

- **JSON**：`kuroshio run -c config.json`。只寫跟預設值不同的欄位；完整預設值用 `kuroshio defaults`，`kuroshio check-config config.json` 檢查並印出合併後的結果。
- **UCI 文字檔**（OpenWrt 格式）：`kuroshio run --uci`，用 `KUROSHIO_UCI_FILE` 指定檔案（`status`、`notify` 等指令也要設同一個環境變數）。沒有 `uci` 指令的韌體也能用：把韌體自己的設定（例如 nvram）寫成 UCI 文字檔再啟動。Padavan 就是這樣做的。升級黑潮 DNS 時執行一次 `kuroshio uci-migrate <UCI 檔>`，把新版本的預設過濾清單補進去（使用者改過的不動，規則跟 OpenWrt 套件一樣）。

設定欄位只會新增；改名或淘汰時舊名稱照樣讀得進來，並在啟動日誌說明（例如已經不用的 `system.profile`）。

路由器上建議的最小設定（dnsmasq 照常負責 53 埠與 DHCP，查詢轉給黑潮）：

```json
{
  "system": { "dataDir": "/opt/kuroshio/data", "persistDir": "/opt/kuroshio/state" },
  "listen": { "plain": { "port": 5335, "binds": ["127.0.0.1"] } }
}
```

## 4. 檔案與儲存

| 項目 | 預設位置 | 怎麼改 | 要不要保留 |
|---|---|---|---|
| 設定檔 | `-c` 指定；沒指定時用執行檔旁的 `config.json`，否則 `/etc/kuroshio/config.json` | `-c` | 要 |
| 狀態（學到的 CDN、上游評測、節點池、好友……） | `/etc/kuroshio/state` | `system.persistDir` | 建議（遺失可重建，好友名單除外） |
| 自訂規則、社群金鑰、設定頁 token | 狀態目錄的上一層 | `filter.customRules`、`community.dir`、`admin.tokenFile` | 要 |
| 執行期暫存（鎖、評測報表） | `/tmp/kuroshio` | `system.runtimeDir` | 不用（放記憶體） |
| 日誌 | 標準輸出 | — | 交給 syslog / logger |

用 `kuroshio paths -c <設定>` 列出實際位置。

**黑潮不會格式化或抹除任何儲存裝置**，只使用設定給它的目錄。準備可寫的空間（分割區、USB、tmpfs）是平台整合的責任。

**寫入頻率**依狀態目錄所在的檔案系統自動決定（`system.storageClass` 可以強制指定）：

| 檔案系統 | 判定 | 寫入 |
|---|---|---|
| jffs2、ubifs、overlay、mtd / mmcblk 裝置 | flash | 6～24 小時一次（記憶體越多間隔越長），最久未存 24 小時一定寫，每日目標 4 MB |
| tmpfs、ramfs | ram | 10 分鐘一次（寫的是記憶體，重開機會遺失，啟動時警告） |
| 其他（硬碟、SSD、USB） | disk | 10 分鐘一次 |

內容沒變不寫；收到 SIGTERM 時全部寫出；SIGUSR1 立即寫出。

**設定放在記憶體的韌體**（例如 Padavan 的 `/etc/storage`，要執行 `mtd_storage.sh save` 才寫進 Flash）：設定環境變數 `KUROSHIO_ON_CONFIG_WRITE="mtd_storage.sh save"`。黑潮寫入設定目錄（自訂規則、`.bak`、token……；不含快照目錄）之後，合併 3 秒執行一次，結束前也會先跑完。細節見 [整合介面](docs/integration.md#寫入設定後的外部指令kuroshio_on_config_write)。

**沒有持久空間時**：狀態目錄放 tmpfs，必須保留的小檔（設定、自訂規則、社群金鑰）用絕對路徑放到持久的地方，再定時匯出、開機匯入：

```sh
kuroshio export -c "$CONF" -o /持久目錄/kuroshio-backup.kuroshio   # 完整備份，含社群私鑰，權限請設 600
kuroshio import --restore /持久目錄/kuroshio-backup.kuroshio -c "$CONF"   # 開機時、啟動前執行（3.5.3 起還原完整備份要加 --restore）
```

完整備份大約 300 KB 起跳（依學到的網域數增加，每個網域約 90 bytes）。

## 5. 接上現有的 DNS

**dnsmasq 上游模式（建議）**：dnsmasq 照常佔 53 埠、負責 DHCP 與區網主機名稱，查詢轉給黑潮。

```
# dnsmasq 設定
no-resolv
cache-size=0
servers-file=/tmp/kuroshio-servers   # 內容：server=127.0.0.1#5335
```

- `cache-size=0`：快取交給黑潮（dnsmasq 再快取一層會讓統計不準、讓「先回快速答案」失效）。
- 用 `servers-file`：dnsmasq 收到 SIGHUP 會重新讀這個檔，退回業者 DNS 時不用重啟 dnsmasq、不會中斷 DHCP。
- 副作用：黑潮看到的來源都是 127.0.0.1（統計分不出裝置）。這跟 OpenWrt 的預設模式一樣。

**獨立模式**：黑潮直接佔 53 埠（`listen.plain.binds` 加上區網位址），DHCP 發黑潮所在的 IP 當 DNS。適合沒有 dnsmasq 的伺服器。

**systemd-resolved（Ubuntu 等）**：它佔用 127.0.0.53:53。黑潮要聽 53 埠時，在 `/etc/systemd/resolved.conf` 設 `DNSStubListener=no` 再重啟 systemd-resolved；或讓黑潮聽其他埠、由 resolved 轉過來（`DNS=127.0.0.1:5335`）。

**DDR / DNR**（讓裝置自動改用加密 DNS）：DDR 設 `listen.ddr = true`，黑潮自己回答 `_dns.resolver.arpa`，dnsmasq 會轉過來。DNR 用 `kuroshio dnr -c <設定> --lan <路由器區網 IP>` 取得內容，`ok` 為 true 時把 `dhcpv4` 欄位寫成 dnsmasq 的 `dhcp-option=162,<十六進位>`。

## 6. 服務管理與故障退回

整合腳本要做三件事：**啟動、當掉自動重開、黑潮停擺時讓 DNS 照常可用**。

健康檢查用 `kuroshio health`（結束碼 0 = 正常回答；1 = 沒有回答或沒在執行；2 = 設定錯誤）。指令、結束碼、`status --json` 的欄位與訊號的完整說明在 [整合介面](docs/integration.md)。它查的是黑潮自己回答的 `_dns.resolver.arpa`，不經過上游，所以 WAN 斷線不會誤判成黑潮停擺。

建議的退回規則（OpenWrt 的 `guard.sh` 就是這樣）：程序不在，或連續 3 次（每次逾時 0.8 秒）沒有回答 → 把 servers-file 換成業者 DNS、SIGHUP dnsmasq；第一次恢復回答 → 換回 `server=127.0.0.1#5335`。程序是否存在每秒檢查，實際查詢每 10 秒一次。

各種服務管理的參考寫法：

**busybox（沒有 procd / systemd 的韌體）**

```sh
#!/bin/sh
ulimit -n 65535
while :; do
	/opt/kuroshio/kuroshio run -c /opt/kuroshio/config.json 2>&1 | logger -t kuroshio
	sleep 1
done
```

停止時對 `kuroshio` 送 SIGTERM，等它結束（最多約 15 秒，會先把資料寫出），關機流程要先停黑潮再做韌體的存檔。

**systemd**

```ini
[Unit]
Description=Kuroshio DNS
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/kuroshio/kuroshio run -c /opt/kuroshio/config.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=1
LimitNOFILE=65535
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

**procd（OpenWrt）**：用官方套件，見 `openwrt/kuroshio/files/kuroshio.init`。

**Docker**：見 [Docker 說明](docs/docker.md)，映像內建健康檢查。

## 7. 開機、斷線、時間還沒對時

- **不需要網路就能啟動**：用內建資料與上次的狀態，約 1 秒內開始回答（x86 實測；慢的 CPU 會久一點）。
- **WAN 斷線**：上游查不到時，快取裡有的會回過期答案頂著；過濾清單下載失敗保留舊的，30 分鐘後重試。
- **時間還沒對時**（沒有 RTC 的路由器開機是 1970 年）：黑潮偵測到系統時間不合理時，暫時只用明文上游（加密上游的憑證檢查會失敗），也暫停需要 TLS 的背景工作，不會因此把節點或上游記成失敗；對時後自動恢復。這段期間 DNS 照常可用，NTP 也查得到。
- **WAN 換 IP**：整合腳本在 WAN 上線時執行 `kuroshio notify wan-changed`，立即檢查 DDNS。
- **要做很佔記憶體的事之前**（韌體更新把映像檔寫進 tmpfs 等）：先執行 `kuroshio notify trim`，黑潮立刻讓出快取等記憶體、幾分鐘內不再長大。沒有 PSI 的舊核心特別需要（見 [整合介面](docs/integration.md#小記憶體的機器128-mb-以下)）。
- **耗時的管理 API**：「立即更新過濾清單」（`POST /api/filter/update`）是背景執行，立刻回 `runId`，結果看 `/api/status` 的 `filter.update`；判斷服務支不支援用 `api`（≥ 2）。

## 8. 檢查清單

1. `kuroshio --version`、`kuroshio paths -c <設定>`：讀到的設定、狀態、`data/` 位置正確。
2. `kuroshio run -c <設定>`：啟動日誌沒有「讀不到 tw-ip.json」「data/ 版本」之類的警告。
3. `kuroshio query www.example.com -s 127.0.0.1:5335`：回答正常。
4. `kuroshio health -c <設定>`：結束碼 0；停掉黑潮後是 1。
5. 故障退回：停掉黑潮，區網裝置仍然能查詢；恢復後重新接回。
6. `kuroshio status --json -c <設定>`：`running`、`storage.class`、`clock.synced`、`data.ok` 符合預期。
7. 儲存：等一個快照週期（或送 SIGUSR1），狀態目錄有檔案；重開機後學到的資料還在（或匯入成功）。
8. 升級：執行檔與 `data/` 一起換，設定與狀態不用動。

## 9. 已知平台

| 平台 | 做法 | 維護者 |
|---|---|---|
| OpenWrt 24.10 / 25.12 | 官方套件（procd、UCI、LuCI、nftables） | 本專案 |
| Windows | 原生版（服務、IIS / HTTP.sys 共存） | 本專案 |
| Docker / NAS | 官方映像 | 本專案 |
| Padavan（padavan-tw） | 官方執行檔＋同版 `data/`、UCI 文字模式、dnsmasq 上游模式、JFFS2 資料區或每日匯出 | padavan-tw |

歡迎其他平台的維護者把做法補進這張表。

### Padavan（padavan-tw）：DNS 業者與憑證（3.6.0 起）

3.6.0 起 DDNS 與憑證的 DNS 驗證除了 Cloudflare（自己的網域），還能用 deSEC（免費 `<名稱>.dedyn.io`）與 DuckDNS（免費 `<名稱>.duckdns.org`）；3.6.1 起再加 Dynu（免費 `<名稱>.freeddns.org` 等）。規格見 [12-v3.6.0.md](docs/spec/12-v3.6.0.md) 第 5、6、7B 節，使用說明見[網域、憑證與 DDNS](docs/guide/domain-acme-ddns.md)。

- **韌體要多打包** acme.sh 的 `dnsapi/dns_desec.sh`、`dnsapi/dns_duckdns.sh`、`dnsapi/dns_dynu.sh`（3.6.1；各幾 KB；`dns_cf.sh` 照舊）。
- **busybox 沒有 `readlink`** 時，acme.sh 找不到自己的 `dnsapi/` 腳本，四家的憑證都會申請失敗（「Cannot find DNS API hook」）：呼叫 acme.sh 時設環境變數 `_SCRIPT_HOME=<acme.sh 所在的目錄>`（padavan-tw 2026-12 實測）。
- **IPv6**：DDNS 打開「發布 IPv6」時，防火牆的 IPv6 也要放行 DoT／DoQ／DoH（含 443 轉 8443 的轉埠），加密 DNS 也要聽 `::`。用 UCI 文字檔的話，`main.listen_ipv6` 開著、`doh`／`dot`／`doq` 沒寫 `host`／`binds` 時黑潮自己會聽 `0.0.0.0` 與 `::`（3.6.5）。確定沒有公網 IPv6 時黑潮會自己刪掉發布的 AAAA（3.6.5），韌體不必另外處理。
- **DDNS**：UCI 文字檔照 OpenWrt 的鍵寫，黑潮就會自己做 DDNS（多出口的多個 IP、HTTPS 記錄；DuckDNS 只能放一個 IP、沒有 HTTPS 記錄）。每家的 token 分開存，換業者時不會蓋掉另一家的：

  ```
  config ddns 'ddns'
  	option enabled '1'
  	option provider 'desec'          # cloudflare / desec / duckdns / dynu；不寫 = cloudflare
  	list record '<名稱>.dedyn.io'
  config cf_account 'cf_account'
  	option api_token ''              # Cloudflare
  config dns_account 'dns_account'
  	option desec_token '…'
  	option duckdns_token ''
  	option dynu_client_id ''         # Dynu（3.6.1）：控制台「API Credentials」的 OAuth2 Client ID
  	option dynu_secret ''            #   與 Secret
  config tls 'tls'
  	option domain '<名稱>.dedyn.io'
  	option acme_provider ''          # 憑證驗證用的業者；空白 = 跟 DDNS 同一家
  ```

  韌體自己的 DDNS 頁面（inadyn 等）跟黑潮的 DDNS **不要同時更新同一個名稱**：兩邊會互相蓋掉，對業者也是重複寫入。網頁介面讓使用者二選一，或選了黑潮就把韌體的 DDNS 關掉。
- **憑證**：照下表呼叫 acme.sh（業者 = `tls.acme_provider`，空白就照 `ddns.provider`）。token 放在 acme.sh 這個程序的環境變數，不要寫進指令列（`ps` 看得到）：

  | 業者 | acme.sh 參數 | 環境變數 | token 的 UCI 鍵 |
  |---|---|---|---|
  | Cloudflare | `--dns dns_cf` | `CF_Token` | `cf_account.api_token` |
  | deSEC | `--dns dns_desec --dnssleep 60` | `DEDYN_TOKEN`（`dedyn.io` 底下的名稱另外帶 `DEDYN_NAME=<名稱>.dedyn.io`） | `dns_account.desec_token` |
  | DuckDNS | `--dns dns_duckdns --dnssleep 60` | `DuckDNS_Token` | `dns_account.duckdns_token` |
  | Dynu（3.6.1） | `--dns dns_dynu --dnssleep 60` | `Dynu_ClientId`、`Dynu_Secret` | `dns_account.dynu_client_id`、`dns_account.dynu_secret` |

  沒有 token 時的錯誤訊息照業者寫（「沒有設定 deSEC Token」；Dynu 兩個都要，「沒有設定 Dynu Client ID」「沒有設定 Dynu Secret」）。DuckDNS 只能申請 `duckdns.org` 底下的名稱，而且同一張憑證不能同時申請 `<名稱>.duckdns.org` 與 `*.<名稱>.duckdns.org`（一個名稱一次只能放一筆驗證記錄）。
- **續期**：不要用 acme.sh 自己的續期判斷（`--cron` 預設是發出後 60 天，碰到 2027 年起 64 天的憑證只剩 4 天）。每天跑一次 `kuroshio cert-info <憑證檔>`（輸出 JSON），`cert.daysLeft` 少於 `cert.lifetimeDays` 的 1/3（無條件捨去，至少 1 天；讀不到效期用 30 天）才 `--renew --force`，沒到就不呼叫 acme.sh；讀不到憑證（`cert` 是 `null`）時照第一次申請。寫法可以直接參考 OpenWrt 的 [`openwrt/kuroshio/files/acme.sh`](openwrt/kuroshio/files/acme.sh)（`renew_threshold`、`renew_reason`、`cron_renew`；測試在 `openwrt/tools/test-acme-sh.js`）。

## 10. 建置

工具鏈、各 CPU 的編譯方式（MIPS 需要 nightly 與 `-Zbuild-std`）、用 QEMU 測試：見 [建置說明](docs/building.md)。

**配置器（3.6.1 起）**：Linux 的執行檔預設用 mimalloc（Release 上的 `kuroshio-<target>` 就是）。韌體自己編時照常 `cargo zigbuild --release -p kuroshio --target …` 就好：mimalloc 是 C 程式，由 `libmimalloc-sys` 跟著一起編，cargo-zigbuild 用 zig 當 C 編譯器，不必另外裝；改用 GCC 交叉編譯的話要有那顆 CPU 的 C 編譯器（`CC_<target>`）。

- 要退回系統內建的配置器（musl）：加 `--features sysalloc`（只為了對照或緊急用；記憶體與 CPU 的實測見[規格 09 第 15 節](docs/spec/09-memory.md#15-配置器mimalloc360-f3361-起是-windows-以外的預設)）。CI 每次都編一份 mipsel 的 `sysalloc` 版放在 Actions 的 Artifacts，不進 Release。
- 舊的 `--features mimalloc`（3.4.1～3.6.0 的實驗開關）還接受，但不再改變什麼。
- 啟動日誌有一行「配置器：mimalloc，…」；`/api/status` 的 `memory.allocator` 與 `memory.sizes.allocatorRetainedBytes` 只在 mimalloc 時出現。
- 韌體用 cgroup 限制黑潮的記憶體時，cgroup 的上限當成實體記憶體（規格 09 第 13 節）：≤ 256 MB 時空頁 10 ms 就還給系統。
- **核心要開 `CONFIG_ADVISE_SYSCALLS`**（有 `madvise` 系統呼叫）：mimalloc 只用 `madvise` 把空頁還給系統，沒有它時讓出記憶體後 RSS 不會下降。Padavan 各機型的核心設定預設把它關掉（較新的核心設定從舊版疊上來時會一起關掉）。黑潮啟動時會檢查，沒有時日誌與 `/api/status` 的 `warnings` 寫「記憶體還不回系統」，`memory.allocator.canReturnMemory` 是 false（3.6.6）。

## 授權

GPL-3.0-or-later。把黑潮放進韌體或映像散布時，請附上授權全文，並提供對應版本的完整原始碼。3.3.0 起每個 Release 附 `kuroshio-dns-<版本>-source.tar.xz`：這個版本的原始碼加上全部依賴套件（`cargo vendor`），可以完全離線編譯，雜湊值列在 `SHA256SUMS`（GitHub 自動產生的原始碼壓縮檔不保證每次的位元組相同，不適合核對雜湊）。修改過的話要公開修改後的原始碼。
