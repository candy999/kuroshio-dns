# 熱門網域名單：來源與自己測

[← 使用者指南](README.md)

黑潮調查「哪些 CDN 會依你在哪裡給不同節點」時，用的是別人公開的熱門網域名單。這一頁寫名單從哪裡來、怎麼下載、怎麼在你自己的線路上測。

- **不需要做**：黑潮平常只處理你家真的查過的網站，不會用這些名單，安裝檔與專案裡也沒有附。
- **適合誰**：想知道熱門網站在自己的線路上能快多少、想幫忙找出沒認出來的 CDN。

## 名單從哪裡來

| 名單 | 內容 | 多久更新 | 下載 |
|---|---|---|---|
| Chrome 使用者體驗報告（CrUX）台灣 | 台灣的 Chrome 使用者真的會開的網站，**最接近你家的情況** | 每月 | [zakird/crux-top-lists](https://github.com/zakird/crux-top-lists)，檔案在 `data/country/tw/年月.csv.gz` |
| Cisco Umbrella 前 100 萬 | Umbrella 的 DNS 使用者最常查的網域，含 App、系統更新這類不是網站的名稱 | 每天 | [說明頁](https://umbrella-static.s3-us-west-1.amazonaws.com/index.html)、[top-1m.csv.zip](https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip) |
| Tranco 前 100 萬 | 研究單位把幾份排名平均起來，比較不容易被灌水 | 每天 | [tranco-list.eu](https://tranco-list.eu/)、[top-1m.csv.zip](https://tranco-list.eu/top-1m.csv.zip) |
| 新註冊網域 | 最近幾天才註冊的網域，用來測「從來沒看過的網站」 | 每天 | [HaGeZi 的 DNS 清單](https://github.com/hagezi/dns-blocklists)（說明裡的 NRD） |

- CrUX 的資料來自 [Google 的公開資料集](https://developer.chrome.com/docs/crux)；上面的專案每個月把它存成 CSV。排名只分級距（前 1,000、5,000、1 萬、5 萬、10 萬、50 萬），同一級裡的先後沒有意義。
- 名單照實際流量收錄，裡面有成人、博弈、詐騙網站。只查 DNS 不會開啟網頁，但**不要用瀏覽器逐一點開**，新註冊網域尤其不要。
- 黑潮的調查合併了 CrUX 台灣（2026 年 10 月）、Umbrella、Tranco 與新註冊網域。結果在[規格 3.18 節](../spec/06-optimizations.md)。

## 自己測

在 Linux、macOS 或 Windows 的 WSL 執行。`192.168.1.2` 換成你家黑潮的位址。

**1. 下載，取前 1,000 個網站**（年月換成最新的，當月的可能還沒出）：

```sh
curl -L -o tw.csv.gz https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/country/tw/202611.csv.gz
gzip -dc tw.csv.gz | sed -n 's#^https\{0,1\}://\([^,/:]*\).*#\1#p' | awk '!s[$0]++' | head -n 1000 > domains.txt
```

**2. 慢慢查一輪**，每秒 2 個，1,000 個大約 10 分鐘：

```sh
while read -r d; do
  dig +short +time=3 +tries=1 @192.168.1.2 "$d" A </dev/null >/dev/null
  sleep 0.5
done < domains.txt
```

**3. 等 10 分鐘以上再查第二輪**。第一輪黑潮先回原本的答案，在背景找節點、驗證；第二輪才看得到換過的結果。小機器驗證得比較慢，可以多等一下。

**4. 看結果**：

- 儀表板的「CDN 連線去向」：各家 CDN 原本就在台灣、拉回台灣、仍在國外各多少。
- 設定頁的 CDN 網域列表：每個網站是哪一家、換了沒、快多少毫秒，可以匯出 CSV。
- 單一網站為什麼沒換：用「為什麼沒換到台灣」查。

## 請遵守

- **只查你自己的黑潮**。不要拿整份名單去查 8.8.8.8 這類公共 DNS，也不要查朋友或別人對外開放的 DNS。
- **不要加快**。每查一個新網站，黑潮要問上游、還要連幾個 CDN 節點驗證；一次查太多會撞到上游的限速，量出來也不準。
- **先從 1,000 個開始**。小路由器（256 MB 以下）不建議超過 5,000 個，網域資料會擠掉你家真正常用的網站。
- 測完不用清：之後沒有人再查的網域，空間不夠時會先被淘汰。

發現常用網站的 CDN 沒有認出來，歡迎到 [GitHub Issues](https://github.com/candy999/kuroshio-dns/issues) 告訴我們 CNAME 的最後一段是什麼。
