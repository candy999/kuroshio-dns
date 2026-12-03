# 沒有網域怎麼辦

[← 使用者指南](README.md)

要對外提供加密 DNS（DoT / DoH / DoQ）、公開頁，需要一個網域與憑證。不想花錢，有三條路：

| 做法 | 花費 | 功能 | 穩定度 | 設定 |
|---|---|---|---|---|
| **免費子網域**（DuckDNS、Dynu） | 免費 | DuckDNS 只能放一個 IP、沒有 HTTPS 記錄；Dynu 能放多個 IP（免費帳號不能加 HTTPS 記錄） | 看業者 | 最簡單：註冊、複製 token，貼到黑潮 |
| **免費網域＋Cloudflare** | 免費 | 全部支援（多 IP、IPv6、HTTPS 記錄、憑證） | 看免費網域的提供者 | 多幾步：網域交給 Cloudflare 管 |
| **便宜網域＋Cloudflare** | 一年幾十到幾百元 | 全部支援 | 網域是你自己的 | 同上 |

- 免費子網域的設定見[網域、憑證與 DDNS](domain-acme-ddns.md)。deSEC 自 2026 年 9 月起暫停新的 `dedyn.io` 註冊，已經有帳號的照常能用。
- 黑潮支援 Cloudflare 的全部功能，後兩條路都不用等新版本。

## 免費網域＋Cloudflare

[DigitalPlat FreeDomain](https://github.com/DigitalPlatDev/FreeDomain) 提供免費網域：`<名稱>.dpdns.org`、`<名稱>.qzz.io`、`<名稱>.us.kg` 等。它不幫你管 DNS，只把網域交給你指定的 DNS 業者；交給 Cloudflare 之後，就跟自己買的網域一樣用。

**選哪一個**：建議 `dpdns.org` 或 `qzz.io`。`.kg` 結尾的要看 `.kg` 上層管理單位的政策，比較不穩。這幾個都在公共後綴清單（Public Suffix List）上，Cloudflare 的免費方案會把它當成一般網域收，Let's Encrypt 的發證額度也不跟別人共用。

### 步驟

1. **申請免費網域**：到 DigitalPlat 的面板（`dash.domain.digitalplat.org`）註冊帳號，申請一個名稱，例如 `<名稱>.dpdns.org`。一個帳號一個網域。
2. **加到 Cloudflare**：到 Cloudflare 註冊帳號，「新增網域」輸入 `<名稱>.dpdns.org`，選免費（Free）方案。Cloudflare 會給兩個名稱伺服器，例如 `xxx.ns.cloudflare.com`。
3. **把網域交給 Cloudflare**：回 DigitalPlat 的面板，名稱伺服器填 Cloudflare 給的那兩個。幾分鐘到幾小時後，Cloudflare 會顯示網域「有效（Active）」。
   - 可以這樣確認：`nslookup -type=NS <名稱>.dpdns.org 1.1.1.1`，回的是 Cloudflare 的名稱伺服器就好了。
4. **建立 API Token**：Cloudflare「我的設定檔 → API Token → 建立 Token」，用「編輯區域 DNS」範本：
   - 權限：區域 → DNS → 編輯；區域 → 區域 → 讀取；
   - 區域資源：只選這個網域。
5. **設定黑潮**：
   - 設定頁「設定 → DDNS」：DNS 業者選 Cloudflare，貼上 token；記錄名稱填 `<名稱>.dpdns.org`，也可以用底下的名稱，例如 `home.<名稱>.dpdns.org`；打開 DDNS。
   - 要憑證的話，打開 Let's Encrypt，驗證用的業者跟 DDNS 同一家。
   - LuCI：「黑潮 DNS → 基本設定」的 DDNS 與「網域與憑證」，填法一樣。

### 要注意的

- **不要開 Cloudflare 的代理**（記錄保持灰色雲朵、「只限 DNS」）：DoT、DoQ 不能經過 Cloudflare 的代理。黑潮的 `ddns.proxied` 預設就是關的。
- **免費網域的風險**：
  - DigitalPlat 由個人經營，能維持多久不確定；
  - 免費網域常被濫用，整個結尾可能被防毒軟體、過濾清單列進去，或被上層收回；
  - 續約的規定照 DigitalPlat 的公告。
- **想長期穩定**：買一個便宜的網域，照第 2～5 步交給 Cloudflare。網域是你自己的，不受免費服務停擺影響。很多網域第一年只要幾十元台幣，續約價格不一樣，買之前看清楚。

## 延伸閱讀

- [網域、憑證與 DDNS](domain-acme-ddns.md)：各家 DNS 業者的比較、設定鍵、憑證續期。
- [加密 DNS 與現代協議](protocols.md)：拿到網域與憑證之後，怎麼開 DoT / DoH / DoQ。
