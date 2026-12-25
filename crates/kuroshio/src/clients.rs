//! 這筆查詢是哪一台裝置問的（3.7.0）：裝置清單（`clients`）與辨識。
//!
//! 查詢路徑上每筆呼叫一次 [`Clients::identify`]：沒設定時只搬一個 IP，不配置記憶體、不拿鎖。

use std::net::IpAddr;
use std::sync::Arc;

/// 裝置清單裡的一台
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub tags: Vec<String>,
}

/// 問這一筆的裝置
#[derive(Debug, Clone)]
pub struct Who {
    /// 裝置的 IP；認不出來時是連進來的位址
    pub ip: IpAddr,
    pub mac: Option<[u8; 6]>,
    /// 在裝置清單裡才有
    pub known: Option<Arc<Known>>,
}

impl Who {
    pub fn ip_only(ip: IpAddr) -> Who {
        Who {
            ip,
            mac: None,
            known: None,
        }
    }

    /// 給過濾引擎比對 `$client`、`$ctag` 用
    pub fn as_filter(&self) -> kuroshio_filter::ClientRef<'_> {
        kuroshio_filter::ClientRef {
            ip: self.ip,
            mac: self.mac,
            name: self.known.as_ref().map(|k| k.name.as_str()),
            tags: self.known.as_ref().map(|k| k.tags.as_slice()).unwrap_or(&[]),
        }
    }
}

/// 裝置清單與辨識
#[derive(Debug, Default)]
pub struct Clients {}

impl Clients {
    pub fn identify(&self, ctx: &crate::resolver::Ctx, _query: &kuroshio_proto::Message) -> Who {
        Who::ip_only(ctx.client)
    }
}
