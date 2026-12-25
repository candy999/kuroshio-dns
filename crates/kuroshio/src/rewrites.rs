//! 自訂網域對應（3.7.0，`rewrites`）：`nas.example.com → 192.168.1.2`、`*.lab.example.com`。

use kuroshio_proto::rewrite::Rewrite;
use std::sync::Arc;

/// 對應表
#[derive(Debug, Default)]
pub struct Table {}

impl Table {
    /// `name`：小寫、不含結尾的點
    pub fn lookup(&self, _name: &str) -> Option<Arc<Rewrite>> {
        None
    }
}
