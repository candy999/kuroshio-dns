//! 黑潮 DNS（Kuroshio DNS）核心。規格見 `docs/spec/`。

pub mod about;
pub mod acl;
pub mod acme;
pub mod admin;
pub mod allocator;
pub mod app;
pub mod backup;
pub mod benchjob;
pub mod cache;
#[cfg(test)]
mod cdntest;
pub mod certinfo;
pub mod chain;
pub mod clients;
pub mod clock;
pub mod community_bridge;
pub mod compare;
pub mod confhook;
pub mod console;
pub mod ddns;
pub mod debugurl;
pub mod dnr;
pub mod dnsprov;
pub mod encrypted;
pub mod filtering;
pub mod httpsys;
pub mod iiscert;
pub mod integration;
pub mod ipfilter;
pub mod lagwatch;
pub mod listenbank;
pub mod listensock;
pub mod logring;
pub mod manifest;
pub mod memgov;
pub mod memplan;
pub mod neigh;
pub mod netif;
pub mod observe;
pub mod pathcheck;
pub mod persist;
pub mod presence;
pub mod probesample;
pub mod querylog;
pub mod resolver;
pub mod rewrites;
pub mod server;
pub mod site;
pub mod space;
pub mod stats;
pub mod sysinfo;
pub mod upstreams;
pub mod webui;
pub mod winsetup;

// 網路層搬到 kuroshio-net；保留原本的路徑（kuroshio::upstream 等）
pub use kuroshio_net::{fetch, iprank, tls, upstream};
