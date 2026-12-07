#![cfg_attr(not(test), no_std)]

pub mod base64;
pub mod config;
pub mod dns;
pub mod http;
pub mod json;
pub mod list;
pub mod netlink;
pub mod nft;
pub mod provider;
pub mod publicip;
pub mod rtnl;
pub mod text;
pub mod wg;
pub mod wgconf;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod linux;
