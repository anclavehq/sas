//! nftables kill switch: `batch` encodes netlink messages, `ruleset` decides which
//! rules SAS installs at each stage (baseline, bootstrap, full).

mod batch;
mod ruleset;

pub use batch::{
    Batch, BuildError, Chain, Destination, Encoded, Hook, Ipv4Prefix, Match, Transport, Verdict,
};
pub use ruleset::{
    baseline, bootstrap, bootstrap_api_only, full, FullRuleset, FULL_LIMIT, KILLSWITCH_TABLE,
    OWN_TRAFFIC_MARK,
};

#[cfg(test)]
mod tests;

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod kernel_tests;
