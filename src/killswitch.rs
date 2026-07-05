//! nftables kill switch.
//!
//! Invariant: the `inet killswitch` drop policy exists from the first apply and is
//! never removed. State only changes through atomic `nft -f` transactions
//! (add+delete+redefine a table in one file = atomic swap, no drop-less window,
//! never `flush ruleset`). The monitor never touches it.
//!
//! Rulesets live in the adjacent *.nft.tmpl files (compiled in via include_str!) so
//! they read as plain nftables; this module only substitutes __PLACEHOLDERS__.

use std::net::IpAddr;
use std::process::Stdio;

use anyhow::{bail, Result};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::config::Config;

const TMPL_BASELINE: &str = include_str!("killswitch.baseline.nft.tmpl");
const TMPL_BOOTSTRAP: &str = include_str!("killswitch.bootstrap.nft.tmpl");
const TMPL_FULL: &str = include_str!("killswitch.nft.tmpl");

/// Apply an nft script atomically via `nft -f -`.
async fn run_nft(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "nft failed ({}): {}\n--- script ---\n{}",
            out.status,
            stderr.trim(),
            script
        );
    }
    Ok(())
}

fn fmt_set<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// One nft set-rule line, e.g. `set_rule("tcp dport", "8000, 8081")` ->
/// `"        tcp dport { 8000, 8081 } accept\n"`. Concatenated rather than
/// `format!`'d to keep the literal `{ }` out of a format string.
fn set_rule(matcher: &str, set: &str) -> String {
    let mut s = String::from("        ");
    s.push_str(matcher);
    s.push_str(" { ");
    s.push_str(set);
    s.push_str(" } accept\n");
    s
}

/// Step 1 (CADRAGE §4): drop-by-default before any config is known.
pub async fn apply_baseline() -> Result<()> {
    run_nft(TMPL_BASELINE).await
}

/// Mode A: open the bounded 53+443 hole to resolve the server. `api_ips` may be
/// empty on the first call (before DNS), leaving only DNS open.
pub async fn open_bootstrap(resolver: Option<IpAddr>, api_ips: &[IpAddr]) -> Result<()> {
    let mut dns_in = String::new();
    let mut dns_out = String::new();
    match resolver {
        Some(ip) => {
            dns_out.push_str(&format!("        ip daddr {ip} udp dport 53 accept\n"));
            dns_out.push_str(&format!("        ip daddr {ip} tcp dport 53 accept\n"));
            dns_in.push_str(&format!("        ip saddr {ip} udp sport 53 accept\n"));
            dns_in.push_str(&format!("        ip saddr {ip} tcp sport 53 accept\n"));
        }
        None => {
            dns_out.push_str("        udp dport 53 accept\n        tcp dport 53 accept\n");
            dns_in.push_str("        udp sport 53 accept\n        tcp sport 53 accept\n");
        }
    }

    let mut https_in = String::new();
    let mut https_out = String::new();
    for ip in api_ips {
        https_out.push_str(&format!("        ip daddr {ip} tcp dport 443 accept\n"));
        https_in.push_str(&format!("        ip saddr {ip} tcp sport 443 accept\n"));
    }

    let script = TMPL_BOOTSTRAP
        .replace("__DNS_RULES_IN__", &dns_in)
        .replace("__DNS_RULES_OUT__", &dns_out)
        .replace("__HTTPS_RULES_IN__", &https_in)
        .replace("__HTTPS_RULES_OUT__", &https_out);
    run_nft(&script).await
}

/// Full ruleset once the endpoint is known; also closes the mode A hole (deletes
/// `ks_bootstrap`). Works for mode B too: the ks_bootstrap delete is a no-op there.
pub async fn apply_full(cfg: &Config, endpoint_ip: IpAddr) -> Result<()> {
    // Input ports open BOTH tcp and udp (Gluetun parity): torrent DHT/uTP peers are UDP.
    let input_ports = if cfg.input_ports.is_empty() {
        String::new()
    } else {
        let set = fmt_set(&cfg.input_ports);
        format!("{}{}", set_rule("tcp dport", &set), set_rule("udp dport", &set))
    };
    let vpn_input_ports = if cfg.vpn_input_ports.is_empty() {
        String::new()
    } else {
        let set = fmt_set(&cfg.vpn_input_ports);
        format!(
            "{}{}",
            set_rule(r#"iifname "wg0" tcp dport"#, &set),
            set_rule(r#"iifname "wg0" udp dport"#, &set),
        )
    };
    // One rule per subnet instead of an anonymous interval set: CIDR (prefix) sets
    // need kernel interval-set support that some older kernels (e.g. NAS) lack, which
    // aborts the whole ruleset load. Plain prefix matches are supported everywhere.
    let (subnet_in, subnet_out) = {
        let mut sin = String::new();
        let mut sout = String::new();
        for net in &cfg.outbound_subnets {
            sin.push_str(&format!("        ip saddr {net} accept\n"));
            sout.push_str(&format!("        ip daddr {net} accept\n"));
        }
        (sin, sout)
    };

    let script = TMPL_FULL
        .replace("__ENDPOINT_IP__", &endpoint_ip.to_string())
        .replace("__EP_PORT__", &cfg.endpoint_port.to_string())
        .replace("__VPN_INPUT_PORTS_RULE__", &vpn_input_ports)
        .replace("__INPUT_PORTS_RULE__", &input_ports)
        .replace("__SUBNET_IN_RULE__", &subnet_in)
        .replace("__SUBNET_OUT_RULE__", &subnet_out);
    run_nft(&script).await
}
