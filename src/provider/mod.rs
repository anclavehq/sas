//! Server resolution: produces a `WireGuardConfig` from config.
//! To add a provider: create a submodule here and a matching `ServerMode` variant in config.rs.

pub mod nordvpn;

pub use nordvpn::NORDVPN_API_HOST;

use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};

use crate::config::{Config, PinnedServer, ServerMode};

#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub endpoint: SocketAddr,
    pub endpoint_ip: IpAddr,
    pub peer_public_key: [u8; 32],
    pub private_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub address: (IpAddr, u8),
    pub mtu: u32,
    pub keepalive: u16,
}

/// Pick a server from a PinnedList, excluding all IPs in `exclude_ips`.
/// Falls back to first server if all candidates are excluded (single-server pool).
/// Uses subsec_nanos for distribution — rotations are hours apart, effectively random.
pub(crate) fn pick_pinned(
    servers: &[PinnedServer],
    exclude_ips: &[IpAddr],
    cfg: &Config,
) -> Result<WireGuardConfig> {
    let candidates: Vec<usize> = servers
        .iter()
        .enumerate()
        .filter_map(|(i, s)| (!exclude_ips.contains(&s.endpoint_ip)).then_some(i))
        .collect();
    let fallback = [0usize];
    let pool = if candidates.is_empty() { fallback.as_slice() } else { candidates.as_slice() };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as usize;
    let server = &servers[pool[nanos % pool.len()]];

    if let Some(name) = &server.name {
        tracing::info!(server = %server.endpoint_ip, %name, "pinned server selected");
    } else {
        tracing::info!(server = %server.endpoint_ip, "pinned server selected");
    }

    Ok(WireGuardConfig {
        endpoint: SocketAddr::new(server.endpoint_ip, server.endpoint_port.unwrap_or(cfg.endpoint_port)),
        endpoint_ip: server.endpoint_ip,
        peer_public_key: server.public_key,
        private_key: cfg.private_key,
        preshared_key: server.preshared_key.or(cfg.preshared_key),
        address: cfg.address,
        mtu: cfg.mtu,
        keepalive: 25,
    })
}

pub async fn resolve(cfg: &Config) -> Result<WireGuardConfig> {
    let wg = match &cfg.mode {
        ServerMode::Pinned {
            endpoint_ip,
            public_key,
        } => Ok(WireGuardConfig {
            endpoint: SocketAddr::new(*endpoint_ip, cfg.endpoint_port),
            endpoint_ip: *endpoint_ip,
            peer_public_key: *public_key,
            private_key: cfg.private_key,
            preshared_key: cfg.preshared_key,
            address: cfg.address,
            mtu: cfg.mtu,
            keepalive: 25,
        }),
        ServerMode::Dynamic { country } => nordvpn::resolve(cfg, country, &[], &[]).await,
        ServerMode::PinnedList { servers } => pick_pinned(servers, &[], cfg),
    }
    .map_err(|e| {
        // A failed resolution must never silently open the tunnel.
        anyhow!("server resolution failed: {e:#}")
    })?;

    if !matches!(wg.endpoint_ip, IpAddr::V4(_)) {
        bail!("IPv6 endpoint not supported");
    }
    Ok(wg)
}
