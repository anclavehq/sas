//! NordVPN server resolution via the recommendations API (dynamic mode).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;

use crate::config::Config;
use crate::util::decode_key;
use super::WireGuardConfig;

/// Mode A only permits outbound 443 to this host's resolved IPs via the killswitch hole.
pub const NORDVPN_API_HOST: &str = "api.nordvpn.com";

#[derive(Deserialize)]
struct Country {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
struct Server {
    station: String,
    #[serde(default)]
    technologies: Vec<Technology>,
}

#[derive(Deserialize)]
struct Technology {
    identifier: String,
    #[serde(default)]
    metadata: Vec<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    value: String,
}

/// `api_addrs`, when non-empty, overrides DNS for the API host: reqwest connects
/// straight to these (boot-resolved) IPs. Rotation relies on this — during failover
/// wg0 is dead and the tunnel resolver can resolve nothing.
pub async fn resolve(
    cfg: &Config,
    country_name: &str,
    exclude_ips: &[IpAddr],
    api_addrs: &[IpAddr],
) -> Result<WireGuardConfig> {
    let mut builder = reqwest::Client::builder()
        .user_agent("SAS/0.1")
        .timeout(std::time::Duration::from_secs(20));
    if !api_addrs.is_empty() {
        let sockets: Vec<SocketAddr> = api_addrs.iter().map(|ip| SocketAddr::new(*ip, 443)).collect();
        builder = builder.resolve_to_addrs(NORDVPN_API_HOST, &sockets);
    }
    let client = builder.build()?;

    let countries: Vec<Country> = client
        .get(format!("https://{NORDVPN_API_HOST}/v1/servers/countries"))
        .send()
        .await
        .context("GET /v1/servers/countries")?
        .error_for_status()?
        .json()
        .await
        .context("parse countries")?;

    let country_id = countries
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(country_name))
        .map(|c| c.id)
        .ok_or_else(|| anyhow!("unknown country on NordVPN side: {country_name}"))?;

    let url = format!(
        "https://{NORDVPN_API_HOST}/v1/servers/recommendations\
?filters[country_id]={country_id}\
&filters[servers_technologies][identifier]=wireguard_udp\
&limit=10"
    );
    let servers: Vec<Server> = client
        .get(url)
        .send()
        .await
        .context("GET /v1/servers/recommendations")?
        .error_for_status()?
        .json()
        .await
        .context("parse recommendations")?;

    // Collect candidate indices (servers not in the exclude set).
    // Fall back to all servers if the entire pool shares the same IP (tiny region).
    let candidates: Vec<usize> = servers
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let ip: IpAddr = s.station.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            (!exclude_ips.contains(&ip)).then_some(i)
        })
        .collect();
    let fallback = [0usize];
    let pool = if candidates.is_empty() { fallback.as_slice() } else { candidates.as_slice() };

    // Pick randomly among candidates to avoid ping-pong between the same two servers
    // across successive rotations. subsec_nanos at rotation time is effectively random.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as usize;
    let server = servers
        .into_iter()
        .nth(pool[nanos % pool.len()])
        .ok_or_else(|| anyhow!("no WireGuard server recommended for {country_name}"))?;

    // NordVPN API: station = server IP; public key is under technologies[wireguard_udp].metadata.
    let endpoint_ip: IpAddr = server
        .station
        .parse()
        .with_context(|| format!("NordVPN station is not an IP: {}", server.station))?;

    let public_key_b64 = server
        .technologies
        .iter()
        .find(|t| t.identifier == "wireguard_udp")
        .and_then(|t| t.metadata.iter().find(|m| m.name == "public_key"))
        .map(|m| m.value.clone())
        .ok_or_else(|| anyhow!("WireGuard public key missing from NordVPN response"))?;

    let peer_public_key = decode_key(&public_key_b64, "NordVPN server public key")?;

    tracing::info!(server = %endpoint_ip, "NordVPN server resolved");

    Ok(WireGuardConfig {
        endpoint: SocketAddr::new(endpoint_ip, cfg.endpoint_port),
        endpoint_ip,
        peer_public_key,
        private_key: cfg.private_key,
        preshared_key: cfg.preshared_key,
        address: cfg.address,
        mtu: cfg.mtu,
        keepalive: 25,
    })
}
