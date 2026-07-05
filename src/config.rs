//! Strict environment validation (Gluetun-compatible).
//!
//! Any invalid config returns `Err`. The caller (main) has already applied the DROP
//! before calling `Config::from_env`, so an error here leaves the container
//! closed and unhealthy (fail-closed).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::util::decode_key;

#[derive(Debug, Clone)]
pub struct PinnedServer {
    pub endpoint_ip: IpAddr,
    pub public_key: [u8; 32],
    pub endpoint_port: Option<u16>,
    pub preshared_key: Option<[u8; 32]>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ServerMode {
    /// Dynamic mode: resolve a server via the NordVPN API at startup.
    Dynamic { country: String },
    /// Pinned mode: single explicit endpoint IP + public key (no API hole needed).
    Pinned {
        endpoint_ip: IpAddr,
        public_key: [u8; 32],
    },
    /// PinnedList mode: list of servers from WIREGUARD_SERVERS_FILE, rotated randomly.
    PinnedList { servers: Vec<PinnedServer> },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub private_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub mtu: u32,
    pub endpoint_port: u16,
    pub address: (IpAddr, u8),
    pub mode: ServerMode,

    // Firewall
    pub outbound_subnets: Vec<String>,
    pub input_ports: Vec<u16>,
    pub vpn_input_ports: Vec<u16>,

    // DNS / control / misc
    pub dns_address: Option<IpAddr>,
    pub control_bind: SocketAddr,
    pub public_ip_ttl: u64,
    pub healthcheck_interval: u64,
    pub handshake_stale_seconds: u64,
    pub reconnect_fail_threshold: u32,
    pub rotation_interval_seconds: u64,
    pub failover_enabled: bool,
    pub failover_threshold: u32,
    pub failover_bad_ttl: u64,
}

fn env_opt(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

fn env_or(key: &str, default: &str) -> String {
    env_opt(key).unwrap_or_else(|| default.to_string())
}


fn parse_ports(raw: Option<String>) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    if let Some(raw) = raw {
        for part in raw.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            out.push(
                p.parse::<u16>()
                    .with_context(|| format!("invalid port: {p}"))?,
            );
        }
    }
    Ok(out)
}

fn parse_subnets(raw: Option<String>) -> Vec<String> {
    raw.map(|r| {
        r.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn parse_control_addr(raw: &str) -> Result<(SocketAddr, u16)> {
    let raw = raw.trim();
    let addr: SocketAddr = if let Some(stripped) = raw.strip_prefix(':') {
        let port: u16 = stripped.parse().context("invalid control server port")?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else {
        raw.parse()
            .context("invalid HTTP_CONTROL_SERVER_ADDRESS (expected :8000 or ip:port)")?
    };
    let port = addr.port();
    Ok((addr, port))
}

fn parse_cidr(raw: &str) -> Result<(IpAddr, u8)> {
    if let Some((ip, pfx)) = raw.split_once('/') {
        let ip: IpAddr = ip.trim().parse().context("invalid WireGuard address")?;
        let pfx: u8 = pfx.trim().parse().context("invalid address prefix")?;
        Ok((ip, pfx))
    } else {
        let ip: IpAddr = raw.trim().parse().context("invalid WireGuard address")?;
        Ok((ip, 32))
    }
}

// Private structs for WIREGUARD_SERVERS_FILE JSON deserialization.
#[derive(Deserialize)]
struct ServerEntry {
    endpoint_ip: IpAddr,
    public_key: String,
    #[serde(default)]
    endpoint_port: Option<u16>,
    #[serde(default)]
    preshared_key: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct ServersFile {
    servers: Vec<ServerEntry>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let vpn_type = env_or("VPN_TYPE", "wireguard").to_lowercase();
        if vpn_type != "wireguard" {
            bail!("VPN_TYPE={vpn_type} not supported (only 'wireguard')");
        }

        let private_key = decode_key(
            &env_opt("WIREGUARD_PRIVATE_KEY")
                .ok_or_else(|| anyhow!("WIREGUARD_PRIVATE_KEY missing"))?,
            "WIREGUARD_PRIVATE_KEY",
        )?;

        let preshared_key = match env_opt("WIREGUARD_PRESHARED_KEY") {
            Some(k) => Some(decode_key(&k, "WIREGUARD_PRESHARED_KEY")?),
            None => None,
        };

        let mtu: u32 = env_or("WIREGUARD_MTU", "1420")
            .parse()
            .context("invalid WIREGUARD_MTU")?;

        let endpoint_port: u16 = env_or("VPN_ENDPOINT_PORT", "51820")
            .parse()
            .context("invalid VPN_ENDPOINT_PORT")?;

        let address = parse_cidr(&env_or("WIREGUARD_ADDRESSES", "10.5.0.2/32"))?;

        let mode = if let Some(path) = env_opt("WIREGUARD_SERVERS_FILE") {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("WIREGUARD_SERVERS_FILE={path}: cannot read"))?;
            let file: ServersFile = serde_json::from_str(&content)
                .context("WIREGUARD_SERVERS_FILE: invalid JSON")?;
            if file.servers.is_empty() {
                bail!("WIREGUARD_SERVERS_FILE: no servers listed");
            }
            let mut servers = Vec::with_capacity(file.servers.len());
            for (i, e) in file.servers.into_iter().enumerate() {
                let public_key = decode_key(&e.public_key, &format!("servers[{i}].public_key"))?;
                let psk = match e.preshared_key {
                    Some(k) => Some(decode_key(&k, &format!("servers[{i}].preshared_key"))?),
                    None => None,
                };
                servers.push(PinnedServer {
                    endpoint_ip: e.endpoint_ip,
                    public_key,
                    endpoint_port: e.endpoint_port,
                    preshared_key: psk,
                    name: e.name,
                });
            }
            ServerMode::PinnedList { servers }
        } else {
            let endpoint_ip = env_opt("VPN_ENDPOINT_IP");
            let public_key = env_opt("WIREGUARD_PUBLIC_KEY");
            match (endpoint_ip, public_key) {
                (Some(ip), Some(pk)) => {
                    let ip: IpAddr = ip.parse().context("invalid VPN_ENDPOINT_IP")?;
                    ServerMode::Pinned {
                        endpoint_ip: ip,
                        public_key: decode_key(&pk, "WIREGUARD_PUBLIC_KEY")?,
                    }
                }
                _ => {
                    let provider = env_or("VPN_SERVICE_PROVIDER", "nordvpn").to_lowercase();
                    if provider != "nordvpn" {
                        bail!("VPN_SERVICE_PROVIDER={provider} not supported (only 'nordvpn')");
                    }
                    let country = env_opt("SERVER_COUNTRIES").ok_or_else(|| {
                        anyhow!(
                            "Dynamic mode: SERVER_COUNTRIES required (or provide VPN_ENDPOINT_IP + WIREGUARD_PUBLIC_KEY for pinned mode)"
                        )
                    })?;
                    // Only the first listed country is used; multi-country is out of scope.
                    let country = country
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if country.is_empty() {
                        bail!("SERVER_COUNTRIES is empty");
                    }
                    ServerMode::Dynamic { country }
                }
            }
        };

        let (control_bind, control_port) =
            parse_control_addr(&env_or("HTTP_CONTROL_SERVER_ADDRESS", ":8000"))?;

        let dns_address = match env_opt("DNS_ADDRESS") {
            Some(d) => Some(d.parse().context("invalid DNS_ADDRESS")?),
            None => None,
        };

        // The control server port is always whitelisted — self-lockout would be unrecoverable.
        let mut input_ports = parse_ports(env_opt("FIREWALL_INPUT_PORTS"))?;
        if !input_ports.contains(&control_port) {
            input_ports.push(control_port);
        }

        Ok(Config {
            private_key,
            preshared_key,
            mtu,
            endpoint_port,
            address,
            mode,
            outbound_subnets: parse_subnets(env_opt("FIREWALL_OUTBOUND_SUBNETS")),
            input_ports,
            vpn_input_ports: parse_ports(env_opt("FIREWALL_VPN_INPUT_PORTS"))?,
            dns_address,
            control_bind,
            public_ip_ttl: env_or("PUBLIC_IP_TTL", "300").parse().unwrap_or(300),
            healthcheck_interval: env_or("HEALTHCHECK_INTERVAL", "15").parse().unwrap_or(15),
            handshake_stale_seconds: env_or("HANDSHAKE_STALE_SECONDS", "150")
                .parse()
                .unwrap_or(150),
            reconnect_fail_threshold: env_or("RECONNECT_FAIL_THRESHOLD", "3")
                .parse()
                .unwrap_or(3)
                .max(1),
            rotation_interval_seconds: env_or("ROTATION_INTERVAL_SECONDS", "0")
                .parse()
                .unwrap_or(0),
            failover_enabled: env_or("FAILOVER_ENABLED", "true").to_lowercase() != "false",
            failover_threshold: env_or("FAILOVER_THRESHOLD", "4")
                .parse()
                .unwrap_or(4)
                .max(1),
            failover_bad_ttl: env_or("FAILOVER_BAD_TTL", "3600").parse().unwrap_or(3600),
        })
    }
}
