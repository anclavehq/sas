//! Everything that changes the network state: kill switch transactions, wg0 setup and
//! server selection. Invariant: the kill switch allows the new endpoint BEFORE wg0 is
//! pointed at it, and the DROP policy is never removed.

use super::resolve::{self, Addresses};
use super::route::{self, Uplink, Via};
use super::sys;
use super::wireguard::{self, Peer};
use super::{killswitch, tls, Failure};
use crate::config::{Config, ServerMode};
use crate::json::Parser;
use crate::nft::{self, FullRuleset};
use crate::nordvpn::{self, CountryFinder, ServerCollector, API_HOST, COUNTRIES_PATH};
use crate::text::Writer;

pub const INTERFACE: &[u8] = b"wg0";
const KEEPALIVE_SECONDS: u16 = 25;
/// Worst case measured by the nft tests: 66,644 bytes for 32 input ports, 32 VPN ports
/// and 32 subnets.
const NFT_BUFFER: usize = nft::FULL_LIMIT;
static NFT_SCRATCH: super::scratch::Scratch<NFT_BUFFER> = super::scratch::Scratch::new();
const API_TIMEOUT_SECONDS: u32 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub private_key: [u8; 32],
    pub endpoint: [u8; 4],
    pub port: u16,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
}

fn apply_full(cfg: &Config, endpoint: [u8; 4]) -> Result<(), Failure> {
    NFT_SCRATCH
        .with(|buf| {
            let batch = nft::full(
                buf,
                &FullRuleset {
                    endpoint,
                    endpoint_port: cfg.endpoint_port,
                    input_ports: cfg.input_ports.as_slice(),
                    vpn_input_ports: cfg.vpn_input_ports.as_slice(),
                    outbound_subnets: cfg.outbound_subnets.as_slice(),
                    outbound_allowlist: cfg.outbound_allowlist.as_slice(),
                },
            )
            .map_err(|_| Failure::new("full ruleset does not fit its buffer"))?;
            killswitch::apply(&batch).map_err(|e| Failure::net("apply full kill switch", e))
        })
        .unwrap_or(Err(Failure::new("nft buffer busy")))
}

fn apply_bootstrap(
    build: impl FnOnce(&mut [u8]) -> Result<nft::Encoded<'_>, nft::BuildError>,
) -> Result<(), Failure> {
    NFT_SCRATCH
        .with(|buf| {
            let batch = build(buf)
                .map_err(|_| Failure::new("bootstrap ruleset does not fit its buffer"))?;
            killswitch::apply(&batch).map_err(|e| Failure::net("open bootstrap hole", e))
        })
        .unwrap_or(Err(Failure::new("nft buffer busy")))
}

pub fn open_bootstrap(cfg: &Config, api_ips: &[[u8; 4]]) -> Result<(), Failure> {
    apply_bootstrap(|buf| nft::bootstrap(buf, cfg.dns_address, api_ips))
}

fn open_api_hole(api_ips: &[[u8; 4]]) -> Result<(), Failure> {
    apply_bootstrap(|buf| nft::bootstrap_api_only(buf, api_ips))
}

/// Allows `endpoint` only. If that transaction fails the baseline goes back in, so a
/// bootstrap hole never outlives a failed close.
pub fn seal(cfg: &Config, endpoint: [u8; 4]) -> Result<(), Failure> {
    apply_full(cfg, endpoint).inspect_err(|_| {
        if let Err(e) = super::apply_baseline() {
            super::log_failure("baseline fallback failed", &e);
        }
    })
}

fn network_address((ip, prefix): ([u8; 4], u8)) -> [u8; 4] {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from_be_bytes(ip) & mask).to_be_bytes()
}

/// Idempotent: shared by boot and reconnect, always re-applies peer, address and
/// routes together (re-setting only the peer leaves wg0 without routes).
pub fn setup(cfg: &Config, target: &Target, uplink: Uplink) -> Result<(), Failure> {
    let index = match route::link_index(INTERFACE).map_err(|e| Failure::net("find wg0", e))? {
        Some(index) => index,
        None => {
            route::create_wireguard_link(INTERFACE).map_err(|e| Failure::net("create wg0", e))?
        }
    };
    wireguard::set_device(
        INTERFACE,
        &target.private_key,
        &Peer {
            public_key: target.public_key,
            preshared_key: target.preshared_key,
            endpoint: target.endpoint,
            port: target.port,
            keepalive_seconds: KEEPALIVE_SECONDS,
        },
    )
    .map_err(|e| Failure::net("configure wg0 peer", e))?;
    route::set_mtu(index, cfg.mtu).map_err(|e| Failure::net("set wg0 mtu", e))?;
    route::replace_address(index, cfg.address.0, cfg.address.1)
        .map_err(|e| Failure::net("set wg0 address", e))?;
    route::replace_route(target.endpoint, 32, Via::Gateway(uplink))
        .map_err(|e| Failure::net("endpoint /32 route", e))?;
    for &subnet in cfg.outbound_subnets.as_slice() {
        route::replace_route(network_address(subnet), subnet.1, Via::Gateway(uplink))
            .map_err(|e| Failure::net("LAN route via original gateway", e))?;
    }
    route::set_up(index).map_err(|e| Failure::net("bring wg0 up", e))?;
    route::replace_route([0; 4], 0, Via::Interface(index))
        .map_err(|e| Failure::net("default route via wg0", e))
}

pub fn random() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = sys::getrandom(&mut bytes);
    u32::from_ne_bytes(bytes)
}

fn https_json(
    host: &str,
    ip: [u8; 4],
    path: &str,
    mut on_event: impl FnMut(&crate::json::Event),
) -> Result<(), Failure> {
    let mut parser = Parser::new();
    let mut syntax_error = false;
    tls::get(host, ip, path, API_TIMEOUT_SECONDS, &mut |chunk| {
        syntax_error = parser.feed(chunk, &mut |e| on_event(&e)).is_err();
        !syntax_error
    })
    .map_err(|_| Failure::new("https request failed"))?;
    if syntax_error || parser.finish().is_err() {
        return Err(Failure::new("invalid JSON from API"));
    }
    Ok(())
}

fn nordvpn_servers(country: &[u8], api_ip: [u8; 4]) -> Result<ServerCollector, Failure> {
    let mut finder = CountryFinder::new(country);
    https_json(API_HOST, api_ip, COUNTRIES_PATH, |e| finder.on_event(e))?;
    let country_id = finder
        .found()
        .ok_or(Failure::new("unknown country on NordVPN side"))?;
    let mut path_buf = [0u8; 256];
    let mut path = Writer::new(&mut path_buf);
    nordvpn::recommendations_path(country_id, &mut path);
    let path = path
        .finish()
        .ok_or(Failure::new("recommendations path too long"))?;
    let path = core::str::from_utf8(path).map_err(|_| Failure::new("recommendations path"))?;
    let mut collector = ServerCollector::default();
    https_json(API_HOST, api_ip, path, |e| collector.on_event(e))?;
    if collector.servers().is_empty() {
        return Err(Failure::new("no WireGuard server recommended"));
    }
    Ok(collector)
}

/// Asks the NordVPN API through each boot-resolved IP in turn; the bootstrap hole to
/// those IPs must already be open.
fn resolve_dynamic(
    cfg: &Config,
    country: &[u8],
    exclude: &[[u8; 4]],
    api_ips: &[[u8; 4]],
) -> Result<Target, Failure> {
    let mut last = Failure::new("no NordVPN API address");
    for &api_ip in api_ips {
        match nordvpn_servers(country, api_ip) {
            Ok(collector) => {
                let server = nordvpn::pick(collector.servers(), |s| s.ip, exclude, random())
                    .ok_or(Failure::new("no WireGuard server recommended"))?;
                return Ok(Target {
                    private_key: shared_key(cfg)?,
                    endpoint: server.ip,
                    port: cfg.endpoint_port,
                    public_key: server.public_key,
                    preshared_key: cfg.preshared_key,
                });
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn shared_key(cfg: &Config) -> Result<[u8; 32], Failure> {
    cfg.private_key
        .ok_or(Failure::new("WIREGUARD_PRIVATE_KEY missing"))
}

pub fn resolve_api_ips(cfg: &Config) -> Result<Addresses, Failure> {
    let resolver = cfg
        .dns_address
        .or_else(resolve::system_resolver)
        .ok_or(Failure::new("no DNS resolver available"))?;
    resolve::resolve(resolver, API_HOST.as_bytes())
}

pub fn select(
    cfg: &Config,
    exclude: &[[u8; 4]],
    api_ips: &[[u8; 4]],
) -> Result<Option<Target>, Failure> {
    match &cfg.mode {
        ServerMode::Pinned {
            endpoint_ip,
            public_key,
        } => Ok(exclude.is_empty().then_some(Target {
            private_key: shared_key(cfg)?,
            endpoint: *endpoint_ip,
            port: cfg.endpoint_port,
            public_key: *public_key,
            preshared_key: cfg.preshared_key,
        })),
        ServerMode::PinnedList(servers) => {
            let server = nordvpn::pick(servers.as_slice(), |s| s.endpoint_ip, exclude, random())
                .ok_or(Failure::new("empty server list"))?;
            Ok(Some(Target {
                private_key: match server.private_key {
                    Some(key) => key,
                    None => shared_key(cfg)?,
                },
                endpoint: server.endpoint_ip,
                port: server.endpoint_port.unwrap_or(cfg.endpoint_port),
                public_key: server.public_key,
                preshared_key: server.preshared_key.or(cfg.preshared_key),
            }))
        }
        ServerMode::Dynamic { .. } => {
            let country = cfg.mode.country().unwrap_or_default();
            resolve_dynamic(cfg, country, exclude, api_ips).map(Some)
        }
    }
}

/// Switches to another server. `Ok(None)` when no other server is eligible; on every
/// path the kill switch ends allowing exactly the endpoint wg0 points at.
pub fn rotate(
    cfg: &Config,
    current: &Target,
    uplink: Uplink,
    bad: &[[u8; 4]],
    api_ips: &[[u8; 4]],
) -> Result<Option<Target>, Failure> {
    let mut exclude = [[0u8; 4]; 1 + super::supervisor::MAX_BAD_SERVERS];
    exclude[0] = current.endpoint;
    let count = 1 + bad.len().min(super::supervisor::MAX_BAD_SERVERS);
    exclude[1..count].copy_from_slice(&bad[..count - 1]);
    let exclude = &exclude[..count];

    let candidate = match cfg.mode {
        ServerMode::Pinned { .. } => return Ok(None),
        ServerMode::PinnedList(_) => select(cfg, exclude, api_ips)?,
        ServerMode::Dynamic { .. } => {
            if api_ips.is_empty() {
                return Err(Failure::new(
                    "no cached NordVPN API IPs available for rotation",
                ));
            }
            for &ip in api_ips {
                if let Err(e) = route::replace_route(ip, 32, Via::Gateway(uplink)) {
                    super::log_failure(
                        "API host route add failed (continuing)",
                        &Failure::net("route", e),
                    );
                }
            }
            let resolved = open_api_hole(api_ips).and_then(|()| select(cfg, exclude, api_ips));
            for &ip in api_ips {
                let _ = route::delete_route(ip, 32);
            }
            match resolved {
                Ok(Some(target)) if !exclude.contains(&target.endpoint) => Some(target),
                other => {
                    seal(cfg, current.endpoint)?;
                    return other.map(|_| None);
                }
            }
        }
    };
    let Some(target) = candidate.filter(|t| !exclude.contains(&t.endpoint)) else {
        return Ok(None);
    };
    seal(cfg, target.endpoint).inspect_err(|_| {
        let _ = seal(cfg, current.endpoint);
    })?;
    if let Err(e) = setup(cfg, &target, uplink) {
        seal(cfg, current.endpoint)?;
        if let Err(rollback) = setup(cfg, current, uplink) {
            super::log_failure("rollback to the current server failed", &rollback);
        }
        return Err(e);
    }
    Ok(Some(target))
}
