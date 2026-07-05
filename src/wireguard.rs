//! wg0 creation and configuration via netlink (no `wg`/`ip` binaries).
//!
//! Routing: instead of wg-quick's fwmark, we pin the endpoint IP to the original
//! gateway (`<endpoint>/32 via gw`) and switch the default route to wg0 — no routing loop.
//!
//! `setup()` is the ONLY config path (idempotent via `NLM_F_REPLACE`), shared by boot
//! and reconnect: it always re-applies peer + address + routes together. Re-setting only
//! the peer would leave wg0 without routes → handshake stuck in a loop.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use futures::stream::TryStreamExt;
use futures::StreamExt;
use ipnet::Ipv4Net;

use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;
use netlink_packet_route::link::LinkFlag;
use netlink_packet_route::route::{RouteAddress, RouteAttribute};
use netlink_packet_wireguard::{
    constants::{WGDEVICE_F_REPLACE_PEERS, WGPEER_F_REPLACE_ALLOWEDIPS},
    nlas::{WgAllowedIp, WgAllowedIpAttrs, WgDeviceAttrs, WgPeer, WgPeerAttrs},
    Wireguard, WireguardCmd,
};
use rtnetlink::{Handle, IpVersion};

use crate::provider::WireGuardConfig;

const IFNAME: &str = "wg0";
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Original uplink captured once at boot. Re-detecting at reconnect time would
/// return wg0 as the gateway (the default route has already been switched by then).
#[derive(Debug, Clone, Copy)]
pub struct Uplink {
    pub gateway: Ipv4Addr,
    pub oif: u32,
}

fn route_addr_v4(a: &RouteAddress) -> Option<Ipv4Addr> {
    match a {
        RouteAddress::Inet(ip) => Some(*ip),
        _ => None,
    }
}

/// Must be called BEFORE setup() switches the default route to wg0.
pub async fn detect_uplink() -> Result<Uplink> {
    let (conn, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(conn);

    let mut routes = handle.route().get(IpVersion::V4).execute();
    while let Some(route) = routes.try_next().await? {
        if route.header.destination_prefix_length != 0 {
            continue;
        }
        let mut gw = None;
        let mut oif = None;
        let mut has_dst = false;
        for attr in &route.attributes {
            match attr {
                RouteAttribute::Gateway(g) => gw = route_addr_v4(g),
                RouteAttribute::Oif(i) => oif = Some(*i),
                RouteAttribute::Destination(_) => has_dst = true,
                _ => {}
            }
        }
        if has_dst {
            continue;
        }
        if let (Some(gateway), Some(oif)) = (gw, oif) {
            return Ok(Uplink { gateway, oif });
        }
    }
    bail!("no IPv4 default route found (eth0 without gateway?)")
}

async fn link_index(handle: &Handle, name: &str) -> Result<Option<u32>> {
    let mut links = handle
        .link()
        .get()
        .match_name(name.to_string())
        .execute();
    match links.try_next().await {
        Ok(Some(link)) => Ok(Some(link.header.index)),
        Ok(None) => Ok(None),
        Err(_) => Ok(None),
    }
}

async fn wg_request(msg: Wireguard, dump: bool) -> Result<Vec<Wireguard>> {
    let (conn, mut handle, _) = genetlink::new_connection().context("genetlink connection")?;
    let task = tokio::spawn(conn);

    let mut genl = GenlMessage::from_payload(msg);
    genl.finalize();
    let mut nl = NetlinkMessage::from(genl);
    nl.header.flags = if dump {
        NLM_F_REQUEST | NLM_F_DUMP
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };

    let mut responses = handle.request(nl).await.context("wireguard netlink request")?;

    let mut out = Vec::new();
    while let Some(msg) = responses.next().await {
        let msg = msg?;
        match msg.payload {
            NetlinkPayload::InnerMessage(genl) => out.push(genl.payload),
            NetlinkPayload::Error(e) => {
                if let Some(code) = e.code {
                    task.abort();
                    bail!("wireguard netlink error: {code}");
                }
            }
            _ => {}
        }
    }
    task.abort();
    Ok(out)
}

fn build_peer(cfg: &WireGuardConfig) -> WgPeer {
    let mut attrs = vec![
        WgPeerAttrs::PublicKey(cfg.peer_public_key),
        WgPeerAttrs::Endpoint(cfg.endpoint),
        WgPeerAttrs::PersistentKeepalive(cfg.keepalive),
        WgPeerAttrs::Flags(WGPEER_F_REPLACE_ALLOWEDIPS),
        WgPeerAttrs::AllowedIps(vec![
            WgAllowedIp(vec![
                WgAllowedIpAttrs::Family(AF_INET),
                WgAllowedIpAttrs::IpAddr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                WgAllowedIpAttrs::Cidr(0),
            ]),
            WgAllowedIp(vec![
                WgAllowedIpAttrs::Family(AF_INET6),
                WgAllowedIpAttrs::IpAddr(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
                WgAllowedIpAttrs::Cidr(0),
            ]),
        ]),
    ];
    if let Some(psk) = cfg.preshared_key {
        attrs.push(WgPeerAttrs::PresharedKey(psk));
    }
    WgPeer(attrs)
}

/// Idempotent: replaces the peer. Does not touch the link or routes.
pub async fn set_device(cfg: &WireGuardConfig) -> Result<()> {
    let dev = Wireguard {
        cmd: WireguardCmd::SetDevice,
        nlas: vec![
            WgDeviceAttrs::IfName(IFNAME.to_string()),
            WgDeviceAttrs::PrivateKey(cfg.private_key),
            WgDeviceAttrs::Flags(WGDEVICE_F_REPLACE_PEERS),
            WgDeviceAttrs::Peers(vec![build_peer(cfg)]),
        ],
    };
    wg_request(dev, false).await?;
    Ok(())
}

/// Idempotent end-to-end wg0 setup (routes/address use NLM_F_REPLACE = create-or-replace).
/// Shared by boot and reconnect: always re-applies peer + address + endpoint /32 +
/// LAN routes via the original gateway + default via wg0.
///
/// `lan_subnets` = FIREWALL_OUTBOUND_SUBNETS: routed OUTSIDE the tunnel (firewall ≠ routing).
/// `uplink` = original gateway/oif captured at boot (see `detect_uplink`).
pub async fn setup(
    cfg: &WireGuardConfig,
    lan_subnets: &[String],
    uplink: &Uplink,
) -> Result<()> {
    let (conn, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(conn);

    // Reuse existing wg0 on reconnect — destroying and recreating it would cause a traffic gap.
    let idx = match link_index(&handle, IFNAME).await? {
        Some(idx) => idx,
        None => {
            handle
                .link()
                .add()
                .wireguard(IFNAME.to_string())
                .execute()
                .await
                .context("creating wg0 link")?;
            link_index(&handle, IFNAME)
                .await?
                .ok_or_else(|| anyhow!("wg0 not found after creation"))?
        }
    };

    set_device(cfg).await.context("configuring wg0 device")?;

    handle
        .link()
        .set(idx)
        .mtu(cfg.mtu)
        .execute()
        .await
        .context("set MTU wg0")?;
    handle
        .address()
        .add(idx, cfg.address.0, cfg.address.1)
        .replace()
        .execute()
        .await
        .context("add wg0 address")?;

    let ep_v4 = match cfg.endpoint_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => bail!("IPv6 endpoint not supported"),
    };
    handle
        .route()
        .add()
        .v4()
        .destination_prefix(ep_v4, 32)
        .gateway(uplink.gateway)
        .output_interface(uplink.oif)
        .replace()
        .execute()
        .await
        .context("endpoint /32 route")?;

    // LAN bypass: without this, LAN subnets would be sent into the tunnel
    // (NordVPN blackholes private ranges).
    for subnet in lan_subnets {
        match subnet.parse::<Ipv4Net>() {
            Ok(net) => {
                handle
                    .route()
                    .add()
                    .v4()
                    .destination_prefix(net.network(), net.prefix_len())
                    .gateway(uplink.gateway)
                    .output_interface(uplink.oif)
                    .replace()
                    .execute()
                    .await
                    .with_context(|| format!("LAN route {subnet} via original gateway"))?;
            }
            Err(_) => {
                tracing::warn!(%subnet, "non-IPv4 subnet ignored for LAN routing")
            }
        }
    }

    // Bring wg0 up: the handshake can now proceed via the /32 above.
    handle
        .link()
        .set(idx)
        .up()
        .execute()
        .await
        .context("up wg0")?;

    handle
        .route()
        .add()
        .v4()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .output_interface(idx)
        .replace()
        .execute()
        .await
        .context("default route via wg0")?;

    Ok(())
}

pub async fn is_up() -> Result<bool> {
    let (conn, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(conn);
    let mut links = handle.link().get().match_name(IFNAME.to_string()).execute();
    if let Some(link) = links.try_next().await? {
        return Ok(link.header.flags.contains(&LinkFlag::Up));
    }
    Ok(false)
}

/// Add a /32 host route for `ip` via the physical uplink, replacing any existing route.
pub async fn add_host_route(ip: Ipv4Addr, uplink: &Uplink) -> Result<()> {
    let (conn, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(conn);
    handle
        .route()
        .add()
        .v4()
        .destination_prefix(ip, 32)
        .gateway(uplink.gateway)
        .output_interface(uplink.oif)
        .replace()
        .execute()
        .await
        .with_context(|| format!("add host route {ip}/32 via uplink"))
}

/// Remove a /32 host route previously added by `add_host_route`. Missing route is not an error.
pub async fn del_host_route(ip: Ipv4Addr) -> Result<()> {
    let (conn, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(conn);
    let mut routes = handle.route().get(IpVersion::V4).execute();
    let mut found = None;
    while let Some(route) = routes.try_next().await? {
        if route.header.destination_prefix_length == 32 {
            let is_target = route.attributes.iter().any(|attr| {
                matches!(attr, RouteAttribute::Destination(RouteAddress::Inet(d)) if *d == ip)
            });
            if is_target {
                found = Some(route);
                break;
            }
        }
    }
    // Drop the stream to release the borrow on `handle` before calling del().
    drop(routes);
    if let Some(route) = found {
        handle
            .route()
            .del(route)
            .execute()
            .await
            .with_context(|| format!("del host route {ip}/32"))?;
    }
    Ok(())
}

/// Age of the peer's most recent handshake (`None` if no handshake has ever occurred).
pub async fn last_handshake_age() -> Result<Option<Duration>> {
    let dev = Wireguard {
        cmd: WireguardCmd::GetDevice,
        nlas: vec![WgDeviceAttrs::IfName(IFNAME.to_string())],
    };
    let resp = wg_request(dev, true).await?;

    let mut newest: Option<SystemTime> = None;
    for wg in resp {
        for nla in wg.nlas {
            if let WgDeviceAttrs::Peers(peers) = nla {
                for peer in peers {
                    for attr in peer.0 {
                        if let WgPeerAttrs::LastHandshake(ts) = attr {
                            // WireGuard reports UNIX_EPOCH when no handshake has ever occurred.
                            if ts > SystemTime::UNIX_EPOCH {
                                newest = Some(match newest {
                                    Some(n) if n > ts => n,
                                    _ => ts,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(newest.and_then(|t| t.elapsed().ok()))
}
