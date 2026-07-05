//! Supervision, reconnection, and failover loop.
//!
//! Healthy = wg0 link-up (IFF_UP) AND handshake younger than HANDSHAKE_STALE_SECONDS,
//! re-checked every HEALTHCHECK_INTERVAL. Hysteresis: only reconfigure after
//! RECONNECT_FAIL_THRESHOLD consecutive failures, then wait a grace window before
//! re-evaluating. Failover kicks in after FAILOVER_THRESHOLD failed reconnects on the
//! same server.
//!
//! Invariant: rotation and failover update the killswitch allow rule atomically BEFORE
//! reconfiguring wg0. The DROP policy (baseline table) is never touched here.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::config::{Config, ServerMode};
use crate::provider::WireGuardConfig;
use crate::state::{self, SharedState};
use crate::wireguard::{self, Uplink};
use crate::{killswitch, provider};

const GRACE: Duration = Duration::from_secs(10);

pub async fn run(
    cfg: Config,
    wg: WireGuardConfig,
    uplink: Uplink,
    state: SharedState,
    mut rotation_rx: mpsc::Receiver<()>,
    api_ips: Vec<IpAddr>,
) {
    let mut wg = wg;
    let interval = Duration::from_secs(cfg.healthcheck_interval.max(1));
    let stale = Duration::from_secs(cfg.handshake_stale_seconds);
    let threshold = cfg.reconnect_fail_threshold;
    let mut fails: u32 = 0;
    let mut reconnect_attempts: u32 = 0;
    let mut bad_servers: HashMap<IpAddr, Instant> = HashMap::new();

    let rotation_interval = if cfg.rotation_interval_seconds > 0 {
        Some(Duration::from_secs(cfg.rotation_interval_seconds))
    } else {
        None
    };
    let mut last_rotation = Instant::now();

    loop {
        tokio::time::sleep(interval).await;

        let manual_rotate = rotation_rx.try_recv().is_ok();

        // Purge expired bad-server entries once per tick (cheap, TTL typically 1h).
        if cfg.failover_enabled {
            let ttl = Duration::from_secs(cfg.failover_bad_ttl);
            bad_servers.retain(|_, t| t.elapsed() < ttl);
        }
        let bad_ips: Vec<IpAddr> = bad_servers.keys().copied().collect();

        let link_up = match wireguard::is_up().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "is_up() netlink error (assuming false)");
                false
            }
        };
        let handshake_ok = matches!(
            wireguard::last_handshake_age().await,
            Ok(Some(age)) if age < stale
        );

        if link_up && handshake_ok {
            fails = 0;
            reconnect_attempts = 0;
            // Best-effort: a transient network failure here does not trigger
            // reconfiguration; the TTL cache covers it.
            if let Some(ip) = state::fetch_public_ip().await {
                state.store_ip(ip).await;
            }
            state.set_running(true).await;

            let timed_rotate = rotation_interval.map_or(false, |i| last_rotation.elapsed() >= i);
            if timed_rotate {
                tracing::info!("rotation interval elapsed, switching server");
            }
            if manual_rotate {
                tracing::info!("manual rotation triggered");
            }
            if timed_rotate || manual_rotate {
                match rotate(&cfg, &wg, &uplink, &bad_ips, &api_ips).await {
                    Ok(Some(new_wg)) => {
                        tracing::info!(old = %wg.endpoint_ip, new = %new_wg.endpoint_ip, "server rotated");
                        wg = new_wg;
                        state.store_endpoint(wg.endpoint_ip).await;
                        last_rotation = Instant::now();
                        tokio::time::sleep(GRACE).await;
                    }
                    Ok(None) => {
                        last_rotation = Instant::now();
                    }
                    Err(e) => tracing::error!(error = %format!("{e:#}"), "rotation failed, keeping current server"),
                }
            }
            continue;
        }

        fails += 1;
        state.set_running(false).await;
        tracing::warn!(link_up, handshake_ok, fails, threshold, "tunnel degraded");

        if fails >= threshold {
            // Failover: after FAILOVER_THRESHOLD consecutive reconnect failures on the
            // same server, try to switch rather than hammering the same dead endpoint.
            if cfg.failover_enabled && reconnect_attempts >= cfg.failover_threshold {
                match rotate(&cfg, &wg, &uplink, &bad_ips, &api_ips).await {
                    Ok(Some(new_wg)) => {
                        let old = wg.endpoint_ip;
                        bad_servers.insert(old, Instant::now());
                        wg = new_wg;
                        state.store_endpoint(wg.endpoint_ip).await;
                        tracing::info!(
                            old = %old,
                            new = %wg.endpoint_ip,
                            attempts = reconnect_attempts,
                            "failover: server dead, switching"
                        );
                        reconnect_attempts = 0;
                        fails = 0;
                        tokio::time::sleep(GRACE).await;
                        continue;
                    }
                    Ok(None) => {
                        tracing::warn!(
                            server = %wg.endpoint_ip,
                            "failover: no eligible server, retrying current"
                        );
                    }
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "failover resolution failed, retrying current");
                    }
                }
            }

            tracing::warn!("reconfiguring wg0 (routes + peer, same server)");
            // Same code path as boot: re-applies peer + address + routes; the DROP is never touched.
            match wireguard::setup(&wg, &cfg.outbound_subnets, &uplink).await {
                Ok(()) => tracing::info!(
                    grace_s = GRACE.as_secs(),
                    "wg0 reconfigured; grace period before re-evaluation"
                ),
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "wg0 reconfiguration failed")
                }
            }
            reconnect_attempts += 1;
            fails = 0;
            tokio::time::sleep(GRACE).await;
        }
    }
}

/// Re-resolve and reconfigure to a different server, excluding current + extra_exclude.
/// Returns Ok(None) if no eligible server exists (pool exhausted, Pinned mode, or
/// resolved server is itself in the exclude set due to fallback).
/// Killswitch allow rule is updated BEFORE wg0 is reconfigured (fail-closed invariant).
async fn rotate(
    cfg: &Config,
    current: &WireGuardConfig,
    uplink: &Uplink,
    extra_exclude: &[IpAddr],
    api_ips: &[IpAddr],
) -> Result<Option<WireGuardConfig>> {
    let mut exclude = Vec::with_capacity(1 + extra_exclude.len());
    exclude.push(current.endpoint_ip);
    exclude.extend_from_slice(extra_exclude);

    let new_wg = match &cfg.mode {
        ServerMode::Dynamic { country } => {
            // No DNS during rotation: the tunnel resolv.conf routes through wg0, which is
            // dead during failover. Reuse the API IPs resolved at boot, pin them to the
            // physical uplink, and connect straight to them (nordvpn::resolve overrides
            // reqwest's resolver) so no getaddrinfo is ever attempted.
            if api_ips.is_empty() {
                anyhow::bail!("no cached NordVPN API IPs available for rotation");
            }

            let api_v4s: Vec<Ipv4Addr> = api_ips.iter().filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                _ => None,
            }).collect();
            for &v4 in &api_v4s {
                if let Err(e) = wireguard::add_host_route(v4, uplink).await {
                    tracing::warn!(ip = %v4, error = %e, "API host route add failed (continuing)");
                }
            }

            // Re-open the bounded 443 hole to the API IPs; apply_full() closes it
            // atomically on success, or we close it explicitly on the error path below.
            killswitch::open_bootstrap(cfg.dns_address, api_ips).await
                .context("open bootstrap API IPs for rotation")?;

            let result = provider::nordvpn::resolve(cfg, country, &exclude, api_ips).await;

            for &v4 in &api_v4s {
                let _ = wireguard::del_host_route(v4).await;
            }

            match result {
                Ok(wg) => wg,
                Err(e) => {
                    // Close the bootstrap hole that was opened above — apply_full won't run.
                    let _ = killswitch::apply_full(cfg, current.endpoint_ip).await;
                    return Err(e);
                }
            }
        }
        // Pinned mode has a fixed endpoint — no rotation or failover possible.
        ServerMode::Pinned { .. } => return Ok(None),
        ServerMode::PinnedList { servers } => {
            provider::pick_pinned(servers, &exclude, cfg)?
        }
    };

    // Pool exhausted: resolve fell back to an excluded server.
    if exclude.contains(&new_wg.endpoint_ip) {
        return Ok(None);
    }

    // Killswitch updated with new endpoint BEFORE reconfiguring wg0: fail-closed during transition.
    // For Dynamic mode, apply_full also closes the bootstrap hole opened above.
    killswitch::apply_full(cfg, new_wg.endpoint_ip)
        .await
        .context("killswitch update during rotation/failover")?;

    wireguard::setup(&new_wg, &cfg.outbound_subnets, uplink)
        .await
        .context("wireguard setup during rotation/failover")?;

    Ok(Some(new_wg))
}
