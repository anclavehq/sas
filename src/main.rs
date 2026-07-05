//! Minimal WireGuard gateway (NordVPN/NordLynx), partial Gluetun drop-in.
//!
//! Hard invariant: the DROP policy is applied before anything else and never removed.
//! Any error leaves the container closed and unhealthy (fail-closed).

mod api;
mod config;
mod health;
mod killswitch;
mod monitor;
mod provider;
mod state;
mod util;
mod wireguard;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

use config::{Config, ServerMode};
use provider::NORDVPN_API_HOST;
use state::{AppState, SharedState};

fn init_tracing() {
    let level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = format!("SAS={level},warn");
    let env_filter = tracing_subscriber::EnvFilter::try_new(&filter)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();
}

#[tokio::main]
async fn main() {
    init_tracing();

    if let Err(e) = killswitch::apply_baseline().await {
        tracing::error!(error = %format!("{e:#}"), "failed to apply initial DROP");
        std::process::exit(1);
    }
    tracing::info!("kill switch DROP applied (baseline)");

    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "invalid config — fail-closed");
            // Park rather than exit — keeps the netns alive so the DROP stays in effect.
            let state = AppState::new(300);
            park(default_bind(), state).await;
            return;
        }
    };

    let state = AppState::new(cfg.public_ip_ttl);
    let bind = cfg.control_bind;

    let (rotation_tx, rotation_rx) = tokio::sync::mpsc::channel::<()>(1);
    let rotation_tx = Arc::new(rotation_tx);

    // Start early so callers see "stopped" instead of connection refused during boot.
    {
        let st = state.clone();
        let tx = Arc::clone(&rotation_tx);
        tokio::spawn(async move {
            if let Err(e) = api::serve(bind, st, tx).await {
                tracing::error!(error = %format!("{e:#}"), "control server stopped");
            }
        });
    }

    if let Err(e) = boot(cfg, state.clone(), rotation_rx).await {
        tracing::error!(error = %format!("{e:#}"), "boot failed — fail-closed");
        state.set_running(false).await;
        std::future::pending::<()>().await;
    }
}

fn default_bind() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8000)
}

async fn park(bind: SocketAddr, state: SharedState) {
    let (dummy_tx, _) = tokio::sync::mpsc::channel::<()>(1);
    let tx = Arc::new(dummy_tx);
    tokio::spawn(async move {
        let _ = api::serve(bind, state, tx).await;
    });
    std::future::pending::<()>().await;
}

async fn boot(cfg: Config, state: SharedState, rotation_rx: tokio::sync::mpsc::Receiver<()>) -> Result<()> {
    // API IPs resolved here, at boot, while DNS still works via the eth0 default route.
    // Cached and reused for rotation: during failover wg0 is dead, so resolving the API
    // through the tunnel DNS is impossible — rotation connects straight to these IPs.
    let mut api_ips: Vec<IpAddr> = Vec::new();
    if let ServerMode::Dynamic { .. } = &cfg.mode {
        killswitch::open_bootstrap(cfg.dns_address, &[]).await?;
        api_ips = resolve_api_ips().await;
        if api_ips.is_empty() {
            anyhow::bail!("DNS resolution of {NORDVPN_API_HOST} failed");
        }
        killswitch::open_bootstrap(cfg.dns_address, &api_ips).await?;
    }

    let wg = provider::resolve(&cfg).await?;

    killswitch::apply_full(&cfg, wg.endpoint_ip)
        .await
        .context("applying full killswitch")?;

    // Capture the original gateway before setup() switches the default route to wg0;
    // re-detecting afterward would return wg0 as the gateway, not the real uplink.
    let uplink = wireguard::detect_uplink()
        .await
        .context("detecting default route")?;
    wireguard::setup(&wg, &cfg.outbound_subnets, &uplink)
        .await
        .context("bringing up wg0")?;
    state.store_endpoint(wg.endpoint_ip).await;
    tracing::info!(endpoint = %wg.endpoint, "wg0 up");

    write_resolv_conf(&cfg);

    let stale = Duration::from_secs(cfg.handshake_stale_seconds);
    let mut healthy = false;
    for _ in 0..15 {
        if health::evaluate(&state, stale).await {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if healthy {
        state.set_running(true).await;
        tracing::info!("tunnel healthy: handshake OK and public IP verified");
    } else {
        tracing::warn!("not yet healthy after setup; monitor will retry");
    }

    monitor::run(cfg, wg, uplink, state, rotation_rx, api_ips).await;
    Ok(())
}

/// Requires the bootstrap killswitch hole to already be open (DNS + 443 to the API).
async fn resolve_api_ips() -> Vec<IpAddr> {
    match tokio::net::lookup_host((NORDVPN_API_HOST, 443)).await {
        Ok(addrs) => addrs.map(|s| s.ip()).collect(),
        Err(e) => {
            tracing::warn!(error = %e, "NordVPN API DNS lookup failed");
            Vec::new()
        }
    }
}

/// Non-fatal: the killswitch already blocks plaintext DNS once the tunnel is up.
fn write_resolv_conf(cfg: &Config) {
    let dns = cfg
        .dns_address
        .map(|d| d.to_string())
        .unwrap_or_else(|| "1.1.1.1".to_string());
    let content = format!("nameserver {dns}\n");
    if let Err(e) = std::fs::write("/etc/resolv.conf", content) {
        tracing::warn!(error = %e, "failed to write /etc/resolv.conf (non-fatal)");
    }
}
