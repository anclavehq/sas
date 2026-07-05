//! Shared state between the HTTP API, healthcheck, and monitor.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::RwLock;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Default)]
pub struct PublicIp {
    pub public_ip: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
}

#[derive(Debug, Default)]
struct Inner {
    running: bool,
    public_ip: Option<PublicIp>,
    fetched_at: Option<Instant>,
    endpoint: Option<IpAddr>,
}

pub struct AppState {
    inner: RwLock<Inner>,
    ttl: Duration,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new(ttl_secs: u64) -> SharedState {
        Arc::new(AppState {
            inner: RwLock::new(Inner::default()),
            ttl: Duration::from_secs(ttl_secs),
        })
    }

    pub async fn is_running(&self) -> bool {
        self.inner.read().await.running
    }

    pub async fn set_running(&self, running: bool) {
        let mut g = self.inner.write().await;
        g.running = running;
        if !running {
            // Clear cached IP when the tunnel goes down — it is no longer valid.
            g.public_ip = None;
            g.fetched_at = None;
        }
    }

    pub async fn cached_ip(&self) -> Option<PublicIp> {
        let g = self.inner.read().await;
        match (&g.public_ip, g.fetched_at) {
            (Some(ip), Some(at)) if at.elapsed() < self.ttl => Some(ip.clone()),
            _ => None,
        }
    }

    pub async fn store_endpoint(&self, ip: IpAddr) {
        self.inner.write().await.endpoint = Some(ip);
    }

    pub async fn current_endpoint(&self) -> Option<IpAddr> {
        self.inner.read().await.endpoint
    }

    pub async fn store_ip(&self, ip: PublicIp) {
        let mut g = self.inner.write().await;
        g.public_ip = Some(ip);
        g.fetched_at = Some(Instant::now());
    }
}

pub async fn fetch_public_ip() -> Option<PublicIp> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;

    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await {
        if let Ok(v) = resp.json::<serde_json::Value>().await {
            if let Some(ip) = v.get("ip").and_then(|x| x.as_str()) {
                return Some(PublicIp {
                    public_ip: ip.to_string(),
                    region: v.get("region").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    country: v.get("country").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    city: v.get("city").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                });
            }
        }
    }

    if let Ok(resp) = client.get("https://api.ipify.org").send().await {
        if let Ok(ip) = resp.text().await {
            let ip = ip.trim().to_string();
            if !ip.is_empty() {
                return Some(PublicIp {
                    public_ip: ip,
                    ..Default::default()
                });
            }
        }
    }

    None
}
