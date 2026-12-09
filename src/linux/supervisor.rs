//! Tunnel supervision, one tick per HEALTHCHECK_INTERVAL. Healthy = wg0 up AND a
//! handshake younger than HANDSHAKE_STALE_SECONDS. Reconfigure after
//! RECONNECT_FAIL_THRESHOLD bad ticks, switch server after FAILOVER_THRESHOLD failed
//! reconfigurations.

use super::log::{self, Level};
use super::resolve::{self, Addresses};
use super::route::{self, Uplink};
use super::tunnel::{self, Target, INTERFACE};
use super::wireguard;
use super::{log_failure, sys, tls};
use crate::config::Config;
use crate::http::{Metrics, Status};
use crate::json::Parser;
use crate::list::List;
use crate::publicip::{self, IpInfoCollector, PublicIp};
use crate::wg::DeviceStats;

pub const MAX_BAD_SERVERS: usize = 16;
pub const BOOT_PROBE_SECONDS: u64 = 2;
const BOOT_PROBES: u32 = 15;
const GRACE_SECONDS: u64 = 10;
const PUBLIC_IP_TIMEOUT_SECONDS: u32 = 8;
const FALLBACK_RESOLVER: [u8; 4] = [1, 1, 1, 1];

pub struct Monitor {
    cfg: Config,
    target: Target,
    uplink: Uplink,
    api_ips: Addresses,
    fails: u32,
    reconnect_attempts: u32,
    bad_servers: List<([u8; 4], u64), MAX_BAD_SERVERS>,
    last_rotation: u64,
    grace_until: u64,
    public_ip: Option<(PublicIp, u64)>,
    running: bool,
    boot_probes_left: u32,
    /// Last WireGuard figures read by `healthy`, for /metrics.
    wg_stats: DeviceStats,
    reconnects: u64,
    rotations: u64,
    failovers: u64,
    /// Traffic already counted against ROTATION_MAX_BYTES: set when a rotation attempt
    /// keeps the same server, so the next attempt waits for another full allowance.
    rotation_bytes_base: u64,
}

fn fetch_public_ip(resolver: [u8; 4]) -> Option<PublicIp> {
    let from_ipinfo = || {
        let ip = resolve::resolve(resolver, publicip::IPINFO_HOST.as_bytes()).ok()?;
        let mut collector = IpInfoCollector::default();
        let mut parser = Parser::new();
        let mut valid = true;
        tls::get(
            publicip::IPINFO_HOST,
            ip.as_slice()[0],
            publicip::IPINFO_PATH,
            PUBLIC_IP_TIMEOUT_SECONDS,
            &mut |chunk| {
                valid = parser.feed(chunk, &mut |e| collector.on_event(&e)).is_ok();
                valid
            },
        )
        .ok()?;
        (valid && parser.finish().is_ok())
            .then(|| collector.result())
            .flatten()
    };
    let from_ipify = || {
        let ip = resolve::resolve(resolver, publicip::IPIFY_HOST.as_bytes()).ok()?;
        let mut body = [0u8; 64];
        let mut len = 0;
        tls::get(
            publicip::IPIFY_HOST,
            ip.as_slice()[0],
            publicip::IPIFY_PATH,
            PUBLIC_IP_TIMEOUT_SECONDS,
            &mut |chunk| {
                let fits = len + chunk.len() <= body.len();
                if fits {
                    body[len..len + chunk.len()].copy_from_slice(chunk);
                    len += chunk.len();
                }
                fits
            },
        )
        .ok()?;
        publicip::from_plain_text(&body[..len])
    };
    from_ipinfo().or_else(from_ipify)
}

impl Monitor {
    pub fn new(cfg: Config, target: Target, uplink: Uplink, api_ips: Addresses, now: u64) -> Self {
        Monitor {
            cfg,
            target,
            uplink,
            api_ips,
            fails: 0,
            reconnect_attempts: 0,
            bad_servers: List::default(),
            last_rotation: now,
            grace_until: 0,
            public_ip: None,
            running: false,
            boot_probes_left: BOOT_PROBES,
            wg_stats: DeviceStats::default(),
            reconnects: 0,
            rotations: 0,
            failovers: 0,
            rotation_bytes_base: 0,
        }
    }

    pub fn status(&self, now: u64) -> Status<'_> {
        Status {
            running: self.running,
            public_ip: self
                .public_ip
                .as_ref()
                .filter(|(_, at)| now.saturating_sub(*at) < self.cfg.public_ip_ttl)
                .map(|(ip, _)| ip),
            endpoint: Some(self.target.endpoint),
            metrics: Metrics {
                received_bytes: self.wg_stats.rx_bytes,
                sent_bytes: self.wg_stats.tx_bytes,
                last_handshake: self.wg_stats.last_handshake,
                reconnects: self.reconnects,
                rotations: self.rotations,
                failovers: self.failovers,
            },
        }
    }

    pub fn interval(&self) -> u64 {
        if self.boot_probes_left > 0 {
            BOOT_PROBE_SECONDS
        } else {
            self.cfg.healthcheck_interval
        }
    }

    fn resolver(&self) -> [u8; 4] {
        self.cfg.dns_address.unwrap_or(FALLBACK_RESOLVER)
    }

    fn healthy(&mut self) -> (bool, bool) {
        let link_up = route::is_up(INTERFACE).unwrap_or_else(|e| {
            log_failure(
                "is_up() netlink error (assuming false)",
                &super::Failure::net("is_up", e),
            );
            false
        });
        let (now, _) = sys::unix_time();
        let stats = wireguard::device_stats(INTERFACE);
        if let Ok(stats) = stats {
            self.wg_stats = stats;
        }
        let handshake_ok = matches!(
            stats,
            Ok(DeviceStats { last_handshake: Some(at), .. })
                if now.saturating_sub(at) < self.cfg.handshake_stale_seconds
        );
        (link_up, handshake_ok)
    }

    fn refresh_public_ip(&mut self, now: u64) {
        let half_ttl = self.cfg.public_ip_ttl / 2;
        let due = self
            .public_ip
            .as_ref()
            .is_none_or(|(_, at)| now.saturating_sub(*at) >= half_ttl);
        if due && let Some(ip) = fetch_public_ip(self.resolver()) {
            self.public_ip = Some((ip, now));
        }
    }

    fn set_stopped(&mut self) {
        self.running = false;
        self.public_ip = None;
    }

    fn bad_ips(&self) -> List<[u8; 4], MAX_BAD_SERVERS> {
        let mut out = List::default();
        for (ip, _) in self.bad_servers.as_slice() {
            let _ = out.push(*ip);
        }
        out
    }

    fn purge_bad_servers(&mut self, now: u64) {
        let mut kept = List::default();
        for &(ip, at) in self.bad_servers.as_slice() {
            if now.saturating_sub(at) < self.cfg.failover_bad_ttl {
                let _ = kept.push((ip, at));
            }
        }
        self.bad_servers = kept;
    }

    fn switch_to(&mut self, target: Target, now: u64) {
        let mut ip = [0u8; 16];
        let mut w = crate::text::Writer::new(&mut ip);
        w.put_ipv4(target.endpoint);
        let len = w.len();
        log::emit(Level::Info, "server switched", &[("new", &ip[..len])]);
        self.target = target;
        self.grace_until = now + GRACE_SECONDS;
        // The new peer starts from zero; the next check reads its real figures.
        self.wg_stats.rx_bytes = 0;
        self.wg_stats.tx_bytes = 0;
        self.rotation_bytes_base = 0;
    }

    fn boot_probe(&mut self, now: u64) {
        self.boot_probes_left -= 1;
        let (link_up, handshake_ok) = self.healthy();
        if link_up && handshake_ok {
            self.refresh_public_ip(now);
            if self.public_ip.is_some() {
                self.running = true;
                self.boot_probes_left = 0;
                log::emit(
                    Level::Info,
                    "tunnel healthy: handshake OK and public IP verified",
                    &[],
                );
                return;
            }
        }
        if self.boot_probes_left == 0 {
            log::emit(
                Level::Warn,
                "not yet healthy after setup; monitor will retry",
                &[],
            );
        }
    }

    /// Served at once instead of on the next tick. Dropped while booting, degraded or in
    /// a grace period.
    pub fn request_rotation(&mut self, now: u64) {
        if self.running && self.boot_probes_left == 0 && now >= self.grace_until {
            log::emit(Level::Info, "manual rotation triggered", &[]);
            self.rotate(now);
        }
    }

    pub fn tick(&mut self, now: u64) {
        if self.boot_probes_left > 0 {
            self.boot_probe(now);
            return;
        }
        if now < self.grace_until {
            return;
        }
        if self.cfg.failover_enabled {
            self.purge_bad_servers(now);
        }
        let (link_up, handshake_ok) = self.healthy();
        if link_up && handshake_ok {
            self.fails = 0;
            self.reconnect_attempts = 0;
            self.refresh_public_ip(now);
            if !self.running {
                log::emit(Level::Info, "tunnel recovered: handshake OK", &[]);
            }
            self.running = true;
            let interval = self.cfg.rotation_interval_seconds;
            let timed = interval > 0 && now.saturating_sub(self.last_rotation) >= interval;
            let max_bytes = self.cfg.rotation_max_bytes;
            let traffic = self
                .wg_stats
                .rx_bytes
                .saturating_add(self.wg_stats.tx_bytes);
            let used_up =
                max_bytes > 0 && traffic.saturating_sub(self.rotation_bytes_base) >= max_bytes;
            if timed {
                log::emit(
                    Level::Info,
                    "rotation interval elapsed, switching server",
                    &[],
                );
            } else if used_up {
                log::emit(
                    Level::Info,
                    "rotation byte limit reached, switching server",
                    &[],
                );
                self.rotation_bytes_base = traffic;
            }
            if timed || used_up {
                self.rotate(now);
            }
            return;
        }

        self.fails += 1;
        self.set_stopped();
        log::emit(
            Level::Warn,
            "tunnel degraded",
            &[
                ("link_up", if link_up { b"true" } else { b"false" }),
                (
                    "handshake_ok",
                    if handshake_ok { b"true" } else { b"false" },
                ),
            ],
        );
        if self.fails < self.cfg.reconnect_fail_threshold {
            return;
        }
        if self.cfg.failover_enabled && self.reconnect_attempts >= self.cfg.failover_threshold {
            let bad = self.bad_ips();
            match tunnel::rotate(
                &self.cfg,
                &self.target,
                self.uplink,
                bad.as_slice(),
                self.api_ips.as_slice(),
            ) {
                Ok(Some(target)) => {
                    let old = self.target.endpoint;
                    if self.bad_servers.push((old, now)).is_err() {
                        self.bad_servers.clear();
                        let _ = self.bad_servers.push((old, now));
                    }
                    log::emit(Level::Info, "failover: server dead, switching", &[]);
                    self.failovers += 1;
                    self.switch_to(target, now);
                    self.reconnect_attempts = 0;
                    self.fails = 0;
                    return;
                }
                Ok(None) => log::emit(
                    Level::Warn,
                    "failover: no eligible server, retrying current",
                    &[],
                ),
                Err(e) => log_failure("failover resolution failed, retrying current", &e),
            }
        }
        log::emit(
            Level::Warn,
            "reconfiguring wg0 (routes + peer, same server)",
            &[],
        );
        let reconfigured = tunnel::seal(&self.cfg, &self.target)
            .and_then(|()| tunnel::setup(&self.cfg, &self.target, self.uplink));
        match reconfigured {
            Ok(()) => log::emit(
                Level::Info,
                "wg0 reconfigured; grace period before re-evaluation",
                &[],
            ),
            Err(e) => log_failure("wg0 reconfiguration failed", &e),
        }
        self.reconnect_attempts += 1;
        self.reconnects += 1;
        // The peer was replaced, so its byte counters start again from zero.
        self.rotation_bytes_base = 0;
        self.fails = 0;
        self.grace_until = now + GRACE_SECONDS;
    }

    fn rotate(&mut self, now: u64) {
        let bad = self.bad_ips();
        match tunnel::rotate(
            &self.cfg,
            &self.target,
            self.uplink,
            bad.as_slice(),
            self.api_ips.as_slice(),
        ) {
            Ok(Some(target)) => {
                self.rotations += 1;
                self.switch_to(target, now);
                self.last_rotation = now;
                self.public_ip = None;
                self.refresh_public_ip(now);
            }
            Ok(None) => self.last_rotation = now,
            Err(e) => log_failure("rotation failed, keeping current server", &e),
        }
    }
}
