pub mod dir;
pub mod env;
pub mod healthcheck;
pub mod killswitch;
pub mod log;
#[cfg(not(test))]
mod mem;
pub mod nlsock;
pub mod resolve;
pub mod route;
mod scratch;
pub mod server;
pub mod supervisor;
pub mod sys;
pub mod tls;
pub mod tunnel;
pub mod wireguard;

use crate::config::{self, Bind, Config, FileError, ServerMode, Visit, DEFAULT_BIND};
use crate::http::Status;
use crate::nft;
use crate::text::Writer;
use dir::DirError;
use env::Env;
use log::Level;
use nlsock::NetError;
use resolve::Addresses;
use server::Server;
use supervisor::Monitor;
use sys::{EpollEvent, Errno, Fd};

const BASELINE_BUFFER: usize = 2048;
const TAG_MONITOR: u64 = u64::MAX - 2;
const RESOLV_CONF: &[u8] = b"/etc/resolv.conf";
const FALLBACK_NAMESERVER: [u8; 4] = [1, 1, 1, 1];
const EVENTS_PER_WAIT: usize = 16;

pub struct Failure {
    pub what: &'static str,
    pub code: i32,
}

impl Failure {
    pub fn new(what: &'static str) -> Self {
        Failure { what, code: 0 }
    }

    pub fn errno(what: &'static str, errno: Errno) -> Self {
        Failure {
            what,
            code: errno.0,
        }
    }

    pub fn net(what: &'static str, error: NetError) -> Self {
        let code = match error {
            NetError::Socket(e) | NetError::Send(e) | NetError::Receive(e) => e.0,
            NetError::Rejected { errno, .. } => errno,
            NetError::BufferTooSmall | NetError::Protocol => 0,
        };
        Failure { what, code }
    }
}

pub fn log_failure(message: &str, failure: &Failure) {
    let mut errno = [0u8; 12];
    log::emit(
        Level::Error,
        message,
        &[
            ("error", failure.what.as_bytes()),
            ("errno", log::errno_field(Errno(failure.code), &mut errno)),
        ],
    );
}

pub(super) fn apply_baseline() -> Result<(), Failure> {
    let mut buf = [0u8; BASELINE_BUFFER];
    let batch = nft::baseline(&mut buf)
        .map_err(|_| Failure::new("baseline ruleset does not fit its buffer"))?;
    killswitch::apply(&batch).map_err(|e| Failure::net("apply baseline ruleset", e))
}

fn read_file(path: &[u8], buf: &mut [u8]) -> Result<usize, FileError> {
    let fd = sys::open_read(path).map_err(|_| FileError::Open)?;
    let mut len = 0;
    loop {
        match sys::read(fd.0, &mut buf[len..]) {
            Ok(0) => return Ok(len),
            Ok(n) => len += n,
            Err(Errno(sys::EINTR)) => {}
            Err(_) => return Err(FileError::Read),
        }
        if len == buf.len() {
            return Err(FileError::TooLarge);
        }
    }
}

fn list_conf_dir(path: &[u8], visit: &mut Visit) -> Result<(), &'static str> {
    let visited = dir::for_each_file(path, &mut |name| {
        visit(name).inspect_err(|_| {
            log::emit(
                Level::Error,
                "invalid WireGuard configuration file",
                &[("file", name)],
            );
        })
    });
    match visited {
        Ok(result) => result,
        Err(DirError::Open(_)) => Err("WIREGUARD_CONF_DIR cannot be opened"),
        Err(DirError::Read(_)) => Err("WIREGUARD_CONF_DIR cannot be read"),
    }
}

/// Non-fatal: the kill switch already blocks plaintext DNS outside the tunnel.
fn write_resolv_conf(cfg: &Config) {
    let mut buf = [0u8; 32];
    let mut w = Writer::new(&mut buf);
    w.put(b"nameserver ");
    w.put_ipv4(cfg.dns_address.unwrap_or(FALLBACK_NAMESERVER));
    w.put(b"\n");
    let written = w.finish().ok_or(Errno(0)).and_then(|content| {
        sys::open_write_truncate(RESOLV_CONF, 0o644).and_then(|fd| sys::write(fd.0, content))
    });
    if let Err(e) = written {
        log_failure(
            "failed to write /etc/resolv.conf (non-fatal)",
            &Failure::errno("write resolv.conf", e),
        );
    }
}

fn boot(cfg: Config) -> Result<Monitor, Failure> {
    let mut api_ips = Addresses::default();
    if matches!(cfg.mode, ServerMode::Dynamic { .. }) {
        tunnel::open_bootstrap(&cfg, &[])?;
        api_ips = tunnel::resolve_api_ips(&cfg)?;
        tunnel::open_bootstrap(&cfg, api_ips.as_slice())?;
    }
    let target = tunnel::select(&cfg, &[], api_ips.as_slice())?
        .ok_or(Failure::new("no server available"))?;
    tunnel::seal(&cfg, target.endpoint)?;
    let uplink = route::detect_uplink().map_err(|e| Failure::net("detect default route", e))?;
    tunnel::setup(&cfg, &target, uplink)?;
    let mut ip = [0u8; 16];
    let mut w = Writer::new(&mut ip);
    w.put_ipv4(target.endpoint);
    let len = w.len();
    log::emit(Level::Info, "wg0 up", &[("endpoint", &ip[..len])]);
    write_resolv_conf(&cfg);
    Ok(Monitor::new(
        cfg,
        target,
        uplink,
        api_ips,
        sys::monotonic_seconds(),
    ))
}

fn stopped<'a>() -> Status<'a> {
    Status {
        running: false,
        public_ip: None,
        endpoint: None,
        metrics: crate::http::Metrics::default(),
    }
}

const BOOT_RETRY_MAX_SECONDS: u64 = 60;

/// A valid configuration that has not booted yet. A failed boot, for instance while the
/// network is not ready, is retried after 2 s, then 4, 8 and so on up to 60 s, with the
/// firewall closed in between.
struct PendingBoot {
    cfg: Config,
    /// Seconds until the next attempt.
    delay: u64,
}

impl PendingBoot {
    fn new(cfg: Config) -> Self {
        PendingBoot { cfg, delay: 1 }
    }

    fn attempt(&mut self) -> Option<Monitor> {
        match boot(self.cfg.clone()) {
            Ok(monitor) => Some(monitor),
            Err(e) => {
                log_failure("boot failed — fail-closed, will retry", &e);
                if let Err(e) = apply_baseline() {
                    log_failure("closing the bootstrap hole failed", &e);
                }
                self.delay = (self.delay * 2).min(BOOT_RETRY_MAX_SECONDS);
                None
            }
        }
    }
}

fn event_loop(
    bind: Bind,
    mut monitor: Option<Monitor>,
    mut pending: Option<PendingBoot>,
) -> Result<(), Errno> {
    let epoll = sys::epoll_create()?;
    let mut server = Server::start(bind, &epoll)?;
    log::emit(Level::Info, "control server listening", &[]);
    let timer: Fd = sys::timerfd_create()?;
    sys::epoll_ctl(
        &epoll,
        sys::EPOLL_CTL_ADD,
        timer.0,
        sys::EPOLLIN,
        TAG_MONITOR,
    )?;
    let mut armed_interval = 0;
    let mut events = [EpollEvent { events: 0, data: 0 }; EVENTS_PER_WAIT];
    loop {
        let interval = match (&monitor, &pending) {
            (Some(monitor), _) => monitor.interval(),
            (None, Some(pending)) => pending.delay,
            (None, None) => 0,
        };
        if interval != armed_interval {
            sys::timerfd_set_periodic(&timer, i64::try_from(interval).unwrap_or(i64::MAX))?;
            armed_interval = interval;
        }
        let ready = match sys::epoll_wait(&epoll, &mut events, -1) {
            Ok(n) => n,
            Err(Errno(sys::EINTR)) => continue,
            Err(e) => return Err(e),
        };
        for event in &events[..ready] {
            let tag = event.data;
            if tag == TAG_MONITOR {
                let mut expirations = [0u8; 8];
                let _ = sys::read(timer.0, &mut expirations);
                if let Some(monitor) = monitor.as_mut() {
                    monitor.tick(sys::monotonic_seconds());
                } else if let Some(retry) = pending.as_mut() {
                    monitor = retry.attempt();
                    if monitor.is_some() {
                        pending = None;
                    }
                }
            } else if Server::owns(tag) {
                let status = monitor
                    .as_ref()
                    .map_or_else(stopped, |m| m.status(sys::monotonic_seconds()));
                let outcome = server.handle(tag, &epoll, &status)?;
                if let (true, Some(monitor)) = (outcome.rotate_requested, monitor.as_mut()) {
                    monitor.request_rotation(sys::monotonic_seconds());
                }
            }
        }
    }
}

/// Fail-closed boot: the DROP goes in before the config is even read, and every
/// error afterwards leaves the container sealed with a reachable, unhealthy API.
pub fn run(env: Env) -> ! {
    if env.first_arg() == Some(b"healthcheck") {
        healthcheck::run(&env);
    }
    #[cfg(not(test))]
    tls::libc_shim::install_stack_protector();
    #[cfg(feature = "tls-probe")]
    if env.first_arg() == Some(b"https-get") {
        tls::probe::run(&env);
    }
    log::init(env.get(b"LOG_LEVEL"));

    if let Err(e) = apply_baseline() {
        log_failure("failed to apply initial DROP", &e);
        sys::exit(1);
    }
    log::emit(Level::Info, "kill switch DROP applied (baseline)", &[]);

    let (bind, monitor, pending) =
        match config::load(|key| env.get(key), &mut read_file, list_conf_dir) {
            Ok(cfg) => {
                let bind = cfg.control;
                let mut pending = PendingBoot::new(cfg);
                match pending.attempt() {
                    Some(monitor) => (bind, Some(monitor), None),
                    None => (bind, None, Some(pending)),
                }
            }
            Err(reason) => {
                log::emit(
                    Level::Error,
                    "invalid config — fail-closed",
                    &[("error", reason.as_bytes())],
                );
                (DEFAULT_BIND, None, None)
            }
        };

    if let Err(e) = event_loop(bind, monitor, pending) {
        log_failure("control server stopped", &Failure::errno("event loop", e));
    }
    sys::park()
}
