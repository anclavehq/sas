//! Single-threaded control server on epoll. Bounded: a fixed number of connection
//! slots with fixed buffers, every connection closed a few seconds after accept.
//! Registered on the caller's epoll so the monitor shares the same thread.

use super::sys::{self, Errno, Fd};
use crate::config::Bind;
use crate::http::{self, Route, Status};
use crate::text::Writer;

const MAX_CONNECTIONS: usize = 8;
const REQUEST_LIMIT: usize = 1024;
const LIFETIME_TICKS_LIMIT: u32 = 5;
const LISTEN_BACKLOG: i32 = 16;

struct Connection {
    fd: Option<Fd>,
    accepted_at: u64,
    len: usize,
    age_ticks: u32,
    buf: [u8; REQUEST_LIMIT],
}

impl Connection {
    const EMPTY: Connection = Connection {
        fd: None,
        accepted_at: 0,
        len: 0,
        age_ticks: 0,
        buf: [0; REQUEST_LIMIT],
    };
}

fn listen(bind: Bind) -> Result<Fd, Errno> {
    let fd = sys::socket(
        sys::AF_INET,
        sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC,
        0,
    )?;
    sys::setsockopt(&fd, sys::SOL_SOCKET, sys::SO_REUSEADDR, &1i32.to_ne_bytes())?;
    sys::bind_in(
        &fd,
        &sys::SockaddrIn {
            family: sys::AF_INET,
            port_be: bind.port.to_be(),
            addr: bind.ip,
            zero: [0; 8],
        },
    )?;
    sys::listen(&fd, LISTEN_BACKLOG)?;
    Ok(fd)
}

fn reply(fd: &Fd, route: Route, status: &Status) {
    let mut buf = [0u8; http::RESPONSE_LIMIT];
    let mut w = Writer::new(&mut buf);
    http::respond(route, status, &mut w);
    if let Some(bytes) = w.finish() {
        let _ = sys::send(fd, bytes, sys::MSG_DONTWAIT | sys::MSG_NOSIGNAL);
    }
}

/// `Some` when the connection is finished and must be closed, with the route served.
fn on_readable(conn: &mut Connection, status: &Status) -> Option<Route> {
    let Some(fd) = &conn.fd else {
        return Some(Route::BadRequest);
    };
    let route = match sys::read(fd.0, &mut conn.buf[conn.len..]) {
        Ok(0) => Route::BadRequest,
        Ok(n) => {
            conn.len += n;
            if let Some(end) = http::complete_head(&conn.buf[..conn.len]) {
                http::route(&conn.buf[..end])
            } else if conn.len == REQUEST_LIMIT {
                Route::BadRequest
            } else {
                return None;
            }
        }
        Err(Errno(sys::EAGAIN)) | Err(Errno(sys::EINTR)) => return None,
        Err(_) => return Some(Route::BadRequest),
    };
    if conn.len > 0 {
        reply(fd, route, status);
    }
    Some(route)
}

/// When every slot is busy the oldest connection is evicted, so idle clients cannot
/// lock out the healthcheck for longer than one request round-trip. A request already
/// in the socket is served at once, so a burst cannot evict it before it is read. At
/// most one round of slots per wakeup: epoll is level-triggered, the rest waits, and a
/// flood cannot keep the loop away from the monitor timer.
fn accept_batch(
    listener: &Fd,
    epoll: &Fd,
    conns: &mut [Connection],
    accepted: &mut u64,
    status: &Status,
) -> bool {
    let mut rotate_requested = false;
    for _ in 0..conns.len() {
        let Ok(fd) = sys::accept(listener, sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC) else {
            break;
        };
        let slot = conns
            .iter()
            .position(|c| c.fd.is_none())
            .unwrap_or_else(|| {
                conns
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, c)| c.accepted_at)
                    .map_or(0, |(i, _)| i)
            });
        let conn = &mut conns[slot];
        conn.fd = None;
        if sys::epoll_ctl(epoll, sys::EPOLL_CTL_ADD, fd.0, sys::EPOLLIN, slot as u64).is_ok() {
            *accepted += 1;
            conn.fd = Some(fd);
            conn.accepted_at = *accepted;
            conn.len = 0;
            conn.age_ticks = 0;
            if let Some(route) = on_readable(conn, status) {
                rotate_requested |= route == Route::Rotate;
                conn.fd = None;
            }
        }
    }
    rotate_requested
}

pub const TAG_LISTENER: u64 = u64::MAX;
pub const TAG_SWEEP: u64 = u64::MAX - 1;

pub struct Server {
    listener: Fd,
    sweep: Fd,
    sweep_armed: bool,
    accepted: u64,
    conns: [Connection; MAX_CONNECTIONS],
}

#[derive(Default)]
pub struct Outcome {
    pub rotate_requested: bool,
}

impl Server {
    /// Tags below `MAX_CONNECTIONS`, plus `TAG_LISTENER` and `TAG_SWEEP`, belong to the
    /// server; the caller routes every event carrying one of them to `handle`.
    pub fn start(bind: Bind, epoll: &Fd) -> Result<Self, Errno> {
        let listener = listen(bind)?;
        let sweep = sys::timerfd_create()?;
        sys::epoll_ctl(
            epoll,
            sys::EPOLL_CTL_ADD,
            listener.0,
            sys::EPOLLIN,
            TAG_LISTENER,
        )?;
        sys::epoll_ctl(epoll, sys::EPOLL_CTL_ADD, sweep.0, sys::EPOLLIN, TAG_SWEEP)?;
        Ok(Server {
            listener,
            sweep,
            sweep_armed: false,
            accepted: 0,
            conns: [Connection::EMPTY; MAX_CONNECTIONS],
        })
    }

    pub fn owns(tag: u64) -> bool {
        tag == TAG_LISTENER || tag == TAG_SWEEP || tag < MAX_CONNECTIONS as u64
    }

    pub fn handle(&mut self, tag: u64, epoll: &Fd, status: &Status) -> Result<Outcome, Errno> {
        let mut outcome = Outcome::default();
        match tag {
            TAG_LISTENER => {
                outcome.rotate_requested = accept_batch(
                    &self.listener,
                    epoll,
                    &mut self.conns,
                    &mut self.accepted,
                    status,
                );
            }
            TAG_SWEEP => {
                let mut expirations = [0u8; 8];
                let _ = sys::read(self.sweep.0, &mut expirations);
                for conn in self.conns.iter_mut().filter(|c| c.fd.is_some()) {
                    conn.age_ticks += 1;
                    if conn.age_ticks > LIFETIME_TICKS_LIMIT {
                        conn.fd = None;
                    }
                }
            }
            slot => {
                let conn = &mut self.conns[slot as usize];
                if let Some(route) = on_readable(conn, status) {
                    outcome.rotate_requested = route == Route::Rotate;
                    conn.fd = None;
                }
            }
        }
        let active = self.conns.iter().any(|c| c.fd.is_some());
        if active != self.sweep_armed {
            sys::timerfd_set_periodic(&self.sweep, i64::from(active))?;
            self.sweep_armed = active;
        }
        Ok(outcome)
    }
}
