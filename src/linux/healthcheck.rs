//! `SAS healthcheck`: the Docker HEALTHCHECK probe. Runs as a second process in the
//! same netns, so it must never touch the ruleset.

use super::env::Env;
use super::sys::{self, Errno, Fd};
use crate::config::{parse_bind, DEFAULT_BIND};
use crate::text::trim;

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const TIMEOUT_SECONDS: i64 = 3;
const HEALTHY_STATUS_LINE: &[u8] = b"HTTP/1.1 200 ";

fn probe(env: &Env) -> Result<bool, Errno> {
    let bind = env
        .get(b"HTTP_CONTROL_SERVER_ADDRESS")
        .and_then(|raw| parse_bind(trim(raw)))
        .unwrap_or(DEFAULT_BIND);
    let ip = if bind.ip == [0; 4] { LOOPBACK } else { bind.ip };

    let fd: Fd = sys::socket(sys::AF_INET, sys::SOCK_STREAM | sys::SOCK_CLOEXEC, 0)?;
    let mut timeout = [0u8; 16];
    timeout[..8].copy_from_slice(&TIMEOUT_SECONDS.to_ne_bytes());
    sys::setsockopt(&fd, sys::SOL_SOCKET, sys::SO_RCVTIMEO, &timeout)?;
    sys::setsockopt(&fd, sys::SOL_SOCKET, sys::SO_SNDTIMEO, &timeout)?;
    sys::connect_in(
        &fd,
        &sys::SockaddrIn {
            family: sys::AF_INET,
            port_be: bind.port.to_be(),
            addr: ip,
            zero: [0; 8],
        },
    )?;
    sys::send(&fd, b"GET /health HTTP/1.1\r\n\r\n", sys::MSG_NOSIGNAL)?;
    let mut reply = [0u8; 32];
    let mut len = 0;
    while len < HEALTHY_STATUS_LINE.len() {
        match sys::recv(&fd, &mut reply[len..], 0)? {
            0 => break,
            n => len += n,
        }
    }
    Ok(reply[..len].starts_with(HEALTHY_STATUS_LINE))
}

pub fn run(env: &Env) -> ! {
    sys::exit(if matches!(probe(env), Ok(true)) { 0 } else { 1 })
}
