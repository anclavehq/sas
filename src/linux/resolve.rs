use super::sys::{self, Errno};
use super::Failure;
use crate::dns::{self, DnsError, MAX_ADDRESSES};
use crate::list::List;
use crate::text::Writer;

const DNS_PORT: u16 = 53;
const ATTEMPTS: usize = 2;
const TIMEOUT_SECONDS: u64 = 3;
const RESOLV_CONF: &[u8] = b"/etc/resolv.conf";

pub type Addresses = List<[u8; 4], MAX_ADDRESSES>;

/// First IPv4 nameserver of the container's resolv.conf, as Docker provisioned it.
pub fn system_resolver() -> Option<[u8; 4]> {
    let fd = sys::open_read(RESOLV_CONF).ok()?;
    let mut buf = [0u8; 2048];
    let len = sys::read(fd.0, &mut buf).ok()?;
    dns::nameserver(&buf[..len])
}

/// Re-armed before every receive: junk datagrams must not extend the query past its deadline.
fn set_receive_timeout(fd: &sys::Fd, seconds: u64) -> Result<(), Failure> {
    let mut timeout = [0u8; 16];
    timeout[..8].copy_from_slice(&i64::try_from(seconds).unwrap_or(i64::MAX).to_ne_bytes());
    sys::setsockopt(fd, sys::SOL_SOCKET, sys::SO_RCVTIMEO, &timeout)
        .map_err(|e| Failure::errno("dns socket", e))
}

fn query_once(resolver: [u8; 4], name: &[u8], id: u16) -> Result<Addresses, Failure> {
    let fd = sys::socket(sys::AF_INET, sys::SOCK_DGRAM | sys::SOCK_CLOEXEC, 0)
        .map_err(|e| Failure::errno("dns socket", e))?;
    sys::mark_own_traffic(&fd);
    sys::connect_in(
        &fd,
        &sys::SockaddrIn {
            family: sys::AF_INET,
            port_be: DNS_PORT.to_be(),
            addr: resolver,
            zero: [0; 8],
        },
    )
    .map_err(|e| Failure::errno("dns connect", e))?;

    let mut query = [0u8; 512];
    let mut w = Writer::new(&mut query);
    dns::build_query(id, name, &mut w).map_err(|_| Failure::new("dns query encoding"))?;
    let query = w.finish().ok_or(Failure::new("dns query encoding"))?;
    sys::send(&fd, query, sys::MSG_NOSIGNAL).map_err(|e| Failure::errno("dns send", e))?;

    let deadline = sys::monotonic_seconds() + TIMEOUT_SECONDS;
    let mut reply = [0u8; 1232];
    loop {
        let remaining = deadline.saturating_sub(sys::monotonic_seconds());
        if remaining == 0 {
            return Err(Failure::new("dns timeout"));
        }
        set_receive_timeout(&fd, remaining)?;
        let len = match sys::recv(&fd, &mut reply, 0) {
            Ok(len) => len,
            Err(Errno(sys::EINTR)) => continue,
            Err(e) => return Err(Failure::errno("dns receive", e)),
        };
        match dns::parse_reply(id, name, &reply[..len]) {
            Ok(addresses) => return Ok(addresses),
            Err(DnsError::NotOurReply) | Err(DnsError::Malformed) => continue,
            Err(_) => return Err(Failure::new("dns reply without usable address")),
        }
    }
}

pub fn resolve(resolver: [u8; 4], name: &[u8]) -> Result<Addresses, Failure> {
    let mut last = Failure::new("dns resolution");
    for _ in 0..ATTEMPTS {
        let mut id = [0u8; 2];
        sys::getrandom(&mut id).map_err(|e| Failure::errno("getrandom", e))?;
        match query_once(resolver, name, u16::from_ne_bytes(id)) {
            Ok(addresses) => return Ok(addresses),
            Err(e) => last = e,
        }
    }
    Err(last)
}
