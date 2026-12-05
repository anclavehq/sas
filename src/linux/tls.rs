//! Blocking HTTPS GET over rustls' unbuffered API. The certificate chain and host name
//! are always validated against the bundled Mozilla roots; there is no opt-out.

extern crate alloc;

#[cfg(not(test))]
mod heap;
#[cfg(all(not(test), target_arch = "aarch64"))]
mod hwcap;
#[cfg(not(test))]
pub(crate) mod libc_shim;
#[cfg(feature = "tls-probe")]
pub mod probe;
mod response;
#[cfg(not(test))]
mod unwind;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::crypto::{CryptoProvider, KeyProvider};
use rustls::pki_types::{PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::SigningKey;
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus, WriteTraffic};
use rustls::{CertificateError, ClientConfig, RootCertStore};

use super::sys::{self, Errno, Fd};
use crate::text::Writer;
use response::Response;

const HTTPS_PORT: u16 = 443;
const EINPROGRESS: i32 = 115;
const REQUEST_CAPACITY: usize = 2048;
const OUTGOING_CAPACITY: usize = 4096;
/// rustls needs a whole handshake message contiguous in the incoming buffer, and caps
/// one at 64 KiB; the margin covers the record framing around its fragments.
const INCOMING_CAPACITY: usize = 80 * 1024;
const RECEIVE_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsError {
    /// Host or path cannot be put on a request line, or the request does not fit.
    InvalidRequest,
    Connect(Errno),
    Send(Errno),
    Receive(Errno),
    Timeout,
    CertificateExpired,
    CertificateNotValidYet,
    UnknownIssuer,
    NameMismatch,
    BadCertificate,
    /// Any other TLS failure: alert from the peer, protocol violation, oversized handshake.
    Tls,
    MalformedResponse,
    Status(u16),
    /// The stream ended without a TLS close_notify and before Content-Length was satisfied.
    Truncated,
    /// The sink refused a chunk.
    Aborted,
}

#[derive(Debug)]
struct SystemClock;

impl TimeProvider for SystemClock {
    fn current_time(&self) -> Option<UnixTime> {
        let (seconds, _) = sys::unix_time();
        Some(UnixTime::since_unix_epoch(Duration::from_secs(seconds)))
    }
}

/// Client certificates are never used; refusing private keys here lets the linker drop
/// the provider's key parsing and signing code.
#[derive(Debug)]
struct NoClientKeys;

impl KeyProvider for NoClientKeys {
    fn load_private_key(
        &self,
        _key: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        Err(rustls::Error::General(String::from(
            "client keys are not supported",
        )))
    }
}

fn tls_error(error: rustls::Error) -> HttpsError {
    let rustls::Error::InvalidCertificate(reason) = error else {
        return HttpsError::Tls;
    };
    match reason {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            HttpsError::CertificateExpired
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            HttpsError::CertificateNotValidYet
        }
        CertificateError::UnknownIssuer => HttpsError::UnknownIssuer,
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            HttpsError::NameMismatch
        }
        _ => HttpsError::BadCertificate,
    }
}

fn encode_request<'a>(
    host: &str,
    path: &str,
    buf: &'a mut [u8; REQUEST_CAPACITY],
) -> Result<&'a [u8], HttpsError> {
    let host_is_plain = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    let path_is_plain = path.starts_with('/') && path.bytes().all(|byte| byte.is_ascii_graphic());
    if !host_is_plain || !path_is_plain {
        return Err(HttpsError::InvalidRequest);
    }
    let mut request = Writer::new(buf);
    request.put(b"GET ");
    request.put(path.as_bytes());
    request.put(b" HTTP/1.0\r\nHost: ");
    request.put(host.as_bytes());
    request.put(b"\r\nUser-Agent: SAS/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    request.finish().ok_or(HttpsError::InvalidRequest)
}

fn client_connection(host: &str) -> Result<UnbufferedClientConnection, HttpsError> {
    let roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    #[expect(
        deprecated,
        reason = "post-quantum key exchange needs aws-lc-rs, which requires libc"
    )]
    let base = rustls::crypto::ring::default_provider();
    let provider = CryptoProvider {
        key_provider: &NoClientKeys,
        ..base
    };
    let config = ClientConfig::builder_with_details(Arc::new(provider), Arc::new(SystemClock))
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host)
        .map_err(|_| HttpsError::InvalidRequest)?
        .to_owned();
    UnbufferedClientConnection::new(Arc::new(config), name).map_err(tls_error)
}

struct Deadline(u64);

impl Deadline {
    fn after(seconds: u32) -> Deadline {
        Deadline(sys::monotonic_seconds() + u64::from(seconds))
    }

    /// Caps the next blocking call on `socket` to the time left.
    fn arm(&self, socket: &Fd, option: i32) -> Result<(), HttpsError> {
        let remaining = self.0.saturating_sub(sys::monotonic_seconds());
        if remaining == 0 {
            return Err(HttpsError::Timeout);
        }
        let mut timeval = [0u8; 16];
        timeval[..8].copy_from_slice(&(remaining as i64).to_ne_bytes());
        sys::setsockopt(socket, sys::SOL_SOCKET, option, &timeval).map_err(|e| match option {
            sys::SO_RCVTIMEO => HttpsError::Receive(e),
            _ => HttpsError::Send(e),
        })
    }
}

fn connect(ip: [u8; 4], deadline: &Deadline) -> Result<Fd, HttpsError> {
    let socket = sys::socket(sys::AF_INET, sys::SOCK_STREAM | sys::SOCK_CLOEXEC, 0)
        .map_err(HttpsError::Connect)?;
    sys::mark_own_traffic(&socket);
    deadline.arm(&socket, sys::SO_SNDTIMEO)?;
    let address = sys::SockaddrIn {
        family: sys::AF_INET,
        port_be: HTTPS_PORT.to_be(),
        addr: ip,
        zero: [0; 8],
    };
    match sys::connect_in(&socket, &address) {
        Ok(()) => Ok(socket),
        // A blocking connect that outlives SO_SNDTIMEO reports EINPROGRESS.
        Err(Errno(EINPROGRESS | sys::EAGAIN)) => Err(HttpsError::Timeout),
        Err(e) => Err(HttpsError::Connect(e)),
    }
}

fn send_all(socket: &Fd, mut data: &[u8], deadline: &Deadline) -> Result<(), HttpsError> {
    while !data.is_empty() {
        deadline.arm(socket, sys::SO_SNDTIMEO)?;
        match sys::send(socket, data, sys::MSG_NOSIGNAL) {
            Ok(sent) => data = &data[sent..],
            Err(Errno(sys::EINTR)) => {}
            Err(Errno(sys::EAGAIN)) => return Err(HttpsError::Timeout),
            Err(e) => return Err(HttpsError::Send(e)),
        }
    }
    Ok(())
}

/// Appends received bytes to `incoming`; `Ok(0)` is a TCP end of stream.
fn receive(socket: &Fd, incoming: &mut Vec<u8>, deadline: &Deadline) -> Result<usize, HttpsError> {
    let used = incoming.len();
    let room = (INCOMING_CAPACITY - used).min(RECEIVE_CHUNK);
    if room == 0 {
        return Err(HttpsError::Tls);
    }
    incoming.resize(used + room, 0);
    let received = loop {
        if let Err(e) = deadline.arm(socket, sys::SO_RCVTIMEO) {
            break Err(e);
        }
        match sys::recv(socket, &mut incoming[used..], 0) {
            Ok(received) => break Ok(received),
            Err(Errno(sys::EINTR)) => {}
            Err(Errno(sys::EAGAIN)) => break Err(HttpsError::Timeout),
            Err(e) => break Err(HttpsError::Receive(e)),
        }
    };
    incoming.truncate(used + received.unwrap_or(0));
    received
}

fn say_goodbye(
    mut traffic: WriteTraffic<'_, ClientConnectionData>,
    socket: &Fd,
    outgoing: &mut [u8],
    deadline: &Deadline,
) {
    // The response is already complete and authenticated: a peer that is gone before
    // our close_notify reaches it changes nothing about the result.
    if let Ok(len) = traffic.queue_close_notify(outgoing) {
        let _ = send_all(socket, &outgoing[..len], deadline);
    }
}

/// GET `https://{host}{path}` from the given IPv4 address, without DNS. The certificate
/// must be valid for `host`. A 2xx body is streamed to `sink` in chunks; `sink` returning
/// false aborts. `timeout_seconds` bounds the whole exchange.
pub fn get(
    host: &str,
    ip: [u8; 4],
    path: &str,
    timeout_seconds: u32,
    sink: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<(), HttpsError> {
    let mut request = [0u8; REQUEST_CAPACITY];
    let request = encode_request(host, path, &mut request)?;
    let deadline = Deadline::after(timeout_seconds);
    let mut connection = client_connection(host)?;
    let socket = connect(ip, &deadline)?;

    let mut incoming: Vec<u8> = Vec::with_capacity(INCOMING_CAPACITY);
    let mut outgoing = [0u8; OUTGOING_CAPACITY];
    let mut outgoing_len = 0;
    let mut response = Response::new();
    let mut request_sent = false;
    let mut peer_closed = false;

    loop {
        let UnbufferedStatus { mut discard, state } = connection.process_tls_records(&mut incoming);
        match state.map_err(tls_error)? {
            ConnectionState::EncodeTlsData(mut handshake) => {
                outgoing_len += handshake
                    .encode(&mut outgoing[outgoing_len..])
                    .map_err(|_| HttpsError::Tls)?;
            }
            ConnectionState::TransmitTlsData(handshake) => {
                send_all(&socket, &outgoing[..outgoing_len], &deadline)?;
                outgoing_len = 0;
                handshake.done();
            }
            ConnectionState::BlockedHandshake => {
                if receive(&socket, &mut incoming, &deadline)? == 0 {
                    return Err(HttpsError::Tls);
                }
            }
            ConnectionState::WriteTraffic(mut traffic) => {
                if !request_sent {
                    let len = traffic
                        .encrypt(request, &mut outgoing)
                        .map_err(|_| HttpsError::Tls)?;
                    send_all(&socket, &outgoing[..len], &deadline)?;
                    request_sent = true;
                } else if peer_closed || response.is_complete() {
                    say_goodbye(traffic, &socket, &mut outgoing, &deadline);
                    return Ok(());
                } else if receive(&socket, &mut incoming, &deadline)? == 0 {
                    return Err(HttpsError::Truncated);
                }
            }
            ConnectionState::ReadTraffic(mut traffic) => {
                while let Some(record) = traffic.next_record() {
                    let record = record.map_err(tls_error)?;
                    discard += record.discard;
                    response.feed(record.payload, sink)?;
                }
            }
            ConnectionState::PeerClosed => {
                response.finish()?;
                peer_closed = true;
            }
            _ => return Err(HttpsError::Tls),
        }
        incoming.drain(..discard);
    }
}
