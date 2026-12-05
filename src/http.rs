//! Control server protocol, Gluetun-compatible shape. Only the request line is read:
//! every route is a bodyless GET or POST and every response closes the connection.

use crate::publicip::PublicIp;
use crate::text::Writer;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Route {
    PublicIp,
    VpnStatus,
    Version,
    Health,
    Rotate,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    BadRequest,
}

pub struct Status<'a> {
    pub running: bool,
    /// Present only while fresh (younger than PUBLIC_IP_TTL).
    pub public_ip: Option<&'a PublicIp>,
    pub endpoint: Option<[u8; 4]>,
}

fn put_json_string(w: &mut Writer, value: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    w.put(b"\"");
    for &b in value {
        match b {
            b'"' => w.put(b"\\\""),
            b'\\' => w.put(b"\\\\"),
            0x00..=0x1f => w.put(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 0xf)],
            ]),
            _ => w.put(&[b]),
        }
    }
    w.put(b"\"");
}

/// `None` until the request head (terminated by an empty line) has fully arrived.
pub fn complete_head(received: &[u8]) -> Option<usize> {
    received
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

/// Browsers attach `Origin` to cross-site POSTs; refusing it keeps a web page the
/// victim visits from triggering a rotation through the bodyless "simple request".
fn has_origin_header(head: &[u8]) -> bool {
    head.split(|&b| b == b'\n')
        .skip(1)
        .any(|line| line.len() >= 7 && line[..7].eq_ignore_ascii_case(b"origin:"))
}

pub fn route(head: &[u8]) -> Route {
    let line_end = head.iter().position(|&b| b == b'\r').unwrap_or(head.len());
    let mut parts = head[..line_end].split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Route::BadRequest;
    };
    if !version.starts_with(b"HTTP/1.") {
        return Route::BadRequest;
    }
    let path = target.split(|&b| b == b'?').next().unwrap_or(target);
    let (route, allowed): (Route, &[u8]) = match path {
        b"/v1/publicip/ip" => (Route::PublicIp, b"GET"),
        b"/v1/vpn/status" | b"/v1/openvpn/status" => (Route::VpnStatus, b"GET"),
        b"/version" => (Route::Version, b"GET"),
        b"/health" => (Route::Health, b"GET"),
        b"/v1/vpn/rotate" => (Route::Rotate, b"POST"),
        _ => return Route::NotFound,
    };
    if method != allowed && !(allowed == b"GET" && method == b"HEAD") {
        return Route::MethodNotAllowed;
    }
    if route == Route::Rotate && has_origin_header(head) {
        return Route::Forbidden;
    }
    route
}

fn reply(w: &mut Writer, status_line: &[u8], body: &[u8]) {
    w.put(b"HTTP/1.1 ");
    w.put(status_line);
    w.put(b"\r\n");
    if !body.is_empty() {
        w.put(b"content-type: application/json\r\n");
    }
    w.put(b"content-length: ");
    w.put_decimal(body.len() as u64);
    w.put(b"\r\nconnection: close\r\n\r\n");
    w.put(body);
}

const OK: &[u8] = b"200 OK";
const NO_CONTENT: &[u8] = b"204 No Content";
const UNAVAILABLE: &[u8] = b"503 Service Unavailable";

/// Worst case: every public IP field at its limit and made of `"`, which doubles when escaped.
const BODY_LIMIT: usize = 512;
/// Body plus the longest status line and headers `reply` writes.
pub const RESPONSE_LIMIT: usize = BODY_LIMIT + 128;

pub fn respond(route: Route, status: &Status, w: &mut Writer) {
    let mut buf = [0u8; BODY_LIMIT];
    let mut body = Writer::new(&mut buf);
    let code = match route {
        Route::PublicIp => match status.public_ip {
            Some(ip) => {
                body.put(b"{\"public_ip\":");
                put_json_string(&mut body, ip.ip.as_bytes());
                body.put(b",\"region\":");
                put_json_string(&mut body, ip.region.as_bytes());
                body.put(b",\"country\":");
                put_json_string(&mut body, ip.country.as_bytes());
                body.put(b",\"city\":");
                put_json_string(&mut body, ip.city.as_bytes());
                body.put(b"}");
                OK
            }
            None => {
                body.put(br#"{"public_ip":""}"#);
                UNAVAILABLE
            }
        },
        Route::VpnStatus => {
            body.put(br#"{"endpoint":"#);
            match status.endpoint {
                Some(ip) => {
                    body.put(b"\"");
                    body.put_ipv4(ip);
                    body.put(b"\"");
                }
                None => body.put(b"null"),
            }
            body.put(if status.running {
                br#","status":"running"}"#
            } else {
                br#","status":"stopped"}"#
            });
            OK
        }
        Route::Version => {
            body.put(br#"{"version":""#);
            body.put(VERSION.as_bytes());
            body.put(br#""}"#);
            OK
        }
        Route::Health if status.running && status.public_ip.is_some() => OK,
        Route::Health => UNAVAILABLE,
        Route::Rotate => NO_CONTENT,
        Route::Forbidden => b"403 Forbidden",
        Route::NotFound => b"404 Not Found",
        Route::MethodNotAllowed => b"405 Method Not Allowed",
        Route::BadRequest => b"400 Bad Request",
    };
    reply(w, code, body.finish().unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_maps_paths_and_methods() {
        let cases: [(&[u8], Route); 12] = [
            (b"GET /v1/publicip/ip HTTP/1.1\r\n", Route::PublicIp),
            (b"GET /v1/vpn/status HTTP/1.1\r\n", Route::VpnStatus),
            (b"GET /v1/openvpn/status HTTP/1.0\r\n", Route::VpnStatus),
            (b"GET /version?x=1 HTTP/1.1\r\n", Route::Version),
            (b"HEAD /health HTTP/1.1\r\n", Route::Health),
            (b"POST /v1/vpn/rotate HTTP/1.1\r\n", Route::Rotate),
            (b"GET /v1/vpn/rotate HTTP/1.1\r\n", Route::MethodNotAllowed),
            (b"GET /nope HTTP/1.1\r\n", Route::NotFound),
            (b"GET /health\r\n", Route::BadRequest),
            (b"GET /health SPDY/3 extra\r\n", Route::BadRequest),
            (
                b"POST /v1/vpn/rotate HTTP/1.1\r\nOrigin: https://evil.example\r\n\r\n",
                Route::Forbidden,
            ),
            (
                b"POST /v1/vpn/rotate HTTP/1.1\r\nhost: x\r\n\r\n",
                Route::Rotate,
            ),
        ];
        for (head, expected) in cases {
            assert_eq!(route(head), expected, "{:?}", core::str::from_utf8(head));
        }
    }

    #[test]
    fn complete_head_waits_for_blank_line() {
        assert_eq!(complete_head(b"GET / HTTP/1.1\r\nHost: x\r\n"), None);
        assert_eq!(complete_head(b"GET / HTTP/1.1\r\n\r\nbody"), Some(18));
    }

    fn render(route: Route, running: bool) -> ([u8; 256], usize) {
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        respond(
            route,
            &Status {
                running,
                public_ip: None,
                endpoint: None,
            },
            &mut w,
        );
        let len = w.finish().expect("fits").len();
        (buf, len)
    }

    #[test]
    fn stopped_tunnel_reports_no_public_ip_and_unhealthy() {
        let (buf, len) = render(Route::PublicIp, false);
        assert_eq!(
            &buf[..len],
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: 16\r\nconnection: close\r\n\r\n{\"public_ip\":\"\"}"
        );
        let (buf, len) = render(Route::Health, false);
        assert!(buf[..len].starts_with(b"HTTP/1.1 503 "));
    }

    #[test]
    fn status_reports_stopped_with_null_endpoint() {
        let (buf, len) = render(Route::VpnStatus, false);
        assert!(buf[..len].ends_with(br#"{"endpoint":null,"status":"stopped"}"#));
    }

    #[test]
    fn running_tunnel_reports_escaped_public_ip_endpoint_and_health() {
        let mut collector = crate::publicip::IpInfoCollector::default();
        crate::json::Parser::new()
            .feed(
                br#"{"ip":"203.0.113.9","city":"Den \"Haag\"","region":"a\nb","country":"NL"}"#,
                &mut |e| collector.on_event(&e),
            )
            .expect("valid");
        let ip = collector.result().expect("ip");
        let status = Status {
            running: true,
            public_ip: Some(&ip),
            endpoint: Some([198, 51, 100, 7]),
        };
        let render = |route| {
            let mut buf = [0u8; RESPONSE_LIMIT];
            let mut w = Writer::new(&mut buf);
            respond(route, &status, &mut w);
            std::string::String::from_utf8(w.finish().expect("fits").to_vec()).expect("utf8")
        };
        assert!(render(Route::PublicIp).ends_with(
            r#"{"public_ip":"203.0.113.9","region":"","country":"NL","city":"Den \"Haag\""}"#
        ));
        assert!(
            render(Route::VpnStatus).ends_with(r#"{"endpoint":"198.51.100.7","status":"running"}"#)
        );
        assert!(render(Route::Health).starts_with("HTTP/1.1 200 OK"));
    }

    #[test]
    fn respond_fits_public_ip_fields_full_of_quotes() {
        let quotes = "\\\"".repeat(64);
        let body = std::format!(
            r#"{{"ip":"203.0.113.9","city":"{quotes}","region":"{quotes}","country":"{quotes}"}}"#
        );
        let mut collector = crate::publicip::IpInfoCollector::default();
        crate::json::Parser::new()
            .feed(body.as_bytes(), &mut |e| collector.on_event(&e))
            .expect("valid");
        let ip = collector.result().expect("ip");
        assert_eq!(ip.city.as_bytes().len(), 64);
        let status = Status {
            running: true,
            public_ip: Some(&ip),
            endpoint: None,
        };
        let mut buf = [0u8; RESPONSE_LIMIT];
        let mut w = Writer::new(&mut buf);
        respond(Route::PublicIp, &status, &mut w);
        assert!(w.finish().is_some());
    }
}
