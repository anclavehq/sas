//! Extraction of what SAS needs from the NordVPN API responses, fed by the streaming
//! JSON parser. Field order inside objects is not assumed.

use crate::base64::decode_key;
use crate::json::{Container, Event, Value};
use crate::list::List;
use crate::text::parse_ipv4;

pub const API_HOST: &str = "api.nordvpn.com";
pub const COUNTRIES_PATH: &str = "/v1/servers/countries";
pub const MAX_CANDIDATES: usize = 10;

/// Finds the id of the country whose name matches, ignoring ASCII case.
pub struct CountryFinder<'a> {
    wanted: &'a [u8],
    id: Option<u64>,
    name_matches: bool,
    found: Option<u64>,
}

fn parse_u64(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        digits
            .iter()
            .fold(0, |acc, &d| acc * 10 + u64::from(d - b'0')),
    )
}

impl<'a> CountryFinder<'a> {
    pub fn new(wanted: &'a [u8]) -> Self {
        CountryFinder {
            wanted,
            id: None,
            name_matches: false,
            found: None,
        }
    }

    pub fn on_event(&mut self, event: &Event) {
        match event {
            Event::Begin {
                depth: 1,
                container: Container::Object,
                ..
            } => {
                self.id = None;
                self.name_matches = false;
            }
            Event::Value {
                depth: 2,
                key: b"id",
                value: Value::Number(n),
            } => self.id = parse_u64(n),
            Event::Value {
                depth: 2,
                key: b"name",
                value: Value::String(name),
            } => self.name_matches = name.eq_ignore_ascii_case(self.wanted),
            Event::End {
                depth: 1,
                container: Container::Object,
            } if self.name_matches && self.found.is_none() => self.found = self.id,
            _ => {}
        }
    }

    pub fn found(&self) -> Option<u64> {
        self.found
    }
}

pub fn recommendations_path(country_id: u64, out: &mut crate::text::Writer) {
    out.put(b"/v1/servers/recommendations?filters%5Bcountry_id%5D=");
    out.put_decimal(country_id);
    out.put(b"&filters%5Bservers_technologies%5D%5Bidentifier%5D=wireguard_udp&limit=10");
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Server {
    pub ip: [u8; 4],
    pub public_key: [u8; 32],
}

#[derive(Default)]
struct Pending {
    station: Option<[u8; 4]>,
    key: Option<[u8; 32]>,
    in_technologies: bool,
    technology_is_wireguard: bool,
    technology_key: Option<[u8; 32]>,
    in_metadata: bool,
    metadata_is_public_key: bool,
    metadata_value: Option<[u8; 32]>,
}

/// Collects (station IP, WireGuard public key) pairs from `/v1/servers/recommendations`.
#[derive(Default)]
pub struct ServerCollector {
    pending: Pending,
    servers: List<Server, MAX_CANDIDATES>,
}

impl ServerCollector {
    pub fn on_event(&mut self, event: &Event) {
        let p = &mut self.pending;
        match *event {
            Event::Begin {
                depth: 1,
                container: Container::Object,
                ..
            } => *p = Pending::default(),
            Event::Value {
                depth: 2,
                key: b"station",
                value: Value::String(ip),
            } => p.station = parse_ipv4(ip),
            Event::Begin {
                depth: 2,
                key: b"technologies",
                container: Container::Array,
            } => p.in_technologies = true,
            Event::End {
                depth: 2,
                container: Container::Array,
            } => p.in_technologies = false,
            Event::Begin {
                depth: 3,
                container: Container::Object,
                ..
            } if p.in_technologies => {
                p.technology_is_wireguard = false;
                p.technology_key = None;
            }
            Event::Value {
                depth: 4,
                key: b"identifier",
                value: Value::String(id),
            } if p.in_technologies => p.technology_is_wireguard = id == b"wireguard_udp",
            Event::Begin {
                depth: 4,
                key: b"metadata",
                container: Container::Array,
            } if p.in_technologies => p.in_metadata = true,
            Event::End {
                depth: 4,
                container: Container::Array,
            } => p.in_metadata = false,
            Event::Begin {
                depth: 5,
                container: Container::Object,
                ..
            } if p.in_metadata => {
                p.metadata_is_public_key = false;
                p.metadata_value = None;
            }
            Event::Value {
                depth: 6,
                key: b"name",
                value: Value::String(name),
            } if p.in_metadata => p.metadata_is_public_key = name == b"public_key",
            Event::Value {
                depth: 6,
                key: b"value",
                value: Value::String(value),
            } if p.in_metadata => p.metadata_value = decode_key(value).ok(),
            Event::End {
                depth: 5,
                container: Container::Object,
            } if p.in_metadata && p.metadata_is_public_key => {
                p.technology_key = p.technology_key.or(p.metadata_value)
            }
            Event::End {
                depth: 3,
                container: Container::Object,
            } if p.in_technologies && p.technology_is_wireguard => {
                p.key = p.key.or(p.technology_key)
            }
            Event::End {
                depth: 1,
                container: Container::Object,
            } => {
                if let (Some(ip), Some(public_key)) = (p.station, p.key) {
                    let _ = self.servers.push(Server { ip, public_key });
                }
            }
            _ => {}
        }
    }

    pub fn servers(&self) -> &[Server] {
        self.servers.as_slice()
    }
}

/// Picks among servers not in `exclude`, falling back to the first one when every
/// server is excluded (the caller then sees an excluded IP and keeps the current one).
pub fn pick<T: Copy>(
    items: &[T],
    ip_of: impl Fn(&T) -> [u8; 4],
    exclude: &[[u8; 4]],
    random: u32,
) -> Option<T> {
    let eligible = items
        .iter()
        .filter(|s| !exclude.contains(&ip_of(s)))
        .count();
    if eligible == 0 {
        return items.first().copied();
    }
    items
        .iter()
        .filter(|s| !exclude.contains(&ip_of(s)))
        .nth(random as usize % eligible)
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Parser;

    fn feed(doc: &[u8], mut f: impl FnMut(&Event)) {
        let mut parser = Parser::new();
        for chunk in doc.chunks(5) {
            parser.feed(chunk, &mut |e| f(&e)).expect("valid json");
        }
        parser.finish().expect("complete");
    }

    const KEY_B64: &str = "L4lAEBHYdmBpCQXsIz9VNHh/aYmD3KQ0wtU0jtADBz4=";

    #[test]
    fn country_id_found_case_insensitively_ignoring_nested_cities() {
        let doc = br#"[{"id":1,"name":"France","cities":[{"id":99,"name":"Netherlands"}]},{"name":"Netherlands","id":153}]"#;
        let mut finder = CountryFinder::new(b"netherlands");
        feed(doc, |e| finder.on_event(e));
        assert_eq!(finder.found(), Some(153));
    }

    #[test]
    fn collector_extracts_wireguard_key_whatever_the_field_order() {
        let doc = std::format!(
            r#"[{{"station":"1.2.3.4","technologies":[{{"identifier":"openvpn_udp","metadata":[{{"name":"public_key","value":"{k}"}}]}},{{"metadata":[{{"value":"{k}","name":"public_key"}}],"pivot":{{"name":"x"}},"identifier":"wireguard_udp"}}]}},{{"technologies":[{{"identifier":"wireguard_udp","metadata":[]}}],"station":"5.6.7.8"}},{{"station":"bad","technologies":[]}}]"#,
            k = KEY_B64
        );
        let mut collector = ServerCollector::default();
        feed(doc.as_bytes(), |e| collector.on_event(e));
        let servers = collector.servers();
        assert_eq!(
            servers.len(),
            1,
            "only the server with a wireguard key is kept"
        );
        assert_eq!(servers[0].ip, [1, 2, 3, 4]);
        assert_eq!(
            servers[0].public_key,
            decode_key(KEY_B64.as_bytes()).expect("valid")
        );
    }

    type PickCase = (&'static [[u8; 4]], u32, [u8; 4]);

    #[test]
    fn pick_skips_excluded_and_falls_back_to_first() {
        let ips = [[1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]];
        let cases: [PickCase; 4] = [
            (&[], 4, [2, 2, 2, 2]),
            (&[[1, 1, 1, 1]], 0, [2, 2, 2, 2]),
            (&[[1, 1, 1, 1], [2, 2, 2, 2]], 7, [3, 3, 3, 3]),
            (&[[1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]], 2, [1, 1, 1, 1]),
        ];
        for (exclude, random, expected) in cases {
            assert_eq!(pick(&ips, |ip| *ip, exclude, random), Some(expected));
        }
    }
}
