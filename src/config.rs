//! Environment validation (Gluetun-compatible names). Any error leaves the container
//! sealed: the caller has already applied the DROP before reading the config.

use crate::base64::decode_key;
use crate::json::{Container, Event, Parser, Value};
use crate::list::List;
use crate::nft::Destination;
use crate::provider::{self, Provider};
use crate::text::{parse_ipv4, parse_u16, trim};
use crate::wgconf;

pub const MAX_PORTS: usize = 32;
pub const MAX_SUBNETS: usize = 32;
pub const MAX_ALLOWLIST: usize = 16;
pub const MAX_PINNED_SERVERS: usize = 32;
pub const SERVERS_FILE_LIMIT: usize = 16 * 1024;
const MAX_COUNTRY: usize = 64;
const DEFAULT_ADDRESS: Subnet = ([10, 5, 0, 2], 32);

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Bind {
    pub ip: [u8; 4],
    pub port: u16,
}

pub const DEFAULT_BIND: Bind = Bind {
    ip: [0, 0, 0, 0],
    port: 8000,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct PinnedServer {
    pub endpoint_ip: [u8; 4],
    pub public_key: [u8; 32],
    pub endpoint_port: Option<u16>,
    pub preshared_key: Option<[u8; 32]>,
    /// Overrides WIREGUARD_PRIVATE_KEY for this server.
    pub private_key: Option<[u8; 32]>,
}

pub type PinnedServers = List<PinnedServer, MAX_PINNED_SERVERS>;

#[allow(
    clippy::large_enum_variant,
    reason = "no allocator to box into; one Config lives for the whole run"
)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ServerMode {
    Dynamic {
        provider: Provider,
        country: [u8; MAX_COUNTRY],
        len: usize,
    },
    Pinned {
        endpoint_ip: [u8; 4],
        public_key: [u8; 32],
    },
    PinnedList(PinnedServers),
}

impl ServerMode {
    pub fn country(&self) -> Option<&[u8]> {
        match self {
            ServerMode::Dynamic { country, len, .. } => Some(&country[..*len]),
            _ => None,
        }
    }

    pub fn provider(&self) -> Option<Provider> {
        match self {
            ServerMode::Dynamic { provider, .. } => Some(*provider),
            _ => None,
        }
    }
}

pub type Subnet = ([u8; 4], u8);

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Config {
    /// None only with WIREGUARD_CONF_DIR, where every server carries its own key.
    pub private_key: Option<[u8; 32]>,
    pub preshared_key: Option<[u8; 32]>,
    pub mtu: u32,
    pub endpoint_port: u16,
    pub address: Subnet,
    pub mode: ServerMode,
    pub outbound_subnets: List<Subnet, MAX_SUBNETS>,
    /// Empty: anything may leave through the tunnel.
    pub outbound_allowlist: List<Destination, MAX_ALLOWLIST>,
    /// Always contains the control server port: locking yourself out is unrecoverable.
    pub input_ports: List<u16, { MAX_PORTS + 1 }>,
    pub vpn_input_ports: List<u16, MAX_PORTS>,
    pub dns_address: Option<[u8; 4]>,
    pub control: Bind,
    pub public_ip_ttl: u64,
    pub healthcheck_interval: u64,
    pub handshake_stale_seconds: u64,
    pub reconnect_fail_threshold: u32,
    pub rotation_interval_seconds: u64,
    /// Bytes sent and received through the current server before switching. 0: off.
    pub rotation_max_bytes: u64,
    pub failover_enabled: bool,
    pub failover_threshold: u32,
    pub failover_bad_ttl: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileError {
    Open,
    Read,
    TooLarge,
}

pub type ReadFile<'f> = dyn FnMut(&[u8], &mut [u8]) -> Result<usize, FileError> + 'f;
pub type Visit<'v> = dyn FnMut(&[u8]) -> Result<(), &'static str> + 'v;

fn key(raw: &[u8], error: &'static str) -> Result<[u8; 32], &'static str> {
    decode_key(raw).map_err(|_| error)
}

pub fn parse_bind(raw: &[u8]) -> Option<Bind> {
    let colon = raw.iter().rposition(|&b| b == b':')?;
    let ip = match &raw[..colon] {
        b"" => [0, 0, 0, 0],
        host => parse_ipv4(host)?,
    };
    Some(Bind {
        ip,
        port: parse_u16(&raw[colon + 1..])?,
    })
}

pub(crate) fn parse_cidr(raw: &[u8]) -> Option<Subnet> {
    match raw.iter().position(|&b| b == b'/') {
        Some(slash) => {
            let prefix = parse_u16(trim(&raw[slash + 1..]))?;
            let ip = parse_ipv4(trim(&raw[..slash]))?;
            (prefix <= 32).then_some((ip, prefix as u8))
        }
        None => Some((parse_ipv4(raw)?, 32)),
    }
}

/// `ip`, `ip/len`, `ip:port` or `ip/len:port`.
fn parse_destination(raw: &[u8]) -> Option<Destination> {
    let (network, port) = match raw.iter().rposition(|&b| b == b':') {
        Some(colon) => {
            let port = parse_u16(trim(&raw[colon + 1..])).filter(|&p| p != 0)?;
            (&raw[..colon], Some(port))
        }
        None => (raw, None),
    };
    let (address, length) = parse_cidr(trim(network))?;
    Some(Destination {
        address,
        length,
        port,
    })
}

fn parse_u64(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || raw.len() > 19 || !raw.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(raw.iter().fold(0, |acc, &d| acc * 10 + u64::from(d - b'0')))
}

pub(crate) fn csv(raw: Option<&[u8]>) -> impl Iterator<Item = &[u8]> {
    raw.unwrap_or_default()
        .split(|&b| b == b',')
        .map(trim)
        .filter(|item| !item.is_empty())
}

fn ports<const N: usize>(
    raw: Option<&[u8]>,
    error: &'static str,
) -> Result<List<u16, N>, &'static str> {
    let mut out = List::default();
    for item in csv(raw) {
        out.push(parse_u16(item).ok_or(error)?).map_err(|_| error)?;
    }
    Ok(out)
}

/// Tuning knobs fall back to their default on an invalid value instead of failing the
/// whole configuration.
fn tuning(raw: Option<&[u8]>, default: u64) -> u64 {
    raw.and_then(parse_u64).unwrap_or(default)
}

fn at_least_one(value: u64) -> u32 {
    value.clamp(1, u64::from(u32::MAX)) as u32
}

fn server_mode<'a>(
    get: impl Fn(&[u8]) -> Option<&'a [u8]>,
    read_file: &mut ReadFile,
) -> Result<ServerMode, &'static str> {
    if let Some(path) = get(b"WIREGUARD_SERVERS_FILE") {
        let mut buf = [0u8; SERVERS_FILE_LIMIT];
        let len = read_file(path, &mut buf).map_err(|e| match e {
            FileError::Open => "WIREGUARD_SERVERS_FILE cannot be opened",
            FileError::Read => "WIREGUARD_SERVERS_FILE cannot be read",
            FileError::TooLarge => "WIREGUARD_SERVERS_FILE is too large",
        })?;
        return Ok(ServerMode::PinnedList(parse_servers_file(&buf[..len])?));
    }
    if let (Some(ip), Some(pk)) = (get(b"VPN_ENDPOINT_IP"), get(b"WIREGUARD_PUBLIC_KEY")) {
        return Ok(ServerMode::Pinned {
            endpoint_ip: parse_ipv4(ip).ok_or("invalid VPN_ENDPOINT_IP (IPv4 expected)")?,
            public_key: key(pk, "WIREGUARD_PUBLIC_KEY is not a valid base64 32-byte key")?,
        });
    }
    let provider = get(b"VPN_SERVICE_PROVIDER").unwrap_or(b"nordvpn");
    if provider.eq_ignore_ascii_case(b"protonvpn") {
        return Err("VPN_SERVICE_PROVIDER 'protonvpn' needs WIREGUARD_CONF_DIR");
    }
    let provider = Provider::from_name(provider).ok_or(provider::UNSUPPORTED)?;
    let first = csv(get(b"SERVER_COUNTRIES")).next().ok_or(
        "Dynamic mode: SERVER_COUNTRIES required (or provide VPN_ENDPOINT_IP + WIREGUARD_PUBLIC_KEY for pinned mode)",
    )?;
    if first.len() > MAX_COUNTRY || first.iter().any(u8::is_ascii_control) {
        return Err("invalid SERVER_COUNTRIES");
    }
    let mut country = [0u8; MAX_COUNTRY];
    country[..first.len()].copy_from_slice(first);
    Ok(ServerMode::Dynamic {
        provider,
        country,
        len: first.len(),
    })
}

/// `env` returns the raw value of a variable. `read_file` loads WIREGUARD_SERVERS_FILE
/// or a file of WIREGUARD_CONF_DIR into the given buffer and returns its length.
/// `list_dir` enumerates the entries of WIREGUARD_CONF_DIR.
pub fn load<'a>(
    env: impl Fn(&[u8]) -> Option<&'a [u8]>,
    read_file: &mut ReadFile,
    list_dir: impl FnOnce(&[u8], &mut Visit) -> Result<(), &'static str>,
) -> Result<Config, &'static str> {
    let get = |key: &[u8]| env(key).map(trim).filter(|v| !v.is_empty());

    if !get(b"VPN_TYPE")
        .unwrap_or(b"wireguard")
        .eq_ignore_ascii_case(b"wireguard")
    {
        return Err("VPN_TYPE not supported (only 'wireguard')");
    }
    let conf_dir = get(b"WIREGUARD_CONF_DIR")
        .map(|dir| wgconf::load_dir(dir, read_file, list_dir))
        .transpose()?;
    let private_key = get(b"WIREGUARD_PRIVATE_KEY")
        .map(|k| key(k, "WIREGUARD_PRIVATE_KEY is not a valid base64 32-byte key"))
        .transpose()?;
    if private_key.is_none() && conf_dir.is_none() {
        return Err("WIREGUARD_PRIVATE_KEY missing");
    }
    let preshared_key = get(b"WIREGUARD_PRESHARED_KEY")
        .map(|k| {
            key(
                k,
                "WIREGUARD_PRESHARED_KEY is not a valid base64 32-byte key",
            )
        })
        .transpose()?;
    let mtu = get(b"WIREGUARD_MTU")
        .map_or(Some(1420), parse_u64)
        .filter(|m| (576..=65535).contains(m))
        .ok_or("invalid WIREGUARD_MTU")? as u32;
    let endpoint_port = get(b"VPN_ENDPOINT_PORT")
        .map_or(Some(51820), parse_u16)
        .ok_or("invalid VPN_ENDPOINT_PORT")?;
    let address = match get(b"WIREGUARD_ADDRESSES") {
        Some(raw) => parse_cidr(raw).ok_or("invalid WIREGUARD_ADDRESSES (IPv4 CIDR expected)")?,
        None => conf_dir.as_ref().map_or(DEFAULT_ADDRESS, |c| c.address),
    };
    let mode = match &conf_dir {
        Some(c) => ServerMode::PinnedList(c.servers),
        None => server_mode(get, read_file)?,
    };
    let control = parse_bind(get(b"HTTP_CONTROL_SERVER_ADDRESS").unwrap_or(b":8000"))
        .ok_or("invalid HTTP_CONTROL_SERVER_ADDRESS (expected :8000 or ipv4:port)")?;
    let dns_address = get(b"DNS_ADDRESS")
        .map(|d| parse_ipv4(d).ok_or("invalid DNS_ADDRESS (IPv4 expected)"))
        .transpose()?
        .or(conf_dir.and_then(|c| c.dns));

    let mut input_ports: List<u16, { MAX_PORTS + 1 }> =
        ports(get(b"FIREWALL_INPUT_PORTS"), "invalid FIREWALL_INPUT_PORTS")?;
    if input_ports.len() > MAX_PORTS {
        return Err("too many FIREWALL_INPUT_PORTS");
    }
    if !input_ports.as_slice().contains(&control.port) {
        input_ports
            .push(control.port)
            .map_err(|_| "too many FIREWALL_INPUT_PORTS")?;
    }

    let mut outbound_subnets = List::default();
    for item in csv(get(b"FIREWALL_OUTBOUND_SUBNETS")) {
        let subnet =
            parse_cidr(item).ok_or("invalid FIREWALL_OUTBOUND_SUBNETS (IPv4 CIDR expected)")?;
        outbound_subnets
            .push(subnet)
            .map_err(|_| "too many FIREWALL_OUTBOUND_SUBNETS")?;
    }

    let mut outbound_allowlist = List::default();
    for item in csv(get(b"FIREWALL_OUTBOUND_ALLOWLIST")) {
        let destination = parse_destination(item)
            .ok_or("invalid FIREWALL_OUTBOUND_ALLOWLIST (IPv4 address or CIDR, optional :port)")?;
        outbound_allowlist
            .push(destination)
            .map_err(|_| "too many FIREWALL_OUTBOUND_ALLOWLIST entries")?;
    }

    Ok(Config {
        private_key,
        preshared_key,
        mtu,
        endpoint_port,
        address,
        mode,
        outbound_subnets,
        outbound_allowlist,
        input_ports,
        vpn_input_ports: ports(
            get(b"FIREWALL_VPN_INPUT_PORTS"),
            "invalid FIREWALL_VPN_INPUT_PORTS",
        )?,
        dns_address,
        control,
        public_ip_ttl: tuning(get(b"PUBLIC_IP_TTL"), 300),
        healthcheck_interval: tuning(get(b"HEALTHCHECK_INTERVAL"), 15).max(1),
        handshake_stale_seconds: tuning(get(b"HANDSHAKE_STALE_SECONDS"), 150),
        reconnect_fail_threshold: at_least_one(tuning(get(b"RECONNECT_FAIL_THRESHOLD"), 3)),
        rotation_interval_seconds: tuning(get(b"ROTATION_INTERVAL_SECONDS"), 0),
        rotation_max_bytes: tuning(get(b"ROTATION_MAX_BYTES"), 0),
        failover_enabled: !get(b"FAILOVER_ENABLED")
            .is_some_and(|v| v.eq_ignore_ascii_case(b"false")),
        failover_threshold: at_least_one(tuning(get(b"FAILOVER_THRESHOLD"), 4)),
        failover_bad_ttl: tuning(get(b"FAILOVER_BAD_TTL"), 3600),
    })
}

#[derive(Default)]
struct ServerEntry {
    endpoint_ip: Option<[u8; 4]>,
    public_key: Option<[u8; 32]>,
    endpoint_port: Option<u16>,
    preshared_key: Option<[u8; 32]>,
    invalid: bool,
}

impl ServerEntry {
    fn set(&mut self, key: &[u8], value: &Value) {
        let valid = match (key, value) {
            (b"endpoint_ip", Value::String(v)) => {
                self.endpoint_ip = parse_ipv4(v);
                self.endpoint_ip.is_some()
            }
            (b"public_key", Value::String(v)) => {
                self.public_key = decode_key(v).ok();
                self.public_key.is_some()
            }
            (b"preshared_key", Value::String(v)) => {
                self.preshared_key = decode_key(v).ok();
                self.preshared_key.is_some()
            }
            (b"endpoint_port", Value::Number(v)) => {
                self.endpoint_port = parse_u16(v);
                self.endpoint_port.is_some()
            }
            (b"endpoint_port" | b"preshared_key" | b"name", Value::Null) => true,
            (b"name", Value::String(_)) => true,
            _ => false,
        };
        self.invalid |= !valid;
    }

    fn finish(&self) -> Option<PinnedServer> {
        if self.invalid {
            return None;
        }
        Some(PinnedServer {
            endpoint_ip: self.endpoint_ip?,
            public_key: self.public_key?,
            endpoint_port: self.endpoint_port,
            preshared_key: self.preshared_key,
            private_key: None,
        })
    }
}

/// `{"servers": [{"endpoint_ip", "public_key", "endpoint_port"?, "preshared_key"?, "name"?}]}`
pub fn parse_servers_file(content: &[u8]) -> Result<PinnedServers, &'static str> {
    let mut servers = PinnedServers::default();
    let mut entry = ServerEntry::default();
    let mut in_servers = false;
    let mut error = None;
    let mut parser = Parser::new();
    parser
        .feed(content, &mut |event| match event {
            Event::Begin {
                depth: 1,
                key: b"servers",
                container: Container::Array,
            } => in_servers = true,
            Event::End {
                depth: 1,
                container: Container::Array,
            } => in_servers = false,
            Event::Begin {
                depth: 2,
                container: Container::Object,
                ..
            } if in_servers => entry = ServerEntry::default(),
            Event::Value {
                depth: 3,
                key,
                value,
            } if in_servers => entry.set(key, &value),
            Event::End {
                depth: 2,
                container: Container::Object,
            } if in_servers => {
                let pushed = entry.finish().map(|s| servers.push(s));
                match pushed {
                    None => {
                        error.get_or_insert("WIREGUARD_SERVERS_FILE: invalid server entry");
                    }
                    Some(Err(_)) => {
                        error.get_or_insert("WIREGUARD_SERVERS_FILE: too many servers");
                    }
                    Some(Ok(())) => {}
                }
            }
            _ => {}
        })
        .and_then(|()| parser.finish())
        .map_err(|_| "WIREGUARD_SERVERS_FILE: invalid JSON")?;
    if let Some(e) = error {
        return Err(e);
    }
    if servers.is_empty() {
        return Err("WIREGUARD_SERVERS_FILE: no servers listed");
    }
    Ok(servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    type Vars = [(&'static [u8], &'static [u8])];

    fn no_file(_: &[u8], _: &mut [u8]) -> Result<usize, FileError> {
        panic!("unexpected file read")
    }

    fn no_dir(_: &[u8], _: &mut Visit) -> Result<(), &'static str> {
        panic!("unexpected directory listing")
    }

    fn load_from(vars: &Vars) -> Result<Config, &'static str> {
        load(
            |key| vars.iter().find(|(k, _)| *k == key).map(|(_, v)| *v),
            &mut no_file,
            no_dir,
        )
    }

    #[test]
    fn dynamic_mode_with_defaults() {
        let cfg = load_from(&[
            (b"WIREGUARD_PRIVATE_KEY", KEY),
            (b"SERVER_COUNTRIES", b" Netherlands, France"),
        ])
        .expect("valid");
        assert_eq!(cfg.mode.country(), Some(&b"Netherlands"[..]));
        assert_eq!(cfg.control, DEFAULT_BIND);
        assert_eq!(cfg.input_ports.as_slice(), &[8000]);
        assert_eq!(
            (cfg.mtu, cfg.endpoint_port, cfg.address),
            (1420, 51820, ([10, 5, 0, 2], 32))
        );
        assert_eq!(
            (
                cfg.public_ip_ttl,
                cfg.healthcheck_interval,
                cfg.handshake_stale_seconds
            ),
            (300, 15, 150)
        );
        assert_eq!(
            (
                cfg.reconnect_fail_threshold,
                cfg.failover_threshold,
                cfg.failover_bad_ttl
            ),
            (3, 4, 3600)
        );
        assert!(cfg.failover_enabled);
        assert_eq!(cfg.rotation_max_bytes, 0);
    }

    #[test]
    fn pinned_mode_and_firewall_lists() {
        let cfg = load_from(&[
            (b"WIREGUARD_PRIVATE_KEY", KEY),
            (b"VPN_ENDPOINT_IP", b"198.51.100.7"),
            (b"WIREGUARD_PUBLIC_KEY", KEY),
            (b"FIREWALL_INPUT_PORTS", b"8081, 8000"),
            (b"FIREWALL_VPN_INPUT_PORTS", b"51413"),
            (b"FIREWALL_OUTBOUND_SUBNETS", b"192.168.1.0/24,10.0.0.0/8"),
            (b"FAILOVER_ENABLED", b"FALSE"),
            (b"RECONNECT_FAIL_THRESHOLD", b"0"),
            (b"ROTATION_MAX_BYTES", b"1073741824"),
        ])
        .expect("valid");
        assert!(matches!(
            cfg.mode,
            ServerMode::Pinned {
                endpoint_ip: [198, 51, 100, 7],
                ..
            }
        ));
        assert_eq!(cfg.input_ports.as_slice(), &[8081, 8000]);
        assert_eq!(cfg.vpn_input_ports.as_slice(), &[51413]);
        assert_eq!(
            cfg.outbound_subnets.as_slice(),
            &[([192, 168, 1, 0], 24), ([10, 0, 0, 0], 8)]
        );
        assert!(!cfg.failover_enabled);
        assert_eq!(cfg.reconnect_fail_threshold, 1);
        assert_eq!(cfg.rotation_max_bytes, 1 << 30);
    }

    #[test]
    fn outbound_allowlist_forms_are_parsed() {
        let destination = |address, length, port| Destination {
            address,
            length,
            port,
        };
        let cfg = load_from(&[
            (b"WIREGUARD_PRIVATE_KEY", KEY),
            (b"SERVER_COUNTRIES", b"NL"),
            (
                b"FIREWALL_OUTBOUND_ALLOWLIST",
                b"1.1.1.1, 203.0.113.0/24, 198.51.100.7:443, 10.0.0.0/8 : 53",
            ),
        ])
        .expect("valid");
        assert_eq!(
            cfg.outbound_allowlist.as_slice(),
            &[
                destination([1, 1, 1, 1], 32, None),
                destination([203, 0, 113, 0], 24, None),
                destination([198, 51, 100, 7], 32, Some(443)),
                destination([10, 0, 0, 0], 8, Some(53)),
            ]
        );
        let unset = load_from(&[
            (b"WIREGUARD_PRIVATE_KEY", KEY),
            (b"SERVER_COUNTRIES", b"NL"),
        ])
        .expect("valid");
        assert!(unset.outbound_allowlist.as_slice().is_empty());

        let invalid: [&[u8]; 5] = [
            b"1.1.1.1:0",
            b"1.1.1.1:70000",
            b"1.1.1.1/33",
            b"example.com:443",
            b"[2606:4700::1111]:53",
        ];
        for value in invalid {
            assert_eq!(
                load_from(&[
                    (b"WIREGUARD_PRIVATE_KEY", KEY),
                    (b"SERVER_COUNTRIES", b"NL"),
                    (b"FIREWALL_OUTBOUND_ALLOWLIST", value),
                ]),
                Err("invalid FIREWALL_OUTBOUND_ALLOWLIST (IPv4 address or CIDR, optional :port)"),
                "{:?}",
                core::str::from_utf8(value)
            );
        }
        let seventeen: &'static str = "1.1.1.1,".repeat(17).leak();
        assert_eq!(
            load_from(&[
                (b"WIREGUARD_PRIVATE_KEY", KEY),
                (b"SERVER_COUNTRIES", b"NL"),
                (b"FIREWALL_OUTBOUND_ALLOWLIST", seventeen.as_bytes()),
            ]),
            Err("too many FIREWALL_OUTBOUND_ALLOWLIST entries")
        );
    }

    #[test]
    fn control_address_forms_are_parsed() {
        let cases: [(&'static [u8], Option<Bind>); 4] = [
            (
                b":9000",
                Some(Bind {
                    ip: [0; 4],
                    port: 9000,
                }),
            ),
            (
                b"127.0.0.1:8080",
                Some(Bind {
                    ip: [127, 0, 0, 1],
                    port: 8080,
                }),
            ),
            (b"8000", None),
            (b"[::]:8000", None),
        ];
        for (raw, expected) in cases {
            assert_eq!(parse_bind(raw), expected, "{raw:?}");
        }
    }

    #[test]
    fn invalid_config_is_rejected() {
        let cases: [(&Vars, &str); 9] = [
            (&[], "WIREGUARD_PRIVATE_KEY missing"),
            (&[(b"WIREGUARD_PRIVATE_KEY", b"   ")], "WIREGUARD_PRIVATE_KEY missing"),
            (
                &[(b"WIREGUARD_PRIVATE_KEY", b"not-a-valid-wireguard-key")],
                "WIREGUARD_PRIVATE_KEY is not a valid base64 32-byte key",
            ),
            (
                &[(b"WIREGUARD_PRIVATE_KEY", KEY), (b"VPN_TYPE", b"openvpn")],
                "VPN_TYPE not supported (only 'wireguard')",
            ),
            (
                &[
                    (b"WIREGUARD_PRIVATE_KEY", KEY),
                    (b"VPN_SERVICE_PROVIDER", b"mullvad"),
                    (b"SERVER_COUNTRIES", b"x"),
                ],
                "VPN_SERVICE_PROVIDER not supported (only 'nordvpn')",
            ),
            (
                &[
                    (b"WIREGUARD_PRIVATE_KEY", KEY),
                    (b"VPN_SERVICE_PROVIDER", b"ProtonVPN"),
                    (b"SERVER_COUNTRIES", b"Switzerland"),
                ],
                "VPN_SERVICE_PROVIDER 'protonvpn' needs WIREGUARD_CONF_DIR",
            ),
            (
                &[(b"WIREGUARD_PRIVATE_KEY", KEY), (b"SERVER_COUNTRIES", b" , ")],
                "Dynamic mode: SERVER_COUNTRIES required (or provide VPN_ENDPOINT_IP + WIREGUARD_PUBLIC_KEY for pinned mode)",
            ),
            (
                &[
                    (b"WIREGUARD_PRIVATE_KEY", KEY),
                    (b"SERVER_COUNTRIES", b"NL"),
                    (b"FIREWALL_OUTBOUND_SUBNETS", b"fd00::/8"),
                ],
                "invalid FIREWALL_OUTBOUND_SUBNETS (IPv4 CIDR expected)",
            ),
            (
                &[
                    (b"WIREGUARD_PRIVATE_KEY", KEY),
                    (b"SERVER_COUNTRIES", b"NL"),
                    (b"FIREWALL_INPUT_PORTS", b"70000"),
                ],
                "invalid FIREWALL_INPUT_PORTS",
            ),
        ];
        for (vars, expected) in cases {
            assert_eq!(load_from(vars), Err(expected));
        }
    }

    #[test]
    fn servers_file_is_parsed_and_validated() {
        let k = core::str::from_utf8(KEY).expect("ascii");
        let good = std::format!(
            r#"{{"servers":[{{"endpoint_ip":"1.2.3.4","public_key":"{k}","endpoint_port":51821,"name":"nl1"}},{{"endpoint_ip":"5.6.7.8","public_key":"{k}","preshared_key":"{k}"}}]}}"#
        );
        let servers = parse_servers_file(good.as_bytes()).expect("valid");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers.as_slice()[0].endpoint_port, Some(51821));
        assert!(servers.as_slice()[1].preshared_key.is_some());

        let cases: [(&str, &str); 4] = [
            (
                r#"{"servers":[{"endpoint_ip":"1.2.3.4","public_key":"nope"}]}"#,
                "WIREGUARD_SERVERS_FILE: invalid server entry",
            ),
            (
                r#"{"servers":[]}"#,
                "WIREGUARD_SERVERS_FILE: no servers listed",
            ),
            (
                r#"{"servers":[{"endpoint_ip":"1.2.3.4"}]}"#,
                "WIREGUARD_SERVERS_FILE: invalid server entry",
            ),
            (r#"{"servers":["#, "WIREGUARD_SERVERS_FILE: invalid JSON"),
        ];
        for (doc, expected) in cases {
            assert_eq!(
                parse_servers_file(doc.as_bytes()).err(),
                Some(expected),
                "{doc}"
            );
        }
    }

    #[test]
    fn servers_file_is_read_through_the_callback() {
        let k = core::str::from_utf8(KEY).expect("ascii");
        let doc = std::format!(r#"{{"servers":[{{"endpoint_ip":"1.2.3.4","public_key":"{k}"}}]}}"#);
        let cfg = load(
            |key| match key {
                b"WIREGUARD_PRIVATE_KEY" => Some(KEY),
                b"WIREGUARD_SERVERS_FILE" => Some(&b"/servers.json"[..]),
                _ => None,
            },
            &mut |path, buf| {
                assert_eq!(path, b"/servers.json");
                buf[..doc.len()].copy_from_slice(doc.as_bytes());
                Ok(doc.len())
            },
            no_dir,
        )
        .expect("valid");
        assert!(matches!(cfg.mode, ServerMode::PinnedList(s) if s.len() == 1));
    }

    #[test]
    fn conf_dir_supplies_servers_keys_address_and_dns() {
        let k = core::str::from_utf8(KEY).expect("ascii");
        let conf = std::format!(
            "[Interface]\nPrivateKey = {k}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\
             [Peer]\nPublicKey = {k}\nEndpoint = 1.2.3.4:51820\n"
        );
        let load_with = |vars: &Vars| {
            load(
                |key| vars.iter().find(|(k, _)| *k == key).map(|(_, v)| *v),
                &mut |_, buf| {
                    buf[..conf.len()].copy_from_slice(conf.as_bytes());
                    Ok(conf.len())
                },
                |_, visit| visit(b"nl.conf"),
            )
        };

        let cfg = load_with(&[
            (b"VPN_SERVICE_PROVIDER", b"protonvpn"),
            (b"WIREGUARD_CONF_DIR", b"/conf"),
        ])
        .expect("valid");
        assert_eq!(cfg.private_key, None);
        assert_eq!(
            (cfg.address, cfg.dns_address),
            (([10, 2, 0, 2], 32), Some([10, 2, 0, 1]))
        );
        assert!(
            matches!(cfg.mode, ServerMode::PinnedList(s) if s.as_slice()[0].private_key.is_some())
        );

        let cfg = load_with(&[
            (b"WIREGUARD_CONF_DIR", b"/conf"),
            (b"WIREGUARD_ADDRESSES", b"10.9.0.2/32"),
            (b"DNS_ADDRESS", b"9.9.9.9"),
        ])
        .expect("valid");
        assert_eq!(
            (cfg.address, cfg.dns_address),
            (([10, 9, 0, 2], 32), Some([9, 9, 9, 9]))
        );
    }
}
