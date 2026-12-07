use super::batch::{
    Batch, BuildError, Chain, Destination, Encoded, Hook, Ipv4Prefix, Match, Transport, Verdict,
};

pub const KILLSWITCH_TABLE: &[u8] = b"killswitch";
const BOOTSTRAP_TABLE: &[u8] = b"ks_bootstrap";
const NAT_TABLE: &[u8] = b"nat_ks";
const TUNNEL_INTERFACE: &[u8] = b"wg0";

/// Socket mark SAS puts on its own connections (DNS, public IP check, NordVPN API), so
/// an outbound allowlist never blocks them. Setting SO_MARK needs CAP_NET_ADMIN, which
/// the containers sharing the network of SAS do not have.
pub const OWN_TRAFFIC_MARK: u32 = 0x5a5;

/// Room for the largest `full` batch the configuration allows: 33 input ports (32 plus
/// the control server's), 32 VPN input ports, 32 subnets and 16 allowlist entries with
/// a port take 115 076 bytes.
pub const FULL_LIMIT: usize = 113 * 1024;

const LOOPBACK: &[u8] = b"lo";
const DNS_PORT: u16 = 53;
const HTTPS_PORT: u16 = 443;
const NAT_PRIORITY: i32 = 100;
const BOOTSTRAP_PRIORITY: i32 = -10;

/// Drop-by-default ruleset applied before any config is read. Mirrors
/// `tests/fixtures/killswitch.baseline.nft.tmpl`.
pub fn baseline(buf: &mut [u8]) -> Result<Encoded<'_>, BuildError> {
    let mut b = Batch::new(buf);
    put_baseline(&mut b);
    b.finish()
}

/// Replaces `killswitch` with its drop chains and the loopback and
/// established/related accepts that every ruleset starts with.
fn put_baseline(b: &mut Batch) {
    let t = KILLSWITCH_TABLE;
    b.replace_table(t);
    for (name, hook) in [
        (&b"input"[..], Hook::Input),
        (b"output", Hook::Output),
        (b"forward", Hook::Forward),
    ] {
        b.add_filter_chain(
            t,
            &Chain {
                name,
                hook,
                priority: 0,
                policy: Verdict::Drop,
            },
        );
    }
    b.add_rule(
        t,
        b"input",
        &[Match::InputInterface(LOOPBACK)],
        Verdict::Accept,
    );
    b.add_rule(t, b"input", &[Match::EstablishedOrRelated], Verdict::Accept);
    b.add_rule(
        t,
        b"output",
        &[Match::OutputInterface(LOOPBACK)],
        Verdict::Accept,
    );
    b.add_rule(
        t,
        b"output",
        &[Match::EstablishedOrRelated],
        Verdict::Accept,
    );
}

#[derive(Clone, Copy)]
pub struct FullRuleset<'a> {
    pub endpoint: [u8; 4],
    pub endpoint_port: u16,
    pub input_ports: &'a [u16],
    pub vpn_input_ports: &'a [u16],
    pub outbound_subnets: &'a [([u8; 4], u8)],
    /// Empty: anything may leave through the tunnel.
    pub outbound_allowlist: &'a [Destination],
}

/// `oifname "wg0" accept`, or, with an allowlist, one accept per listed destination,
/// plus SAS's own marked sockets when `own_traffic` is set.
fn put_tunnel_egress(b: &mut Batch, chain: &[u8], allowlist: &[Destination], own_traffic: bool) {
    let t = KILLSWITCH_TABLE;
    if allowlist.is_empty() {
        b.add_rule(
            t,
            chain,
            &[Match::OutputInterface(TUNNEL_INTERFACE)],
            Verdict::Accept,
        );
        return;
    }
    if own_traffic {
        b.add_rule(
            t,
            chain,
            &[
                Match::OutputInterface(TUNNEL_INTERFACE),
                Match::Mark(OWN_TRAFFIC_MARK),
            ],
            Verdict::Accept,
        );
    }
    for destination in allowlist {
        let to = Ipv4Prefix {
            address: destination.address,
            length: destination.length,
        };
        match destination.port {
            None => b.add_rule(
                t,
                chain,
                &[
                    Match::OutputInterface(TUNNEL_INTERFACE),
                    Match::DestinationAddress(to),
                ],
                Verdict::Accept,
            ),
            Some(port) => {
                for transport in [Transport::Tcp, Transport::Udp] {
                    b.add_rule(
                        t,
                        chain,
                        &[
                            Match::OutputInterface(TUNNEL_INTERFACE),
                            Match::DestinationAddress(to),
                            Match::DestinationPort(transport, port),
                        ],
                        Verdict::Accept,
                    );
                }
            }
        }
    }
}

/// Full kill switch once the endpoint is known, mirroring `tests/fixtures/killswitch.nft.tmpl`:
/// deletes `ks_bootstrap` if present and replaces `killswitch` and `nat_ks`, in one
/// transaction. Port sets are expanded to one rule per port and protocol.
///
/// Buffer size: 3 220 bytes with no ports and no subnets, plus 736 bytes per input
/// port, 736 per VPN input port and at most 780 per subnet (644 for a byte-aligned
/// prefix). 32 of each take 75 284 bytes. An allowlist adds at most 872 bytes per entry
/// without a port and 2 448 per entry with one, minus 112 once: see `FULL_LIMIT`.
pub fn full<'b>(buf: &'b mut [u8], rules: &FullRuleset) -> Result<Encoded<'b>, BuildError> {
    let t = KILLSWITCH_TABLE;
    let mut b = Batch::new(buf);
    b.add_table(BOOTSTRAP_TABLE);
    b.delete_table(BOOTSTRAP_TABLE);
    put_baseline(&mut b);

    let endpoint = Ipv4Prefix::host(rules.endpoint);
    b.add_rule(
        t,
        b"input",
        &[
            Match::SourceAddress(endpoint),
            Match::SourcePort(Transport::Udp, rules.endpoint_port),
        ],
        Verdict::Accept,
    );
    for transport in [Transport::Tcp, Transport::Udp] {
        for &port in rules.input_ports {
            b.add_rule(
                t,
                b"input",
                &[
                    Match::NotInputInterface(TUNNEL_INTERFACE),
                    Match::DestinationPort(transport, port),
                ],
                Verdict::Accept,
            );
        }
    }
    for transport in [Transport::Tcp, Transport::Udp] {
        for &port in rules.vpn_input_ports {
            b.add_rule(
                t,
                b"input",
                &[
                    Match::InputInterface(TUNNEL_INTERFACE),
                    Match::DestinationPort(transport, port),
                ],
                Verdict::Accept,
            );
        }
    }
    for &(address, length) in rules.outbound_subnets {
        let subnet = Ipv4Prefix { address, length };
        b.add_rule(
            t,
            b"input",
            &[
                Match::NotInputInterface(TUNNEL_INTERFACE),
                Match::SourceAddress(subnet),
            ],
            Verdict::Accept,
        );
    }

    b.add_rule(
        t,
        b"output",
        &[
            Match::DestinationAddress(endpoint),
            Match::DestinationPort(Transport::Udp, rules.endpoint_port),
        ],
        Verdict::Accept,
    );
    put_tunnel_egress(&mut b, b"output", rules.outbound_allowlist, true);
    for &(address, length) in rules.outbound_subnets {
        let subnet = Ipv4Prefix { address, length };
        b.add_rule(
            t,
            b"output",
            &[Match::DestinationAddress(subnet)],
            Verdict::Accept,
        );
    }

    // Forwarded packets come from other hosts, never from SAS itself.
    put_tunnel_egress(&mut b, b"forward", rules.outbound_allowlist, false);
    b.add_rule(
        t,
        b"forward",
        &[Match::InputInterface(TUNNEL_INTERFACE)],
        Verdict::Accept,
    );

    b.replace_table(NAT_TABLE);
    b.add_nat_chain(NAT_TABLE, b"postrouting", Hook::Postrouting, NAT_PRIORITY);
    b.add_masquerade_rule(
        NAT_TABLE,
        b"postrouting",
        &[Match::OutputInterface(TUNNEL_INTERFACE)],
    );
    b.finish()
}

/// Temporary DNS and HTTPS hole used to resolve the server, mirroring
/// `tests/fixtures/killswitch.bootstrap.nft.tmpl`: replaces `killswitch` and `ks_bootstrap`.
/// Without `dns`, port 53 is open to any address. `api_ips` may be empty.
#[derive(Clone, Copy)]
enum DnsHole {
    Any,
    Server([u8; 4]),
    Closed,
}

/// Opens DNS (to `dns`, or to any resolver when `None`) and HTTPS to `api_ips`.
pub fn bootstrap<'b>(
    buf: &'b mut [u8],
    dns: Option<[u8; 4]>,
    api_ips: &[[u8; 4]],
) -> Result<Encoded<'b>, BuildError> {
    let hole = dns.map_or(DnsHole::Any, DnsHole::Server);
    bootstrap_with(buf, hole, api_ips)
}

/// HTTPS to `api_ips` only: rotation reuses cached API IPs and sends no DNS.
pub fn bootstrap_api_only<'b>(
    buf: &'b mut [u8],
    api_ips: &[[u8; 4]],
) -> Result<Encoded<'b>, BuildError> {
    bootstrap_with(buf, DnsHole::Closed, api_ips)
}

fn bootstrap_with<'b>(
    buf: &'b mut [u8],
    dns: DnsHole,
    api_ips: &[[u8; 4]],
) -> Result<Encoded<'b>, BuildError> {
    let mut b = Batch::new(buf);
    put_baseline(&mut b);
    put_bootstrap_rules(&mut b, KILLSWITCH_TABLE, dns, api_ips);

    b.replace_table(BOOTSTRAP_TABLE);
    for (name, hook) in [(&b"output"[..], Hook::Output), (b"input", Hook::Input)] {
        b.add_filter_chain(
            BOOTSTRAP_TABLE,
            &Chain {
                name,
                hook,
                priority: BOOTSTRAP_PRIORITY,
                policy: Verdict::Accept,
            },
        );
    }
    put_bootstrap_rules(&mut b, BOOTSTRAP_TABLE, dns, api_ips);
    b.finish()
}

fn put_bootstrap_rules(b: &mut Batch, table: &[u8], dns: DnsHole, api_ips: &[[u8; 4]]) {
    for transport in [Transport::Udp, Transport::Tcp] {
        let port_in = Match::SourcePort(transport, DNS_PORT);
        let port_out = Match::DestinationPort(transport, DNS_PORT);
        match dns {
            DnsHole::Server(server) => {
                let server = Ipv4Prefix::host(server);
                b.add_rule(
                    table,
                    b"input",
                    &[Match::SourceAddress(server), port_in],
                    Verdict::Accept,
                );
                b.add_rule(
                    table,
                    b"output",
                    &[Match::DestinationAddress(server), port_out],
                    Verdict::Accept,
                );
            }
            DnsHole::Any => {
                b.add_rule(table, b"input", &[port_in], Verdict::Accept);
                b.add_rule(table, b"output", &[port_out], Verdict::Accept);
            }
            DnsHole::Closed => {}
        }
    }
    for &ip in api_ips {
        let api = Ipv4Prefix::host(ip);
        b.add_rule(
            table,
            b"input",
            &[
                Match::SourceAddress(api),
                Match::SourcePort(Transport::Tcp, HTTPS_PORT),
            ],
            Verdict::Accept,
        );
        b.add_rule(
            table,
            b"output",
            &[
                Match::DestinationAddress(api),
                Match::DestinationPort(Transport::Tcp, HTTPS_PORT),
            ],
            Verdict::Accept,
        );
    }
}
