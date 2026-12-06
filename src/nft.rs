use crate::netlink::{self as nl, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REQUEST};
use crate::text::Writer;

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_INET: u8 = 1;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

const NFT_META_MARK: u32 = 3;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFPROTO_IPV4: u8 = 2;
const IPV4_SOURCE_OFFSET: u32 = 12;
const IPV4_DESTINATION_OFFSET: u32 = 16;
const SOURCE_PORT_OFFSET: u32 = 0;
const DESTINATION_PORT_OFFSET: u32 = 2;
const IPV4_ADDRESS_BITS: u8 = 32;
const NFT_CT_STATE: u32 = 0;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const CT_STATE_ESTABLISHED_RELATED: u32 = (1 << 1) | (1 << 2);
const IFNAMSIZ: usize = 16;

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

#[derive(Clone, Copy)]
pub enum Verdict {
    Drop = 0,
    Accept = 1,
}

#[derive(Clone, Copy)]
pub enum Hook {
    Input = 1,
    Forward = 2,
    Output = 3,
    Postrouting = 4,
}

#[derive(Clone, Copy)]
pub enum Transport {
    Tcp = 6,
    Udp = 17,
}

/// IPv4 network in CIDR form; a `length` of 32 matches one address.
#[derive(Clone, Copy)]
pub struct Ipv4Prefix {
    pub address: [u8; 4],
    pub length: u8,
}

impl Ipv4Prefix {
    pub fn host(address: [u8; 4]) -> Self {
        Ipv4Prefix {
            address,
            length: IPV4_ADDRESS_BITS,
        }
    }
}

/// A destination reachable through the tunnel when an allowlist is set. Without a port,
/// every protocol and port of the network is allowed; with one, TCP and UDP to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Destination {
    pub address: [u8; 4],
    pub length: u8,
    pub port: Option<u16>,
}

pub struct Chain<'a> {
    pub name: &'a [u8],
    pub hook: Hook,
    pub priority: i32,
    pub policy: Verdict,
}

pub enum Match<'a> {
    InputInterface(&'a [u8]),
    NotInputInterface(&'a [u8]),
    OutputInterface(&'a [u8]),
    EstablishedOrRelated,
    SourceAddress(Ipv4Prefix),
    DestinationAddress(Ipv4Prefix),
    SourcePort(Transport, u16),
    DestinationPort(Transport, u16),
    Mark(u32),
}

#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    BufferTooSmall,
    InterfaceNameTooLong,
    PrefixLengthTooLong,
}

/// One atomic nftables transaction: the kernel applies every message or none.
pub struct Batch<'a> {
    w: Writer<'a>,
    seq: u32,
    acked_messages: u32,
    first_acked_seq: u32,
    error: Option<BuildError>,
}

pub struct Encoded<'a> {
    pub bytes: &'a [u8],
    pub acked_messages: u32,
    /// Sequence numbers of the acked messages: `first_acked_seq..first_acked_seq + acked_messages`.
    pub first_acked_seq: u32,
}

impl<'a> Batch<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        let mut batch = Batch {
            w: Writer::new(buf),
            seq: 0,
            acked_messages: 0,
            first_acked_seq: 0,
            error: None,
        };
        batch.control_message(NFNL_MSG_BATCH_BEGIN);
        batch.first_acked_seq = batch.seq + 1;
        batch
    }

    fn control_message(&mut self, kind: u16) {
        self.seq += 1;
        let m = nl::begin_message(&mut self.w, kind, NLM_F_REQUEST, self.seq);
        self.w.put(&[NFPROTO_UNSPEC, 0]);
        self.w.put(&NFNL_SUBSYS_NFTABLES.to_be_bytes());
        nl::end_message(&mut self.w, m);
    }

    fn begin(&mut self, msg: u16, extra_flags: u16) -> usize {
        self.seq += 1;
        self.acked_messages += 1;
        let kind = (NFNL_SUBSYS_NFTABLES << 8) | msg;
        let m = nl::begin_message(
            &mut self.w,
            kind,
            NLM_F_REQUEST | NLM_F_ACK | extra_flags,
            self.seq,
        );
        self.w.put(&[NFPROTO_INET, 0, 0, 0]);
        m
    }

    pub fn add_table(&mut self, name: &[u8]) {
        let m = self.begin(NFT_MSG_NEWTABLE, NLM_F_CREATE);
        nl::attr_cstr(&mut self.w, NFTA_TABLE_NAME, name);
        nl::attr_u32_be(&mut self.w, NFTA_TABLE_FLAGS, 0);
        nl::end_message(&mut self.w, m);
    }

    pub fn delete_table(&mut self, name: &[u8]) {
        let m = self.begin(NFT_MSG_DELTABLE, 0);
        nl::attr_cstr(&mut self.w, NFTA_TABLE_NAME, name);
        nl::end_message(&mut self.w, m);
    }

    /// `add` + `delete` + `add`: replaces the table in the same transaction whether
    /// or not it existed, so there is never a moment without it.
    pub fn replace_table(&mut self, name: &[u8]) {
        self.add_table(name);
        self.delete_table(name);
        self.add_table(name);
    }

    pub fn add_filter_chain(&mut self, table: &[u8], chain: &Chain) {
        let m = self.begin(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_TABLE, table);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_NAME, chain.name);
        nl::attr_u32_be(&mut self.w, NFTA_CHAIN_POLICY, chain.policy as u32);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_TYPE, b"filter");
        self.put_hook(chain.hook, chain.priority);
        nl::end_message(&mut self.w, m);
    }

    /// NAT chains take no policy: `nft` sends none and the kernel rejects one.
    pub fn add_nat_chain(&mut self, table: &[u8], name: &[u8], hook: Hook, priority: i32) {
        let m = self.begin(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_TABLE, table);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_NAME, name);
        nl::attr_cstr(&mut self.w, NFTA_CHAIN_TYPE, b"nat");
        self.put_hook(hook, priority);
        nl::end_message(&mut self.w, m);
    }

    fn put_hook(&mut self, hook: Hook, priority: i32) {
        let nest = nl::begin_nest(&mut self.w, NFTA_CHAIN_HOOK);
        nl::attr_u32_be(&mut self.w, NFTA_HOOK_HOOKNUM, hook as u32);
        nl::attr_u32_be(&mut self.w, NFTA_HOOK_PRIORITY, priority as u32);
        nl::end_nest(&mut self.w, nest);
    }

    pub fn add_rule(&mut self, table: &[u8], chain: &[u8], matches: &[Match], verdict: Verdict) {
        let (m, exprs) = self.begin_rule(table, chain, matches);
        self.put_verdict(verdict);
        self.end_rule(m, exprs);
    }

    pub fn add_masquerade_rule(&mut self, table: &[u8], chain: &[u8], matches: &[Match]) {
        let (m, exprs) = self.begin_rule(table, chain, matches);
        let e = self.begin_expr(b"masq");
        self.end_expr(e);
        self.end_rule(m, exprs);
    }

    fn begin_rule(&mut self, table: &[u8], chain: &[u8], matches: &[Match]) -> (usize, usize) {
        let m = self.begin(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND);
        nl::attr_cstr(&mut self.w, NFTA_RULE_TABLE, table);
        nl::attr_cstr(&mut self.w, NFTA_RULE_CHAIN, chain);
        let exprs = nl::begin_nest(&mut self.w, NFTA_RULE_EXPRESSIONS);
        for matcher in matches {
            self.put_match(matcher);
        }
        (m, exprs)
    }

    fn end_rule(&mut self, message: usize, exprs: usize) {
        nl::end_nest(&mut self.w, exprs);
        nl::end_message(&mut self.w, message);
    }

    fn put_match(&mut self, matcher: &Match) {
        match matcher {
            Match::InputInterface(name) => {
                self.put_interface_match(NFT_META_IIFNAME, NFT_CMP_EQ, name)
            }
            Match::NotInputInterface(name) => {
                self.put_interface_match(NFT_META_IIFNAME, NFT_CMP_NEQ, name)
            }
            Match::OutputInterface(name) => {
                self.put_interface_match(NFT_META_OIFNAME, NFT_CMP_EQ, name)
            }
            Match::EstablishedOrRelated => {
                let e = self.begin_expr(b"ct");
                nl::attr_u32_be(&mut self.w, NFTA_CT_KEY, NFT_CT_STATE);
                nl::attr_u32_be(&mut self.w, NFTA_CT_DREG, NFT_REG_1);
                self.end_expr(e);

                self.put_bitwise(
                    &CT_STATE_ESTABLISHED_RELATED.to_ne_bytes(),
                    &0u32.to_ne_bytes(),
                );
                self.put_cmp(NFT_CMP_NEQ, &0u32.to_ne_bytes());
            }
            Match::SourceAddress(prefix) => self.put_ipv4_match(IPV4_SOURCE_OFFSET, prefix),
            Match::DestinationAddress(prefix) => {
                self.put_ipv4_match(IPV4_DESTINATION_OFFSET, prefix)
            }
            Match::SourcePort(transport, port) => {
                self.put_port_match(*transport, SOURCE_PORT_OFFSET, *port)
            }
            Match::DestinationPort(transport, port) => {
                self.put_port_match(*transport, DESTINATION_PORT_OFFSET, *port)
            }
            Match::Mark(mark) => {
                self.put_meta(NFT_META_MARK);
                self.put_cmp(NFT_CMP_EQ, &mark.to_ne_bytes());
            }
        }
    }

    /// Same encoding as `nft` 1.0: a byte-aligned prefix loads and compares only
    /// its leading bytes; any other length, /0 included, masks all four bytes.
    /// Host bits are cleared, as `nft` does for `10.1.2.3/8`.
    fn put_ipv4_match(&mut self, offset: u32, prefix: &Ipv4Prefix) {
        if prefix.length > IPV4_ADDRESS_BITS {
            self.error = Some(BuildError::PrefixLengthTooLong);
            return;
        }
        self.put_meta(NFT_META_NFPROTO);
        self.put_cmp(NFT_CMP_EQ, &[NFPROTO_IPV4]);
        if prefix.length > 0 && prefix.length.is_multiple_of(8) {
            let bytes = usize::from(prefix.length / 8);
            self.put_payload(NFT_PAYLOAD_NETWORK_HEADER, offset, bytes as u32);
            self.put_cmp(NFT_CMP_EQ, &prefix.address[..bytes]);
            return;
        }
        let address = prefix.address.len() as u32;
        self.put_payload(NFT_PAYLOAD_NETWORK_HEADER, offset, address);
        let mask = u32::MAX
            .checked_shl(u32::from(IPV4_ADDRESS_BITS - prefix.length))
            .unwrap_or(0);
        self.put_bitwise(&mask.to_be_bytes(), &[0; 4]);
        let network = u32::from_be_bytes(prefix.address) & mask;
        self.put_cmp(NFT_CMP_EQ, &network.to_be_bytes());
    }

    fn put_port_match(&mut self, transport: Transport, offset: u32, port: u16) {
        self.put_meta(NFT_META_L4PROTO);
        self.put_cmp(NFT_CMP_EQ, &[transport as u8]);
        self.put_payload(NFT_PAYLOAD_TRANSPORT_HEADER, offset, 2);
        self.put_cmp(NFT_CMP_EQ, &port.to_be_bytes());
    }

    fn put_meta(&mut self, key: u32) {
        let e = self.begin_expr(b"meta");
        nl::attr_u32_be(&mut self.w, NFTA_META_KEY, key);
        nl::attr_u32_be(&mut self.w, NFTA_META_DREG, NFT_REG_1);
        self.end_expr(e);
    }

    fn put_payload(&mut self, base: u32, offset: u32, len: u32) {
        let e = self.begin_expr(b"payload");
        nl::attr_u32_be(&mut self.w, NFTA_PAYLOAD_DREG, NFT_REG_1);
        nl::attr_u32_be(&mut self.w, NFTA_PAYLOAD_BASE, base);
        nl::attr_u32_be(&mut self.w, NFTA_PAYLOAD_OFFSET, offset);
        nl::attr_u32_be(&mut self.w, NFTA_PAYLOAD_LEN, len);
        self.end_expr(e);
    }

    fn put_bitwise(&mut self, mask: &[u8], xor: &[u8]) {
        let e = self.begin_expr(b"bitwise");
        nl::attr_u32_be(&mut self.w, NFTA_BITWISE_SREG, NFT_REG_1);
        nl::attr_u32_be(&mut self.w, NFTA_BITWISE_DREG, NFT_REG_1);
        nl::attr_u32_be(&mut self.w, NFTA_BITWISE_LEN, mask.len() as u32);
        self.put_data_value(NFTA_BITWISE_MASK, mask);
        self.put_data_value(NFTA_BITWISE_XOR, xor);
        self.end_expr(e);
    }

    fn put_interface_match(&mut self, key: u32, op: u32, name: &[u8]) {
        if name.len() >= IFNAMSIZ {
            self.error = Some(BuildError::InterfaceNameTooLong);
            return;
        }
        self.put_meta(key);
        let mut padded = [0u8; IFNAMSIZ];
        padded[..name.len()].copy_from_slice(name);
        self.put_cmp(op, &padded);
    }

    fn put_cmp(&mut self, op: u32, value: &[u8]) {
        let e = self.begin_expr(b"cmp");
        nl::attr_u32_be(&mut self.w, NFTA_CMP_SREG, NFT_REG_1);
        nl::attr_u32_be(&mut self.w, NFTA_CMP_OP, op);
        self.put_data_value(NFTA_CMP_DATA, value);
        self.end_expr(e);
    }

    fn put_verdict(&mut self, verdict: Verdict) {
        let e = self.begin_expr(b"immediate");
        nl::attr_u32_be(&mut self.w, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        let data = nl::begin_nest(&mut self.w, NFTA_IMMEDIATE_DATA);
        let code = nl::begin_nest(&mut self.w, NFTA_DATA_VERDICT);
        nl::attr_u32_be(&mut self.w, NFTA_VERDICT_CODE, verdict as u32);
        nl::end_nest(&mut self.w, code);
        nl::end_nest(&mut self.w, data);
        self.end_expr(e);
    }

    fn put_data_value(&mut self, kind: u16, value: &[u8]) {
        let n = nl::begin_nest(&mut self.w, kind);
        nl::attr(&mut self.w, NFTA_DATA_VALUE, value);
        nl::end_nest(&mut self.w, n);
    }

    fn begin_expr(&mut self, name: &[u8]) -> (usize, usize) {
        let elem = nl::begin_nest(&mut self.w, NFTA_LIST_ELEM);
        nl::attr_cstr(&mut self.w, NFTA_EXPR_NAME, name);
        let data = nl::begin_nest(&mut self.w, NFTA_EXPR_DATA);
        (elem, data)
    }

    fn end_expr(&mut self, (elem, data): (usize, usize)) {
        nl::end_nest(&mut self.w, data);
        nl::end_nest(&mut self.w, elem);
    }

    pub fn finish(mut self) -> Result<Encoded<'a>, BuildError> {
        self.control_message(NFNL_MSG_BATCH_END);
        if let Some(e) = self.error {
            return Err(e);
        }
        let acked_messages = self.acked_messages;
        let bytes = self.w.finish().ok_or(BuildError::BufferTooSmall)?;
        Ok(Encoded {
            bytes,
            acked_messages,
            first_acked_seq: self.first_acked_seq,
        })
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::messages;

    fn collect<const N: usize>(
        bytes: &[u8],
        f: impl Fn(&crate::netlink::Message) -> usize,
    ) -> [usize; N] {
        let mut out = [0usize; N];
        let mut count = 0;
        for m in messages(bytes) {
            assert!(count < N, "more than {N} messages");
            out[count] = f(&m);
            count += 1;
        }
        assert_eq!(count, N);
        out
    }

    #[test]
    fn baseline_has_expected_message_sequence() {
        let mut buf = [0u8; 4096];
        let encoded = baseline(&mut buf).expect("baseline fits");
        let t = |m: u16| usize::from((NFNL_SUBSYS_NFTABLES << 8) | m);
        let begin = usize::from(NFNL_MSG_BATCH_BEGIN);
        let end = usize::from(NFNL_MSG_BATCH_END);
        let (table, del, chain, rule) = (
            t(NFT_MSG_NEWTABLE),
            t(NFT_MSG_DELTABLE),
            t(NFT_MSG_NEWCHAIN),
            t(NFT_MSG_NEWRULE),
        );
        let kinds = collect::<12>(encoded.bytes, |m| usize::from(m.kind));
        assert_eq!(
            kinds,
            [begin, table, del, table, chain, chain, chain, rule, rule, rule, rule, end]
        );
        assert_eq!(encoded.acked_messages, 10);
        let seqs = collect::<12>(encoded.bytes, |m| m.seq as usize);
        let first = encoded.first_acked_seq as usize;
        assert_eq!(
            &seqs[1..11],
            &core::array::from_fn::<usize, 10, _>(|i| first + i)
        );
    }

    #[test]
    fn message_sizes_match_nft_reference_capture() {
        let mut buf = [0u8; 4096];
        let encoded = baseline(&mut buf).expect("baseline fits");
        let sizes = collect::<12>(encoded.bytes, |m| m.payload.len() + 16);
        assert_eq!(sizes, [20, 44, 36, 44, 88, 88, 88, 192, 244, 192, 244, 20]);
    }

    #[test]
    fn interface_name_too_long_is_rejected() {
        let mut buf = [0u8; 4096];
        let mut b = Batch::new(&mut buf);
        b.add_rule(
            KILLSWITCH_TABLE,
            b"input",
            &[Match::InputInterface(b"sixteen-chars-xx")],
            Verdict::Accept,
        );
        assert_eq!(b.finish().err(), Some(BuildError::InterfaceNameTooLong));
    }

    #[test]
    fn small_buffer_is_reported_not_truncated() {
        let mut buf = [0u8; 100];
        assert_eq!(baseline(&mut buf).err(), Some(BuildError::BufferTooSmall));
    }

    /// Payloads `nft --debug=mnl` 1.0.9 sent for `golden_batch`, captured on a
    /// little-endian host: only attribute lengths and types are host order.
    const NFT_GOLDEN_PAYLOADS: [&str; 17] = [
        "0100000006000100740000000800020000000000",
        "0100000006000100740000000800020000000000",
        "0100000006000100740000000b0003006f7574707574000008000500000000010b00070066696c746572000014000480080001000000000308000200fffffff6",
        "0100000006000100740000000b0002006f757470757400009401048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000001008000400000000042c00018008000100636d700020000280080001000000000108000200000000000c000380080001000102030424000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010011000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000208000400000000022c00018008000100636d700020000280080001000000000108000200000000000c00038006000100ca6c0000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f757470757400009401048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000000c08000400000000042c00018008000100636d700020000280080001000000000108000200000000000c000380080001000102030424000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010011000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000008000400000000022c00018008000100636d700020000280080001000000000108000200000000000c00038006000100ca6c0000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f75747075740000e400048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000001008000400000000012c00018008000100636d700020000280080001000000000108000200000000000c000380050001000a000000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f75747075740000e400048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000000c08000400000000032c00018008000100636d700020000280080001000000000108000200000000000c00038007000100c0a80100300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f757470757400002801048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f616400240002800800010000000001080002000000000108000300000000100800040000000004440001800c0001006269747769736500340002800800010000000001080002000000000108000300000000040c00048008000100fff000000c00058008000100000000002c00018008000100636d700020000280080001000000000108000200000000000c00038008000100ac100000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f757470757400002801048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000000c0800040000000004440001800c0001006269747769736500340002800800010000000001080002000000000108000300000000040c00048008000100000000000c00058008000100000000002c00018008000100636d700020000280080001000000000108000200000000000c0003800800010000000000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f75747075740000e400048024000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010006000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000208000400000000022c00018008000100636d700020000280080001000000000108000200000000000c0003800600010001bb0000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f75747075740000e400048024000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010011000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000008000400000000022c00018008000100636d700020000280080001000000000108000200000000000c0003800600010000350000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f757470757400004001048024000180090001006d6574610000000014000280080002000000000608000100000000013800018008000100636d70002c0002800800010000000001080002000000000018000380140001007767300000000000000000000000000024000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010006000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000208000400000000022c00018008000100636d700020000280080001000000000108000200000000000c000380060001001f900000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "0100000006000100740000000b0002006f757470757400009401048024000180090001006d6574610000000014000280080002000000000f08000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000340001800c0001007061796c6f6164002400028008000100000000010800020000000001080003000000001008000400000000042c00018008000100636d700020000280080001000000000108000200000000000c000380080001000909090924000180090001006d6574610000000014000280080002000000001008000100000000012c00018008000100636d700020000280080001000000000108000200000000000c0003800500010006000000340001800c0001007061796c6f6164002400028008000100000000010800020000000002080003000000000208000400000000022c00018008000100636d700020000280080001000000000108000200000000000c0003800600010000350000300001800e000100696d6d6564696174650000001c0002800800010000000000100002800c0002800800010000000001",
        "01000000060001006e0000000800020000000000",
        "01000000060001006e0000000800020000000000",
        "01000000060001006e00000010000300706f7374726f7574696e6700080007006e6174001400048008000100000000040800020000000064",
        "01000000060001006e00000010000200706f7374726f7574696e67007400048024000180090001006d6574610000000014000280080002000000000708000100000000013800018008000100636d70002c0002800800010000000001080002000000000018000380140001007767300000000000000000000000000014000180090001006d6173710000000004000280",
    ];

    fn golden_batch(buf: &mut [u8]) -> Encoded<'_> {
        let (t, chain) = (&b"t"[..], &b"output"[..]);
        let host = Ipv4Prefix::host([1, 2, 3, 4]);
        let rules: [&[Match]; 10] = [
            &[
                Match::DestinationAddress(host),
                Match::DestinationPort(Transport::Udp, 51820),
            ],
            &[
                Match::SourceAddress(host),
                Match::SourcePort(Transport::Udp, 51820),
            ],
            &[Match::DestinationAddress(Ipv4Prefix {
                address: [10, 0, 0, 0],
                length: 8,
            })],
            &[Match::SourceAddress(Ipv4Prefix {
                address: [192, 168, 1, 0],
                length: 24,
            })],
            &[Match::DestinationAddress(Ipv4Prefix {
                address: [172, 16, 0, 0],
                length: 12,
            })],
            &[Match::SourceAddress(Ipv4Prefix {
                address: [0, 0, 0, 0],
                length: 0,
            })],
            &[Match::DestinationPort(Transport::Tcp, 443)],
            &[Match::SourcePort(Transport::Udp, 53)],
            &[
                Match::InputInterface(b"wg0"),
                Match::DestinationPort(Transport::Tcp, 8080),
            ],
            &[
                Match::DestinationAddress(Ipv4Prefix::host([9, 9, 9, 9])),
                Match::DestinationPort(Transport::Tcp, 53),
            ],
        ];
        let mut b = Batch::new(buf);
        b.add_table(t);
        b.add_table(t);
        b.add_filter_chain(
            t,
            &Chain {
                name: chain,
                hook: Hook::Output,
                priority: -10,
                policy: Verdict::Accept,
            },
        );
        for matches in rules {
            b.add_rule(t, chain, matches, Verdict::Accept);
        }
        b.add_table(b"n");
        b.add_table(b"n");
        b.add_nat_chain(b"n", b"postrouting", Hook::Postrouting, 100);
        b.add_masquerade_rule(b"n", b"postrouting", &[Match::OutputInterface(b"wg0")]);
        b.finish().expect("golden batch fits")
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn payloads_match_nft_golden_capture() {
        let mut buf = [0u8; 8192];
        let encoded = golden_batch(&mut buf);
        let payloads: Vec<&[u8]> = messages(encoded.bytes).map(|m| m.payload).collect();
        assert_eq!(payloads.len(), NFT_GOLDEN_PAYLOADS.len() + 2);
        for (index, (ours, golden)) in payloads[1..payloads.len() - 1]
            .iter()
            .zip(NFT_GOLDEN_PAYLOADS)
            .enumerate()
        {
            assert_eq!(ours, &decode_hex(golden).as_slice(), "message {index}");
        }
    }

    type PrefixCase = (u8, [u8; 4], &'static [u8], Option<[u8; 4]>);

    #[test]
    fn prefix_encoding_follows_nft() {
        let cases: [PrefixCase; 7] = [
            (32, [1, 2, 3, 4], &[1, 2, 3, 4], None),
            (24, [192, 168, 1, 77], &[192, 168, 1], None),
            (16, [10, 9, 0, 0], &[10, 9], None),
            (8, [10, 1, 2, 3], &[10], None),
            (
                12,
                [172, 31, 0, 1],
                &[172, 16, 0, 0],
                Some([0xff, 0xf0, 0, 0]),
            ),
            (
                17,
                [10, 1, 255, 0],
                &[10, 1, 128, 0],
                Some([0xff, 0xff, 0x80, 0]),
            ),
            (0, [8, 8, 8, 8], &[0, 0, 0, 0], Some([0, 0, 0, 0])),
        ];
        for (length, address, compared, mask) in cases {
            let mut buf = [0u8; 1024];
            let mut b = Batch::new(&mut buf);
            b.add_rule(
                b"t",
                b"c",
                &[Match::DestinationAddress(Ipv4Prefix { address, length })],
                Verdict::Accept,
            );
            let encoded = b.finish().expect("rule fits");
            let rule = messages(encoded.bytes)
                .nth(1)
                .expect("rule message")
                .payload;
            let contains = |needle: &[u8]| rule.windows(needle.len()).any(|w| w == needle);
            let mut cmp_value = vec![(4 + compared.len()) as u8, 0, 1, 0];
            cmp_value.extend_from_slice(compared);
            assert!(contains(&cmp_value), "/{length} compares {compared:?}");
            assert_eq!(contains(b"bitwise\0"), mask.is_some(), "/{length} bitwise");
            if let Some(mask) = mask {
                assert!(contains(&[8, 0, 1, 0, mask[0], mask[1], mask[2], mask[3]]));
            }
        }
    }

    #[test]
    fn prefix_longer_than_32_is_rejected() {
        let mut buf = [0u8; 16384];
        let subnets = [([10, 0, 0, 0], 33)];
        let rules = FullRuleset {
            endpoint: [1, 2, 3, 4],
            endpoint_port: 51820,
            input_ports: &[],
            vpn_input_ports: &[],
            outbound_subnets: &subnets,
            outbound_allowlist: &[],
        };
        assert_eq!(
            full(&mut buf, &rules).err(),
            Some(BuildError::PrefixLengthTooLong)
        );
    }

    fn full_size(input: usize, vpn: usize, subnets: usize, buf: &mut [u8]) -> usize {
        let ports: Vec<u16> = (0..64).map(|i| 1000 + i).collect();
        let nets: Vec<([u8; 4], u8)> = (0..64).map(|i| ([10, i as u8, 0, 0], 12)).collect();
        let rules = FullRuleset {
            endpoint: [1, 2, 3, 4],
            endpoint_port: 51820,
            input_ports: &ports[..input],
            vpn_input_ports: &ports[..vpn],
            outbound_subnets: &nets[..subnets],
            outbound_allowlist: &[],
        };
        full(buf, &rules).expect("full ruleset fits").bytes.len()
    }

    #[test]
    fn full_size_matches_documented_figures() {
        let mut buf = vec![0u8; 1 << 17];
        let empty = full_size(0, 0, 0, &mut buf);
        let cases = [
            ((1, 0, 0), 736),
            ((0, 1, 0), 736),
            ((0, 0, 1), 780),
            ((32, 32, 32), 32 * (736 + 736 + 780)),
        ];
        assert_eq!(empty, 3220);
        for ((input, vpn, subnets), extra) in cases {
            assert_eq!(full_size(input, vpn, subnets, &mut buf), empty + extra);
        }
    }

    #[test]
    fn full_with_32_of_each_needs_more_than_16_kib() {
        let mut fits = vec![0u8; 74 * 1024];
        assert_eq!(full_size(32, 32, 32, &mut fits), 75_284);
        let mut small = [0u8; 16 * 1024];
        let rules = FullRuleset {
            endpoint: [1, 2, 3, 4],
            endpoint_port: 51820,
            input_ports: &[1; 32],
            vpn_input_ports: &[2; 32],
            outbound_subnets: &[([10, 0, 0, 0], 8); 32],
            outbound_allowlist: &[],
        };
        assert_eq!(
            full(&mut small, &rules).err(),
            Some(BuildError::BufferTooSmall)
        );
    }

    #[test]
    fn largest_configuration_fits_full_limit() {
        use crate::config::{MAX_ALLOWLIST, MAX_PORTS, MAX_SUBNETS};
        // The control server port comes on top of MAX_PORTS input ports.
        let input: Vec<u16> = (0..=MAX_PORTS as u16).map(|i| 1000 + i).collect();
        let ports = &input[..MAX_PORTS];
        let nets: Vec<([u8; 4], u8)> = (0..MAX_SUBNETS)
            .map(|i| ([10, i as u8, 0, 0], 12))
            .collect();
        let destination = |port| Destination {
            address: [203, 0, 113, 0],
            length: 12,
            port,
        };
        let size = |allowlist: &[Destination]| {
            let mut buf = vec![0u8; FULL_LIMIT];
            let rules = FullRuleset {
                endpoint: [1, 2, 3, 4],
                endpoint_port: 51820,
                input_ports: &input,
                vpn_input_ports: ports,
                outbound_subnets: &nets,
                outbound_allowlist: allowlist,
            };
            full(&mut buf, &rules).expect("fits FULL_LIMIT").bytes.len()
        };
        let base = size(&[]);
        assert_eq!(base, 76_020);
        assert_eq!(size(&[destination(None)]), base + 872 - 112);
        assert_eq!(size(&[destination(Some(443))]), base + 2448 - 112);
        let largest = size(&[destination(Some(443)); MAX_ALLOWLIST]);
        assert_eq!(largest, 115_076);
        assert!(largest <= FULL_LIMIT);
    }

    #[test]
    fn full_and_bootstrap_message_sequences() {
        let t = |m: u16| (NFNL_SUBSYS_NFTABLES << 8) | m;
        let (table, del, chain, rule) = (
            t(NFT_MSG_NEWTABLE),
            t(NFT_MSG_DELTABLE),
            t(NFT_MSG_NEWCHAIN),
            t(NFT_MSG_NEWRULE),
        );
        let mut full_buf = [0u8; 8192];
        let full_rules = FullRuleset {
            endpoint: [1, 2, 3, 4],
            endpoint_port: 51820,
            input_ports: &[],
            vpn_input_ports: &[],
            outbound_subnets: &[],
            outbound_allowlist: &[],
        };
        let mut bootstrap_buf = [0u8; 8192];
        let mut expected_full = vec![table, del, table, del, table, chain, chain, chain];
        expected_full.extend([rule; 4 + 2 + 1 + 2]);
        expected_full.extend([table, del, table, chain, rule]);
        let mut expected_bootstrap = vec![table, del, table, chain, chain, chain];
        expected_bootstrap.extend([rule; 4 + 4 + 2]);
        expected_bootstrap.extend([table, del, table, chain, chain]);
        expected_bootstrap.extend([rule; 4 + 2]);
        let cases = [
            (full(&mut full_buf, &full_rules), expected_full),
            (
                bootstrap(&mut bootstrap_buf, Some([9, 9, 9, 9]), &[[5, 6, 7, 8]]),
                expected_bootstrap,
            ),
        ];
        for (encoded, expected) in cases {
            let encoded = encoded.expect("ruleset fits");
            let kinds: Vec<u16> = messages(encoded.bytes).map(|m| m.kind).collect();
            assert_eq!(kinds.first(), Some(&NFNL_MSG_BATCH_BEGIN));
            assert_eq!(kinds.last(), Some(&NFNL_MSG_BATCH_END));
            assert_eq!(&kinds[1..kinds.len() - 1], expected.as_slice());
            assert_eq!(encoded.acked_messages as usize, expected.len());
        }
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod kernel_tests {
    use super::*;
    use std::io::{ErrorKind, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const ENDPOINT: [u8; 4] = [192, 0, 2, 10];
    const ENDPOINT_PORT: u16 = 51820;

    fn nft(args: &[&str], script: Option<&str>) -> String {
        let mut child = Command::new("nft")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("nft is installed");
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin
            .write_all(script.unwrap_or("").as_bytes())
            .expect("write nft script");
        drop(stdin);
        let out = child.wait_with_output().expect("nft runs");
        assert!(
            out.status.success(),
            "nft {args:?} failed: {}\n{}",
            String::from_utf8_lossy(&out.stderr),
            script.unwrap_or("")
        );
        String::from_utf8(out.stdout).expect("utf-8 output")
    }

    fn reset() {
        nft(&["flush", "ruleset"], None);
    }

    fn list() -> String {
        nft(&["list", "ruleset"], None)
    }

    fn apply_ours(encoded: Result<Encoded<'_>, BuildError>) {
        let encoded = encoded.expect("ruleset fits");
        crate::linux::killswitch::apply(&encoded).expect("kernel accepts the batch");
    }

    fn template(name: &str) -> String {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    fn ip(address: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(address)
    }

    fn rule_lines(lines: impl IntoIterator<Item = String>) -> String {
        lines
            .into_iter()
            .map(|line| format!("        {line}\n"))
            .collect()
    }

    fn expanded_full(rules: &FullRuleset) -> String {
        let ports = |prefix: &str, ports: &[u16]| {
            rule_lines(["tcp", "udp"].into_iter().flat_map(|proto| {
                ports
                    .iter()
                    .map(move |p| format!("{prefix}{proto} dport {p} accept"))
            }))
        };
        let subnets = |prefix: &str, direction: &str| {
            rule_lines(rules.outbound_subnets.iter().map(|&(address, length)| {
                format!("{prefix}ip {direction} {}/{length} accept", ip(address))
            }))
        };
        template("killswitch.nft.tmpl")
            .replace("__ENDPOINT_IP__", &ip(rules.endpoint).to_string())
            .replace("__EP_PORT__", &rules.endpoint_port.to_string())
            .replace(
                "__VPN_INPUT_PORTS_RULE__",
                &ports("iifname \"wg0\" ", rules.vpn_input_ports),
            )
            .replace(
                "__INPUT_PORTS_RULE__",
                &ports("iifname != \"wg0\" ", rules.input_ports),
            )
            .replace(
                "__SUBNET_IN_RULE__",
                &subnets("iifname != \"wg0\" ", "saddr"),
            )
            .replace("__SUBNET_OUT_RULE__", &subnets("", "daddr"))
    }

    fn expanded_bootstrap(dns: Option<[u8; 4]>, api_ips: &[[u8; 4]]) -> String {
        let dns_rules = |address: &str, port: &str| {
            let filter = match dns {
                Some(server) => format!("ip {address} {} ", ip(server)),
                None => String::new(),
            };
            rule_lines(
                ["udp", "tcp"]
                    .into_iter()
                    .map(|proto| format!("{filter}{proto} {port} 53 accept")),
            )
        };
        let https_rules = |address: &str, port: &str| {
            rule_lines(
                api_ips
                    .iter()
                    .map(|&api| format!("ip {address} {} tcp {port} 443 accept", ip(api))),
            )
        };
        template("killswitch.bootstrap.nft.tmpl")
            .replace("__DNS_RULES_IN__", &dns_rules("saddr", "sport"))
            .replace("__DNS_RULES_OUT__", &dns_rules("daddr", "dport"))
            .replace("__HTTPS_RULES_IN__", &https_rules("saddr", "sport"))
            .replace("__HTTPS_RULES_OUT__", &https_rules("daddr", "dport"))
    }

    fn full_cases() -> [FullRuleset<'static>; 3] {
        [
            FullRuleset {
                endpoint: ENDPOINT,
                endpoint_port: ENDPOINT_PORT,
                input_ports: &[],
                vpn_input_ports: &[],
                outbound_subnets: &[],
                outbound_allowlist: &[],
            },
            FullRuleset {
                endpoint: [203, 0, 113, 7],
                endpoint_port: 1194,
                input_ports: &[8000, 8081],
                vpn_input_ports: &[6881, 51413],
                outbound_subnets: &[],
                outbound_allowlist: &[],
            },
            FullRuleset {
                endpoint: ENDPOINT,
                endpoint_port: ENDPOINT_PORT,
                input_ports: &[8080],
                vpn_input_ports: &[],
                outbound_subnets: &[
                    ([192, 168, 1, 0], 24),
                    ([10, 1, 2, 3], 8),
                    ([172, 16, 0, 0], 12),
                    ([100, 64, 0, 0], 10),
                    ([198, 51, 100, 4], 32),
                    ([0, 0, 0, 0], 0),
                ],
                outbound_allowlist: &[],
            },
        ]
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn full_lists_like_nft_template() {
        for rules in full_cases() {
            reset();
            let mut buf = vec![0u8; 1 << 16];
            apply_ours(full(&mut buf, &rules));
            let ours = list();
            let endpoint_rule = format!(
                "ip daddr {} udp dport {} accept",
                ip(rules.endpoint),
                rules.endpoint_port
            );
            assert!(ours.contains(&endpoint_rule), "{ours}");
            assert!(ours.contains("oifname \"wg0\" masquerade"), "{ours}");
            reset();
            nft(&["-f", "-"], Some(&expanded_full(&rules)));
            assert_eq!(ours, list());
        }
        reset();
    }

    type BootstrapCase = (Option<[u8; 4]>, &'static [[u8; 4]]);

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn bootstrap_lists_like_nft_template() {
        let cases: [BootstrapCase; 5] = [
            (None, &[]),
            (Some([9, 9, 9, 9]), &[]),
            (None, &[[104, 16, 0, 1]]),
            (Some([1, 1, 1, 1]), &[[104, 16, 0, 1]]),
            (Some([1, 1, 1, 1]), &[[104, 16, 0, 1], [104, 16, 0, 2]]),
        ];
        for (dns, api_ips) in cases {
            reset();
            let mut buf = vec![0u8; 1 << 16];
            apply_ours(bootstrap(&mut buf, dns, api_ips));
            let ours = list();
            assert!(ours.contains("table inet ks_bootstrap"), "{ours}");
            assert!(ours.contains("udp dport 53 accept"), "{ours}");
            reset();
            nft(&["-f", "-"], Some(&expanded_bootstrap(dns, api_ips)));
            assert_eq!(ours, list(), "dns {dns:?}, api {api_ips:?}");
        }
        reset();
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn full_after_bootstrap_closes_the_hole() {
        let api_ips = [[104, 16, 0, 1], [104, 16, 0, 2]];
        let rules = &full_cases()[1];
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(bootstrap(&mut buf, Some([1, 1, 1, 1]), &api_ips));
        assert!(list().contains("ks_bootstrap"));
        apply_ours(full(&mut buf, rules));
        let ours = list();
        assert!(!ours.contains("ks_bootstrap"), "{ours}");
        assert!(!ours.contains("dport 443 accept"), "{ours}");
        assert!(!ours.contains("dport 53 accept"), "{ours}");

        reset();
        nft(
            &["-f", "-"],
            Some(&expanded_bootstrap(Some([1, 1, 1, 1]), &api_ips)),
        );
        nft(&["-f", "-"], Some(&expanded_full(rules)));
        assert_eq!(ours, list());
        reset();
    }

    fn udp_send(to: SocketAddr) -> std::io::Result<usize> {
        let bind: SocketAddr = if to.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid address")
        } else {
            "[::]:0".parse().expect("valid address")
        };
        UdpSocket::bind(bind)?.send_to(b"probe", to)
    }

    /// UDP over IPv6 must be dropped. A documentation prefix is routed through a dummy
    /// link so the send reaches the output hook and fails with EPERM. Without IPv6 in
    /// the namespace (net.ipv6.conf.default.disable_ipv6=1) the route cannot exist and
    /// the send can only fail with ENETUNREACH, which proves nothing about the ruleset.
    fn ip_command(args: &[&str]) -> bool {
        Command::new("ip")
            .args(args)
            .status()
            .is_ok_and(|status| status.success())
    }

    fn assert_v6_dropped() {
        let v6: SocketAddr = "[2001:db8::1]:53".parse().expect("valid address");
        let routed = ip_command(&["link", "add", "v6probe0", "type", "dummy"])
            && ip_command(&["link", "set", "v6probe0", "up"])
            && ip_command(&["-6", "route", "replace", "2001:db8::/32", "dev", "v6probe0"]);
        let error = udp_send(v6).expect_err("udp over ipv6 must fail");
        ip_command(&["link", "del", "v6probe0"]);
        if routed {
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {v6}");
        } else {
            println!("no IPv6 in this namespace: only checked that udp to {v6} fails");
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn baseline_lists_like_nft_template() {
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(baseline(&mut buf));
        let ours = list();
        reset();
        nft(
            &["-f", "-"],
            Some(&template("killswitch.baseline.nft.tmpl")),
        );
        assert_eq!(ours, list());
        reset();
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn baseline_blocks_everything_but_loopback() {
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(baseline(&mut buf));

        let loopback: SocketAddr = "127.0.0.1:9".parse().expect("valid address");
        assert!(udp_send(loopback).is_ok(), "udp to {loopback} must pass");
        let denied: [SocketAddr; 3] = [
            SocketAddr::from((ENDPOINT, ENDPOINT_PORT)),
            "1.1.1.1:53".parse().expect("valid address"),
            "172.17.0.1:53".parse().expect("valid address"),
        ];
        for to in denied {
            let error = udp_send(to).expect_err("udp send must be dropped");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
        }
        assert_v6_dropped();

        let to: SocketAddr = "1.1.1.1:443".parse().expect("valid address");
        let error = TcpStream::connect_timeout(&to, Duration::from_secs(2))
            .expect_err("tcp connect must fail");
        assert!(
            matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::TimedOut
            ),
            "tcp to {to}: {error}"
        );
        reset();
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn full_blocks_everything_but_endpoint_loopback_and_subnets() {
        let subnet = [([203, 0, 113, 0], 24)];
        let rules = FullRuleset {
            endpoint: ENDPOINT,
            endpoint_port: ENDPOINT_PORT,
            input_ports: &[8080],
            vpn_input_ports: &[6881],
            outbound_subnets: &subnet,
            outbound_allowlist: &[],
        };
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(full(&mut buf, &rules));

        let endpoint = SocketAddr::from((ENDPOINT, ENDPOINT_PORT));
        let allowed: [SocketAddr; 3] = [
            endpoint,
            "127.0.0.1:9".parse().expect("valid address"),
            "203.0.113.5:53".parse().expect("valid address"),
        ];
        for to in allowed {
            assert!(udp_send(to).is_ok(), "udp to {to} must pass");
        }

        let denied: [SocketAddr; 4] = [
            SocketAddr::from((ENDPOINT, ENDPOINT_PORT + 1)),
            "198.51.100.1:53".parse().expect("valid address"),
            "1.1.1.1:443".parse().expect("valid address"),
            "203.0.114.5:53".parse().expect("valid address"),
        ];
        for to in denied {
            let error = udp_send(to).expect_err("udp send must be dropped");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
        }
        assert_v6_dropped();

        for to in [endpoint, "1.1.1.1:443".parse().expect("valid address")] {
            let error = TcpStream::connect_timeout(&to, Duration::from_secs(2))
                .expect_err("tcp connect must fail");
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::TimedOut
                ),
                "tcp to {to}: {error}"
            );
        }
        reset();
    }

    const ALLOWLIST: [Destination; 2] = [
        Destination {
            address: [203, 0, 113, 0],
            length: 24,
            port: None,
        },
        Destination {
            address: [198, 51, 100, 7],
            length: 32,
            port: Some(443),
        },
    ];

    fn allowlist_rules() -> FullRuleset<'static> {
        FullRuleset {
            outbound_allowlist: &ALLOWLIST,
            ..full_cases()[0]
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
    fn allowlist_lists_like_nft_script() {
        let rules = allowlist_rules();
        reset();
        let mut buf = vec![0u8; FULL_LIMIT];
        apply_ours(full(&mut buf, &rules));
        let ours = list();

        let listed = rule_lines([
            "oifname \"wg0\" ip daddr 203.0.113.0/24 accept".to_string(),
            "oifname \"wg0\" ip daddr 198.51.100.7 tcp dport 443 accept".to_string(),
            "oifname \"wg0\" ip daddr 198.51.100.7 udp dport 443 accept".to_string(),
        ]);
        let own = rule_lines([std::format!(
            "oifname \"wg0\" meta mark {OWN_TRAFFIC_MARK:#x} accept"
        )]);
        let unrestricted = rule_lines(["oifname \"wg0\" accept".to_string()]);
        let mut script = expanded_full(&FullRuleset {
            outbound_allowlist: &[],
            ..rules
        });
        let output = script.find(&unrestricted).expect("output rule");
        script.replace_range(output..output + unrestricted.len(), &(own + &listed));
        let forward = script.find(&unrestricted).expect("forward rule");
        script.replace_range(forward..forward + unrestricted.len(), &listed);
        reset();
        nft(&["-f", "-"], Some(&script));
        assert_eq!(ours, list());
        reset();
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN, nft and a dummy link; run in a privileged container"]
    fn allowlist_lets_only_listed_destinations_and_own_traffic_out() {
        use std::os::fd::AsRawFd;
        ip_command(&["link", "del", "wg0"]);
        assert!(
            ip_command(&["link", "add", "wg0", "type", "dummy"])
                && ip_command(&["link", "set", "wg0", "up"])
        );
        for net in ["203.0.113.0/24", "198.51.100.0/24"] {
            assert!(
                ip_command(&["route", "replace", net, "dev", "wg0"]),
                "route {net}"
            );
        }
        reset();
        let mut buf = vec![0u8; FULL_LIMIT];
        apply_ours(full(&mut buf, &allowlist_rules()));

        let allowed: [SocketAddr; 2] = [
            "203.0.113.5:53".parse().expect("valid address"),
            "198.51.100.7:443".parse().expect("valid address"),
        ];
        for to in allowed {
            assert!(udp_send(to).is_ok(), "udp to {to} must pass");
        }
        let denied: [SocketAddr; 2] = [
            "198.51.100.7:53".parse().expect("valid address"),
            "198.51.100.8:443".parse().expect("valid address"),
        ];
        for to in denied {
            let error = udp_send(to).expect_err("udp send must be dropped");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
        }

        let own = UdpSocket::bind("0.0.0.0:0").expect("bind");
        let fd = crate::linux::sys::Fd(own.as_raw_fd());
        crate::linux::sys::mark_own_traffic(&fd);
        std::mem::forget(fd);
        own.send_to(b"probe", "198.51.100.8:443")
            .expect("marked traffic of SAS must pass");

        reset();
        assert!(ip_command(&["link", "del", "wg0"]));
    }
}
