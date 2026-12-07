use crate::netlink::{self as nl, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REQUEST};
use crate::text::Writer;

pub(super) const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub(super) const NFNL_MSG_BATCH_BEGIN: u16 = 16;
pub(super) const NFNL_MSG_BATCH_END: u16 = 17;
pub(super) const NFT_MSG_NEWTABLE: u16 = 0;
pub(super) const NFT_MSG_DELTABLE: u16 = 2;
pub(super) const NFT_MSG_NEWCHAIN: u16 = 3;
pub(super) const NFT_MSG_NEWRULE: u16 = 6;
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
