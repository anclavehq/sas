use crate::netlink::{self as nl, attrs, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REQUEST};
use crate::text::Writer;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;
const IFF_UP: u32 = 1;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_TABLE: u16 = 15;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;

const IFINFOMSG_LEN: usize = 16;
const RTMSG_LEN: usize = 12;

const WIREGUARD_KIND: &[u8] = b"wireguard";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextHop {
    Gateway { gateway: [u8; 4], oif: u32 },
    Interface(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link<'a> {
    pub index: u32,
    pub flags: u32,
    pub name: &'a [u8],
}

impl Link<'_> {
    pub fn is_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

fn put_ifinfomsg(w: &mut Writer, index: u32, flags: u32, change: u32) {
    w.put(&[AF_UNSPEC, 0]);
    w.put(&0u16.to_ne_bytes());
    w.put(&index.to_ne_bytes());
    w.put(&flags.to_ne_bytes());
    w.put(&change.to_ne_bytes());
}

struct RouteHeader {
    prefix: u8,
    protocol: u8,
    scope: u8,
    kind: u8,
}

fn put_rtmsg(w: &mut Writer, header: &RouteHeader) {
    w.put(&[
        AF_INET,
        header.prefix,
        0,
        0,
        RT_TABLE_MAIN,
        header.protocol,
        header.scope,
        header.kind,
    ]);
    w.put(&0u32.to_ne_bytes());
}

fn single_message(
    buf: &mut [u8],
    kind: u16,
    flags: u16,
    seq: u32,
    body: impl FnOnce(&mut Writer),
) -> Option<&[u8]> {
    let mut w = Writer::new(buf);
    let start = nl::begin_message(&mut w, kind, flags, seq);
    body(&mut w);
    nl::end_message(&mut w, start);
    w.finish()
}

pub fn dump_links(buf: &mut [u8], seq: u32) -> Option<&[u8]> {
    single_message(buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, |w| {
        put_ifinfomsg(w, 0, 0, 0)
    })
}

pub fn dump_routes(buf: &mut [u8], seq: u32) -> Option<&[u8]> {
    single_message(buf, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq, |w| {
        w.put(&[AF_INET]);
        w.put_zeros(RTMSG_LEN - 1);
    })
}

pub fn new_wireguard_link<'a>(buf: &'a mut [u8], seq: u32, name: &[u8]) -> Option<&'a [u8]> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    single_message(buf, RTM_NEWLINK, flags, seq, |w| {
        put_ifinfomsg(w, 0, 0, 0);
        nl::attr_cstr(w, IFLA_IFNAME, name);
        let info = nl::begin_nest(w, IFLA_LINKINFO);
        nl::attr(w, IFLA_INFO_KIND, WIREGUARD_KIND);
        nl::end_nest(w, info);
    })
}

pub fn set_link_mtu(buf: &mut [u8], seq: u32, index: u32, mtu: u32) -> Option<&[u8]> {
    single_message(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |w| {
        put_ifinfomsg(w, index, 0, 0);
        nl::attr(w, IFLA_MTU, &mtu.to_ne_bytes());
    })
}

pub fn set_link_up(buf: &mut [u8], seq: u32, index: u32) -> Option<&[u8]> {
    single_message(buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq, |w| {
        put_ifinfomsg(w, index, IFF_UP, IFF_UP)
    })
}

/// Same message as `ip addr replace`: IFA_LOCAL, IFA_ADDRESS and the derived broadcast.
pub fn replace_address(
    buf: &mut [u8],
    seq: u32,
    index: u32,
    ip: [u8; 4],
    prefix: u8,
) -> Option<&[u8]> {
    let host_bits = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    let broadcast = (u32::from_be_bytes(ip) | host_bits).to_be_bytes();
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE;
    single_message(buf, RTM_NEWADDR, flags, seq, |w| {
        w.put(&[AF_INET, prefix, 0, RT_SCOPE_UNIVERSE]);
        w.put(&index.to_ne_bytes());
        nl::attr(w, IFA_ADDRESS, &ip);
        nl::attr(w, IFA_LOCAL, &ip);
        nl::attr(w, IFA_BROADCAST, &broadcast);
    })
}

pub fn replace_route(
    buf: &mut [u8],
    seq: u32,
    destination: [u8; 4],
    prefix: u8,
    next_hop: NextHop,
) -> Option<&[u8]> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE;
    let header = RouteHeader {
        prefix,
        protocol: RTPROT_STATIC,
        scope: RT_SCOPE_UNIVERSE,
        kind: RTN_UNICAST,
    };
    single_message(buf, RTM_NEWROUTE, flags, seq, |w| {
        put_rtmsg(w, &header);
        nl::attr(w, RTA_DST, &destination);
        let oif = match next_hop {
            NextHop::Gateway { gateway, oif } => {
                nl::attr(w, RTA_GATEWAY, &gateway);
                oif
            }
            NextHop::Interface(oif) => oif,
        };
        nl::attr(w, RTA_OIF, &oif.to_ne_bytes());
    })
}

/// Deletes the first main-table route for `destination/prefix`, whatever its next hop,
/// like `ip route del`: scope NOWHERE and zero protocol and type act as wildcards.
pub fn delete_route(buf: &mut [u8], seq: u32, destination: [u8; 4], prefix: u8) -> Option<&[u8]> {
    let header = RouteHeader {
        prefix,
        protocol: 0,
        scope: RT_SCOPE_NOWHERE,
        kind: 0,
    };
    single_message(buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq, |w| {
        put_rtmsg(w, &header);
        nl::attr(w, RTA_DST, &destination);
    })
}

fn u32_payload(payload: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(payload.try_into().ok()?))
}

/// Parses the payload of an RTM_NEWLINK message.
pub fn parse_link(payload: &[u8]) -> Option<Link<'_>> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = u32_payload(&payload[4..8])?;
    let flags = u32_payload(&payload[8..12])?;
    let (_, name) = attrs(&payload[IFINFOMSG_LEN..]).find(|(kind, _)| *kind == IFLA_IFNAME)?;
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Some(Link {
        index,
        flags,
        name: &name[..end],
    })
}

/// Parses the payload of an RTM_NEWROUTE message and returns `(gateway, oif)` when it
/// is an IPv4 main-table default route through a gateway.
pub fn parse_default_gateway(payload: &[u8]) -> Option<([u8; 4], u32)> {
    if payload.len() < RTMSG_LEN || payload[0] != AF_INET || payload[1] != 0 {
        return None;
    }
    let mut table = u32::from(payload[4]);
    let mut gateway = None;
    let mut oif = None;
    for (kind, value) in attrs(&payload[RTMSG_LEN..]) {
        match kind {
            RTA_DST => return None,
            RTA_TABLE => table = u32_payload(value)?,
            RTA_GATEWAY => gateway = Some(value.try_into().ok()?),
            RTA_OIF => oif = Some(u32_payload(value)?),
            _ => {}
        }
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }
    Some((gateway?, oif?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::messages;

    type AttrEntry = (u16, [u8; 16], usize);
    type RawAttr<'a> = (u16, &'a [u8]);
    type RouteCase<'a> = (&'a [u8], u16, u16, [u8; 8], [AttrEntry; 4]);
    type GatewayCase<'a> = ([u8; 8], &'a [RawAttr<'a>], Option<([u8; 4], u32)>);

    fn single(bytes: &[u8]) -> (u16, u16, u32, &[u8]) {
        let mut it = messages(bytes);
        let m = it.next().expect("one message");
        assert!(it.next().is_none(), "exactly one message");
        let flags = u16::from_ne_bytes([bytes[6], bytes[7]]);
        (m.kind, flags, m.seq, m.payload)
    }

    fn collect_attrs(bytes: &[u8]) -> [AttrEntry; 4] {
        let mut out = [(0u16, [0u8; 16], 0usize); 4];
        for (slot, (kind, payload)) in out.iter_mut().zip(attrs(bytes)) {
            slot.0 = kind;
            slot.1[..payload.len()].copy_from_slice(payload);
            slot.2 = payload.len();
        }
        out
    }

    fn attr_entry(kind: u16, payload: &[u8]) -> AttrEntry {
        let mut value = [0u8; 16];
        value[..payload.len()].copy_from_slice(payload);
        (kind, value, payload.len())
    }

    const NONE: AttrEntry = (0, [0; 16], 0);

    #[test]
    fn route_requests_encode_header_and_attributes() {
        let (mut host, mut default, mut delete) = ([0u8; 128], [0u8; 128], [0u8; 128]);
        let gateway = NextHop::Gateway {
            gateway: [172, 17, 0, 1],
            oif: 7,
        };
        let replace = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE;
        let cases: [RouteCase; 3] = [
            (
                replace_route(&mut host, 5, [1, 2, 3, 4], 32, gateway).unwrap(),
                RTM_NEWROUTE,
                replace,
                [
                    AF_INET,
                    32,
                    0,
                    0,
                    RT_TABLE_MAIN,
                    RTPROT_STATIC,
                    0,
                    RTN_UNICAST,
                ],
                [
                    attr_entry(RTA_DST, &[1, 2, 3, 4]),
                    attr_entry(RTA_GATEWAY, &[172, 17, 0, 1]),
                    attr_entry(RTA_OIF, &7u32.to_ne_bytes()),
                    NONE,
                ],
            ),
            (
                replace_route(&mut default, 5, [0; 4], 0, NextHop::Interface(9)).unwrap(),
                RTM_NEWROUTE,
                replace,
                [
                    AF_INET,
                    0,
                    0,
                    0,
                    RT_TABLE_MAIN,
                    RTPROT_STATIC,
                    0,
                    RTN_UNICAST,
                ],
                [
                    attr_entry(RTA_DST, &[0; 4]),
                    attr_entry(RTA_OIF, &9u32.to_ne_bytes()),
                    NONE,
                    NONE,
                ],
            ),
            (
                delete_route(&mut delete, 5, [10, 0, 0, 0], 8).unwrap(),
                RTM_DELROUTE,
                NLM_F_REQUEST | NLM_F_ACK,
                [AF_INET, 8, 0, 0, RT_TABLE_MAIN, 0, RT_SCOPE_NOWHERE, 0],
                [attr_entry(RTA_DST, &[10, 0, 0, 0]), NONE, NONE, NONE],
            ),
        ];
        for (bytes, kind, flags, header, expected_attrs) in cases {
            let (got_kind, got_flags, seq, payload) = single(bytes);
            assert_eq!((got_kind, got_flags, seq), (kind, flags, 5));
            assert_eq!(&payload[..8], &header);
            assert_eq!(&payload[8..12], &[0; 4]);
            assert_eq!(collect_attrs(&payload[RTMSG_LEN..]), expected_attrs);
        }
    }

    #[test]
    fn address_replace_derives_broadcast() {
        let cases: [([u8; 4], u8, [u8; 4]); 4] = [
            ([10, 5, 0, 2], 32, [10, 5, 0, 2]),
            ([10, 5, 0, 2], 16, [10, 5, 255, 255]),
            ([192, 168, 1, 10], 24, [192, 168, 1, 255]),
            ([10, 5, 0, 2], 0, [255, 255, 255, 255]),
        ];
        for (ip, prefix, broadcast) in cases {
            let mut buf = [0u8; 128];
            let (kind, flags, _, payload) =
                single(replace_address(&mut buf, 1, 3, ip, prefix).unwrap());
            assert_eq!(kind, RTM_NEWADDR);
            assert_eq!(
                flags,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE
            );
            assert_eq!(&payload[..4], &[AF_INET, prefix, 0, 0]);
            assert_eq!(&payload[4..8], &3u32.to_ne_bytes());
            assert_eq!(
                collect_attrs(&payload[8..]),
                [
                    attr_entry(IFA_ADDRESS, &ip),
                    attr_entry(IFA_LOCAL, &ip),
                    attr_entry(IFA_BROADCAST, &broadcast),
                    NONE,
                ],
                "{ip:?}/{prefix}"
            );
        }
    }

    #[test]
    fn link_requests_encode_ifinfomsg() {
        let mut buf = [0u8; 128];
        let mut link = [0u8; 128];
        let mut mtu = [0u8; 128];
        let mut up = [0u8; 128];
        let cases: [(&[u8], u16, u16, [u32; 3]); 4] = [
            (
                dump_links(&mut buf, 2).unwrap(),
                RTM_GETLINK,
                NLM_F_REQUEST | NLM_F_DUMP,
                [0, 0, 0],
            ),
            (
                new_wireguard_link(&mut link, 2, b"wg0").unwrap(),
                RTM_NEWLINK,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
                [0, 0, 0],
            ),
            (
                set_link_mtu(&mut mtu, 2, 4, 1420).unwrap(),
                RTM_SETLINK,
                NLM_F_REQUEST | NLM_F_ACK,
                [4, 0, 0],
            ),
            (
                set_link_up(&mut up, 2, 4).unwrap(),
                RTM_SETLINK,
                NLM_F_REQUEST | NLM_F_ACK,
                [4, IFF_UP, IFF_UP],
            ),
        ];
        for (bytes, kind, flags, [index, link_flags, change]) in cases {
            let (got_kind, got_flags, seq, payload) = single(bytes);
            assert_eq!((got_kind, got_flags, seq), (kind, flags, 2));
            assert_eq!(&payload[..4], &[AF_UNSPEC, 0, 0, 0]);
            let words = [4, 8, 12].map(|at| u32_payload(&payload[at..at + 4]).unwrap());
            assert_eq!(words, [index, link_flags, change]);
        }
    }

    #[test]
    fn wireguard_link_carries_name_and_kind() {
        let mut buf = [0u8; 128];
        let (_, _, _, payload) = single(new_wireguard_link(&mut buf, 1, b"wg0").unwrap());
        assert_eq!(
            &payload[IFINFOMSG_LEN..],
            &[
                &[8, 0, 3, 0, b'w', b'g', b'0', 0][..],
                &[20, 0, 18, 0x80, 13, 0, 1, 0],
                b"wireguard",
                &[0, 0, 0],
            ]
            .concat()[..]
        );
    }

    #[test]
    fn small_buffer_is_reported_not_truncated() {
        let mut buf = [0u8; 40];
        assert!(replace_route(&mut buf, 1, [1, 2, 3, 4], 32, NextHop::Interface(1)).is_none());
        assert!(new_wireguard_link(&mut buf, 1, b"wg0").is_none());
    }

    fn route_payload<'a>(buf: &'a mut [u8], header: [u8; 8], attributes: &[RawAttr]) -> &'a [u8] {
        let mut w = Writer::new(buf);
        w.put(&header);
        w.put(&0u32.to_ne_bytes());
        for (kind, value) in attributes {
            nl::attr(&mut w, *kind, value);
        }
        w.finish().unwrap()
    }

    #[test]
    fn default_gateway_needs_ipv4_main_table_without_destination() {
        let main = [AF_INET, 0, 0, 0, RT_TABLE_MAIN, 3, 0, RTN_UNICAST];
        let gw: RawAttr = (RTA_GATEWAY, &[172, 17, 0, 1]);
        let oif_bytes = 2u32.to_ne_bytes();
        let oif: RawAttr = (RTA_OIF, &oif_bytes);
        let table_bytes = 100u32.to_ne_bytes();
        let main_bytes = 254u32.to_ne_bytes();
        let expected = Some(([172, 17, 0, 1], 2));
        let cases: [GatewayCase; 8] = [
            (main, &[gw, oif], expected),
            (main, &[oif, gw], expected),
            (main, &[oif], None),
            (main, &[gw], None),
            (main, &[(RTA_DST, &[0; 4]), gw, oif], None),
            (main, &[gw, oif, (RTA_TABLE, &table_bytes)], None),
            (
                [AF_INET, 0, 0, 0, 252, 3, 0, 1],
                &[gw, oif, (RTA_TABLE, &main_bytes)],
                expected,
            ),
            (
                [AF_INET, 24, 0, 0, RT_TABLE_MAIN, 3, 0, 1],
                &[gw, oif],
                None,
            ),
        ];
        for (i, (header, attributes, want)) in cases.into_iter().enumerate() {
            let mut buf = [0u8; 64];
            let payload = route_payload(&mut buf, header, attributes);
            assert_eq!(parse_default_gateway(payload), want, "case {i}");
        }
        assert_eq!(parse_default_gateway(&[AF_INET, 0]), None);
    }

    #[test]
    fn link_parser_extracts_index_flags_and_name() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        put_ifinfomsg(&mut w, 12, 0x1003, 0);
        nl::attr(&mut w, IFLA_MTU, &1420u32.to_ne_bytes());
        nl::attr_cstr(&mut w, IFLA_IFNAME, b"wg0");
        let payload = w.finish().unwrap();
        let link = parse_link(payload).unwrap();
        assert_eq!(
            link,
            Link {
                index: 12,
                flags: 0x1003,
                name: b"wg0"
            }
        );
        assert!(link.is_up());
        assert!(parse_link(&payload[..IFINFOMSG_LEN]).is_none());
        assert!(parse_link(&payload[..8]).is_none());
    }

    #[test]
    fn attribute_iterator_stops_on_malformed_length() {
        let cases: [(&[u8], usize); 4] = [
            (&[8, 0, 1, 0, 1, 2, 3, 4, 5, 0, 2, 0, 9, 0, 0, 0], 2),
            (&[8, 0, 1, 0, 1, 2, 3, 4, 200, 0, 2, 0], 1),
            (&[2, 0, 1, 0, 1, 2, 3, 4], 0),
            (&[8, 0], 0),
        ];
        for (bytes, count) in cases {
            assert_eq!(attrs(bytes).count(), count, "{bytes:?}");
        }
    }
}
