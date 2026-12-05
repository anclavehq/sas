use crate::netlink::{self as nl, attrs, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use crate::text::Writer;

pub const GENL_ID_CTRL: u16 = 0x10;
const GENL_HEADER_LEN: usize = 4;

const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_VERSION: u8 = 1;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &[u8] = b"wireguard";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1 << 0;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCKADDR_IN_LEN: usize = 16;
const KERNEL_TIMESPEC_LEN: usize = 16;
const ARRAY_ELEMENT: u16 = 0;

pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: [u8; 4],
    pub port: u16,
    pub keepalive_seconds: u16,
}

fn begin_genl(w: &mut Writer, family: u16, flags: u16, seq: u32, cmd: u8, version: u8) -> usize {
    let m = nl::begin_message(w, family, flags, seq);
    w.put(&[cmd, version, 0, 0]);
    m
}

/// Dumps every generic netlink family: the controller answers a non-dump lookup
/// with a reply plus an ACK, which `read_dump` cannot consume.
pub fn get_families(buf: &mut [u8], seq: u32) -> Option<&[u8]> {
    let mut w = Writer::new(buf);
    let m = begin_genl(
        &mut w,
        GENL_ID_CTRL,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        CTRL_CMD_GETFAMILY,
        CTRL_VERSION,
    );
    nl::end_message(&mut w, m);
    w.finish()
}

/// Family id carried by one CTRL_CMD_NEWFAMILY reply payload, if it names WireGuard.
pub fn wireguard_family_id(payload: &[u8]) -> Option<u16> {
    let mut name = None;
    let mut id = None;
    for (kind, value) in attrs(payload.get(GENL_HEADER_LEN..)?) {
        match kind {
            CTRL_ATTR_FAMILY_NAME => name = Some(value),
            CTRL_ATTR_FAMILY_ID => id = Some(u16::from_ne_bytes(value.try_into().ok()?)),
            _ => {}
        }
    }
    let name = name?;
    (name.strip_suffix(&[0]).unwrap_or(name) == WG_GENL_NAME)
        .then_some(id)
        .flatten()
}

pub fn set_device<'a>(
    buf: &'a mut [u8],
    seq: u32,
    family: u16,
    ifname: &[u8],
    private_key: &[u8; 32],
    peer: &Peer,
) -> Option<&'a [u8]> {
    let mut w = Writer::new(buf);
    let m = begin_genl(
        &mut w,
        family,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        WG_CMD_SET_DEVICE,
        WG_GENL_VERSION,
    );
    nl::attr_cstr(&mut w, WGDEVICE_A_IFNAME, ifname);
    nl::attr(&mut w, WGDEVICE_A_PRIVATE_KEY, private_key);
    nl::attr(
        &mut w,
        WGDEVICE_A_FLAGS,
        &WGDEVICE_F_REPLACE_PEERS.to_ne_bytes(),
    );
    let peers = nl::begin_nest(&mut w, WGDEVICE_A_PEERS);
    put_peer(&mut w, peer);
    nl::end_nest(&mut w, peers);
    nl::end_message(&mut w, m);
    w.finish()
}

fn put_peer(w: &mut Writer, peer: &Peer) {
    let nest = nl::begin_nest(w, ARRAY_ELEMENT);
    nl::attr(w, WGPEER_A_PUBLIC_KEY, &peer.public_key);
    if let Some(psk) = &peer.preshared_key {
        nl::attr(w, WGPEER_A_PRESHARED_KEY, psk);
    }
    nl::attr(w, WGPEER_A_ENDPOINT, &sockaddr_in(peer.endpoint, peer.port));
    nl::attr(
        w,
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
        &peer.keepalive_seconds.to_ne_bytes(),
    );
    nl::attr(
        w,
        WGPEER_A_FLAGS,
        &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes(),
    );
    let allowed = nl::begin_nest(w, WGPEER_A_ALLOWEDIPS);
    put_default_route(w, AF_INET, &[0; 4]);
    put_default_route(w, AF_INET6, &[0; 16]);
    nl::end_nest(w, allowed);
    nl::end_nest(w, nest);
}

fn put_default_route(w: &mut Writer, family: u16, unspecified: &[u8]) {
    let nest = nl::begin_nest(w, ARRAY_ELEMENT);
    nl::attr(w, WGALLOWEDIP_A_FAMILY, &family.to_ne_bytes());
    nl::attr(w, WGALLOWEDIP_A_IPADDR, unspecified);
    nl::attr(w, WGALLOWEDIP_A_CIDR_MASK, &[0]);
    nl::end_nest(w, nest);
}

fn sockaddr_in(address: [u8; 4], port: u16) -> [u8; SOCKADDR_IN_LEN] {
    let mut out = [0u8; SOCKADDR_IN_LEN];
    out[..2].copy_from_slice(&AF_INET.to_ne_bytes());
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[4..8].copy_from_slice(&address);
    out
}

pub fn get_device<'a>(buf: &'a mut [u8], seq: u32, family: u16, ifname: &[u8]) -> Option<&'a [u8]> {
    let mut w = Writer::new(buf);
    let m = begin_genl(
        &mut w,
        family,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        WG_CMD_GET_DEVICE,
        WG_GENL_VERSION,
    );
    nl::attr_cstr(&mut w, WGDEVICE_A_IFNAME, ifname);
    nl::end_message(&mut w, m);
    w.finish()
}

/// Handshake and traffic of the peers of one GET_DEVICE dump message. The kernel
/// spreads long peer lists over several messages, so callers fold every message with
/// `merge`. The byte counters restart from zero when the peer is replaced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceStats {
    /// Newest non-zero handshake, in Unix seconds.
    pub last_handshake: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl DeviceStats {
    pub fn merge(self, other: DeviceStats) -> DeviceStats {
        DeviceStats {
            last_handshake: self.last_handshake.max(other.last_handshake),
            rx_bytes: self.rx_bytes.saturating_add(other.rx_bytes),
            tx_bytes: self.tx_bytes.saturating_add(other.tx_bytes),
        }
    }
}

pub fn device_stats(payload: &[u8]) -> DeviceStats {
    let mut stats = DeviceStats::default();
    let Some(device) = payload.get(GENL_HEADER_LEN..) else {
        return stats;
    };
    let peers = attrs(device)
        .filter(|(kind, _)| *kind == WGDEVICE_A_PEERS)
        .flat_map(|(_, nested)| attrs(nested));
    for (kind, value) in peers.flat_map(|(_, peer)| attrs(peer)) {
        match kind {
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                stats.last_handshake = stats.last_handshake.max(handshake_seconds(value));
            }
            WGPEER_A_RX_BYTES => stats.rx_bytes = stats.rx_bytes.saturating_add(counter(value)),
            WGPEER_A_TX_BYTES => stats.tx_bytes = stats.tx_bytes.saturating_add(counter(value)),
            _ => {}
        }
    }
    stats
}

fn counter(value: &[u8]) -> u64 {
    value.try_into().map(u64::from_ne_bytes).unwrap_or_default()
}

fn handshake_seconds(timespec: &[u8]) -> Option<u64> {
    if timespec.len() != KERNEL_TIMESPEC_LEN {
        return None;
    }
    let seconds = i64::from_ne_bytes(timespec[..8].try_into().ok()?);
    let nanoseconds = i64::from_ne_bytes(timespec[8..].try_into().ok()?);
    if seconds == 0 && nanoseconds == 0 {
        return None;
    }
    u64::try_from(seconds).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::messages;

    const CTRL_ATTR_VERSION: u16 = 3;

    type Timespec = (i64, i64);

    /// Payload `wg setconf` sent for the same peer (strace capture, wireguard-tools
    /// on Alpine 3.20), minus the LISTEN_PORT and FWMARK attributes that SAS
    /// never sets.
    const WG_SETCONF_PAYLOAD: &str = concat!(
        "01010000080002007767740024000300111111111111111111111111111111111111111111111111",
        "11111111111111110800050001000000bc000880b800008024000100222222222222222222222222",
        "22222222222222222222222222222222222222222400020033333333333333333333333333333333",
        "33333333333333333333333333333333140004000200ca6cc0000207000000000000000006000500",
        "190000000800030002000000480009801c0000800600010002000000080002000000000005000300",
        "0000000028000080060001000a000000140002000000000000000000000000000000000005000300",
        "00000000",
    );

    fn hex(text: &str, out: &mut [u8]) -> usize {
        let digits = text.as_bytes();
        let value = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
        for (i, pair) in digits.chunks(2).enumerate() {
            out[i] = value(pair[0]) << 4 | value(pair[1]);
        }
        digits.len() / 2
    }

    fn test_peer(preshared_key: Option<[u8; 32]>) -> Peer {
        Peer {
            public_key: [0x22; 32],
            preshared_key,
            endpoint: [192, 0, 2, 7],
            port: 51820,
            keepalive_seconds: 25,
        }
    }

    #[test]
    fn set_device_matches_wg_setconf_capture() {
        let mut golden = [0u8; 512];
        let golden_len = hex(WG_SETCONF_PAYLOAD, &mut golden);
        let mut buf = [0u8; 512];
        let peer = test_peer(Some([0x33; 32]));
        let out = set_device(&mut buf, 9, 0x1c, b"wgt", &[0x11; 32], &peer).expect("fits");
        let message = messages(out).next().expect("one message");
        assert_eq!(message.kind, 0x1c);
        assert_eq!(message.seq, 9);
        assert_eq!(out.len(), 16 + golden_len);
        assert!(
            message.payload == &golden[..golden_len],
            "payload differs from capture"
        );
    }

    #[test]
    fn set_device_omits_absent_preshared_key() {
        let mut buf = [0u8; 512];
        let out =
            set_device(&mut buf, 1, 0x1c, b"wg0", &[0x11; 32], &test_peer(None)).expect("fits");
        let payload = messages(out).next().expect("one message").payload;
        let peer_kinds = attrs(&payload[GENL_HEADER_LEN..])
            .filter(|(kind, _)| *kind == WGDEVICE_A_PEERS)
            .flat_map(|(_, peers)| attrs(peers))
            .flat_map(|(_, peer)| attrs(peer))
            .map(|(kind, _)| kind);
        let mut seen = [0u16; 8];
        let mut count = 0;
        for kind in peer_kinds {
            seen[count] = kind;
            count += 1;
        }
        assert_eq!(
            &seen[..count],
            &[
                WGPEER_A_PUBLIC_KEY,
                WGPEER_A_ENDPOINT,
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                WGPEER_A_FLAGS,
                WGPEER_A_ALLOWEDIPS,
            ]
        );
    }

    #[test]
    fn encoders_report_small_buffers() {
        let mut small = [0u8; 32];
        assert!(set_device(&mut small, 1, 0x1c, b"wg0", &[0; 32], &test_peer(None)).is_none());
        assert_eq!(get_device(&mut small, 1, 0x1c, b"a-very-long-name"), None);
    }

    #[test]
    fn get_families_and_get_device_match_wire_format() {
        let mut buf = [0u8; 64];
        let families = get_families(&mut buf, 3).expect("fits");
        assert_eq!(
            families,
            &[20, 0, 0, 0, 0x10, 0, 0x01, 0x03, 3, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0][..]
        );
        let mut buf = [0u8; 64];
        let device = get_device(&mut buf, 4, 0x1c, b"wg0").expect("fits");
        assert_eq!(
            device,
            &[
                28, 0, 0, 0, 0x1c, 0, 0x01, 0x03, 4, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 8, 0, 2, 0,
                b'w', b'g', b'0', 0
            ][..]
        );
    }

    fn family_reply(buf: &mut [u8], name: &[u8], id: u16) -> usize {
        let mut w = Writer::new(buf);
        w.put(&[1, 2, 0, 0]);
        nl::attr_cstr(&mut w, CTRL_ATTR_FAMILY_NAME, name);
        nl::attr(&mut w, CTRL_ATTR_FAMILY_ID, &id.to_ne_bytes());
        nl::attr(&mut w, CTRL_ATTR_VERSION, &1u32.to_ne_bytes());
        w.finish().expect("fits").len()
    }

    #[test]
    fn wireguard_family_id_matches_only_wireguard() {
        let cases: [(&[u8], u16, Option<u16>); 4] = [
            (b"wireguard", 0x1c, Some(0x1c)),
            (b"nlctrl", 0x10, None),
            (b"wireguar", 0x1d, None),
            (b"wireguard2", 0x1e, None),
        ];
        for (name, id, expected) in cases {
            let mut buf = [0u8; 64];
            let len = family_reply(&mut buf, name, id);
            assert_eq!(wireguard_family_id(&buf[..len]), expected, "{name:?}");
        }
        assert_eq!(wireguard_family_id(&[1, 2]), None);
    }

    fn device_message(buf: &mut [u8], handshakes: &[Timespec]) -> usize {
        let mut w = Writer::new(buf);
        w.put(&[WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0]);
        nl::attr_cstr(&mut w, WGDEVICE_A_IFNAME, b"wg0");
        let peers = nl::begin_nest(&mut w, WGDEVICE_A_PEERS);
        for (seconds, nanoseconds) in handshakes {
            let peer = nl::begin_nest(&mut w, ARRAY_ELEMENT);
            nl::attr(&mut w, WGPEER_A_PUBLIC_KEY, &[0x22; 32]);
            let mut timespec = [0u8; KERNEL_TIMESPEC_LEN];
            timespec[..8].copy_from_slice(&seconds.to_ne_bytes());
            timespec[8..].copy_from_slice(&nanoseconds.to_ne_bytes());
            nl::attr(&mut w, WGPEER_A_LAST_HANDSHAKE_TIME, &timespec);
            nl::attr(&mut w, WGPEER_A_RX_BYTES, &7u64.to_ne_bytes());
            nl::attr(&mut w, WGPEER_A_TX_BYTES, &5u64.to_ne_bytes());
            nl::end_nest(&mut w, peer);
        }
        nl::end_nest(&mut w, peers);
        w.finish().expect("fits").len()
    }

    #[test]
    fn newest_handshake_ignores_zero_and_picks_max() {
        let cases: [(&[Timespec], Option<u64>); 5] = [
            (&[], None),
            (&[(0, 0)], None),
            (&[(0, 0), (1_700_000_000, 5)], Some(1_700_000_000)),
            (
                &[(1_700_000_100, 0), (1_700_000_000, 9)],
                Some(1_700_000_100),
            ),
            (&[(-5, 0)], None),
        ];
        for (handshakes, expected) in cases {
            let mut buf = [0u8; 1024];
            let len = device_message(&mut buf, handshakes);
            assert_eq!(
                device_stats(&buf[..len]).last_handshake,
                expected,
                "{handshakes:?}"
            );
        }
    }

    #[test]
    fn newest_handshake_folds_across_dump_messages() {
        let parts: [&[Timespec]; 3] = [&[(10, 0)], &[(0, 0)], &[(30, 0), (20, 0)]];
        let mut stats = DeviceStats::default();
        for handshakes in parts {
            let mut buf = [0u8; 1024];
            let len = device_message(&mut buf, handshakes);
            stats = stats.merge(device_stats(&buf[..len]));
        }
        assert_eq!(stats.last_handshake, Some(30));
    }

    #[test]
    fn device_stats_sums_traffic_across_peers() {
        let mut buf = [0u8; 1024];
        let len = device_message(&mut buf, &[(10, 0), (0, 0), (20, 0)]);
        let stats = device_stats(&buf[..len]);
        assert_eq!((stats.rx_bytes, stats.tx_bytes), (21, 15));
        assert_eq!(device_stats(&buf[..2]), DeviceStats::default());
    }

    #[test]
    fn attrs_stops_on_truncated_attribute() {
        let bytes = [8, 0, 1, 0, 1, 2, 3, 4, 40, 0, 2, 0, 0, 0];
        assert_eq!(attrs(&bytes).count(), 1);
        assert_eq!(attrs(&[2, 0, 1, 0]).count(), 0);
    }
}
