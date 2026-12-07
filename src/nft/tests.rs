use super::batch::{
    NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NFTABLES, NFT_MSG_DELTABLE,
    NFT_MSG_NEWCHAIN, NFT_MSG_NEWRULE, NFT_MSG_NEWTABLE,
};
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
