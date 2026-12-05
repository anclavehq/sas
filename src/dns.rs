//! Minimal DNS A-record client logic: one question, recursion desired, strict reply
//! checks (id, question echo, no truncation) so a spoofed or stale reply is ignored.

use crate::list::List;
use crate::text::Writer;

pub const MAX_ADDRESSES: usize = 8;
const HEADER_LEN: usize = 12;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_TRUNCATED: u16 = 0x0200;
const OPCODE_MASK: u16 = 0x7800;
const RCODE_MASK: u16 = 0x000f;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 253;
const POINTER_MASK: u8 = 0xc0;

#[derive(Debug, PartialEq, Eq)]
pub enum DnsError {
    InvalidName,
    BufferTooSmall,
    Malformed,
    NotOurReply,
    Truncated,
    ServerFailure(u16),
    NoAddress,
}

pub fn build_query(id: u16, name: &[u8], w: &mut Writer) -> Result<(), DnsError> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(DnsError::InvalidName);
    }
    w.put(&id.to_be_bytes());
    w.put(&FLAG_RECURSION_DESIRED.to_be_bytes());
    w.put(&1u16.to_be_bytes());
    w.put_zeros(6);
    for label in name.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(DnsError::InvalidName);
        }
        w.put(&[label.len() as u8]);
        w.put(label);
    }
    w.put(&[0]);
    w.put(&TYPE_A.to_be_bytes());
    w.put(&CLASS_IN.to_be_bytes());
    if w.len() > 512 {
        return Err(DnsError::BufferTooSmall);
    }
    Ok(())
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, DnsError> {
    bytes
        .get(at..at + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(DnsError::Malformed)
}

/// Offset just past the (possibly compressed) name starting at `at`.
fn skip_name(msg: &[u8], mut at: usize) -> Result<usize, DnsError> {
    loop {
        let len = *msg.get(at).ok_or(DnsError::Malformed)?;
        if len & POINTER_MASK == POINTER_MASK {
            return if at + 2 <= msg.len() {
                Ok(at + 2)
            } else {
                Err(DnsError::Malformed)
            };
        }
        if len & POINTER_MASK != 0 {
            return Err(DnsError::Malformed);
        }
        at += 1;
        if len == 0 {
            return Ok(at);
        }
        at += usize::from(len);
    }
}

fn question_matches(msg: &[u8], name: &[u8]) -> Result<usize, DnsError> {
    let mut at = HEADER_LEN;
    for label in name.split(|&b| b == b'.') {
        let len = usize::from(*msg.get(at).ok_or(DnsError::Malformed)?);
        let got = msg.get(at + 1..at + 1 + len).ok_or(DnsError::Malformed)?;
        if !got.eq_ignore_ascii_case(label) {
            return Err(DnsError::NotOurReply);
        }
        at += 1 + len;
    }
    if msg.get(at) != Some(&0) {
        return Err(DnsError::NotOurReply);
    }
    at += 1;
    if u16_at(msg, at)? != TYPE_A || u16_at(msg, at + 2)? != CLASS_IN {
        return Err(DnsError::NotOurReply);
    }
    Ok(at + 4)
}

pub fn parse_reply(
    id: u16,
    name: &[u8],
    msg: &[u8],
) -> Result<List<[u8; 4], MAX_ADDRESSES>, DnsError> {
    if msg.len() < HEADER_LEN || u16_at(msg, 0)? != id {
        return Err(DnsError::NotOurReply);
    }
    let flags = u16_at(msg, 2)?;
    if flags & FLAG_RESPONSE == 0 || flags & OPCODE_MASK != 0 || u16_at(msg, 4)? != 1 {
        return Err(DnsError::NotOurReply);
    }
    if flags & FLAG_TRUNCATED != 0 {
        return Err(DnsError::Truncated);
    }
    if flags & RCODE_MASK != 0 {
        return Err(DnsError::ServerFailure(flags & RCODE_MASK));
    }
    let answers = u16_at(msg, 6)?;
    let mut at = question_matches(msg, name)?;
    let mut out = List::default();
    for _ in 0..answers {
        at = skip_name(msg, at)?;
        let kind = u16_at(msg, at)?;
        let class = u16_at(msg, at + 2)?;
        let len = usize::from(u16_at(msg, at + 8)?);
        let data = msg.get(at + 10..at + 10 + len).ok_or(DnsError::Malformed)?;
        if kind == TYPE_A && class == CLASS_IN && len == 4 {
            let _ = out.push([data[0], data[1], data[2], data[3]]);
        }
        at += 10 + len;
    }
    if out.is_empty() {
        return Err(DnsError::NoAddress);
    }
    Ok(out)
}

/// First IPv4 `nameserver` of a resolv.conf.
pub fn nameserver(resolv_conf: &[u8]) -> Option<[u8; 4]> {
    resolv_conf.split(|&b| b == b'\n').find_map(|line| {
        let mut words = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty());
        (words.next()? == b"nameserver")
            .then(|| words.next().and_then(crate::text::parse_ipv4))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, name: &[u8]) -> ([u8; 512], usize) {
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf);
        build_query(id, name, &mut w).expect("valid name");
        let len = w.finish().expect("fits").len();
        (buf, len)
    }

    fn reply_for(id: u16, name: &[u8], flags: u16, answers: &[&[u8]]) -> std::vec::Vec<u8> {
        let (q, len) = query(id, name);
        let mut msg = q[..len].to_vec();
        msg[2..4].copy_from_slice(&(flags | FLAG_RESPONSE | FLAG_RECURSION_DESIRED).to_be_bytes());
        msg[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for a in answers {
            msg.extend_from_slice(a);
        }
        msg
    }

    const CNAME: &[u8] = &[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12];
    const A1: &[u8] = &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 0, 1];
    const A2: &[u8] = &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 0, 2];

    #[test]
    fn query_encodes_labels_and_rejects_bad_names() {
        let (buf, len) = query(0xabcd, b"api.nordvpn.com");
        assert_eq!(&buf[..4], &[0xab, 0xcd, 0x01, 0x00]);
        assert_eq!(
            &buf[12..len],
            b"\x03api\x07nordvpn\x03com\x00\x00\x01\x00\x01"
        );
        let mut b = [0u8; 512];
        for bad in [&b""[..], b"a..b", b"x."] {
            assert_eq!(
                build_query(1, bad, &mut Writer::new(&mut b)),
                Err(DnsError::InvalidName)
            );
        }
    }

    #[test]
    fn reply_addresses_are_collected_after_cname() {
        let msg = reply_for(7, b"api.nordvpn.com", 0, &[CNAME, A1, A2]);
        let ips = parse_reply(7, b"API.nordvpn.com", &msg).expect("valid");
        assert_eq!(ips.as_slice(), &[[104, 18, 0, 1], [104, 18, 0, 2]]);
    }

    #[test]
    fn suspicious_or_failed_replies_are_rejected() {
        let ok = reply_for(7, b"api.nordvpn.com", 0, &[A1]);
        let cases: [(u16, &[u8], std::vec::Vec<u8>, DnsError); 6] = [
            (8, b"api.nordvpn.com", ok.clone(), DnsError::NotOurReply),
            (7, b"evil.nordvpn.com", ok.clone(), DnsError::NotOurReply),
            (
                7,
                b"api.nordvpn.com",
                reply_for(7, b"api.nordvpn.com", FLAG_TRUNCATED, &[A1]),
                DnsError::Truncated,
            ),
            (
                7,
                b"api.nordvpn.com",
                reply_for(7, b"api.nordvpn.com", 3, &[]),
                DnsError::ServerFailure(3),
            ),
            (
                7,
                b"api.nordvpn.com",
                reply_for(7, b"api.nordvpn.com", 0, &[CNAME]),
                DnsError::NoAddress,
            ),
            (
                7,
                b"api.nordvpn.com",
                ok[..ok.len() - 2].to_vec(),
                DnsError::Malformed,
            ),
        ];
        for (id, name, msg, expected) in cases {
            assert_eq!(parse_reply(id, name, &msg).err(), Some(expected));
        }
    }

    #[test]
    fn nameserver_picks_first_ipv4() {
        let conf = b"# docker\nsearch lan\nnameserver fe80::1\nnameserver 192.168.1.1\nnameserver 1.1.1.1\n";
        assert_eq!(nameserver(conf), Some([192, 168, 1, 1]));
        assert_eq!(nameserver(b"options ndots:0\n"), None);
    }
}
