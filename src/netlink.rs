use crate::text::Writer;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLMSG_ERROR: u16 = 2;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLMSG_HEADER_LEN: usize = 16;
const NLA_HEADER_LEN: usize = 4;

pub fn begin_message(w: &mut Writer, kind: u16, flags: u16, seq: u32) -> usize {
    let start = w.len();
    w.put(&0u32.to_ne_bytes());
    w.put(&kind.to_ne_bytes());
    w.put(&flags.to_ne_bytes());
    w.put(&seq.to_ne_bytes());
    w.put(&0u32.to_ne_bytes());
    start
}

pub fn end_message(w: &mut Writer, start: usize) {
    w.align(4);
    let len = (w.len() - start) as u32;
    w.patch(start, &len.to_ne_bytes());
}

pub fn attr(w: &mut Writer, kind: u16, payload: &[u8]) {
    w.put(&((NLA_HEADER_LEN + payload.len()) as u16).to_ne_bytes());
    w.put(&kind.to_ne_bytes());
    w.put(payload);
    w.align(4);
}

pub fn attr_u32_be(w: &mut Writer, kind: u16, value: u32) {
    attr(w, kind, &value.to_be_bytes());
}

pub fn attr_cstr(w: &mut Writer, kind: u16, value: &[u8]) {
    w.put(&((NLA_HEADER_LEN + value.len() + 1) as u16).to_ne_bytes());
    w.put(&kind.to_ne_bytes());
    w.put(value);
    w.put(&[0]);
    w.align(4);
}

pub fn begin_nest(w: &mut Writer, kind: u16) -> usize {
    let start = w.len();
    w.put(&0u16.to_ne_bytes());
    w.put(&(kind | NLA_F_NESTED).to_ne_bytes());
    start
}

pub fn end_nest(w: &mut Writer, start: usize) {
    let len = (w.len() - start) as u16;
    w.patch(start, &len.to_ne_bytes());
}

pub struct Message<'a> {
    pub kind: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// Iterates the netlink messages packed in one receive buffer; stops at the first
/// malformed header instead of reading past it.
pub struct Messages<'a> {
    rest: &'a [u8],
}

pub fn messages(buf: &[u8]) -> Messages<'_> {
    Messages { rest: buf }
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[at..at + 4]);
    u32::from_ne_bytes(raw)
}

impl<'a> Iterator for Messages<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Message<'a>> {
        if self.rest.len() < NLMSG_HEADER_LEN {
            return None;
        }
        let len = read_u32(self.rest, 0) as usize;
        if len < NLMSG_HEADER_LEN || len > self.rest.len() {
            self.rest = &[];
            return None;
        }
        let kind = u16::from_ne_bytes([self.rest[4], self.rest[5]]);
        let seq = read_u32(self.rest, 8);
        let payload = &self.rest[NLMSG_HEADER_LEN..len];
        let advance = ((len + 3) & !3).min(self.rest.len());
        self.rest = &self.rest[advance..];
        Some(Message { kind, seq, payload })
    }
}

/// Iterates the attributes packed in one payload, without the nested/byte-order flag
/// bits; stops at the first malformed header instead of reading past it.
pub struct Attrs<'a> {
    rest: &'a [u8],
}

pub fn attrs(payload: &[u8]) -> Attrs<'_> {
    Attrs { rest: payload }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<(u16, &'a [u8])> {
        if self.rest.len() < NLA_HEADER_LEN {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([self.rest[0], self.rest[1]]));
        if len < NLA_HEADER_LEN || len > self.rest.len() {
            self.rest = &[];
            return None;
        }
        let kind = u16::from_ne_bytes([self.rest[2], self.rest[3]]) & NLA_TYPE_MASK;
        let value = &self.rest[NLA_HEADER_LEN..len];
        let advance = ((len + 3) & !3).min(self.rest.len());
        self.rest = &self.rest[advance..];
        Some((kind, value))
    }
}

/// Error code carried by an NLMSG_ERROR payload: 0 is an ACK, otherwise a positive errno.
pub fn error_code(payload: &[u8]) -> Option<i32> {
    if payload.len() < 4 {
        return None;
    }
    (read_u32(payload, 0) as i32).checked_neg()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_with_nested_attrs_has_correct_lengths() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        let msg = begin_message(&mut w, 0x0a00, NLM_F_REQUEST, 7);
        let nest = begin_nest(&mut w, 4);
        attr_u32_be(&mut w, 1, 3);
        end_nest(&mut w, nest);
        attr_cstr(&mut w, 1, b"lo");
        end_message(&mut w, msg);
        let out = w.finish().expect("fits");
        assert_eq!(out.len(), 16 + 12 + 8);
        assert_eq!(read_u32(out, 0), 36);
        assert_eq!(&out[16..20], &[12, 0, 4, 0x80]);
        assert_eq!(&out[20..28], &[8, 0, 1, 0, 0, 0, 0, 3]);
        assert_eq!(&out[28..36], &[7, 0, 1, 0, b'l', b'o', 0, 0]);
    }

    #[test]
    fn messages_parses_ack_and_error_then_stops_on_truncation() {
        let mut buf = [0u8; 128];
        let mut w = Writer::new(&mut buf);
        for (seq, code) in [(1u32, 0i32), (2, -1)] {
            let m = begin_message(&mut w, NLMSG_ERROR, 0, seq);
            w.put(&code.to_ne_bytes());
            w.put_zeros(16);
            end_message(&mut w, m);
        }
        w.put(&200u32.to_ne_bytes());
        w.put_zeros(12);
        let out = w.finish().expect("fits");
        let parsed: [(u16, u32, Option<i32>); 2] = {
            let mut it = messages(out).map(|m| (m.kind, m.seq, error_code(m.payload)));
            [it.next().expect("first"), it.next().expect("second")]
        };
        assert_eq!(
            parsed,
            [(NLMSG_ERROR, 1, Some(0)), (NLMSG_ERROR, 2, Some(1))]
        );
        assert_eq!(messages(out).count(), 2);
    }
}
