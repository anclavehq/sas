/// Append-only writer over a fixed buffer. Once a write does not fit, every later
/// write is ignored and `finish` returns `None`, so callers check overflow once.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Writer {
            buf,
            len: 0,
            overflow: false,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn put(&mut self, bytes: &[u8]) {
        if self.overflow {
            return;
        }
        let end = self.len + bytes.len();
        if end > self.buf.len() {
            self.overflow = true;
            return;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    pub fn put_zeros(&mut self, count: usize) {
        for _ in 0..count {
            self.put(&[0]);
        }
    }

    pub fn align(&mut self, alignment: usize) {
        let padded = (self.len + alignment - 1) & !(alignment - 1);
        self.put_zeros(padded - self.len);
    }

    pub fn put_decimal(&mut self, value: u64) {
        let mut digits = [0u8; 20];
        let mut start = digits.len();
        let mut rest = value;
        loop {
            start -= 1;
            digits[start] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.put(&digits[start..]);
    }

    pub fn put_ipv4(&mut self, ip: [u8; 4]) {
        for (i, octet) in ip.iter().enumerate() {
            if i > 0 {
                self.put(b".");
            }
            self.put_decimal(u64::from(*octet));
        }
    }

    /// Overwrites bytes already written, e.g. a length field known only at the end.
    pub fn patch(&mut self, at: usize, bytes: &[u8]) {
        if self.overflow || at + bytes.len() > self.len {
            return;
        }
        self.buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    pub fn finish(self) -> Option<&'a [u8]> {
        if self.overflow {
            None
        } else {
            Some(&self.buf[..self.len])
        }
    }
}

pub fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

pub fn parse_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut value: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(b - b'0');
    }
    u16::try_from(value).ok()
}

pub fn parse_ipv4(bytes: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = bytes.split(|&b| b == b'.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part[0] == b'0') {
            return None;
        }
        let mut value: u16 = 0;
        for &b in part {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u16::from(b - b'0');
        }
        *slot = u8::try_from(value).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_reports_overflow_and_ignores_later_writes() {
        let mut buf = [0u8; 4];
        let mut w = Writer::new(&mut buf);
        w.put(b"abc");
        w.put(b"de");
        w.put(b"f");
        assert_eq!(w.finish(), None);
    }

    #[test]
    fn writer_formats_decimal_and_aligns() {
        let mut buf = [0xffu8; 32];
        let mut w = Writer::new(&mut buf);
        w.put_decimal(0);
        w.put_decimal(u64::MAX);
        assert_eq!(w.finish(), Some(&b"018446744073709551615"[..]));
        let mut buf = [0xffu8; 8];
        let mut w = Writer::new(&mut buf);
        w.put(b"ab");
        w.align(4);
        assert_eq!(w.finish(), Some(&b"ab\0\0"[..]));
    }

    #[test]
    fn parse_u16_accepts_range_and_rejects_garbage() {
        let cases: [(&[u8], Option<u16>); 6] = [
            (b"8000", Some(8000)),
            (b"65535", Some(65535)),
            (b"65536", None),
            (b"", None),
            (b"80a", None),
            (b"-1", None),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_u16(input), expected, "{input:?}");
        }
    }

    #[test]
    fn parse_ipv4_is_strict() {
        let cases: [(&[u8], Option<[u8; 4]>); 6] = [
            (b"0.0.0.0", Some([0, 0, 0, 0])),
            (b"192.168.1.254", Some([192, 168, 1, 254])),
            (b"256.1.1.1", None),
            (b"1.2.3", None),
            (b"1.2.3.4.5", None),
            (b"01.2.3.4", None),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_ipv4(input), expected, "{input:?}");
        }
    }

    #[test]
    fn trim_strips_both_ends() {
        assert_eq!(trim(b"  a b \n"), b"a b");
        assert_eq!(trim(b"   "), b"");
    }
}
