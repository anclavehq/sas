//! Public IP as reported by ipinfo.io (JSON) or api.ipify.org (plain text).

use crate::json::{Event, Value};

pub const IPINFO_HOST: &str = "ipinfo.io";
pub const IPINFO_PATH: &str = "/json";
pub const IPIFY_HOST: &str = "api.ipify.org";
pub const IPIFY_PATH: &str = "/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Default for Field<N> {
    fn default() -> Self {
        Field {
            bytes: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> Field<N> {
    /// Values longer than the field, not UTF-8 or with control characters are dropped
    /// rather than cut or passed on to the JSON API.
    fn set(&mut self, value: &[u8]) {
        let printable = value.iter().all(|&b| b >= 0x20 && b != 0x7f);
        if value.len() <= N && printable && core::str::from_utf8(value).is_ok() {
            self.bytes[..value.len()].copy_from_slice(value);
            self.len = value.len();
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

const IP_TEXT_MAX: usize = 45;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PublicIp {
    pub ip: Field<IP_TEXT_MAX>,
    pub region: Field<64>,
    pub country: Field<64>,
    pub city: Field<64>,
}

fn is_ip_text(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= IP_TEXT_MAX
        && value
            .iter()
            .all(|b| b.is_ascii_hexdigit() || *b == b'.' || *b == b':')
}

#[derive(Default)]
pub struct IpInfoCollector {
    found: PublicIp,
}

impl IpInfoCollector {
    pub fn on_event(&mut self, event: &Event) {
        let Event::Value {
            depth: 1,
            key,
            value: Value::String(value),
        } = *event
        else {
            return;
        };
        match key {
            b"ip" if is_ip_text(value) => self.found.ip.set(value),
            b"region" => self.found.region.set(value),
            b"country" => self.found.country.set(value),
            b"city" => self.found.city.set(value),
            _ => {}
        }
    }

    pub fn result(&self) -> Option<PublicIp> {
        (self.found.ip.len > 0).then_some(self.found)
    }
}

pub fn from_plain_text(body: &[u8]) -> Option<PublicIp> {
    let ip = crate::text::trim(body);
    if !is_ip_text(ip) {
        return None;
    }
    let mut out = PublicIp::default();
    out.ip.set(ip);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Parser;

    #[test]
    fn ipinfo_fields_are_extracted_and_ip_validated() {
        let cases: [(&[u8], Option<&[u8]>); 3] = [
            (br#"{"ip":"203.0.113.9","city":"Amsterdam","region":"North Holland","country":"NL","loc":"1,2"}"#, Some(b"203.0.113.9")),
            (br#"{"ip":"<script>","city":"x"}"#, None),
            (br#"{"bogon":true}"#, None),
        ];
        for (doc, expected_ip) in cases {
            let mut collector = IpInfoCollector::default();
            let mut parser = Parser::new();
            parser
                .feed(doc, &mut |e| collector.on_event(&e))
                .expect("valid");
            let result = collector.result();
            assert_eq!(
                result.map(|r| r.ip),
                expected_ip.map(|ip| {
                    let mut f = Field::default();
                    f.set(ip);
                    f
                })
            );
            if let Some(r) = result {
                assert_eq!(r.city.as_bytes(), b"Amsterdam");
                assert_eq!(r.country.as_bytes(), b"NL");
            }
        }
    }

    #[test]
    fn plain_text_ip_is_trimmed_and_validated() {
        assert_eq!(from_plain_text(b" 2001:db8::1\n").map(|p| p.ip), {
            let mut f = Field::default();
            f.set(b"2001:db8::1");
            Some(f)
        });
        assert_eq!(from_plain_text(b"<html>"), None);
        assert_eq!(from_plain_text(b""), None);
    }
}
