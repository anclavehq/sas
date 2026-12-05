//! HTTP/1.x response framing for a `Connection: close` exchange. Pure: it only sees
//! decrypted bytes and is told separately how the TLS stream ended.

use super::HttpsError;
use crate::http::complete_head;
use crate::text::trim;

const MAX_HEAD: usize = 8192;
const STATUS_LINE_PREFIX: &[u8] = b"HTTP/1.";
const STATUS_CODE_START: usize = STATUS_LINE_PREFIX.len() + 2;
const STATUS_CODE_END: usize = STATUS_CODE_START + 3;

enum Body {
    AwaitingHead,
    Counted { remaining: u64 },
    UntilClose,
}

pub(super) struct Response {
    head: [u8; MAX_HEAD],
    head_len: usize,
    body: Body,
}

fn parse_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

fn parse_status(line: &[u8]) -> Option<u16> {
    if !line.starts_with(STATUS_LINE_PREFIX)
        || !line.get(STATUS_LINE_PREFIX.len())?.is_ascii_digit()
        || *line.get(STATUS_LINE_PREFIX.len() + 1)? != b' '
        || !matches!(line.get(STATUS_CODE_END), None | Some(b' '))
    {
        return None;
    }
    let code = parse_decimal(line.get(STATUS_CODE_START..STATUS_CODE_END)?)?;
    u16::try_from(code).ok()
}

fn lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

fn parse_head(head: &[u8]) -> Result<Body, HttpsError> {
    let mut lines = lines(head);
    let status = lines
        .next()
        .and_then(parse_status)
        .ok_or(HttpsError::MalformedResponse)?;
    if !(200..300).contains(&status) {
        return Err(HttpsError::Status(status));
    }

    let mut content_length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(HttpsError::MalformedResponse)?;
        let (name, value) = (&line[..colon], trim(&line[colon + 1..]));
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(HttpsError::MalformedResponse);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            let length = parse_decimal(value).ok_or(HttpsError::MalformedResponse)?;
            if content_length.is_some_and(|previous| previous != length) {
                return Err(HttpsError::MalformedResponse);
            }
            content_length = Some(length);
        }
    }
    Ok(match content_length {
        Some(remaining) => Body::Counted { remaining },
        None => Body::UntilClose,
    })
}

impl Response {
    pub(super) fn new() -> Response {
        Response {
            head: [0; MAX_HEAD],
            head_len: 0,
            body: Body::AwaitingHead,
        }
    }

    pub(super) fn feed(
        &mut self,
        mut data: &[u8],
        sink: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), HttpsError> {
        if matches!(self.body, Body::AwaitingHead) {
            let previous = self.head_len;
            let copied = data.len().min(MAX_HEAD - previous);
            self.head[previous..previous + copied].copy_from_slice(&data[..copied]);
            self.head_len += copied;
            let Some(end) = complete_head(&self.head[..self.head_len]) else {
                return if copied < data.len() {
                    Err(HttpsError::MalformedResponse)
                } else {
                    Ok(())
                };
            };
            self.body = parse_head(&self.head[..end])?;
            data = &data[end - previous..];
        }
        if data.is_empty() {
            return Ok(());
        }
        if let Body::Counted { remaining } = &mut self.body {
            *remaining = remaining
                .checked_sub(data.len() as u64)
                .ok_or(HttpsError::MalformedResponse)?;
        }
        if sink(data) {
            Ok(())
        } else {
            Err(HttpsError::Aborted)
        }
    }

    pub(super) fn is_complete(&self) -> bool {
        matches!(self.body, Body::Counted { remaining: 0 })
    }

    /// The peer ended the stream with a TLS close_notify.
    pub(super) fn finish(&self) -> Result<(), HttpsError> {
        match self.body {
            Body::UntilClose | Body::Counted { remaining: 0 } => Ok(()),
            Body::AwaitingHead | Body::Counted { .. } => Err(HttpsError::Truncated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(chunks: &[&[u8]]) -> (Result<(), HttpsError>, Vec<u8>, bool) {
        let mut body = Vec::new();
        let mut response = Response::new();
        let mut sink = |chunk: &[u8]| {
            body.extend_from_slice(chunk);
            true
        };
        let mut result = Ok(());
        for chunk in chunks {
            result = response.feed(chunk, &mut sink);
            if result.is_err() {
                break;
            }
        }
        let result = result.and_then(|()| response.finish());
        (result, body, response.is_complete())
    }

    #[test]
    fn counted_body_split_across_records_is_complete() {
        let (result, body, complete) = collect(&[
            b"HTTP/1.1 200 OK\r\nContent-Le",
            b"ngth: 5\r\n\r\nhe",
            b"llo",
        ]);
        assert_eq!(result, Ok(()));
        assert_eq!(body, b"hello");
        assert!(complete);
    }

    #[test]
    fn short_counted_body_is_truncated() {
        let (result, body, complete) =
            collect(&[b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhel"]);
        assert_eq!(result, Err(HttpsError::Truncated));
        assert_eq!(body, b"hel");
        assert!(!complete);
    }

    #[test]
    fn body_longer_than_content_length_is_rejected() {
        let (result, _, _) = collect(&[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhello"]);
        assert_eq!(result, Err(HttpsError::MalformedResponse));
    }

    #[test]
    fn uncounted_body_ends_on_close() {
        let (result, body, complete) = collect(&[b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n", b"abc"]);
        assert_eq!(result, Ok(()));
        assert_eq!(body, b"abc");
        assert!(!complete);
    }

    #[test]
    fn close_before_head_is_truncated() {
        let (result, _, _) = collect(&[b"HTTP/1.1 200 OK\r\nContent-Len"]);
        assert_eq!(result, Err(HttpsError::Truncated));
    }

    #[test]
    fn non_success_status_is_reported_without_body() {
        let (result, body, _) = collect(&[b"HTTP/1.1 429 Too Many Requests\r\n\r\nslow down"]);
        assert_eq!(result, Err(HttpsError::Status(429)));
        assert!(body.is_empty());
    }

    #[test]
    fn malformed_heads_are_rejected() {
        for head in [
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"ICY 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon here\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(collect(&[head]).0, Err(HttpsError::MalformedResponse));
        }
    }

    #[test]
    fn oversized_head_is_rejected() {
        let mut head = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        head.resize(MAX_HEAD + 1, b'a');
        assert_eq!(collect(&[&head]).0, Err(HttpsError::MalformedResponse));
    }

    #[test]
    fn sink_refusal_aborts() {
        let mut response = Response::new();
        let result = response.feed(b"HTTP/1.1 200 OK\r\n\r\nabc", &mut |_| false);
        assert_eq!(result, Err(HttpsError::Aborted));
    }
}
