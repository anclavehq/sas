#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    InvalidBase64,
    WrongLength,
}

const KEY_LEN: usize = 32;
const ENCODED_KEY_LEN: usize = 44;

fn sextet(c: u8) -> Option<u32> {
    let value = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Decodes a canonical, padded standard-base64 WireGuard key.
pub fn decode_key(encoded: &[u8]) -> Result<[u8; KEY_LEN], KeyError> {
    if encoded.len() != ENCODED_KEY_LEN {
        return Err(
            if encoded.iter().all(|&c| c == b'=' || sextet(c).is_some()) {
                KeyError::WrongLength
            } else {
                KeyError::InvalidBase64
            },
        );
    }
    if encoded[43] != b'=' {
        return Err(KeyError::WrongLength);
    }
    let mut out = [0u8; KEY_LEN];
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut written = 0;
    for &c in &encoded[..43] {
        acc = (acc << 6) | sextet(c).ok_or(KeyError::InvalidBase64)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out[written] = (acc >> bits) as u8;
            written += 1;
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return Err(KeyError::InvalidBase64);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_key_round_trips_known_vectors() {
        let cases: [(&[u8], [u8; 32]); 2] = [
            (b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", [0u8; 32]),
            (
                b"//////////////////////////////////////////8=",
                [0xffu8; 32],
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_key(input), Ok(expected));
        }
    }

    #[test]
    fn decode_key_decodes_mixed_alphabet() {
        let key =
            decode_key(b"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").expect("valid vector");
        assert_eq!(&key[..4], &[0xc8, 0x09, 0xf3, 0xe5]);
        assert_eq!(key[31], 0x69);
    }

    #[test]
    fn decode_key_rejects_bad_input() {
        let cases: [(&[u8], KeyError); 4] = [
            (b"not-a-valid-wireguard-key", KeyError::InvalidBase64),
            (b"AAAA", KeyError::WrongLength),
            (
                b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",
                KeyError::InvalidBase64,
            ),
            (
                b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                KeyError::WrongLength,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_key(input), Err(expected), "{input:?}");
        }
    }
}
