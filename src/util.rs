use anyhow::{anyhow, Context, Result};
use base64::Engine;

/// Decode a standard base64 WireGuard key to 32 bytes.
pub(crate) fn decode_key(raw: &str, what: &str) -> Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .with_context(|| format!("{what} is not valid base64"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{what} does not decode to 32 bytes"))
}