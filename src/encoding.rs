//! Common encodings (§4.1).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::Error;

/// Whether every char is printable ASCII (0x20..=0x7e).
pub fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Decode a lowercase, unprefixed hex string of exactly `len` bytes.
pub fn hex_exact(s: &str, len: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != len * 2 {
        return Err(format!(
            "{what}: expected {} hex chars, got {}",
            len * 2,
            s.len()
        ));
    }
    hex_lower(s, what)
}

/// Decode a lowercase, unprefixed hex string of any (even) length.
pub fn hex_lower(s: &str, what: &str) -> Result<Vec<u8>, String> {
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!("{what}: not lowercase hex"));
    }
    hex::decode(s).map_err(|e| format!("{what}: {e}"))
}

/// Decode standard Base64 with padding and no whitespace, rejecting non-canonical encodings.
pub fn base64_strict(s: &str, what: &str) -> Result<Vec<u8>, String> {
    let bytes = STANDARD.decode(s).map_err(|e| format!("{what}: {e}"))?;
    if STANDARD.encode(&bytes) != s {
        return Err(format!("{what}: non-canonical base64"));
    }
    Ok(bytes)
}

pub fn base64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Parse a JSON object strictly: UTF-8 without BOM, exactly the struct's fields (missing,
/// unknown and duplicate fields are refused by the serde derive with `deny_unknown_fields`),
/// integers only as plain unsigned decimals (serde_json refuses signs, fractions, exponents and
/// leading zeros when deserializing into `u32`/`u64`).
pub fn parse_strict_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    what: &str,
) -> Result<T, Error> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(Error::InvalidPackage(format!("{what}: BOM not allowed")));
    }
    serde_json::from_slice(bytes).map_err(|e| Error::InvalidPackage(format!("{what}: {e}")))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}
