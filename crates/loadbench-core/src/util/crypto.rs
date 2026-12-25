//! Constant-time comparisons and lowercase hex/SHA-256 helpers.

use ring::digest::{SHA256, digest};
use subtle::ConstantTimeEq;

/// Compare two byte slices in constant time without leaking length differences.
///
/// Both inputs are SHA-256-digested into fixed 32-byte buffers before calling
/// [`subtle::ConstantTimeEq::ct_eq`].
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = digest(&SHA256, a);
    let db = digest(&SHA256, b);
    let mut ha = [0u8; 32];
    let mut hb = [0u8; 32];
    ha.copy_from_slice(da.as_ref());
    hb.copy_from_slice(db.as_ref());
    bool::from(ha.ct_eq(&hb))
}

/// Compare two fixed-size byte arrays in constant time (e.g., pre-hashed SHA-256 digests).
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn constant_time_eq_fixed<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Compute the lowercase hexadecimal SHA-256 digest of `data`.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    bytes_to_lower_hex(digest(&SHA256, data).as_ref())
}

/// Encode `bytes` as lowercase hexadecimal ASCII.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Decode a single ASCII hex digit into its nibble value (`0..=15`).
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "crypto_tests.rs"]
mod tests;
