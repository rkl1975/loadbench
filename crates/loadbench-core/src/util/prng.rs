//! Deterministic non-cryptographic PRNG primitives.

/// `splitmix64` finaliser for deriving deterministic per-VU seeds.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub const fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
#[path = "prng_tests.rs"]
mod tests;
