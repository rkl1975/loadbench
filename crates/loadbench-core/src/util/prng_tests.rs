use super::*;

#[test]
fn splitmix64_is_const_deterministic_and_matches_reference() {
    const ZERO: u64 = splitmix64(0);
    assert_eq!(ZERO, 0xe220_a839_7b1d_cdaf);
    assert_eq!(splitmix64(0), ZERO);
    assert_ne!(splitmix64(0), splitmix64(1));
    assert_ne!(splitmix64(1), splitmix64(2));
}
