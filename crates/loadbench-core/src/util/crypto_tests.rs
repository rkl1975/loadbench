use super::*;

#[test]
fn constant_time_eq_compares_via_sha256() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"alpha", b"alpha"));
    assert!(!constant_time_eq(b"alpha", b"alphb"));
    assert!(!constant_time_eq(b"short", b"much-longer-slice"));
    assert!(!constant_time_eq(b"", b"x"));
}

#[test]
fn constant_time_eq_fixed_checks_arrays() {
    let left = [0x11u8; 32];
    let right = [0x11u8; 32];
    let mut diff = [0x11u8; 32];
    diff[31] = 0x12;

    assert!(constant_time_eq_fixed(&left, &right));
    assert!(!constant_time_eq_fixed(&left, &diff));
    assert!(constant_time_eq_fixed(&[1u8, 2, 3, 4], &[1u8, 2, 3, 4]));
    assert!(!constant_time_eq_fixed(&[1u8, 2, 3, 4], &[1u8, 2, 3, 5]));
}

#[test]
fn sha256_hex_matches_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn bytes_to_lower_hex_and_hex_nibble() {
    assert_eq!(bytes_to_lower_hex(&[]), "");
    assert_eq!(bytes_to_lower_hex(&[0x00, 0x0a, 0x1f, 0xff]), "000a1fff");

    for (b, expected) in [
        (b'0', Some(0)),
        (b'9', Some(9)),
        (b'a', Some(10)),
        (b'f', Some(15)),
        (b'A', Some(10)),
        (b'F', Some(15)),
        (b'g', None),
        (b'G', None),
        (b'/', None),
        (b':', None),
    ] {
        assert_eq!(hex_nibble(b), expected);
    }
}
