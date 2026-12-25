use super::*;

#[test]
fn truncate_utf8_respects_char_boundaries() {
    assert_eq!(truncate_utf8("hello", 0), "");
    assert_eq!(truncate_utf8("hello", 3), "hel");
    assert_eq!(truncate_utf8("hello", 10), "hello");

    // 2-byte UTF-8 char: 'é'
    let two = "aé";
    assert_eq!(truncate_utf8(two, 1), "a");
    assert_eq!(truncate_utf8(two, 2), "a");
    assert_eq!(truncate_utf8(two, 3), "aé");

    // 4-byte UTF-8 char: '🦀'
    let four = "x🦀y";
    assert_eq!(truncate_utf8(four, 1), "x");
    assert_eq!(truncate_utf8(four, 4), "x");
    assert_eq!(truncate_utf8(four, 5), "x🦀");
}

#[test]
fn truncate_string_in_place_reports_truncation() {
    let mut s = "a🦀b".to_string();
    assert!(!truncate_string_in_place(&mut s, 10));
    assert_eq!(s, "a🦀b");

    assert!(truncate_string_in_place(&mut s, 4));
    assert_eq!(s, "a");

    assert!(!truncate_string_in_place(&mut s, 1));
    assert_eq!(s, "a");

    assert!(truncate_string_in_place(&mut s, 0));
    assert_eq!(s, "");
}

#[test]
fn truncate_utf8_with_ellipsis_handles_small_budgets() {
    assert_eq!(truncate_utf8_with_ellipsis("", 10, true), "");
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 0, true), "");
    assert_eq!(truncate_utf8_with_ellipsis("abc", 3, true), "abc");

    // Inside budget: never exceeds max_bytes, even for max_bytes <= 3.
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 1, true), "a");
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 2, true), "ab");
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 3, true), "abc");
    assert_eq!(truncate_utf8_with_ellipsis("🦀xyz", 3, true), "");
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 4, true), "a...");
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 5, true), "ab...");
    assert_eq!(truncate_utf8_with_ellipsis("a🦀bc", 5, true), "a...");

    // Outside budget: ellipsis appended after max_bytes prefix.
    assert_eq!(truncate_utf8_with_ellipsis("abcdef", 2, false), "ab...");
    assert_eq!(truncate_utf8_with_ellipsis("a🦀bc", 3, false), "a...");
    assert_eq!(truncate_utf8_with_ellipsis("abc", 3, false), "abc");
}

#[test]
fn percent_decode_lenient_preserves_plus_and_malformed_escapes() {
    assert_eq!(percent_decode_lenient("a%20b%2"), b"a b%2");
    assert_eq!(percent_decode_lenient("%zz%41"), b"%zzA");
    assert_eq!(percent_decode_lenient("+"), b"+");
    assert_eq!(percent_decode_lenient("%2f%2F"), b"//");
    assert_eq!(percent_decode_lenient("%ff"), &[0xff]);
}

#[test]
fn escape_json_pointer_escapes_tilde_and_slash() {
    assert_eq!(escape_json_pointer("plain"), "plain");
    assert_eq!(escape_json_pointer("a/b"), "a~1b");
    assert_eq!(escape_json_pointer("m~n"), "m~0n");
    assert_eq!(escape_json_pointer("~/~"), "~0~1~0");
}
