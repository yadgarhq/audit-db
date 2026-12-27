//! The page token, without an engine.

use super::{decode, encode, After};

#[test]
fn a_token_decodes_to_the_position_it_was_encoded_from() {
    let after = After {
        micros: -1_500_001,
        id: "yadgar:auth-event:0000000a-0000-7000-8000-00000000000b".to_string(),
    };
    assert_eq!(decode(&encode(&after)).expect("decodes"), after);
}

#[test]
fn text_that_is_not_an_issued_token_is_refused() {
    let id = "yadgar:auth-event:0000000a-0000-7000-8000-00000000000b";
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    for bad in [
        "x".to_string(),
        "abc".to_string(),
        "zz".to_string(),
        hex("v2|0|yadgar:auth-event:0000000a-0000-7000-8000-00000000000b"),
        hex(&format!("v1|notanumber|{id}")),
        hex("v1|0|not-an-id"),
        hex(&format!("v1|{}|{id}", i64::MAX)),
        hex("v1|0"),
    ] {
        assert!(decode(&bad).is_err(), "{bad:?}");
    }
}
