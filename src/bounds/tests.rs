//! The time conversion and the id pattern, without an engine. The field rules
//! as a caller meets them are `tests/bounds.rs`.

use prost_types::Timestamp;

use super::{id, micros, timestamp, MAX_MICROS, MIN_MICROS};

#[test]
fn micros_and_timestamp_round_trip_on_both_sides_of_the_epoch() {
    for m in [
        0,
        1,
        -1,
        1_796_083_200_000_000,
        MIN_MICROS,
        MAX_MICROS,
        -1_500_001,
    ] {
        assert_eq!(micros(&timestamp(m), "t").expect("in range"), m, "{m}");
    }
}

#[test]
fn the_datetime_range_ends_are_accepted_and_one_past_is_refused() {
    let past_max = timestamp(MAX_MICROS + 1);
    let before_min = timestamp(MIN_MICROS - 1);
    assert!(micros(&past_max, "t").is_err());
    assert!(micros(&before_min, "t").is_err());
    let overflow = Timestamp {
        seconds: i64::MAX,
        nanos: 0,
    };
    assert!(micros(&overflow, "t").is_err());
}

#[test]
fn sub_microsecond_and_out_of_range_nanos_are_refused() {
    for nanos in [1, 999, -1, 1_000_000_000] {
        let ts = Timestamp { seconds: 0, nanos };
        assert!(micros(&ts, "t").is_err(), "nanos {nanos}");
    }
    assert!(micros(
        &Timestamp {
            seconds: 0,
            nanos: 1000
        },
        "t"
    )
    .is_ok());
}

#[test]
fn the_id_pattern_is_the_prefix_and_36_lower_hex_or_hyphens() {
    let good = "yadgar:auth-event:0000000a-0000-7000-8000-00000000000b";
    assert!(id(good).is_ok());
    for bad in [
        "",
        "yadgar:auth-event:",
        "yadgar:auth-event:0000000A-0000-7000-8000-00000000000B",
        "yadgar:auth-event:0000000a-0000-7000-8000-00000000000",
        "yadgar:auth-event:0000000a-0000-7000-8000-00000000000bf",
        "yadgar:auth-evnt:0000000a-0000-7000-8000-00000000000b",
        "yadgar:auth-event:0000000a-0000-7000-8000-00000000000g",
    ] {
        assert!(id(bad).is_err(), "{bad:?}");
    }
}
