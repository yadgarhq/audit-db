use super::*;

fn env_with(value: Option<&'static str>) -> impl Fn(&str) -> Option<String> {
    move |key: &str| {
        if key == RETENTION_DAYS_KEY {
            value.map(str::to_string)
        } else {
            None
        }
    }
}

/// The chart's shipped 90 comes back as 90, and another value as itself:
/// proof the value is USED, not a compiled-in default behind the read.
#[test]
fn the_value_is_read_verbatim() {
    assert_eq!(
        retention(env_with(Some("90"))).unwrap(),
        Retention { days: 90 }
    );
    assert_eq!(
        retention(env_with(Some("7"))).unwrap(),
        Retention { days: 7 }
    );
}

/// The two ends of the range are accepted (plan: "a required integer
/// 1..3650").
#[test]
fn both_ends_of_the_range_are_accepted() {
    assert_eq!(retention(env_with(Some("1"))).unwrap().days, 1);
    assert_eq!(retention(env_with(Some("3650"))).unwrap().days, 3650);
}

/// Unset: boot fails naming the variable and its chart key (AU4 criterion 6).
#[test]
fn an_unset_value_names_the_variable_and_the_chart_key() {
    let err = retention(env_with(None)).unwrap_err().to_string();
    assert!(err.contains("RETENTION_DAYS is NOT SET"), "{err}");
    assert!(err.contains("Set the chart value retention.days."), "{err}");
}

/// Empty is not absent: Helm renders a nulled value as `""`.
#[test]
fn an_empty_value_refuses_with_its_own_sentence() {
    let err = retention(env_with(Some(""))).unwrap_err().to_string();
    assert!(err.contains("RETENTION_DAYS is set but EMPTY"), "{err}");
    assert!(err.contains("retention.days"), "{err}");
}

/// Not a whole number: refused, naming the variable, the chart key and the
/// value.
#[test]
fn an_unparsable_value_names_the_variable_the_chart_key_and_the_value() {
    let err = retention(env_with(Some("ninety"))).unwrap_err().to_string();
    assert!(err.contains("RETENTION_DAYS"), "{err}");
    assert!(err.contains("retention.days"), "{err}");
    assert!(err.contains("\"ninety\""), "{err}");
}

/// 0 would delete every row on the first sweep, and 3651 is past the plan's
/// bound: each is refused at boot, naming the knob and the range.
#[test]
fn a_value_outside_one_to_3650_is_refused() {
    for value in ["0", "3651"] {
        let err = retention(env_with(Some(value))).unwrap_err().to_string();
        assert!(
            err.contains(&format!("RETENTION_DAYS is \"{value}\"")),
            "{err}"
        );
        assert!(err.contains("retention.days"), "{err}");
        assert!(err.contains("1 to 3650"), "{err}");
    }
}

/// The variable and the chart key are the planned ones.
#[test]
fn the_variable_and_chart_key_are_the_planned_ones() {
    assert_eq!(RETENTION_DAYS_KEY, "RETENTION_DAYS");
    assert_eq!(RETENTION_DAYS_CHART_KEY, "retention.days");
    assert_eq!((MIN_DAYS, MAX_DAYS), (1, 3650));
}
