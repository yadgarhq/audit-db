//! The retention knob (`plans/the-audit-module.md`, "Retention"; ADR-1699):
//! `retention.days`, rendered as `RETENTION_DAYS`, read from the environment
//! with no compiled-in default (ADR-0569) and refused outside 1 to 3650.
//!
//! AU4 reads and holds it; AU5's sweep deletes rows older than it.

use super::{env_parsed, BootError};

/// The variable the chart renders `retention.days` as.
pub const RETENTION_DAYS_KEY: &str = "RETENTION_DAYS";
/// The chart key an operator sets.
pub const RETENTION_DAYS_CHART_KEY: &str = "retention.days";
/// The lowest value accepted.
pub const MIN_DAYS: u32 = 1;
/// The highest value accepted.
pub const MAX_DAYS: u32 = 3650;

/// The retention window, as `configure` reads it at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub days: u32,
}

/// Read the retention window through `env`, refusing rather than guessing.
///
/// The lookup is passed in, for the reason `pool_config` gives: a test states
/// a whole environment without mutating the process.
///
/// THE RANGE IS CHECKED HERE, NOT ONLY BY THE SCHEMA. The chart's bounds bind
/// a render through this chart only, and a window of 0 days would delete every
/// row on the first sweep. The binary is the one place every deployment
/// passes through.
pub fn retention(env: impl Fn(&str) -> Option<String>) -> Result<Retention, BootError> {
    let days: u32 = env_parsed(&env, RETENTION_DAYS_KEY, RETENTION_DAYS_CHART_KEY)?;
    if !(MIN_DAYS..=MAX_DAYS).contains(&days) {
        return Err(BootError::OutOfRange {
            key: RETENTION_DAYS_KEY,
            chart_key: RETENTION_DAYS_CHART_KEY,
            value: days,
        });
    }
    Ok(Retention { days })
}

#[cfg(test)]
mod tests;
