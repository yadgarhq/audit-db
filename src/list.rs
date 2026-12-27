//! `ListAuthEvents`: the read an attested administrator makes, through `audit`
//! and the gateway (`plans/the-audit-module.md`, Behaviour (`audit-db`)).
//!
//! - Filters: `since` (inclusive), `until` (exclusive), `source_addr`,
//!   `self_asserted_user_id`, `outcome`. Each one given is one `AND`.
//! - Order: `occurred_at` DESC, then `id` DESC, so a page boundary between
//!   two events of one microsecond is still total.
//! - `page_size` 0 means 100; 1 to 500 is accepted; above 500 is
//!   `INVALID_ARGUMENT`.
//! - `page_token` is opaque keyset text over `(occurred_at, id)`: the last
//!   event of the page before. A token that does not decode is
//!   `INVALID_ARGUMENT`. The last page's token is empty.
//!
//! A filter value is held to the rule its field has on a record: an address
//! not in display form, a user outside 1 to 160 bytes, or an `UNSPECIFIED`
//! outcome can match no stored row, so it is refused rather than answered
//! with an empty page.
//!
//! One statement, outside any transaction: a single `SELECT` is consistent on
//! its own, and it takes no lock.

use sqlx::{MySql, MySqlPool, QueryBuilder};
use tonic::Status;
use yadgar_dial::Deadline;

use crate::bounds::{self, Row, Stored};
use crate::pb::yadgar::audit::v1::{ListAuthEventsRequest, ListAuthEventsResponse};
use crate::sql::status::internal;

/// The page size a `page_size` of 0 asks for.
pub const DEFAULT_PAGE_SIZE: u32 = 100; // ADR-0569-EXCEPTION(CB): the plan's contract constant.
/// The largest page a caller may ask for.
pub const MAX_PAGE_SIZE: u32 = 500; // ADR-0569-EXCEPTION(CB): the plan's contract constant.

/// The token's version tag. A token is the hex of `v1|<micros>|<id>`.
const TOKEN_VERSION: &str = "v1";

/// The keyset position a token names: the last event of the page before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct After {
    pub micros: i64,
    pub id: String,
}

/// The checked request.
struct Query {
    since: Option<i64>,
    until: Option<i64>,
    source_addr: Option<String>,
    user: Option<String>,
    outcome: Option<i32>,
    page_size: u32,
    after: Option<After>,
}

fn check(request: ListAuthEventsRequest) -> Result<Query, Status> {
    let page_size = match request.page_size {
        0 => DEFAULT_PAGE_SIZE,
        n if n <= MAX_PAGE_SIZE => n,
        _ => {
            return Err(Status::invalid_argument(format!(
                "page_size must be 0 (meaning {DEFAULT_PAGE_SIZE}) to {MAX_PAGE_SIZE}"
            )))
        }
    };
    let since = request
        .since
        .as_ref()
        .map(|t| bounds::micros(t, "since"))
        .transpose()?;
    let until = request
        .until
        .as_ref()
        .map(|t| bounds::micros(t, "until"))
        .transpose()?;
    if let Some(addr) = &request.source_addr {
        bounds::source_addr(addr, "source_addr")?;
    }
    if let Some(user) = &request.self_asserted_user_id {
        bounds::user(user, "self_asserted_user_id")?;
    }
    if let Some(outcome) = request.outcome {
        bounds::outcome(outcome)?;
    }
    let after = match request.page_token.as_str() {
        "" => None,
        token => Some(decode(token)?),
    };
    Ok(Query {
        since,
        until,
        source_addr: request.source_addr,
        user: request.self_asserted_user_id,
        outcome: request.outcome,
        page_size,
        after,
    })
}

/// Check the request, then read one page.
pub async fn list(
    pool: &MySqlPool,
    deadline: Deadline,
    request: ListAuthEventsRequest,
) -> Result<ListAuthEventsResponse, Status> {
    let query = check(request)?;
    let mut held = bounds::acquire(pool, deadline).await?;
    let mut rows = page(&query)
        .build_query_as::<Stored>()
        .fetch_all(held.conn())
        .await
        .map_err(internal)?;
    // One row past the page says whether another page exists.
    let more = rows.len() > query.page_size as usize;
    rows.truncate(query.page_size as usize);
    let events: Vec<Row> = rows.into_iter().map(Row::from).collect();
    let next_page_token = match (more, events.last()) {
        (true, Some(last)) => encode(&After {
            micros: last.occurred_micros,
            id: last.id.clone(),
        }),
        _ => String::new(),
    };
    Ok(ListAuthEventsResponse {
        events: events.into_iter().map(Row::into_event).collect(),
        next_page_token,
    })
}

/// The page's statement. Every value is a bind; only fixed text is pushed.
fn page(q: &Query) -> QueryBuilder<MySql> {
    let mut b = QueryBuilder::new(
        "SELECT id, TIMESTAMPDIFF(MICROSECOND, '1970-01-01 00:00:00', occurred_at), kind, \
         outcome, self_asserted_user_id, source_addr FROM auth_event WHERE 1 = 1",
    );
    if let Some(since) = q.since {
        b.push(" AND occurred_at >= TIMESTAMPADD(MICROSECOND, ")
            .push_bind(since)
            .push(", '1970-01-01 00:00:00')");
    }
    if let Some(until) = q.until {
        b.push(" AND occurred_at < TIMESTAMPADD(MICROSECOND, ")
            .push_bind(until)
            .push(", '1970-01-01 00:00:00')");
    }
    if let Some(addr) = &q.source_addr {
        b.push(" AND source_addr = ").push_bind(addr.clone());
    }
    if let Some(user) = &q.user {
        b.push(" AND self_asserted_user_id = ")
            .push_bind(user.clone());
    }
    if let Some(outcome) = q.outcome {
        b.push(" AND outcome = ").push_bind(outcome);
    }
    if let Some(after) = &q.after {
        b.push(" AND (occurred_at < TIMESTAMPADD(MICROSECOND, ")
            .push_bind(after.micros)
            .push(", '1970-01-01 00:00:00') OR (occurred_at = TIMESTAMPADD(MICROSECOND, ")
            .push_bind(after.micros)
            .push(", '1970-01-01 00:00:00') AND id < ")
            .push_bind(after.id.clone())
            .push("))");
    }
    b.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(q.page_size + 1);
    b
}

/// The token for a keyset position.
pub fn encode(after: &After) -> String {
    format!("{TOKEN_VERSION}|{}|{}", after.micros, after.id)
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The keyset position a token names, or `INVALID_ARGUMENT`.
pub fn decode(token: &str) -> Result<After, Status> {
    let refused = || Status::invalid_argument("page_token is not a token this store issued");
    if !token.len().is_multiple_of(2) {
        return Err(refused());
    }
    let bytes = (0..token.len())
        .step_by(2)
        .map(|i| {
            token
                .get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(refused)?;
    let text = String::from_utf8(bytes).map_err(|_| refused())?;
    let mut parts = text.splitn(3, '|');
    let (Some(TOKEN_VERSION), Some(micros), Some(id)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(refused());
    };
    let micros: i64 = micros.parse().map_err(|_| refused())?;
    if !(bounds::MIN_MICROS..=bounds::MAX_MICROS).contains(&micros) || bounds::id(id).is_err() {
        return Err(refused());
    }
    Ok(After {
        micros,
        id: id.to_string(),
    })
}

#[cfg(test)]
mod tests;
