//! Values that a driver binds to the statement of the user.
//!
//! A statement passes many layers on its way to the server: read-only checks, schemas, timeouts,
//! cancellation, retries. Its values travel beside it in the task, so that none of these layers has
//! to know them. The driver takes them where it sends the statement. They are never written into it.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::models::connection::DatabaseType;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum BoundValue {
    Null,
    Text(String),
    Integer(i64),
    /// Plain decimal notation, so that no digit is lost.
    Decimal(String),
    Boolean(bool),
    /// `2026-12-31`
    Date(String),
    /// `2026-12-31 23:59:59.123456`
    Timestamp(String),
}

impl BoundValue {
    /// The value as text, `None` for `NULL`. For servers that convert it to the type they expect.
    pub fn as_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Text(text) | Self::Decimal(text) | Self::Date(text) | Self::Timestamp(text) => Some(text.clone()),
            Self::Integer(number) => Some(number.to_string()),
            Self::Boolean(flag) => Some(flag.to_string()),
        }
    }
}

struct Bound {
    values: Vec<BoundValue>,
    taken: AtomicBool,
}

tokio::task_local! {
    static BOUND: Arc<Bound>;
}

/// How a server marks the place of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// `?`, in the order of the values.
    Question,
    /// `$1`
    Dollar,
    /// `@P1`
    AtP,
}

/// The markers of the databases whose driver binds values. `None` means that it does not.
pub fn marker(database_type: DatabaseType) -> Option<Marker> {
    match database_type {
        DatabaseType::Postgres
        | DatabaseType::Kingbase
        | DatabaseType::Highgo
        | DatabaseType::Uxdb
        | DatabaseType::Vastbase
        | DatabaseType::OpenGauss
        | DatabaseType::Gaussdb
        | DatabaseType::Kwdb
        | DatabaseType::Redshift => Some(Marker::Dollar),
        DatabaseType::Mysql | DatabaseType::Goldendb | DatabaseType::Sqlite | DatabaseType::Tibero => {
            Some(Marker::Question)
        }
        DatabaseType::SqlServer => Some(Marker::AtP),
        _ => None,
    }
}

/// Runs `statement` with these values. An `Ok` without the driver having bound them is an error:
/// the server must then have understood the markers as something else.
pub async fn with_bound_values<T>(
    values: Vec<BoundValue>,
    statement: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let bound = Arc::new(Bound { values, taken: AtomicBool::new(false) });
    let result = BOUND.scope(bound.clone(), statement).await?;
    if bound.values.is_empty() || bound.taken.load(Ordering::Acquire) {
        return Ok(result);
    }
    Err("The statement ran without its values: this connection cannot bind them.".to_string())
}

/// The values of the statement that is being sent, if it has any. Only for the place that sends the
/// statement of the user, never for one that a driver adds.
pub fn bound_values() -> Option<Vec<BoundValue>> {
    let bound = BOUND.try_with(Arc::clone).ok()?;
    bound.taken.store(true, Ordering::Release);
    (!bound.values.is_empty()).then(|| bound.values.clone())
}

/// Whether the statement has values, without taking them.
pub fn has_bound_values() -> bool {
    BOUND.try_with(|bound| !bound.values.is_empty()).unwrap_or(false)
}

/// Takes the values along to another thread.
pub fn with_same_values<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let bound = BOUND.try_with(Arc::clone).ok();
    move || match bound {
        Some(bound) => BOUND.sync_scope(bound, work),
        None => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn values_reach_the_driver_and_nothing_else() {
        assert_eq!(bound_values(), None);
        let values = vec![BoundValue::Integer(7), BoundValue::Null];
        let seen = with_bound_values(values.clone(), async {
            let there = tokio::task::spawn_blocking(with_same_values(bound_values)).await.unwrap();
            Ok((bound_values(), there))
        });
        assert_eq!(seen.await.unwrap(), (Some(values.clone()), Some(values.clone())));
        let ignored = with_bound_values(values, async { Ok(()) }).await;
        assert!(ignored.unwrap_err().contains("without its values"));
        with_bound_values(Vec::new(), async { Ok(()) }).await.unwrap();
        assert_eq!(bound_values(), None);
    }
}
