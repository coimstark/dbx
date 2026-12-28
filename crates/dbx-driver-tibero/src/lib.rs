#![recursion_limit = "256"]

pub use dbx_driver_support::db::*;
pub use dbx_driver_support::{db, execution, models};
pub use dbx_sql_core::sql;
pub use dbx_types::types;

pub mod dsn;
pub mod sql_catalog;

mod client;
pub use client::*;
mod native;

/// Parameter value supported by native Tibero prepared statements.
#[derive(Debug, Clone, PartialEq)]
pub enum TiberoParam {
    Null,
    Text(String),
    Clob(String),
    Integer(i64),
    Float(f64),
    Decimal(String),
    Binary(Vec<u8>),
}

/// Streamed item emitted by [`stream_first_result_set`].
#[derive(Debug, Clone)]
pub enum TiberoStreamItem {
    Columns { columns: Vec<String>, column_types: Vec<String> },
    Row(Vec<serde_json::Value>),
}
