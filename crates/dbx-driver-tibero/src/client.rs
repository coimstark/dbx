use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tibero::{Pool, Tls};
use tokio_util::sync::CancellationToken;

use crate::dsn::{resolve_tibero_dsn, DEFAULT_TIBERO_PORT};
use crate::execution::{resolve_query_timeout, MAX_ROWS, QUERY_CANCELED};
use crate::models::connection::ConnectionConfig;
use crate::native::{self, map_tibero_error};
use crate::sql_catalog::{
    declared_type, explain_plan_sql, fetch_explain_plan_sql, format_plan_rows, get_columns_sql, list_constraints_sql,
    list_foreign_keys_sql, list_indexes_sql, list_objects_sql, list_schemas_sql, list_tables_sql, list_triggers_sql,
    object_source_sql, schema_foreign_keys_sql, set_current_schema_sql,
};
use crate::types::{
    ColumnInfo, ConstraintInfo, DatabaseInfo, ForeignKeyInfo, IndexInfo, ObjectInfo, QueryResult, TableInfo,
    TriggerInfo,
};
use crate::{TiberoParam, TiberoStreamItem};
use dbx_sql_core::object_source_sql::ensure_oracle_ddl_terminated;
use dbx_sql_core::query_execution_sql::check_read_only;
use dbx_sql_core::sql::starts_with_oracle_plsql_block;
use dbx_types::models::connection::DatabaseType;

/// Everything that is needed to connect.
pub(crate) struct Target {
    pub definition: String,
    pub dsn_alias: String,
    pub username: String,
    pub password: String,
    pub tls: Option<Tls>,
    pub connect_timeout_secs: u64,
    pub query_timeout_secs: Option<u64>,
    pub read_only: bool,
}

pub(crate) struct Statement<'a> {
    pub sql: &'a str,
    pub params: &'a [TiberoParam],
    pub max_rows: usize,
    pub timeout: Option<Duration>,
}

struct TiberoClientInner {
    pool: Pool,
    query_timeout: Option<Duration>,
    /// Whether a connection of the pool may be left in another schema than the default one.
    schema_changed: AtomicBool,
}

/// Asynchronous Tibero client.
#[derive(Clone)]
pub struct TiberoClient {
    inner: Arc<TiberoClientInner>,
    pub default_schema: String,
    /// The schema of names without one, when it is not the default one.
    schema: Option<String>,
    /// `DB_NAME` of the server, the only database of a connection.
    database: String,
    pub dsn_alias: String,
    pub read_only: bool,
}

/// Callers check too, but the driver is the last point that every path goes through.
fn refuse_write_when_read_only(client: &TiberoClient, sql: &str) -> Result<(), String> {
    if client.read_only {
        return check_read_only(sql, &client.dsn_alias, DatabaseType::Tibero);
    }
    Ok(())
}

pub async fn connect(config: &ConnectionConfig, host: &str, port: u16) -> Result<TiberoClient, String> {
    if config.external_config.as_ref().is_some_and(|external| external.pointer("/tibero/driverHost").is_some()) {
        return Err(
            "This connection ran on another computer through the external Tibero driver, which does not exist \
                    any more. Edit it: the host is now reached from this computer, or through an SSH tunnel."
                .to_string(),
        );
    }
    let settings = config.tibero_settings();
    let username = config.username.trim();
    if username.is_empty() {
        return Err("Tibero username is required".to_string());
    }
    let password = config.password.as_str();
    if password.is_empty() {
        return Err("Tibero password is required".to_string());
    }
    let database = config.database.as_deref().unwrap_or("tibero");
    let effective_port = if port == 0 {
        if config.port == 0 {
            DEFAULT_TIBERO_PORT
        } else {
            config.port
        }
    } else {
        port
    };

    let resolved_dsn = resolve_tibero_dsn(
        host,
        effective_port,
        database,
        settings.dsn_alias.as_deref(),
        settings.dsn_file.as_deref(),
    )?;

    let target = Target {
        definition: resolved_dsn.definition,
        dsn_alias: resolved_dsn.dsn_alias,
        username: username.to_string(),
        password: password.to_string(),
        tls: tls(config)?,
        connect_timeout_secs: config.effective_connect_timeout_secs().clamp(1, 30),
        query_timeout_secs: resolve_query_timeout(Some(config.effective_query_timeout_secs()))
            .map(|timeout| timeout.as_secs()),
        read_only: config.read_only,
    };
    let pool = native::open(&target).await?;
    let mut client = TiberoClient::new(pool, &target);
    client.database = if database.trim().is_empty() { client.dsn_alias.clone() } else { database.to_string() };
    Ok(client)
}

/// The certificate is checked unless the parameter `insecure=true` asks for encryption only.
fn tls(config: &ConnectionConfig) -> Result<Option<Tls>, String> {
    if !config.ssl {
        return Ok(None);
    }
    let insecure = config.url_params.as_deref().unwrap_or_default().split('&').any(|part| {
        part.split_once('=').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("insecure") && ["true", "yes", "1"].contains(&value.trim())
        })
    });
    let authority = config.ca_cert_path.trim();
    Ok(Some(match authority {
        _ if insecure => Tls::Unverified,
        "" => Tls::Verified,
        file => Tls::Authority(
            std::fs::read(file).map_err(|error| format!("Cannot read the CA certificate {file}: {error}"))?,
        ),
    }))
}

impl TiberoClient {
    fn new(pool: Pool, target: &Target) -> Self {
        let query_timeout = target.query_timeout_secs.map(Duration::from_secs);
        Self {
            inner: Arc::new(TiberoClientInner { pool, query_timeout, schema_changed: AtomicBool::new(false) }),
            default_schema: target.username.to_ascii_uppercase(),
            schema: None,
            database: String::new(),
            dsn_alias: target.dsn_alias.clone(),
            read_only: target.read_only,
        }
    }

    /// The same client, whose statements find names without a schema in this one.
    pub fn in_schema(&self, schema: Option<&str>) -> Self {
        let schema = schema.map(str::trim).filter(|schema| !schema.is_empty());
        let schema = schema.filter(|schema| !schema.eq_ignore_ascii_case(&self.default_schema));
        Self { schema: schema.map(str::to_string), ..self.clone() }
    }

    /// The statement that a connection of the pool needs first. The pool keeps the settings of
    /// its connections, so after the first change every use says which schema it wants.
    fn schema_sql(&self) -> Option<String> {
        if self.schema.is_some() {
            self.inner.schema_changed.store(true, Ordering::SeqCst);
        } else if !self.inner.schema_changed.load(Ordering::SeqCst) {
            return None;
        }
        Some(set_current_schema_sql(self.schema.as_deref().unwrap_or(&self.default_schema)))
    }

    /// A connection of the pool that is in the schema of this client.
    async fn connection(&self) -> Result<tibero::Connection, String> {
        let mut connection = self.inner.pool.acquire().await.map_err(map_tibero_error)?;
        if let Some(sql) = self.schema_sql() {
            tibero::query(sql).execute(&mut connection).await.map_err(map_tibero_error)?;
        }
        Ok(connection)
    }
}

pub async fn test_connection(client: &TiberoClient) -> Result<(), String> {
    client.inner.pool.health().await.map_err(map_tibero_error)
}

pub async fn close(client: &TiberoClient) -> Result<(), String> {
    client.inner.pool.close(Duration::from_secs(5)).await.map_err(map_tibero_error)
}

pub async fn execute_query(client: &TiberoClient, sql: &str) -> Result<QueryResult, String> {
    execute_query_with_options(client, sql, &[], Some(MAX_ROWS), client.inner.query_timeout, None).await
}

/// The values bound to the statement of the user.
fn bound_params() -> Vec<TiberoParam> {
    use dbx_driver_support::bound::BoundValue;
    let values = dbx_driver_support::bound::bound_values().unwrap_or_default();
    let values = values.into_iter().map(|value| match value {
        BoundValue::Null => TiberoParam::Null,
        BoundValue::Integer(number) => TiberoParam::Integer(number),
        // Tibero has no truth values in SQL.
        BoundValue::Boolean(flag) => TiberoParam::Integer(i64::from(flag)),
        BoundValue::Decimal(text) => TiberoParam::Decimal(text),
        BoundValue::Text(text) | BoundValue::Date(text) | BoundValue::Timestamp(text) => TiberoParam::Text(text),
    });
    values.collect()
}

pub async fn execute_query_with_options(
    client: &TiberoClient,
    sql: &str,
    params: &[TiberoParam],
    max_rows: Option<usize>,
    timeout: Option<Duration>,
    cancel: Option<CancellationToken>,
) -> Result<QueryResult, String> {
    if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
        return Err(QUERY_CANCELED.to_string());
    }
    refuse_write_when_read_only(client, sql)?;
    let timeout = timeout.or(client.inner.query_timeout);
    let bound = bound_params();
    let params = if params.is_empty() { &bound } else { params };
    let statement = Statement { sql, params, max_rows: max_rows.unwrap_or(MAX_ROWS), timeout };
    let cancel = cancel.unwrap_or_default();
    let mut connection = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(QUERY_CANCELED.to_string()),
        connection = client.connection() => connection?,
    };
    native::run(&mut connection, &statement, Some(&cancel)).await
}

/// Exports use this: without a limit every row arrives, whatever the size of the result.
pub async fn stream_first_result_set<F>(
    client: &TiberoClient,
    sql: &str,
    max_rows: Option<usize>,
    cancel: Option<CancellationToken>,
    mut on_item: F,
) -> Result<(), String>
where
    F: FnMut(TiberoStreamItem) -> Result<(), String>,
{
    refuse_write_when_read_only(client, sql)?;
    let cancel = cancel.unwrap_or_default();
    let mut left = max_rows.unwrap_or(usize::MAX);
    let on_item = |item| {
        left -= usize::from(matches!(item, TiberoStreamItem::Row(_)));
        on_item(item).map(|()| left > 0)
    };
    let mut connection = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(QUERY_CANCELED.to_string()),
        connection = client.connection() => connection?,
    };
    let stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(QUERY_CANCELED.to_string()),
        stream = native::start(&mut connection, sql, client.inner.query_timeout) => stream?,
    };
    native::read_stream(stream, &cancel, on_item).await
}

/// A transaction the user controls. It owns one physical connection, so statements from
/// other tabs, which go through the pool, can never join it.
///
/// Dropping it rolls back and withholds the connection until that finished.
pub struct TiberoTransaction {
    client: TiberoClient,
    tx: Option<tibero::Transaction>,
}

const TRANSACTION_ENDED: &str = "The Tibero transaction has already ended";

pub async fn begin_transaction(client: &TiberoClient) -> Result<TiberoTransaction, String> {
    let mut tx = client.inner.pool.begin().await.map_err(map_tibero_error)?;
    if let Some(sql) = client.schema_sql() {
        tibero::query(sql).execute(&mut tx).await.map_err(map_tibero_error)?;
    }
    Ok(TiberoTransaction { client: client.clone(), tx: Some(tx) })
}

impl TiberoTransaction {
    pub async fn execute(&mut self, sql: &str, max_rows: usize) -> Result<QueryResult, String> {
        refuse_write_when_read_only(&self.client, sql)?;
        self.run(sql, max_rows, self.client.inner.query_timeout).await
    }

    async fn run(&mut self, sql: &str, max_rows: usize, timeout: Option<Duration>) -> Result<QueryResult, String> {
        let statement = Statement { sql, params: &[], max_rows, timeout };
        native::run(self.tx.as_mut().ok_or(TRANSACTION_ENDED)?, &statement, None).await
    }

    /// An error here can mean that the outcome is unknown; the message then says so.
    pub async fn commit(&mut self) -> Result<(), String> {
        self.tx.take().ok_or(TRANSACTION_ENDED)?.commit().await.map_err(map_tibero_error)
    }

    pub async fn rollback(&mut self) -> Result<(), String> {
        match self.tx.take() {
            Some(tx) => tx.rollback().await.map_err(map_tibero_error),
            None => Ok(()),
        }
    }
}

fn cell_str(row: &[serde_json::Value], idx: usize) -> Option<String> {
    match row.get(idx)? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn cell_i32(row: &[serde_json::Value], idx: usize) -> Option<i32> {
    cell_str(row, idx).and_then(|s| s.trim().parse::<i32>().ok())
}

pub async fn list_databases(client: &TiberoClient) -> Result<Vec<DatabaseInfo>, String> {
    Ok(vec![DatabaseInfo { name: client.database.clone(), ..Default::default() }])
}

pub async fn list_schemas(client: &TiberoClient) -> Result<Vec<String>, String> {
    let res = execute_query(client, list_schemas_sql()).await?;
    Ok(res.rows.into_iter().filter_map(|row| cell_str(&row, 0)).collect())
}

pub async fn list_tables(client: &TiberoClient, schema: &str, filter: Option<&str>) -> Result<Vec<TableInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_tables_sql(target_schema, filter)).await?;
    Ok(res
        .rows
        .into_iter()
        .filter_map(|row| {
            let name = cell_str(&row, 0)?;
            let table_type = cell_str(&row, 1).unwrap_or_else(|| "TABLE".to_string());
            let valid = cell_str(&row, 2).map(|s| s.eq_ignore_ascii_case("VALID"));
            let comment = cell_str(&row, 3);
            Some(TableInfo { name, table_type, valid, comment, parent_schema: None, parent_name: None })
        })
        .collect())
}

pub async fn list_objects(client: &TiberoClient, schema: &str) -> Result<Vec<ObjectInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_objects_sql(target_schema)).await?;
    Ok(res
        .rows
        .into_iter()
        .filter_map(|row| {
            let name = cell_str(&row, 0)?;
            let object_type = cell_str(&row, 1)?;
            let schema_val = cell_str(&row, 2);
            let valid = cell_str(&row, 3).map(|s| s.eq_ignore_ascii_case("VALID"));
            let comment = cell_str(&row, 4);
            let created_at = cell_str(&row, 5);
            let updated_at = cell_str(&row, 6);
            let parent_schema = cell_str(&row, 7);
            let parent_name = cell_str(&row, 8);
            Some(ObjectInfo {
                name,
                object_type,
                schema: schema_val,
                valid,
                signature: None,
                custom_type_kind: None,
                has_members: None,
                comment,
                created_at,
                updated_at,
                parent_schema,
                parent_name,
                trigger: None,
                xugu_type_members_expandable: None,
            })
        })
        .collect())
}

pub async fn get_columns(client: &TiberoClient, schema: &str, table: &str) -> Result<Vec<ColumnInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &get_columns_sql(target_schema, table)).await?;
    Ok(res
        .rows
        .into_iter()
        .filter_map(|row| {
            let name = cell_str(&row, 0)?;
            let data_type = cell_str(&row, 1).unwrap_or_else(|| "UNKNOWN".to_string());
            let is_nullable = cell_str(&row, 2).is_none_or(|s| s.eq_ignore_ascii_case("Y"));
            let column_default = cell_str(&row, 3).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            // The catalog shows an identity column as a default from the server's own sequence.
            let is_identity = column_default.as_deref().is_some_and(is_identity_default);
            let is_primary_key = cell_i32(&row, 4).unwrap_or(0) == 1;
            let is_unique = cell_i32(&row, 5).unwrap_or(0) == 1;
            let numeric_precision = cell_i32(&row, 6);
            let numeric_scale = cell_i32(&row, 7);
            let character_maximum_length = cell_i32(&row, 8);
            let comment = cell_str(&row, 9);
            let data_type = declared_type(
                &data_type,
                numeric_precision,
                numeric_scale,
                character_maximum_length,
                cell_str(&row, 10).as_deref(),
                cell_i32(&row, 11),
            );
            Some(ColumnInfo {
                name,
                data_type,
                resolved_schema: Some(target_schema.to_ascii_uppercase()),
                resolved_table: cell_str(&row, 12),
                resolved_object_type: Some("TABLE".to_string()),
                is_nullable,
                column_default: column_default.filter(|_| !is_identity),
                is_primary_key,
                is_unique,
                extra: is_identity.then(|| "identity".to_string()),
                comment,
                numeric_precision,
                numeric_scale,
                character_maximum_length,
                ..Default::default()
            })
        })
        .collect())
}

fn is_identity_default(default: &str) -> bool {
    let default = default.to_ascii_uppercase();
    default.contains("\"ISEQ$$_") && default.ends_with(".NEXTVAL")
}

pub async fn list_indexes(client: &TiberoClient, schema: &str, table: &str) -> Result<Vec<IndexInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_indexes_sql(target_schema, table)).await?;
    let mut grouped: Vec<IndexInfo> = Vec::new();
    for row in res.rows {
        let Some(name) = cell_str(&row, 1) else { continue };
        let owner = cell_str(&row, 0);
        let is_unique = cell_str(&row, 2).is_some_and(|s| s.eq_ignore_ascii_case("UNIQUE"));
        let index_type = cell_str(&row, 3);
        let col = cell_str(&row, 4).unwrap_or_default();
        let direction = cell_str(&row, 6).unwrap_or_else(|| "ASC".to_string());
        let is_primary = cell_i32(&row, 7).unwrap_or(0) == 1;
        let constraint_backed = cell_i32(&row, 8).unwrap_or(0) == 1;

        if let Some(existing) = grouped.iter_mut().find(|idx| idx.name == name) {
            existing.columns.push(col);
            existing.key_directions.push(direction);
        } else {
            grouped.push(IndexInfo {
                owner,
                name,
                columns: vec![col],
                is_unique: is_unique || is_primary,
                is_primary,
                filter: None,
                index_type,
                included_columns: None,
                comment: None,
                key_is_expression: Vec::new(),
                key_directions: vec![direction],
                visibility: None,
                key_metadata_complete: false,
                column_opclasses: Vec::new(),
                key_options: Vec::new(),
                constraint_backed,
            });
        }
    }
    Ok(grouped)
}

pub async fn list_foreign_keys(
    client: &TiberoClient,
    schema: &str,
    table: &str,
) -> Result<Vec<ForeignKeyInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_foreign_keys_sql(target_schema, table)).await?;
    Ok(res.rows.iter().filter_map(|row| foreign_key(row)).collect())
}

/// The foreign keys of every table of a schema.
pub async fn list_foreign_keys_for_schema(
    client: &TiberoClient,
    schema: &str,
) -> Result<HashMap<String, Vec<ForeignKeyInfo>>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let [keys, referenced] = schema_foreign_keys_sql(target_schema);
    let (keys, referenced) = (execute_query(client, &keys).await?, execute_query(client, &referenced).await?);
    if keys.truncated || referenced.truncated {
        return Err("The schema has more foreign keys than one query may return".to_string());
    }
    Ok(join_foreign_keys(&keys.rows, &referenced.rows))
}

/// Puts the two halves of [`schema_foreign_keys_sql`] together. A key to a table that the login may not
/// see is left out.
fn join_foreign_keys(
    keys: &[Vec<serde_json::Value>],
    referenced: &[Vec<serde_json::Value>],
) -> HashMap<String, Vec<ForeignKeyInfo>> {
    let columns: HashMap<_, _> = referenced
        .iter()
        .map(|row| ((cell_str(row, 0), cell_str(row, 1), cell_str(row, 2)), (cell_str(row, 3), cell_str(row, 4))))
        .collect();
    let mut by_table: HashMap<String, Vec<ForeignKeyInfo>> = HashMap::new();
    for row in keys {
        let place = (cell_str(row, 2), cell_str(row, 3), cell_str(row, 4));
        let (Some(name), Some(column), Some(table)) = (cell_str(row, 0), cell_str(row, 1), cell_str(row, 6)) else {
            continue;
        };
        if let Some((Some(ref_table), Some(ref_column))) = columns.get(&place).cloned() {
            let (ref_schema, on_delete) = (place.0, cell_str(row, 5));
            by_table.entry(table).or_default().push(ForeignKeyInfo {
                name,
                column,
                ref_schema,
                ref_table,
                ref_column,
                on_update: None,
                on_delete,
            });
        }
    }
    by_table
}

fn foreign_key(row: &[serde_json::Value]) -> Option<ForeignKeyInfo> {
    Some(ForeignKeyInfo {
        name: cell_str(row, 0)?,
        column: cell_str(row, 1)?,
        ref_schema: cell_str(row, 2),
        ref_table: cell_str(row, 3)?,
        ref_column: cell_str(row, 4)?,
        on_update: None,
        on_delete: cell_str(row, 5),
    })
}

pub async fn list_constraints(client: &TiberoClient, schema: &str, table: &str) -> Result<Vec<ConstraintInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_constraints_sql(target_schema, table)).await?;
    let mut out: Vec<ConstraintInfo> = Vec::new();
    for row in res.rows {
        let Some(name) = cell_str(&row, 0) else { continue };
        let ctype = cell_str(&row, 1).unwrap_or_default();
        let mapped_type = match ctype.as_str() {
            "P" => "PRIMARY KEY",
            "U" => "UNIQUE",
            "R" => "FOREIGN KEY",
            "C" => "CHECK",
            other => other,
        }
        .to_string();
        let search_condition = cell_str(&row, 2).unwrap_or_default();
        let enabled = cell_str(&row, 3).map(|s| s.eq_ignore_ascii_case("ENABLED"));
        let valid = cell_str(&row, 4).map(|s| s.eq_ignore_ascii_case("VALIDATED"));
        let deferrable = cell_str(&row, 5).map(|s| s.eq_ignore_ascii_case("DEFERRABLE"));
        let initially_deferred = cell_str(&row, 6).map(|s| s.eq_ignore_ascii_case("DEFERRED"));
        let on_delete = cell_str(&row, 7);
        let col = cell_str(&row, 8);
        let ref_schema = cell_str(&row, 9);
        let ref_table = cell_str(&row, 10);
        let ref_col = cell_str(&row, 11);

        if let Some(existing) = out.iter_mut().find(|c| c.name == name) {
            if let Some(c) = col {
                existing.columns.push(c);
            }
            if let Some(rc) = ref_col {
                existing.ref_columns.push(rc);
            }
        } else {
            out.push(ConstraintInfo {
                name,
                constraint_type: mapped_type,
                definition: search_condition,
                columns: col.into_iter().collect(),
                ref_schema,
                ref_table,
                ref_columns: ref_col.into_iter().collect(),
                match_type: None,
                on_update: None,
                on_delete,
                deferrable,
                initially_deferred,
                enabled,
                valid,
                oracle_metadata: None,
            });
        }
    }
    Ok(out)
}

pub async fn list_triggers(client: &TiberoClient, schema: &str, table: &str) -> Result<Vec<TriggerInfo>, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &list_triggers_sql(target_schema, table)).await?;
    let mut triggers = Vec::new();
    for row in res.rows {
        let Some(name) = cell_str(&row, 0) else { continue };
        let owner = cell_str(&row, 5).unwrap_or_else(|| target_schema.to_string());
        let source = get_object_source(client, &owner, &name, "TRIGGER").await?;
        triggers.push(TriggerInfo {
            name,
            event: cell_str(&row, 1).unwrap_or_default(),
            timing: cell_str(&row, 2).unwrap_or_default(),
            level: None,
            condition: cell_str(&row, 4),
            language: Some("PL/SQL".to_string()),
            enabled: cell_str(&row, 3).map(|s| s.eq_ignore_ascii_case("ENABLED")),
            valid: None,
            comment: None,
            created_at: None,
            statement: (!source.is_empty()).then_some(source),
            oracle_metadata: None,
        });
    }
    Ok(triggers)
}

pub async fn get_object_source(
    client: &TiberoClient,
    schema: &str,
    name: &str,
    object_type: &str,
) -> Result<String, String> {
    let target_schema = if schema.trim().is_empty() { &client.default_schema } else { schema };
    let res = execute_query(client, &object_source_sql(target_schema, name, object_type)).await?;
    let mut parts = Vec::new();
    for row in res.rows {
        if let Some(chunk) = cell_str(&row, 0) {
            parts.push(chunk);
        }
    }
    Ok(parts.join(""))
}

/// The definition of a table and of its indexes. An index that belongs to a constraint
/// is part of the table's own definition.
pub async fn get_table_ddl(client: &TiberoClient, schema: &str, table: &str) -> Result<String, String> {
    let mut statements = vec![get_object_source(client, schema, table, "TABLE").await?];
    for index in list_indexes(client, schema, table).await? {
        if index.is_primary || index.constraint_backed {
            continue;
        }
        let owner = index.owner.as_deref().unwrap_or(schema);
        statements.push(get_object_source(client, owner, &index.name, "INDEX").await?);
    }
    Ok(join_statements(&statements))
}

fn join_statements(statements: &[String]) -> String {
    let terminated: Vec<String> = statements.iter().map(|sql| ensure_oracle_ddl_terminated(sql.trim())).collect();
    terminated.join("\n\n")
}

/// The `;` after a statement separates it from the next one. After a block it belongs to the block.
fn without_separator(statement: &str) -> &str {
    let statement = statement.trim();
    if starts_with_oracle_plsql_block(statement) {
        statement
    } else {
        statement.trim_end_matches(';')
    }
}

/// Runs every statement in one transaction on one physical connection and commits
/// only when all of them succeeded. Returns the total number of affected rows.
pub async fn execute_transaction(
    client: &TiberoClient,
    statements: &[String],
    timeout: Option<Duration>,
) -> Result<u64, String> {
    for statement in statements {
        refuse_write_when_read_only(client, statement)?;
    }
    let timeout = timeout.or(client.inner.query_timeout);
    let mut tx = begin_transaction(client).await?;
    let mut affected = 0u64;
    for (index, statement) in statements.iter().enumerate() {
        match tx.run(without_separator(statement), 1, timeout).await {
            Ok(result) => affected += result.affected_rows,
            Err(error) => {
                let failure = format!("Statement {} failed: {error}", index + 1);
                return Err(match tx.rollback().await {
                    Ok(()) => format!("{failure}. The transaction was rolled back."),
                    Err(rollback) => format!("{failure}. Rollback was not confirmed: {rollback}"),
                });
            }
        }
    }
    tx.commit().await?;
    Ok(affected)
}

/// Estimated plan as text. `PLAN_TABLE` rows belong to the session that ran
/// `EXPLAIN PLAN`, so both steps share one transaction, which is then rolled back.
pub async fn explain_query(client: &TiberoClient, sql: &str, timeout: Option<Duration>) -> Result<String, String> {
    let statement_id = format!("DBX_{}", uuid::Uuid::new_v4().simple());
    let statement_id = &statement_id[..28];
    let timeout = timeout.or(client.inner.query_timeout);
    let mut tx = begin_transaction(client).await?;
    tx.run(&explain_plan_sql(statement_id, sql.trim().trim_end_matches(';')), 1, timeout).await?;
    let plan = tx.run(&fetch_explain_plan_sql(statement_id), 10_000, timeout).await?;
    tx.rollback().await?;
    Ok(format_plan_rows(&plan.rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_columns_of_a_foreign_key_meet_the_ones_they_refer_to() {
        let rows = |rows: serde_json::Value| serde_json::from_value::<Vec<Vec<serde_json::Value>>>(rows).unwrap();
        let keys = rows(serde_json::json!([
            ["FK", "A", "APP", "PK", "1", "CASCADE", "CHILD"],
            ["FK", "B", "APP", "PK", "2", "CASCADE", "CHILD"],
            ["FK_HIDDEN", "C", "OTHER", "PK", "1", null, "CHILD"],
        ]));
        // In any order, and with a constraint of the same name in another schema.
        let referenced = rows(serde_json::json!([
            ["APP", "PK", "2", "PARENT", "Y"],
            ["THIRD", "PK", "1", "WRONG", "Z"],
            ["APP", "PK", "1", "PARENT", "X"],
        ]));
        let found = join_foreign_keys(&keys, &referenced);
        let columns: Vec<_> =
            found["CHILD"].iter().map(|key| (&*key.column, &*key.ref_table, &*key.ref_column)).collect();
        assert_eq!(columns, [("A", "PARENT", "X"), ("B", "PARENT", "Y")]);
    }

    #[test]
    fn the_sequence_of_an_identity_column_is_no_default() {
        assert!(is_identity_default("\"APP\".\"ISEQ$$_266521\".NEXTVAL"));
        assert!(!is_identity_default("\"APP\".\"ORDER_NUMBERS\".NEXTVAL"));
        assert!(!is_identity_default("'ISEQ$$_1'"));
    }

    #[test]
    fn the_definition_of_a_table_ends_every_statement() {
        let ddl =
            ["CREATE TABLE \"T\" (\"A\" NUMBER)\n".to_string(), " CREATE INDEX \"I\" ON \"T\" (\"A\");".to_string()];
        assert_eq!(join_statements(&ddl), "CREATE TABLE \"T\" (\"A\" NUMBER);\n\nCREATE INDEX \"I\" ON \"T\" (\"A\");");
    }

    #[test]
    fn a_block_keeps_the_semicolon_that_ends_it() {
        assert_eq!(without_separator(" DELETE FROM T; "), "DELETE FROM T");
        for block in [
            "BEGIN NULL; END;",
            "DECLARE N NUMBER; BEGIN NULL; END;",
            "CREATE TRIGGER T BEFORE INSERT ON A BEGIN NULL; END;",
        ] {
            assert_eq!(without_separator(block), block);
        }
    }

    #[test]
    fn a_column_has_the_type_it_was_declared_with() {
        let of =
            |kind, precision, scale, length, used, bytes| declared_type(kind, precision, scale, length, used, bytes);
        assert_eq!(of("NUMBER", None, None, Some(0), None, Some(22)), "NUMBER");
        assert_eq!(of("NUMBER", Some(12), Some(2), Some(0), None, Some(22)), "NUMBER(12,2)");
        assert_eq!(of("NUMBER", None, Some(0), Some(0), None, Some(22)), "NUMBER(38,0)");
        assert_eq!(of("VARCHAR", None, None, Some(20), Some("C"), Some(80)), "VARCHAR(20 CHAR)");
        assert_eq!(of("VARCHAR", None, None, Some(20), Some("B"), Some(20)), "VARCHAR(20)");
        assert_eq!(of("NVARCHAR2", None, None, Some(20), Some("C"), Some(40)), "NVARCHAR2(20)");
        assert_eq!(of("RAW", None, None, Some(0), None, Some(16)), "RAW(16)");
        assert_eq!(of("TIMESTAMP(6)", None, Some(6), Some(0), None, Some(12)), "TIMESTAMP(6)");
    }

    #[test]
    fn encryption_checks_the_server_unless_told_otherwise() {
        let mut config: ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "t", "name": "t", "db_type": "tibero", "host": "h", "port": 1, "username": "u", "password": "p",
        }))
        .unwrap();
        assert_eq!(tls(&config).unwrap(), None);
        config.ssl = true;
        assert_eq!(tls(&config).unwrap(), Some(Tls::Verified));
        let authority = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(authority.path(), "PEM").unwrap();
        config.ca_cert_path = authority.path().display().to_string();
        assert_eq!(tls(&config).unwrap(), Some(Tls::Authority(b"PEM".to_vec())));
        config.ca_cert_path = "/no/such/ca.pem".to_string();
        assert!(tls(&config).is_err());
        config.url_params = Some("a=b&insecure=true".to_string());
        assert_eq!(tls(&config).unwrap(), Some(Tls::Unverified));
    }
}
