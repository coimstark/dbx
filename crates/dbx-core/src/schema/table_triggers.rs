//! The triggers of one table for an editor: read in full, and changed without losing one.

use super::{
    clone_metadata_pool, connection_config, is_questdb_config, list_triggers_core, mysql_table_metadata_catalog,
    retry_metadata_connection,
};
use crate::connection::{AppState, MysqlMode, PoolKind};
use crate::db;
use crate::models::connection::DatabaseType;
use crate::table_structure_sql::{build_trigger_change, TriggerChange, TriggerChangePlan};
use crate::types::TableTrigger;

/// One entry for each trigger, unlike `list_triggers_core`, which has one for each event on some servers.
pub async fn list_table_triggers_core(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: &str,
    table: &str,
) -> Result<Vec<TableTrigger>, String> {
    let config = connection_config(state, connection_id).await;
    let in_full = config.as_ref().is_some_and(|config| {
        matches!(config.db_type, DatabaseType::Postgres | DatabaseType::Mysql) && !is_questdb_config(config)
    });
    let mut reason = None;
    if in_full {
        let read = retry_metadata_connection(state, connection_id, Some(database), || async {
            let pool_key = state.get_or_create_metadata_pool_for_session(connection_id, Some(database), None).await?;
            match clone_metadata_pool(state, &pool_key).await.ok_or("Pool not found")? {
                PoolKind::Postgres(pool) => db::postgres::list_table_triggers(&pool, schema, table).await,
                PoolKind::Mysql(pool, mode) if mode != MysqlMode::OceanBaseOracle => {
                    let database = mysql_table_metadata_catalog(database, schema);
                    db::mysql_table_triggers::list_table_triggers(&pool, database, table).await
                }
                _ => Err("this connection does not give the complete definition.".to_string()),
            }
        })
        .await;
        match read {
            Ok(triggers) => return Ok(triggers),
            // A compatible server without these catalogs still lists its triggers, but they cannot be edited.
            Err(error) => reason = Some(format!("its complete definition could not be read: {error}")),
        }
    }

    let mut triggers: Vec<TableTrigger> = Vec::new();
    for trigger in list_triggers_core(state, connection_id, database, schema, table).await? {
        match triggers.last_mut() {
            Some(last) if last.name == trigger.name => last.event = format!("{} OR {}", last.event, trigger.event),
            _ => triggers.push(TableTrigger {
                name: trigger.name,
                timing: trigger.timing,
                event: trigger.event,
                source: trigger.statement.unwrap_or_default(),
                enabled: trigger.enabled,
                comment: trigger.comment,
                fixed: reason.clone(),
                ..Default::default()
            }),
        }
    }
    Ok(triggers)
}

/// Adds, changes or drops one trigger. An error leaves the table with the trigger it had, or says otherwise.
pub async fn change_table_trigger_core(
    state: &AppState,
    connection_id: &str,
    database: &str,
    schema: &str,
    table: &str,
    change: &TriggerChange,
) -> Result<(), String> {
    let config = connection_config(state, connection_id).await.ok_or("Connection config not found")?;
    let mut change = change.clone();
    if let Some(original) = &mut change.original {
        let now = list_table_triggers_core(state, connection_id, database, schema, table).await?;
        // The trigger keeps the place that it has now, also when a neighbour was changed just before.
        *original = now.into_iter().find(|trigger| trigger.is_same_apart_from_order(original)).ok_or_else(|| {
            format!(
                "Trigger \"{}\" was not changed: it is no longer as it was loaded. Load the table again.",
                original.name
            )
        })?;
    }
    let plan = build_trigger_change(config.db_type, schema, table, &change)?;
    let statements = plan.statements();
    if statements.is_empty() {
        return Ok(());
    }
    let replacement = match plan {
        TriggerChangePlan::Statements(statements) => {
            let schema = (!schema.is_empty()).then_some(schema);
            return crate::query::execute_statements_in_transaction(
                state,
                connection_id,
                database,
                &statements,
                schema,
                None,
            )
            .await
            .map(drop);
        }
        TriggerChangePlan::MysqlReplacement(replacement) => replacement,
    };

    let database = mysql_table_metadata_catalog(database, schema);
    let pool_key = state.get_or_create_pool(connection_id, Some(database)).await?;
    crate::query::check_read_only_for_connection_multi(state, &pool_key, &statements).await?;
    let pool = match state.pool_handle(&pool_key).await.as_ref() {
        Some(PoolKind::Mysql(pool, _)) => pool.clone(),
        _ => return Err("This connection cannot replace a trigger.".to_string()),
    };
    let original = change.original.as_ref().ok_or("There is no trigger to replace.")?;
    let result = db::mysql_table_triggers::replace_trigger(&pool, database, table, original, &replacement).await;
    crate::object_cache::invalidate_for_statements(&state.storage, connection_id, &statements, Some(config.db_type))
        .await;
    result
}
