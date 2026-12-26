//! Reading the triggers of a table in full, and replacing one without a moment in which it can be lost.

use crate::mysql::{
    get_conn_with_timeout, get_opt_str, get_str_by_name, quote_identifier, select_session_database, MySqlPool,
};
use crate::types::{TableTrigger, TriggerReplacement};
use mysql_async::prelude::Queryable;
use std::time::Duration;

/// How long the server may wait for the lock on the table.
const LOCK_WAIT_SECONDS: u32 = 10;
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(60);

pub async fn list_table_triggers(pool: &MySqlPool, database: &str, table: &str) -> Result<Vec<TableTrigger>, String> {
    let mut conn = get_conn_with_timeout(pool, pool.checkout_timeout()).await?;
    read(&mut conn, database, table).await.map_err(|error| error.to_string())
}

async fn read(
    conn: &mut mysql_async::Conn,
    database: &str,
    table: &str,
) -> Result<Vec<TableTrigger>, mysql_async::Error> {
    let rows: Vec<mysql_async::Row> = conn
        .exec(
            "SELECT TRIGGER_NAME, EVENT_MANIPULATION, ACTION_TIMING, ACTION_STATEMENT, DEFINER, SQL_MODE, \
                    CHARACTER_SET_CLIENT, COLLATION_CONNECTION, DATABASE_COLLATION, \
                    (SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA \
                     WHERE SCHEMA_NAME = TRIGGER_SCHEMA) AS CURRENT_COLLATION \
             FROM information_schema.TRIGGERS \
             WHERE TRIGGER_SCHEMA = ? AND EVENT_OBJECT_TABLE = ? \
             ORDER BY ACTION_TIMING, EVENT_MANIPULATION, ACTION_ORDER, TRIGGER_NAME",
            (database, table),
        )
        .await?;

    let mut triggers: Vec<TableTrigger> = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut trigger = TableTrigger {
            name: get_str_by_name(row, "TRIGGER_NAME"),
            timing: get_str_by_name(row, "ACTION_TIMING"),
            event: get_str_by_name(row, "EVENT_MANIPULATION"),
            source: get_str_by_name(row, "ACTION_STATEMENT"),
            definer: get_opt_str(row, "DEFINER"),
            sql_mode: get_opt_str(row, "SQL_MODE"),
            character_set_client: get_opt_str(row, "CHARACTER_SET_CLIENT"),
            collation_connection: get_opt_str(row, "COLLATION_CONNECTION"),
            ..Default::default()
        };
        let show = format!("SHOW CREATE TRIGGER {}.{}", quote_identifier(database), quote_identifier(&trigger.name));
        let written = conn.query_first::<mysql_async::Row, _>(show).await?;
        let written = written.and_then(|row| get_opt_str(&row, "SQL Original Statement")).unwrap_or_default();
        let (then, now) = (get_str_by_name(row, "DATABASE_COLLATION"), get_str_by_name(row, "CURRENT_COLLATION"));
        trigger.fixed = if then != now {
            Some(format!("it was created when the collation of the database was {then}, and now it is {now}."))
        } else if !is_plain_header(&written, &trigger) {
            Some("its definition has parts that this editor does not know.".to_string())
        } else {
            None
        };
        if let Some(before) = triggers.last_mut() {
            if (&before.timing, &before.event) == (&trigger.timing, &trigger.event) {
                before.precedes = Some(trigger.name.clone());
                trigger.follows = Some(before.name.clone());
            }
        }
        triggers.push(trigger);
    }
    Ok(triggers)
}

/// Whether the catalog columns say everything that stands before the body, for example no
/// second event and no column list of a newer MariaDB.
fn is_plain_header(written: &str, trigger: &TableTrigger) -> bool {
    let Some(header) = written.trim().strip_suffix(trigger.source.trim()) else {
        return false;
    };
    let header = header.split_whitespace().collect::<Vec<_>>().join(" ").to_uppercase();
    let row = "FOR EACH ROW";
    !["/*", "--", "#"].iter().any(|comment| header.contains(comment))
        && header.contains(&format!("{} {} ON", trigger.timing, trigger.event).to_uppercase())
        && (header.ends_with(row)
            || ["FOLLOWS", "PRECEDES"].iter().any(|order| header.contains(&format!("{row} {order} "))))
}

enum Failure {
    /// The server answered: the statement had no effect.
    Refused(String),
    /// No answer: nobody knows whether it had one.
    Unknown(String),
}

async fn step(conn: &mut mysql_async::Conn, sql: &str) -> Result<(), Failure> {
    match tokio::time::timeout(STATEMENT_TIMEOUT, conn.query_drop(sql)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error @ mysql_async::Error::Server(_))) => Err(Failure::Refused(error.to_string())),
        Ok(Err(error)) => Err(Failure::Unknown(error.to_string())),
        Err(_) => Err(Failure::Unknown(format!("no answer within {} seconds", STATEMENT_TIMEOUT.as_secs()))),
    }
}

/// Replaces `original`. Every error says which trigger the table has afterwards, or that this is unknown.
pub async fn replace_trigger(
    pool: &MySqlPool,
    database: &str,
    table: &str,
    original: &TableTrigger,
    replacement: &TriggerReplacement,
) -> Result<(), String> {
    let mut conn = get_conn_with_timeout(pool, pool.checkout_timeout()).await?;
    let result = replace(&mut conn, database, table, original, replacement).await;
    // The session has other settings and maybe the lock, so it does not go back to the pool.
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.disconnect()).await;
    result?;

    let done = "The trigger was replaced, but";
    let now = list_table_triggers(pool, database, table)
        .await
        .map_err(|error| format!("{done} it could not be read again: {error}"))?;
    let target = &replacement.target;
    let found = now
        .iter()
        .find(|trigger| trigger.name == target.name)
        .ok_or_else(|| format!("{done} it is not in the catalog."))?;
    let same_group = (&original.timing, &original.event) == (&target.timing, &target.event);
    let kept = |trigger: &TableTrigger| {
        let order = same_group.then(|| (trigger.follows.clone(), trigger.precedes.clone()));
        let (definer, sql_mode) = (trigger.definer.clone(), trigger.sql_mode.clone());
        (definer, sql_mode, trigger.character_set_client.clone(), trigger.collation_connection.clone(), order)
    };
    if kept(found) != kept(target) {
        return Err(format!(
            "{done} its definer, settings or order are not what they were. Its earlier definition: {}",
            replacement.create_old
        ));
    }
    Ok(())
}

async fn replace(
    conn: &mut mysql_async::Conn,
    database: &str,
    table: &str,
    original: &TableTrigger,
    plan: &TriggerReplacement,
) -> Result<(), String> {
    let name = &original.name;
    let unchanged = |failure| match failure {
        Failure::Refused(error) | Failure::Unknown(error) => format!("Trigger \"{name}\" was not changed: {error}"),
    };
    let unknown = |error: String| {
        let probe = plan.probe.as_ref().map(|(_, drop)| format!(" A trial copy may be left; this removes it: {drop}"));
        format!(
            "The connection failed while trigger \"{name}\" was being replaced ({error}). Whether it was changed is \
             unknown: look at the triggers of the table. Its earlier definition: {}{}",
            plan.create_old,
            probe.unwrap_or_default()
        )
    };

    select_session_database(conn, database).await?;
    step(conn, &format!("SET SESSION lock_wait_timeout = {LOCK_WAIT_SECONDS}")).await.map_err(unchanged)?;
    step(conn, &plan.lock).await.map_err(unchanged)?;
    // From here on nobody else can change the table or its triggers.
    let now =
        read(conn, database, table).await.map_err(|error| format!("Trigger \"{name}\" was not changed: {error}"))?;
    if now.iter().find(|trigger| &trigger.name == name) != Some(original) {
        return Err(format!("Trigger \"{name}\" was not changed: somebody else changed it. Load the table again."));
    }
    for sql in &plan.session {
        step(conn, sql).await.map_err(unchanged)?;
    }

    if let Some((create, drop)) = &plan.probe {
        step(conn, create).await.map_err(|failure| match failure {
            Failure::Unknown(error) => unknown(error),
            refused => unchanged(refused),
        })?;
        step(conn, drop).await.map_err(|failure| match failure {
            Failure::Unknown(error) => unknown(error),
            Failure::Refused(error) => format!(
                "Trigger \"{name}\" was not changed, but its trial copy could not be removed ({error}). Run: {drop}"
            ),
        })?;
        step(conn, &plan.drop_old).await.map_err(|failure| match failure {
            Failure::Unknown(error) => unknown(error),
            refused => unchanged(refused),
        })?;
        let Err(failure) = step(conn, &plan.create_new).await else {
            return Ok(());
        };
        let error = match failure {
            Failure::Unknown(error) => return Err(unknown(error)),
            Failure::Refused(error) => error,
        };
        return Err(match step(conn, &plan.create_old).await {
            Ok(()) => format!("The new trigger was refused, and \"{name}\" is back as it was: {error}"),
            Err(Failure::Unknown(lost)) => unknown(lost),
            Err(Failure::Refused(second)) => format!(
                "The new trigger was refused ({error}), and \"{name}\" could not be restored ({second}). \
                 The table has no such trigger now. Its definition: {}",
                plan.create_old
            ),
        });
    }

    step(conn, &plan.create_new).await.map_err(|failure| match failure {
        Failure::Unknown(error) => unknown(error),
        refused => unchanged(refused),
    })?;
    let error = match step(conn, &plan.drop_old).await {
        Ok(()) => return Ok(()),
        Err(Failure::Unknown(error)) => return Err(unknown(error)),
        Err(Failure::Refused(error)) => error,
    };
    Err(match step(conn, &plan.drop_new).await {
        Ok(()) => format!("Trigger \"{name}\" was not changed: {error}"),
        Err(Failure::Unknown(lost)) => unknown(lost),
        Err(Failure::Refused(second)) => format!(
            "The table has both triggers now: \"{name}\" could not be dropped ({error}), and neither could the new one \
             ({second})."
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_with_unknown_parts_is_not_plain() {
        let trigger = TableTrigger {
            timing: "BEFORE".into(),
            event: "UPDATE".into(),
            source: "SET NEW.a = 1".into(),
            ..Default::default()
        };
        let plain = |header: &str| is_plain_header(&format!("{header} SET NEW.a = 1"), &trigger);
        assert!(plain("CREATE DEFINER=`a`@`%` TRIGGER `x` BEFORE UPDATE ON `t` FOR EACH ROW"));
        assert!(plain("create trigger x before\nupdate on t for each row follows y"));
        assert!(!plain("CREATE TRIGGER x BEFORE UPDATE OF a ON t FOR EACH ROW"));
        assert!(!plain("CREATE TRIGGER x BEFORE INSERT OR UPDATE ON t FOR EACH ROW"));
        assert!(!plain("CREATE TRIGGER x /* why */ BEFORE UPDATE ON t FOR EACH ROW"));
        assert!(!is_plain_header("", &trigger));
    }
}
