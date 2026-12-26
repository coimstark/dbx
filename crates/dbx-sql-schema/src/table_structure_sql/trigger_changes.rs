//! Adding, changing and dropping one trigger without losing what the catalog knows about it.
//!
//! PostgreSQL runs the statements in one transaction. MySQL commits each of them, so a changed
//! trigger becomes a [`TriggerReplacement`] that the driver runs under a table lock and can undo.

use super::dialect::StructureDialect;
use super::types::{EditableStructureTrigger, TableStructureSqlOptions, TriggerInfo};
use super::util::{qualified_table, quote_ident};
use crate::models::connection::DatabaseType;
use dbx_types::types::{TableTrigger, TriggerReplacement};
use regex::Regex;

/// `original` alone drops the trigger, `target` alone adds one, both change it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerChange {
    pub original: Option<TableTrigger>,
    pub target: Option<TableTrigger>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerChangePlan {
    Statements(Vec<String>),
    MysqlReplacement(Box<TriggerReplacement>),
}

impl TriggerChangePlan {
    pub fn statements(&self) -> Vec<String> {
        match self {
            Self::Statements(statements) => statements.clone(),
            Self::MysqlReplacement(replacement) => replacement.statements(),
        }
    }
}

pub fn build_trigger_change(
    database_type: DatabaseType,
    schema: &str,
    table: &str,
    change: &TriggerChange,
) -> Result<TriggerChangePlan, String> {
    if let (Some(original), Some(target)) = (&change.original, &change.target) {
        if original.is_same_apart_from_order(target) {
            return Ok(TriggerChangePlan::Statements(Vec::new()));
        }
        let redefined = definition(original) != definition(target);
        if let Some(reason) = original.fixed.as_ref().filter(|_| redefined) {
            return Err(format!("Trigger \"{}\" stays as it is: {reason}", original.name));
        }
        if redefined && !matches!(database_type, DatabaseType::Postgres | DatabaseType::Mysql) {
            return Err(format!(
                "Trigger \"{}\" stays as it is: this database has no replacement here that is known to be safe.",
                original.name
            ));
        }
    }
    match database_type {
        DatabaseType::Postgres => postgres(schema, table, change).map(TriggerChangePlan::Statements),
        DatabaseType::Mysql => mysql(schema, table, change),
        _ => other(database_type, schema, table, change).map(TriggerChangePlan::Statements),
    }
}

fn definition(trigger: &TableTrigger) -> [&str; 4] {
    [trigger.name.trim(), trigger.timing.trim(), trigger.event.trim(), trigger.source.trim()]
}

/// The name in a complete PostgreSQL `CREATE TRIGGER`.
fn postgres_trigger_name(source: &str) -> Result<String, String> {
    let header =
        Regex::new(r#"(?is)^CREATE\s+(OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+("(?:[^"]|"")+"|[^\s"]+)\s"#)
            .expect("static regex");
    let found = header.captures(source).ok_or("The definition has to start with CREATE TRIGGER and a name.")?;
    if found.get(1).is_some() {
        return Err("Leave out OR REPLACE: it would overwrite another trigger of that name.".to_string());
    }
    let name = &found[2];
    Ok(match name.strip_prefix('"').and_then(|name| name.strip_suffix('"')) {
        Some(quoted) => quoted.replace("\"\"", "\""),
        None => name.to_lowercase(),
    })
}

fn postgres(schema: &str, table: &str, change: &TriggerChange) -> Result<Vec<String>, String> {
    let dialect = StructureDialect::Postgres;
    let table = qualified_table(dialect, Some(schema), table);
    let drop = |name: &str| format!("DROP TRIGGER {} ON {table};", quote_ident(dialect, name));
    let Some(target) = &change.target else {
        return Ok(change.original.iter().map(|original| drop(&original.name)).collect());
    };
    let original = change.original.as_ref();
    let toggled = original.is_some_and(|original| original.enabled != target.enabled);
    let firing = match (target.enabled, original.and_then(|original| original.firing.as_deref())) {
        (Some(false), _) => "DISABLE",
        (_, Some("R")) if !toggled => "ENABLE REPLICA",
        (_, Some("A")) if !toggled => "ENABLE ALWAYS",
        _ => "ENABLE",
    };
    let state = |name: &str| format!("ALTER TABLE {table} {firing} TRIGGER {};", quote_ident(dialect, name));
    let source = target.source.trim().trim_end_matches(';').trim_end();
    if let Some(original) = original.filter(|original| original.source.trim().trim_end_matches(';') == source) {
        return Ok(if toggled { vec![state(&original.name)] } else { Vec::new() });
    }

    let name = postgres_trigger_name(source)?;
    let mut statements: Vec<_> = original.iter().map(|original| drop(&original.name)).collect();
    statements.push(format!("{source};"));
    // Also refuses, and so undoes, a definition that names another table.
    statements.push(state(&name));
    let quoted = quote_ident(dialect, &name);
    for extension in original.iter().flat_map(|original| &original.extensions) {
        statements.push(format!("ALTER TRIGGER {quoted} ON {table} DEPENDS ON EXTENSION {extension};"));
    }
    if let Some(comment) = original.and_then(|original| original.comment.as_ref()) {
        statements.push(format!("COMMENT ON TRIGGER {quoted} ON {table} IS '{}';", comment.replace('\'', "''")));
    }
    Ok(statements)
}

fn mysql_account(definer: &str) -> String {
    let quote = |part: &str| quote_ident(StructureDialect::Mysql, part);
    match definer.rsplit_once('@') {
        Some((user, host)) if !host.is_empty() => format!("{}@{}", quote(user), quote(host)),
        // A role of MariaDB has no host.
        Some((role, _)) => quote(role),
        None => quote(definer),
    }
}

/// `order` is the clause that puts the trigger in its place among others.
fn mysql_create(schema: &str, table: &str, name: &str, trigger: &TableTrigger, order: &str) -> String {
    let dialect = StructureDialect::Mysql;
    let definer = trigger.definer.as_ref().map(|account| format!("DEFINER={} ", mysql_account(account)));
    format!(
        "CREATE {}TRIGGER {} {} {} ON {} FOR EACH ROW {order}\n{};",
        definer.unwrap_or_default(),
        qualified_table(dialect, Some(schema), name),
        trigger.timing,
        trigger.event,
        qualified_table(dialect, Some(schema), table),
        trigger.source,
    )
}

fn mysql_order(trigger: &TableTrigger) -> String {
    let quote = |name: &str| quote_ident(StructureDialect::Mysql, name);
    match (&trigger.follows, &trigger.precedes) {
        (Some(before), _) => format!("FOLLOWS {}", quote(before)),
        (None, Some(after)) => format!("PRECEDES {}", quote(after)),
        (None, None) => String::new(),
    }
}

fn mysql_probe_name(table: &str, name: &str) -> String {
    let hash = table
        .bytes()
        .chain([0])
        .chain(name.bytes())
        .fold(0x811c9dc5u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(0x01000193));
    format!("dbx_trigger_check_{hash:08x}")
}

fn mysql(schema: &str, table: &str, change: &TriggerChange) -> Result<TriggerChangePlan, String> {
    let dialect = StructureDialect::Mysql;
    let drop = |name: &str| format!("DROP TRIGGER {};", qualified_table(dialect, Some(schema), name));
    let Some(target) = &change.target else {
        let statements = change.original.iter().map(|original| drop(&original.name)).collect();
        return Ok(TriggerChangePlan::Statements(statements));
    };
    let mut new = TableTrigger {
        name: target.name.trim().to_string(),
        timing: target.timing.trim().to_uppercase(),
        event: target.event.trim().to_uppercase(),
        source: target.source.trim().trim_end_matches(';').trim_end().to_string(),
        ..change.original.clone().unwrap_or_default()
    };
    if new.name.is_empty() || new.source.is_empty() {
        return Err("A trigger needs a name and a statement.".to_string());
    }
    if !matches!(new.timing.as_str(), "BEFORE" | "AFTER") {
        return Err(format!("A trigger runs BEFORE or AFTER, not \"{}\".", new.timing));
    }
    if !matches!(new.event.as_str(), "INSERT" | "UPDATE" | "DELETE") {
        return Err(format!("A trigger runs on INSERT, UPDATE or DELETE, not \"{}\".", new.event));
    }
    let Some(original) = &change.original else {
        return Ok(TriggerChangePlan::Statements(vec![mysql_create(schema, table, &new.name, &new, "")]));
    };
    if definition(original) == definition(&new) {
        return Ok(TriggerChangePlan::Statements(Vec::new()));
    }
    let (Some(definer), Some(sql_mode), Some(client), Some(collation)) =
        (&original.definer, &original.sql_mode, &original.character_set_client, &original.collation_connection)
    else {
        return Err(format!("Trigger \"{}\" stays as it is: its definer or settings are unknown.", original.name));
    };
    if definer.is_empty() {
        return Err(format!("Trigger \"{}\" stays as it is: its definer cannot be read.", original.name));
    }

    let renamed = original.name != new.name;
    let moved = (&original.timing, &original.event) != (&new.timing, &new.event);
    if moved {
        // It joins the end of another group, where its old neighbours are not.
        (new.follows, new.precedes) = (None, None);
    }
    let order = match (moved, renamed) {
        (true, _) => String::new(),
        // The old trigger is still there and marks the place.
        (false, true) => format!("FOLLOWS {}", quote_ident(dialect, &original.name)),
        (false, false) => mysql_order(original),
    };
    let create_new = mysql_create(schema, table, &new.name, &new, &order);
    let create_old = mysql_create(schema, table, &original.name, original, &mysql_order(original));
    // The connection sends UTF-8. Another client character set is only safe for text that is the same in both.
    if !client.starts_with("utf8") && !(create_new.is_ascii() && create_old.is_ascii()) {
        return Err(format!(
            "Trigger \"{}\" stays as it is: it was created with the character set {client}, which this text needs.",
            original.name
        ));
    }
    let probe = (!renamed).then(|| {
        let name = mysql_probe_name(table, &new.name);
        (mysql_create(schema, table, &name, &new, &order), drop(&name))
    });
    Ok(TriggerChangePlan::MysqlReplacement(Box::new(TriggerReplacement {
        session: vec![
            format!("SET SESSION sql_mode = '{}';", sql_mode.replace('\'', "''")),
            format!("SET SESSION character_set_client = {client}, collation_connection = {collation};"),
        ],
        lock: format!("LOCK TABLES {} WRITE;", qualified_table(dialect, Some(schema), table)),
        probe,
        drop_old: drop(&original.name),
        create_new,
        drop_new: drop(&new.name),
        create_old,
        target: new,
    })))
}

/// One statement for the other databases, from the planner that DBX has for them.
fn other(
    database_type: DatabaseType,
    schema: &str,
    table: &str,
    change: &TriggerChange,
) -> Result<Vec<String>, String> {
    // Oracle keeps a trigger that does not compile, and it then blocks every write to the table.
    if change.original.is_none() && database_type != DatabaseType::SqlServer {
        return Err("New triggers of this database are written in a query.".to_string());
    }
    let summary = change.original.as_ref().or(change.target.as_ref()).ok_or("There is no trigger to change.")?;
    let planned = change.target.as_ref().unwrap_or(summary);
    let trigger = EditableStructureTrigger {
        id: summary.name.clone(),
        name: planned.name.clone(),
        timing: planned.timing.clone(),
        event: planned.event.clone(),
        statement: planned.source.clone(),
        enabled: planned.enabled,
        oracle_exact: None,
        original: change.original.as_ref().map(|original| TriggerInfo {
            name: original.name.clone(),
            event: original.event.clone(),
            timing: original.timing.clone(),
            statement: Some(original.source.clone()),
            condition: None,
            enabled: original.enabled,
        }),
        marked_for_drop: change.target.is_none(),
    };
    let options = TableStructureSqlOptions {
        database_type: Some(database_type),
        schema: (!schema.is_empty()).then(|| schema.to_string()),
        table_name: table.to_string(),
        triggers: vec![trigger],
        ..serde_json::from_value(serde_json::json!({ "tableName": table })).map_err(|error| error.to_string())?
    };
    let mut warnings = Vec::new();
    let statements = super::triggers::build_trigger_sql(&options, &mut warnings);
    if warnings.is_empty() {
        Ok(statements)
    } else {
        Err(warnings.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(original: Option<TableTrigger>, target: Option<TableTrigger>) -> TriggerChange {
        TriggerChange { original, target }
    }

    fn postgres_trigger() -> TableTrigger {
        TableTrigger {
            name: "Audit".into(),
            source: "CREATE TRIGGER \"Audit\" BEFORE UPDATE OF a ON s.t FOR EACH ROW WHEN ((new.a > 0)) EXECUTE FUNCTION s.f('x')".into(),
            enabled: Some(true),
            firing: Some("R".into()),
            comment: Some("it's checked".into()),
            extensions: vec!["hstore".into()],
            ..Default::default()
        }
    }

    fn mysql_trigger() -> TableTrigger {
        TableTrigger {
            name: "b".into(),
            timing: "BEFORE".into(),
            event: "INSERT".into(),
            source: "SET NEW.x = 'é'".into(),
            definer: Some("app@%".into()),
            sql_mode: Some("ANSI_QUOTES".into()),
            character_set_client: Some("utf8mb4".into()),
            collation_connection: Some("utf8mb4_bin".into()),
            follows: Some("a".into()),
            precedes: Some("c".into()),
            ..Default::default()
        }
    }

    fn replacement(original: &TableTrigger, target: &TableTrigger) -> TriggerReplacement {
        match build_trigger_change(DatabaseType::Mysql, "d", "t", &change(Some(original.clone()), Some(target.clone())))
        {
            Ok(TriggerChangePlan::MysqlReplacement(replacement)) => *replacement,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_changed_postgres_trigger_keeps_its_state_comment_and_extension() {
        let original = postgres_trigger();
        let mut target = original.clone();
        target.source = original.source.replace("'x'", "'y'") + ";";
        let run =
            |change| build_trigger_change(DatabaseType::Postgres, "s", "t", &change).map(|plan| plan.statements());
        assert_eq!(
            run(change(Some(original.clone()), Some(target.clone()))).unwrap(),
            [
                "DROP TRIGGER \"Audit\" ON \"s\".\"t\";",
                target.source.as_str(),
                "ALTER TABLE \"s\".\"t\" ENABLE REPLICA TRIGGER \"Audit\";",
                "ALTER TRIGGER \"Audit\" ON \"s\".\"t\" DEPENDS ON EXTENSION hstore;",
                "COMMENT ON TRIGGER \"Audit\" ON \"s\".\"t\" IS 'it''s checked';",
            ]
        );
        assert_eq!(run(change(Some(original.clone()), None)).unwrap(), ["DROP TRIGGER \"Audit\" ON \"s\".\"t\";"]);

        let off = TableTrigger { enabled: Some(false), ..original.clone() };
        let toggle = run(change(Some(original.clone()), Some(off))).unwrap();
        assert_eq!(toggle, ["ALTER TABLE \"s\".\"t\" DISABLE TRIGGER \"Audit\";"]);

        let copy = TableTrigger { fixed: Some("it is a copy.".into()), ..original };
        assert!(run(change(Some(copy.clone()), Some(target.clone()))).unwrap_err().contains("it is a copy."));
        target.source = "CREATE OR REPLACE TRIGGER x BEFORE UPDATE ON s.t EXECUTE FUNCTION f()".into();
        assert!(run(change(None, Some(target.clone()))).unwrap_err().contains("OR REPLACE"));
        target.source = "DROP TABLE t".into();
        assert!(run(change(None, Some(target))).is_err());
    }

    #[test]
    fn a_changed_mysql_trigger_keeps_its_definer_mode_and_place() {
        let original = mysql_trigger();
        let mut target = original.clone();
        target.source = "SET NEW.x = 'è';".into();
        let plan = replacement(&original, &target);
        let new =
            "CREATE DEFINER=`app`@`%` TRIGGER `b` BEFORE INSERT ON `t` FOR EACH ROW FOLLOWS `a`\nSET NEW.x = 'è';";
        assert_eq!(plan.create_new, new);
        assert_eq!(plan.create_old, new.replace('è', "é"));
        assert_eq!(plan.session[0], "SET SESSION sql_mode = 'ANSI_QUOTES';");
        let (create, drop) = plan.probe.clone().unwrap();
        assert_eq!(create.replace(&mysql_probe_name("t", "b"), "b"), new);
        let all = plan.statements();
        let place = |sql: &str| all.iter().position(|statement| statement == sql).unwrap();
        assert!(place(&create) < place(&drop) && place(&drop) < place(&plan.drop_old));

        // The first of a group stays first.
        let first = TableTrigger { follows: None, ..original.clone() };
        assert!(replacement(&first, &TableTrigger { follows: None, ..target.clone() })
            .create_new
            .contains("PRECEDES `c`"));

        // Another name: there is no moment without a trigger, so nothing has to be tried first.
        let renamed = replacement(&original, &TableTrigger { name: "n".into(), ..target.clone() });
        assert!(renamed.probe.is_none() && renamed.create_new.contains("FOLLOWS `b`"));
        let all = renamed.statements();
        assert!(
            all.iter().position(|sql| *sql == renamed.create_new) < all.iter().position(|sql| *sql == renamed.drop_old)
        );

        // Another event: its old neighbours are not there.
        let moved = replacement(&original, &TableTrigger { event: "delete".into(), ..target });
        assert!(moved.create_new.contains("BEFORE DELETE ON `t` FOR EACH ROW \n"));
    }

    #[test]
    fn a_trigger_that_cannot_be_recreated_faithfully_is_refused() {
        let original = mysql_trigger();
        let refused = |kind, original: TableTrigger| {
            let target = TableTrigger { source: "SET NEW.x = 1".into(), ..original.clone() };
            build_trigger_change(kind, "d", "t", &change(Some(original), Some(target))).unwrap_err()
        };
        assert!(refused(DatabaseType::Mysql, TableTrigger { definer: None, ..original.clone() }).contains("definer"));
        let latin = TableTrigger { character_set_client: Some("latin1".into()), ..original.clone() };
        assert!(refused(DatabaseType::Mysql, latin).contains("latin1"));
        let fixed = TableTrigger { fixed: Some("why".into()), ..original.clone() };
        assert!(refused(DatabaseType::Mysql, fixed.clone()).contains("why"));
        // It can still be dropped.
        assert!(build_trigger_change(DatabaseType::Mysql, "d", "t", &change(Some(fixed), None)).is_ok());
        for kind in [DatabaseType::SqlServer, DatabaseType::Oracle, DatabaseType::Dameng] {
            assert!(refused(kind, original.clone()).contains("safe"));
        }
        let new = change(None, Some(TableTrigger { timing: "AFTER".into(), ..original }));
        assert!(build_trigger_change(DatabaseType::Oracle, "d", "t", &new).is_err());
        assert_eq!(build_trigger_change(DatabaseType::SqlServer, "d", "t", &new).unwrap().statements().len(), 1);
    }
}
