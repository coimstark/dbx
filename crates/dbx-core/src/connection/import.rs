//! Reads the connections that other database tools export: Navicat, DBeaver, DataGrip, TablePlus,
//! RedisDesktopManager and Another Redis Desktop Manager.
//!
//! The behaviour is that of the importers of the web interface (`apps/desktop/src/lib/imports`), for
//! callers without one. A source is only read, never changed. Passwords that a tool stores under a key
//! it ships with are read as its own import does. What cannot be read is left empty and said in
//! [`ImportedConnection::notes`], which never repeat a secret.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use base64::Engine as _;
use quick_xml::events::{BytesStart, Event};
use serde_json::{json, Map, Value};

use crate::models::connection::{ConnectionConfig, DatabaseType, TransportLayerConfig};

/// More than any list of connections, and little enough for a file chosen by mistake.
const LARGEST_FILE: u64 = 64 * 1024 * 1024;

const NAVICAT_KEY: &[u8; 16] = b"libcckeylibcckey";
const NAVICAT_IV: &[u8; 16] = b"libcciv libcciv ";
const DBEAVER_KEY: [u8; 16] = [186, 187, 74, 159, 119, 74, 184, 83, 201, 108, 45, 101, 61, 254, 84, 74];

/// One connection of another tool.
#[derive(Clone, Debug)]
pub struct ImportedConnection {
    pub config: ConnectionConfig,
    /// What the source calls its kind of database.
    pub kind: String,
    /// The kind is one of DBX. Otherwise `config` has a guess that a person has to confirm.
    pub known: bool,
    /// The groups it is in, from the outermost, joined by `/`.
    pub group: Option<String>,
    /// The identity in DataGrip, for [`datagrip_keychain_password`].
    pub datagrip_id: Option<String>,
    /// What has to be entered again or was not taken over.
    pub notes: Vec<String>,
}

/// A kind of database, by a word in what a tool calls it.
struct Profile {
    word: &'static str,
    db_type: DatabaseType,
    profile: &'static str,
    label: &'static str,
    port: u16,
}

const fn kind(
    word: &'static str,
    db_type: DatabaseType,
    profile: &'static str,
    label: &'static str,
    port: u16,
) -> Profile {
    Profile { word, db_type, profile, label, port }
}

/// The first word that occurs decides, so the more special ones stand before the others.
static PROFILES: [Profile; 40] = [
    kind("mariadb", DatabaseType::Mysql, "mariadb", "MariaDB", 3306),
    kind("mysql", DatabaseType::Mysql, "mysql", "MySQL", 3306),
    kind("cloudberry", DatabaseType::Postgres, "cloudberry", "Apache Cloudberry", 5432),
    kind("opentenbase", DatabaseType::Postgres, "opentenbase", "OpenTenBase", 11000),
    kind("cockroach", DatabaseType::Postgres, "cockroachdb", "CockroachDB", 26257),
    kind("redshift", DatabaseType::Redshift, "redshift", "Redshift", 5439),
    kind("opengauss", DatabaseType::OpenGauss, "opengauss", "openGauss", 5432),
    kind("gaussdb", DatabaseType::Gaussdb, "gaussdb", "GaussDB", 8000),
    kind("kingbase", DatabaseType::Kingbase, "kingbase", "KingbaseES", 54321),
    kind("postgres", DatabaseType::Postgres, "postgres", "PostgreSQL", 5432),
    kind("greenplum", DatabaseType::Postgres, "postgres", "PostgreSQL", 5432),
    kind("timescale", DatabaseType::Postgres, "postgres", "PostgreSQL", 5432),
    kind("sqlserver", DatabaseType::SqlServer, "sqlserver", "SQL Server", 1433),
    kind("mssql", DatabaseType::SqlServer, "sqlserver", "SQL Server", 1433),
    kind("jtds", DatabaseType::SqlServer, "sqlserver", "SQL Server", 1433),
    kind("tibero", DatabaseType::Tibero, "tibero", "Tibero", 8629),
    kind("oracle", DatabaseType::Oracle, "oracle", "Oracle", 1521),
    kind("sqlite", DatabaseType::Sqlite, "sqlite", "SQLite", 0),
    kind("duckdb", DatabaseType::DuckDb, "duckdb", "DuckDB", 0),
    kind("mongo", DatabaseType::MongoDb, "mongodb", "MongoDB", 27017),
    kind("redis", DatabaseType::Redis, "redis", "Redis", 6379),
    kind("clickhouse", DatabaseType::ClickHouse, "clickhouse", "ClickHouse", 8123),
    kind("snowflake", DatabaseType::Snowflake, "snowflake", "Snowflake", 443),
    kind("cassandra", DatabaseType::Cassandra, "cassandra", "Cassandra", 9042),
    kind("bigquery", DatabaseType::Bigquery, "bigquery", "BigQuery", 443),
    kind("elasticsearch", DatabaseType::Elasticsearch, "elasticsearch", "Elasticsearch", 9200),
    kind("easysearch", DatabaseType::Easysearch, "easysearch", "Easysearch", 9200),
    kind("starrocks", DatabaseType::StarRocks, "starrocks", "StarRocks", 9030),
    kind("doris", DatabaseType::Doris, "doris", "Doris", 9030),
    kind("questdb", DatabaseType::Questdb, "questdb", "QuestDB", 8812),
    kind("influxdb", DatabaseType::InfluxDb, "influxdb", "InfluxDB", 8086),
    kind("kwdb", DatabaseType::Kwdb, "kwdb", "KWDB", 26257),
    kind("dameng", DatabaseType::Dameng, "dm", "达梦 Dameng", 5236),
    kind("xugu", DatabaseType::Xugu, "xugu", "虚谷 XuguDB", 5138),
    kind("firebird", DatabaseType::Firebird, "firebird", "Firebird", 3050),
    kind("trino", DatabaseType::Trino, "trino", "Trino", 8080),
    kind("db2", DatabaseType::Db2, "db2", "IBM DB2", 50000),
    // Short words come last, and only as the whole word: see `profile_of`.
    kind("dm", DatabaseType::Dameng, "dm", "达梦 Dameng", 5236),
    kind("h2", DatabaseType::H2, "h2", "H2", 9092),
    kind("pg", DatabaseType::Postgres, "postgres", "PostgreSQL", 5432),
];

fn profile_of(text: &str) -> Option<&'static Profile> {
    let plain: String = text.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect();
    let mut words = text.split(|c: char| !c.is_ascii_alphanumeric());
    let is_word = |word: &str| words.any(|part| part.eq_ignore_ascii_case(word));
    let long = PROFILES.iter().filter(|profile| profile.word.len() > 2).find(|profile| plain.contains(profile.word));
    long.or_else(|| {
        let mut is_word = is_word;
        PROFILES.iter().filter(|profile| profile.word.len() == 2).find(|profile| is_word(profile.word))
    })
}

fn is_file(config: &ConnectionConfig) -> bool {
    matches!(config.db_type, DatabaseType::Sqlite | DatabaseType::DuckDb)
}

fn new_config(profile: Option<&Profile>, name: &str) -> ConnectionConfig {
    let db_type = profile.map_or(DatabaseType::Jdbc, |profile| profile.db_type);
    serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "name": name.trim(),
        "db_type": db_type,
        "driver_profile": profile.map_or("jdbc", |profile| profile.profile),
        "driver_label": profile.map_or("JDBC", |profile| profile.label),
        "host": "",
        "port": profile.map_or(0, |profile| profile.port),
        "username": "",
        "password": "",
        "connect_timeout_secs": 10,
        "query_timeout_secs": 60,
    }))
    .expect("a connection without anything special")
}

/// Gives a connection without a name the one a person would look for.
fn name_it(config: &mut ConnectionConfig) {
    if config.name.is_empty() {
        let names = [config.database.clone().unwrap_or_default(), config.host.clone()];
        let name = names.into_iter().find(|name| !name.is_empty());
        config.name = name.or_else(|| config.driver_label.clone()).unwrap_or_default();
    }
}

fn port_of(text: &str) -> Option<u16> {
    text.trim().parse().ok().filter(|port| *port > 0)
}

fn given(text: &str) -> Option<String> {
    Some(text.trim().to_string()).filter(|text| !text.is_empty())
}

fn decrypted(bytes: &[u8], key: &[u8; 16], iv: &[u8]) -> Option<Vec<u8>> {
    let cipher = cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).ok()?;
    let mut bytes = bytes.to_vec();
    cipher.decrypt_padded_mut::<Pkcs7>(&mut bytes).ok().map(<[u8]>::to_vec)
}

/// `Err` when there is a password that cannot be read.
fn navicat_password(text: &str) -> Result<String, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err(());
    }
    let bytes = (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16));
    let bytes = bytes.collect::<Result<Vec<_>, _>>().map_err(|_| ())?;
    let plain = decrypted(&bytes, NAVICAT_KEY, NAVICAT_IV).ok_or(())?;
    String::from_utf8(plain).map_err(|_| ())
}

/// An element with everything in it. Names of attributes are lower case and without `_`.
#[derive(Debug, Default)]
struct Node {
    name: String,
    attributes: HashMap<String, String>,
    text: String,
    children: Vec<Node>,
}

fn plain_name(name: &str) -> String {
    name.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_lowercase()
}

impl Node {
    /// An element inside, at any depth.
    fn find(&self, name: &str) -> Option<&Node> {
        self.children.iter().find_map(|child| if child.name == name { Some(child) } else { child.find(name) })
    }

    fn all<'a>(&'a self, name: &str, out: &mut Vec<&'a Node>) {
        for child in &self.children {
            if child.name.eq_ignore_ascii_case(name) {
                out.push(child);
            }
            child.all(name, out);
        }
    }

    fn text_of(&self, name: &str) -> String {
        self.find(name).map(|node| node.text.trim().to_string()).unwrap_or_default()
    }

    /// The first of the attributes that has a value.
    fn any(&self, names: &[&str]) -> &str {
        let mut values = names.iter().filter_map(|name| self.attributes.get(&plain_name(name)));
        values.find(|value| !value.trim().is_empty()).map(|value| value.trim()).unwrap_or_default()
    }

    fn is_on(&self, names: &[&str]) -> bool {
        matches!(self.any(names).to_lowercase().as_str(), "1" | "true" | "yes" | "y" | "on" | "checked")
    }
}

fn read_xml(text: &str) -> Result<Node, String> {
    let wrong = |error: &dyn std::fmt::Display| format!("The file is not valid XML: {error}");
    let mut reader = quick_xml::Reader::from_str(text);
    let mut open = vec![Node::default()];
    let start = |element: &BytesStart| -> Result<Node, String> {
        let mut attributes = HashMap::new();
        for attribute in element.attributes() {
            let attribute = attribute.map_err(|error| wrong(&error))?;
            let name = plain_name(&String::from_utf8_lossy(attribute.key.as_ref()));
            let value = String::from_utf8_lossy(&attribute.value).into_owned();
            let value = quick_xml::escape::unescape(&value).map_err(|error| wrong(&error))?.into_owned();
            attributes.insert(name, value);
        }
        Ok(Node { name: String::from_utf8_lossy(element.name().as_ref()).into(), attributes, ..Default::default() })
    };
    loop {
        match reader.read_event().map_err(|error| wrong(&error))? {
            Event::Start(element) => {
                if open.len() > 200 {
                    return Err("The file is nested too deeply.".into());
                }
                open.push(start(&element)?);
            }
            Event::Empty(element) => {
                let node = start(&element)?;
                open.last_mut().expect("the root").children.push(node);
            }
            Event::End(_) => {
                let done = open.pop().expect("an open element");
                open.last_mut().ok_or("The file is not valid XML.")?.children.push(done);
            }
            Event::Text(text) => {
                let text = text.unescape().map_err(|error| wrong(&error))?;
                open.last_mut().expect("the root").text.push_str(&text);
            }
            Event::CData(text) => {
                open.last_mut().expect("the root").text.push_str(&String::from_utf8_lossy(&text));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if open.len() == 1 {
        Ok(open.remove(0))
    } else {
        Err("The file ends in the middle.".into())
    }
}

/// What a source says about an SSH server.
#[derive(Default)]
struct Ssh {
    host: String,
    port: Option<u16>,
    user: String,
    password: String,
    key: String,
    passphrase: String,
    agent: bool,
    agent_socket: String,
    timeout: Option<u64>,
}

/// A tunnel without its server or its user makes the connection useless, so it is left out and said.
fn add_ssh(config: &mut ConnectionConfig, ssh: Ssh, notes: &mut Vec<String>) {
    if ssh.host.trim().is_empty() || ssh.user.trim().is_empty() {
        notes.push("It goes through an SSH server that is not complete in the file. Enter it.".into());
        return;
    }
    let method = match (ssh.key.is_empty(), ssh.password.is_empty(), ssh.agent) {
        (false, false, _) => "key+password",
        (false, true, _) => "key",
        (true, _, true) => "agent",
        (true, _, false) => "password",
    };
    if method == "password" && ssh.password.is_empty() {
        notes.push("Enter the password of the SSH server.".into());
    }
    let mut layer = json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "enabled": true,
        "host": ssh.host.trim(),
        "port": ssh.port.unwrap_or(22),
        "user": ssh.user.trim(),
        "password": ssh.password,
        "key_path": ssh.key,
        "key_passphrase": ssh.passphrase,
        "use_ssh_agent": ssh.agent,
        "ssh_agent_sock_path": ssh.agent_socket,
        "auth_method": method,
    });
    if let Some(timeout) = ssh.timeout {
        layer["connect_timeout_secs"] = timeout.into();
    }
    config.transport_layers.push(TransportLayerConfig::Ssh(serde_json::from_value(layer).expect("a tunnel")));
}

/// `mode` is that of PostgreSQL or MySQL, in any spelling.
fn add_tls(config: &mut ConnectionConfig, mode: &str, files: [String; 3]) {
    let mode = mode.trim().to_lowercase().replace('_', "-");
    if ["disable", "disabled", "allow", "prefer", "preferred"].contains(&mode.as_str()) {
        return;
    }
    config.ssl = true;
    let mode = match mode.as_str() {
        "verify-ca" => "verify-ca",
        "verify-full" | "verify-identity" => "verify-full",
        // An authority is given to be used.
        _ if !files[0].is_empty() => "verify-ca",
        _ => "",
    };
    if !mode.is_empty() && matches!(config.db_type, DatabaseType::Postgres | DatabaseType::Mysql) {
        config.url_params = Some(format!("sslmode={mode}"));
    }
    [config.ca_cert_path, config.client_cert_path, config.client_key_path] = files;
}

const UNREADABLE: &str = "Its password could not be read from the file. Enter it again.";

fn percent_encoded(text: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~!*'()".contains(&byte);
    text.bytes().map(|byte| if plain(byte) { (byte as char).to_string() } else { format!("%{byte:02X}") }).collect()
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::with_capacity(bytes.len()), 0);
    while at < bytes.len() {
        let hex = bytes.get(at + 1..at + 3).and_then(|pair| std::str::from_utf8(pair).ok());
        match hex.filter(|_| bytes[at] == b'%').and_then(|pair| u8::from_str_radix(pair, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// The address of a replica set, of which Navicat keeps the servers apart.
fn mongo_address(node: &Node, config: &ConnectionConfig, members: &[(String, u16)]) -> String {
    let srv = node.is_on(&["useSRVRecord", "srvRecord"]);
    let account = match config.username.as_str() {
        "" => String::new(),
        user => format!("{}:{}@", percent_encoded(user), percent_encoded(&config.password)),
    };
    let hosts = match srv {
        true => percent_encoded(&members[0].0),
        false => members.iter().map(|(host, port)| endpoint(host, *port)).collect::<Vec<_>>().join(","),
    };
    let path = config.database.as_deref().map(|name| format!("/{}", percent_encoded(name))).unwrap_or_default();
    let mut params = Vec::new();
    let mut add = |name: &str, value: String| {
        if !value.is_empty() {
            params.push(format!("{name}={}", percent_encoded(&value)));
        }
    };
    add("replicaSet", node.any(&["replicaSetName", "replicaSet"]).into());
    add("authSource", node.any(&["authSource"]).into());
    let mechanism = node.any(&["authMechanism"]).to_uppercase();
    add(
        "authMechanism",
        if matches!(mechanism.as_str(), "PASSWORD" | "DEFAULT" | "NONE" | "SCRAM") { String::new() } else { mechanism },
    );
    let preference = node.any(&["readPreference"]);
    if !preference.eq_ignore_ascii_case("primary") {
        let mut letters = preference.chars();
        add("readPreference", letters.next().map(|c| c.to_ascii_lowercase()).into_iter().chain(letters).collect());
    }
    for (name, key) in [("retryWrites", "retryWrites"), ("retryReads", "retryReads")] {
        if !node.any(&[key]).is_empty() {
            add(name, node.is_on(&[key]).to_string());
        }
    }
    if node.is_on(&["ssl", "useSsl"]) {
        add("tls", "true".into());
    }
    let query = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
    format!("mongodb{}://{account}{hosts}{path}{query}", if srv { "+srv" } else { "" })
}

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The numbers some versions of Navicat write for the kind of database.
fn navicat_kind(text: &str) -> &str {
    match text {
        "1" => "mysql",
        "2" => "postgresql",
        "3" => "sqlite",
        "4" => "oracle",
        "5" => "mariadb",
        "7" => "sqlserver",
        "8" => "mongodb",
        "9" => "redis",
        text => text,
    }
}

fn navicat(root: &Node) -> Vec<ImportedConnection> {
    let mut nodes = Vec::new();
    root.all("Connection", &mut nodes);
    let read = |node: &Node| {
        let kind = node.any(&["ConnType", "databaseType", "driver", "dbType", "connectionType", "type"]).to_string();
        let profile = profile_of(navicat_kind(&kind));
        let mut config = new_config(profile, node.any(&["ConnectionName", "name", "connName", "caption", "title"]));
        let mut notes = Vec::new();
        // A vendor's own variant behind the protocol of another.
        let provider = node.any(&["ServiceProvider"]).to_lowercase();
        if provider.contains("oceanbase") {
            let (db_type, profile, label) = match config.db_type {
                DatabaseType::Oracle => (DatabaseType::OceanbaseOracle, "oceanbase-oracle", "OceanBase Oracle Mode"),
                _ => (DatabaseType::Mysql, "oceanbase", "OceanBase"),
            };
            (config.db_type, config.port) = (db_type, 2883);
            (config.driver_profile, config.driver_label) = (Some(profile.into()), Some(label.into()));
        } else if provider.contains("gauss") {
            (config.db_type, config.port) = (DatabaseType::Gaussdb, 8000);
            (config.driver_profile, config.driver_label) = (Some("gaussdb".into()), Some("GaussDB".into()));
        }
        let mut password = |names: &[&str]| {
            navicat_password(node.any(names)).unwrap_or_else(|()| {
                notes.push(UNREADABLE.into());
                String::new()
            })
        };
        if is_file(&config) {
            const FILE: [&str; 8] = [
                "databaseFile",
                "databaseFileName",
                "fileName",
                "path",
                "databasePath",
                "dbPath",
                "sqliteFile",
                "database",
            ];
            config.host = node.any(&FILE).to_string();
        } else {
            config.host = node.any(&["host", "server", "hostname", "serverHost", "address"]).to_string();
            config.port = port_of(node.any(&["port", "serverPort"])).unwrap_or(config.port);
            config.username = node.any(&["userName", "user", "uid"]).to_string();
            config.password = password(&["password"]);
            const NAMES: [&str; 6] = ["database", "databaseName", "initialDatabase", "serviceName", "sid", "schema"];
            // OceanBase takes the database from the user, whatever the file says.
            config.database = given(node.any(&NAMES)).filter(|_| config.db_type != DatabaseType::OceanbaseOracle);
        }
        if node.is_on(&["ssh", "useSsh", "sshEnabled", "enableSsh", "useSshTunnel", "sshTunnelEnabled"]) {
            let method = node.any(&["sshAuthenMethod", "sshAuthMethod", "sshAuthenticationMethod", "sshAuthType"]);
            let method = method.to_lowercase();
            let key =
                node.any(&["sshPrivateKey", "sshKeyFile", "sshKeyPath", "sshIdentityFile", "sshTunnelPrivateKey"]);
            let by_key = method.contains("key") || (!method.contains("password") && !key.is_empty());
            let ssh = Ssh {
                host: node.any(&["sshHost", "sshTunnelHost", "tunnelHost"]).into(),
                port: port_of(node.any(&["sshPort", "sshTunnelPort", "tunnelPort"])),
                user: node.any(&["sshUserName", "sshUser", "sshTunnelUserName", "tunnelUserName"]).into(),
                key: if by_key { key.into() } else { String::new() },
                password: if by_key { String::new() } else { password(&["sshPassword", "sshTunnelPassword"]) },
                passphrase: match by_key {
                    true => password(&["sshPassphrase", "sshKeyPassphrase", "sshPrivateKeyPassphrase"]),
                    false => String::new(),
                },
                ..Default::default()
            };
            add_ssh(&mut config, ssh, &mut notes);
        }
        if matches!(config.db_type, DatabaseType::Oracle | DatabaseType::OceanbaseOracle) {
            let sid = node.any(&["OraServiceNameType"]).eq_ignore_ascii_case("sid") || !node.any(&["sid"]).is_empty();
            config.oracle_connection_type = Some(if sid { "sid" } else { "service_name" }.into());
            if node.any(&["OraConnType"]).eq_ignore_ascii_case("tns") {
                notes.push("It uses a TNS name. Enter the server and the service instead.".into());
            }
        }
        if node.is_on(&["ssl", "useSsl"]) {
            let files = [["SSL_CACert"], ["SSL_ClientCert"], ["SSL_ClientKey"]].map(|name| node.any(&name).to_string());
            add_tls(&mut config, node.any(&["SSL_PGSSLMode"]), files);
        }
        let interval = node.any(&["keepAliveInterval", "keepAliveTime"]).parse().unwrap_or(0);
        let keeps = node.any(&["keepAlive", "useKeepAlive", "enableKeepAlive"]).is_empty()
            || node.is_on(&["keepAlive", "useKeepAlive", "enableKeepAlive"]);
        config.keepalive_interval_secs = if keeps { interval } else { 0 };
        let mut members = Vec::new();
        node.all("Member", &mut members);
        let members: Vec<_> = members
            .iter()
            .map(|node| {
                (node.any(&["hostname", "host", "address"]).to_string(), port_of(node.any(&["port"])).unwrap_or(27017))
            })
            .filter(|(host, _)| !host.is_empty())
            .collect();
        if config.db_type == DatabaseType::MongoDb && !members.is_empty() {
            // Navicat leaves `localhost` in the connection itself.
            (config.host, config.port) = members[0].clone();
            let advanced = node.children.iter().find(|node| node.name.eq_ignore_ascii_case("Advance"));
            config.database =
                advanced.and_then(|node| given(node.any(&["database"]))).or_else(|| config.database.take());
            config.connection_string = Some(mongo_address(node, &config, &members));
        }
        for (name, what) in [
            ("HTTP", "Its HTTP tunnel was not taken over."),
            ("UseNamedPipe", "It uses a named pipe, which was not taken over."),
        ] {
            if node.is_on(&[name]) {
                notes.push(what.into());
            }
        }
        name_it(&mut config);
        let group = given(node.any(&["GroupName"]));
        ImportedConnection { config, kind, known: profile.is_some(), group, datagrip_id: None, notes }
    };
    nodes.into_iter().filter(|node| !node.attributes.is_empty()).map(read).collect()
}

/// The parts of a JDBC address. What a driver calls a property stays in `params`.
#[derive(Debug, Default, PartialEq)]
struct Jdbc {
    host: String,
    port: Option<u16>,
    database: Option<String>,
    user: Option<String>,
    password: Option<String>,
    params: String,
    sid: bool,
}

fn host_and_port(text: &str) -> (String, Option<u16>) {
    if let Some(end) = text.find(']') {
        return (text[..end].trim_start_matches('[').into(), port_of(text[end + 1..].trim_start_matches(':')));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => (host.into(), port_of(port)),
        None => (text.into(), None),
    }
}

fn read_jdbc(url: &str) -> Jdbc {
    let url = url.trim();
    let url = url.strip_prefix("jdbc:").unwrap_or(url);
    let mut out = Jdbc::default();
    let scheme = url.split(':').next().unwrap_or_default().to_lowercase();
    if matches!(scheme.as_str(), "sqlite" | "duckdb") {
        out.host = url[scheme.len()..].trim_start_matches(':').split('?').next().unwrap_or_default().to_string();
        return out;
    }
    // Oracle and Tibero: `…thin:@//host:port/service` or `…thin:@host:port:sid`, with an account before the `@`.
    if let Some((account, address)) = url.split_once("thin:").and_then(|(_, rest)| rest.split_once('@')) {
        if let Some((user, password)) = account.split_once('/').or_else(|| account.split_once(':')) {
            (out.user, out.password) = (given(&percent_decoded(user)), given(&percent_decoded(password)));
        } else {
            out.user = given(&percent_decoded(account));
        }
        let address = address.trim_start_matches("//").split('?').next().unwrap_or_default();
        let (server, service) = match address.split_once('/') {
            Some((server, service)) => (server, given(service)),
            None => match address.rsplit_once(':') {
                Some((server, name)) if server.contains(':') => {
                    out.sid = true;
                    (server, given(name))
                }
                _ => (address, None),
            },
        };
        out.database = service;
        (out.host, out.port) = host_and_port(server);
        return out;
    }
    let Some((_, rest)) = url.split_once("://") else { return out };
    let (rest, params) = match rest.find(['?', ';']) {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => (rest, ""),
    };
    let separator = if url.contains(';') { ';' } else { '&' };
    let mut kept = Vec::new();
    for part in params.split(separator).filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        let value = || given(&percent_decoded(value));
        match name.to_lowercase().as_str() {
            "user" | "username" | "user-name" | "uid" => out.user = value(),
            "password" | "pwd" => out.password = value(),
            "databasename" | "database" | "projectid" => out.database = value(),
            _ => kept.push(part),
        }
    }
    out.params = kept.join(&separator.to_string());
    let (server, database) = rest.split_once('/').unwrap_or((rest, ""));
    out.database = given(&percent_decoded(database)).or(out.database);
    let (account, server) = server.rsplit_once('@').unwrap_or(("", server));
    if !account.is_empty() {
        let (user, password) = account.split_once(':').unwrap_or((account, ""));
        (out.user, out.password) = (given(&percent_decoded(user)), given(&percent_decoded(password)));
    }
    // Of a cluster, the first server.
    (out.host, out.port) = host_and_port(server.split(',').next().unwrap_or_default());
    out
}

/// Takes over what an address says and the source does not say itself.
fn take_address(config: &mut ConnectionConfig, url: &str, class: &str, notes: &mut Vec<String>) {
    let address = read_jdbc(url);
    if config.host.is_empty() {
        config.host = address.host;
    }
    config.port = address.port.unwrap_or(config.port);
    config.database = config.database.take().or(address.database).filter(|_| config.db_type != DatabaseType::Sqlite);
    if config.username.is_empty() {
        config.username = address.user.unwrap_or_default();
    }
    if config.password.is_empty() {
        config.password = address.password.unwrap_or_default();
    }
    if config.db_type == DatabaseType::Oracle {
        config.oracle_connection_type = Some(if address.sid { "sid" } else { "service_name" }.into());
    }
    if config.db_type == DatabaseType::Jdbc {
        config.connection_string = given(url);
        config.jdbc_driver_class = given(class).filter(|class| class.contains('.'));
    } else if !address.params.is_empty() {
        notes.push(format!("These properties of its JDBC driver were not taken over: {}", address.params));
    }
}

/// `credentials` is the content of `credentials-config.json` beside the list.
fn dbeaver(list: &str, credentials: Option<&[u8]>) -> Result<Vec<ImportedConnection>, String> {
    let list: Value = serde_json::from_str(list).map_err(|error| format!("The file is not valid JSON: {error}"))?;
    let entries = list["connections"].as_object().ok_or("The file has no connections of DBeaver.")?;
    let opened = credentials.and_then(|bytes| {
        let (iv, encrypted) = bytes.split_at_checked(16)?;
        serde_json::from_slice::<Value>(&decrypted(encrypted, &DBEAVER_KEY, iv)?).ok()
    });
    let text = |value: &Value| match value {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    };
    let first =
        |values: &[&Value]| values.iter().map(|value| text(value)).find(|text| !text.is_empty()).unwrap_or_default();
    let read = |(id, entry): (&String, &Value)| {
        let settings = &entry["configuration"];
        let (provider, driver, url) = (text(&entry["provider"]), text(&entry["driver"]), text(&settings["url"]));
        let profile = [&driver, &provider, &url].into_iter().find_map(|text| profile_of(text));
        let mut config = new_config(profile, &text(&entry["name"]));
        let mut notes = Vec::new();
        let secret = opened.as_ref().map_or(&Value::Null, |opened| &opened[id.as_str()]);
        // Passwords may have spaces at their ends.
        let exact = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let account = &secret["#connection"];
        config.username = first(&[&account["user"], &settings["user"], &settings["credentials"]["user"]]);
        config.password = [&account["password"], &settings["password"], &settings["credentials"]["password"]]
            .into_iter()
            .map(exact)
            .find(|text| !text.is_empty())
            .unwrap_or_default();
        config.host = first(&[&settings["host"], &settings["host-name"]]);
        config.database = given(&first(&[&settings["database"], &settings["database-name"], &settings["schema"]]));
        if is_file(&config) && config.host.is_empty() {
            config.host = config.database.take().unwrap_or_default();
        }
        take_address(&mut config, &url, &driver, &mut notes);
        config.port = port_of(&first(&[&settings["port"], &settings["host-port"]])).unwrap_or(config.port);
        config.read_only = entry["read-only"].as_bool().unwrap_or(false);
        config.is_production = text(&settings["type"]) == "prod";
        config.color = given(&first(&[&settings["color"], &settings["connection-color"]]));
        for (name, handler) in settings["handlers"].as_object().into_iter().flatten() {
            if !handler["enabled"].as_bool().unwrap_or(false) {
                continue;
            }
            let property =
                |names: &[&str]| first(&names.iter().map(|name| &handler["properties"][*name]).collect::<Vec<_>>());
            if name == "ssh_tunnel" {
                let account = &secret[format!("network/{name}")];
                let method = property(&["authType"]).to_uppercase();
                let word = exact(&account["password"]);
                let by_key = method == "PUBLIC_KEY";
                let ssh = Ssh {
                    host: property(&["host"]),
                    port: port_of(&property(&["port"])),
                    user: first(&[&account["user"], &handler["user"], &handler["properties"]["userName"]]),
                    key: if by_key { property(&["keyPath"]) } else { String::new() },
                    password: if by_key { String::new() } else { word.clone() },
                    passphrase: if by_key { word } else { String::new() },
                    agent: method == "AGENT",
                    ..Default::default()
                };
                add_ssh(&mut config, ssh, &mut notes);
            } else if name.contains("ssl") {
                let files =
                    [["ssl.ca.cert", "sslRootCert"], ["ssl.client.cert", "sslCert"], ["ssl.client.key", "sslKey"]];
                add_tls(&mut config, &property(&["sslMode", "ssl.mode"]), files.map(|names| property(&names)));
            } else {
                notes.push(format!("Its {} was not taken over.", name.replace('_', " ")));
            }
        }
        if credentials.is_some() && opened.is_none() {
            notes.push("DBeaver protects its passwords with one of its own. Enter the user and the password.".into());
        } else if credentials.is_none() && !is_file(&config) && config.password.is_empty() {
            notes.push("DBeaver keeps users and passwords in credentials-config.json, which was not there.".into());
        }
        name_it(&mut config);
        let kind = if driver.is_empty() { provider } else { driver };
        let group = given(&text(&entry["folder"]));
        ImportedConnection { config, kind, known: profile.is_some(), group, datagrip_id: None, notes }
    };
    Ok(entries.iter().map(read).collect())
}

/// The groups of an older DataGrip, which it keeps in a list of lines.
fn datagrip_groups(forest: &Node) -> HashMap<String, String> {
    let lines = forest.text_of("data");
    let (mut groups, mut members, mut in_members) = (HashMap::new(), Vec::new(), false);
    for line in lines.lines().map(str::trim) {
        if line.len() >= 8 && line.chars().all(|c| c == '-') {
            in_members = true;
            continue;
        }
        let parts: Vec<_> = line.splitn(4, ':').collect();
        let [record, parent, id, rest @ ..] = parts.as_slice() else { continue };
        if in_members {
            members.push((id.to_string(), parent.to_string()));
        } else if let [name] = rest {
            let name = name.trim_start_matches(['\u{200b}', '\u{feff}']).trim();
            groups.insert(record.to_string(), (parent.to_string(), name.to_string()));
        }
    }
    let path = |mut at: String| {
        let (mut names, mut seen) = (Vec::new(), HashSet::new());
        while let Some((parent, name)) = groups.get(&at).filter(|_| seen.insert(at.clone())) {
            names.insert(0, name.clone());
            at = parent.clone();
        }
        names.join("/")
    };
    members.into_iter().map(|(id, parent)| (id, path(parent))).filter(|(_, path)| !path.is_empty()).collect()
}

fn datagrip(root: &Node, local: Option<&Node>, forest: Option<&Node>) -> Vec<ImportedConnection> {
    let (mut nodes, mut beside) = (Vec::new(), Vec::new());
    root.all("data-source", &mut nodes);
    if let Some(local) = local {
        local.all("data-source", &mut beside);
    }
    let groups = forest.map(datagrip_groups).unwrap_or_default();
    let read = |node: &Node| {
        let id = node.any(&["uuid"]);
        let local = beside.iter().find(|other| other.any(&["uuid"]) == id).copied();
        let text = |name: &str| given(&node.text_of(name)).or_else(|| given(&local?.text_of(name))).unwrap_or_default();
        let find = |name: &str| node.find(name).or_else(|| local?.find(name));
        let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| "~".into());
        let url = text("jdbc-url").replace("$USER_HOME$", &home);
        let class = text("jdbc-driver");
        let product = find("database-info").map(|node| node.any(&["product"]).to_string()).unwrap_or_default();
        let scheme = url.split(':').nth(1).unwrap_or_default().to_string();
        let reference = text("driver-ref");
        let profile = [&reference, &product, &scheme, &class].into_iter().find_map(|text| profile_of(text));
        let mut config = new_config(profile, node.any(&["name"]));
        let mut notes = Vec::new();
        // Where the user stands has changed over the versions.
        let user = |node: &Node| {
            let names = ["user-name", "username", "user"];
            let property = || {
                let mut properties = Vec::new();
                node.all("property", &mut properties);
                let found = properties
                    .iter()
                    .find(|node| ["username", "user"].contains(&plain_name(node.any(&["name"])).as_str()));
                found.map(|node| node.any(&["value", "text"]).to_string()).unwrap_or_default()
            };
            let inside =
                || names.iter().map(|name| node.text_of(name)).find(|text| !text.is_empty()).unwrap_or_default();
            given(&inside()).or_else(|| given(node.any(&names))).or_else(|| given(&property()))
        };
        config.username = local.and_then(user).or_else(|| user(node)).unwrap_or_default();
        take_address(&mut config, &url, &class, &mut notes);
        config.read_only = text("read-only") == "true";
        if let Some(tls) = find("ssl-config").filter(|tls| tls.text_of("enabled") == "true") {
            let files = ["ca-path", "client-cert-path", "client-key-path"].map(|name| tls.text_of(name));
            add_tls(&mut config, &tls.text_of("mode"), files);
        }
        if find("ssh-properties").is_some_and(|ssh| ssh.text_of("enabled") == "true") {
            notes.push("It goes through an SSH server that DataGrip keeps elsewhere. Enter it.".into());
        }
        name_it(&mut config);
        let group = groups.get(id).cloned().or_else(|| given(node.any(&["group", "group-name"])));
        let kind = given(&reference).unwrap_or(scheme);
        ImportedConnection { config, kind, known: profile.is_some(), group, datagrip_id: given(id), notes }
    };
    nodes.into_iter().map(read).collect()
}

/// The list TablePlus keeps on macOS (`Connections.plist`), as XML.
fn tableplus(root: &Node) -> Vec<ImportedConnection> {
    let mut nodes = Vec::new();
    root.all("dict", &mut nodes);
    let read = |node: &Node| {
        let text = |name: &str| {
            let at = node.children.iter().position(|child| child.name == "key" && child.text.trim() == name);
            let value = at.and_then(|at| node.children.get(at + 1));
            value.map_or(String::new(), |value| match value.name.as_str() {
                "true" | "false" => value.name.clone(),
                _ => value.text.trim().to_string(),
            })
        };
        let kind = given(&text("Driver"))?;
        let profile = profile_of(&kind);
        let is_on = |name: &str| matches!(text(name).as_str(), "true" | "1");
        let mut config = new_config(profile, &text("ConnectionName"));
        let mut notes = Vec::new();
        if is_file(&config) {
            config.host = text("DatabasePath");
        } else {
            config.host = text("DatabaseHost");
            config.port = port_of(&text("DatabasePort")).unwrap_or(config.port);
            config.username = text("DatabaseUser");
            config.database = given(&text("DatabaseName"));
            notes.push("TablePlus keeps the password in the keychain, not in this file. Enter it.".into());
        }
        config.is_production = text("Enviroment").eq_ignore_ascii_case("production");
        if is_on("isUseSocket") {
            notes.push("It uses a socket file, which was not taken over.".into());
        }
        if is_on("isOverSSH") {
            let ssh = Ssh {
                host: text("ServerAddress"),
                port: port_of(&text("ServerPort")),
                user: text("ServerUser"),
                key: if is_on("isUsePrivateKey") { text("ServerPrivateKeyName") } else { String::new() },
                ..Default::default()
            };
            add_ssh(&mut config, ssh, &mut notes);
        }
        name_it(&mut config);
        Some(ImportedConnection { config, kind, known: profile.is_some(), group: None, datagrip_id: None, notes })
    };
    nodes.into_iter().filter_map(read).collect()
}

/// The fields that both Redis tools write in one way.
struct Fields<'a>(&'a Map<String, Value>, &'static str);

impl Fields<'_> {
    fn text(&self, name: &str) -> Result<String, String> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(text)) => Ok(text.clone()),
            Some(_) => Err(format!("{}: {name} is not a text.", self.1)),
        }
    }

    fn flag(&self, name: &str) -> bool {
        match self.0.get(name) {
            Some(Value::Bool(on)) => *on,
            Some(Value::Number(number)) => number.as_i64() == Some(1),
            Some(Value::String(text)) => text == "true" || text == "1",
            _ => false,
        }
    }

    fn port(&self, name: &str) -> Result<Option<u16>, String> {
        let text = match self.0.get(name) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(text)) if text.is_empty() => return Ok(None),
            Some(Value::String(text)) => text.clone(),
            Some(value) => value.to_string(),
        };
        port_of(&text).map(Some).ok_or_else(|| format!("{}: {name} is not a port.", self.1))
    }

    fn seconds(&self, name: &str) -> Option<u64> {
        let value = self.0.get(name)?;
        let value = value.as_u64().or_else(|| value.as_str()?.parse().ok())?;
        Some(value).filter(|value| *value > 0)
    }
}

fn redis_config(fields: &Fields, separator: &str) -> Result<ConnectionConfig, String> {
    let mut config = new_config(profile_of("redis"), &fields.text("name")?);
    config.host = fields.text("host")?.trim().to_string();
    if config.host.is_empty() {
        return Err(format!("{}: a connection has no host.", fields.1));
    }
    config.port = fields.port("port")?.unwrap_or(6379);
    config.username = fields.text("username")?;
    config.password = fields.text("auth")?;
    config.redis_connection_mode = Some("standalone".into());
    config.redis_key_separator = given(&fields.text(separator)?).unwrap_or_else(|| ":".into());
    if config.name.is_empty() {
        config.name = endpoint(&config.host, config.port);
    }
    Ok(config)
}

fn redis_import(config: ConnectionConfig, group: &str, notes: Vec<String>) -> ImportedConnection {
    ImportedConnection { config, kind: "redis".into(), known: true, group: given(group), datagrip_id: None, notes }
}

const RDM: &str = "RedisDesktopManager";

fn redis_desktop_manager(
    items: &[Value],
    group: &str,
    depth: usize,
    out: &mut Vec<ImportedConnection>,
) -> Result<(), String> {
    if depth > 32 {
        return Err(format!("{RDM}: too many nested groups."));
    }
    for item in items {
        let item = item.as_object().ok_or(format!("{RDM}: an entry is no connection and no group."))?;
        let fields = Fields(item, RDM);
        if item.get("type").and_then(Value::as_str) == Some("group") {
            let inside = item.get("connections").and_then(Value::as_array);
            let inside = inside.ok_or(format!("{RDM}: a group has no list of connections."))?;
            let name = fields.text("name")?;
            let path = if group.is_empty() { name } else { format!("{group}/{name}") };
            redis_desktop_manager(inside, &path, depth + 1, out)?;
            continue;
        }
        let mut notes = Vec::new();
        let mut config = redis_config(&fields, "namespace_separator")?;
        config.ssl = fields.flag("ssl");
        config.ca_cert_path = fields.text("ssl_ca_cert_path")?;
        config.client_cert_path = fields.text("ssl_local_cert_path")?;
        config.client_key_path = fields.text("ssl_private_key_path")?;
        config.redis_key_filter = Some(given(&fields.text("keys_pattern")?).unwrap_or_else(|| "*".into()));
        let seconds = |name| fields.seconds(name).map(|milliseconds| milliseconds.div_ceil(1000));
        config.connect_timeout_secs = seconds("timeout_connect").unwrap_or(config.connect_timeout_secs);
        config.query_timeout_secs = seconds("timeout_execute").unwrap_or(config.query_timeout_secs);
        if !fields.text("ssh_host")?.trim().is_empty() {
            let ssh = Ssh {
                host: fields.text("ssh_host")?,
                port: fields.port("ssh_port")?,
                user: fields.text("ssh_user")?,
                password: fields.text("ssh_password")?,
                key: fields.text("ssh_private_key_path")?,
                agent: fields.flag("ssh_agent"),
                agent_socket: fields.text("ssh_agent_path")?,
                ..Default::default()
            };
            add_ssh(&mut config, ssh, &mut notes);
        }
        out.push(redis_import(config, group, notes));
    }
    Ok(())
}

const ARDM: &str = "Another Redis Desktop Manager";

/// An `.ano` file is JSON in Base64, which is no encryption.
fn another_redis(input: &Value) -> Result<Vec<ImportedConnection>, String> {
    let entries = input.as_array().or_else(|| input["connections"].as_array());
    let entries = entries.ok_or(format!("{ARDM}: there is no list of connections."))?;
    let groups = input["groups"].as_array().into_iter().flatten();
    let groups: HashMap<_, _> =
        groups.filter_map(|group| Some((group["id"].as_str()?, group["name"].as_str()?))).collect();
    let mut out = Vec::new();
    for entry in entries {
        let fields = Fields(entry.as_object().ok_or(format!("{ARDM}: an entry is no connection."))?, ARDM);
        let mut notes = Vec::new();
        let mut config = redis_config(&fields, "separator")?;
        config.read_only = fields.flag("connectionReadOnly");
        let server = endpoint(&config.host, config.port);
        if let Some(sentinel) = entry["sentinelOptions"].as_object() {
            let sentinel = Fields(sentinel, ARDM);
            config.redis_connection_mode = Some("sentinel".into());
            config.redis_sentinel_master = sentinel.text("masterName")?;
            config.redis_sentinel_nodes = server;
            config.redis_sentinel_password = std::mem::replace(&mut config.password, sentinel.text("nodePassword")?);
        } else if fields.flag("cluster") {
            config.redis_connection_mode = Some("cluster".into());
            config.redis_cluster_nodes = server;
        }
        if entry["natMap"].as_object().is_some_and(|map| !map.is_empty()) {
            notes.push("Its mapping of addresses (NAT) was not taken over.".into());
        }
        if let Some(tls) = entry["sslOptions"].as_object() {
            let tls = Fields(tls, ARDM);
            config.ssl = true;
            config.ca_cert_path = tls.text("ca")?;
            config.client_cert_path = tls.text("cert")?;
            config.client_key_path = tls.text("key")?;
            if !tls.text("servername")?.is_empty() {
                notes.push("Its own server name for TLS was not taken over.".into());
            }
        }
        if let Some(ssh) = entry["sshOptions"].as_object() {
            let ssh = Fields(ssh, ARDM);
            let ssh = Ssh {
                host: ssh.text("host")?,
                port: ssh.port("port")?,
                user: ssh.text("username")?,
                password: ssh.text("password")?,
                key: ssh.text("privatekey")?,
                passphrase: ssh.text("passphrase")?,
                timeout: ssh.seconds("timeout"),
                ..Default::default()
            };
            add_ssh(&mut config, ssh, &mut notes);
        }
        let group = entry["groupId"].as_str().and_then(|id| groups.get(id)).copied().unwrap_or_default();
        out.push(redis_import(config, group, notes));
    }
    Ok(out)
}

/// Files that a tool keeps beside the one that was chosen.
#[derive(Default)]
struct Beside {
    dbeaver_credentials: Option<Vec<u8>>,
    datagrip_local: Option<String>,
    datagrip_forest: Option<String>,
}

fn read_content(text: &str, beside: Beside) -> Result<Vec<ImportedConnection>, String> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut found = if text.starts_with('{') {
        dbeaver(text, beside.dbeaver_credentials.as_deref())?
    } else if text.starts_with('[') {
        let list: Value = serde_json::from_str(text).map_err(|error| format!("The file is not valid JSON: {error}"))?;
        let mut out = Vec::new();
        redis_desktop_manager(list.as_array().map_or(&[], Vec::as_slice), "", 0, &mut out)?;
        out
    } else if text.contains("<data-source") {
        // What DataGrip copies has lines of its own between the elements.
        let start = text.find('<').unwrap_or(0);
        let lines: Vec<_> = text[start..].lines().filter(|line| !line.trim_start().starts_with('#')).collect();
        let parse = |text: Option<String>| text.map(|text| read_xml(&text)).transpose();
        let (local, forest) = (parse(beside.datagrip_local)?, parse(beside.datagrip_forest)?);
        datagrip(&read_xml(&lines.join("\n"))?, local.as_ref(), forest.as_ref())
    } else if text.starts_with('<') {
        let root = read_xml(text)?;
        if root.find("plist").is_some() {
            tableplus(&root)
        } else {
            navicat(&root)
        }
    } else {
        let encoded: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok();
        match decoded.and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()) {
            Some(input) => another_redis(&input)?,
            None => {
                return Err("This is no export of Navicat (.ncx), DBeaver (.dbp or data-sources.json), DataGrip \
                            (dataSources.xml or copied data sources), TablePlus (Connections.plist), \
                            RedisDesktopManager (.json) or Another Redis Desktop Manager (.ano)."
                    .into());
            }
        }
    };
    let mut seen = HashSet::new();
    found.retain(|found| {
        let config = &found.config;
        seen.insert((
            config.name.clone(),
            config.db_type.as_str(),
            config.host.clone(),
            config.port,
            config.database.clone(),
        ))
    });
    if found.is_empty() {
        Err("There are no connections in it.".into())
    } else {
        Ok(found)
    }
}

/// The connections in a text, such as data sources copied in DataGrip.
pub fn read_connections(text: &str) -> Result<Vec<ImportedConnection>, String> {
    read_content(text, Beside::default())
}

fn read_limited(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take(LARGEST_FILE + 1).read_to_end(&mut bytes).map_err(|error| error.to_string())?;
    if bytes.len() as u64 > LARGEST_FILE {
        Err("The file is too large for a list of connections.".into())
    } else {
        Ok(bytes)
    }
}

/// The connections in a file, and in those that its tool keeps beside it.
pub fn read_connection_file(path: &Path) -> Result<Vec<ImportedConnection>, String> {
    if path.extension().is_some_and(|name| name.eq_ignore_ascii_case("tableplusconnection")) {
        return Err("TablePlus encrypts this file with a password of yours. Copy its connections as URLs there \
                    instead."
            .into());
    }
    let bytes = read_limited(path)?;
    if bytes.starts_with(b"bplist") {
        return Err("This list is in the binary form of macOS. Make a copy as XML: plutil -convert xml1 -o \
                    connections.plist Connections.plist"
            .into());
    }
    if bytes.starts_with(b"PK") {
        return read_dbeaver_project(bytes);
    }
    let text = match bytes.as_slice() {
        [0xff, 0xfe, rest @ ..] => {
            let units: Vec<_> = rest.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            String::from_utf16(&units).map_err(|error| error.to_string())?
        }
        _ => String::from_utf8(bytes).map_err(|_| "The file is no text in UTF-8.".to_string())?,
    };
    let other = |name: &str| Some(path.with_file_name(name)).filter(|path| path.is_file());
    let other_text = |name| other(name).and_then(|path| String::from_utf8(read_limited(&path).ok()?).ok());
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let mut beside = Beside::default();
    if name.starts_with("data-sources") {
        beside.dbeaver_credentials = other("credentials-config.json").and_then(|path| read_limited(&path).ok());
    } else if name == "datasources.xml" {
        beside.datagrip_local = other_text("dataSources.local.xml");
        beside.datagrip_forest = other_text("db-forest-config.xml");
    }
    read_content(&text, beside)
}

/// A project that DBeaver exported has a folder for each project, with its lists in it.
fn read_dbeaver_project(bytes: Vec<u8>) -> Result<Vec<ImportedConnection>, String> {
    let wrong = |error: zip::result::ZipError| format!("The project of DBeaver cannot be read: {error}");
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(wrong)?;
    let names: Vec<_> = archive.file_names().map(String::from).collect();
    let mut read = |name: &str| -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        let file = archive.by_name(name).map_err(wrong)?;
        file.take(LARGEST_FILE).read_to_end(&mut bytes).map_err(|error| error.to_string())?;
        Ok(bytes)
    };
    let mut found = Vec::new();
    for name in &names {
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        if !file.starts_with("data-sources") || !file.ends_with(".json") {
            continue;
        }
        let list = String::from_utf8(read(name)?).map_err(|error| error.to_string())?;
        let secrets = format!("{folder}/credentials-config.json");
        let secrets = names.iter().any(|name| name == secrets.trim_start_matches('/')).then_some(secrets);
        let secrets = secrets.map(|name| read(name.trim_start_matches('/'))).transpose()?;
        found.extend(dbeaver(&list, secrets.as_deref())?);
    }
    if found.is_empty() {
        Err("There are no connections of DBeaver in it.".into())
    } else {
        Ok(found)
    }
}

/// The password that DataGrip keeps in the keychain of macOS. The system asks the user for each one.
/// `None` when there is none, or the user said no.
#[cfg(target_os = "macos")]
pub fn datagrip_keychain_password(datagrip_id: &str) -> Result<Option<String>, String> {
    let service = format!("IntelliJ Platform DB — {datagrip_id}");
    let output = crate::process::new_std_command("/usr/bin/security")
        .args(["find-generic-password", "-s", &service, "-w"])
        .output()
        .map_err(|error| format!("The keychain cannot be read: {error}"))?;
    let password = String::from_utf8_lossy(&output.stdout).trim_end_matches('\n').to_string();
    Ok(Some(password).filter(|password| output.status.success() && !password.is_empty()))
}

#[cfg(test)]
mod tests {
    use aes::cipher::BlockEncryptMut;

    use super::*;

    fn encrypted(text: &[u8], key: &[u8; 16], iv: &[u8]) -> Vec<u8> {
        let mut bytes = text.to_vec();
        bytes.resize(text.len() + 16, 0);
        let cipher = cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv).unwrap();
        cipher.encrypt_padded_mut::<Pkcs7>(&mut bytes, text.len()).unwrap().to_vec()
    }

    fn navicat_secret(text: &str) -> String {
        let bytes = encrypted(text.as_bytes(), NAVICAT_KEY, NAVICAT_IV);
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    fn dbeaver_secret(value: &Value) -> Vec<u8> {
        let iv = [7u8; 16];
        [&iv[..], &encrypted(value.to_string().as_bytes(), &DBEAVER_KEY, &iv)].concat()
    }

    fn ssh(config: &ConnectionConfig) -> &crate::models::connection::SshTunnelConfig {
        match config.transport_layers.as_slice() {
            [TransportLayerConfig::Ssh(ssh)] => ssh,
            layers => panic!("{} layers", layers.len()),
        }
    }

    #[test]
    fn navicat_connections_keep_their_passwords_and_tunnels() {
        let (word, gate, phrase) = (navicat_secret("p@ss wörd"), navicat_secret("gate"), navicat_secret("phrase"));
        let text = format!(
            r#"<?xml version="1.0"?><Connections Ver="1.5">
            <Connection ConnectionName="Shop &amp; more" ConnType="MYSQL" Host="db" Port="3307" UserName="ana" Password="{word}"
              Database="" SSL="true" SSL_CACert="/ca.pem" SSH="true" SSH_Host="gate.example" SSH_Port="2222"
              SSH_UserName="ops" SSH_AuthenMethod="PASSWORD" SSH_Password="{gate}"/>
            <Connection ConnType="POSTGRESQL" ConnectionName="Key" Host="pg" UseSSHTunnel="1" SSHTunnelHost="jump"
              SSHTunnelUsername="deploy" SSHAuthenticationMethod="PUBLIC_KEY" SSHIdentityFile="~/.ssh/id" SSHKeyPassphrase="{phrase}"/>
            <Connection ConnType="3" Name="File" DatabaseFileName="C:\data\a.db"/>
            <Connection ConnType="ORACLE" ConnectionName="Old" Host="ora" OraServiceNameType="SID" Database="XE" Password="zz"/>
            <Connection ConnType="MYSQL" ConnectionName="Half" Host="h" SSH="true" SSH_Host="jump"/>
            <Connection ConnType="REDIS" Type="Standalone" ConnectionName="Cache" Host="r" Port="16379"/></Connections>"#
        );
        let found = read_connections(&text).unwrap();
        let config = |name: &str| found.iter().find(|found| found.config.name == name).unwrap();
        let shop = &config("Shop & more").config;
        assert_eq!((shop.db_type, shop.host.as_str(), shop.port), (DatabaseType::Mysql, "db", 3307));
        assert_eq!((shop.username.as_str(), shop.password.as_str(), &shop.database), ("ana", "p@ss wörd", &None));
        assert!(shop.ssl);
        assert_eq!((shop.ca_cert_path.as_str(), shop.url_params.as_deref()), ("/ca.pem", Some("sslmode=verify-ca")));
        let tunnel = ssh(shop);
        assert_eq!((tunnel.host.as_str(), tunnel.port, tunnel.user.as_str()), ("gate.example", 2222, "ops"));
        assert_eq!((tunnel.password.as_str(), tunnel.auth_method.as_str()), ("gate", "password"));
        let tunnel = ssh(&config("Key").config);
        assert_eq!(
            (tunnel.key_path.as_str(), tunnel.key_passphrase.as_str(), tunnel.port),
            ("~/.ssh/id", "phrase", 22)
        );
        assert_eq!(tunnel.auth_method, "key");
        assert_eq!(config("File").config.host, r"C:\data\a.db");
        let old = config("Old");
        assert_eq!((old.config.oracle_connection_type.as_deref(), old.config.port), (Some("sid"), 1521));
        assert_eq!((old.config.password.as_str(), old.notes.as_slice()), ("", [UNREADABLE.to_string()].as_slice()));
        assert!(config("Half").config.transport_layers.is_empty());
        assert_eq!(config("Cache").config.db_type, DatabaseType::Redis);
    }

    #[test]
    fn navicat_replica_sets_become_one_address() {
        let word = navicat_secret("p@ss:w/d");
        let text = format!(
            r#"<Connections><Connection ConnectionName="rs" ConnType="MONGODB" Host="localhost" Port="27017"
              ReplicaSetName="rs0" AuthSource="admin" AuthMechanism="Password" RetryWrites="true" RetryReads="false"
              UserName="u" Password="{word}"><Member Hostname="a" Port="27017"/><Member Hostname="b" Port="27018"/>
              <Advance Database="app"/></Connection></Connections>"#
        );
        let found = read_connections(&text).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].config.host.as_str(), found[0].config.database.as_deref()), ("a", Some("app")));
        assert_eq!(
            found[0].config.connection_string.as_deref(),
            Some("mongodb://u:p%40ss%3Aw%2Fd@a:27017,b:27018/app?replicaSet=rs0&authSource=admin&retryWrites=true&retryReads=false")
        );
    }

    const DBEAVER: &str = r#"{"folders": {"Work": {}}, "connections": {
        "pg-1": {"provider": "postgresql", "driver": "postgres-jdbc", "name": "Main", "folder": "Work/Live", "read-only": true,
          "configuration": {"host": "pg", "port": "5433", "database": "app", "type": "prod", "url": "jdbc:postgresql://pg:5433/app",
            "handlers": {
              "ssh_tunnel": {"enabled": true, "properties": {"host": "gate", "port": 22, "authType": "PASSWORD"}},
              "postgre_ssl": {"enabled": true, "properties": {"sslMode": "verify-full", "ssl.ca.cert": "/ca.pem"}},
              "socks_proxy": {"enabled": false}}}},
        "file-1": {"provider": "sqlite", "driver": "sqlite_jdbc", "name": "File",
          "configuration": {"database": "/a/b.db", "url": "jdbc:sqlite:/a/b.db"}},
        "db2-1": {"provider": "db2", "driver": "db2", "name": "Two", "configuration": {"url": "jdbc:db2://h:50001/s"}},
        "own-1": {"provider": "generic", "driver": "com.acme.Driver", "name": "Own", "configuration": {"url": "jdbc:acme://h/x"}}}}"#;

    #[test]
    fn dbeaver_projects_bring_their_users_and_passwords() {
        let secrets = json!({"pg-1": {"#connection": {"user": "eva", "password": " s3cret"},
            "network/ssh_tunnel": {"user": "ops", "password": "gate"}}});
        let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in
            [("data-sources.json", DBEAVER.as_bytes().to_vec()), ("credentials-config.json", dbeaver_secret(&secrets))]
        {
            let path = format!("projects/General/.dbeaver/{name}");
            archive.start_file(path, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut archive, &bytes).unwrap();
        }
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("export.dbp");
        std::fs::write(&path, archive.finish().unwrap().into_inner()).unwrap();
        let found = read_connection_file(&path).unwrap();
        let by_name = |name: &str| found.iter().find(|found| found.config.name == name).unwrap();
        let main = by_name("Main");
        let config = &main.config;
        assert_eq!((config.host.as_str(), config.port, config.database.as_deref()), ("pg", 5433, Some("app")));
        assert_eq!((config.username.as_str(), config.password.as_str()), ("eva", " s3cret"));
        assert!(config.read_only && config.is_production && config.ssl);
        assert_eq!(config.url_params.as_deref(), Some("sslmode=verify-full"));
        assert_eq!((ssh(config).user.as_str(), ssh(config).password.as_str()), ("ops", "gate"));
        assert_eq!((main.group.as_deref(), main.notes.len()), (Some("Work/Live"), 0));
        assert_eq!((by_name("File").config.host.as_str(), &by_name("File").config.database), ("/a/b.db", &None));
        assert_eq!((by_name("Two").config.db_type, by_name("Two").config.port), (DatabaseType::Db2, 50001));
        let own = by_name("Own");
        assert!(!own.known);
        assert_eq!(own.config.jdbc_driver_class.as_deref(), Some("com.acme.Driver"));
        assert_eq!(own.config.connection_string.as_deref(), Some("jdbc:acme://h/x"));
    }

    #[test]
    fn dbeaver_says_when_passwords_are_missing_or_protected() {
        let without = dbeaver(DBEAVER, None).unwrap();
        assert!(without.iter().any(|found| found.notes.iter().any(|note| note.contains("credentials-config.json"))));
        let protected = dbeaver(DBEAVER, Some(&[1; 40])).unwrap();
        assert!(protected.iter().all(|found| found.notes.iter().any(|note| note.contains("one of its own"))));
    }

    #[test]
    fn datagrip_sources_are_joined_with_their_users_and_groups() {
        let folder = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(folder.path().join(name), text).unwrap();
        write(
            "dataSources.xml",
            r#"<project><component><data-source source="LOCAL" name="Pg" uuid="7" group="Old"><driver-ref>postgresql</driver-ref>
            <jdbc-url>jdbc:postgresql://pg/app</jdbc-url></data-source><data-source name="Tb" uuid="8">
            <jdbc-url>jdbc:tibero:thin:@tb:8630:tibero</jdbc-url></data-source></component></project>"#,
        );
        write(
            "dataSources.local.xml",
            r#"<project><data-source uuid="7"><user-name>eva</user-name></data-source></project>"#,
        );
        write(
            "db-forest-config.xml",
            "<project><data>1:0:a:Work\n2:1:b:Live\n--------------------\n3:2:7\n</data></project>",
        );
        let found = read_connection_file(&folder.path().join("dataSources.xml")).unwrap();
        let config = &found[0].config;
        assert_eq!((config.username.as_str(), config.port, config.database.as_deref()), ("eva", 5432, Some("app")));
        assert_eq!((found[0].group.as_deref(), found[0].datagrip_id.as_deref()), (Some("Work/Live"), Some("7")));
        let tibero = &found[1].config;
        assert_eq!(
            (tibero.db_type, tibero.port, tibero.database.as_deref()),
            (DatabaseType::Tibero, 8630, Some("tibero"))
        );
        let copied = "#DataSourceSettings#\n#LocalDataSource: Main\n#BEGIN#\n<data-source source=\"LOCAL\" name=\"Main\" \
            uuid=\"1\"><driver-ref>sqlserver.ms</driver-ref><jdbc-url>jdbc:sqlserver://ms:1444;databaseName=app;encrypt=true\
            </jdbc-url><user-name>sa</user-name><read-only>true</read-only></data-source>\n#END#\n";
        let found = read_connections(copied).unwrap();
        let config = &found[0].config;
        assert_eq!((config.db_type, config.host.as_str(), config.port), (DatabaseType::SqlServer, "ms", 1444));
        assert_eq!((config.database.as_deref(), config.username.as_str(), config.read_only), (Some("app"), "sa", true));
        assert!(found[0].notes[0].contains("encrypt=true"));
    }

    #[test]
    fn jdbc_addresses_of_oracle_have_two_forms() {
        let service = read_jdbc("jdbc:oracle:thin:@//ora:1522/app.example");
        assert_eq!((service.host.as_str(), service.port, service.sid), ("ora", Some(1522), false));
        assert_eq!(service.database.as_deref(), Some("app.example"));
        let sid = read_jdbc("jdbc:oracle:thin:scott/tiger@ora:1521:XE");
        assert_eq!((sid.host.as_str(), sid.database.as_deref(), sid.sid), ("ora", Some("XE"), true));
        assert_eq!((sid.user.as_deref(), sid.password.as_deref()), (Some("scott"), Some("tiger")));
        assert_eq!(read_jdbc("jdbc:postgresql://[::1]:5433/a").host, "::1");
        assert_eq!(read_jdbc("jdbc:mysql://h/a?user=u&password=100%25").password.as_deref(), Some("100%"));
    }

    #[test]
    fn tableplus_lists_are_read() {
        let list = "<?xml version=\"1.0\"?><plist><array><dict><key>ConnectionName</key><string>A</string><key>Driver</key>\
            <string>PostgreSQL</string><key>DatabaseHost</key><string>h</string><key>DatabasePort</key><string>5439</string>\
            <key>isOverSSH</key><true/><key>ServerAddress</key><string>g</string><key>ServerUser</key><string>u</string>\
            </dict></array></plist>";
        let found = read_connections(list).unwrap();
        assert_eq!((found[0].config.name.as_str(), found[0].config.port), ("A", 5439));
        assert_eq!((ssh(&found[0].config).host.as_str(), ssh(&found[0].config).user.as_str()), ("g", "u"));
    }

    #[test]
    fn redis_tools_keep_groups_tunnels_and_modes() {
        let rdm = r#"[{"type": "group", "name": "A", "connections": [{"type": "group", "name": "B", "connections": [
            {"name": "One", "host": "r", "port": 6380, "auth": "pw", "ssl": true, "ssh_host": "g", "ssh_user": "u",
             "ssh_password": "s", "timeout_connect": 1500}]}]}]"#;
        let found = read_connections(rdm).unwrap();
        let config = &found[0].config;
        assert_eq!((config.port, config.password.as_str(), config.connect_timeout_secs), (6380, "pw", 2));
        assert_eq!((found[0].group.as_deref(), ssh(config).password.as_str()), (Some("A/B"), "s"));
        let ano = json!({"groups": [{"id": "1", "name": "G"}], "connections": [
            {"host": "s", "port": 26379, "auth": "guard", "groupId": "1", "sentinelOptions": {"masterName": "m", "nodePassword": "node"}},
            {"host": "c", "cluster": true}]});
        let ano = base64::engine::general_purpose::STANDARD.encode(ano.to_string());
        let found = read_connections(&ano).unwrap();
        let sentinel = &found[0].config;
        assert_eq!((sentinel.password.as_str(), sentinel.redis_sentinel_password.as_str()), ("node", "guard"));
        assert_eq!((sentinel.redis_sentinel_nodes.as_str(), found[0].group.as_deref()), ("s:26379", Some("G")));
        assert_eq!(found[1].config.redis_cluster_nodes, "c:6379");
    }

    #[test]
    fn other_files_are_refused() {
        for text in ["", "hello", "<a", "{}", "[]", "<Connections/>", "mysql://h/a"] {
            assert!(read_connections(text).is_err(), "{text}");
        }
        assert!(read_connection_file(Path::new("/x/a.tableplusconnection")).unwrap_err().contains("password of yours"));
    }
}
