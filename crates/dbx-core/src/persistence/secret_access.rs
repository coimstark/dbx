//! When and how the key of the encrypted secret store is opened.
//!
//! Reading the key can make the operating system ask the user for permission.
//! That must not happen while the application starts, and not without a reason
//! the user can see. A desktop application therefore installs a gateway here.
//! The first operation that needs a saved secret asks through it, and only when
//! the system would really show a prompt.
//!
//! The same gateway asks for the master password of a profile whose key is
//! protected by one. Such a profile keeps its key next to the database, sealed
//! with AES-256-GCM under a key that Argon2id derives from the password.

use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::persistence::secret_codec::{platform_store_would_prompt, SecretCodec, SecretKeyPolicy};
use crate::persistence::storage::Storage;

const MASTER_KEY_FILE: &str = "master-key.json";
const MASTER_KEY_VERSION: u32 = 1;
const MASTER_KEY_NAMESPACE: &str = "master-key";
const MASTER_KEY_FIELD: &str = "data-key";
pub const MASTER_PASSWORD_MIN_CHARS: usize = 8;

/// The user refused, or closed the question.
pub const SECRET_ACCESS_DECLINED: &str = "SECRET_ACCESS_DECLINED";
/// The profile is protected by a master password and nobody could be asked.
pub const MASTER_PASSWORD_REQUIRED: &str = "MASTER_PASSWORD_REQUIRED";
pub const MASTER_PASSWORD_WRONG: &str = "MASTER_PASSWORD_WRONG";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAccessQuestion {
    /// The system is about to ask whether this application may read the key.
    PlatformStore,
    MasterPassword {
        previous_was_wrong: bool,
    },
}

pub struct SecretAccessRequest {
    pub question: SecretAccessQuestion,
    /// `Some` continues, with the password where one was asked for. Dropping the
    /// sender counts as a refusal.
    pub responder: oneshot::Sender<Option<String>>,
}

#[derive(Default)]
pub(super) struct SecretAccess {
    gateway: Mutex<Option<mpsc::Sender<SecretAccessRequest>>>,
    /// One question at a time. The value is the time of the last refusal, which
    /// also answers the operations that were already waiting then.
    turn: tokio::sync::Mutex<Option<Instant>>,
}

/// Contents of the master password file. None of it is secret by itself.
#[derive(Serialize, Deserialize)]
struct MasterKeyFile {
    version: u32,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
    sealed_key: String,
}

impl MasterKeyFile {
    fn seal(password: &str, codec: &SecretCodec) -> Result<Self, String> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut file = Self {
            version: MASTER_KEY_VERSION,
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt: base64::engine::general_purpose::STANDARD.encode(salt),
            sealed_key: String::new(),
        };
        file.sealed_key =
            file.password_codec(password)?.encrypt(MASTER_KEY_NAMESPACE, MASTER_KEY_FIELD, &codec.encoded_key())?;
        Ok(file)
    }

    fn open(&self, password: &str) -> Result<SecretCodec, String> {
        if self.version != MASTER_KEY_VERSION {
            return Err("SECRET_KEY_INVALID".to_string());
        }
        let key = self
            .password_codec(password)?
            .decrypt(MASTER_KEY_NAMESPACE, MASTER_KEY_FIELD, &self.sealed_key)
            .map_err(|_| MASTER_PASSWORD_WRONG.to_string())?;
        SecretCodec::from_encoded_key(&key)
    }

    fn password_codec(&self, password: &str) -> Result<SecretCodec, String> {
        let salt = base64::engine::general_purpose::STANDARD
            .decode(&self.salt)
            .map_err(|_| "SECRET_KEY_INVALID".to_string())?;
        // The file may have been altered. Do not let it demand all of the memory.
        if self.memory_kib > 1024 * 1024 || self.iterations > 64 || self.parallelism > 16 {
            return Err("SECRET_KEY_INVALID".to_string());
        }
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| "SECRET_KEY_INVALID".to_string())?;
        let mut key = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut key)
            .map_err(|_| "SECRET_KEY_INVALID".to_string())?;
        Ok(SecretCodec::new(key))
    }
}

fn read_master_key_file(path: &Path) -> Result<MasterKeyFile, String> {
    let text = std::fs::read_to_string(path).map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    serde_json::from_str(&text).map_err(|_| "SECRET_KEY_INVALID".to_string())
}

/// Replaces the file as a whole, so an interruption leaves the old or the new one.
fn write_master_key_file(path: &Path, file: &MasterKeyFile) -> Result<(), String> {
    use std::io::Write;
    let text = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    let mut temporary = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))
        .map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    temporary.write_all(text.as_bytes()).map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    temporary.as_file().sync_all().map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    temporary.persist(path).map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    Ok(())
}

impl Storage {
    /// Lets the application ask the user before the key is read. Without a
    /// gateway the key is read directly, as command-line programs do.
    pub fn install_secret_access_gateway(&self, tx: mpsc::Sender<SecretAccessRequest>) {
        *self.secret_access.gateway.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
    }

    fn master_key_path(&self) -> PathBuf {
        self.data_dir().join(MASTER_KEY_FILE)
    }

    /// Whether this profile's key is protected by a master password. An
    /// explicitly configured key takes precedence, as it does over the
    /// credential store.
    pub fn uses_master_password(&self) -> bool {
        self.secret_key_policy_allows_master_password() && self.master_key_path().exists()
    }

    fn secret_key_policy_allows_master_password(&self) -> bool {
        self.secret_key_policy() == SecretKeyPolicy::PlatformDefault
            && std::env::var_os("DBX_SECRET_KEY_FILE").is_none()
            && std::env::var_os("DBX_SECRET_KEY").is_none()
    }

    async fn ask(&self, question: SecretAccessQuestion) -> Option<String> {
        let tx = self.secret_access.gateway.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()?;
        let (responder, answer) = oneshot::channel();
        tx.send(SecretAccessRequest { question, responder }).await.ok()?;
        answer.await.ok().flatten()
    }

    fn can_ask(&self) -> bool {
        self.secret_access.gateway.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_some()
    }

    /// Opens the secret store, asking the user first where that is necessary.
    /// The key stays in memory for the life of the process.
    pub async fn unlock_secret_store(&self) -> Result<(), String> {
        self.open_secret_store().await.map(drop)
    }

    pub(super) async fn open_secret_store(&self) -> Result<SecretCodec, String> {
        if let Some(codec) = self.cached_secret_codec() {
            return Ok(codec);
        }
        let waiting_since = Instant::now();
        let mut last_refusal = self.secret_access.turn.lock().await;
        if let Some(codec) = self.cached_secret_codec() {
            return Ok(codec);
        }
        if last_refusal.is_some_and(|refused| refused > waiting_since) {
            return Err(SECRET_ACCESS_DECLINED.to_string());
        }
        if self.uses_master_password() {
            return self.ask_master_password(&mut last_refusal).await;
        }
        let storage = self.clone();
        let can_ask = self.can_ask();
        let asks_first = blocking(move || Ok(can_ask && storage.platform_store_would_prompt())).await?;
        if asks_first && self.ask(SecretAccessQuestion::PlatformStore).await.is_none() {
            *last_refusal = Some(Instant::now());
            return Err(SECRET_ACCESS_DECLINED.to_string());
        }
        let storage = self.clone();
        let opened = blocking(move || storage.secret_codec(false)).await;
        if opened.as_ref().is_err_and(|error| error.starts_with("KEYRING_ACCESS_FAILED")) {
            *last_refusal = Some(Instant::now());
        }
        opened
    }

    fn platform_store_would_prompt(&self) -> bool {
        self.secret_key_policy_allows_master_password() && !self.key_file_exists() && platform_store_would_prompt()
    }

    async fn ask_master_password(&self, last_refusal: &mut Option<Instant>) -> Result<SecretCodec, String> {
        if !self.can_ask() {
            return Err(MASTER_PASSWORD_REQUIRED.to_string());
        }
        let mut previous_was_wrong = false;
        loop {
            let Some(password) = self.ask(SecretAccessQuestion::MasterPassword { previous_was_wrong }).await else {
                *last_refusal = Some(Instant::now());
                return Err(SECRET_ACCESS_DECLINED.to_string());
            };
            match self.open_with_master_password(password).await {
                Err(error) if error == MASTER_PASSWORD_WRONG => previous_was_wrong = true,
                opened => return opened,
            }
        }
    }

    async fn open_with_master_password(&self, password: String) -> Result<SecretCodec, String> {
        let path = self.master_key_path();
        let codec = blocking(move || read_master_key_file(&path)?.open(&password)).await?;
        self.validate_existing_encrypted_data(codec).await?;
        self.remember_secret_codec(codec);
        Ok(codec)
    }

    /// Unlocks a profile without a gateway, for a caller that already has the password.
    pub async fn unlock_with_master_password(&self, password: &str) -> Result<(), String> {
        self.open_with_master_password(password.to_string()).await.map(drop)
    }

    /// Protects the key with `password` from now on, or changes the password.
    ///
    /// The key itself does not change, so nothing in the database is rewritten
    /// and an interruption cannot leave data that no key opens. A copy in the
    /// platform's credential store is left alone: other profiles may use it.
    pub async fn set_master_password(&self, password: &str) -> Result<(), String> {
        if !self.secret_key_policy_allows_master_password() {
            return Err("This profile's key is configured outside the application".to_string());
        }
        if password.chars().count() < MASTER_PASSWORD_MIN_CHARS {
            return Err(format!("Use at least {MASTER_PASSWORD_MIN_CHARS} characters"));
        }
        let has_no_key_yet = !self.uses_master_password()
            && self.cached_secret_codec().is_none()
            && !self.has_encrypted_secrets().await?;
        // With nothing stored yet, the profile gets a key of its own that never
        // enters the platform's credential store, and the system has nothing to ask.
        let codec = if has_no_key_yet { SecretCodec::generate() } else { self.open_secret_store().await? };
        let (path, password) = (self.master_key_path(), password.to_string());
        blocking(move || {
            let file = MasterKeyFile::seal(&password, &codec)?;
            // Never replace the way in before the new one is known to work.
            if file.open(&password)?.encoded_key() != codec.encoded_key() {
                return Err("SECRET_KEY_MISMATCH".to_string());
            }
            write_master_key_file(&path, &file)
        })
        .await?;
        self.remember_secret_codec(codec);
        Ok(())
    }

    /// Goes back to the platform's credential store.
    pub async fn remove_master_password(&self) -> Result<(), String> {
        if !self.uses_master_password() {
            return Ok(());
        }
        let codec = self.open_secret_store().await?;
        let path = self.master_key_path();
        blocking(move || {
            codec.persist_in_platform_store()?;
            std::fs::remove_file(path).map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())
        })
        .await
    }
}

/// The credential store blocks its thread for as long as a system prompt is open.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn storage(dir: &Path) -> Storage {
        Storage::open_unmigrated(&dir.join("dbx.db")).await.unwrap()
    }

    /// Answers every question with `answers` in order and records what was asked.
    fn answering(storage: &Storage, answers: Vec<Option<&'static str>>) -> Arc<Mutex<Vec<SecretAccessQuestion>>> {
        let (tx, mut rx) = mpsc::channel(4);
        storage.install_secret_access_gateway(tx);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            let mut answers = answers.into_iter();
            while let Some(SecretAccessRequest { question, responder }) = rx.recv().await {
                seen.lock().unwrap().push(question);
                let _ = responder.send(answers.next().flatten().map(str::to_string));
            }
        });
        asked
    }

    #[tokio::test]
    async fn a_master_password_opens_the_same_secrets_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_master_password("correct horse").await.unwrap();
        first.set_secret("c", "token", "saved after").await.unwrap();
        assert!(std::fs::read_to_string(first.master_key_path()).unwrap().contains("sealed_key"));

        let restarted = storage(dir.path()).await;
        assert_eq!(restarted.get_secret("c", "password").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
        assert_eq!(restarted.set_secret("c", "other", "x").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
        assert_eq!(restarted.unlock_with_master_password("wrong").await.unwrap_err(), MASTER_PASSWORD_WRONG);
        let asked = answering(&restarted, vec![Some("wrong"), Some("correct horse")]);
        assert_eq!(restarted.get_secret("c", "password").await.unwrap().as_deref(), Some("saved before"));
        assert_eq!(restarted.get_secret("c", "token").await.unwrap().as_deref(), Some("saved after"));
        assert_eq!(
            *asked.lock().unwrap(),
            [false, true].map(|previous_was_wrong| SecretAccessQuestion::MasterPassword { previous_was_wrong })
        );
    }

    #[tokio::test]
    async fn a_new_profile_with_a_master_password_never_reads_the_platform_store() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_master_password("correct horse").await.unwrap();
        first.set_secret("c", "password", "secret").await.unwrap();
        let own = first.cached_secret_codec().unwrap().encoded_key();
        let platform = SecretCodec::resolve(SecretKeyPolicy::PlatformDefault, dir.path(), false);
        assert!(platform.map_or(true, |platform| platform.codec.encoded_key() != own));
    }

    #[tokio::test]
    async fn one_refusal_answers_everything_that_was_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "secret").await.unwrap();
        first.set_master_password("correct horse").await.unwrap();

        let restarted = storage(dir.path()).await;
        let asked = answering(&restarted, vec![None, Some("correct horse")]);
        // Both reach the question before it is answered, which reading the record first would not ensure.
        let (a, b) = tokio::join!(restarted.unlock_secret_store(), restarted.unlock_secret_store());
        assert_eq!((a.unwrap_err(), b.unwrap_err()), (SECRET_ACCESS_DECLINED.into(), SECRET_ACCESS_DECLINED.into()));
        assert_eq!(asked.lock().unwrap().len(), 1);
        // A later action of the user asks again.
        assert_eq!(restarted.get_secret("c", "password").await.unwrap().as_deref(), Some("secret"));
    }

    #[tokio::test]
    async fn opening_a_profile_and_listing_its_connections_never_needs_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        let config: crate::models::connection::ConnectionConfig = serde_json::from_value(serde_json::json!({
            "id": "c", "name": "Example", "db_type": "postgres", "host": "127.0.0.1", "port": 5432,
            "username": "u", "password": "secret"
        }))
        .unwrap();
        let open =
            crate::models::connection::ConnectionConfig { id: "open".into(), password: "".into(), ..config.clone() };
        first.save_connections(&[config, open.clone()]).await.unwrap();
        first.set_master_password("correct horse").await.unwrap();

        let restarted = storage(dir.path()).await;
        let asked = answering(&restarted, vec![Some("correct horse")]);
        assert!(!restarted.needs_data_migration().await.unwrap());
        let mut listed = restarted.load_connections_without_secrets().await.unwrap();
        listed.sort_by(|a, b| a.0.id.cmp(&b.0.id));
        assert_eq!(
            listed.iter().map(|(c, sealed)| (c.id.as_str(), *sealed)).collect::<Vec<_>>(),
            [("c", true), ("open", false)]
        );
        assert!(listed[0].0.password.is_empty());
        restarted.save_connections(&[open]).await.unwrap();
        assert!(asked.lock().unwrap().is_empty());

        assert_eq!(restarted.load_connection("c").await.unwrap().unwrap().password, "secret");
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert!(restarted.load_connection("absent").await.unwrap().is_none());
    }
}
