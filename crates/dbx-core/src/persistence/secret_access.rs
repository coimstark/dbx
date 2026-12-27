//! The self-contained secret store of a desktop profile, and who may open it.
//!
//! [`SecretKeyPolicy::ProfileStore`] keeps everything that opens a profile's
//! secrets inside the profile. By default the key is a random file that only
//! the user's account may read, so nothing asks and nothing depends on the
//! executable. With a master password the same key exists only sealed, with
//! AES-256-GCM under a key that Argon2id derives from the password.
//!
//! Profiles of earlier versions have their key in the platform's credential
//! store, or sealed while another copy stayed there. The first operation that
//! needs a secret moves such a profile to a key of its own. That is the only
//! time the platform is asked, and an installed gateway explains it first.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use log::warn;
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::persistence::secret_codec::{
    managed_key_path, platform_store_would_prompt, SecretCodec, SecretKeyPolicy, SecretReadError,
};
use crate::persistence::storage::Storage;

/// Says how the profile is protected. Its presence with a version above 1 also
/// keeps earlier versions, which know only version 1, from adding secrets
/// under a key that is not the profile's.
const PROTECTION_FILE: &str = "master-key.json";
const PROTECTION_VERSION: u32 = 2;
/// Sealed keys of this version may also exist in the platform's store.
const LEGACY_PROTECTION_VERSION: u32 = 1;
const MASTER_KEY_NAMESPACE: &str = "master-key";
const MASTER_KEY_FIELD: &str = "data-key";
pub const MASTER_PASSWORD_MIN_CHARS: usize = 8;

/// The user refused, or closed the question.
pub const SECRET_ACCESS_DECLINED: &str = "SECRET_ACCESS_DECLINED";
/// The profile is protected by a master password and nobody could be asked.
pub const MASTER_PASSWORD_REQUIRED: &str = "MASTER_PASSWORD_REQUIRED";
pub const MASTER_PASSWORD_WRONG: &str = "MASTER_PASSWORD_WRONG";
/// There are encrypted secrets, and the key that opens them is not there.
pub const ENCRYPTED_DATA_KEY_MISSING: &str = "ENCRYPTED_DATA_KEY_MISSING";
const OUTSIDE_KEY: &str = "This profile's key is configured outside the application";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAccessQuestion {
    /// The system is about to ask whether this application may read the key of
    /// an earlier version, which happens once.
    MigrateFromPlatformStore,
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

/// Contents of the protection file. None of it is secret by itself.
#[derive(Serialize, Deserialize)]
struct Protection {
    version: u32,
    /// Absent while the key is in the profile's key file.
    #[serde(flatten)]
    sealed: Option<SealedKey>,
}

#[derive(Serialize, Deserialize)]
struct SealedKey {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
    sealed_key: String,
}

impl SealedKey {
    fn seal(password: &str, codec: &SecretCodec) -> Result<Self, String> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut sealed = Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt: base64::engine::general_purpose::STANDARD.encode(salt),
            sealed_key: String::new(),
        };
        sealed.sealed_key =
            sealed.password_codec(password)?.encrypt(MASTER_KEY_NAMESPACE, MASTER_KEY_FIELD, &codec.encoded_key())?;
        // Never replace the way in before the new one is known to work.
        if sealed.open(password)?.encoded_key() != codec.encoded_key() {
            return Err("SECRET_KEY_MISMATCH".to_string());
        }
        Ok(sealed)
    }

    fn open(&self, password: &str) -> Result<SecretCodec, String> {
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

impl Protection {
    fn read(path: &Path) -> Result<Option<Self>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("KEY_FILE_UNAVAILABLE".to_string()),
        };
        let read: Self = serde_json::from_str(&text).map_err(|_| "SECRET_KEY_INVALID".to_string())?;
        let known = match read.version {
            LEGACY_PROTECTION_VERSION => read.sealed.is_some(),
            // A damaged file must not pass for an unprotected profile.
            PROTECTION_VERSION => read.sealed.is_some() || !text.contains("sealed_key"),
            _ => false,
        };
        if known {
            Ok(Some(read))
        } else {
            Err("SECRET_KEY_INVALID".to_string())
        }
    }

    fn write(path: &Path, sealed: Option<SealedKey>) -> Result<(), String> {
        let text =
            serde_json::to_string_pretty(&Self { version: PROTECTION_VERSION, sealed }).map_err(|e| e.to_string())?;
        replace_file(path, text.as_bytes())
    }
}

/// Replaces a file as a whole, so an interruption leaves the old or the new one.
fn replace_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let unavailable = |_| "KEY_FILE_UNAVAILABLE".to_string();
    let dir = path.parent().unwrap_or(Path::new("."));
    // Created for the owner only, which `persist` keeps.
    let mut temporary = tempfile::NamedTempFile::new_in(dir).map_err(unavailable)?;
    temporary.write_all(contents).map_err(unavailable)?;
    temporary.as_file().sync_all().map_err(unavailable)?;
    temporary.persist(path).map_err(|error| unavailable(error.error))?;
    sync_dir(dir);
    Ok(())
}

fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn remove_if_present(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err("KEY_FILE_UNAVAILABLE".to_string()),
        _ => Ok(()),
    }
}

/// Where a new key waits until the secrets are encrypted with it. After an
/// interruption the data itself tells whether that had happened.
fn staged(path: &Path) -> PathBuf {
    path.with_extension("next")
}

fn promote(path: &Path) -> Result<(), String> {
    std::fs::rename(staged(path), path).map_err(|_| "KEY_FILE_UNAVAILABLE".to_string())?;
    sync_dir(path.parent().unwrap_or(Path::new(".")));
    Ok(())
}

impl Storage {
    /// Lets the application explain and ask before the user is needed. Without
    /// a gateway a master password cannot be asked for.
    pub fn install_secret_access_gateway(&self, tx: mpsc::Sender<SecretAccessRequest>) {
        *self.secret_access.gateway.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(tx);
    }

    fn protection_path(&self) -> PathBuf {
        self.data_dir().join(PROTECTION_FILE)
    }

    /// An explicitly configured key takes precedence over the profile's own.
    fn key_is_configured_outside(&self) -> bool {
        self.secret_key_policy() == SecretKeyPolicy::ExternalOnly
            || std::env::var_os("DBX_SECRET_KEY_FILE").is_some()
            || std::env::var_os("DBX_SECRET_KEY").is_some()
    }

    fn has_own_store(&self) -> bool {
        self.secret_key_policy() == SecretKeyPolicy::ProfileStore && !self.key_is_configured_outside()
    }

    /// Whether this profile's key is protected by a master password. A file
    /// that cannot be understood counts as protection, not as its absence.
    pub fn uses_master_password(&self) -> bool {
        !self.key_is_configured_outside()
            && Protection::read(&self.protection_path())
                .map_or(true, |protection| protection.is_some_and(|protection| protection.sealed.is_some()))
    }

    /// Whether a master password has to be entered before a secret can be read.
    pub fn is_secret_store_locked(&self) -> bool {
        self.uses_master_password() && self.cached_secret_codec().is_none()
    }

    /// Refuses a key from another place than the one this profile names.
    pub(super) fn check_key_place(&self) -> Result<(), String> {
        if self.uses_master_password() {
            return Err(MASTER_PASSWORD_REQUIRED.to_string());
        }
        let elsewhere = self.secret_key_policy() == SecretKeyPolicy::PlatformDefault
            && !self.key_is_configured_outside()
            && self.protection_path().exists();
        if elsewhere {
            Err("SECRET_KEY_MISMATCH".to_string())
        } else {
            Ok(())
        }
    }

    /// Records that the key is in the profile. Failing to do so only leaves
    /// earlier versions unaware of it.
    pub(super) fn mark_own_store(&self) {
        let path = self.protection_path();
        if self.has_own_store() && !path.exists() {
            if let Err(error) = Protection::write(&path, None) {
                warn!("the profile's secret store could not be marked: {error}");
            }
        }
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
    /// It stays open until [`Self::lock_secret_store`] or the end of the process.
    pub async fn unlock_secret_store(&self) -> Result<(), String> {
        match self.open_secret_store().await {
            // A profile without a key has no secrets either.
            Err(error) if error == "MISSING_MANAGED_KEY" => Ok(()),
            opened => opened.map(drop),
        }
    }

    /// Forgets the key. With a master password the next secret asks for it.
    pub fn lock_secret_store(&self) {
        self.invalidate_secret_codec();
    }

    pub(super) async fn open_secret_store(&self) -> Result<SecretCodec, String> {
        if let Some(codec) = self.cached_secret_codec() {
            return Ok(codec);
        }
        if !self.has_own_store() {
            let storage = self.clone();
            return blocking(move || storage.secret_codec(false)).await;
        }
        let waiting_since = Instant::now();
        let mut last_refusal = self.secret_access.turn.lock().await;
        if let Some(codec) = self.cached_secret_codec() {
            return Ok(codec);
        }
        if last_refusal.is_some_and(|refused| refused > waiting_since) {
            return Err(SECRET_ACCESS_DECLINED.to_string());
        }
        let opened = if self.uses_master_password() {
            self.ask_master_password().await
        } else {
            self.open_automatically().await
        };
        if opened.as_ref().is_err_and(|e| e == SECRET_ACCESS_DECLINED || e.starts_with("KEYRING_ACCESS_FAILED")) {
            *last_refusal = Some(Instant::now());
        }
        opened
    }

    async fn ask_master_password(&self) -> Result<SecretCodec, String> {
        if !self.can_ask() {
            return Err(MASTER_PASSWORD_REQUIRED.to_string());
        }
        let mut previous_was_wrong = false;
        loop {
            let Some(password) = self.ask(SecretAccessQuestion::MasterPassword { previous_was_wrong }).await else {
                return Err(SECRET_ACCESS_DECLINED.to_string());
            };
            match self.open_with_master_password(password).await {
                Err(error) if error == MASTER_PASSWORD_WRONG => previous_was_wrong = true,
                opened => return opened,
            }
        }
    }

    async fn open_with_master_password(&self, password: String) -> Result<SecretCodec, String> {
        if !self.has_own_store() {
            return Err(OUTSIDE_KEY.to_string());
        }
        let (version, codec) = self.open_sealed_key(password.clone()).await?;
        if version == LEGACY_PROTECTION_VERSION {
            return self.adopt_new_key(codec, Some(password)).await;
        }
        self.check_opens_data(codec).await?;
        // Left by an interruption while the password was set or removed.
        let key_file = managed_key_path(self.data_dir());
        if SecretCodec::resolve(SecretKeyPolicy::ManagedDataDir, self.data_dir(), false)
            .is_ok_and(|left| left.codec.encoded_key() == codec.encoded_key())
        {
            remove_if_present(&key_file)?;
        }
        self.remember_secret_codec(codec);
        Ok(codec)
    }

    async fn open_sealed_key(&self, password: String) -> Result<(u32, SecretCodec), String> {
        let path = self.protection_path();
        blocking(move || {
            let protection = Protection::read(&path)?.ok_or("KEY_FILE_UNAVAILABLE")?;
            Ok((protection.version, protection.sealed.ok_or("SECRET_KEY_INVALID")?.open(&password)?))
        })
        .await
    }

    /// Unlocks a profile for a caller that already has the password.
    pub async fn unlock_with_master_password(&self, password: &str) -> Result<(), String> {
        self.open_with_master_password(password.to_string()).await.map(drop)
    }

    async fn open_automatically(&self) -> Result<SecretCodec, String> {
        let key_file = managed_key_path(self.data_dir());
        if !key_file.exists() && self.has_encrypted_secrets().await? {
            if staged(&key_file).exists() {
                let _lock = self.wait_for_migration_lock().await?;
                if let Some(codec) = self.finish_interrupted_change(&key_file, None).await? {
                    return Ok(codec);
                }
            }
            if self.protection_path().exists() {
                // This profile already had a key of its own. No other one fits.
                return Err(ENCRYPTED_DATA_KEY_MISSING.to_string());
            }
            let legacy = self.read_platform_key().await?;
            return self.adopt_new_key(legacy, None).await;
        }
        let codec = SecretCodec::resolve(SecretKeyPolicy::ManagedDataDir, self.data_dir(), false)?.codec;
        self.check_opens_data(codec).await?;
        self.mark_own_store();
        self.remember_secret_codec(codec);
        Ok(codec)
    }

    /// The key of a profile that was made before profiles had their own.
    async fn read_platform_key(&self) -> Result<SecretCodec, String> {
        let dir = self.data_dir().to_path_buf();
        let asks_first = self.can_ask()
            && blocking({
                let dir = dir.clone();
                move || {
                    let file = SecretKeyPolicy::PlatformDefault.key_files(&dir).iter().any(|path| path.exists());
                    Ok(!file && platform_store_would_prompt())
                }
            })
            .await?;
        if asks_first && self.ask(SecretAccessQuestion::MigrateFromPlatformStore).await.is_none() {
            return Err(SECRET_ACCESS_DECLINED.to_string());
        }
        blocking(move || SecretCodec::resolve(SecretKeyPolicy::PlatformDefault, &dir, false))
            .await
            .map(|resolved| resolved.codec)
            .map_err(|error| match error.as_str() {
                "KEY_PROVIDER_UNAVAILABLE" => ENCRYPTED_DATA_KEY_MISSING.to_string(),
                _ => error,
            })
    }

    /// Gives the profile a key that exists nowhere else, because other profiles
    /// and applications may share the legacy one.
    ///
    /// The new key is on disk before the first secret is encrypted with it, the
    /// secrets change in one transaction, and what opened the old ones stays
    /// until then. After an interruption either the old way in still works or
    /// [`Self::finish_interrupted_change`] finds the new one.
    async fn adopt_new_key(&self, legacy: SecretCodec, password: Option<String>) -> Result<SecretCodec, String> {
        let _lock = self.wait_for_migration_lock().await?;
        let path = match password {
            Some(_) => self.protection_path(),
            None => managed_key_path(self.data_dir()),
        };
        // Another process may have done it while this one waited.
        let done = match &password {
            Some(password) => {
                let (version, codec) = self.open_sealed_key(password.clone()).await?;
                (version != LEGACY_PROTECTION_VERSION).then_some(codec)
            }
            None if path.exists() => {
                Some(SecretCodec::resolve(SecretKeyPolicy::ManagedDataDir, self.data_dir(), false)?.codec)
            }
            None => None,
        };
        if let Some(codec) = done {
            self.check_opens_data(codec).await?;
            self.remember_secret_codec(codec);
            return Ok(codec);
        }
        if let Some(codec) = self.finish_interrupted_change(&path, password.clone()).await? {
            return Ok(codec);
        }
        self.check_opens_data(legacy).await?;
        let codec = SecretCodec::generate();
        let staging = staged(&path);
        blocking(move || match password {
            Some(password) => Protection::write(&staging, Some(SealedKey::seal(&password, &codec)?)),
            None => {
                remove_if_present(&staging)?;
                codec.persist_key_file(&staging)
            }
        })
        .await?;
        self.reencrypt_secrets(legacy, codec).await?;
        promote(&path)?;
        self.mark_own_store();
        self.remember_secret_codec(codec);
        Ok(codec)
    }

    /// If the secrets are already encrypted with the staged key, makes it the
    /// profile's key.
    async fn finish_interrupted_change(
        &self,
        path: &Path,
        password: Option<String>,
    ) -> Result<Option<SecretCodec>, String> {
        let staging = staged(path);
        if !staging.exists() {
            return Ok(None);
        }
        let opened = blocking(move || match password {
            Some(password) => Protection::read(&staging)?
                .and_then(|protection| protection.sealed)
                .ok_or("SECRET_KEY_INVALID")?
                .open(&password),
            None => SecretCodec::read_key_file(&staging, true),
        })
        .await;
        // A half-written key was never used, so the caller starts again.
        let Ok(codec) = opened else { return Ok(None) };
        if !self.has_encrypted_secrets().await? {
            return Ok(None);
        }
        match self.check_opens_data(codec).await {
            Ok(()) => {
                promote(path)?;
                self.mark_own_store();
                self.remember_secret_codec(codec);
                Ok(Some(codec))
            }
            Err(error) if error == "SECRET_KEY_MISMATCH" => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn wait_for_migration_lock(&self) -> Result<std::fs::File, String> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match self.lock_data_migration() {
                Err(error) if error == "MIGRATION_IN_PROGRESS" && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                locked => return locked,
            }
        }
    }

    /// Whether `codec` is this profile's key: it opens at least one secret, or
    /// there is none. One damaged record must not shut out all the others.
    async fn check_opens_data(&self, codec: SecretCodec) -> Result<(), String> {
        self.with_conn(move |conn| {
            let mut error = None;
            for (id, key, envelope) in encrypted_rows(conn)? {
                match codec.decrypt_classified(&id, &key, &envelope) {
                    Ok(_) => return Ok(None),
                    Err(SecretReadError::Authentication) => error = Some("SECRET_KEY_MISMATCH"),
                    Err(SecretReadError::Invalid(_)) => error = error.or(Some("SECRET_RECORD_UNREADABLE")),
                }
            }
            Ok(error)
        })
        .await
        .map_err(|_| "SECRET_STORE_READ_FAILED".to_string())?
        .map_or(Ok(()), |code| Err(code.to_string()))
    }

    /// Encrypts every secret with `new` in one transaction. A record that `old`
    /// does not open was unreadable before and stays as it is.
    async fn reencrypt_secrets(&self, old: SecretCodec, new: SecretCodec) -> Result<(), String> {
        let unreadable = self
            .with_conn(move |conn| {
                // Overwrites the replaced values in the file instead of only unlinking them.
                conn.query_row("PRAGMA secure_delete = ON", [], |_| Ok(())).map_err(|e| e.to_string())?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
                let mut unreadable = 0;
                for (id, key, envelope) in encrypted_rows(&tx)? {
                    let Ok(plaintext) = old.decrypt(&id, &key, &envelope) else {
                        unreadable += 1;
                        continue;
                    };
                    let changed = tx
                        .execute(
                            "UPDATE connection_secrets SET secret_enc = ?3 WHERE connection_id = ?1 AND key = ?2",
                            params![id, key, new.encrypt(&id, &key, &plaintext)?],
                        )
                        .map_err(|e| e.to_string())?;
                    let stored: String = tx
                        .query_row(
                            "SELECT secret_enc FROM connection_secrets WHERE connection_id = ?1 AND key = ?2",
                            params![id, key],
                            |row| row.get(0),
                        )
                        .map_err(|e| e.to_string())?;
                    if changed != 1 || new.decrypt(&id, &key, &stored)? != plaintext {
                        return Err("VERIFICATION_FAILED".to_string());
                    }
                }
                tx.commit().map_err(|e| e.to_string())?;
                // The journal still holds the replaced values until it is emptied.
                let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
                Ok(unreadable)
            })
            .await?;
        if unreadable > 0 {
            warn!("{unreadable} saved secrets could not be read and were left unchanged");
        }
        Ok(())
    }

    /// Protects the key with `password` from now on.
    ///
    /// The key itself does not change, so nothing in the database is rewritten
    /// and an interruption cannot leave data that no key opens.
    pub async fn set_master_password(&self, password: &str) -> Result<(), String> {
        if self.uses_master_password() {
            return Err(MASTER_PASSWORD_REQUIRED.to_string());
        }
        let codec = match self.open_secret_store().await {
            Err(error) if error == "MISSING_MANAGED_KEY" => SecretCodec::generate(),
            opened => opened?,
        };
        self.protect_with(password, codec).await
    }

    pub async fn change_master_password(&self, current: &str, new: &str) -> Result<(), String> {
        let codec = self.open_with_master_password(current.to_string()).await?;
        self.protect_with(new, codec).await
    }

    async fn protect_with(&self, password: &str, codec: SecretCodec) -> Result<(), String> {
        if !self.has_own_store() {
            return Err(OUTSIDE_KEY.to_string());
        }
        if password.chars().count() < MASTER_PASSWORD_MIN_CHARS {
            return Err(format!("Use at least {MASTER_PASSWORD_MIN_CHARS} characters"));
        }
        let (path, key_file, password) =
            (self.protection_path(), managed_key_path(self.data_dir()), password.to_string());
        blocking(move || {
            Protection::write(&path, Some(SealedKey::seal(&password, &codec)?))?;
            remove_if_present(&key_file)
        })
        .await?;
        self.remember_secret_codec(codec);
        Ok(())
    }

    /// Goes back to a key that opens without a question.
    pub async fn remove_master_password(&self, current: &str) -> Result<(), String> {
        if !self.has_own_store() {
            return Err(OUTSIDE_KEY.to_string());
        }
        let codec = self.open_with_master_password(current.to_string()).await?;
        let (path, key_file) = (self.protection_path(), managed_key_path(self.data_dir()));
        blocking(move || {
            codec.persist_key_file(&key_file)?;
            Protection::write(&path, None)
        })
        .await?;
        self.remember_secret_codec(codec);
        Ok(())
    }

    /// Deletes every saved secret and starts an empty store without a master
    /// password, for a user who has forgotten it. The rest of the profile stays.
    pub async fn discard_saved_secrets(&self) -> Result<(), String> {
        if !self.has_own_store() {
            return Err(OUTSIDE_KEY.to_string());
        }
        let _lock = self.wait_for_migration_lock().await?;
        self.with_conn(|conn| {
            conn.query_row("PRAGMA secure_delete = ON", [], |_| Ok(())).map_err(|e| e.to_string())?;
            conn.execute("DELETE FROM connection_secrets", []).map_err(|e| e.to_string())?;
            let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
            Ok(())
        })
        .await?;
        let (path, key_file) = (self.protection_path(), managed_key_path(self.data_dir()));
        blocking(move || {
            for old in [staged(&path), staged(&key_file), key_file] {
                remove_if_present(&old)?;
            }
            Protection::write(&path, None)
        })
        .await?;
        self.invalidate_secret_codec();
        Ok(())
    }
}

fn encrypted_rows(conn: &rusqlite::Connection) -> Result<Vec<(String, String, String)>, String> {
    let mut statement = conn
        .prepare(
            "SELECT connection_id, key, secret_enc FROM connection_secrets
             WHERE secret_enc IS NOT NULL AND secret_enc <> ''",
        )
        .map_err(|e| e.to_string())?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string());
    rows
}

/// The credential store blocks its thread for as long as a system prompt is open.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    async fn with_policy(dir: &Path, policy: SecretKeyPolicy) -> Storage {
        Storage::open_unmigrated(&dir.join("dbx.db")).await.unwrap().with_secret_key_policy(policy)
    }

    /// A process of its own on the same profile.
    async fn storage(dir: &Path) -> Storage {
        with_policy(dir, SecretKeyPolicy::ProfileStore).await
    }

    /// A profile as earlier versions left it. Tests keep the platform's key in a temporary file.
    async fn legacy(dir: &Path) -> SecretCodec {
        let storage = with_policy(dir, SecretKeyPolicy::PlatformDefault).await;
        storage.set_secret("c", "password", "saved before").await.unwrap();
        storage.set_secret("d", "token", "another").await.unwrap();
        storage.cached_secret_codec().unwrap()
    }

    fn protection(dir: &Path) -> Protection {
        Protection::read(&dir.join(PROTECTION_FILE)).unwrap().unwrap()
    }

    fn write_legacy_protection(dir: &Path, password: &str, codec: SecretCodec) {
        let sealed = Some(SealedKey::seal(password, &codec).unwrap());
        let text = serde_json::to_string(&Protection { version: LEGACY_PROTECTION_VERSION, sealed }).unwrap();
        std::fs::write(dir.join(PROTECTION_FILE), text).unwrap();
    }

    async fn rows(storage: &Storage) -> Vec<(String, String, String)> {
        storage.with_conn(|conn| encrypted_rows(conn)).await.unwrap()
    }

    async fn assert_opens(storage: &Storage) {
        assert_eq!(storage.get_secret("c", "password").await.unwrap().as_deref(), Some("saved before"));
        assert_eq!(storage.get_secret("d", "token").await.unwrap().as_deref(), Some("another"));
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
    async fn a_new_profile_keeps_its_own_key_and_never_asks() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        let asked = answering(&first, vec![]);
        first.unlock_secret_store().await.unwrap();
        assert!(!managed_key_path(dir.path()).exists(), "reading must not create a key");
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_secret("d", "token", "another").await.unwrap();
        assert!(protection(dir.path()).sealed.is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(managed_key_path(dir.path())).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let restarted = storage(dir.path()).await;
        answering(&restarted, vec![]);
        assert_opens(&restarted).await;
        assert!(asked.lock().unwrap().is_empty() && !restarted.is_secret_store_locked());

        // Another key source must not add secrets that this profile cannot open.
        let elsewhere = with_policy(dir.path(), SecretKeyPolicy::PlatformDefault).await;
        assert_eq!(elsewhere.set_secret("e", "password", "x").await.unwrap_err(), "SECRET_KEY_MISMATCH");
    }

    #[tokio::test]
    async fn a_profile_can_be_moved_with_its_secrets() {
        let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_secret("d", "token", "another").await.unwrap();
        drop(first);
        let moved = elsewhere.path().join("profile");
        std::fs::rename(dir.path(), &moved).unwrap();
        assert_opens(&storage(&moved).await).await;
    }

    #[tokio::test]
    async fn a_missing_key_is_reported_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        storage(dir.path()).await.set_secret("c", "password", "saved before").await.unwrap();
        let key = std::fs::read(managed_key_path(dir.path())).unwrap();
        std::fs::remove_file(managed_key_path(dir.path())).unwrap();

        let restarted = storage(dir.path()).await;
        let before = rows(&restarted).await;
        assert_eq!(restarted.get_secret("c", "password").await.unwrap_err(), ENCRYPTED_DATA_KEY_MISSING);
        assert_eq!(restarted.set_secret("n", "password", "x").await.unwrap_err(), ENCRYPTED_DATA_KEY_MISSING);
        assert!(!managed_key_path(dir.path()).exists() && rows(&restarted).await == before);

        std::fs::write(managed_key_path(dir.path()), SecretCodec::generate().encoded_key()).unwrap();
        assert_eq!(restarted.set_secret("n", "password", "x").await.unwrap_err(), "SECRET_KEY_MISMATCH");
        std::fs::write(managed_key_path(dir.path()), "").unwrap();
        assert!(restarted.set_secret("n", "password", "x").await.is_err());
        assert_eq!(rows(&restarted).await, before);

        std::fs::write(managed_key_path(dir.path()), key).unwrap();
        assert_eq!(restarted.get_secret("c", "password").await.unwrap().as_deref(), Some("saved before"));
    }

    #[tokio::test]
    async fn secrets_of_an_earlier_version_get_a_key_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let platform = legacy(dir.path()).await;
        let old = rows(&storage(dir.path()).await).await;

        let upgraded = storage(dir.path()).await;
        assert_opens(&upgraded).await;
        assert_ne!(upgraded.cached_secret_codec().unwrap().encoded_key(), platform.encoded_key());
        assert_eq!(upgraded.check_opens_data(platform).await.unwrap_err(), "SECRET_KEY_MISMATCH");
        assert!(!staged(&managed_key_path(dir.path())).exists());
        assert_opens(&storage(dir.path()).await).await;
        // Neither the file nor its journal keeps what the shared key opens.
        for name in ["dbx.db", "dbx.db-wal"] {
            let bytes = std::fs::read(dir.path().join(name)).unwrap_or_default();
            for text in old.iter().map(|(_, _, envelope)| envelope.as_str()).chain(["saved before", "another"]) {
                assert!(!bytes.windows(text.len()).any(|window| window == text.as_bytes()), "{name} keeps {text}");
            }
        }
    }

    #[tokio::test]
    async fn an_interrupted_migration_continues_from_every_step() {
        // The new key was staged, and nothing was encrypted with it.
        let dir = tempfile::tempdir().unwrap();
        legacy(dir.path()).await;
        std::fs::create_dir_all(managed_key_path(dir.path()).parent().unwrap()).unwrap();
        SecretCodec::generate().persist_key_file(&staged(&managed_key_path(dir.path()))).unwrap();
        assert_opens(&storage(dir.path()).await).await;

        // It was written only in part.
        let dir = tempfile::tempdir().unwrap();
        legacy(dir.path()).await;
        std::fs::create_dir_all(managed_key_path(dir.path()).parent().unwrap()).unwrap();
        std::fs::write(staged(&managed_key_path(dir.path())), "").unwrap();
        assert_opens(&storage(dir.path()).await).await;

        // The secrets were encrypted with it, and it was not yet in its place.
        let dir = tempfile::tempdir().unwrap();
        let old = legacy(dir.path()).await;
        std::fs::create_dir_all(managed_key_path(dir.path()).parent().unwrap()).unwrap();
        let new = SecretCodec::generate();
        new.persist_key_file(&staged(&managed_key_path(dir.path()))).unwrap();
        storage(dir.path()).await.reencrypt_secrets(old, new).await.unwrap();
        let continued = storage(dir.path()).await;
        assert_opens(&continued).await;
        assert_eq!(continued.cached_secret_codec().unwrap().encoded_key(), new.encoded_key());
        assert!(protection(dir.path()).sealed.is_none());
    }

    #[tokio::test]
    async fn a_failed_migration_changes_nothing_and_can_be_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let old = legacy(dir.path()).await;
        let upgraded = storage(dir.path()).await;
        let before = rows(&upgraded).await;
        // The key on this computer belongs to other data.
        assert_eq!(
            upgraded.adopt_new_key(SecretCodec::generate(), None).await.map(drop).unwrap_err(),
            "SECRET_KEY_MISMATCH"
        );
        // The database refuses the last of the changes.
        upgraded
            .with_conn(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER refuse BEFORE UPDATE ON connection_secrets WHEN OLD.connection_id = 'd'
                     BEGIN SELECT RAISE(ABORT, 'no'); END",
                )
                .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert!(upgraded.get_secret("c", "password").await.is_err());
        assert_eq!(rows(&upgraded).await, before);
        assert!(!managed_key_path(dir.path()).exists() && !dir.path().join(PROTECTION_FILE).exists());
        upgraded.check_opens_data(old).await.unwrap();

        upgraded.with_conn(|conn| conn.execute_batch("DROP TRIGGER refuse").map_err(|e| e.to_string())).await.unwrap();
        assert_opens(&upgraded).await;
    }

    #[tokio::test]
    async fn the_first_read_after_an_upgrade_can_be_of_any_kind() {
        use crate::models::connection::TransportLayerConfig;
        let dir = tempfile::tempdir().unwrap();
        let proxy: TransportLayerConfig = serde_json::from_value(serde_json::json!({
            "type": "proxy", "id": "p", "name": "Proxy", "enabled": true, "proxy_type": "http",
            "host": "127.0.0.1", "port": 3128, "username": "u", "password": "tunnel secret"
        }))
        .unwrap();
        let old = with_policy(dir.path(), SecretKeyPolicy::PlatformDefault).await;
        old.save_tunnel_profiles(&[proxy]).await.unwrap();

        let profiles = storage(dir.path()).await.load_tunnel_profiles_readonly().await.unwrap();
        assert!(matches!(&profiles[0], TransportLayerConfig::Proxy(proxy) if proxy.password == "tunnel secret"));
    }

    #[tokio::test]
    async fn one_unreadable_secret_does_not_shut_out_the_others() {
        let dir = tempfile::tempdir().unwrap();
        legacy(dir.path()).await;
        let foreign = SecretCodec::generate().encrypt("a", "password", "x").unwrap();
        let kept = foreign.clone();
        let upgraded = storage(dir.path()).await;
        upgraded
            .with_conn(move |conn| {
                conn.execute(
                    "INSERT INTO connection_secrets (connection_id, key, secret, secret_enc) VALUES ('a', 'password', '', ?1)",
                    [foreign],
                )
                .map_err(|e| e.to_string())
            })
            .await
            .unwrap();
        assert_opens(&upgraded).await;
        assert!(upgraded.get_secret("a", "password").await.is_err());
        assert!(rows(&upgraded).await.iter().any(|(_, _, envelope)| *envelope == kept));
        assert_opens(&storage(dir.path()).await).await;
    }

    #[tokio::test]
    async fn processes_that_migrate_together_end_with_one_key() {
        let dir = tempfile::tempdir().unwrap();
        legacy(dir.path()).await;
        let (a, b) = (storage(dir.path()).await, storage(dir.path()).await);
        let (first, second) = tokio::join!(a.open_secret_store(), b.open_secret_store());
        assert_eq!(first.unwrap().encoded_key(), second.unwrap().encoded_key());
        a.set_secret("e", "password", "written by a").await.unwrap();
        assert_eq!(b.get_secret("e", "password").await.unwrap().as_deref(), Some("written by a"));
        assert_opens(&b).await;
    }

    #[tokio::test]
    async fn a_master_password_of_an_earlier_version_keeps_working_with_a_new_key() {
        for interrupted in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let platform = legacy(dir.path()).await;
            write_legacy_protection(dir.path(), "correct horse", platform);
            let new = SecretCodec::generate();
            if interrupted {
                let sealed = SealedKey::seal("correct horse", &new).unwrap();
                Protection::write(&staged(&dir.path().join(PROTECTION_FILE)), Some(sealed)).unwrap();
                storage(dir.path()).await.reencrypt_secrets(platform, new).await.unwrap();
            }

            let upgraded = storage(dir.path()).await;
            assert_eq!(upgraded.get_secret("c", "password").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
            let asked = answering(&upgraded, vec![Some("wrong"), Some("correct horse")]);
            assert_opens(&upgraded).await;
            assert_eq!(asked.lock().unwrap().len(), 2);
            assert_eq!(protection(dir.path()).version, PROTECTION_VERSION);
            assert!(upgraded.uses_master_password() && !managed_key_path(dir.path()).exists());
            assert_eq!(upgraded.check_opens_data(platform).await.unwrap_err(), "SECRET_KEY_MISMATCH");
            let key = upgraded.cached_secret_codec().unwrap().encoded_key();
            assert_eq!(key == new.encoded_key(), interrupted);

            let restarted = storage(dir.path()).await;
            restarted.unlock_with_master_password("correct horse").await.unwrap();
            assert_opens(&restarted).await;
        }
    }

    #[tokio::test]
    async fn a_master_password_can_be_set_changed_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_master_password("correct horse").await.unwrap();
        first.set_secret("d", "token", "another").await.unwrap();
        assert!(!managed_key_path(dir.path()).exists(), "no unprotected copy of the key may remain");
        assert_eq!(first.set_master_password("another one").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);

        assert!(!first.is_secret_store_locked());
        first.lock_secret_store();
        assert!(first.is_secret_store_locked());
        assert_eq!(first.get_secret("c", "password").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
        assert_eq!(first.set_secret("c", "other", "x").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
        assert_eq!(first.unlock_with_master_password("wrong").await.unwrap_err(), MASTER_PASSWORD_WRONG);

        assert_eq!(first.change_master_password("wrong", "battery staple").await.unwrap_err(), MASTER_PASSWORD_WRONG);
        assert!(first.is_secret_store_locked());
        first.change_master_password("correct horse", "battery staple").await.unwrap();
        let restarted = storage(dir.path()).await;
        let asked = answering(&restarted, vec![Some("correct horse"), Some("battery staple")]);
        assert_opens(&restarted).await;
        assert_eq!(
            *asked.lock().unwrap(),
            [false, true].map(|previous_was_wrong| SecretAccessQuestion::MasterPassword { previous_was_wrong })
        );

        assert_eq!(restarted.remove_master_password("wrong").await.unwrap_err(), MASTER_PASSWORD_WRONG);
        assert!(!managed_key_path(dir.path()).exists());
        restarted.remove_master_password("battery staple").await.unwrap();
        assert_opens(&storage(dir.path()).await).await;
        // The process that had set it notices.
        assert!(!first.uses_master_password());
        assert_opens(&first).await;
    }

    #[tokio::test]
    async fn an_interrupted_change_of_protection_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_secret("d", "token", "another").await.unwrap();
        let key = std::fs::read(managed_key_path(dir.path())).unwrap();
        first.set_master_password("correct horse").await.unwrap();
        // Stopped before the open copy of the key was deleted.
        std::fs::write(managed_key_path(dir.path()), key).unwrap();

        let restarted = storage(dir.path()).await;
        assert_eq!(restarted.get_secret("c", "password").await.unwrap_err(), MASTER_PASSWORD_REQUIRED);
        restarted.unlock_with_master_password("correct horse").await.unwrap();
        assert!(!managed_key_path(dir.path()).exists());
        assert_opens(&restarted).await;
    }

    #[tokio::test]
    async fn a_damaged_protection_file_does_not_open_or_reset_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_master_password("correct horse").await.unwrap();
        let path = dir.path().join(PROTECTION_FILE);
        let good = std::fs::read_to_string(&path).unwrap();
        for bad in ["", "{", r#"{"version":3}"#, r#"{"version":2,"sealed_key":"x"}"#, r#"{"version":1}"#] {
            std::fs::write(&path, bad).unwrap();
            let restarted = storage(dir.path()).await;
            assert!(restarted.uses_master_password(), "{bad}");
            assert_eq!(
                restarted.unlock_with_master_password("correct horse").await.unwrap_err(),
                "SECRET_KEY_INVALID",
                "{bad}"
            );
            assert!(restarted.set_secret("n", "password", "x").await.is_err());
            assert_eq!(rows(&restarted).await.len(), 1);
        }
        std::fs::write(&path, good).unwrap();
        let restarted = storage(dir.path()).await;
        restarted.unlock_with_master_password("correct horse").await.unwrap();
        assert_eq!(restarted.get_secret("c", "password").await.unwrap().as_deref(), Some("saved before"));
    }

    #[tokio::test]
    async fn a_forgotten_master_password_can_be_given_up_together_with_the_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let first = storage(dir.path()).await;
        first.set_secret("c", "password", "saved before").await.unwrap();
        first.set_master_password("correct horse").await.unwrap();

        let restarted = storage(dir.path()).await;
        restarted.discard_saved_secrets().await.unwrap();
        assert!(!restarted.uses_master_password());
        assert_eq!(restarted.get_secret("c", "password").await.unwrap(), None);
        restarted.set_secret("c", "password", "typed again").await.unwrap();
        let again = storage(dir.path()).await;
        assert_eq!(again.get_secret("c", "password").await.unwrap().as_deref(), Some("typed again"));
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
