use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, RwLock},
    time::{Duration, Instant},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as PathParam, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use getrandom::fill as random_fill;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_USERNAME_BYTES: usize = 64;
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const SESSION_LIMIT: usize = 1024;
const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_LIMIT: u8 = 10;
const LOGIN_BUCKET_LIMIT: usize = 256;
const PASSWORD_CHANGE_SLOTS: usize = 4;

#[cfg(target_os = "macos")]
fn process_lock_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Darwin's flock can conflict with SQLite's own locks on the database.
    // Only allow a single-linked database so aliases cannot choose a second lock.
    let database = fs::symlink_metadata(path)?;
    if !database.is_file() || database.nlink() != 1 {
        return Err(std::io::Error::other(
            "operator database must be a regular file without aliases",
        ));
    }
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other(
            "operator lock must be an owner-private regular file",
        ));
    }
    Ok(lock)
}

#[cfg(not(target_os = "macos"))]
fn process_lock_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    Viewer,
    Operator,
    Owner,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Owner => "owner",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }
    fn permits(self, minimum: Self) -> bool {
        matches!(
            (self, minimum),
            (Self::Owner, _)
                | (Self::Operator, Self::Operator | Self::Viewer)
                | (Self::Viewer, Self::Viewer)
        )
    }
}

#[derive(Clone)]
pub(crate) struct Store {
    inner: Arc<Inner>,
}
struct Inner {
    _process_lock: File,
    db: Mutex<Connection>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    login_attempts: Mutex<HashMap<String, (Instant, u8)>>,
    password_change_attempts: Mutex<HashMap<String, PasswordChangeBucket>>,
    password_change_slots: Arc<Semaphore>,
    sso: RwLock<Option<Sso>>,
    suspended: RwLock<HashSet<String>>,
}
#[derive(Clone, PartialEq, Eq)]
struct Session {
    username: String,
    role: Role,
    expires: Instant,
    sso_revision: Option<[u8; 32]>,
}

struct PasswordChangeBucket {
    start: Instant,
    attempts: u8,
    slot: Arc<Semaphore>,
}

struct Sso {
    key_hash: [u8; 32],
    source_hash: [u8; 32],
    revision: [u8; 32],
    config: SsoConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SsoConfig {
    issuer: String,
    subjects: HashMap<String, Role>,
}

impl Sso {
    fn validate(config: SsoConfig, key: &str, source: &[u8]) -> Result<Self, &'static str> {
        let issuer = url::Url::parse(&config.issuer).map_err(|_| "invalid operator SSO issuer")?;
        if issuer.scheme() != "https"
            || issuer.host().is_none()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || !config.issuer.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err("operator SSO requires an HTTPS issuer");
        }
        if config.subjects.is_empty()
            || config.subjects.len() > 1024
            || config.subjects.keys().any(|subject| {
                subject.is_empty()
                    || subject.len() > 255
                    || !subject.bytes().all(|b| b.is_ascii_graphic())
            })
        {
            return Err("operator SSO requires valid explicitly mapped subjects");
        }
        if key.len() < 32 || key.len() > 512 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("operator SSO proxy key must contain 32–512 non-space ASCII characters");
        }
        let mut revision = Sha256::new();
        revision.update(Sha256::digest(source));
        revision.update(Sha256::digest(key.as_bytes()));
        Ok(Self {
            source_hash: revision.finalize().into(),
            revision: [0; 32],
            key_hash: Sha256::digest(key.as_bytes()).into(),
            config,
        })
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<(String, Role), StatusCode> {
        fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
            let all = headers.get_all(name);
            let mut values = all.iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        }
        if single(headers, "x-soulsteads-sso-request") != Some("1")
            || headers
                .get("sec-fetch-site")
                .is_some_and(|value| value != "same-origin")
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let key = single(headers, "x-soulsteads-sso-key").ok_or(StatusCode::UNAUTHORIZED)?;
        if !bool::from(
            self.key_hash
                .ct_eq(&<[u8; 32]>::from(Sha256::digest(key.as_bytes()))),
        ) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let issuer = single(headers, "x-soulsteads-sso-issuer").ok_or(StatusCode::UNAUTHORIZED)?;
        if issuer != self.config.issuer {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let subject =
            single(headers, "x-soulsteads-sso-subject").ok_or(StatusCode::UNAUTHORIZED)?;
        let role = self
            .config
            .subjects
            .get(subject)
            .copied()
            .ok_or(StatusCode::FORBIDDEN)?;
        Ok((format!("sso:{subject}"), role))
    }
}

impl Store {
    pub(crate) fn configure_sso_from_env(&self) -> Result<(), &'static str> {
        let path = std::env::var_os("GATEWAY_OPERATOR_SSO_CONFIG");
        let key = std::env::var_os("GATEWAY_OPERATOR_SSO_KEY");
        let key_file = std::env::var_os("GATEWAY_OPERATOR_SSO_KEY_FILE");
        let read = |path: PathBuf, max: usize| -> Result<Vec<u8>, &'static str> {
            use std::io::Read;
            if !fs::metadata(&path)
                .map_err(|_| "cannot access SSO file")?
                .is_file()
            {
                return Err("SSO files must be regular files");
            }
            let mut bytes = Vec::new();
            File::open(path)
                .map_err(|_| "cannot open SSO file")?
                .take(max as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read SSO file")?;
            if bytes.len() > max {
                return Err("SSO file exceeds size limit");
            }
            Ok(bytes)
        };
        let (path, key) = match (path, key, key_file) {
            (None, None, None) => return Ok(()),
            (Some(path), Some(key), None) => (
                path,
                key.into_string()
                    .map_err(|_| "invalid operator SSO proxy key")?,
            ),
            (Some(path), None, Some(file)) => {
                let bytes = read(file.into(), 514)?;
                let key = String::from_utf8(bytes).map_err(|_| "invalid operator SSO proxy key")?;
                (path, key.trim_end_matches(['\r', '\n']).to_owned())
            }
            _ => {
                return Err("operator SSO requires configuration and exactly one proxy key source");
            }
        };
        let bytes = read(path.into(), 300_000)?;
        let config =
            serde_json::from_slice(&bytes).map_err(|_| "invalid operator SSO configuration")?;
        let candidate = Sso::validate(config, &key, &bytes)?;
        self.install_sso(candidate)
    }

    fn install_sso(&self, mut candidate: Sso) -> Result<(), &'static str> {
        let _db = self
            .connection()
            .map_err(|_| "cannot lock operator SSO state")?;
        let mut current = self
            .inner
            .sso
            .write()
            .map_err(|_| "cannot update operator SSO configuration")?;
        if current
            .as_ref()
            .is_some_and(|sso| sso.config.issuer != candidate.config.issuer)
        {
            return Err("live SSO reload requires the same issuer");
        }
        if current
            .as_ref()
            .is_some_and(|sso| sso.source_hash == candidate.source_hash)
        {
            return Ok(());
        }
        random_fill(&mut candidate.revision).map_err(|_| "cannot create SSO revision")?;
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .map_err(|_| "cannot reset operator SSO sessions")?;
        sessions.retain(|_, session| session.sso_revision.is_none());
        *current = Some(candidate);
        Ok(())
    }

    pub(crate) fn open(path: &Path) -> Result<Self, &'static str> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            return Err("operator database parent directory must exist");
        }
        if path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let metadata = if cfg!(target_os = "macos") {
                    fs::symlink_metadata(path)
                } else {
                    fs::metadata(path)
                }
                .map_err(|_| "cannot inspect operator database")?;
                #[cfg(target_os = "macos")]
                {
                    use std::os::unix::fs::MetadataExt;
                    if !metadata.is_file() || metadata.nlink() != 1 {
                        return Err("operator database must be a regular file without aliases");
                    }
                }
                let mode = metadata.permissions().mode();
                if mode & 0o077 != 0 {
                    return Err("operator database must be private (mode 0600)");
                }
            }
        } else {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(path)
                .map_err(|_| "cannot create operator database")?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|_| "cannot secure operator database")?;
        }
        // Do not rely on SQLite's advisory transaction locks for process ownership:
        // the gateway owns its in-memory sessions and compiled rule cache exclusively.
        let process_lock = process_lock_file(path).map_err(|_| "cannot lock operator database")?;
        process_lock
            .try_lock()
            .map_err(|_| "operator database is already in use")?;
        let conn = Connection::open(path).map_err(|_| "cannot open operator database")?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|_| "cannot configure operator database")?;
        // DELETE journaling avoids persistent WAL/SHM sidecars; keep this file in
        // a dedicated operator-controlled directory for transient rollback journals.
        conn.pragma_update(None, "journal_mode", "DELETE")
            .map_err(|_| "cannot configure operator database")?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|_| "cannot configure operator database")?;
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS operators (
                username TEXT PRIMARY KEY NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('viewer','operator','owner')),
                enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
            );
            CREATE TABLE IF NOT EXISTS rules_state (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                revision INTEGER NOT NULL CHECK(revision>=1),
                payload BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rules_history (
                revision INTEGER PRIMARY KEY CHECK(revision>=1),
                payload BLOB NOT NULL
            );
            INSERT OR IGNORE INTO rules_history(revision,payload)
                SELECT revision,payload FROM rules_state;",
        )
        .map_err(|_| "cannot initialize operator database")?;
        crate::governance::initialize(&conn)?;
        let suspended = {
            let mut statement = conn
                .prepare("SELECT identity FROM suspended_identities WHERE kind='operator'")
                .map_err(|_| "cannot read suspended operators")?;
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .and_then(Iterator::collect)
                .map_err(|_| "cannot read suspended operators")?
        };
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM operators", [], |r| r.get(0))
            .map_err(|_| "invalid operator database")?;
        let owners: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM operators AS o WHERE role='owner' AND enabled=1
                 AND NOT EXISTS (SELECT 1 FROM suspended_identities WHERE kind='operator' AND identity=o.username)",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "invalid operator database")?;
        let invalid: i64 = conn.query_row("SELECT COUNT(*) FROM operators WHERE length(username)<1 OR length(username)>64 OR role NOT IN ('viewer','operator','owner') OR enabled NOT IN (0,1)", [], |r| r.get(0)).map_err(|_| "invalid operator database")?;
        if invalid != 0 || (count > 0 && owners == 0) {
            return Err("operator database violates account invariants");
        }
        Ok(Self {
            inner: Arc::new(Inner {
                _process_lock: process_lock,
                db: Mutex::new(conn),
                sessions: Mutex::new(HashMap::new()),
                login_attempts: Mutex::new(HashMap::new()),
                password_change_attempts: Mutex::new(HashMap::new()),
                password_change_slots: Arc::new(Semaphore::new(PASSWORD_CHANGE_SLOTS)),
                sso: RwLock::new(None),
                suspended: RwLock::new(suspended),
            }),
        })
    }

    fn authenticated(&self, headers: &HeaderMap) -> Result<Session, StatusCode> {
        self.authenticated_session(&session_key(headers)?)
    }

    fn authenticated_session(&self, key: &[u8; 32]) -> Result<Session, StatusCode> {
        let mut sessions = self
            .inner
            .sessions
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = Instant::now();
        sessions.retain(|_, s| s.expires > now);
        let session = sessions.get(key).cloned().ok_or(StatusCode::UNAUTHORIZED)?;
        drop(sessions);
        if self.is_suspended(&session.username)? {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(revision) = session.sso_revision
            && !self
                .inner
                .sso
                .read()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .as_ref()
                .is_some_and(|sso| sso.revision == revision)
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(session)
    }

    pub(crate) fn require(&self, headers: &HeaderMap, minimum: Role) -> Result<(), StatusCode> {
        if self.authenticated(headers)?.role.permits(minimum) {
            Ok(())
        } else {
            Err(StatusCode::FORBIDDEN)
        }
    }

    pub(crate) fn actor(&self, headers: &HeaderMap) -> Option<String> {
        self.authenticated(headers)
            .ok()
            .map(|session| session.username)
    }

    fn is_suspended(&self, username: &str) -> Result<bool, StatusCode> {
        Ok(self
            .inner
            .suspended
            .read()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .contains(username))
    }

    pub(crate) fn identity_names(&self, db: &Connection) -> Result<Vec<String>, StatusCode> {
        let internal = |_| StatusCode::INTERNAL_SERVER_ERROR;
        let mut stmt = db.prepare(
            "SELECT username FROM operators UNION SELECT identity FROM suspended_identities WHERE kind='operator'",
        ).map_err(internal)?;
        let mut names: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .and_then(Iterator::collect)
            .map_err(internal)?;
        let sso = self
            .inner
            .sso
            .read()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if let Some(sso) = sso.as_ref() {
            names.extend(
                sso.config
                    .subjects
                    .keys()
                    .map(|subject| format!("sso:{subject}")),
            );
        }
        Ok(names)
    }

    pub(crate) fn known_identity(
        &self,
        db: &Connection,
        identity: &str,
    ) -> Result<bool, StatusCode> {
        if let Some(subject) = identity.strip_prefix("sso:") {
            return Ok(self
                .inner
                .sso
                .read()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .as_ref()
                .is_some_and(|sso| sso.config.subjects.contains_key(subject)));
        }
        Ok(account_snapshot(db, identity)?.is_some())
    }

    pub(crate) fn active_operator(
        &self,
        db: &Connection,
        identity: &str,
        revision: Option<[u8; 32]>,
    ) -> Result<bool, StatusCode> {
        if self.is_suspended(identity)? {
            return Ok(false);
        }
        if let Some(subject) = identity.strip_prefix("sso:") {
            return Ok(self
                .inner
                .sso
                .read()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .as_ref()
                .is_some_and(|sso| {
                    Some(sso.revision) == revision
                        && sso
                            .config
                            .subjects
                            .get(subject)
                            .is_some_and(|role| role.permits(Role::Operator))
                }));
        }
        Ok(
            account_snapshot(db, identity)?.is_some_and(|(_, role, enabled)| {
                enabled == 1 && Role::parse(&role).is_some_and(|role| role.permits(Role::Operator))
            }),
        )
    }

    pub(crate) fn operator_identity(
        &self,
        headers: &HeaderMap,
    ) -> Result<(String, Option<[u8; 32]>), StatusCode> {
        let session = self.authenticated(headers)?;
        if !session.role.permits(Role::Operator) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((session.username, session.sso_revision))
    }

    pub(crate) fn last_local_owner(
        &self,
        db: &Connection,
        identity: &str,
    ) -> Result<bool, StatusCode> {
        let others: u64 = db.query_row(
            "SELECT COUNT(*) FROM operators AS o
             WHERE role='owner' AND enabled=1 AND username<>?1
             AND NOT EXISTS (SELECT 1 FROM suspended_identities WHERE kind='operator' AND identity=o.username)",
            [identity], |row| row.get(0),
        ).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(others == 0
            && account_snapshot(db, identity)?
                .is_some_and(|(_, role, enabled)| enabled == 1 && role == "owner"))
    }

    pub(crate) fn change_suspension(
        &self,
        db: &mut Connection,
        kind: &str,
        identity: &str,
        suspended: bool,
    ) -> Result<(), StatusCode> {
        // Keep in-memory operator authentication and the durable state synchronized.
        let mut operators = self
            .inner
            .suspended
            .write()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if suspended {
            db.execute(
                "INSERT OR IGNORE INTO suspended_identities(kind,identity) VALUES(?1,?2)",
                params![kind, identity],
            )
        } else {
            db.execute(
                "DELETE FROM suspended_identities WHERE kind=?1 AND identity=?2",
                params![kind, identity],
            )
        }
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if kind == "operator" {
            if suspended {
                operators.insert(identity.to_owned());
                self.inner
                    .sessions
                    .lock()
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                    .retain(|_, session| session.username != identity);
            } else {
                operators.remove(identity);
            }
        }
        Ok(())
    }

    pub(crate) fn connection(&self) -> Result<MutexGuard<'_, Connection>, StatusCode> {
        self.inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    pub(crate) fn rule_revisions(&self, before: Option<u64>) -> Result<Vec<u64>, StatusCode> {
        let db = self.connection()?;
        let mut statement = db.prepare(
            "SELECT revision FROM rules_history WHERE (?1 IS NULL OR revision < ?1) ORDER BY revision DESC LIMIT 50"
        ).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        statement
            .query_map([before.and_then(|v| i64::try_from(v).ok())], |row| {
                row.get(0)
            })
            .and_then(Iterator::collect)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    pub(crate) fn historical_rules(&self, revision: u64) -> Result<Vec<u8>, StatusCode> {
        self.connection()?
            .query_row(
                "SELECT payload FROM rules_history WHERE revision=?1",
                [i64::try_from(revision).map_err(|_| StatusCode::NOT_FOUND)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .ok_or(StatusCode::NOT_FOUND)
    }

    pub(crate) fn load_rules(&self) -> Result<Option<(u64, Vec<u8>)>, StatusCode> {
        let db = self
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        db.query_row(
            "SELECT revision,payload FROM rules_state WHERE singleton=1",
            [],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    pub(crate) fn save_rules(&self, expected: u64, payload: &[u8]) -> Result<u64, StatusCode> {
        let mut db = self
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT revision FROM rules_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if current.unwrap_or(0) as u64 != expected {
            return Err(StatusCode::CONFLICT);
        }
        let next = expected
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or(StatusCode::CONFLICT)?;
        tx.execute("INSERT INTO rules_state(singleton,revision,payload) VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,payload=excluded.payload", params![next as i64, payload]).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tx.execute(
            "INSERT INTO rules_history(revision,payload) VALUES(?1,?2)",
            params![next, payload],
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tx.commit().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(next)
    }

    fn consume_login_attempt(&self) -> bool {
        let Ok(mut attempts) = self.inner.login_attempts.lock() else {
            return false;
        };
        let now = Instant::now();
        attempts.retain(|_, (start, _)| now.duration_since(*start) < LOGIN_WINDOW);
        let entry = attempts.entry("global".to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= LOGIN_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= LOGIN_LIMIT {
            return false;
        }
        entry.1 += 1;
        if attempts.len() > LOGIN_BUCKET_LIMIT {
            attempts.clear();
            attempts.insert("global".to_owned(), (now, LOGIN_LIMIT));
            return false;
        }
        true
    }

    fn admit_password_change(
        &self,
        username: &str,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), StatusCode> {
        // A local account cannot spend another account's budget or sign-in attempts.
        let mut attempts = self
            .inner
            .password_change_attempts
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = Instant::now();
        attempts.retain(|_, bucket| {
            now.duration_since(bucket.start) < LOGIN_WINDOW || bucket.slot.available_permits() == 0
        });
        if attempts.len() >= SESSION_LIMIT && !attempts.contains_key(username) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let bucket = attempts
            .entry(username.to_owned())
            .or_insert_with(|| PasswordChangeBucket {
                start: now,
                attempts: 0,
                slot: Arc::new(Semaphore::new(1)),
            });
        if now.duration_since(bucket.start) >= LOGIN_WINDOW {
            bucket.start = now;
            bucket.attempts = 0;
        }
        if bucket.attempts >= LOGIN_LIMIT {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let account = bucket
            .slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let global = self
            .inner
            .password_change_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        bucket.attempts += 1;
        Ok((account, global))
    }
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}
#[derive(Serialize)]
struct LoginReply {
    token: String,
    username: String,
    role: Role,
}
#[derive(Serialize)]
struct Account {
    username: String,
    role: Role,
    enabled: bool,
}
#[derive(Deserialize)]
struct NewAccount {
    username: String,
    password: String,
    role: Role,
}
#[derive(Deserialize)]
struct AccountPatch {
    role: Option<Role>,
    enabled: Option<bool>,
    password: Option<String>,
}
#[derive(Serialize)]
struct AuthStatus {
    mode: &'static str,
    sso: bool,
}

pub(crate) fn routes() -> Router<crate::App> {
    Router::new()
        .route("/v1/auth/status", get(auth_status))
        .route("/v1/auth/setup", post(setup))
        .route("/v1/auth/sso", post(sso_login))
        .route("/v1/auth/session", delete(logout))
        .route("/v1/users", get(list_users).post(create_user))
        .route("/v1/users/{username}", patch(update_user))
        .layer(DefaultBodyLimit::max(4096))
        .merge(
            Router::new()
                // A password byte may take six bytes on the wire (\uXXXX).
                .route(
                    "/v1/auth/login",
                    post(login).layer(DefaultBodyLimit::max(
                        6 * (MAX_PASSWORD_BYTES + MAX_USERNAME_BYTES) + 128,
                    )),
                )
                .route(
                    "/v1/auth/password",
                    post(change_password)
                        .layer(DefaultBodyLimit::max(2 * MAX_PASSWORD_BYTES * 6 + 128)),
                ),
        )
}

fn db(state: &crate::App) -> Result<Arc<Store>, StatusCode> {
    state.accounts.clone().ok_or(StatusCode::NOT_FOUND)
}
fn reply(status: StatusCode, body: impl IntoResponse) -> Response {
    crate::no_store((status, body).into_response())
}
fn login_response(status: StatusCode, session: LoginReply) -> Response {
    let actor = crate::audit::Actor(format!("operator/{}", session.username));
    let mut response = reply(status, Json(session));
    response.extensions_mut().insert(actor);
    response
}

fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_USERNAME_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}
fn valid_password(s: &str) -> bool {
    s.len() >= 12 && s.len() <= MAX_PASSWORD_BYTES
}
fn encode_token(raw: &[u8; 32]) -> String {
    const H: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in raw {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}
fn decode_token(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (s.as_bytes()[2 * i] as char).to_digit(16)? as u8 * 16
            + (s.as_bytes()[2 * i + 1] as char).to_digit(16)? as u8;
    }
    Some(out)
}
fn session_key(headers: &HeaderMap) -> Result<[u8; 32], StatusCode> {
    let raw = crate::bearer(headers)
        .and_then(decode_token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(Sha256::digest(raw).into())
}
fn hash_password(password: String) -> Result<String, StatusCode> {
    let mut salt_bytes = [0u8; 16];
    random_fill(&mut salt_bytes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
fn verify_password(password: String, encoded: String) -> bool {
    let Ok(hash) = PasswordHash::new(&encoded) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &hash)
        .is_ok()
}
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, StatusCode> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
fn session(store: &Store, username: String, role: Role) -> Result<LoginReply, StatusCode> {
    session_with_ttl(store, username, role, SESSION_TTL, None)
}

fn session_with_ttl(
    store: &Store,
    username: String,
    role: Role,
    ttl: Duration,
    sso_revision: Option<[u8; 32]>,
) -> Result<LoginReply, StatusCode> {
    if store.is_suspended(&username)? {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut raw = [0u8; 32];
    random_fill(&mut raw).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let key: [u8; 32] = Sha256::digest(raw).into();
    let mut sessions = store
        .inner
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    sessions.retain(|_, s| s.expires > Instant::now());
    if sessions.len() >= SESSION_LIMIT {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    sessions.insert(
        key,
        Session {
            username: username.clone(),
            role,
            expires: Instant::now() + ttl,
            sso_revision,
        },
    );
    Ok(LoginReply {
        token: encode_token(&raw),
        username,
        role,
    })
}

async fn auth_status(State(app): State<crate::App>) -> Response {
    let Some(store) = app.accounts.clone() else {
        return reply(
            StatusCode::OK,
            Json(AuthStatus {
                mode: "legacy",
                sso: false,
            }),
        );
    };
    let sso = store.inner.sso.read().is_ok_and(|sso| sso.is_some());
    let exists = match blocking(move || {
        let db = store
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let n: i64 = db
            .query_row("SELECT COUNT(*) FROM operators", [], |r| r.get(0))
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok::<_, StatusCode>(n > 0)
    })
    .await
    {
        Ok(Ok(v)) => v,
        _ => return reply(StatusCode::INTERNAL_SERVER_ERROR, ()),
    };
    reply(
        StatusCode::OK,
        Json(AuthStatus {
            mode: if exists { "login" } else { "setup" },
            sso: exists && sso,
        }),
    )
}

async fn sso_login(State(app): State<crate::App>, headers: HeaderMap) -> Response {
    let result = async {
        let store = db(&app)?;
        blocking(move || {
            let db = store.connection()?;
            let initialized: bool = db
                .query_row("SELECT EXISTS(SELECT 1 FROM operators)", [], |row| {
                    row.get(0)
                })
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if !initialized {
                return Err(StatusCode::CONFLICT);
            }
            let current = store
                .inner
                .sso
                .read()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let sso = current.as_ref().ok_or(StatusCode::NOT_FOUND)?;
            let (username, role) = sso.authenticate(&headers)?;
            session_with_ttl(
                &store,
                username,
                role,
                Duration::from_secs(3600),
                Some(sso.revision),
            )
        })
        .await?
    }
    .await;
    match result {
        Ok(session) => login_response(StatusCode::OK, session),
        Err(status) => reply(status, ()),
    }
}

async fn setup(
    State(app): State<crate::App>,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Response {
    let Some(store) = app.accounts.clone() else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    let supplied = crate::bearer(&headers).unwrap_or("");
    let supplied_fingerprint = crate::fingerprint(supplied.as_bytes());
    if !bool::from(supplied_fingerprint.ct_eq(&app.admin)) {
        return reply(StatusCode::UNAUTHORIZED, ());
    }
    if !valid_username(&input.username) || !valid_password(&input.password) {
        return reply(StatusCode::BAD_REQUEST, ());
    }
    let username = input.username;
    let Ok(hash) = blocking(move || hash_password(input.password)).await else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, ());
    };
    let Ok(hash) = hash else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, ());
    };
    let inserted = blocking(move || {
        let mut db = store.connection()?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM operators", [], |r| r.get(0))
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if count != 0 {
            return Err(StatusCode::CONFLICT);
        }
        tx.execute(
            "INSERT INTO operators(username,password_hash,role,enabled) VALUES(?1,?2,'owner',1)",
            params![username, hash],
        )
        .map_err(|_| StatusCode::CONFLICT)?;
        tx.commit().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        // Publish the setup session under the same lock as login and rotation.
        session(&store, username, Role::Owner)
    })
    .await;
    match inserted {
        Ok(Ok(s)) => login_response(StatusCode::CREATED, s),
        Ok(Err(e)) | Err(e) => reply(e, ()),
    }
}

async fn login(
    State(app): State<crate::App>,
    input: Result<Json<Credentials>, JsonRejection>,
) -> Response {
    let Json(input) = match input {
        Ok(input) => input,
        Err(error) => return reply(error.status(), ()),
    };
    let Ok(store) = db(&app) else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    if !store.consume_login_attempt() {
        return reply(StatusCode::TOO_MANY_REQUESTS, ());
    }
    if input.password.len() > MAX_PASSWORD_BYTES || !valid_username(&input.username) {
        return reply(StatusCode::UNAUTHORIZED, ());
    }
    let username = input.username;
    let lookup_name = username.clone();
    let store2 = store.clone();
    let user = blocking(move || {
        let db = store2
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        account_snapshot(&db, &lookup_name)
    })
    .await;
    let snapshot = match user {
        Ok(Ok(Some(v))) => v,
        Ok(Ok(None)) => return reply(StatusCode::UNAUTHORIZED, ()),
        Ok(Err(e)) => return reply(e, ()),
        Err(_) => return reply(StatusCode::INTERNAL_SERVER_ERROR, ()),
    };
    match blocking(move || {
        if !verify_password(input.password, snapshot.0.clone()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        session_for_snapshot(&store, username, &snapshot)
    })
    .await
    {
        Ok(Ok(s)) => login_response(StatusCode::OK, s),
        Ok(Err(e)) | Err(e) => reply(e, ()),
    }
}

type AccountSnapshot = (String, String, i64);

fn account_snapshot(db: &Connection, name: &str) -> Result<Option<AccountSnapshot>, StatusCode> {
    db.query_row(
        "SELECT password_hash,role,enabled FROM operators WHERE username=?1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn session_for_snapshot(
    store: &Store,
    username: String,
    verified: &AccountSnapshot,
) -> Result<LoginReply, StatusCode> {
    let db = store
        .inner
        .db
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    // Hashing runs without a database lock. Revalidate under the same lock used
    // by account updates, and publish the session before releasing it.
    if verified.2 != 1 || account_snapshot(&db, &username)?.as_ref() != Some(verified) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let role = Role::parse(&verified.1).ok_or(StatusCode::UNAUTHORIZED)?;
    session(store, username, role)
}

async fn change_password(
    State(app): State<crate::App>,
    headers: HeaderMap,
    input: Result<Json<PasswordChange>, JsonRejection>,
) -> Response {
    let result = async {
        let store = db(&app)?;
        let key = session_key(&headers)?;
        let caller = store.authenticated_session(&key)?;
        if caller.sso_revision.is_some() || !valid_username(&caller.username) {
            return Err(StatusCode::FORBIDDEN);
        }
        // JSON rejection details can include input. Only return the status.
        let Json(input) = input.map_err(|error| error.status())?;
        if input.current_password.len() > MAX_PASSWORD_BYTES
            || !valid_password(&input.new_password)
            || input.new_password.contains(['\r', '\n'])
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let permits = store.admit_password_change(&caller.username)?;
        blocking(move || {
            // Keep both slots until the job finishes, even if HTTP is canceled.
            let _permits = permits;
            let snapshot = {
                let db = store.connection()?;
                account_snapshot(&db, &caller.username)?
                    .filter(|(_, role, enabled)| *enabled == 1 && role == caller.role.as_str())
                    .ok_or(StatusCode::UNAUTHORIZED)?
            };
            if !verify_password(input.current_password, snapshot.0.clone()) {
                return Err(StatusCode::FORBIDDEN);
            }
            let hash = hash_password(input.new_password)?;
            commit_password_change(&store, &key, &caller, &snapshot, &hash)
        })
        .await?
    }
    .await;
    reply(result.err().unwrap_or(StatusCode::NO_CONTENT), ())
}

fn commit_password_change(
    store: &Store,
    key: &[u8; 32],
    caller: &Session,
    verified: &AccountSnapshot,
    hash: &str,
) -> Result<(), StatusCode> {
    let mut db = store.connection()?;
    let internal = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let username = &caller.username;
    if crate::governance::suspended(&tx, "operator", username)? {
        return Err(StatusCode::FORBIDDEN);
    }
    // The salted verifier is the credential version. Recheck it along with the
    // enabled flag and role under the lock used by account updates and login.
    if account_snapshot(&tx, username)?.as_ref() != Some(verified) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    tx.execute(
        "UPDATE operators SET password_hash=?2 WHERE username=?1",
        params![username, hash],
    )
    .map_err(internal)?;
    // Sign-out does not take the DB lock. Keep the session lock from this final
    // check through commit and revocation, as for owner-initiated resets.
    let mut sessions = store
        .inner
        .sessions
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !sessions
        .get(key)
        .is_some_and(|current| current == caller && current.expires > Instant::now())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    tx.commit().map_err(internal)?;
    sessions.retain(|_, session| &session.username != username);
    Ok(())
}

async fn logout(State(app): State<crate::App>, headers: HeaderMap) -> Response {
    let Ok(store) = db(&app) else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    let Ok(key) = session_key(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, ());
    };
    if let Ok(mut sessions) = store.inner.sessions.lock() {
        sessions.remove(&key);
    }
    reply(StatusCode::NO_CONTENT, ())
}

async fn list_users(State(app): State<crate::App>, headers: HeaderMap) -> Response {
    let Ok(store) = db(&app) else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    if let Err(e) = store.require(&headers, Role::Owner) {
        return reply(e, ());
    }
    let result = blocking(move || {
        let db = store
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut stmt = db
            .prepare("SELECT username,role,enabled FROM operators ORDER BY username")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut out = Vec::new();
        for row in rows {
            let (username, role, enabled) = row.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            out.push(Account {
                username,
                role: Role::parse(&role).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                enabled: enabled == 1,
            });
        }
        Ok::<_, StatusCode>(out)
    })
    .await;
    match result {
        Ok(Ok(accounts)) => reply(StatusCode::OK, Json(accounts)),
        Ok(Err(e)) | Err(e) => reply(e, ()),
    }
}

async fn create_user(
    State(app): State<crate::App>,
    headers: HeaderMap,
    Json(input): Json<NewAccount>,
) -> Response {
    let Ok(store) = db(&app) else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    if let Err(e) = store.require(&headers, Role::Owner) {
        return reply(e, ());
    }
    if !valid_username(&input.username) || !valid_password(&input.password) {
        return reply(StatusCode::BAD_REQUEST, ());
    }
    let username = input.username;
    let role = input.role;
    let Ok(hash) = blocking(move || hash_password(input.password)).await else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, ());
    };
    let Ok(hash) = hash else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, ());
    };
    let result = blocking(move || {
        let db = store
            .inner
            .db
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        store.require(&headers, Role::Owner)?;
        db.execute(
            "INSERT INTO operators(username,password_hash,role,enabled) VALUES(?1,?2,?3,1)",
            params![username, hash, role.as_str()],
        )
        .map_err(|e| {
            if e.sqlite_error_code().is_some() {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        })?;
        Ok::<_, StatusCode>(())
    })
    .await;
    match result {
        Ok(Ok(())) => reply(StatusCode::CREATED, ()),
        Ok(Err(e)) | Err(e) => reply(e, ()),
    }
}

async fn update_user(
    State(app): State<crate::App>,
    headers: HeaderMap,
    PathParam(username): PathParam<String>,
    Json(input): Json<AccountPatch>,
) -> Response {
    let Ok(store) = db(&app) else {
        return reply(StatusCode::NOT_FOUND, ());
    };
    if let Err(e) = store.require(&headers, Role::Owner) {
        return reply(e, ());
    }
    if !valid_username(&username)
        || input.password.as_ref().is_some_and(|p| !valid_password(p))
        || (input.role.is_none() && input.enabled.is_none() && input.password.is_none())
    {
        return reply(StatusCode::BAD_REQUEST, ());
    }
    let new_hash = if let Some(password) = input.password {
        match blocking(move || hash_password(password)).await {
            Ok(Ok(h)) => Some(h),
            Ok(Err(e)) => return reply(e, ()),
            Err(e) => return reply(e, ()),
        }
    } else {
        None
    };
    let target = username.clone();
    let role = input.role;
    let enabled = input.enabled;
    let store_for_update = store.clone();
    let result = blocking(move || {
        let mut db = store_for_update.inner.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        store_for_update.require(&headers, Role::Owner)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let old: Option<(String,i64)> = tx.query_row("SELECT role,enabled FROM operators WHERE username=?1", [&target], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let Some((old_role,old_enabled)) = old else { return Err(StatusCode::NOT_FOUND); };
        let role_str = role.map(Role::as_str).unwrap_or(&old_role);
        let enabled_val = enabled.map(|value| if value { 1i64 } else { 0i64 }).unwrap_or(old_enabled);
        prevent_last_owner_change(&tx, &old_role, old_enabled, role_str, enabled_val)?;
        tx.execute("UPDATE operators SET role=?2,enabled=?3,password_hash=COALESCE(?4,password_hash) WHERE username=?1", params![target,role_str,enabled_val,new_hash]).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut sessions = store_for_update.inner.sessions.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tx.commit().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        sessions.retain(|_, s| s.username != target);
        Ok::<_,StatusCode>(())
    }).await;
    match result {
        Ok(Ok(())) => reply(StatusCode::NO_CONTENT, ()),
        Ok(Err(e)) | Err(e) => reply(e, ()),
    }
}
fn prevent_last_owner_change(
    tx: &rusqlite::Transaction<'_>,
    old_role: &str,
    old_enabled: i64,
    new_role: &str,
    new_enabled: i64,
) -> Result<(), StatusCode> {
    if old_role == "owner" && old_enabled == 1 && (new_role != "owner" || new_enabled != 1) {
        let owners: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM operators AS o WHERE role='owner' AND enabled=1
                 AND NOT EXISTS (SELECT 1 FROM suspended_identities WHERE kind='operator' AND identity=o.username)",
                [],
                |r| r.get(0),
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if owners <= 1 {
            return Err(StatusCode::CONFLICT);
        }
    }
    Ok(())
}
#[cfg(test)]
fn invalidate_user(store: &Store, username: &str) {
    if let Ok(mut sessions) = store.inner.sessions.lock() {
        sessions.retain(|_, s| s.username != username);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "operators-test-{}.sqlite",
            crate::random::<16>().unwrap()
        ))
    }
    #[test]
    fn database_reopen_requires_the_previous_owner_to_exit() {
        let path = path();
        let owner = Store::open(&path).unwrap();
        assert!(matches!(
            Store::open(&path),
            Err("operator database is already in use")
        ));
        drop(owner);
        Store::open(&path).unwrap();
        fs::remove_file(&path).unwrap();
        #[cfg(target_os = "macos")]
        {
            let mut lock_path = path.into_os_string();
            lock_path.push(".lock");
            fs::remove_file(lock_path).unwrap();
        }
    }
    #[test]
    fn sso_rotation_invalidates_existing_sessions_even_after_config_rollback() {
        let p = path();
        let store = Store::open(&p).unwrap();
        let current = |role| SsoConfig {
            issuer: "https://idp.example.com/tenant".into(),
            subjects: HashMap::from([("example-subject".into(), role)]),
        };
        let first_key = "fixture-proxy-assertion-key-number-one";
        let replacement_key = "fixture-proxy-assertion-key-number-two";
        let first = || Sso::validate(current(Role::Operator), first_key, b"revision one").unwrap();
        store.install_sso(first()).unwrap();
        let mut assertion = HeaderMap::new();
        for (header, value) in [
            ("x-soulsteads-sso-request", "1"),
            ("x-soulsteads-sso-issuer", "https://idp.example.com/tenant"),
            ("x-soulsteads-sso-subject", "example-subject"),
            ("x-soulsteads-sso-key", first_key),
        ] {
            assertion.insert(header, value.parse().unwrap());
        }
        let login = {
            let current = store.inner.sso.read().unwrap();
            let sso = current.as_ref().unwrap();
            let (username, role) = sso.authenticate(&assertion).unwrap();
            session_with_ttl(&store, username, role, SESSION_TTL, Some(sso.revision)).unwrap()
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", login.token).parse().unwrap(),
        );
        assert_eq!(store.require(&headers, Role::Operator), Ok(()));
        store.install_sso(first()).unwrap();
        assert_eq!(store.require(&headers, Role::Operator), Ok(()));
        store
            .install_sso(
                Sso::validate(current(Role::Viewer), replacement_key, b"revision two").unwrap(),
            )
            .unwrap();
        assert_eq!(
            store.require(&headers, Role::Operator),
            Err(StatusCode::UNAUTHORIZED)
        );
        {
            let current = store.inner.sso.read().unwrap();
            let sso = current.as_ref().unwrap();
            assert_eq!(sso.authenticate(&assertion), Err(StatusCode::UNAUTHORIZED));
            assertion.insert("x-soulsteads-sso-key", replacement_key.parse().unwrap());
            assert_eq!(
                sso.authenticate(&assertion),
                Ok(("sso:example-subject".into(), Role::Viewer))
            );
        }
        store.install_sso(first()).unwrap();
        assert_eq!(
            store.require(&headers, Role::Viewer),
            Err(StatusCode::UNAUTHORIZED)
        );
        drop(store);
        fs::remove_file(&p).unwrap();
    }

    #[test]
    fn verifies_sso_proxy_issuer_subject_and_browser_boundary() {
        const ISSUER: &str = "https://idp.fixture.test/tenant";
        const KEY: &str = "fixture-only-proxy-key-over-32-bytes";
        let sso = Sso::validate(
            SsoConfig {
                issuer: ISSUER.into(),
                subjects: HashMap::from([("fixture-sub".into(), Role::Viewer)]),
            },
            KEY,
            b"test configuration",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-soulsteads-sso-request", "1"),
            ("x-soulsteads-sso-issuer", ISSUER),
            ("x-soulsteads-sso-subject", "fixture-sub"),
            ("sec-fetch-site", "same-origin"),
        ] {
            headers.insert(name, axum::http::HeaderValue::from_static(value));
        }
        assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
        headers.insert(
            "x-soulsteads-sso-key",
            axum::http::HeaderValue::from_static(KEY),
        );
        assert_eq!(
            sso.authenticate(&headers),
            Ok(("sso:fixture-sub".into(), Role::Viewer))
        );
        headers.insert(
            "sec-fetch-site",
            axum::http::HeaderValue::from_static("cross-site"),
        );
        assert_eq!(sso.authenticate(&headers), Err(StatusCode::FORBIDDEN));
        headers.insert(
            "sec-fetch-site",
            axum::http::HeaderValue::from_static("same-origin"),
        );
        headers.insert(
            "x-soulsteads-sso-subject",
            axum::http::HeaderValue::from_static("unmapped"),
        );
        assert_eq!(sso.authenticate(&headers), Err(StatusCode::FORBIDDEN));
        headers.insert(
            "x-soulsteads-sso-issuer",
            axum::http::HeaderValue::from_static("https://another.fixture.test/tenant"),
        );
        assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
        headers.insert(
            "x-soulsteads-sso-issuer",
            axum::http::HeaderValue::from_static(ISSUER),
        );
        headers.append(
            "x-soulsteads-sso-key",
            axum::http::HeaderValue::from_static(KEY),
        );
        assert_eq!(sso.authenticate(&headers), Err(StatusCode::UNAUTHORIZED));
    }

    #[test]
    fn persists_rules_and_rejects_stale_revisions() {
        let p = path();
        let store = Store::open(&p).unwrap();
        assert!(
            Store::open(&p).is_err(),
            "a second gateway must not share the DB"
        );
        assert_eq!(store.load_rules().unwrap(), None);
        assert_eq!(store.save_rules(0, b"one").unwrap(), 1);
        assert_eq!(store.load_rules().unwrap(), Some((1, b"one".to_vec())));
        assert_eq!(store.save_rules(0, b"stale"), Err(StatusCode::CONFLICT));
        drop(store);
        let reopened = Store::open(&p).unwrap();
        assert_eq!(reopened.load_rules().unwrap(), Some((1, b"one".to_vec())));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn cannot_mint_session_after_verified_account_changes() {
        let p = path();
        let store = Store::open(&p).unwrap();
        let verified = {
            let db = store.inner.db.lock().unwrap();
            db.execute(
                "INSERT INTO operators VALUES('owner','fixture-verifier-a','owner',1)",
                [],
            )
            .unwrap();
            let verified = account_snapshot(&db, "owner").unwrap().unwrap();
            db.execute(
                "UPDATE operators SET password_hash='fixture-verifier-b' WHERE username='owner'",
                [],
            )
            .unwrap();
            verified
        };
        assert!(matches!(
            session_for_snapshot(&store, "owner".into(), &verified),
            Err(StatusCode::UNAUTHORIZED)
        ));
        assert!(store.inner.sessions.lock().unwrap().is_empty());
        drop(store);
        fs::remove_file(&p).unwrap();
    }

    #[test]
    fn self_password_change_allows_only_one_in_flight_per_account() {
        let p = path();
        let store = Store::open(&p).unwrap();
        {
            let _first = store.admit_password_change("first").unwrap();
            assert!(matches!(
                store.admit_password_change("first"),
                Err(StatusCode::TOO_MANY_REQUESTS)
            ));
            let _second = store.admit_password_change("second").unwrap();
        }
        assert!(store.admit_password_change("first").is_ok());
        drop(store);
        fs::remove_file(&p).unwrap();
        #[cfg(target_os = "macos")]
        {
            let mut lock_path = p.into_os_string();
            lock_path.push(".lock");
            fs::remove_file(lock_path).unwrap();
        }
    }

    #[test]
    fn self_password_change_rechecks_account_and_session_at_commit() {
        for (case, change, expected) in [
            (
                "reset",
                "UPDATE operators SET password_hash='reset'",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "demoted",
                "UPDATE operators SET role='viewer'",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "disabled",
                "UPDATE operators SET enabled=0",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "suspended",
                "INSERT INTO suspended_identities VALUES('operator','caller')",
                StatusCode::FORBIDDEN,
            ),
            ("logged out", "", StatusCode::UNAUTHORIZED),
            ("expired", "", StatusCode::UNAUTHORIZED),
        ] {
            let p = path();
            let store = Store::open(&p).unwrap();
            let key = [1; 32];
            let old = {
                let db = store.connection().unwrap();
                db.execute(
                    "INSERT INTO operators VALUES('caller','checked','operator',1)",
                    [],
                )
                .unwrap();
                account_snapshot(&db, "caller").unwrap().unwrap()
            };
            let mut caller = Session {
                username: "caller".into(),
                role: Role::Operator,
                expires: Instant::now() + SESSION_TTL,
                sso_revision: None,
            };
            store
                .inner
                .sessions
                .lock()
                .unwrap()
                .insert(key, caller.clone());
            // Inject each change independently after snapshot verification. Account
            // drift is not concealed by session revocation, or vice versa.
            match case {
                "logged out" => {
                    store.inner.sessions.lock().unwrap().remove(&key);
                }
                "expired" => {
                    caller.expires = Instant::now();
                    store
                        .inner
                        .sessions
                        .lock()
                        .unwrap()
                        .insert(key, caller.clone());
                }
                _ => {
                    store.connection().unwrap().execute(change, []).unwrap();
                }
            }
            let before = account_snapshot(&store.connection().unwrap(), "caller")
                .unwrap()
                .unwrap();
            assert_eq!(
                commit_password_change(&store, &key, &caller, &old, "uncommitted"),
                Err(expected),
                "{case}"
            );
            let after = account_snapshot(&store.connection().unwrap(), "caller")
                .unwrap()
                .unwrap();
            assert_eq!(after, before, "{case}");
            drop(store);
            fs::remove_file(&p).unwrap();
            #[cfg(target_os = "macos")]
            {
                let mut lock_path = p.into_os_string();
                lock_path.push(".lock");
                fs::remove_file(lock_path).unwrap();
            }
        }
    }

    #[test]
    fn last_enabled_owner_cannot_be_demoted_or_disabled() {
        let p = path();
        let store = Store::open(&p).unwrap();
        let password = hash_password("correct horse battery staple".to_owned()).unwrap();
        {
            let db = store.inner.db.lock().unwrap();
            db.execute(
                "INSERT INTO operators VALUES('owner',?1,'owner',1)",
                [&password],
            )
            .unwrap();
        }
        let mut sessions = HashMap::new();
        sessions.insert(
            [1; 32],
            Session {
                username: "owner".into(),
                role: Role::Owner,
                expires: Instant::now() + SESSION_TTL,
                sso_revision: None,
            },
        );
        *store.inner.sessions.lock().unwrap() = sessions;
        invalidate_user(&store, "owner");
        assert!(store.inner.sessions.lock().unwrap().is_empty());
        let owners: i64 = store
            .inner
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM operators AS o WHERE role='owner' AND enabled=1
                 AND NOT EXISTS (SELECT 1 FROM suspended_identities WHERE kind='operator' AND identity=o.username)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(owners, 1);
        {
            let mut db = store.inner.db.lock().unwrap();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            assert_eq!(
                prevent_last_owner_change(&tx, "owner", 1, "viewer", 1),
                Err(StatusCode::CONFLICT)
            );
            tx.rollback().unwrap();
        }
        drop(store);
        let _ = fs::remove_file(&p);
    }
}
