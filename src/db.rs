//! Database layer: connection setup (SQLite for dev, MySQL for production,
//! both through `sqlx`'s backend-agnostic `Any` driver so one compiled
//! binary supports either), a small hand-rolled migration runner (see
//! `migrations/README` -- there's no `sqlx migrate!`/schema-tracking table
//! here, just idempotent `CREATE TABLE IF NOT EXISTS` scripts re-run on
//! every startup), and explicit row <-> struct mapping for every query this
//! app needs. No ORM/query-builder abstraction: with two different SQL
//! dialects behind one driver, keeping every statement visible as plain SQL
//! is more auditable than hiding dialect differences inside a macro.
//!
//! Timestamps are stored as fixed-width millisecond-precision RFC 3339 text
//! (`2026-10-30T12:00:00.123Z`) rather than a native DATETIME/TIMESTAMP
//! column type, specifically so they are both portable across SQLite (which
//! has no real datetime type) and MySQL, and sort correctly as plain text.
//! Booleans are likewise stored and bound as 0/1 integers rather than via
//! Any's `bool` decode/encode, to avoid depending on that working
//! identically across both backends.

use std::collections::HashMap;

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::any::AnyPoolOptions;
use sqlx::{AnyPool, Row};

use crate::crypto;
use crate::discover::Found;
use crate::folders::Place;
use crate::models::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    MySql,
}

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("credential encryption error: {0}")]
    Crypto(#[from] crypto::CryptoError),
    #[error("could not parse stored timestamp {0:?}: {1}")]
    BadTimestamp(String, String),
    #[error("unsupported DATABASE_URL scheme (expected sqlite: or mysql:): {0}")]
    UnsupportedScheme(String),
    #[error("validation failed: {0:?}")]
    Validation(Vec<(&'static str, String)>),
}

impl DbError {
    /// Whether this is about a value that must be unique but isn't.
    pub fn is_duplicate(&self) -> bool {
        matches!(self, DbError::Sqlx(sqlx::Error::Database(e)) if e.is_unique_violation())
    }
}

pub enum UserUpdate {
    Saved,
    /// Not saved: it would have left no manager.
    LastManager,
}

/// Used when no `log_retention_days` setting has been saved yet.
const DEFAULT_LOG_RETENTION_DAYS: i64 = 30;

/// How often `serve` scans the whole fleet until a manager changes it on the
/// Settings page.
const DEFAULT_POLL_INTERVAL_MINUTES: i64 = 5;
const POLL_INTERVAL_KEY: &str = "poll_interval_minutes";
/// Stored encrypted.
const DEFAULT_COMMUNITY_KEY: &str = "default_snmp_community";
/// "0" when a manager has switched off all subnet scans.
const SITE_SCANS_ENABLED_KEY: &str = "site_scans_enabled";
const SITE_SCAN_INTERVAL_KEY: &str = "site_scan_interval_hours";
const DEFAULT_SITE_SCAN_INTERVAL_HOURS: i64 = 24;
/// Found printers that haven't answered a site scan for this long are dropped.
const DISCOVERED_RETENTION_DAYS: i64 = 30;
const LAST_SCHEDULED_POLL_KEY: &str = "last_scheduled_poll_at";

/// How long a soft-deleted printer stays recoverable before
/// `Db::purge_deleted_printers` removes it for good. Unlike log
/// retention, this isn't exposed as a setting on any page -- it was asked
/// for as a fixed number of days, not something that needs changing per
/// deployment -- so it's just a constant here. `pub(crate)` so `web.rs`
/// can show the same number on the "Deleted printers" page without
/// duplicating the literal and risking the two drifting apart.
pub(crate) const DELETED_PRINTER_RETENTION_DAYS: i64 = 10;

fn now_string() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn parse_ts(s: &str) -> Result<DateTime<Utc>, DbError> {
    DateTime::parse_from_rfc3339(s).map(|dt| dt.with_timezone(&Utc)).map_err(|e| DbError::BadTimestamp(s.to_string(), e.to_string()))
}

fn bool_to_i64(b: bool) -> i64 {
    if b {
        1
    } else {
        0
    }
}

/// Reads a TEXT/LONGTEXT column. sqlx's `Any` driver reports MySQL's TEXT
/// family as a blob (SQLite's as text), so a plain `String` read only works
/// on one of the two backends.
fn long_text(r: &sqlx::any::AnyRow, column: &str) -> Result<Option<String>, sqlx::Error> {
    match r.try_get::<Option<String>, _>(column) {
        Err(sqlx::Error::ColumnDecode { .. }) => {
            Ok(r.try_get::<Option<Vec<u8>>, _>(column)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
        }
        other => other,
    }
}

/// Builds a `(?, ?, ?)` placeholder list for a dynamic-length `IN (...)`
/// clause -- the `Any` driver (like every sqlx backend) has no native way
/// to bind a `Vec` as a single parameter.
fn placeholders(n: usize) -> String {
    std::iter::repeat("?").take(n).collect::<Vec<_>>().join(", ")
}

pub struct Db {
    pub pool: AnyPool,
    pub dialect: Dialect,
    encryption_key: String,
}

impl Db {
    pub async fn connect(database_url: &str, encryption_key: String) -> Result<Self, DbError> {
        sqlx::any::install_default_drivers();
        let dialect = if database_url.starts_with("sqlite:") {
            Dialect::Sqlite
        } else if database_url.starts_with("mysql:") {
            Dialect::MySql
        } else {
            return Err(DbError::UnsupportedScheme(database_url.to_string()));
        };
        // sqlx won't create a missing SQLite file unless asked to, so a
        // fresh install could never start. An explicit `mode=` still wins.
        let mut url = database_url.to_string();
        if dialect == Dialect::Sqlite && !url.contains(":memory:") && !url.contains("mode=") {
            url.push_str(if url.contains('?') { "&mode=rwc" } else { "?mode=rwc" });
        }
        let pool = AnyPoolOptions::new().max_connections(10).connect(&url).await?;
        let db = Db { pool, dialect, encryption_key };
        db.run_migrations().await?;
        Ok(db)
    }

    pub async fn run_migrations(&self) -> Result<(), DbError> {
        let files: &[&str] = match self.dialect {
            Dialect::Sqlite => &[
                include_str!("../migrations/sqlite/0001_init.sql"),
                include_str!("../migrations/sqlite/0002_logging.sql"),
                include_str!("../migrations/sqlite/0003_printer_snmp_profiles.sql"),
                include_str!("../migrations/sqlite/0004_sites.sql"),
                include_str!("../migrations/sqlite/0005_site_folders.sql"),
            ],
            Dialect::MySql => &[
                include_str!("../migrations/mysql/0001_init.sql"),
                include_str!("../migrations/mysql/0002_logging.sql"),
                include_str!("../migrations/mysql/0003_printer_snmp_profiles.sql"),
                include_str!("../migrations/mysql/0004_sites.sql"),
                include_str!("../migrations/mysql/0005_site_folders.sql"),
            ],
        };
        for sql in files {
            // Strip comments *before* splitting: several contain a `;`.
            let sql: String = sql.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
            for statement in sql.split(';') {
                let cleaned = statement.trim();
                if cleaned.is_empty() {
                    continue;
                }
                sqlx::query(cleaned).execute(&self.pool).await?;
            }
        }
        // Not just another file in the loop above -- see this fn's own
        // doc comment for why.
        self.ensure_printer_deleted_at_column().await?;
        self.ensure_printer_snmp_disabled_column().await?;
        self.ensure_site_option_columns().await?;
        self.ensure_column("printers", "site_id", "INTEGER", "INT").await?;
        self.ensure_column("printers", "folder_id", "INTEGER", "INT").await?;
        self.ensure_column("users", "session_version", "INTEGER NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0").await?;
        Ok(())
    }

    /// Adds `printers.deleted_at` (used for soft-deleting a printer -- see
    /// "Deleting a printer" in the README) if it isn't already there.
    /// Every other schema change in this project is a brand new
    /// `CREATE TABLE IF NOT EXISTS`, which is naturally idempotent to just
    /// re-run on every startup; this is the first one that has to *alter*
    /// an existing table instead, and neither SQLite nor MySQL support
    /// `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` portably (MySQL only
    /// added it in 8.0.29, which felt too narrow a version floor to rely
    /// on; SQLite has no such clause at all). So this checks each
    /// dialect's own column metadata first, and only runs `ALTER TABLE` if
    /// the column is actually missing -- safe to call on every startup,
    /// same as the rest of `run_migrations`. Deliberately doesn't also add
    /// an index on this column: the printers table is expected to stay
    /// small (a fleet of real printers, not millions of rows), and MySQL
    /// has no portable `CREATE INDEX IF NOT EXISTS` either, so that would
    /// need this same existence-check dance a second time for little
    /// benefit.
    async fn ensure_printer_deleted_at_column(&self) -> Result<(), DbError> {
        self.ensure_column("printers", "deleted_at", "TEXT NULL", "VARCHAR(30) NULL").await
    }

    /// Added after 0.1.0.
    async fn ensure_printer_snmp_disabled_column(&self) -> Result<(), DbError> {
        self.ensure_column("printers", "snmp_disabled", "INTEGER NOT NULL DEFAULT 0", "SMALLINT NOT NULL DEFAULT 0").await
    }

    /// Added after 0.3.0.
    async fn ensure_site_option_columns(&self) -> Result<(), DbError> {
        for column in ["slow_scan", "ipp_only"] {
            self.ensure_column("sites", column, "INTEGER NOT NULL DEFAULT 0", "SMALLINT NOT NULL DEFAULT 0").await?;
        }
        Ok(())
    }

    /// Adds a column unless it's already there. The names and definitions
    /// go into the SQL as they are: constants only.
    async fn ensure_column(&self, table: &str, column: &str, sqlite_def: &str, mysql_def: &str) -> Result<(), DbError> {
        let exists = match self.dialect {
            Dialect::Sqlite => {
                let rows = sqlx::query(&format!("PRAGMA table_info({table})")).fetch_all(&self.pool).await?;
                rows.iter().any(|r| r.try_get::<String, _>("name").map(|n| n == column).unwrap_or(false))
            }
            Dialect::MySql => {
                let row = sqlx::query(
                    "SELECT COUNT(*) AS c FROM information_schema.columns \
                     WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
                )
                .bind(table)
                .bind(column)
                .fetch_one(&self.pool)
                .await?;
                row.try_get::<i64, _>("c")? > 0
            }
        };
        if exists {
            return Ok(());
        }
        let definition = match self.dialect {
            Dialect::Sqlite => sqlite_def,
            Dialect::MySql => mysql_def,
        };
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition}")).execute(&self.pool).await?;
        Ok(())
    }

    async fn last_insert_id(&self, tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<i64, DbError> {
        let sql = match self.dialect {
            Dialect::Sqlite => "SELECT last_insert_rowid()",
            Dialect::MySql => "SELECT LAST_INSERT_ID()",
        };
        let id: i64 = sqlx::query_scalar(sql).fetch_one(&mut **tx).await?;
        Ok(id)
    }

    // -----------------------------------------------------------------
    // Users
    // -----------------------------------------------------------------

    const USER_COLUMNS: &'static str = "id, username, password_hash, role, created_at, session_version";

    fn row_to_user(r: &sqlx::any::AnyRow) -> Result<User, DbError> {
        Ok(User {
            id: r.try_get::<i64, _>("id")?,
            username: r.try_get::<String, _>("username")?,
            password_hash: r.try_get::<String, _>("password_hash")?,
            role: Role::from_str_opt(&r.try_get::<String, _>("role")?).unwrap_or(Role::Viewer),
            created_at: parse_ts(&r.try_get::<String, _>("created_at")?)?,
            session_version: r.try_get::<i64, _>("session_version")?,
        })
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, DbError> {
        let sql = format!("SELECT {} FROM users WHERE username = ?", Self::USER_COLUMNS);
        let row = sqlx::query(&sql).bind(username).fetch_optional(&self.pool).await?;
        row.as_ref().map(Self::row_to_user).transpose()
    }

    pub async fn get_user_by_id(&self, id: i64) -> Result<Option<User>, DbError> {
        let sql = format!("SELECT {} FROM users WHERE id = ?", Self::USER_COLUMNS);
        let row = sqlx::query(&sql).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(Self::row_to_user).transpose()
    }

    pub async fn list_users(&self) -> Result<Vec<User>, DbError> {
        let sql = format!("SELECT {} FROM users ORDER BY username", Self::USER_COLUMNS);
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_user).collect()
    }

    /// A new password also ends the user's sessions. Refuses to leave the app
    /// without a manager, as nobody could then add one from the web pages.
    pub async fn update_user(&self, id: i64, username: &str, role: Role, password_hash: Option<&str>) -> Result<UserUpdate, DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET username = ?, role = ? WHERE id = ?")
            .bind(username)
            .bind(role.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let managers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = ?")
            .bind(Role::Manager.as_str())
            .fetch_one(&mut *tx)
            .await?;
        if managers == 0 {
            tx.rollback().await?;
            return Ok(UserUpdate::LastManager);
        }
        if let Some(hash) = password_hash {
            sqlx::query("UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?")
                .bind(hash)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(UserUpdate::Saved)
    }

    /// Returns `false`, having changed nothing, if it would leave no manager.
    /// Printers the user added stay.
    pub async fn delete_user(&self, id: i64) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE printers SET added_by_id = NULL WHERE added_by_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM users WHERE id = ?").bind(id).execute(&mut *tx).await?;
        let managers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = ?")
            .bind(Role::Manager.as_str())
            .fetch_one(&mut *tx)
            .await?;
        if managers == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// `password_hash` must already be hashed (see `crypto::hash_password`)
    /// -- this layer never sees a plaintext password.
    pub async fn create_user(&self, username: &str, password_hash: &str, role: Role) -> Result<i64, DbError> {
        let created_at = now_string();
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)")
            .bind(username)
            .bind(password_hash)
            .bind(role.as_str())
            .bind(&created_at)
            .execute(&mut *tx)
            .await?;
        let id = self.last_insert_id(&mut tx).await?;
        tx.commit().await?;
        Ok(id)
    }

    // -----------------------------------------------------------------
    // SNMP credential profiles (secrets decrypted on the way out, encrypted
    // on the way in -- see crypto.rs)
    // -----------------------------------------------------------------

    fn row_to_snmp_profile(&self, r: &sqlx::any::AnyRow) -> Result<SnmpCredentialProfile, DbError> {
        Ok(SnmpCredentialProfile {
            id: r.try_get::<i64, _>("id")?,
            name: r.try_get::<String, _>("name")?,
            version: SnmpVersionChoice::from_str(&r.try_get::<String, _>("version")?),
            community: crypto::decrypt_value(&r.try_get::<String, _>("community")?, &self.encryption_key)?,
            username: r.try_get::<String, _>("username")?,
            auth_protocol: r.try_get::<String, _>("auth_protocol")?,
            auth_password: crypto::decrypt_value(&r.try_get::<String, _>("auth_password")?, &self.encryption_key)?,
            priv_protocol: r.try_get::<String, _>("priv_protocol")?,
            priv_password: crypto::decrypt_value(&r.try_get::<String, _>("priv_password")?, &self.encryption_key)?,
            context_name: r.try_get::<String, _>("context_name")?,
            context_engine_id: r.try_get::<String, _>("context_engine_id")?,
            created_at: parse_ts(&r.try_get::<String, _>("created_at")?)?,
            updated_at: parse_ts(&r.try_get::<String, _>("updated_at")?)?,
        })
    }

    pub async fn list_snmp_profiles(&self) -> Result<Vec<SnmpCredentialProfile>, DbError> {
        let rows = sqlx::query(
            "SELECT id, name, version, community, username, auth_protocol, auth_password, priv_protocol, \
             priv_password, context_name, context_engine_id, created_at, updated_at \
             FROM snmp_credential_profiles ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| self.row_to_snmp_profile(r)).collect()
    }

    pub async fn get_snmp_profile(&self, id: i64) -> Result<Option<SnmpCredentialProfile>, DbError> {
        let row = sqlx::query(
            "SELECT id, name, version, community, username, auth_protocol, auth_password, priv_protocol, \
             priv_password, context_name, context_engine_id, created_at, updated_at \
             FROM snmp_credential_profiles WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| self.row_to_snmp_profile(&r)).transpose()
    }

    /// `profile` is used only for its field values and `clean()`-equivalent
    /// validation (`SnmpCredentialProfile::validate`) -- its `id`/
    /// timestamps are ignored and assigned fresh.
    pub async fn create_snmp_profile(&self, profile: &SnmpCredentialProfile) -> Result<i64, DbError> {
        let errors = profile.validate();
        if !errors.is_empty() {
            return Err(DbError::Validation(errors));
        }
        let now = now_string();
        let community_enc = crypto::encrypt_value(&profile.community, &self.encryption_key)?;
        let auth_enc = crypto::encrypt_value(&profile.auth_password, &self.encryption_key)?;
        let priv_enc = crypto::encrypt_value(&profile.priv_password, &self.encryption_key)?;

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO snmp_credential_profiles \
             (name, version, community, username, auth_protocol, auth_password, priv_protocol, priv_password, \
              context_name, context_engine_id, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&profile.name)
        .bind(profile.version.as_str())
        .bind(&community_enc)
        .bind(&profile.username)
        .bind(&profile.auth_protocol)
        .bind(&auth_enc)
        .bind(&profile.priv_protocol)
        .bind(&priv_enc)
        .bind(&profile.context_name)
        .bind(&profile.context_engine_id)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        let id = self.last_insert_id(&mut tx).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Saves `profile` over the one with its `id`.
    pub async fn update_snmp_profile(&self, profile: &SnmpCredentialProfile) -> Result<(), DbError> {
        let errors = profile.validate();
        if !errors.is_empty() {
            return Err(DbError::Validation(errors));
        }
        sqlx::query(
            "UPDATE snmp_credential_profiles SET name = ?, version = ?, community = ?, username = ?, auth_protocol = ?, \
             auth_password = ?, priv_protocol = ?, priv_password = ?, context_name = ?, context_engine_id = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(&profile.name)
        .bind(profile.version.as_str())
        .bind(crypto::encrypt_value(&profile.community, &self.encryption_key)?)
        .bind(&profile.username)
        .bind(&profile.auth_protocol)
        .bind(crypto::encrypt_value(&profile.auth_password, &self.encryption_key)?)
        .bind(&profile.priv_protocol)
        .bind(crypto::encrypt_value(&profile.priv_password, &self.encryption_key)?)
        .bind(&profile.context_name)
        .bind(&profile.context_engine_id)
        .bind(now_string())
        .bind(profile.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns `false`, having changed nothing, if a printer or site uses it.
    pub async fn delete_snmp_profile(&self, id: i64) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await?;
        // No longer used, but old databases can still have it set.
        sqlx::query("UPDATE printers SET snmp_profile_id = NULL WHERE snmp_profile_id = ?").bind(id).execute(&mut *tx).await?;
        let deleted = sqlx::query(
            "DELETE FROM snmp_credential_profiles WHERE id = ? \
             AND NOT EXISTS (SELECT 1 FROM printer_snmp_profiles WHERE snmp_profile_id = ?) \
             AND NOT EXISTS (SELECT 1 FROM sites WHERE snmp_profile_id = ?)",
        )
        .bind(id)
        .bind(id)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if deleted == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// How many printers and sites use each profile. Unused profiles are left
    /// out. Deleted printers count, as they can still be restored.
    pub async fn snmp_profile_usage(&self) -> Result<HashMap<i64, (i64, i64)>, DbError> {
        let mut usage: HashMap<i64, (i64, i64)> = HashMap::new();
        let printers = sqlx::query("SELECT snmp_profile_id AS id, COUNT(*) AS n FROM printer_snmp_profiles GROUP BY snmp_profile_id")
            .fetch_all(&self.pool)
            .await?;
        for r in &printers {
            usage.entry(r.try_get::<i64, _>("id")?).or_default().0 = r.try_get::<i64, _>("n")?;
        }
        let sites = sqlx::query(
            "SELECT snmp_profile_id AS id, COUNT(*) AS n FROM sites WHERE snmp_profile_id IS NOT NULL GROUP BY snmp_profile_id",
        )
        .fetch_all(&self.pool)
        .await?;
        for r in &sites {
            usage.entry(r.try_get::<i64, _>("id")?).or_default().1 = r.try_get::<i64, _>("n")?;
        }
        Ok(usage)
    }

    /// The printers that use a profile, deleted ones included.
    pub async fn printers_using_snmp_profile(&self, id: i64) -> Result<Vec<Printer>, DbError> {
        let sql = format!(
            "SELECT {} FROM printers WHERE id IN (SELECT printer_id FROM printer_snmp_profiles WHERE snmp_profile_id = ?) ORDER BY name, id",
            Self::PRINTER_COLUMNS
        );
        let rows = sqlx::query(&sql).bind(id).fetch_all(&self.pool).await?;
        rows.iter().map(|r| self.row_to_printer(r)).collect()
    }

    // -----------------------------------------------------------------
    // Printers
    // -----------------------------------------------------------------

    fn row_to_printer(&self, r: &sqlx::any::AnyRow) -> Result<Printer, DbError> {
        Ok(Printer {
            id: r.try_get::<i64, _>("id")?,
            name: r.try_get::<String, _>("name")?,
            ip_address: r.try_get::<String, _>("ip_address")?,
            hostname: r.try_get::<String, _>("hostname")?,
            location: r.try_get::<String, _>("location")?,
            site_id: r.try_get::<Option<i64>, _>("site_id")?,
            folder_id: r.try_get::<Option<i64>, _>("folder_id")?,
            snmp_port: r.try_get::<i64, _>("snmp_port")? as i32,
            snmp_disabled: r.try_get::<i64, _>("snmp_disabled")? != 0,
            ipp_enabled: r.try_get::<i64, _>("ipp_enabled")? != 0,
            ipp_port: r.try_get::<i64, _>("ipp_port")? as i32,
            ipp_use_tls: r.try_get::<i64, _>("ipp_use_tls")? != 0,
            ipp_path: r.try_get::<String, _>("ipp_path")?,
            web_panel_override_url: r.try_get::<String, _>("web_panel_override_url")?,
            enabled: r.try_get::<i64, _>("enabled")? != 0,
            notes: long_text(r, "notes")?.unwrap_or_default(),
            added_by_id: r.try_get::<Option<i64>, _>("added_by_id")?,
            deleted_at: r.try_get::<Option<String>, _>("deleted_at")?.map(|s| parse_ts(&s)).transpose()?,
            created_at: parse_ts(&r.try_get::<String, _>("created_at")?)?,
            updated_at: parse_ts(&r.try_get::<String, _>("updated_at")?)?,
        })
    }

    // `snmp_profile_id` (from 0001_init.sql) is deliberately absent here --
    // a printer's SNMP credentials now come from zero or more rows in
    // `printer_snmp_profiles` (see `list_snmp_profiles_for_printer` /
    // `list_all_printer_snmp_links` below), not a single FK column. The
    // column itself is left in the schema, always NULL from here on; see
    // migrations/sqlite/0003_printer_snmp_profiles.sql for why it's not
    // dropped outright. `deleted_at` (added by `ensure_printer_deleted_at_column`
    // above) IS included -- see that fn's doc comment for why it's handled
    // differently from every other schema change in this project.
    const PRINTER_COLUMNS: &'static str = "id, name, ip_address, hostname, location, site_id, folder_id, snmp_port, snmp_disabled, \
         ipp_enabled, ipp_port, ipp_use_tls, ipp_path, web_panel_override_url, enabled, notes, added_by_id, \
         deleted_at, created_at, updated_at";

    /// Active (non-deleted) printers only -- soft-deleted printers (see
    /// "Deleting a printer" in the README) never show up here regardless
    /// of `include_disabled`, so they drop out of the dashboard and out of
    /// `run_poll`'s polling set the instant they're deleted. Use
    /// `list_deleted_printers` for the trash page.
    pub async fn list_printers(&self, include_disabled: bool, only_ids: Option<&[i64]>) -> Result<Vec<Printer>, DbError> {
        let mut sql = format!("SELECT {} FROM printers", Self::PRINTER_COLUMNS);
        let mut clauses = vec!["deleted_at IS NULL".to_string()];
        if !include_disabled {
            clauses.push("enabled = 1".to_string());
        }
        if let Some(ids) = only_ids {
            if ids.is_empty() {
                return Ok(Vec::new());
            }
            clauses.push(format!("id IN ({})", placeholders(ids.len())));
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY name");

        let mut query = sqlx::query(&sql);
        if let Some(ids) = only_ids {
            for id in ids {
                query = query.bind(*id);
            }
        }
        let rows = query.fetch_all(&self.pool).await?;
        rows.iter().map(|r| self.row_to_printer(r)).collect()
    }

    pub async fn get_printer(&self, id: i64) -> Result<Option<Printer>, DbError> {
        let row = sqlx::query(&format!("SELECT {} FROM printers WHERE id = ?", Self::PRINTER_COLUMNS))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| self.row_to_printer(&r)).transpose()
    }

    /// `snmp_profile_ids` is the ordered list of SNMP credential profiles to
    /// try for this printer during polling -- empty means "skip SNMP for
    /// this printer". Order matters: index 0 is tried first, and that order
    /// is what gets written to `printer_snmp_profiles.priority`. Both the
    /// printer row and its profile links are inserted in the same
    /// transaction, so a failure partway through never leaves a printer
    /// with no (or the wrong) SNMP profiles linked.
    pub async fn create_printer(&self, input: &PrinterInput, snmp_profile_ids: &[i64], added_by_id: Option<i64>) -> Result<i64, DbError> {
        let now = now_string();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO printers \
             (name, ip_address, hostname, location, site_id, folder_id, snmp_port, snmp_disabled, ipp_enabled, ipp_port, \
              ipp_use_tls, ipp_path, web_panel_override_url, enabled, notes, added_by_id, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&input.name)
        .bind(&input.ip_address)
        .bind(&input.hostname)
        .bind(&input.location)
        .bind(input.site_id)
        .bind(input.folder_id)
        .bind(input.snmp_port as i64)
        .bind(bool_to_i64(input.snmp_disabled))
        .bind(bool_to_i64(input.ipp_enabled))
        .bind(input.ipp_port as i64)
        .bind(bool_to_i64(input.ipp_use_tls))
        .bind(&input.ipp_path)
        .bind(&input.web_panel_override_url)
        .bind(bool_to_i64(input.enabled))
        .bind(&input.notes)
        .bind(added_by_id)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        let id = self.last_insert_id(&mut tx).await?;

        for (priority, profile_id) in snmp_profile_ids.iter().enumerate() {
            sqlx::query("INSERT INTO printer_snmp_profiles (printer_id, snmp_profile_id, priority) VALUES (?, ?, ?)")
                .bind(id)
                .bind(*profile_id)
                .bind(priority as i64)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(id)
    }

    /// Updates every editable field on a printer and replaces its linked
    /// SNMP profiles with `snmp_profile_ids` (ordered = new try order) --
    /// the edit-printer form always submits the *complete* desired
    /// selection, so "replace" (delete then re-insert) is simpler and less
    /// error-prone than computing an add/remove diff. Same single-
    /// transaction atomicity as `create_printer`. Returns `Ok(false)`
    /// (nothing is changed) if no printer with this id exists.
    pub async fn update_printer(&self, id: i64, input: &PrinterInput, snmp_profile_ids: &[i64]) -> Result<bool, DbError> {
        let now = now_string();
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE printers SET name = ?, ip_address = ?, hostname = ?, location = ?, site_id = ?, folder_id = ?, snmp_port = ?, snmp_disabled = ?, \
             ipp_enabled = ?, ipp_port = ?, ipp_use_tls = ?, ipp_path = ?, web_panel_override_url = ?, \
             enabled = ?, notes = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&input.name)
        .bind(&input.ip_address)
        .bind(&input.hostname)
        .bind(&input.location)
        .bind(input.site_id)
        .bind(input.folder_id)
        .bind(input.snmp_port as i64)
        .bind(bool_to_i64(input.snmp_disabled))
        .bind(bool_to_i64(input.ipp_enabled))
        .bind(input.ipp_port as i64)
        .bind(bool_to_i64(input.ipp_use_tls))
        .bind(&input.ipp_path)
        .bind(&input.web_panel_override_url)
        .bind(bool_to_i64(input.enabled))
        .bind(&input.notes)
        .bind(&now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query("DELETE FROM printer_snmp_profiles WHERE printer_id = ?").bind(id).execute(&mut *tx).await?;
        for (priority, profile_id) in snmp_profile_ids.iter().enumerate() {
            sqlx::query("INSERT INTO printer_snmp_profiles (printer_id, snmp_profile_id, priority) VALUES (?, ?, ?)")
                .bind(id)
                .bind(*profile_id)
                .bind(priority as i64)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(true)
    }

    /// Printers currently in the trash -- soft-deleted (see
    /// "Deleting a printer" in the README) but not yet permanently
    /// removed. Shown on the "Deleted printers" page so a Manager can
    /// restore one. Most-recently-deleted first.
    pub async fn list_deleted_printers(&self) -> Result<Vec<Printer>, DbError> {
        let rows = sqlx::query(&format!("SELECT {} FROM printers WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC", Self::PRINTER_COLUMNS))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|r| self.row_to_printer(r)).collect()
    }

    /// Soft-deletes a printer: sets `deleted_at` to now rather than
    /// removing the row, so it disappears from the dashboard and stops
    /// being polled immediately, but can still be restored for
    /// `DELETED_PRINTER_RETENTION_DAYS` days (`purge_deleted_printers`,
    /// below, removes it for real after that). Returns `Ok(false)`
    /// (nothing changed) if the printer doesn't exist or is already
    /// deleted, rather than erroring -- a double-click on "Delete" should
    /// be harmless. `deleted_by_username` is embedded directly in the
    /// logged message text (see that fn's own doc comment for why), not
    /// stored as its own column -- this app doesn't otherwise keep a
    /// structured audit trail, and one log line is enough to answer "who
    /// deleted this and when" without adding a new table for it.
    pub async fn soft_delete_printer(&self, id: i64, printer_name: &str, deleted_by_username: &str) -> Result<bool, DbError> {
        let now = now_string();
        let res = sqlx::query("UPDATE printers SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL").bind(&now).bind(id).execute(&self.pool).await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        let purge_by = (Utc::now() + chrono::Duration::days(DELETED_PRINTER_RETENTION_DAYS)).format("%Y-%m-%d").to_string();
        if let Err(e) = self
            .insert_log(&NewLogEntry {
                printer_id: Some(id),
                level: LogLevel::Warn,
                source: LogSource::Admin,
                message: format!(
                    "Printer '{printer_name}' (id {id}) deleted by {deleted_by_username} -- recoverable until it's \
                     permanently removed around {purge_by} ({DELETED_PRINTER_RETENTION_DAYS}-day grace period)"
                ),
            })
            .await
        {
            tracing::warn!("failed to log deletion of printer {id}: {e}");
        }
        Ok(true)
    }

    /// Restores a soft-deleted printer (clears `deleted_at`), putting it
    /// straight back into the dashboard and polling. Returns `Ok(false)`
    /// if the printer doesn't exist or wasn't deleted.
    pub async fn restore_printer(&self, id: i64, printer_name: &str, restored_by_username: &str) -> Result<bool, DbError> {
        let res = sqlx::query("UPDATE printers SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL").bind(id).execute(&self.pool).await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        if let Err(e) = self
            .insert_log(&NewLogEntry {
                printer_id: Some(id),
                level: LogLevel::Info,
                source: LogSource::Admin,
                message: format!("Printer '{printer_name}' (id {id}) restored by {restored_by_username}"),
            })
            .await
        {
            tracing::warn!("failed to log restore of printer {id}: {e}");
        }
        Ok(true)
    }

    /// Permanently removes every printer that's been soft-deleted for
    /// more than `DELETED_PRINTER_RETENTION_DAYS` days -- called once at
    /// the end of every `poll` run and hourly from `serve`, same pattern
    /// as `purge_old_logs`. For each one: logs the permanent removal
    /// first (naming the printer and when it was originally deleted,
    /// embedded in the message text so the record stays meaningful once
    /// the printer itself is gone), then deletes its dependent rows and
    /// the printer row itself in one transaction.
    ///
    /// The dependent-row deletes are explicit (`supply_levels` ->
    /// `poll_results` -> `printer_snmp_profiles`, plus nulling
    /// `event_logs.printer_id`) rather than relying on the `ON DELETE
    /// CASCADE`/`ON DELETE SET NULL` clauses already declared on those
    /// foreign keys in `migrations/sqlite/0001_init.sql` -- this app never
    /// runs `PRAGMA foreign_keys = ON` for its SQLite connections (SQLite
    /// defaults that off), so those clauses are enforced for real on
    /// MySQL's InnoDB but are decorative-only on SQLite. Since this is the
    /// first place anything in the app actually issues a hard `DELETE`
    /// against a `printers` row, relying on cascade behavior that's only
    /// guaranteed to fire on one of the two supported backends would have
    /// been a real, backend-dependent correctness bug -- deleting
    /// dependents explicitly works identically on both regardless.
    /// Returns the number of printers permanently removed.
    pub async fn purge_deleted_printers(&self) -> Result<u64, DbError> {
        let cutoff = (Utc::now() - chrono::Duration::days(DELETED_PRINTER_RETENTION_DAYS)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let rows = sqlx::query(&format!("SELECT {} FROM printers WHERE deleted_at IS NOT NULL AND deleted_at < ?", Self::PRINTER_COLUMNS))
            .bind(&cutoff)
            .fetch_all(&self.pool)
            .await?;
        let printers: Vec<Printer> = rows.iter().map(|r| self.row_to_printer(r)).collect::<Result<_, _>>()?;

        let mut removed = 0u64;
        for printer in printers {
            let deleted_at_str = printer.deleted_at.map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)).unwrap_or_default();
            if let Err(e) = self
                .insert_log(&NewLogEntry {
                    printer_id: Some(printer.id),
                    level: LogLevel::Warn,
                    source: LogSource::Admin,
                    message: format!(
                        "Printer '{}' (id {}) permanently removed -- was deleted on {deleted_at_str}, \
                         {DELETED_PRINTER_RETENTION_DAYS}-day grace period expired",
                        printer.name, printer.id
                    ),
                })
                .await
            {
                tracing::warn!("failed to log permanent removal of printer {}: {e}", printer.id);
            }

            let mut tx = self.pool.begin().await?;
            sqlx::query("DELETE FROM supply_levels WHERE poll_result_id IN (SELECT id FROM poll_results WHERE printer_id = ?)")
                .bind(printer.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM poll_results WHERE printer_id = ?").bind(printer.id).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM printer_snmp_profiles WHERE printer_id = ?").bind(printer.id).execute(&mut *tx).await?;
            sqlx::query("UPDATE event_logs SET printer_id = NULL WHERE printer_id = ?").bind(printer.id).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM printers WHERE id = ?").bind(printer.id).execute(&mut *tx).await?;
            tx.commit().await?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Just the ordered list of SNMP profile ids linked to one printer --
    /// no join, no secret decryption -- for pre-filling the edit-printer
    /// form's picker, where only the ids (to know which checkboxes start
    /// checked, and in what order) are needed, not the full decrypted
    /// profiles `list_snmp_profiles_for_printer` returns.
    pub async fn printer_snmp_profile_ids(&self, printer_id: i64) -> Result<Vec<i64>, DbError> {
        let rows = sqlx::query("SELECT snmp_profile_id FROM printer_snmp_profiles WHERE printer_id = ? ORDER BY priority ASC")
            .bind(printer_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|r| r.try_get::<i64, _>("snmp_profile_id").map_err(DbError::from)).collect()
    }

    /// The SNMP credential profiles configured for one printer, in the
    /// order they should be tried (lowest `priority` first). Used by
    /// `poll.rs` when polling a single printer on demand; `run_poll`'s bulk
    /// path uses `list_all_printer_snmp_links` instead to avoid one query
    /// per printer.
    pub async fn list_snmp_profiles_for_printer(&self, printer_id: i64) -> Result<Vec<SnmpCredentialProfile>, DbError> {
        let rows = sqlx::query(
            "SELECT scp.id, scp.name, scp.version, scp.community, scp.username, scp.auth_protocol, scp.auth_password, \
             scp.priv_protocol, scp.priv_password, scp.context_name, scp.context_engine_id, scp.created_at, scp.updated_at \
             FROM printer_snmp_profiles psp JOIN snmp_credential_profiles scp ON scp.id = psp.snmp_profile_id \
             WHERE psp.printer_id = ? ORDER BY psp.priority ASC",
        )
        .bind(printer_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| self.row_to_snmp_profile(r)).collect()
    }

    /// Every `(printer_id, snmp_profile_id, priority)` link in the fleet,
    /// ordered so that each printer's own rows are already in try order --
    /// `run_poll` groups this one query's result in-memory instead of
    /// querying per printer.
    pub async fn list_all_printer_snmp_links(&self) -> Result<Vec<(i64, i64, i64)>, DbError> {
        let rows = sqlx::query("SELECT printer_id, snmp_profile_id, priority FROM printer_snmp_profiles ORDER BY printer_id, priority")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| Ok((r.try_get::<i64, _>("printer_id")?, r.try_get::<i64, _>("snmp_profile_id")?, r.try_get::<i64, _>("priority")?)))
            .collect()
    }

    // -----------------------------------------------------------------
    // Poll results + supply levels
    // -----------------------------------------------------------------

    fn row_to_poll_result(&self, r: &sqlx::any::AnyRow) -> Result<PollResult, DbError> {
        let raw_snmp = long_text(r, "raw_snmp")?;
        let raw_ipp = long_text(r, "raw_ipp")?;
        Ok(PollResult {
            id: r.try_get::<i64, _>("id")?,
            printer_id: r.try_get::<i64, _>("printer_id")?,
            polled_at: parse_ts(&r.try_get::<String, _>("polled_at")?)?,
            online: r.try_get::<i64, _>("online")? != 0,
            connectivity_method: ConnectivityMethodChoice::from_str(&r.try_get::<String, _>("connectivity_method")?),
            connectivity_detail: r.try_get::<String, _>("connectivity_detail")?,
            snmp_attempted: r.try_get::<i64, _>("snmp_attempted")? != 0,
            snmp_success: r.try_get::<i64, _>("snmp_success")? != 0,
            snmp_error: long_text(r, "snmp_error")?.unwrap_or_default(),
            ipp_attempted: r.try_get::<i64, _>("ipp_attempted")? != 0,
            ipp_success: r.try_get::<i64, _>("ipp_success")? != 0,
            ipp_error: long_text(r, "ipp_error")?.unwrap_or_default(),
            status_code: r.try_get::<String, _>("status_code")?,
            status_message: r.try_get::<String, _>("status_message")?,
            raw_snmp: raw_snmp.and_then(|s| serde_json::from_str(&s).ok()),
            raw_ipp: raw_ipp.and_then(|s| serde_json::from_str(&s).ok()),
            duration_ms: r.try_get::<Option<i64>, _>("duration_ms")?,
        })
    }

    const POLL_RESULT_COLUMNS: &'static str = "id, printer_id, polled_at, online, connectivity_method, \
         connectivity_detail, snmp_attempted, snmp_success, snmp_error, ipp_attempted, ipp_success, ipp_error, \
         status_code, status_message, raw_snmp, raw_ipp, duration_ms";

    fn row_to_supply_level(r: &sqlx::any::AnyRow) -> Result<SupplyLevel, DbError> {
        Ok(SupplyLevel {
            id: r.try_get::<i64, _>("id")?,
            poll_result_id: r.try_get::<i64, _>("poll_result_id")?,
            index: r.try_get::<i64, _>("idx")? as i32,
            source: r.try_get::<String, _>("source")?,
            name: r.try_get::<String, _>("name")?,
            colorant: r.try_get::<String, _>("colorant")?,
            current_level: r.try_get::<Option<i64>, _>("current_level")?,
            max_capacity: r.try_get::<Option<i64>, _>("max_capacity")?,
            level_percent: r.try_get::<Option<f64>, _>("level_percent")?,
            unit: r.try_get::<String, _>("unit")?,
        })
    }

    /// Inserts one poll result and its supply-level rows atomically.
    /// Mirrors `Command._save_result` in `poll_printers.py`.
    pub async fn insert_poll_result_with_supplies(
        &self,
        new: &NewPollResult,
        supplies: &[NewSupplyLevel],
    ) -> Result<i64, DbError> {
        let polled_at = now_string();
        let raw_snmp_json = new.raw_snmp.as_ref().map(|v| serde_json::to_string(v)).transpose().ok().flatten();
        let raw_ipp_json = new.raw_ipp.as_ref().map(|v| serde_json::to_string(v)).transpose().ok().flatten();

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO poll_results \
             (printer_id, polled_at, online, connectivity_method, connectivity_detail, snmp_attempted, \
              snmp_success, snmp_error, ipp_attempted, ipp_success, ipp_error, status_code, status_message, \
              raw_snmp, raw_ipp, duration_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new.printer_id)
        .bind(&polled_at)
        .bind(bool_to_i64(new.online))
        .bind(new.connectivity_method.as_str())
        .bind(new.connectivity_detail.chars().take(255).collect::<String>())
        .bind(bool_to_i64(new.snmp_attempted))
        .bind(bool_to_i64(new.snmp_success))
        .bind(&new.snmp_error)
        .bind(bool_to_i64(new.ipp_attempted))
        .bind(bool_to_i64(new.ipp_success))
        .bind(&new.ipp_error)
        .bind(&new.status_code)
        .bind(&new.status_message)
        .bind(&raw_snmp_json)
        .bind(&raw_ipp_json)
        .bind(new.duration_ms)
        .execute(&mut *tx)
        .await?;
        let poll_id = self.last_insert_id(&mut tx).await?;

        for (i, s) in supplies.iter().enumerate() {
            let name: String = s.name.chars().take(150).collect();
            let colorant: String = s.colorant.chars().take(50).collect();
            let unit: String = s.unit.chars().take(50).collect();
            let index = if s.index >= 0 { s.index } else { i as i32 };
            sqlx::query(
                "INSERT INTO supply_levels \
                 (poll_result_id, idx, source, name, colorant, current_level, max_capacity, level_percent, unit) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(poll_id)
            .bind(index as i64)
            .bind(&s.source)
            .bind(&name)
            .bind(&colorant)
            .bind(s.current_level)
            .bind(s.max_capacity)
            .bind(s.level_percent())
            .bind(&unit)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(poll_id)
    }

    /// One row per printer: its single most recent `PollResult`, if any.
    /// Equivalent to the Django version's `Subquery(OuterRef(...))`
    /// correlated-subquery annotation.
    pub async fn latest_polls_by_printer(&self) -> Result<HashMap<i64, PollResult>, DbError> {
        // Every column is qualified with `pr.` -- the joined `latest`
        // subquery also has a `printer_id` column, so leaving any column
        // unqualified would make it an ambiguous reference.
        let sql = "SELECT pr.id, pr.printer_id, pr.polled_at, pr.online, pr.connectivity_method, \
             pr.connectivity_detail, pr.snmp_attempted, pr.snmp_success, pr.snmp_error, pr.ipp_attempted, \
             pr.ipp_success, pr.ipp_error, pr.status_code, pr.status_message, pr.raw_snmp, pr.raw_ipp, \
             pr.duration_ms \
             FROM poll_results pr \
             INNER JOIN (SELECT printer_id, MAX(polled_at) AS max_polled_at FROM poll_results GROUP BY printer_id) latest \
             ON pr.printer_id = latest.printer_id AND pr.polled_at = latest.max_polled_at";
        let rows = sqlx::query(sql).fetch_all(&self.pool).await?;
        let mut out = HashMap::new();
        for r in &rows {
            let poll = self.row_to_poll_result(r)?;
            out.insert(poll.printer_id, poll);
        }
        Ok(out)
    }

    /// Supply rows below `threshold`% from the *latest* poll of each
    /// printer in `latest_poll_ids`, worst first.
    pub async fn low_supplies(&self, latest_poll_ids: &[i64], threshold: f64) -> Result<Vec<SupplyLevel>, DbError> {
        if latest_poll_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT id, poll_result_id, idx, source, name, colorant, current_level, max_capacity, level_percent, unit \
             FROM supply_levels \
             WHERE poll_result_id IN ({}) AND level_percent IS NOT NULL AND level_percent < ? \
             ORDER BY level_percent ASC",
            placeholders(latest_poll_ids.len())
        );
        let mut query = sqlx::query(&sql);
        for id in latest_poll_ids {
            query = query.bind(*id);
        }
        query = query.bind(threshold);
        let rows = query.fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_supply_level).collect()
    }

    /// All (non-null) supply levels from the given polls, for computing the
    /// current worst-reading-per-printer snapshot in-process (mirrors the
    /// Django view doing the same grouping in Python rather than SQL).
    pub async fn supply_levels_for_polls(&self, poll_ids: &[i64]) -> Result<Vec<SupplyLevel>, DbError> {
        if poll_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT id, poll_result_id, idx, source, name, colorant, current_level, max_capacity, level_percent, unit \
             FROM supply_levels WHERE poll_result_id IN ({}) AND level_percent IS NOT NULL",
            placeholders(poll_ids.len())
        );
        let mut query = sqlx::query(&sql);
        for id in poll_ids {
            query = query.bind(*id);
        }
        let rows = query.fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_supply_level).collect()
    }

    /// Fleet-wide daily uptime percentage over the trailing window: one
    /// `(day, total_polls, online_polls)` tuple per calendar day that had
    /// at least one poll. `since` is an inclusive lower bound.
    pub async fn daily_uptime_trend(&self, since: DateTime<Utc>) -> Result<Vec<(String, i64, i64)>, DbError> {
        let since_str = since.to_rfc3339_opts(SecondsFormat::Millis, true);
        // `polled_at` is fixed-width RFC 3339 text, so its first 10
        // characters are always the `YYYY-MM-DD` calendar day -- portable
        // across SQLite and MySQL, both of which support SUBSTR.
        let rows = sqlx::query(
            "SELECT SUBSTR(polled_at, 1, 10) AS day, COUNT(*) AS total, \
             COUNT(CASE WHEN online = 1 THEN 1 END) AS online_count \
             FROM poll_results WHERE polled_at >= ? GROUP BY day ORDER BY day",
        )
        .bind(&since_str)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get::<String, _>("day")?,
                    r.try_get::<i64, _>("total")?,
                    r.try_get::<i64, _>("online_count")?,
                ))
            })
            .collect()
    }

    pub async fn printer_poll_history(&self, printer_id: i64, limit: i64) -> Result<Vec<PollResult>, DbError> {
        let sql = format!(
            "SELECT {} FROM poll_results WHERE printer_id = ? ORDER BY polled_at DESC LIMIT ?",
            Self::POLL_RESULT_COLUMNS
        );
        let rows = sqlx::query(&sql).bind(printer_id).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(|r| self.row_to_poll_result(r)).collect()
    }

    /// The newest poll in which the printer answered over SNMP or IPP, so its
    /// last known details can be shown even while it's offline.
    pub async fn last_answered_poll(&self, printer_id: i64) -> Result<Option<PollResult>, DbError> {
        let sql = format!(
            "SELECT {} FROM poll_results WHERE printer_id = ? AND (raw_snmp IS NOT NULL OR raw_ipp IS NOT NULL) \
             ORDER BY polled_at DESC LIMIT 1",
            Self::POLL_RESULT_COLUMNS
        );
        let row = sqlx::query(&sql).bind(printer_id).fetch_optional(&self.pool).await?;
        row.map(|r| self.row_to_poll_result(&r)).transpose()
    }

    /// `(polled_at, SupplyLevel)` pairs for every non-null supply reading on
    /// this printer -- the report page's per-supply trend
    /// chart is built by aligning these onto one shared timeline (done in
    /// the web layer, matching `printer_report`'s Python code).
    /// The newest `limit` readings, newest first.
    pub async fn supply_time_series(&self, printer_id: i64, limit: i64) -> Result<Vec<(DateTime<Utc>, SupplyLevel)>, DbError> {
        let rows = sqlx::query(
            "SELECT s.id AS s_id, s.poll_result_id AS s_poll_result_id, s.idx AS s_idx, s.source AS s_source, \
             s.name AS s_name, s.colorant AS s_colorant, s.current_level AS s_current_level, \
             s.max_capacity AS s_max_capacity, s.level_percent AS s_level_percent, s.unit AS s_unit, \
             p.polled_at AS p_polled_at \
             FROM supply_levels s \
             JOIN poll_results p ON p.id = s.poll_result_id \
             WHERE p.printer_id = ? AND s.level_percent IS NOT NULL \
             ORDER BY p.polled_at DESC LIMIT ?",
        )
        .bind(printer_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let polled_at = parse_ts(&r.try_get::<String, _>("p_polled_at")?)?;
                let supply = SupplyLevel {
                    id: r.try_get::<i64, _>("s_id")?,
                    poll_result_id: r.try_get::<i64, _>("s_poll_result_id")?,
                    index: r.try_get::<i64, _>("s_idx")? as i32,
                    source: r.try_get::<String, _>("s_source")?,
                    name: r.try_get::<String, _>("s_name")?,
                    colorant: r.try_get::<String, _>("s_colorant")?,
                    current_level: r.try_get::<Option<i64>, _>("s_current_level")?,
                    max_capacity: r.try_get::<Option<i64>, _>("s_max_capacity")?,
                    level_percent: r.try_get::<Option<f64>, _>("s_level_percent")?,
                    unit: r.try_get::<String, _>("s_unit")?,
                };
                Ok((polled_at, supply))
            })
            .collect()
    }

    /// Supply rows for a batch of poll results (used by the CSV export,
    /// which needs every supply per poll rather than just the non-null
    /// `level_percent` ones).
    pub async fn supplies_for_poll_ids(&self, poll_ids: &[i64]) -> Result<HashMap<i64, Vec<SupplyLevel>>, DbError> {
        let mut out = HashMap::new();
        if poll_ids.is_empty() {
            return Ok(out);
        }
        let sql = format!(
            "SELECT id, poll_result_id, idx, source, name, colorant, current_level, max_capacity, level_percent, unit \
             FROM supply_levels WHERE poll_result_id IN ({}) ORDER BY idx",
            placeholders(poll_ids.len())
        );
        let mut query = sqlx::query(&sql);
        for id in poll_ids {
            query = query.bind(*id);
        }
        let rows = query.fetch_all(&self.pool).await?;
        for r in &rows {
            let s = Self::row_to_supply_level(r)?;
            out.entry(s.poll_result_id).or_insert_with(Vec::new).push(s);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------
    // Event logs + settings (admin-viewable SNMP/IPP activity log, with a
    // configurable retention period -- see models.rs's LogLevel/LogSource).
    // -----------------------------------------------------------------

    fn row_to_log_entry(r: &sqlx::any::AnyRow) -> Result<LogEntry, DbError> {
        Ok(LogEntry {
            id: r.try_get::<i64, _>("id")?,
            created_at: parse_ts(&r.try_get::<String, _>("created_at")?)?,
            level: LogLevel::from_str(&r.try_get::<String, _>("level")?),
            source: LogSource::from_str(&r.try_get::<String, _>("source")?),
            printer_id: r.try_get::<Option<i64>, _>("printer_id")?,
            printer_name: r.try_get::<Option<String>, _>("printer_name")?,
            message: long_text(r, "message")?.unwrap_or_default(),
        })
    }

    pub async fn insert_log(&self, entry: &NewLogEntry) -> Result<i64, DbError> {
        let created_at = now_string();
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO event_logs (created_at, level, source, printer_id, message) VALUES (?, ?, ?, ?, ?)")
            .bind(&created_at)
            .bind(entry.level.as_str())
            .bind(entry.source.as_str())
            .bind(entry.printer_id)
            .bind(entry.message.chars().take(4000).collect::<String>())
            .execute(&mut *tx)
            .await?;
        let id = self.last_insert_id(&mut tx).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Inserts several log lines one at a time (sequentially, same
    /// connection pool as everything else -- there's no bulk-insert
    /// helper in `sqlx`'s `Any` driver). Called from the main polling loop
    /// -- see `poll.rs`'s module doc comment on why DB writes stay off the
    /// concurrent per-printer tasks.
    pub async fn insert_logs(&self, entries: &[NewLogEntry]) -> Result<(), DbError> {
        for entry in entries {
            self.insert_log(entry).await?;
        }
        Ok(())
    }

    /// Builds the shared `WHERE`/bind-value plumbing for the two log
    /// listing queries below (they differ only in sort order and which
    /// side of `id` they filter on).
    fn log_query_clauses(printer_id: Option<i64>, min_level: Option<LogLevel>) -> (Vec<String>, Vec<i64>) {
        let mut clauses = Vec::new();
        let mut int_binds = Vec::new();
        if let Some(pid) = printer_id {
            clauses.push("l.printer_id = ?".to_string());
            int_binds.push(pid);
        }
        if let Some(lvl) = min_level {
            let names = lvl.at_or_above();
            clauses.push(format!("l.level IN ({})", placeholders(names.len())));
        }
        (clauses, int_binds)
    }

    const LOG_SELECT: &'static str = "SELECT l.id, l.created_at, l.level, l.source, l.printer_id, p.name AS printer_name, l.message \
         FROM event_logs l LEFT JOIN printers p ON p.id = l.printer_id";

    /// The most recent `limit` log lines matching the filters, returned in
    /// chronological (oldest-first) order for display as a tail.
    pub async fn list_recent_logs(&self, printer_id: Option<i64>, min_level: Option<LogLevel>, limit: i64) -> Result<Vec<LogEntry>, DbError> {
        let (clauses, int_binds) = Self::log_query_clauses(printer_id, min_level);
        let level_names = min_level.map(|l| l.at_or_above());
        let mut sql = Self::LOG_SELECT.to_string();
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY l.id DESC LIMIT ?");

        let mut query = sqlx::query(&sql);
        for v in &int_binds {
            query = query.bind(v);
        }
        if let Some(names) = &level_names {
            for n in *names {
                query = query.bind(*n);
            }
        }
        query = query.bind(limit);

        let rows = query.fetch_all(&self.pool).await?;
        let mut out: Vec<LogEntry> = rows.iter().map(Self::row_to_log_entry).collect::<Result<_, _>>()?;
        out.reverse(); // was newest-first (for LIMIT); display wants oldest-first
        Ok(out)
    }

    /// Log lines with `id > after_id` matching the filters, oldest first --
    /// what the live-tail SSE endpoint polls with on each tick.
    pub async fn list_logs_after(&self, after_id: i64, printer_id: Option<i64>, min_level: Option<LogLevel>, limit: i64) -> Result<Vec<LogEntry>, DbError> {
        let (mut clauses, int_binds) = Self::log_query_clauses(printer_id, min_level);
        let level_names = min_level.map(|l| l.at_or_above());
        clauses.push("l.id > ?".to_string());
        let mut sql = Self::LOG_SELECT.to_string();
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
        sql.push_str(" ORDER BY l.id ASC LIMIT ?");

        let mut query = sqlx::query(&sql);
        for v in &int_binds {
            query = query.bind(v);
        }
        if let Some(names) = &level_names {
            for n in *names {
                query = query.bind(*n);
            }
        }
        query = query.bind(after_id).bind(limit);

        let rows = query.fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_log_entry).collect()
    }

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>, DbError> {
        let row = sqlx::query("SELECT value FROM app_settings WHERE setting_key = ?").bind(key).fetch_optional(&self.pool).await?;
        row.map(|r| r.try_get::<String, _>("value")).transpose().map_err(DbError::from)
    }

    /// Upsert without relying on either backend's own "ON CONFLICT"/"ON
    /// DUPLICATE KEY" syntax (which differ): try `UPDATE` first, `INSERT`
    /// only if that touched no rows.
    pub async fn set_setting(&self, key: &str, value: &str) -> Result<(), DbError> {
        let res = sqlx::query("UPDATE app_settings SET value = ? WHERE setting_key = ?").bind(value).bind(key).execute(&self.pool).await?;
        if res.rows_affected() == 0 {
            sqlx::query("INSERT INTO app_settings (setting_key, value) VALUES (?, ?)").bind(key).bind(value).execute(&self.pool).await?;
        }
        Ok(())
    }

    /// How many days of event logs to keep, 0 meaning "forever" -- falls
    /// back to `DEFAULT_LOG_RETENTION_DAYS` until an admin sets this on the
    /// Logs page.
    pub async fn log_retention_days(&self) -> Result<i64, DbError> {
        match self.get_setting("log_retention_days").await? {
            Some(s) => Ok(s.trim().parse().unwrap_or(DEFAULT_LOG_RETENTION_DAYS)),
            None => Ok(DEFAULT_LOG_RETENTION_DAYS),
        }
    }

    pub async fn set_log_retention_days(&self, days: i64) -> Result<(), DbError> {
        self.set_setting("log_retention_days", &days.to_string()).await
    }

    /// The SNMPv2c community used for printers that have no credential
    /// profile of their own, if a manager has set one.
    pub async fn default_snmp_community(&self) -> Result<Option<String>, DbError> {
        let Some(stored) = self.get_setting(DEFAULT_COMMUNITY_KEY).await?.filter(|s| !s.is_empty()) else { return Ok(None) };
        Ok(Some(crypto::decrypt_value(&stored, &self.encryption_key)?))
    }

    /// Whether there is one, without needing to decrypt it.
    pub async fn has_default_snmp_community(&self) -> Result<bool, DbError> {
        Ok(self.get_setting(DEFAULT_COMMUNITY_KEY).await?.is_some_and(|s| !s.is_empty()))
    }

    pub async fn set_default_snmp_community(&self, community: Option<&str>) -> Result<(), DbError> {
        let stored = match community {
            Some(c) => crypto::encrypt_value(c, &self.encryption_key)?,
            None => String::new(),
        };
        self.set_setting(DEFAULT_COMMUNITY_KEY, &stored).await
    }

    /// Minutes between automatic scans of the whole fleet; 0 means off.
    pub async fn poll_interval_minutes(&self) -> Result<i64, DbError> {
        Ok(self.get_setting(POLL_INTERVAL_KEY).await?.and_then(|s| s.trim().parse().ok()).unwrap_or(DEFAULT_POLL_INTERVAL_MINUTES))
    }

    pub async fn set_poll_interval_minutes(&self, minutes: i64) -> Result<(), DbError> {
        self.set_setting(POLL_INTERVAL_KEY, &minutes.to_string()).await
    }

    /// When the last automatic scan started, if there has been one.
    pub async fn last_scheduled_poll(&self) -> Result<Option<DateTime<Utc>>, DbError> {
        Ok(self.get_setting(LAST_SCHEDULED_POLL_KEY).await?.and_then(|s| parse_ts(&s).ok()))
    }

    /// Returns true if an automatic scan is due, recording its start time.
    /// The time lives in the database so that restarting `serve` doesn't
    /// trigger an extra scan, and it's swapped atomically so that two `serve`
    /// processes sharing one database never both run the same scan.
    pub async fn claim_scheduled_poll(&self) -> Result<bool, DbError> {
        let interval = self.poll_interval_minutes().await?;
        if interval <= 0 {
            return Ok(false);
        }
        let now = Utc::now();
        let now_str = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        let Some(previous) = self.get_setting(LAST_SCHEDULED_POLL_KEY).await? else {
            let inserted = sqlx::query("INSERT INTO app_settings (setting_key, value) VALUES (?, ?)")
                .bind(LAST_SCHEDULED_POLL_KEY)
                .bind(&now_str)
                .execute(&self.pool)
                .await;
            return match inserted {
                Ok(_) => Ok(true),
                Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(false),
                Err(e) => Err(e.into()),
            };
        };
        // An unreadable or future time (the clock was set back) counts as
        // due, rather than stopping scans until the clock catches up.
        let due = match parse_ts(&previous) {
            Ok(last) => last > now || now - last >= chrono::Duration::minutes(interval),
            Err(_) => true,
        };
        if !due {
            return Ok(false);
        }
        let res = sqlx::query("UPDATE app_settings SET value = ? WHERE setting_key = ? AND value = ?")
            .bind(&now_str)
            .bind(LAST_SCHEDULED_POLL_KEY)
            .bind(&previous)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    // -----------------------------------------------------------------
    // Sites (see discover.rs)
    // -----------------------------------------------------------------

    pub async fn site_scans_enabled(&self) -> Result<bool, DbError> {
        Ok(self.get_setting(SITE_SCANS_ENABLED_KEY).await?.as_deref() != Some("0"))
    }

    pub async fn site_scan_interval_hours(&self) -> Result<i64, DbError> {
        let saved = self.get_setting(SITE_SCAN_INTERVAL_KEY).await?.and_then(|s| s.parse().ok());
        Ok(saved.unwrap_or(DEFAULT_SITE_SCAN_INTERVAL_HOURS))
    }

    pub async fn set_site_scan_settings(&self, enabled: bool, interval_hours: i64) -> Result<(), DbError> {
        self.set_setting(SITE_SCANS_ENABLED_KEY, if enabled { "1" } else { "0" }).await?;
        self.set_setting(SITE_SCAN_INTERVAL_KEY, &interval_hours.to_string()).await
    }

    fn row_to_site(&self, r: &sqlx::any::AnyRow) -> Result<Site, DbError> {
        let started: Option<String> = r.try_get("last_scan_started_at")?;
        Ok(Site {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            subnets: r.try_get("subnets")?,
            scan_enabled: r.try_get::<i64, _>("scan_enabled")? != 0,
            slow_scan: r.try_get::<i64, _>("slow_scan")? != 0,
            ipp_only: r.try_get::<i64, _>("ipp_only")? != 0,
            snmp_profile_id: r.try_get("snmp_profile_id")?,
            last_scan_started_at: started.and_then(|s| parse_ts(&s).ok()),
            last_result: r.try_get("last_result")?,
        })
    }

    const SITE_COLUMNS: &'static str = "id, name, subnets, scan_enabled, slow_scan, ipp_only, snmp_profile_id, last_scan_started_at, last_result";

    pub async fn list_sites(&self) -> Result<Vec<Site>, DbError> {
        let sql = format!("SELECT {} FROM sites ORDER BY LOWER(name), id", Self::SITE_COLUMNS);
        sqlx::query(&sql).fetch_all(&self.pool).await?.iter().map(|r| self.row_to_site(r)).collect()
    }

    pub async fn get_site(&self, id: i64) -> Result<Option<Site>, DbError> {
        let sql = format!("SELECT {} FROM sites WHERE id = ?", Self::SITE_COLUMNS);
        sqlx::query(&sql).bind(id).fetch_optional(&self.pool).await?.map(|r| self.row_to_site(&r)).transpose()
    }

    pub async fn create_site(&self, input: &SiteInput) -> Result<i64, DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO sites (name, subnets, scan_enabled, slow_scan, ipp_only, snmp_profile_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&input.name)
            .bind(&input.subnets)
            .bind(bool_to_i64(input.scan_enabled))
            .bind(bool_to_i64(input.slow_scan))
            .bind(bool_to_i64(input.ipp_only))
            .bind(input.snmp_profile_id)
            .bind(now_string())
            .execute(&mut *tx)
            .await?;
        let id = self.last_insert_id(&mut tx).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn update_site(&self, id: i64, input: &SiteInput) -> Result<(), DbError> {
        sqlx::query("UPDATE sites SET name = ?, subnets = ?, scan_enabled = ?, slow_scan = ?, ipp_only = ?, snmp_profile_id = ? WHERE id = ?")
            .bind(&input.name)
            .bind(&input.subnets)
            .bind(bool_to_i64(input.scan_enabled))
            .bind(bool_to_i64(input.slow_scan))
            .bind(bool_to_i64(input.ipp_only))
            .bind(input.snmp_profile_id)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_site_scan_enabled(&self, id: i64, enabled: bool) -> Result<(), DbError> {
        sqlx::query("UPDATE sites SET scan_enabled = ? WHERE id = ?").bind(bool_to_i64(enabled)).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn list_folders(&self) -> Result<Vec<Folder>, DbError> {
        let rows = sqlx::query("SELECT id, site_id, parent_id, name FROM site_folders").fetch_all(&self.pool).await?;
        rows.iter()
            .map(|r| {
                Ok(Folder {
                    id: r.try_get::<i64, _>("id")?,
                    site_id: r.try_get::<i64, _>("site_id")?,
                    parent_id: r.try_get::<Option<i64>, _>("parent_id")?,
                    name: r.try_get::<String, _>("name")?,
                })
            })
            .collect()
    }

    pub async fn create_folder(&self, site_id: i64, parent_id: Option<i64>, name: &str) -> Result<(), DbError> {
        sqlx::query("INSERT INTO site_folders (site_id, parent_id, name) VALUES (?, ?, ?)")
            .bind(site_id)
            .bind(parent_id)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn rename_folder(&self, id: i64, name: &str) -> Result<(), DbError> {
        sqlx::query("UPDATE site_folders SET name = ? WHERE id = ?").bind(name).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// Deletes a folder. What was in it moves up to where the folder was.
    pub async fn delete_folder(&self, folder: &Folder) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        for sql in ["UPDATE site_folders SET parent_id = ? WHERE parent_id = ?", "UPDATE printers SET folder_id = ? WHERE folder_id = ?"] {
            sqlx::query(sql).bind(folder.parent_id).bind(folder.id).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM site_folders WHERE id = ?").bind(folder.id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn move_printer(&self, id: i64, place: Place) -> Result<(), DbError> {
        sqlx::query("UPDATE printers SET site_id = ?, folder_id = ?, updated_at = ? WHERE id = ?")
            .bind(place.site_id)
            .bind(place.folder_id)
            .bind(now_string())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Lists a printer under a site, unless it's already under one.
    pub async fn put_printer_in_site(&self, printer_id: i64, site_id: i64) -> Result<bool, DbError> {
        let res = sqlx::query("UPDATE printers SET site_id = ?, folder_id = NULL WHERE id = ? AND site_id IS NULL")
            .bind(site_id)
            .bind(printer_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Deletes a site and its list of found printers, but not the printers
    /// already added from it.
    pub async fn delete_site(&self, id: i64) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM discovered_printers WHERE site_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM site_folders WHERE site_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE printers SET site_id = NULL, folder_id = NULL WHERE site_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM sites WHERE id = ?").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Whether scans are on both for this site and overall.
    pub async fn site_scan_allowed(&self, id: i64) -> Result<bool, DbError> {
        Ok(self.site_scans_enabled().await? && self.get_site(id).await?.is_some_and(|s| s.scan_enabled))
    }

    /// Returns a site that's due for a scan, if any, recording the start
    /// time atomically (see `claim_scheduled_poll`). New sites are due at once.
    pub async fn claim_due_site_scan(&self) -> Result<Option<Site>, DbError> {
        if !self.site_scans_enabled().await? {
            return Ok(None);
        }
        let interval = chrono::Duration::hours(self.site_scan_interval_hours().await?);
        let now = Utc::now();
        for site in self.list_sites().await? {
            let due = site.last_scan_started_at.map_or(true, |last| last > now || now - last >= interval);
            if site.scan_enabled && due && self.start_site_scan(&site).await? {
                return Ok(Some(site));
            }
        }
        Ok(None)
    }

    /// Returns false if another process started one since `site` was read.
    pub async fn start_site_scan(&self, site: &Site) -> Result<bool, DbError> {
        let previous = site.last_scan_started_at.map(|t| t.to_rfc3339_opts(SecondsFormat::Millis, true)).unwrap_or_default();
        let res = sqlx::query("UPDATE sites SET last_scan_started_at = ? WHERE id = ? AND COALESCE(last_scan_started_at, '') = ?")
            .bind(now_string())
            .bind(site.id)
            .bind(previous)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn finish_site_scan(&self, id: i64, result: &str) -> Result<(), DbError> {
        sqlx::query("UPDATE sites SET last_result = ? WHERE id = ?").bind(result).bind(id).execute(&self.pool).await?;
        let cutoff = (Utc::now() - chrono::Duration::days(DISCOVERED_RETENTION_DAYS)).to_rfc3339_opts(SecondsFormat::Millis, true);
        sqlx::query("DELETE FROM discovered_printers WHERE site_id = ? AND last_seen_at < ?").bind(id).bind(cutoff).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn save_discovered_printer(&self, site_id: i64, f: &Found) -> Result<(), DbError> {
        let ip = f.ip.to_string();
        let (protocol, path, tls) = match &f.ipp {
            Some(e) => ("ipp", e.path.as_str(), e.use_tls),
            None => ("snmp", "/ipp/print", false),
        };
        let res = sqlx::query(
            "UPDATE discovered_printers SET protocol = ?, ipp_path = ?, ipp_use_tls = ?, model = ?, serial = ?, last_seen_at = ? \
             WHERE site_id = ? AND ip_address = ?",
        )
        .bind(protocol)
        .bind(path)
        .bind(bool_to_i64(tls))
        .bind(&f.model)
        .bind(&f.serial)
        .bind(now_string())
        .bind(site_id)
        .bind(&ip)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO discovered_printers (protocol, ipp_path, ipp_use_tls, model, serial, last_seen_at, site_id, ip_address) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(protocol)
            .bind(path)
            .bind(bool_to_i64(tls))
            .bind(&f.model)
            .bind(&f.serial)
            .bind(now_string())
            .bind(site_id)
            .bind(&ip)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn list_discovered_printers(&self, site_id: i64) -> Result<Vec<DiscoveredPrinter>, DbError> {
        let rows = sqlx::query(
            "SELECT id, ip_address, protocol, ipp_path, ipp_use_tls, model, serial, last_seen_at \
             FROM discovered_printers WHERE site_id = ?",
        )
        .bind(site_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(DiscoveredPrinter {
                    id: r.try_get("id")?,
                    ip_address: r.try_get("ip_address")?,
                    protocol: r.try_get("protocol")?,
                    ipp_path: r.try_get("ipp_path")?,
                    ipp_use_tls: r.try_get::<i64, _>("ipp_use_tls")? != 0,
                    model: r.try_get("model")?,
                    serial: r.try_get("serial")?,
                    last_seen_at: parse_ts(&r.try_get::<String, _>("last_seen_at")?)?,
                })
            })
            .collect()
    }

    pub async fn delete_discovered_printer(&self, id: i64) -> Result<(), DbError> {
        sqlx::query("DELETE FROM discovered_printers WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// Deletes `event_logs` rows older than the configured retention
    /// period. A no-op (returns `Ok(0)`) when retention is set to 0
    /// ("forever"). Called periodically from the `serve` process (see
    /// `server.rs`) and once at the end of every `poll` run.
    pub async fn purge_old_logs(&self) -> Result<u64, DbError> {
        let days = self.log_retention_days().await?;
        if days <= 0 {
            return Ok(0);
        }
        let cutoff = (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let res = sqlx::query("DELETE FROM event_logs WHERE created_at < ?").bind(&cutoff).execute(&self.pool).await?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh SQLite path must be created, migrated, and survive the
    /// migrations being re-run on the next startup.
    #[tokio::test]
    async fn fresh_sqlite_database_is_created_and_migrations_are_repeatable() {
        let path = std::env::temp_dir().join(format!("printer_monitor_test_{}.db", rand::random::<u64>()));
        let url = format!("sqlite://{}", path.display());
        let first = Db::connect(&url, String::new()).await.unwrap();
        first.create_user("alice", "hash", Role::Manager).await.unwrap();
        first.pool.close().await;
        let second = Db::connect(&url, String::new()).await.unwrap();
        assert_eq!(second.get_user_by_username("alice").await.unwrap().unwrap().username, "alice");
        assert!(second.list_printers(true, None).await.unwrap().is_empty());
        second.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn changing_users_keeps_a_manager_and_ends_sessions() {
        let path = std::env::temp_dir().join(format!("printer_monitor_test_{}.db", rand::random::<u64>()));
        let db = Db::connect(&format!("sqlite://{}", path.display()), String::new()).await.unwrap();
        let ann = db.create_user("ann", "hash", Role::Manager).await.unwrap();
        let bob = db.create_user("bob", "hash", Role::Viewer).await.unwrap();

        assert!(matches!(db.update_user(ann, "ann", Role::Viewer, None).await.unwrap(), UserUpdate::LastManager));
        assert_eq!(db.get_user_by_id(ann).await.unwrap().unwrap().role, Role::Manager, "rolled back");
        assert!(db.update_user(bob, "ann", Role::Viewer, None).await.err().unwrap().is_duplicate());

        assert!(matches!(db.update_user(bob, "rob", Role::Manager, None).await.unwrap(), UserUpdate::Saved));
        assert!(matches!(db.update_user(ann, "ann", Role::Viewer, Some("new")).await.unwrap(), UserUpdate::Saved));
        let (ann, rob) = (db.get_user_by_id(ann).await.unwrap().unwrap(), db.get_user_by_id(bob).await.unwrap().unwrap());
        assert_eq!((ann.role, ann.password_hash.as_str(), ann.session_version), (Role::Viewer, "new", 1));
        assert_eq!((rob.username.as_str(), rob.password_hash.as_str(), rob.session_version), ("rob", "hash", 0));

        assert!(!db.delete_user(rob.id).await.unwrap(), "the only manager");
        assert!(db.get_user_by_id(rob.id).await.unwrap().is_some(), "rolled back");
        assert!(db.delete_user(ann.id).await.unwrap());
        assert!(db.get_user_by_id(ann.id).await.unwrap().is_none());
        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn scheduled_polls_follow_the_configured_interval() {
        let path = std::env::temp_dir().join(format!("printer_monitor_test_{}.db", rand::random::<u64>()));
        let db = Db::connect(&format!("sqlite://{}", path.display()), String::new()).await.unwrap();
        let minutes_ago =
            |m: i64| (Utc::now() - chrono::Duration::minutes(m)).to_rfc3339_opts(SecondsFormat::Millis, true);

        assert!(db.claim_scheduled_poll().await.unwrap(), "first ever scan is due at once");
        assert!(!db.claim_scheduled_poll().await.unwrap(), "just ran");

        db.set_setting(LAST_SCHEDULED_POLL_KEY, &minutes_ago(20)).await.unwrap();
        db.set_poll_interval_minutes(30).await.unwrap();
        assert!(!db.claim_scheduled_poll().await.unwrap(), "20 of 30 minutes elapsed");
        db.set_poll_interval_minutes(15).await.unwrap();
        assert!(db.claim_scheduled_poll().await.unwrap(), "shortening the interval applies immediately");

        db.set_setting(LAST_SCHEDULED_POLL_KEY, &minutes_ago(9999)).await.unwrap();
        db.set_poll_interval_minutes(0).await.unwrap();
        assert!(!db.claim_scheduled_poll().await.unwrap(), "0 turns scans off");

        db.set_poll_interval_minutes(5).await.unwrap();
        db.set_setting(LAST_SCHEDULED_POLL_KEY, &minutes_ago(-60)).await.unwrap();
        assert!(db.claim_scheduled_poll().await.unwrap(), "clock set back");

        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn default_community_is_encrypted_and_can_be_removed() {
        let path = std::env::temp_dir().join(format!("printer_monitor_test_{}.db", rand::random::<u64>()));
        let key = format!("{}=", "A".repeat(43)); // 32 bytes in base64
        let db = Db::connect(&format!("sqlite://{}", path.display()), key).await.unwrap();

        assert_eq!(db.default_snmp_community().await.unwrap(), None);
        db.set_default_snmp_community(Some("s3cret-community")).await.unwrap();
        assert_eq!(db.default_snmp_community().await.unwrap().as_deref(), Some("s3cret-community"));
        let stored = db.get_setting(DEFAULT_COMMUNITY_KEY).await.unwrap().unwrap();
        assert!(!stored.contains("s3cret"), "stored in plaintext: {stored}");

        db.set_default_snmp_community(None).await.unwrap();
        assert_eq!(db.default_snmp_community().await.unwrap(), None);
        assert!(!db.has_default_snmp_community().await.unwrap());

        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn supply_history_keeps_the_newest_readings() {
        let path = std::env::temp_dir().join(format!("printer_monitor_test_{}.db", rand::random::<u64>()));
        let db = Db::connect(&format!("sqlite://{}", path.display()), String::new()).await.unwrap();
        sqlx::query(
            "INSERT INTO printers (id, name, ip_address, hostname, location, ipp_path, web_panel_override_url, notes, created_at, updated_at) \
             VALUES (1, 'P', '127.0.0.1', '', '', '/', '', '', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        for day in 1..=5i64 {
            sqlx::query(
                "INSERT INTO poll_results (id, printer_id, polled_at, online, connectivity_method, connectivity_detail, snmp_attempted, \
                 snmp_success, snmp_error, ipp_attempted, ipp_success, ipp_error, status_code, status_message) \
                 VALUES (?, 1, ?, 1, 'ping', '', 0, 0, '', 0, 0, '', '', '')",
            )
            .bind(day)
            .bind(format!("2026-01-0{day}T00:00:00.000Z"))
            .execute(&db.pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO supply_levels (poll_result_id, idx, source, name, colorant, level_percent, unit) VALUES (?, 1, 'snmp', 'Black', '', ?, '')")
                .bind(day)
                .bind(100.0 - day as f64)
                .execute(&db.pool)
                .await
                .unwrap();
        }
        let polls: Vec<i64> = db.supply_time_series(1, 3).await.unwrap().iter().map(|(_, s)| s.poll_result_id).collect();
        assert_eq!(polls, [5, 4, 3]);

        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }
}
