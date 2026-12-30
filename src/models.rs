//! Plain Rust data types mirroring `monitor/models.py` from the Django
//! version of this project. There is no ORM here -- `db.rs` maps rows to
//! and from these types explicitly, which is more typing but keeps the
//! SQLite/MySQL dialect differences (handled in `migrations/`) fully
//! visible rather than hidden behind a query-building abstraction.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------
// Users (there is no Django-admin equivalent here, so unlike the Python
// version -- which used Django's built-in auth + Groups for "Manager" vs
// "Viewer" -- user accounts and roles are modelled directly as a table and
// managed through this app's own "add user" page / `create-user` CLI
// command.)
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Everything.
    Manager,
    /// Adds, edits and scans printers, but can't delete them or touch users,
    /// SNMP profiles, settings or logs.
    Operator,
    /// Read-only dashboard and reports.
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Manager => "manager",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Role> {
        match s {
            "manager" => Some(Role::Manager),
            "operator" => Some(Role::Operator),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    pub fn is_manager(&self) -> bool {
        matches!(self, Role::Manager)
    }

    pub fn can_edit_printers(&self) -> bool {
        matches!(self, Role::Manager | Role::Operator)
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    /// Goes up when the password changes, ending older sessions.
    pub session_version: i64,
}

// ---------------------------------------------------------------------
// SNMP credential profiles
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnmpVersionChoice {
    V1,
    V2c,
    V3,
}

impl SnmpVersionChoice {
    pub fn as_str(&self) -> &'static str {
        match self {
            SnmpVersionChoice::V1 => "v1",
            SnmpVersionChoice::V2c => "v2c",
            SnmpVersionChoice::V3 => "v3",
        }
    }
    pub fn from_str(s: &str) -> SnmpVersionChoice {
        match s {
            "v1" => SnmpVersionChoice::V1,
            "v3" => SnmpVersionChoice::V3,
            _ => SnmpVersionChoice::V2c,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            SnmpVersionChoice::V1 => "SNMPv1",
            SnmpVersionChoice::V2c => "SNMPv2c",
            SnmpVersionChoice::V3 => "SNMPv3",
        }
    }
}

/// A reusable set of SNMP credentials. Printers reference one of these by
/// name so the same community string / SNMPv3 user doesn't have to be
/// re-entered (and re-encrypted) per device. `community`/`auth_password`/
/// `priv_password` are the *decrypted* values once loaded by `db.rs` --
/// callers never see the `plain:`/`aesgcm:`-prefixed stored form.
#[derive(Debug, Clone)]
pub struct SnmpCredentialProfile {
    pub id: i64,
    pub name: String,
    pub version: SnmpVersionChoice,
    pub community: String,
    pub username: String,
    pub auth_protocol: String, // "none" | "md5" | "sha" | "sha224" | "sha256" | "sha384" | "sha512"
    pub auth_password: String,
    pub priv_protocol: String, // "none" | "des" | "aes128" | "aes192" | "aes256"
    pub priv_password: String,
    pub context_name: String,
    pub context_engine_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SnmpCredentialProfile {
    /// The default community from the Settings page, as a stand-in profile
    /// for printers that have none of their own. Not a database row.
    pub fn default_community(community: String) -> Self {
        let now = Utc::now();
        SnmpCredentialProfile {
            id: 0,
            name: "Default community".to_string(),
            version: SnmpVersionChoice::V2c,
            community,
            username: String::new(),
            auth_protocol: "none".to_string(),
            auth_password: String::new(),
            priv_protocol: "none".to_string(),
            priv_password: String::new(),
            context_name: String::new(),
            context_engine_id: String::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// SNMPv3 security level implied by the configured protocols.
    pub fn security_level(&self) -> &'static str {
        if self.auth_protocol == "none" {
            "noAuthNoPriv"
        } else if self.priv_protocol == "none" {
            "authNoPriv"
        } else {
            "authPriv"
        }
    }

    /// Mirrors `SNMPCredentialProfile.clean()`: field-level validation
    /// errors, keyed by field name.
    pub fn validate(&self) -> Vec<(&'static str, String)> {
        let mut errors = Vec::new();
        match self.version {
            SnmpVersionChoice::V1 | SnmpVersionChoice::V2c => {
                if self.community.is_empty() {
                    errors.push(("community", "Community string is required for SNMPv1 and SNMPv2c profiles.".to_string()));
                }
            }
            SnmpVersionChoice::V3 => {
                if self.username.is_empty() {
                    errors.push(("username", "Username is required for SNMPv3 profiles.".to_string()));
                }
                if self.auth_protocol != "none" && self.auth_password.is_empty() {
                    errors.push(("auth_password", "Auth password is required when an auth protocol is selected.".to_string()));
                }
                if self.priv_protocol != "none" && self.auth_protocol == "none" {
                    errors.push((
                        "priv_protocol",
                        "Privacy requires an auth protocol to also be configured (authPriv needs auth).".to_string(),
                    ));
                }
                if self.priv_protocol != "none" && self.priv_password.is_empty() {
                    errors.push(("priv_password", "Priv password is required when a privacy protocol is selected.".to_string()));
                }
            }
        }
        errors
    }
}

// ---------------------------------------------------------------------
// Printers
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Printer {
    pub id: i64,
    pub name: String,
    pub ip_address: String,
    pub hostname: String,
    pub location: String,
    /// The site it's listed under, if any, and the folder in that site.
    pub site_id: Option<i64>,
    pub folder_id: Option<i64>,
    pub snmp_port: i32,
    /// Never use SNMP, not even with the default community.
    pub snmp_disabled: bool,
    pub ipp_enabled: bool,
    pub ipp_port: i32,
    pub ipp_use_tls: bool,
    pub ipp_path: String,
    pub web_panel_override_url: String,
    pub enabled: bool,
    pub notes: String,
    pub added_by_id: Option<i64>,
    /// When this printer was soft-deleted, or `None` if it's active.
    /// Soft-deleted printers drop out of every normal listing (dashboard,
    /// polling) immediately but aren't actually removed from the database
    /// until `Db::purge_deleted_printers` permanently deletes them --
    /// `DELETED_PRINTER_RETENTION_DAYS` in `db.rs` after this timestamp.
    /// See "Deleting a printer" in the README.
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Printer {
    pub fn web_panel_url(&self) -> String {
        if self.web_panel_override_url.is_empty() {
            format!("https://{}/", self.ip_address)
        } else {
            self.web_panel_override_url.clone()
        }
    }

    pub fn ipp_uri(&self) -> String {
        let scheme = if self.ipp_use_tls { "ipps" } else { "ipp" };
        let path = if self.ipp_path.starts_with('/') { self.ipp_path.clone() } else { format!("/{}", self.ipp_path) };
        format!("{scheme}://{}:{}{}", self.ip_address, self.ipp_port, path)
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// Everything a "manager" supplies through the add/edit-printer form --
/// mirrors `PrinterForm`'s field list in `forms.py`. Which SNMP credential
/// profile(s) to use is deliberately NOT a field here -- a printer can now
/// have zero or more, in a try order, which `Db::create_printer` takes as
/// its own `snmp_profile_ids: &[i64]` parameter instead (see `db.rs`).
#[derive(Debug, Clone)]
pub struct PrinterInput {
    pub name: String,
    pub ip_address: String,
    pub hostname: String,
    pub location: String,
    /// The site it's listed under, if any, and the folder in that site.
    pub site_id: Option<i64>,
    pub folder_id: Option<i64>,
    pub snmp_port: i32,
    /// Never use SNMP, not even with the default community.
    pub snmp_disabled: bool,
    pub ipp_enabled: bool,
    pub ipp_port: i32,
    pub ipp_use_tls: bool,
    pub ipp_path: String,
    pub web_panel_override_url: String,
    pub enabled: bool,
    pub notes: String,
}

// ---------------------------------------------------------------------
// Poll results + supply levels
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectivityMethodChoice {
    WebPanel,
    Ping,
    None,
}

impl ConnectivityMethodChoice {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectivityMethodChoice::WebPanel => "web_panel",
            ConnectivityMethodChoice::Ping => "ping",
            ConnectivityMethodChoice::None => "none",
        }
    }
    pub fn from_str(s: &str) -> ConnectivityMethodChoice {
        match s {
            "web_panel" => ConnectivityMethodChoice::WebPanel,
            "ping" => ConnectivityMethodChoice::Ping,
            _ => ConnectivityMethodChoice::None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            ConnectivityMethodChoice::WebPanel => "Web panel (HTTPS)",
            ConnectivityMethodChoice::Ping => "Ping",
            ConnectivityMethodChoice::None => "Unreachable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewPollResult {
    pub printer_id: i64,
    pub online: bool,
    pub connectivity_method: ConnectivityMethodChoice,
    pub connectivity_detail: String,
    pub snmp_attempted: bool,
    pub snmp_success: bool,
    pub snmp_error: String,
    pub ipp_attempted: bool,
    pub ipp_success: bool,
    pub ipp_error: String,
    pub status_code: String,
    pub status_message: String,
    pub raw_snmp: Option<serde_json::Value>,
    pub raw_ipp: Option<serde_json::Value>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct PollResult {
    pub id: i64,
    pub printer_id: i64,
    pub polled_at: DateTime<Utc>,
    pub online: bool,
    pub connectivity_method: ConnectivityMethodChoice,
    pub connectivity_detail: String,
    pub snmp_attempted: bool,
    pub snmp_success: bool,
    pub snmp_error: String,
    pub ipp_attempted: bool,
    pub ipp_success: bool,
    pub ipp_error: String,
    pub status_code: String,
    pub status_message: String,
    pub raw_snmp: Option<serde_json::Value>,
    pub raw_ipp: Option<serde_json::Value>,
    pub duration_ms: Option<i64>,
}

/// One consumable (toner/ink/waste/drum) reading from a single poll.
#[derive(Debug, Clone)]
pub struct NewSupplyLevel {
    pub index: i32,
    pub source: String, // "snmp" | "ipp"
    pub name: String,
    pub colorant: String,
    pub current_level: Option<i64>,
    pub max_capacity: Option<i64>,
    pub unit: String,
}

impl NewSupplyLevel {
    /// Mirrors `SupplyLevel.save()`'s computed `level_percent`.
    pub fn level_percent(&self) -> Option<f64> {
        match (self.current_level, self.max_capacity) {
            (Some(cur), Some(max)) if max > 0 && cur >= 0 => Some((100.0 * cur as f64 / max as f64 * 10.0).round() / 10.0),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SupplyLevel {
    pub id: i64,
    pub poll_result_id: i64,
    pub index: i32,
    pub source: String,
    pub name: String,
    pub colorant: String,
    pub current_level: Option<i64>,
    pub max_capacity: Option<i64>,
    pub level_percent: Option<f64>,
    pub unit: String,
}

// ---------------------------------------------------------------------
// Sites -- see src/discover.rs
// ---------------------------------------------------------------------

/// A folder in a site, such as a building or a floor.
#[derive(Debug, Clone)]
pub struct Folder {
    pub id: i64,
    pub site_id: i64,
    /// The folder it's in, or `None` at the site's top level.
    pub parent_id: Option<i64>,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct Site {
    pub id: i64,
    pub name: String,
    /// As typed; see `discover::parse_subnets`.
    pub subnets: String,
    pub scan_enabled: bool,
    /// Start one address a second instead of many at once.
    pub slow_scan: bool,
    /// Never use SNMP while searching.
    pub ipp_only: bool,
    /// For scanning and for the printers added from here. Combined with the
    /// default community as in `poll::profiles_to_try`.
    pub snmp_profile_id: Option<i64>,
    pub last_scan_started_at: Option<DateTime<Utc>>,
    pub last_result: String,
}

#[derive(Debug, Clone)]
pub struct SiteInput {
    pub name: String,
    pub subnets: String,
    pub scan_enabled: bool,
    /// Start one address a second instead of many at once.
    pub slow_scan: bool,
    /// Never use SNMP while searching.
    pub ipp_only: bool,
    pub snmp_profile_id: Option<i64>,
}

/// A printer that answered during a site scan.
#[derive(Debug, Clone)]
pub struct DiscoveredPrinter {
    pub id: i64,
    pub ip_address: String,
    /// "ipp" or "snmp": how it was found.
    pub protocol: String,
    pub ipp_path: String,
    pub ipp_use_tls: bool,
    pub model: String,
    pub serial: String,
    pub last_seen_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------
// Event logs -- per-protocol diagnostic log lines recorded during polling
// (connectivity result, SNMP/IPP success or failure, overall outcome),
// viewable live on the "Logs" page and subject to an admin-configurable
// retention period (see `Db::purge_old_logs` in db.rs).
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }

    pub fn from_str(s: &str) -> LogLevel {
        match s {
            "warn" => LogLevel::Warn,
            "error" => LogLevel::Error,
            _ => LogLevel::Info,
        }
    }

    /// Every stored level name at or above this one, worst-case inclusive
    /// -- used to build a `level IN (...)` filter for "warnings and errors
    /// only" style views without needing an ordered column type.
    pub fn at_or_above(&self) -> &'static [&'static str] {
        match self {
            LogLevel::Info => &["info", "warn", "error"],
            LogLevel::Warn => &["warn", "error"],
            LogLevel::Error => &["error"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    Connectivity,
    Snmp,
    Ipp,
    Poll,
    /// A Manager action rather than something `poll.rs` observed --
    /// printer delete/restore/permanent-removal, "Scan now" and settings changes (see
    /// `Db::soft_delete_printer`/`restore_printer`/`purge_deleted_printers`
    /// in `db.rs`). Added so those show up on the same Logs page as
    /// everything else rather than needing a separate audit trail.
    Admin,
}

impl LogSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogSource::Connectivity => "connectivity",
            LogSource::Snmp => "snmp",
            LogSource::Ipp => "ipp",
            LogSource::Poll => "poll",
            LogSource::Admin => "admin",
        }
    }

    pub fn from_str(s: &str) -> LogSource {
        match s {
            "connectivity" => LogSource::Connectivity,
            "snmp" => LogSource::Snmp,
            "ipp" => LogSource::Ipp,
            "admin" => LogSource::Admin,
            _ => LogSource::Poll,
        }
    }
}

/// A log line not yet written -- built while polling, before it has an id
/// or a timestamp (`Db::insert_log` assigns both).
#[derive(Debug, Clone)]
pub struct NewLogEntry {
    pub printer_id: Option<i64>,
    pub level: LogLevel,
    pub source: LogSource,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub level: LogLevel,
    pub source: LogSource,
    pub printer_id: Option<i64>,
    pub printer_name: Option<String>,
    pub message: String,
}
