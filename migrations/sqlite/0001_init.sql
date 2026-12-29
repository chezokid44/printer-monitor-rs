-- Initial schema (SQLite dialect). Every statement is idempotent
-- (IF NOT EXISTS) so the hand-rolled runner in src/db.rs can simply
-- re-execute this file on every startup rather than tracking applied
-- migrations in a separate table -- there is only one version of the
-- schema so far; if a 0002_*.sql is ever added, give it its own file in
-- both migrations/sqlite/ and migrations/mysql/ and extend the runner's
-- file list in db.rs.

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snmp_credential_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    version TEXT NOT NULL DEFAULT 'v2c',
    community TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    auth_protocol TEXT NOT NULL DEFAULT 'none',
    auth_password TEXT NOT NULL DEFAULT '',
    priv_protocol TEXT NOT NULL DEFAULT 'none',
    priv_password TEXT NOT NULL DEFAULT '',
    context_name TEXT NOT NULL DEFAULT '',
    context_engine_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS printers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    snmp_profile_id INTEGER NULL REFERENCES snmp_credential_profiles(id),
    snmp_port INTEGER NOT NULL DEFAULT 161,
    ipp_enabled INTEGER NOT NULL DEFAULT 1,
    ipp_port INTEGER NOT NULL DEFAULT 631,
    ipp_use_tls INTEGER NOT NULL DEFAULT 0,
    ipp_path TEXT NOT NULL DEFAULT '/ipp/print',
    web_panel_override_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    added_by_id INTEGER NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_printers_ip_address ON printers(ip_address);

CREATE TABLE IF NOT EXISTS poll_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    printer_id INTEGER NOT NULL REFERENCES printers(id) ON DELETE CASCADE,
    polled_at TEXT NOT NULL,
    online INTEGER NOT NULL DEFAULT 0,
    connectivity_method TEXT NOT NULL DEFAULT 'none',
    connectivity_detail TEXT NOT NULL DEFAULT '',
    snmp_attempted INTEGER NOT NULL DEFAULT 0,
    snmp_success INTEGER NOT NULL DEFAULT 0,
    snmp_error TEXT NOT NULL DEFAULT '',
    ipp_attempted INTEGER NOT NULL DEFAULT 0,
    ipp_success INTEGER NOT NULL DEFAULT 0,
    ipp_error TEXT NOT NULL DEFAULT '',
    status_code TEXT NOT NULL DEFAULT '',
    status_message TEXT NOT NULL DEFAULT '',
    raw_snmp TEXT NULL,
    raw_ipp TEXT NULL,
    duration_ms INTEGER NULL
);

CREATE INDEX IF NOT EXISTS idx_poll_results_printer_polled_at ON poll_results(printer_id, polled_at DESC);
CREATE INDEX IF NOT EXISTS idx_poll_results_polled_at ON poll_results(polled_at);

CREATE TABLE IF NOT EXISTS supply_levels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    poll_result_id INTEGER NOT NULL REFERENCES poll_results(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'snmp',
    name TEXT NOT NULL DEFAULT '',
    colorant TEXT NOT NULL DEFAULT '',
    current_level INTEGER NULL,
    max_capacity INTEGER NULL,
    level_percent REAL NULL,
    unit TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_supply_levels_poll_result ON supply_levels(poll_result_id);
