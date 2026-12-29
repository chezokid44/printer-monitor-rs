-- Adds event logging + a generic app-settings table (SQLite dialect).
-- See migrations/sqlite/0001_init.sql's header for how src/db.rs applies
-- these: idempotent, re-run on every startup, no schema-tracking table.

CREATE TABLE IF NOT EXISTS event_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    source TEXT NOT NULL DEFAULT 'poll',
    printer_id INTEGER NULL REFERENCES printers(id) ON DELETE SET NULL,
    message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_event_logs_created_at ON event_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_event_logs_printer_id ON event_logs(printer_id);

-- Generic key/value settings -- currently only holds "log_retention_days",
-- but kept generic rather than a single-purpose column so a future setting
-- doesn't need its own migration. Column is named `setting_key` (not
-- `key`) purely to dodge the reserved-word quoting MySQL would otherwise
-- need on every query against it.
CREATE TABLE IF NOT EXISTS app_settings (
    setting_key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
