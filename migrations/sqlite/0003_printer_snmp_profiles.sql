-- Lets a printer be configured with MORE THAN ONE SNMP credential profile
-- (SQLite dialect). See migrations/sqlite/0001_init.sql's header for how
-- src/db.rs applies these: idempotent, re-run on every startup, no
-- schema-tracking table.
--
-- Why: a printer's SNMPv3 auth/privacy protocol is often hard-coded on the
-- device (e.g. one model only does SHA1+AES, another only MD5+DES), so the
-- admin adding it may not know in advance which configured profile will
-- actually work. This table lets several profiles be attached to one
-- printer with a try order; src/poll.rs tries each in turn until one
-- succeeds, logging every attempt to `event_logs` (see 0002_logging.sql).
--
-- `printers.snmp_profile_id` (from 0001_init.sql) is no longer read or
-- written by the app as of this migration -- it's left in place, always
-- NULL for new rows, rather than dropped, since SQLite's `ALTER TABLE
-- DROP COLUMN` isn't guaranteed idempotent (it errors on a column that's
-- already gone, and this runner has no "already applied" tracking to
-- guard a one-time DROP with).
CREATE TABLE IF NOT EXISTS printer_snmp_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    printer_id INTEGER NOT NULL REFERENCES printers(id) ON DELETE CASCADE,
    snmp_profile_id INTEGER NOT NULL REFERENCES snmp_credential_profiles(id) ON DELETE CASCADE,
    priority INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_printer_snmp_profiles_unique ON printer_snmp_profiles(printer_id, snmp_profile_id);
CREATE INDEX IF NOT EXISTS idx_printer_snmp_profiles_printer ON printer_snmp_profiles(printer_id, priority);
