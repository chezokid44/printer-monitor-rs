-- Sites: named groups of subnets that are searched for printers, and what
-- those searches found (see src/discover.rs). Found printers are only listed
-- here until a manager adds them to `printers`.
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    subnets TEXT NOT NULL,
    scan_enabled INTEGER NOT NULL DEFAULT 1,
    snmp_profile_id INTEGER NULL,
    last_scan_started_at TEXT NULL,
    last_result TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovered_printers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    protocol TEXT NOT NULL,
    ipp_path TEXT NOT NULL,
    ipp_use_tls INTEGER NOT NULL DEFAULT 0,
    model TEXT NOT NULL,
    serial TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE (site_id, ip_address)
);
