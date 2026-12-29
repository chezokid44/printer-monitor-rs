-- Initial schema (MySQL dialect). Mirrors migrations/sqlite/0001_init.sql
-- field-for-field; see that file's header comment for how the runner in
-- src/db.rs applies these. MySQL doesn't support `CREATE INDEX IF NOT
-- EXISTS` portably (older server versions reject it), so indexes are
-- declared inline on the `CREATE TABLE` instead -- the main reason this
-- schema needed a separate per-dialect file rather than one shared script.
--
-- Column types are limited to what sqlx's `Any` driver can decode: flags are
-- SMALLINT (it rejects TINYINT) and timestamps are VARCHAR holding RFC 3339
-- text (it rejects DATETIME, and MySQL rejects the trailing `Z`).

CREATE TABLE IF NOT EXISTS users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(150) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'viewer',
    created_at VARCHAR(30) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS snmp_credential_profiles (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL UNIQUE,
    version VARCHAR(4) NOT NULL DEFAULT 'v2c',
    community VARCHAR(600) NOT NULL DEFAULT '',
    username VARCHAR(100) NOT NULL DEFAULT '',
    auth_protocol VARCHAR(10) NOT NULL DEFAULT 'none',
    auth_password VARCHAR(600) NOT NULL DEFAULT '',
    priv_protocol VARCHAR(10) NOT NULL DEFAULT 'none',
    priv_password VARCHAR(600) NOT NULL DEFAULT '',
    context_name VARCHAR(200) NOT NULL DEFAULT '',
    context_engine_id VARCHAR(200) NOT NULL DEFAULT '',
    created_at VARCHAR(30) NOT NULL,
    updated_at VARCHAR(30) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS printers (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(150) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    hostname VARCHAR(255) NOT NULL DEFAULT '',
    location VARCHAR(255) NOT NULL DEFAULT '',
    snmp_profile_id INT NULL,
    snmp_port INT NOT NULL DEFAULT 161,
    ipp_enabled SMALLINT NOT NULL DEFAULT 1,
    ipp_port INT NOT NULL DEFAULT 631,
    ipp_use_tls SMALLINT NOT NULL DEFAULT 0,
    ipp_path VARCHAR(255) NOT NULL DEFAULT '/ipp/print',
    web_panel_override_url VARCHAR(500) NOT NULL DEFAULT '',
    enabled SMALLINT NOT NULL DEFAULT 1,
    notes TEXT NOT NULL,
    added_by_id INT NULL,
    created_at VARCHAR(30) NOT NULL,
    updated_at VARCHAR(30) NOT NULL,
    INDEX idx_printers_ip_address (ip_address),
    CONSTRAINT fk_printers_snmp_profile FOREIGN KEY (snmp_profile_id) REFERENCES snmp_credential_profiles(id),
    CONSTRAINT fk_printers_added_by FOREIGN KEY (added_by_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS poll_results (
    id INT PRIMARY KEY AUTO_INCREMENT,
    printer_id INT NOT NULL,
    polled_at VARCHAR(30) NOT NULL,
    online SMALLINT NOT NULL DEFAULT 0,
    connectivity_method VARCHAR(10) NOT NULL DEFAULT 'none',
    connectivity_detail VARCHAR(255) NOT NULL DEFAULT '',
    snmp_attempted SMALLINT NOT NULL DEFAULT 0,
    snmp_success SMALLINT NOT NULL DEFAULT 0,
    snmp_error TEXT NOT NULL,
    ipp_attempted SMALLINT NOT NULL DEFAULT 0,
    ipp_success SMALLINT NOT NULL DEFAULT 0,
    ipp_error TEXT NOT NULL,
    status_code VARCHAR(50) NOT NULL DEFAULT '',
    status_message VARCHAR(255) NOT NULL DEFAULT '',
    raw_snmp LONGTEXT NULL,
    raw_ipp LONGTEXT NULL,
    duration_ms INT NULL,
    INDEX idx_poll_results_printer_polled_at (printer_id, polled_at),
    INDEX idx_poll_results_polled_at (polled_at),
    CONSTRAINT fk_poll_results_printer FOREIGN KEY (printer_id) REFERENCES printers(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS supply_levels (
    id INT PRIMARY KEY AUTO_INCREMENT,
    poll_result_id INT NOT NULL,
    idx INT NOT NULL,
    source VARCHAR(10) NOT NULL DEFAULT 'snmp',
    name VARCHAR(150) NOT NULL DEFAULT '',
    colorant VARCHAR(50) NOT NULL DEFAULT '',
    current_level INT NULL,
    max_capacity INT NULL,
    level_percent DOUBLE NULL,
    unit VARCHAR(50) NOT NULL DEFAULT '',
    INDEX idx_supply_levels_poll_result (poll_result_id),
    CONSTRAINT fk_supply_levels_poll_result FOREIGN KEY (poll_result_id) REFERENCES poll_results(id) ON DELETE CASCADE
) ENGINE=InnoDB;
