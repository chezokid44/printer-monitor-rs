-- Sites: named groups of subnets that are searched for printers, and what
-- those searches found (see src/discover.rs). Found printers are only listed
-- here until a manager adds them to `printers`.
CREATE TABLE IF NOT EXISTS sites (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(150) NOT NULL,
    subnets VARCHAR(1000) NOT NULL,
    scan_enabled SMALLINT NOT NULL DEFAULT 1,
    snmp_profile_id INT NULL,
    last_scan_started_at VARCHAR(30) NULL,
    last_result VARCHAR(255) NOT NULL DEFAULT '',
    created_at VARCHAR(30) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS discovered_printers (
    id INT PRIMARY KEY AUTO_INCREMENT,
    site_id INT NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    protocol VARCHAR(10) NOT NULL,
    ipp_path VARCHAR(255) NOT NULL,
    ipp_use_tls SMALLINT NOT NULL DEFAULT 0,
    model VARCHAR(255) NOT NULL,
    serial VARCHAR(255) NOT NULL,
    last_seen_at VARCHAR(30) NOT NULL,
    UNIQUE KEY idx_discovered_site_ip (site_id, ip_address)
) ENGINE=InnoDB;
