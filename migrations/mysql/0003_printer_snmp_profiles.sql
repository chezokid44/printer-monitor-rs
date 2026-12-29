-- Lets a printer be configured with MORE THAN ONE SNMP credential profile
-- (MySQL dialect). Mirrors migrations/sqlite/0003_printer_snmp_profiles.sql
-- field-for-field; see that file's comments and migrations/mysql/0001_init.sql's
-- header for why indexes/foreign keys are declared inline here instead of
-- as separate `CREATE INDEX IF NOT EXISTS` statements.
CREATE TABLE IF NOT EXISTS printer_snmp_profiles (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    printer_id INT NOT NULL,
    snmp_profile_id INT NOT NULL,
    priority INT NOT NULL DEFAULT 0,
    UNIQUE KEY idx_printer_snmp_profiles_unique (printer_id, snmp_profile_id),
    INDEX idx_printer_snmp_profiles_printer (printer_id, priority),
    CONSTRAINT fk_printer_snmp_profiles_printer FOREIGN KEY (printer_id) REFERENCES printers(id) ON DELETE CASCADE,
    CONSTRAINT fk_printer_snmp_profiles_profile FOREIGN KEY (snmp_profile_id) REFERENCES snmp_credential_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB;
