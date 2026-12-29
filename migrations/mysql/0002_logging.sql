-- Adds event logging + a generic app-settings table (MySQL dialect).
-- Mirrors migrations/sqlite/0002_logging.sql field-for-field; see that
-- file's comments and migrations/mysql/0001_init.sql's header for why
-- indexes/foreign keys are declared inline here instead of as separate
-- `CREATE INDEX IF NOT EXISTS` statements.

CREATE TABLE IF NOT EXISTS event_logs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    created_at VARCHAR(30) NOT NULL,
    level VARCHAR(10) NOT NULL DEFAULT 'info',
    source VARCHAR(20) NOT NULL DEFAULT 'poll',
    printer_id INT NULL,
    message TEXT NOT NULL,
    INDEX idx_event_logs_created_at (created_at),
    INDEX idx_event_logs_printer_id (printer_id),
    CONSTRAINT fk_event_logs_printer FOREIGN KEY (printer_id) REFERENCES printers(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS app_settings (
    setting_key VARCHAR(100) PRIMARY KEY,
    value VARCHAR(500) NOT NULL
) ENGINE=InnoDB;
