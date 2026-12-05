-- =========================================================================
-- SecureVault - Breach Monitoring Database Schema Migration (MySQL 8.0+)
-- Idempotent & non-destructive migration adding only missing tables/columns.
-- =========================================================================

-- 1. Credential Breach Status (one-to-one with vault_credentials; zero secrets/hashes)
CREATE TABLE IF NOT EXISTS credential_breach_status (
    credential_id CHAR(36) NOT NULL PRIMARY KEY,
    is_compromised BOOLEAN NOT NULL DEFAULT FALSE,
    times_seen BIGINT NOT NULL DEFAULT 0,
    site_breach_name VARCHAR(255) NULL,
    checked_at TIMESTAMP NULL,
    last_error VARCHAR(500) NULL,
    case_status VARCHAR(20) NOT NULL DEFAULT 'SAFE',
    detected_at TIMESTAMP NULL,
    notified_at TIMESTAMP NULL,
    notified_by CHAR(36) NULL,
    resolved_at TIMESTAMP NULL,
    INDEX idx_cbs_compromised (is_compromised),
    INDEX idx_cbs_site_breach (site_breach_name),
    INDEX idx_cbs_case_status (case_status),
    INDEX idx_cbs_notified_at (notified_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Cached HIBP Known Breaches (refreshed daily from /api/v3/breaches)
CREATE TABLE IF NOT EXISTS known_breaches (
    breach_name VARCHAR(150) NOT NULL PRIMARY KEY,
    domain VARCHAR(255) NULL,
    breach_date DATE NULL,
    pwn_count BIGINT NULL DEFAULT 0,
    added_date TIMESTAMP NULL,
    synced_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_kb_domain (domain),
    INDEX idx_kb_added_date (added_date),
    INDEX idx_kb_synced_at (synced_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Breach Scan Execution History
CREATE TABLE IF NOT EXISTS breach_scan_runs (
    scan_id CHAR(36) NOT NULL PRIMARY KEY,
    started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TIMESTAMP NULL,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    scanned_count INT NOT NULL DEFAULT 0,
    compromised_count INT NOT NULL DEFAULT 0,
    failed_checks_count INT NOT NULL DEFAULT 0,
    status VARCHAR(30) NOT NULL,
    triggered_by VARCHAR(100) NOT NULL,
    INDEX idx_bsr_started_at (started_at),
    INDEX idx_bsr_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Email Breach Case Status (for optional login email checks without auto-notifying users)
CREATE TABLE IF NOT EXISTS email_breach_status (
    id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    breach_name VARCHAR(150) NOT NULL,
    case_status VARCHAR(20) NOT NULL DEFAULT 'NEW',
    detected_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notified_at TIMESTAMP NULL,
    notified_by CHAR(36) NULL,
    resolved_at TIMESTAMP NULL,
    UNIQUE KEY uk_ebs_user_breach (user_id, breach_name),
    INDEX idx_ebs_user_id (user_id),
    INDEX idx_ebs_case_status (case_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Reuse security_events & safely connect fk_cbs_credential (matching parent collation)
DELIMITER $$

DROP PROCEDURE IF EXISTS sp_migrate_breach_monitoring$$

CREATE PROCEDURE sp_migrate_breach_monitoring()
BEGIN
    DECLARE db_name VARCHAR(100);
    DECLARE parent_col_type VARCHAR(100);
    DECLARE parent_collation VARCHAR(100);
    SELECT DATABASE() INTO db_name;

    -- Match credential_breach_status.credential_id collation/type to vault_credentials.credential_id before adding FK
    SELECT COLUMN_TYPE, COLLATION_NAME
      INTO parent_col_type, parent_collation
      FROM information_schema.COLUMNS
     WHERE table_schema = db_name
       AND table_name = 'vault_credentials'
       AND column_name = 'credential_id'
     LIMIT 1;

    IF parent_col_type IS NOT NULL THEN
        IF parent_collation IS NOT NULL THEN
            SET @ddl_align = CONCAT(
                'ALTER TABLE credential_breach_status MODIFY COLUMN credential_id ',
                parent_col_type, ' CHARACTER SET utf8mb4 COLLATE ', parent_collation, ' NOT NULL'
            );
        ELSE
            SET @ddl_align = CONCAT(
                'ALTER TABLE credential_breach_status MODIFY COLUMN credential_id ',
                parent_col_type, ' NOT NULL'
            );
        END IF;
        PREPARE stmt_align FROM @ddl_align;
        EXECUTE stmt_align;
        DEALLOCATE PREPARE stmt_align;

        -- Remove any orphan status rows before adding FK
        DELETE cbs FROM credential_breach_status cbs
         LEFT JOIN vault_credentials vc ON vc.credential_id = cbs.credential_id
         WHERE vc.credential_id IS NULL;

        IF NOT EXISTS (
            SELECT 1 FROM information_schema.TABLE_CONSTRAINTS
             WHERE table_schema = db_name
               AND table_name = 'credential_breach_status'
               AND constraint_name = 'fk_cbs_credential'
               AND constraint_type = 'FOREIGN KEY'
        ) THEN
            ALTER TABLE credential_breach_status
                ADD CONSTRAINT fk_cbs_credential
                FOREIGN KEY (credential_id) REFERENCES vault_credentials (credential_id) ON DELETE CASCADE;
        END IF;
    END IF;

    -- Add lifecycle & notification columns to credential_breach_status if missing
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'credential_breach_status') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND column_name = 'case_status') THEN
            ALTER TABLE credential_breach_status ADD COLUMN case_status VARCHAR(20) NOT NULL DEFAULT 'SAFE' AFTER last_error;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND column_name = 'detected_at') THEN
            ALTER TABLE credential_breach_status ADD COLUMN detected_at TIMESTAMP NULL AFTER case_status;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND column_name = 'notified_at') THEN
            ALTER TABLE credential_breach_status ADD COLUMN notified_at TIMESTAMP NULL AFTER detected_at;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND column_name = 'notified_by') THEN
            ALTER TABLE credential_breach_status ADD COLUMN notified_by CHAR(36) NULL AFTER notified_at;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND column_name = 'resolved_at') THEN
            ALTER TABLE credential_breach_status ADD COLUMN resolved_at TIMESTAMP NULL AFTER notified_by;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND index_name = 'idx_cbs_case_status') THEN
            ALTER TABLE credential_breach_status ADD INDEX idx_cbs_case_status (case_status);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS WHERE table_schema = db_name AND table_name = 'credential_breach_status' AND index_name = 'idx_cbs_notified_at') THEN
            ALTER TABLE credential_breach_status ADD INDEX idx_cbs_notified_at (notified_at);
        END IF;

        UPDATE credential_breach_status
           SET case_status = CASE WHEN notified_at IS NOT NULL THEN 'NOTIFIED' ELSE 'NEW' END,
               detected_at = COALESCE(detected_at, checked_at, CURRENT_TIMESTAMP)
         WHERE is_compromised = TRUE AND (case_status IS NULL OR case_status = 'SAFE');
    END IF;

    -- Add duration_ms and failed_checks_count to breach_scan_runs if missing
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'breach_scan_runs') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'breach_scan_runs' AND column_name = 'duration_ms') THEN
            ALTER TABLE breach_scan_runs ADD COLUMN duration_ms BIGINT NOT NULL DEFAULT 0 AFTER finished_at;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'breach_scan_runs' AND column_name = 'failed_checks_count') THEN
            ALTER TABLE breach_scan_runs ADD COLUMN failed_checks_count INT NOT NULL DEFAULT 0 AFTER compromised_count;
        END IF;

        UPDATE breach_scan_runs
           SET duration_ms = GREATEST(0, TIMESTAMPDIFF(MICROSECOND, started_at, finished_at) DIV 1000)
         WHERE finished_at IS NOT NULL AND duration_ms = 0;
    END IF;

    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'security_events') THEN
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.COLUMNS
            WHERE table_schema = db_name AND table_name = 'security_events' AND column_name = 'risk_level'
        ) THEN
            ALTER TABLE security_events ADD COLUMN risk_level VARCHAR(20) NULL AFTER event_type;
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM information_schema.STATISTICS
            WHERE table_schema = db_name AND table_name = 'security_events' AND index_name = 'idx_sec_evt_type_ts'
        ) THEN
            ALTER TABLE security_events ADD INDEX idx_sec_evt_type_ts (event_type, event_timestamp);
        END IF;
    END IF;
END$$

DELIMITER ;

CALL sp_migrate_breach_monitoring();
DROP PROCEDURE IF EXISTS sp_migrate_breach_monitoring;
