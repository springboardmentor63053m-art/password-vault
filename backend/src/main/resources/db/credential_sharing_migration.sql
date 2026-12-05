-- Safe, idempotent migration for the SecureVault Credential Sharing System
-- Preserves all existing tables, credentials, users, and share rows.

DROP PROCEDURE IF EXISTS sv_apply_credential_sharing_migration;
DELIMITER //

CREATE PROCEDURE sv_apply_credential_sharing_migration()
BEGIN
    DECLARE v_schema VARCHAR(64);
    SET v_schema = DATABASE();

    -- 1. Create or extend credential_shares table
    CREATE TABLE IF NOT EXISTS credential_shares (
        share_id CHAR(36) NOT NULL PRIMARY KEY,
        credential_id CHAR(36) NOT NULL,
        credential_title VARCHAR(150) NOT NULL,
        category_name VARCHAR(100) NULL,
        owner_user_id CHAR(36) NOT NULL,
        owner_username VARCHAR(100) NOT NULL,
        recipient_user_id CHAR(36) NOT NULL,
        recipient_username VARCHAR(100) NOT NULL,
        recipient_email VARCHAR(150) NULL,
        permission VARCHAR(20) NOT NULL DEFAULT 'READ',
        can_view BOOLEAN NOT NULL DEFAULT TRUE,
        can_copy BOOLEAN NOT NULL DEFAULT TRUE,
        can_edit BOOLEAN NOT NULL DEFAULT FALSE,
        personal_message VARCHAR(500) NULL,
        duration_type VARCHAR(30) NOT NULL DEFAULT 'UNTIL_REVOKED',
        expires_at DATETIME NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
        shared_at DATETIME NOT NULL,
        updated_at DATETIME NULL,
        revoked_at DATETIME NULL,
        expired_recorded_at DATETIME NULL,
        version BIGINT NOT NULL DEFAULT 0,
        INDEX idx_cs_owner (owner_user_id),
        INDEX idx_cs_recipient (recipient_user_id),
        INDEX idx_cs_cred_recip (credential_id, recipient_user_id),
        INDEX idx_cs_status_exp (status, expires_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

    -- Handle legacy owner_id column if present (ensure nullable)
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'owner_id') THEN
        ALTER TABLE credential_shares MODIFY COLUMN owner_id CHAR(36) NULL;
    END IF;

    -- Drop legacy check constraint chk_share_target if present so individual shares never fail
    IF EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND CONSTRAINT_NAME = 'chk_share_target') THEN
        ALTER TABLE credential_shares DROP CHECK chk_share_target;
    END IF;

    -- Ensure owner_user_id exists
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'owner_user_id') THEN
        ALTER TABLE credential_shares ADD COLUMN owner_user_id CHAR(36) NULL;
        IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'owner_id') THEN
            UPDATE credential_shares SET owner_user_id = owner_id WHERE owner_user_id IS NULL;
        END IF;
    END IF;

    -- Ensure recipient_user_id exists
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'recipient_user_id') THEN
        ALTER TABLE credential_shares ADD COLUMN recipient_user_id CHAR(36) NULL;
        IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'shared_with_user_id') THEN
            UPDATE credential_shares SET recipient_user_id = shared_with_user_id WHERE recipient_user_id IS NULL;
        END IF;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'category_name') THEN
        ALTER TABLE credential_shares ADD COLUMN category_name VARCHAR(100) NULL AFTER credential_title;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'can_view') THEN
        ALTER TABLE credential_shares ADD COLUMN can_view BOOLEAN NOT NULL DEFAULT TRUE AFTER permission;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'can_copy') THEN
        ALTER TABLE credential_shares ADD COLUMN can_copy BOOLEAN NOT NULL DEFAULT TRUE AFTER can_view;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'can_edit') THEN
        ALTER TABLE credential_shares ADD COLUMN can_edit BOOLEAN NOT NULL DEFAULT FALSE AFTER can_copy;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'personal_message') THEN
        ALTER TABLE credential_shares ADD COLUMN personal_message VARCHAR(500) NULL AFTER can_edit;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'duration_type') THEN
        ALTER TABLE credential_shares ADD COLUMN duration_type VARCHAR(30) NOT NULL DEFAULT 'UNTIL_REVOKED' AFTER personal_message;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'expires_at') THEN
        ALTER TABLE credential_shares ADD COLUMN expires_at DATETIME NULL AFTER duration_type;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'status') THEN
        ALTER TABLE credential_shares ADD COLUMN status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' AFTER expires_at;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'updated_at') THEN
        ALTER TABLE credential_shares ADD COLUMN updated_at DATETIME NULL AFTER shared_at;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'revoked_at') THEN
        ALTER TABLE credential_shares ADD COLUMN revoked_at DATETIME NULL AFTER updated_at;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'expired_recorded_at') THEN
        ALTER TABLE credential_shares ADD COLUMN expired_recorded_at DATETIME NULL AFTER revoked_at;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'version') THEN
        ALTER TABLE credential_shares ADD COLUMN version BIGINT NOT NULL DEFAULT 0 AFTER expired_recorded_at;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'recipient_full_name') THEN
        ALTER TABLE credential_shares ADD COLUMN recipient_full_name VARCHAR(100) NULL AFTER recipient_username;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'owner_full_name') THEN
        ALTER TABLE credential_shares ADD COLUMN owner_full_name VARCHAR(100) NULL AFTER owner_username;
    END IF;

    -- Backfill existing legacy rows safely
    UPDATE credential_shares
       SET can_edit = CASE WHEN UPPER(permission) = 'READ_WRITE' THEN TRUE ELSE FALSE END,
           can_view = TRUE,
           can_copy = TRUE,
           status = COALESCE(NULLIF(status, ''), 'ACTIVE'),
           duration_type = COALESCE(NULLIF(duration_type, ''), 'UNTIL_REVOKED')
     WHERE status IS NULL OR status = '';

    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'owner_id') THEN
        UPDATE credential_shares SET owner_id = owner_user_id WHERE owner_id IS NULL AND owner_user_id IS NOT NULL;
        UPDATE credential_shares SET owner_user_id = owner_id WHERE owner_user_id IS NULL AND owner_id IS NOT NULL;
    END IF;

    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = v_schema AND TABLE_NAME = 'credential_shares' AND COLUMN_NAME = 'shared_with_user_id') THEN
        UPDATE credential_shares SET shared_with_user_id = recipient_user_id WHERE shared_with_user_id IS NULL AND recipient_user_id IS NOT NULL;
        UPDATE credential_shares SET recipient_user_id = shared_with_user_id WHERE recipient_user_id IS NULL AND shared_with_user_id IS NOT NULL;
    END IF;

    UPDATE credential_shares cs JOIN users u ON cs.recipient_user_id = u.user_id SET cs.recipient_full_name = u.full_name WHERE cs.recipient_full_name IS NULL OR cs.recipient_full_name = '';
    UPDATE credential_shares cs JOIN users u ON cs.owner_user_id = u.user_id SET cs.owner_full_name = u.full_name WHERE cs.owner_full_name IS NULL OR cs.owner_full_name = '';

    -- 2. Sharing activity history table
    CREATE TABLE IF NOT EXISTS share_activity_logs (
        activity_id CHAR(36) NOT NULL PRIMARY KEY,
        share_id CHAR(36) NULL,
        credential_id CHAR(36) NOT NULL,
        actor_user_id CHAR(36) NOT NULL,
        recipient_user_id CHAR(36) NULL,
        action_type VARCHAR(50) NOT NULL,
        details VARCHAR(500) NULL,
        ip_address VARCHAR(100) NULL,
        created_at DATETIME NOT NULL,
        INDEX idx_sal_actor (actor_user_id, created_at),
        INDEX idx_sal_recipient (recipient_user_id, created_at),
        INDEX idx_sal_credential (credential_id, created_at),
        INDEX idx_sal_share (share_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

    -- 3. In-app notifications table (for sharing alerts & notices; no email delivery)
    CREATE TABLE IF NOT EXISTS user_notifications (
        notification_id CHAR(36) NOT NULL PRIMARY KEY,
        user_id CHAR(36) NOT NULL,
        share_id CHAR(36) NULL,
        credential_id CHAR(36) NULL,
        notification_type VARCHAR(50) NOT NULL,
        title VARCHAR(180) NOT NULL,
        message VARCHAR(600) NOT NULL,
        severity VARCHAR(20) NOT NULL DEFAULT 'INFO',
        is_read BOOLEAN NOT NULL DEFAULT FALSE,
        created_at DATETIME NOT NULL,
        INDEX idx_un_user_created (user_id, created_at),
        INDEX idx_un_user_read (user_id, is_read),
        INDEX idx_un_credential (credential_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
END //

DELIMITER ;
CALL sv_apply_credential_sharing_migration();
DROP PROCEDURE IF EXISTS sv_apply_credential_sharing_migration;
