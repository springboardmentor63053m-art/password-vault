-- =========================================================================
-- SecureVault - Version 2.0 Database Schema Migration
-- Module: Add Credential & AES-256-GCM Separate Nonce Architecture
-- Compatible with MySQL 5.7, 8.0, 8.4 LTS, and MariaDB
-- 
-- Safety guarantees:
-- 1. Idempotent: Can be run multiple times safely.
-- 2. Non-destructive: Never drops tables, never deletes records.
-- 3. Updates existing tables: Modifies column nullability and adds missing
--    separate nonce / API key columns if table already exists.
-- 4. Preserves legacy columns (e.g. encryption_nonce, vault_name) for 100%
--    backward compatibility without data loss.
-- =========================================================================

-- -------------------------------------------------------------------------
-- PART 1: Table Creations (For fresh database deployments)
-- -------------------------------------------------------------------------

-- 1. Vaults table
CREATE TABLE IF NOT EXISTS vaults (
    vault_id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    name VARCHAR(100) NOT NULL,
    vault_name VARCHAR(150) NULL,
    description VARCHAR(255) NULL,
    is_default BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_vaults_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Folders table
CREATE TABLE IF NOT EXISTS folders (
    folder_id CHAR(36) NOT NULL PRIMARY KEY,
    vault_id CHAR(36) NOT NULL,
    user_id CHAR(36) NOT NULL,
    name VARCHAR(100) NOT NULL,
    folder_name VARCHAR(150) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_folders_vault_id (vault_id),
    INDEX idx_folders_user_id (user_id),
    CONSTRAINT fk_folders_vault FOREIGN KEY (vault_id) REFERENCES vaults (vault_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Categories table
CREATE TABLE IF NOT EXISTS categories (
    category_id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    name VARCHAR(100) NOT NULL,
    category_name VARCHAR(100) NULL,
    icon VARCHAR(50) NULL,
    is_system BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_categories_user_id (user_id),
    INDEX idx_categories_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Tags table
CREATE TABLE IF NOT EXISTS tags (
    tag_id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    name VARCHAR(50) NOT NULL,
    tag_name VARCHAR(100) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_user_tag (user_id, name),
    INDEX idx_tags_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Vault Credentials table
CREATE TABLE IF NOT EXISTS vault_credentials (
    credential_id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NOT NULL,
    vault_id CHAR(36) NOT NULL,
    folder_id CHAR(36) NULL,
    category_id CHAR(36) NOT NULL,
    category_name VARCHAR(50) NOT NULL DEFAULT 'Website Login',
    title VARCHAR(150) NOT NULL,
    website_url VARCHAR(255) NULL,
    username_ciphertext TEXT NULL,
    username_nonce VARCHAR(64) NULL,
    password_ciphertext TEXT NULL,
    password_nonce VARCHAR(64) NULL,
    notes_ciphertext TEXT NULL,
    notes_nonce VARCHAR(64) NULL,
    key_name VARCHAR(150) NULL,
    key_value_ciphertext TEXT NULL,
    key_value_nonce VARCHAR(64) NULL,
    encryption_nonce VARCHAR(64) NULL,
    is_favorite BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_cred_user_id (user_id),
    INDEX idx_cred_vault_id (vault_id),
    INDEX idx_cred_folder_id (folder_id),
    INDEX idx_cred_category_id (category_id),
    CONSTRAINT fk_cred_vault FOREIGN KEY (vault_id) REFERENCES vaults (vault_id) ON DELETE CASCADE,
    CONSTRAINT fk_cred_category FOREIGN KEY (category_id) REFERENCES categories (category_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Credential Tags join table
CREATE TABLE IF NOT EXISTS credential_tags (
    credential_id CHAR(36) NOT NULL,
    tag_id CHAR(36) NOT NULL,
    PRIMARY KEY (credential_id, tag_id),
    CONSTRAINT fk_ct_credential FOREIGN KEY (credential_id) REFERENCES vault_credentials (credential_id) ON DELETE CASCADE,
    CONSTRAINT fk_ct_tag FOREIGN KEY (tag_id) REFERENCES tags (tag_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Audit Logs table
CREATE TABLE IF NOT EXISTS audit_logs (
    log_id CHAR(36) NOT NULL PRIMARY KEY,
    user_id CHAR(36) NULL,
    action VARCHAR(100) NOT NULL,
    resource_id VARCHAR(100) NULL,
    entity_id VARCHAR(64) NULL,
    resource_type VARCHAR(50) NULL,
    entity_type VARCHAR(100) NULL,
    details VARCHAR(500) NULL,
    ip_address VARCHAR(100) NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'SUCCESS',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_user_id (user_id),
    INDEX idx_audit_action (action),
    INDEX idx_audit_created_at (created_at),
    CONSTRAINT fk_audit_logs_user FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- PART 2: Safe Idempotent Schema Alterations (For existing databases)
-- -------------------------------------------------------------------------

DELIMITER $$

DROP PROCEDURE IF EXISTS sp_migrate_securevault_schema$$

CREATE PROCEDURE sp_migrate_securevault_schema()
BEGIN
    DECLARE db_name VARCHAR(100);
    SELECT DATABASE() INTO db_name;

    -- A. Update vault_credentials table for separate nonces & API key support
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'vault_credentials') THEN

        -- 1. Ensure username_ciphertext is NULLable (for API Key & Secure Note)
        ALTER TABLE vault_credentials MODIFY COLUMN username_ciphertext TEXT NULL;

        -- 2. Ensure password_ciphertext is NULLable (for API Key & Secure Note)
        ALTER TABLE vault_credentials MODIFY COLUMN password_ciphertext TEXT NULL;

        -- 3. Ensure notes_ciphertext is NULLable
        ALTER TABLE vault_credentials MODIFY COLUMN notes_ciphertext TEXT NULL;

        -- 4. Add username_nonce column if missing
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'username_nonce') THEN
            ALTER TABLE vault_credentials ADD COLUMN username_nonce VARCHAR(64) NULL AFTER username_ciphertext;
        END IF;

        -- 5. Add password_nonce column if missing
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'password_nonce') THEN
            ALTER TABLE vault_credentials ADD COLUMN password_nonce VARCHAR(64) NULL AFTER password_ciphertext;
        END IF;

        -- 6. Add notes_nonce column if missing
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'notes_nonce') THEN
            ALTER TABLE vault_credentials ADD COLUMN notes_nonce VARCHAR(64) NULL AFTER notes_ciphertext;
        END IF;

        -- 7. Add API Key fields if missing
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'key_name') THEN
            ALTER TABLE vault_credentials ADD COLUMN key_name VARCHAR(150) NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'key_value_ciphertext') THEN
            ALTER TABLE vault_credentials ADD COLUMN key_value_ciphertext TEXT NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'key_value_nonce') THEN
            ALTER TABLE vault_credentials ADD COLUMN key_value_nonce VARCHAR(64) NULL;
        END IF;

        -- 8. Add category_name if missing
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'category_name') THEN
            ALTER TABLE vault_credentials ADD COLUMN category_name VARCHAR(50) NOT NULL DEFAULT 'Website Login' AFTER category_id;
        END IF;

        -- 9. If legacy encryption_nonce exists, ensure it is nullable so inserts do not fail
        IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vault_credentials' AND column_name = 'encryption_nonce') THEN
            ALTER TABLE vault_credentials MODIFY COLUMN encryption_nonce VARCHAR(64) NULL;
        END IF;

    END IF;

    -- B. Ensure vaults table has both 'name' and 'vault_name'
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'vaults') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vaults' AND column_name = 'name') THEN
            ALTER TABLE vaults ADD COLUMN name VARCHAR(100) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vaults' AND column_name = 'vault_name') THEN
                UPDATE vaults SET name = vault_name WHERE name IS NULL;
            END IF;
            ALTER TABLE vaults MODIFY COLUMN name VARCHAR(100) NOT NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'vaults' AND column_name = 'vault_name') THEN
            ALTER TABLE vaults ADD COLUMN vault_name VARCHAR(150) NULL;
            UPDATE vaults SET vault_name = name WHERE vault_name IS NULL;
        END IF;
    END IF;

    -- C. Ensure folders table has both 'name' and 'folder_name'
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'folders') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'folders' AND column_name = 'name') THEN
            ALTER TABLE folders ADD COLUMN name VARCHAR(100) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'folders' AND column_name = 'folder_name') THEN
                UPDATE folders SET name = folder_name WHERE name IS NULL;
            END IF;
            ALTER TABLE folders MODIFY COLUMN name VARCHAR(100) NOT NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'folders' AND column_name = 'folder_name') THEN
            ALTER TABLE folders ADD COLUMN folder_name VARCHAR(150) NULL;
            UPDATE folders SET folder_name = name WHERE folder_name IS NULL;
        END IF;
    END IF;

    -- D. Ensure categories table has both 'name' and 'category_name'
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'categories') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'categories' AND column_name = 'name') THEN
            ALTER TABLE categories ADD COLUMN name VARCHAR(100) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'categories' AND column_name = 'category_name') THEN
                UPDATE categories SET name = category_name WHERE name IS NULL;
            END IF;
            ALTER TABLE categories MODIFY COLUMN name VARCHAR(100) NOT NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'categories' AND column_name = 'category_name') THEN
            ALTER TABLE categories ADD COLUMN category_name VARCHAR(100) NULL;
            UPDATE categories SET category_name = name WHERE category_name IS NULL;
        END IF;
    END IF;

    -- E. Ensure tags table has both 'name' and 'tag_name'
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'tags') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'tags' AND column_name = 'name') THEN
            ALTER TABLE tags ADD COLUMN name VARCHAR(50) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'tags' AND column_name = 'tag_name') THEN
                UPDATE tags SET name = tag_name WHERE name IS NULL;
            END IF;
            ALTER TABLE tags MODIFY COLUMN name VARCHAR(50) NOT NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'tags' AND column_name = 'tag_name') THEN
            ALTER TABLE tags ADD COLUMN tag_name VARCHAR(100) NULL;
            UPDATE tags SET tag_name = name WHERE tag_name IS NULL;
        END IF;
    END IF;

    -- F. Ensure audit_logs has entity_id and entity_type aliases
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'audit_logs') THEN
        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'resource_id') THEN
            ALTER TABLE audit_logs ADD COLUMN resource_id VARCHAR(100) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'entity_id') THEN
                UPDATE audit_logs SET resource_id = entity_id WHERE resource_id IS NULL;
            END IF;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'resource_type') THEN
            ALTER TABLE audit_logs ADD COLUMN resource_type VARCHAR(50) NULL;
            IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'entity_type') THEN
                UPDATE audit_logs SET resource_type = entity_type WHERE resource_type IS NULL;
            END IF;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'username') THEN
            ALTER TABLE audit_logs ADD COLUMN username VARCHAR(100) NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'resource_name') THEN
            ALTER TABLE audit_logs ADD COLUMN resource_name VARCHAR(150) NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'performed_from') THEN
            ALTER TABLE audit_logs ADD COLUMN performed_from VARCHAR(255) NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'audit_logs' AND column_name = 'reason') THEN
            ALTER TABLE audit_logs ADD COLUMN reason VARCHAR(500) NULL;
        END IF;
    END IF;

    -- G. Ensure credential_shares table compatibility (owner_id nullable, drop chk_share_target)
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'credential_shares') THEN
        IF EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_shares' AND column_name = 'owner_id') THEN
            ALTER TABLE credential_shares MODIFY COLUMN owner_id CHAR(36) NULL;
        END IF;

        IF EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS WHERE table_schema = db_name AND table_name = 'credential_shares' AND constraint_name = 'chk_share_target') THEN
            ALTER TABLE credential_shares DROP CHECK chk_share_target;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_shares' AND column_name = 'recipient_full_name') THEN
            ALTER TABLE credential_shares ADD COLUMN recipient_full_name VARCHAR(100) NULL;
        END IF;

        IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE table_schema = db_name AND table_name = 'credential_shares' AND column_name = 'owner_full_name') THEN
            ALTER TABLE credential_shares ADD COLUMN owner_full_name VARCHAR(100) NULL;
        END IF;
    END IF;

    -- Ensure audit_logs.user_id is NULLable and has ON DELETE SET NULL constraint (Requirement 5 & 6)
    IF EXISTS (SELECT 1 FROM information_schema.TABLES WHERE table_schema = db_name AND table_name = 'audit_logs') THEN
        ALTER TABLE audit_logs MODIFY COLUMN user_id CHAR(36) NULL;
        IF NOT EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS WHERE table_schema = db_name AND table_name = 'audit_logs' AND constraint_name = 'fk_audit_logs_user') THEN
            ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_logs_user FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE SET NULL;
        END IF;
    END IF;

END$$

DELIMITER ;

-- Execute the upgrade procedure
CALL sp_migrate_securevault_schema();

-- Clean up migration procedure
DROP PROCEDURE IF EXISTS sp_migrate_securevault_schema;

-- -------------------------------------------------------------------------
-- PART 3: Seed Default Password Categories For Registered Users (Idempotent)
-- Uses valid 36-character UUID() and strictly non-null user_id from users table.
-- -------------------------------------------------------------------------
INSERT INTO categories (category_id, user_id, name, category_name, icon, is_system, created_at)
SELECT 
    UUID() AS category_id,
    u.user_id,
    cat.name,
    cat.name AS category_name,
    cat.icon,
    TRUE AS is_system,
    CURRENT_TIMESTAMP AS created_at
FROM users u
CROSS JOIN (
    SELECT 'Social Media' AS name, 'share-2' AS icon UNION ALL
    SELECT 'Email', 'mail' UNION ALL
    SELECT 'Banking & Finance', 'credit-card' UNION ALL
    SELECT 'Shopping & E-commerce', 'shopping-bag' UNION ALL
    SELECT 'Entertainment', 'film' UNION ALL
    SELECT 'Other Websites', 'globe'
) AS cat
WHERE NOT EXISTS (
    SELECT 1 FROM categories c
    WHERE c.user_id = u.user_id
      AND LOWER(c.name) = LOWER(cat.name)
);
