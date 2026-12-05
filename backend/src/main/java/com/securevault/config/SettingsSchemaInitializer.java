package com.securevault.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Idempotent Database Schema Initializer for Settings Module.
 * Ensures columns for Auto-Lock and Active Sessions exist in MySQL.
 */
@Component
@Order(2)
public class SettingsSchemaInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SettingsSchemaInitializer.class);
    private final JdbcTemplate jdbcTemplate;

    public SettingsSchemaInitializer(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (jdbcTemplate == null) return;

        // 1. Ensure users columns exist
        addColumnIfNotExists("users", "auto_lock_minutes", "INT DEFAULT 15");
        addColumnIfNotExists("users", "vault_locked", "BOOLEAN DEFAULT FALSE");
        addColumnIfNotExists("users", "recovery_key_hash", "VARCHAR(255) NULL");
        addColumnIfNotExists("users", "recovery_key_created_at", "DATETIME NULL");
        addColumnIfNotExists("users", "recovery_key_used", "BOOLEAN DEFAULT FALSE");
        addColumnIfNotExists("users", "recovery_key_used_at", "DATETIME NULL");
        addColumnIfNotExists("users", "recovery_attempts", "INT DEFAULT 0");
        addColumnIfNotExists("users", "recovery_locked_until", "DATETIME NULL");
        addColumnIfNotExists("users", "password_reset_token", "VARCHAR(255) NULL");
        addColumnIfNotExists("users", "password_reset_token_expires_at", "DATETIME NULL");

        // 2. Ensure sessions columns exist
        addColumnIfNotExists("sessions", "browser", "VARCHAR(100) NULL");
        addColumnIfNotExists("sessions", "location", "VARCHAR(200) NULL");
        addColumnIfNotExists("sessions", "ip_address", "VARCHAR(100) NULL");
        addColumnIfNotExists("sessions", "last_active_at", "DATETIME NULL");
    }

    private void addColumnIfNotExists(String tableName, String columnName, String columnDefinition) {
        try {
            Integer count = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
                    Integer.class,
                    tableName,
                    columnName
            );
            if (count == null || count == 0) {
                jdbcTemplate.execute("ALTER TABLE " + tableName + " ADD COLUMN " + columnName + " " + columnDefinition);
                log.info("SettingsSchemaInitializer: Added column {}.{}", tableName, columnName);
            }
        } catch (Exception e) {
            log.debug("SettingsSchemaInitializer: Could not alter table {} for column {}: {}", tableName, columnName, e.getMessage());
        }
    }
}
