package com.securevault.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Idempotent Database Schema Initializer for Audit Logs.
 * Ensures audit_logs.user_id is NULLable and that foreign key constraint
 * fk_audit_logs_user is correctly configured with ON DELETE SET NULL.
 * Preserves audit history permanently even when users are deleted.
 */
@Component
@Order(1)
public class AuditLogSchemaInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AuditLogSchemaInitializer.class);
    private final JdbcTemplate jdbcTemplate;

    public AuditLogSchemaInitializer(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (jdbcTemplate == null) return;

        try {
            // 1. Ensure user_id column in audit_logs is NULLable to support ON DELETE SET NULL
            jdbcTemplate.execute("ALTER TABLE audit_logs MODIFY COLUMN user_id CHAR(36) NULL");
            log.info("AuditLogSchemaInitializer: Verified audit_logs.user_id is NULLable.");
        } catch (Exception e) {
            log.debug("AuditLogSchemaInitializer: audit_logs alter column skipped ({})", e.getMessage());
        }

        try {
            // 2. Clean any orphaned dummy user_id values to NULL so existing audit history remains consistent
            jdbcTemplate.update("UPDATE audit_logs SET user_id = NULL WHERE user_id IS NOT NULL AND user_id NOT IN (SELECT user_id FROM users)");
            log.info("AuditLogSchemaInitializer: Cleaned orphaned user_id values in audit_logs.");
        } catch (Exception e) {
            log.debug("AuditLogSchemaInitializer: orphaned user_id cleanup skipped ({})", e.getMessage());
        }

        try {
            // 3. Ensure foreign key constraint fk_audit_logs_user exists with ON DELETE SET NULL
            Integer count = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_logs' AND CONSTRAINT_NAME = 'fk_audit_logs_user'",
                    Integer.class
            );
            if (count != null && count > 0) {
                try {
                    String deleteRule = jdbcTemplate.queryForObject(
                            "SELECT DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_logs' AND CONSTRAINT_NAME = 'fk_audit_logs_user'",
                            String.class
                    );
                    if (deleteRule != null && !"SET NULL".equalsIgnoreCase(deleteRule)) {
                        jdbcTemplate.execute("ALTER TABLE audit_logs DROP FOREIGN KEY fk_audit_logs_user");
                        count = 0;
                    }
                } catch (Exception ignored) {}
            }
            if (count == null || count == 0) {
                jdbcTemplate.execute("ALTER TABLE audit_logs ADD CONSTRAINT fk_audit_logs_user FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE SET NULL");
                log.info("AuditLogSchemaInitializer: Created constraint fk_audit_logs_user with ON DELETE SET NULL.");
            }
        } catch (Exception e) {
            log.debug("AuditLogSchemaInitializer: fk_audit_logs_user constraint check skipped ({})", e.getMessage());
        }
    }
}
