package com.securevault.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Idempotent Startup Migration Helper for Credential Sharing.
 * Ensures backward compatibility between legacy credential_shares tables (which
 * defined a non-null owner_id and chk_share_target check constraint) and the
 * modern SecureVault credential sharing model.
 */
@Component
@Order(1)
public class CredentialSharingSchemaInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CredentialSharingSchemaInitializer.class);

    private final JdbcTemplate jdbcTemplate;

    public CredentialSharingSchemaInitializer(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            // 1. Ensure legacy owner_id column is nullable so it never rejects inserts
            jdbcTemplate.execute("ALTER TABLE credential_shares MODIFY COLUMN owner_id CHAR(36) NULL");
            log.info("CredentialSharingSchemaInitializer: Verified credential_shares.owner_id is nullable.");
        } catch (Exception e) {
            log.debug("CredentialSharingSchemaInitializer: owner_id alter skipped or table not yet created ({})", e.getMessage());
        }

        try {
            // 2. Drop legacy team/user check constraint if it exists so personal credential shares succeed
            jdbcTemplate.execute("ALTER TABLE credential_shares DROP CHECK chk_share_target");
            log.info("CredentialSharingSchemaInitializer: Dropped legacy chk_share_target check constraint.");
        } catch (Exception e) {
            log.debug("CredentialSharingSchemaInitializer: chk_share_target check constraint not present ({})", e.getMessage());
        }

        try {
            // 3. Bidirectional backfill between owner_id and owner_user_id
            jdbcTemplate.update("UPDATE credential_shares SET owner_id = owner_user_id WHERE owner_id IS NULL AND owner_user_id IS NOT NULL");
            jdbcTemplate.update("UPDATE credential_shares SET owner_user_id = owner_id WHERE owner_user_id IS NULL AND owner_id IS NOT NULL");
            jdbcTemplate.update("UPDATE credential_shares SET shared_with_user_id = recipient_user_id WHERE shared_with_user_id IS NULL AND recipient_user_id IS NOT NULL");
            jdbcTemplate.update("UPDATE credential_shares SET recipient_user_id = shared_with_user_id WHERE recipient_user_id IS NULL AND shared_with_user_id IS NOT NULL");
        } catch (Exception e) {
            log.debug("CredentialSharingSchemaInitializer: legacy backfill skipped ({})", e.getMessage());
        }

        try {
            // 4. Ensure recipient_full_name and owner_full_name columns exist
            jdbcTemplate.execute("ALTER TABLE credential_shares ADD COLUMN recipient_full_name VARCHAR(100) NULL");
        } catch (Exception ignored) {}

        try {
            jdbcTemplate.execute("ALTER TABLE credential_shares ADD COLUMN owner_full_name VARCHAR(100) NULL");
        } catch (Exception ignored) {}

        try {
            // 5. Backfill recipient and owner full names from registered users
            jdbcTemplate.update("UPDATE credential_shares cs JOIN users u ON cs.recipient_user_id = u.user_id SET cs.recipient_full_name = u.full_name WHERE cs.recipient_full_name IS NULL OR cs.recipient_full_name = ''");
            jdbcTemplate.update("UPDATE credential_shares cs JOIN users u ON cs.owner_user_id = u.user_id SET cs.owner_full_name = u.full_name WHERE cs.owner_full_name IS NULL OR cs.owner_full_name = ''");
        } catch (Exception e) {
            log.debug("CredentialSharingSchemaInitializer: full_name backfill skipped ({})", e.getMessage());
        }
    }
}
