package com.securevault.config;

import com.securevault.model.User;
import com.securevault.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Startup sanity runner: ensures that users who do not have an enrolled TOTP secret
 * do not have mfa_enabled erroneously set to true (e.g., from older email OTP migration).
 */
@Component
public class MfaIntegrityRunner implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(MfaIntegrityRunner.class);
    private final UserRepository userRepository;

    public MfaIntegrityRunner(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public void run(String... args) {
        try {
            List<User> users = userRepository.findAll();
            int correctedCount = 0;
            for (User u : users) {
                if (Boolean.TRUE.equals(u.getMfaEnabled()) && (u.getTotpSecret() == null || u.getTotpSecret().isBlank())) {
                    u.setMfaEnabled(false);
                    userRepository.save(u);
                    correctedCount++;
                }
            }
            if (correctedCount > 0) {
                log.info("MfaIntegrityRunner: Corrected {} user account(s) with un-enrolled MFA flags to prevent login lockouts.", correctedCount);
            }
        } catch (Exception e) {
            log.warn("MfaIntegrityRunner: Non-critical error checking MFA integrity: {}", e.getMessage());
        }
    }
}
