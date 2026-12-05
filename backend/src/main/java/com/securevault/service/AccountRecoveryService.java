package com.securevault.service;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.forgotpassword.*;
import com.securevault.model.User;
import com.securevault.repository.UserRepository;
import com.securevault.security.PasswordValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Service for Account Recovery Key generation, hashing, verification,
 * and rate-limited Forgot Password workflow.
 */
@Service
public class AccountRecoveryService {

    private static final Logger log = LoggerFactory.getLogger(AccountRecoveryService.class);

    // Crockford-style Base32 characters: unambiguous, excludes 0, O, 1, I
    private static final String KEY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final int KEY_LENGTH = 16;
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCKOUT_MINUTES = 15;

    // Dummy BCrypt hash to perform constant-time check when user is not found (mitigates timing attacks)
    private static final String DUMMY_BCRYPT_HASH = "$2a$10$w8.151745486716039912.X4U814c.jF.Qc8W3WbV5sK13M1j7Ciq";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecurityMonitoringService securityMonitoringService;
    private final SecureRandom secureRandom;

    @Autowired(required = false)
    private AuditLogService auditLogService;

    // Per-IP rate limiting: maximum 15 recovery attempts per 15 minutes per IP
    private final Map<String, Deque<Long>> ipAttempts = new ConcurrentHashMap<>();

    public AccountRecoveryService(UserRepository userRepository,
                                  PasswordEncoder passwordEncoder,
                                  SecurityMonitoringService securityMonitoringService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.securityMonitoringService = securityMonitoringService;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Generates a cryptographically secure 16-character Account Recovery Key,
     * formatted as SV-XXXX-XXXX-XXXX-XXXX.
     */
    public String generateRawRecoveryKey() {
        StringBuilder raw = new StringBuilder(KEY_LENGTH);
        for (int i = 0; i < KEY_LENGTH; i++) {
            int idx = secureRandom.nextInt(KEY_ALPHABET.length());
            raw.append(KEY_ALPHABET.charAt(idx));
        }

        // Format as SV-XXXX-XXXX-XXXX-XXXX
        return String.format("SV-%s-%s-%s-%s",
                raw.substring(0, 4),
                raw.substring(4, 8),
                raw.substring(8, 12),
                raw.substring(12, 16)
        );
    }

    /**
     * Normalizes a recovery key by stripping the SV- prefix, hyphens, and whitespace,
     * converting to uppercase.
     */
    public String normalizeKey(String key) {
        if (key == null) return "";
        String s = key.trim().toUpperCase();
        if (s.startsWith("SV-")) {
            s = s.substring(3);
        } else if (s.startsWith("SV")) {
            s = s.substring(2);
        }
        return s.replaceAll("[\\s\\-_]+", "");
    }

    /**
     * Generates and stores a new Account Recovery Key for a user.
     * Returns the raw unhashed key (to be shown only once to the user).
     */
    @Transactional
    public String generateAndSaveKeyForUser(User user) {
        String rawKey = generateRawRecoveryKey();
        String normalized = normalizeKey(rawKey);

        user.setRecoveryKeyHash(passwordEncoder.encode(normalized));
        user.setRecoveryKeyCreatedAt(LocalDateTime.now());
        user.setRecoveryKeyUsed(false);
        user.setRecoveryKeyUsedAt(null);
        user.setRecoveryAttempts(0);
        user.setRecoveryLockedUntil(null);
        userRepository.save(user);

        return rawKey;
    }

    /**
     * Step 1 & 2: Verify user identifier and Account Recovery Key.
     * If valid, issues a single-use short-lived reset token (valid for 10 minutes).
     */
    @Transactional(noRollbackFor = IllegalArgumentException.class)
    public Map<String, Object> verifyRecoveryKey(ForgotPasswordVerifyRequest request, String clientIp) {
        enforceIpRateLimit(clientIp);

        String identifier = request.getUsername() != null ? request.getUsername().trim() : "";
        String inputKey = request.getRecoveryKey() != null ? request.getRecoveryKey().trim() : "";

        if (identifier.isEmpty() || inputKey.isEmpty()) {
            throw new IllegalArgumentException("Username and Account Recovery Key are required.");
        }

        String normalizedInput = normalizeKey(inputKey);
        if (normalizedInput.length() < 8) {
            throw new IllegalArgumentException("Invalid Account Recovery Key format.");
        }

        Optional<User> userOpt = userRepository.findByUsername(identifier);
        if (userOpt.isEmpty()) {
            userOpt = userRepository.findByEmail(identifier.toLowerCase());
        }

        if (userOpt.isEmpty()) {
            // Mitigate timing attack by executing dummy password comparison
            passwordEncoder.matches(normalizedInput, DUMMY_BCRYPT_HASH);
            recordIpAttempt(clientIp);
            throw new IllegalArgumentException("Invalid username or recovery key.");
        }

        User user = userOpt.get();

        if (Boolean.FALSE.equals(user.getIsActive())) {
            throw new IllegalArgumentException("Account is suspended. Please contact administrator.");
        }

        // Check user-level lockout from multiple failed attempts
        if (user.getRecoveryLockedUntil() != null && LocalDateTime.now().isBefore(user.getRecoveryLockedUntil())) {
            long remaining = Duration.between(LocalDateTime.now(), user.getRecoveryLockedUntil()).toMinutes() + 1;
            throw new IllegalArgumentException("Account recovery is temporarily locked due to multiple failed attempts. Please try again in " + remaining + " minute(s).");
        }

        // Check if user has a recovery key configured
        if (user.getRecoveryKeyHash() == null) {
            recordIpAttempt(clientIp);
            throw new IllegalArgumentException("No Account Recovery Key has been configured for this account.");
        }

        // Check if already used
        if (Boolean.TRUE.equals(user.getRecoveryKeyUsed())) {
            recordIpAttempt(clientIp);
            throw new IllegalArgumentException("This Account Recovery Key has already been used. Each recovery key is strictly single-use.");
        }

        // Verify key hash
        boolean matches = passwordEncoder.matches(normalizedInput, user.getRecoveryKeyHash());
        if (!matches) {
            int attempts = user.getRecoveryAttempts() != null ? user.getRecoveryAttempts() + 1 : 1;
            user.setRecoveryAttempts(attempts);
            if (attempts >= MAX_FAILED_ATTEMPTS) {
                user.setRecoveryLockedUntil(LocalDateTime.now().plusMinutes(LOCKOUT_MINUTES));
            }
            userRepository.save(user);
            recordIpAttempt(clientIp);

            if (attempts >= MAX_FAILED_ATTEMPTS) {
                throw new IllegalArgumentException("Too many incorrect recovery attempts. Account recovery locked for " + LOCKOUT_MINUTES + " minutes.");
            } else {
                int remainingAttempts = MAX_FAILED_ATTEMPTS - attempts;
                throw new IllegalArgumentException("Invalid Account Recovery Key. " + remainingAttempts + " attempt(s) remaining.");
            }
        }

        // Recovery key is valid!
        user.setRecoveryAttempts(0);
        user.setRecoveryLockedUntil(null);

        // Generate short-lived reset token (10 minute expiry)
        byte[] randomBytes = new byte[24];
        secureRandom.nextBytes(randomBytes);
        String resetToken = UUID.randomUUID().toString().replace("-", "") + Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);

        user.setPasswordResetToken(resetToken);
        user.setPasswordResetTokenExpiresAt(LocalDateTime.now().plusMinutes(10));
        userRepository.save(user);

        log.info("Recovery key successfully verified for user: {}", user.getUsername());

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("resetToken", resetToken);
        response.put("username", user.getUsername());
        response.put("message", "Account Recovery Key verified successfully. Please configure your new password.");
        return response;
    }

    /**
     * Step 3: Reset login password using the verified single-use reset token.
     * Revokes all active user sessions and invalidates the recovery key.
     */
    @Transactional
    public ApiResponse resetPassword(ForgotPasswordResetRequest request, String clientIp) {
        String identifier = request.getUsername() != null ? request.getUsername().trim() : "";
        String resetToken = request.getResetToken() != null ? request.getResetToken().trim() : "";
        String newPassword = request.getNewPassword();
        String confirmPassword = request.getConfirmPassword();

        if (identifier.isEmpty() || resetToken.isEmpty()) {
            throw new IllegalArgumentException("Invalid password reset request.");
        }

        if (newPassword == null || !newPassword.equals(confirmPassword)) {
            throw new IllegalArgumentException("New password and confirm password do not match.");
        }

        Optional<User> userOpt = userRepository.findByUsername(identifier);
        if (userOpt.isEmpty()) {
            userOpt = userRepository.findByEmail(identifier.toLowerCase());
        }

        if (userOpt.isEmpty()) {
            throw new IllegalArgumentException("Invalid password reset session.");
        }

        User user = userOpt.get();

        // Validate reset token
        if (user.getPasswordResetToken() == null || !user.getPasswordResetToken().equals(resetToken)) {
            throw new IllegalArgumentException("Invalid or expired password reset session. Please verify your recovery key again.");
        }

        if (user.getPasswordResetTokenExpiresAt() == null || LocalDateTime.now().isAfter(user.getPasswordResetTokenExpiresAt())) {
            user.setPasswordResetToken(null);
            user.setPasswordResetTokenExpiresAt(null);
            userRepository.save(user);
            throw new IllegalArgumentException("Password reset session has expired. Please verify your recovery key again.");
        }

        // Validate password complexity
        PasswordValidator.ValidationResult valResult = PasswordValidator.validate(
                newPassword,
                user.getFullName(),
                user.getEmail()
        );
        if (!valResult.valid()) {
            throw new IllegalArgumentException(valResult.errors().get(0));
        }

        if (passwordEncoder.matches(newPassword, user.getPassword())) {
            throw new IllegalArgumentException("New password cannot be identical to your current password.");
        }

        // 1. Update password using BCrypt
        user.setPassword(passwordEncoder.encode(newPassword));

        // 2. Clear reset token (single-use)
        user.setPasswordResetToken(null);
        user.setPasswordResetTokenExpiresAt(null);

        // 3. Mark recovery key as used & invalidate hash
        user.setRecoveryKeyUsed(true);
        user.setRecoveryKeyUsedAt(LocalDateTime.now());
        user.setRecoveryKeyHash(null); // Key is invalidated immediately

        // 4. Reset failed login attempts and unlock vault state
        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        user.setVaultLocked(false);
        user.setRecoveryAttempts(0);
        user.setRecoveryLockedUntil(null);
        userRepository.save(user);

        // 5. Revoke ALL active sessions across all devices/browsers
        if (securityMonitoringService != null) {
            securityMonitoringService.revokeUserSessions(user.getId(), user.getUsername());
        }

        // 6. Forensic audit log (zero secrets exposed)
        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        user.getId(),
                        user.getUsername(),
                        "PASSWORD_RESET_RECOVERY_KEY",
                        user.getId(),
                        "SECURITY",
                        user.getFullName(),
                        "Web Browser",
                        clientIp != null ? clientIp : "127.0.0.1",
                        "User reset master password using Account Recovery Key.",
                        "Password reset successfully; all active sessions revoked.",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        log.info("Password successfully reset using Account Recovery Key for user: {}", user.getUsername());

        return new ApiResponse(true, "Password reset successfully! All existing sessions have been revoked. Please sign in with your new password.");
    }

    /**
     * Retrieves the status of Account Recovery Key for an authenticated user.
     */
    @Transactional(readOnly = true)
    public RecoveryKeyStatusResponse getStatus(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        boolean hasKey = user.getRecoveryKeyHash() != null && !user.getRecoveryKeyHash().isBlank();
        boolean isUsed = Boolean.TRUE.equals(user.getRecoveryKeyUsed());
        String createdAt = user.getRecoveryKeyCreatedAt() != null ? user.getRecoveryKeyCreatedAt().toString() : null;

        return new RecoveryKeyStatusResponse(hasKey, isUsed, createdAt);
    }

    /**
     * Generates an Account Recovery Key for an authenticated user after password verification.
     * Recovery Keys are single-issue: once configured, no replacement can be generated.
     */
    @Transactional
    public GenerateRecoveryKeyResponse regenerateKey(String userId, String currentPassword) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        // Block generation if user already has an active (unused) recovery key
        if (user.getRecoveryKeyHash() != null && !user.getRecoveryKeyHash().isBlank()
                && !Boolean.TRUE.equals(user.getRecoveryKeyUsed())) {
            throw new IllegalArgumentException("Account Recovery Key has already been generated. Each account is limited to one key.");
        }

        // Block generation if user already used their key (single-use, no replacement)
        if (Boolean.TRUE.equals(user.getRecoveryKeyUsed())) {
            throw new IllegalArgumentException("Your Account Recovery Key has already been used. Recovery keys are single-use and cannot be replaced.");
        }

        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            throw new IllegalArgumentException("Incorrect current password.");
        }

        String rawKey = generateAndSaveKeyForUser(user);

        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        user.getId(),
                        user.getUsername(),
                        "RECOVERY_KEY_GENERATED",
                        user.getId(),
                        "SECURITY",
                        user.getFullName(),
                        "Web Browser",
                        "127.0.0.1",
                        "User generated Account Recovery Key.",
                        "Account Recovery Key generated and hashed.",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        return new GenerateRecoveryKeyResponse(
                true,
                rawKey,
                "Account Recovery Key generated successfully. Please store it safely offline."
        );
    }

    private void enforceIpRateLimit(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) return;
        long now = System.currentTimeMillis();
        long windowStart = now - (LOCKOUT_MINUTES * 60 * 1000L);

        Deque<Long> timestamps = ipAttempts.computeIfAbsent(clientIp, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst() < windowStart) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= 15) {
                throw new IllegalArgumentException("Too many recovery attempts from this IP address. Please try again in 15 minutes.");
            }
        }
    }

    private void recordIpAttempt(String clientIp) {
        if (clientIp == null || clientIp.isBlank()) return;
        Deque<Long> timestamps = ipAttempts.computeIfAbsent(clientIp, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            timestamps.addLast(System.currentTimeMillis());
        }
    }
}
