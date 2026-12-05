package com.securevault.service;

import com.securevault.exception.VaultLockedException;
import com.securevault.model.AuditLog;
import com.securevault.model.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.concurrent.ConcurrentHashMap;

@Service
public class VaultLockService {

    private static final Logger log = LoggerFactory.getLogger(VaultLockService.class);

    // 5 minutes of inactivity in milliseconds
    public static final long INACTIVITY_TIMEOUT_MS = 5 * 60 * 1000L;

    private final ConcurrentHashMap<String, Long> lastActivityTimestamps = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Boolean> lockedUsers = new ConcurrentHashMap<>();

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLogRepository auditLogRepository;

    public VaultLockService(UserRepository userRepository,
                            PasswordEncoder passwordEncoder,
                            AuditLogRepository auditLogRepository) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLogRepository = auditLogRepository;
    }

    /**
     * Record recent user activity to postpone auto-lock.
     */
    public void touchActivity(String userId) {
        if (userId == null) return;
        if (!Boolean.TRUE.equals(lockedUsers.get(userId))) {
            lastActivityTimestamps.put(userId, System.currentTimeMillis());
        }
    }

    /**
     * Checks if the user's vault is currently locked (either manually or after inactivity timeout).
     */
    public boolean isLocked(String userId) {
        if (userId == null) return false;
        Boolean memoryLocked = lockedUsers.get(userId);
        if (Boolean.TRUE.equals(memoryLocked)) {
            return true;
        }

        // If not in memory (e.g. after server restart), check database persistence
        if (memoryLocked == null) {
            try {
                User user = userRepository.findById(userId).orElse(null);
                if (user != null && Boolean.TRUE.equals(user.getVaultLocked())) {
                    lockedUsers.put(userId, true);
                    return true;
                }
            } catch (Exception ignored) {}
        }

        Long last = lastActivityTimestamps.get(userId);
        if (last == null) {
            return false;
        }

        long timeoutMs = getTimeoutMsForUser(userId);
        long elapsed = System.currentTimeMillis() - last;
        if (elapsed > timeoutMs) {
            lockVault(userId, "System-AutoLock");
            return true;
        }
        return false;
    }

    public long getTimeoutMsForUser(String userId) {
        if (userId == null) return INACTIVITY_TIMEOUT_MS;
        try {
            return userRepository.findById(userId)
                    .map(u -> (long) (u.getAutoLockMinutes() != null ? u.getAutoLockMinutes() : 15) * 60 * 1000L)
                    .orElse(INACTIVITY_TIMEOUT_MS);
        } catch (Exception e) {
            return INACTIVITY_TIMEOUT_MS;
        }
    }

    public int getAutoLockMinutes(String userId) {
        if (userId == null) return 15;
        try {
            return userRepository.findById(userId)
                    .map(u -> u.getAutoLockMinutes() != null ? u.getAutoLockMinutes() : 15)
                    .orElse(15);
        } catch (Exception e) {
            return 15;
        }
    }

    public void setAutoLockMinutes(String userId, int minutes) {
        if (userId == null) return;
        if (minutes != 5 && minutes != 10 && minutes != 15 && minutes != 30) {
            throw new IllegalArgumentException("Invalid auto-lock duration. Must be 5, 10, 15, or 30 minutes.");
        }
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found."));
        user.setAutoLockMinutes(minutes);
        userRepository.save(user);
        // Refresh activity timestamp
        lastActivityTimestamps.put(userId, System.currentTimeMillis());
    }

    /**
     * Enforce that the vault is currently unlocked.
     */
    public void checkUnlocked(String userId) {
        if (isLocked(userId)) {
            throw new VaultLockedException("Vault is locked. Password verification required to view credentials.");
        }
        touchActivity(userId);
    }

    /**
     * Lock the vault manually or via auto-lock.
     */
    public void lockVault(String userId, String clientIp) {
        if (userId == null) return;
        lockedUsers.put(userId, true);
        try {
            userRepository.findById(userId).ifPresent(user -> {
                user.setVaultLocked(true);
                userRepository.save(user);
            });
        } catch (Exception e) {
            log.warn("Failed to persist vault_locked=true for user {}: {}", userId, e.getMessage());
        }
        try {
            AuditLog lockLog = new AuditLog(
                    userId,
                    "VAULT_LOCKED",
                    null,
                    "VAULT",
                    "Vault locked.",
                    clientIp != null ? clientIp : "127.0.0.1",
                    "SUCCESS"
            );
            auditLogRepository.save(lockLog);
        } catch (Exception e) {
            log.warn("Failed to record VAULT_LOCKED audit log: {}", e.getMessage());
        }
        log.info("Vault locked for user {}", userId);
    }

    /**
     * Unlock the vault by re-authenticating with the user's master account password.
     */
    public boolean unlockVault(String userId, String rawPassword, String clientIp) {
        if (userId == null || rawPassword == null) return false;

        User user = userRepository.findById(userId).orElse(null);
        if (user == null) {
            return false;
        }

        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            try {
                AuditLog failLog = new AuditLog(
                        userId,
                        "VAULT_UNLOCK_FAILED",
                        null,
                        "VAULT",
                        "Failed vault unlock attempt: incorrect password.",
                        clientIp != null ? clientIp : "127.0.0.1",
                        "FAILURE"
                );
                auditLogRepository.save(failLog);
            } catch (Exception e) {
                log.warn("Failed to record VAULT_UNLOCK_FAILED audit log: {}", e.getMessage());
            }
            log.warn("Vault unlock failed for user {}: bad password", userId);
            return false;
        }

        // Successfully unlocked
        lockedUsers.put(userId, false);
        lastActivityTimestamps.put(userId, System.currentTimeMillis());
        try {
            user.setVaultLocked(false);
            userRepository.save(user);
        } catch (Exception e) {
            log.warn("Failed to persist vault_locked=false for user {}: {}", userId, e.getMessage());
        }

        try {
            AuditLog unlockLog = new AuditLog(
                    userId,
                    "VAULT_UNLOCKED",
                    null,
                    "VAULT",
                    "Vault successfully unlocked after re-authentication.",
                    clientIp != null ? clientIp : "127.0.0.1",
                    "SUCCESS"
            );
            auditLogRepository.save(unlockLog);
        } catch (Exception e) {
            log.warn("Failed to record VAULT_UNLOCKED audit log: {}", e.getMessage());
        }
        log.info("Vault unlocked successfully for user {}", userId);
        return true;
    }

    /**
     * Invoked when user logs in to ensure vault starts unlocked.
     */
    public void onUserLogin(String userId) {
        if (userId == null) return;
        lockedUsers.put(userId, false);
        lastActivityTimestamps.put(userId, System.currentTimeMillis());
        try {
            userRepository.findById(userId).ifPresent(user -> {
                user.setVaultLocked(false);
                userRepository.save(user);
            });
        } catch (Exception ignored) {}
    }

    /**
     * Returns remaining seconds before auto-lock triggers.
     */
    public long getRemainingSeconds(String userId) {
        if (userId == null || isLocked(userId)) return 0;
        Long last = lastActivityTimestamps.get(userId);
        long timeoutMs = getTimeoutMsForUser(userId);
        if (last == null) return timeoutMs / 1000;
        long elapsed = System.currentTimeMillis() - last;
        return Math.max(0, (timeoutMs - elapsed) / 1000);
    }
}
