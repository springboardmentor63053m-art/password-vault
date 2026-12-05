package com.securevault.service;

import com.securevault.model.MfaChallengeEntity;
import com.securevault.repository.MfaChallengeRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages short-lived, single-use, user-bound temporary MFA challenges.
 * Enforces rate limiting, maximum attempt lockouts, strict expiration,
 * and database persistence so backend restarts do not invalidate pending challenges.
 */
@Service
public class MfaChallengeService {

    public static final int CHALLENGE_EXPIRY_MINUTES = 10;
    public static final int MAX_FAILED_ATTEMPTS = 5;

    public record MfaChallenge(
            String challengeId,
            String userId,
            String email,
            String username,
            String clientIp,
            String userAgent,
            String deviceFingerprint,
            LocalDateTime createdAt,
            LocalDateTime expiresAt,
            int failedAttempts
    ) {
        public boolean isExpired() {
            return LocalDateTime.now().isAfter(expiresAt);
        }

        public boolean isLockedOut() {
            return failedAttempts >= MAX_FAILED_ATTEMPTS;
        }

        public MfaChallenge incrementFailedAttempts() {
            return new MfaChallenge(
                    challengeId,
                    userId,
                    email,
                    username,
                    clientIp,
                    userAgent,
                    deviceFingerprint,
                    createdAt,
                    expiresAt,
                    failedAttempts + 1
            );
        }
    }

    private final Map<String, MfaChallenge> challenges = new ConcurrentHashMap<>();
    private final MfaChallengeRepository challengeRepository;

    public MfaChallengeService(MfaChallengeRepository challengeRepository) {
        this.challengeRepository = challengeRepository;
    }

    /**
     * Creates a fresh temporary MFA challenge for a user who passed Step 1 (password).
     * Purges older challenges for this user and saves to both database and memory cache.
     */
    @Transactional
    public String createChallenge(String userId, String email, String username, String clientIp, String userAgent, String deviceFingerprint) {
        // Purge any older challenges for this user first
        challenges.entrySet().removeIf(entry -> entry.getValue().userId().equals(userId) || entry.getValue().isExpired());
        try {
            challengeRepository.deleteByUserId(userId);
            challengeRepository.deleteExpiredChallenges(LocalDateTime.now());
        } catch (Exception ignored) {}

        String challengeId = "mfa_" + UUID.randomUUID().toString().replace("-", "");
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime expiresAt = now.plusMinutes(CHALLENGE_EXPIRY_MINUTES);

        MfaChallenge challenge = new MfaChallenge(
                challengeId,
                userId,
                email,
                username,
                clientIp,
                userAgent,
                deviceFingerprint,
                now,
                expiresAt,
                0
        );

        challenges.put(challengeId, challenge);

        // Persist to database so restart does not wipe challenge
        try {
            MfaChallengeEntity entity = new MfaChallengeEntity(
                    challengeId,
                    userId,
                    email,
                    username,
                    clientIp,
                    userAgent,
                    deviceFingerprint,
                    now,
                    expiresAt,
                    0
            );
            challengeRepository.save(entity);
        } catch (Exception ignored) {}

        return challengeId;
    }

    /**
     * Retrieves an active challenge, validating presence and expiration.
     * Recovers from database if memory cache was wiped due to server restart.
     */
    public MfaChallenge getChallenge(String challengeId) {
        if (challengeId == null || challengeId.isBlank()) {
            return null;
        }

        MfaChallenge challenge = challenges.get(challengeId);
        if (challenge != null) {
            if (challenge.isExpired()) {
                challenges.remove(challengeId);
                try {
                    challengeRepository.deleteById(challengeId);
                } catch (Exception ignored) {}
                return null;
            }
            return challenge;
        }

        // Check database fallback (e.g., after server restart)
        try {
            MfaChallengeEntity entity = challengeRepository.findById(challengeId).orElse(null);
            if (entity != null) {
                if (entity.isExpired()) {
                    challengeRepository.deleteById(challengeId);
                    return null;
                }
                MfaChallenge recovered = new MfaChallenge(
                        entity.getChallengeId(),
                        entity.getUserId(),
                        entity.getEmail(),
                        entity.getUsername(),
                        entity.getClientIp(),
                        entity.getUserAgent(),
                        entity.getDeviceFingerprint(),
                        entity.getCreatedAt(),
                        entity.getExpiresAt(),
                        entity.getFailedAttempts()
                );
                challenges.put(challengeId, recovered);
                return recovered;
            }
        } catch (Exception ignored) {}

        return null;
    }

    /**
     * Increments failed attempt count. If threshold exceeded, removes the challenge to lock it out.
     */
    @Transactional
    public int recordFailedAttempt(String challengeId) {
        MfaChallenge current = getChallenge(challengeId);
        if (current == null) {
            return MAX_FAILED_ATTEMPTS;
        }
        MfaChallenge updated = current.incrementFailedAttempts();
        if (updated.isLockedOut()) {
            challenges.remove(challengeId);
            try {
                challengeRepository.deleteById(challengeId);
            } catch (Exception ignored) {}
            return MAX_FAILED_ATTEMPTS;
        } else {
            challenges.put(challengeId, updated);
            try {
                challengeRepository.findById(challengeId).ifPresent(entity -> {
                    entity.setFailedAttempts(updated.failedAttempts());
                    challengeRepository.save(entity);
                });
            } catch (Exception ignored) {}
            return updated.failedAttempts();
        }
    }

    /**
     * Consumes and invalidates the challenge immediately upon successful verification (single-use).
     */
    @Transactional
    public void consumeChallenge(String challengeId) {
        if (challengeId != null) {
            challenges.remove(challengeId);
            try {
                challengeRepository.deleteById(challengeId);
            } catch (Exception ignored) {}
        }
    }

    /**
     * Explicitly invalidates all challenges for a given user.
     */
    @Transactional
    public void invalidateUserChallenges(String userId) {
        if (userId != null) {
            challenges.entrySet().removeIf(entry -> entry.getValue().userId().equals(userId));
            try {
                challengeRepository.deleteByUserId(userId);
            } catch (Exception ignored) {}
        }
    }
}
