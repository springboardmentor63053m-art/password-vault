package com.securevault.service;

import com.securevault.dto.*;
import com.securevault.model.MfaRecoveryCode;
import com.securevault.model.User;
import com.securevault.repository.MfaRecoveryCodeRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.AesGcmEncryptionService;
import com.securevault.security.JwtUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class MfaService {

    private static final Logger log = LoggerFactory.getLogger(MfaService.class);

    private final UserRepository userRepository;
    private final MfaRecoveryCodeRepository recoveryCodeRepository;
    private final TotpService totpService;
    private final MfaChallengeService challengeService;
    private final AesGcmEncryptionService encryptionService;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtils jwtUtils;
    private final LoginActivityService loginActivityService;
    private final ThreatService threatService;
    private final SecurityMonitoringService securityMonitoringService;
    private final CategoryService categoryService;
    private final VaultLockService vaultLockService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AuditLogService auditLogService;

    public MfaService(UserRepository userRepository,
                      MfaRecoveryCodeRepository recoveryCodeRepository,
                      TotpService totpService,
                      MfaChallengeService challengeService,
                      AesGcmEncryptionService encryptionService,
                      PasswordEncoder passwordEncoder,
                      JwtUtils jwtUtils,
                      LoginActivityService loginActivityService,
                      ThreatService threatService,
                      SecurityMonitoringService securityMonitoringService,
                      CategoryService categoryService,
                      VaultLockService vaultLockService) {
        this.userRepository = userRepository;
        this.recoveryCodeRepository = recoveryCodeRepository;
        this.totpService = totpService;
        this.challengeService = challengeService;
        this.encryptionService = encryptionService;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtils = jwtUtils;
        this.loginActivityService = loginActivityService;
        this.threatService = threatService;
        this.securityMonitoringService = securityMonitoringService;
        this.categoryService = categoryService;
        this.vaultLockService = vaultLockService;
    }

    /**
     * Get 2FA status and unused recovery code count for the user.
     */
    @Transactional(readOnly = true)
    public MfaStatusResponse getStatus(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        boolean enabled = Boolean.TRUE.equals(user.getMfaEnabled());
        long remaining = enabled ? recoveryCodeRepository.countByUserIdAndUsedFalse(userId) : 0;
        return new MfaStatusResponse(enabled, remaining);
    }

    /**
     * Step 1 of Enrollment: verify current password, generate fresh TOTP secret, build provisioning URI and QR code.
     */
    @Transactional(readOnly = true)
    public MfaSetupResponse setupMfa(String userId, String currentPassword) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            throw new IllegalArgumentException("Incorrect current password.");
        }

        String secret = totpService.generateSecret();
        String uri = totpService.buildProvisioningUri(user.getEmail(), secret);
        String qrCode = totpService.generateQrCodeDataUrl(uri);

        return new MfaSetupResponse(true, secret, qrCode, uri, "Scan the QR code with your authenticator app or enter the manual key.");
    }

    /**
     * Step 2 of Enrollment: verify current password & 6-digit TOTP code, encrypt secret, enable 2FA, generate initial recovery codes.
     */
    @Transactional
    public MfaRecoveryCodesResponse enableMfa(String userId, MfaEnableRequest request) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            throw new IllegalArgumentException("Incorrect current password.");
        }

        boolean valid = totpService.verifyTotp(request.getSecret(), request.getCode());
        if (!valid) {
            throw new IllegalArgumentException("Invalid 6-digit authenticator code. Check your authenticator app and try again.");
        }

        // Encrypt secret with AES-256-GCM bound to userId
        AesGcmEncryptionService.EncryptedField encryptedSecret =
                encryptionService.encrypt(user.getId(), "totp_secret", request.getSecret());

        user.setTotpSecret(encryptedSecret.ciphertext());
        user.setTotpNonce(encryptedSecret.nonce());
        user.setMfaEnabled(true);
        userRepository.save(user);

        // Invalidate any older recovery codes
        recoveryCodeRepository.deleteByUserId(userId);

        // Generate 8 unique one-time recovery codes
        List<String> plainCodes = totpService.generateRecoveryCodes();
        for (String code : plainCodes) {
            String hash = totpService.hashRecoveryCode(code);
            MfaRecoveryCode entity = new MfaRecoveryCode(userId, hash);
            recoveryCodeRepository.save(entity);
        }

        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        user.getId(),
                        user.getUsername(),
                        "MFA_ENABLED",
                        user.getId(),
                        "SECURITY",
                        user.getFullName(),
                        "Google Chrome on Windows",
                        "127.0.0.1",
                        "User enabled Two-Factor Authentication via Authenticator App.",
                        "2FA Enabled",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        return new MfaRecoveryCodesResponse(
                true,
                plainCodes,
                "Two-Factor Authentication has been successfully enabled! Store these recovery codes safely."
        );
    }

    /**
     * Disable 2FA: requires current password + valid 6-digit TOTP or unused recovery code.
     */
    @Transactional
    public ApiResponse disableMfa(String userId, MfaDisableRequest request) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (!Boolean.TRUE.equals(user.getMfaEnabled())) {
            throw new IllegalArgumentException("Two-Factor Authentication is already disabled.");
        }

        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            throw new IllegalArgumentException("Incorrect current password.");
        }

        boolean codeValid = false;
        if (request.getIsRecoveryCode()) {
            List<MfaRecoveryCode> unused = recoveryCodeRepository.findByUserIdAndUsedFalse(userId);
            for (MfaRecoveryCode rc : unused) {
                if (totpService.verifyRecoveryCode(request.getCode(), rc.getCodeHash())) {
                    rc.setUsed(true);
                    rc.setUsedAt(LocalDateTime.now());
                    recoveryCodeRepository.save(rc);
                    codeValid = true;
                    break;
                }
            }
        } else {
            String secret = encryptionService.decrypt(user.getId(), "totp_secret", user.getTotpSecret(), user.getTotpNonce());
            codeValid = totpService.verifyTotp(secret, request.getCode());
        }

        if (!codeValid) {
            throw new IllegalArgumentException("Invalid verification code. Please check and try again.");
        }

        // Disable MFA and wipe secrets and recovery codes
        user.setMfaEnabled(false);
        user.setTotpSecret(null);
        user.setTotpNonce(null);
        userRepository.save(user);

        recoveryCodeRepository.deleteByUserId(userId);
        challengeService.invalidateUserChallenges(userId);

        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        user.getId(),
                        user.getUsername(),
                        "MFA_DISABLED",
                        user.getId(),
                        "SECURITY",
                        user.getFullName(),
                        "Google Chrome on Windows",
                        "127.0.0.1",
                        "User disabled Two-Factor Authentication.",
                        "2FA Disabled",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        return new ApiResponse(true, "Two-Factor Authentication has been disabled.");
    }

    /**
     * Regenerate Recovery Codes: requires password + valid TOTP code. Invalidates previous codes.
     */
    @Transactional
    public MfaRecoveryCodesResponse regenerateRecoveryCodes(String userId, MfaRegenerateCodesRequest request) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (!Boolean.TRUE.equals(user.getMfaEnabled())) {
            throw new IllegalArgumentException("Two-Factor Authentication must be enabled to regenerate recovery codes.");
        }

        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            throw new IllegalArgumentException("Incorrect current password.");
        }

        String secret = encryptionService.decrypt(user.getId(), "totp_secret", user.getTotpSecret(), user.getTotpNonce());
        boolean valid = totpService.verifyTotp(secret, request.getCode());
        if (!valid) {
            throw new IllegalArgumentException("Invalid 6-digit authenticator code.");
        }

        // Invalidate all previous recovery codes
        recoveryCodeRepository.deleteByUserId(userId);

        // Generate 8 fresh codes
        List<String> plainCodes = totpService.generateRecoveryCodes();
        for (String code : plainCodes) {
            String hash = totpService.hashRecoveryCode(code);
            MfaRecoveryCode entity = new MfaRecoveryCode(userId, hash);
            recoveryCodeRepository.save(entity);
        }

        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        user.getId(),
                        user.getUsername(),
                        "MFA_RECOVERY_CODES_REGENERATED",
                        user.getId(),
                        "SECURITY",
                        user.getFullName(),
                        "Google Chrome on Windows",
                        "127.0.0.1",
                        "User regenerated 2FA emergency recovery codes.",
                        "Recovery Codes Regenerated",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        return new MfaRecoveryCodesResponse(
                true,
                plainCodes,
                "New recovery codes generated. All previous recovery codes have been permanently invalidated."
        );
    }

    /**
     * Step 2 of Login: verify the temporary MFA challenge with TOTP or single-use recovery code.
     */
    @Transactional
    public AuthResponse verifyLoginMfa(MfaVerifyRequest request) {
        MfaChallengeService.MfaChallenge challenge = challengeService.getChallenge(request.getMfaToken());
        if (challenge == null) {
            throw new IllegalArgumentException("MFA session expired or invalid. Please sign in again.");
        }

        if (challenge.isLockedOut()) {
            challengeService.consumeChallenge(request.getMfaToken());
            throw new IllegalArgumentException("Too many failed attempts. Verification session terminated. Please sign in again.");
        }

        User user = userRepository.findById(challenge.userId())
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));

        if (Boolean.FALSE.equals(user.getIsActive())) {
            challengeService.consumeChallenge(request.getMfaToken());
            throw new IllegalArgumentException("Account is suspended.");
        }

        boolean codeValid = false;
        boolean usedRecoveryCode = false;

        if (request.getIsRecoveryCode()) {
            List<MfaRecoveryCode> unused = recoveryCodeRepository.findByUserIdAndUsedFalse(user.getId());
            for (MfaRecoveryCode rc : unused) {
                if (totpService.verifyRecoveryCode(request.getCode(), rc.getCodeHash())) {
                    rc.setUsed(true);
                    rc.setUsedAt(LocalDateTime.now());
                    recoveryCodeRepository.save(rc);
                    codeValid = true;
                    usedRecoveryCode = true;
                    break;
                }
            }
        } else {
            if (user.getTotpSecret() == null || user.getTotpNonce() == null) {
                challengeService.consumeChallenge(request.getMfaToken());
                throw new IllegalArgumentException("MFA secret configuration error. Please contact administrator.");
            }
            String secret = encryptionService.decrypt(user.getId(), "totp_secret", user.getTotpSecret(), user.getTotpNonce());
            codeValid = totpService.verifyTotp(secret, request.getCode());
        }

        if (!codeValid) {
            int currentAttempts = challengeService.recordFailedAttempt(request.getMfaToken());
            int remaining = MfaChallengeService.MAX_FAILED_ATTEMPTS - currentAttempts;

            loginActivityService.recordLogin(
                    user.getUsername(),
                    user.getFullName(),
                    user.getEmail(),
                    challenge.clientIp(),
                    challenge.userAgent(),
                    null,
                    "FAILED",
                    request.getIsRecoveryCode() ? "Invalid Recovery Code" : "Invalid 2FA Code",
                    challenge.deviceFingerprint()
            );

            if (remaining <= 0) {
                challengeService.consumeChallenge(request.getMfaToken());
                throw new IllegalArgumentException("Too many failed attempts. MFA session expired. Please sign in again.");
            } else {
                throw new IllegalArgumentException("Invalid verification code. " + remaining + " attempt(s) remaining.");
            }
        }

        // Successfully verified! Invalidate challenge immediately (single-use)
        challengeService.consumeChallenge(request.getMfaToken());

        // Process successful login
        LoginRequest lr = new LoginRequest();
        lr.setEmail(user.getEmail());
        lr.setClientIp(challenge.clientIp());
        lr.setUserAgent(challenge.userAgent());
        lr.setDeviceFingerprint(challenge.deviceFingerprint());

        loginActivityService.recordLogin(
                user.getUsername(),
                user.getFullName(),
                user.getEmail(),
                challenge.clientIp(),
                challenge.userAgent(),
                null,
                "SUCCESS",
                usedRecoveryCode ? "2FA Verified (Recovery Code)" : "2FA Verified (TOTP App)",
                challenge.deviceFingerprint()
        );

        threatService.handleSuccessfulLogin(user, lr);
        com.securevault.model.UserSession dbSession = securityMonitoringService.recordSession(user, challenge.clientIp(), challenge.userAgent());

        // Idempotently seed default categories for this user if missing
        categoryService.seedDefaultCategoriesForUser(user.getId());

        // Initialize vault state as unlocked on fresh login
        vaultLockService.onUserLogin(user.getId());

        user.setLastActiveAt(LocalDateTime.now());
        userRepository.save(user);

        Long sessionId = dbSession != null ? dbSession.getSessionId() : null;
        String token = jwtUtils.generateToken(user.getEmail(), user.getUsername(), user.getId(), sessionId);
        UserDto userDto = toDto(user);

        return AuthResponse.success("Welcome back! 2FA verification successful.", token, userDto);
    }

    private UserDto toDto(User user) {
        String role = user.getRole();
        if (role != null && "ADMIN".equalsIgnoreCase(role)) {
            role = "ADMIN";
        } else {
            role = "USER";
        }

        return new UserDto(
                user.getId(),
                user.getFullName(),
                user.getUsername(),
                user.getEmail(),
                role,
                user.getIsActive(),
                user.getCreatedAt(),
                user.getLastActiveAt()
        );
    }
}
