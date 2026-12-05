package com.securevault.service;

import com.securevault.dto.*;
import com.securevault.model.User;
import com.securevault.model.UserSession;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import com.securevault.security.PasswordValidator;
import com.securevault.security.SecurityUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtils jwtUtils;
    private final ThreatService threatService;
    private final SecurityMonitoringService securityMonitoringService;
    private final LoginActivityService loginActivityService;
    private final CategoryService categoryService;
    private final VaultLockService vaultLockService;
    private final JdbcTemplate jdbcTemplate;
    private final MfaChallengeService mfaChallengeService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AuditLogService auditLogService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AccountRecoveryService accountRecoveryService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.securevault.repository.SessionRepository sessionRepository;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtUtils jwtUtils,
                       ThreatService threatService,
                       SecurityMonitoringService securityMonitoringService,
                       LoginActivityService loginActivityService,
                       CategoryService categoryService,
                       VaultLockService vaultLockService,
                       JdbcTemplate jdbcTemplate,
                       MfaChallengeService mfaChallengeService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtils = jwtUtils;
        this.threatService = threatService;
        this.securityMonitoringService = securityMonitoringService;
        this.loginActivityService = loginActivityService;
        this.categoryService = categoryService;
        this.vaultLockService = vaultLockService;
        this.jdbcTemplate = jdbcTemplate;
        this.mfaChallengeService = mfaChallengeService;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        String trimmedEmail = request.getEmail().trim().toLowerCase();
        String trimmedUsername = (request.getUsername() != null && !request.getUsername().trim().isEmpty())
                ? request.getUsername().trim()
                : trimmedEmail.split("@")[0].replaceAll("[^a-zA-Z0-9_]", "");
        if (trimmedUsername.length() < 3) {
            trimmedUsername = trimmedUsername + "_usr";
        }
        if (userRepository.existsByUsername(trimmedUsername)) {
            trimmedUsername = trimmedUsername + "_" + (System.currentTimeMillis() % 10000);
        }

        if (userRepository.existsByEmail(trimmedEmail)) {
            throw new IllegalArgumentException("An account with this email address already exists.");
        }

        // Enforce strong password validation policy
        PasswordValidator.ValidationResult valResult = PasswordValidator.validate(
                request.getPassword(),
                request.getFullName(),
                trimmedEmail
        );
        if (!valResult.valid()) {
            throw new IllegalArgumentException(valResult.errors().get(0));
        }

        User user = new User();
        user.setFullName(request.getFullName().trim());
        user.setUsername(trimmedUsername);
        user.setEmail(trimmedEmail);
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setRole("USER"); // All new registrations are USER by default
        user.setIsActive(true);
        user.setMfaEnabled(false);
        user.setLastActiveAt(LocalDateTime.now());

        User savedUser = userRepository.save(user);

        // Idempotently seed the 10 default password categories for this user
        categoryService.seedDefaultCategoriesForUser(savedUser.getId());

        if (auditLogService != null) {
            try {
                auditLogService.logAction(
                        savedUser.getId(),
                        savedUser.getUsername(),
                        "USER_REGISTERED",
                        savedUser.getId(),
                        "USER",
                        savedUser.getFullName() != null && !savedUser.getFullName().isBlank() ? savedUser.getFullName() : savedUser.getUsername(),
                        "Google Chrome on Windows",
                        "127.0.0.1",
                        "User created personal SecureVault account.",
                        "Account registered",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}
        }

        String recoveryKey = null;
        if (accountRecoveryService != null) {
            recoveryKey = accountRecoveryService.generateAndSaveKeyForUser(savedUser);
        }

        String token = jwtUtils.generateToken(savedUser.getEmail(), savedUser.getUsername(), savedUser.getId());
        UserDto userDto = toDto(savedUser);

        AuthResponse authResponse = AuthResponse.success("Account created successfully! Welcome to SecureVault.", token, userDto);
        authResponse.setRecoveryKey(recoveryKey);
        return authResponse;
    }

    @Transactional(noRollbackFor = IllegalArgumentException.class)
    public AuthResponse login(LoginRequest request) {
        String identifier = request.getEmail().trim();
        String userAgent = (request.getUserAgent() != null && !request.getUserAgent().isBlank())
                ? request.getUserAgent()
                : request.getDevice();
        String clientIp = request.getClientIp();
        String location = request.getLocation();

        Optional<User> userOptional = userRepository.findByEmail(identifier.toLowerCase());
        if (userOptional.isEmpty()) {
            userOptional = userRepository.findByUsername(identifier);
        }

        if (userOptional.isEmpty()) {
            loginActivityService.recordLogin(
                    identifier,
                    null,
                    identifier.contains("@") ? identifier : null,
                    clientIp,
                    userAgent,
                    location,
                    "FAILED",
                    "Account Not Found",
                    request.getDeviceFingerprint()
            );
            threatService.recordAttemptLog(
                    identifier,
                    request.getClientIp(),
                    request.getLocation(),
                    userAgent,
                    request.getDeviceFingerprint(),
                    "FAILED",
                    "User account not found",
                    false,
                    false
            );
            throw new IllegalArgumentException("Invalid email/username or password.");
        }

        User user = userOptional.get();

        // Check if account is suspended / inactive
        if (Boolean.FALSE.equals(user.getIsActive())) {
            loginActivityService.recordLogin(
                    user.getUsername(),
                    user.getFullName(),
                    user.getEmail(),
                    clientIp,
                    userAgent,
                    location,
                    "FAILED",
                    "Account Suspended",
                    request.getDeviceFingerprint()
            );
            throw new IllegalArgumentException("Account is suspended.");
        }

        // Check if account is temporarily locked due to 3 failed attempts
        if (user.getLockedUntil() != null && java.time.LocalDateTime.now().isBefore(user.getLockedUntil())) {
            long remainingMins = java.time.Duration.between(java.time.LocalDateTime.now(), user.getLockedUntil()).toMinutes() + 1;
            loginActivityService.recordLogin(
                    user.getUsername(),
                    user.getFullName(),
                    user.getEmail(),
                    clientIp,
                    userAgent,
                    location,
                    "FAILED",
                    "Account Temporarily Locked",
                    request.getDeviceFingerprint()
            );
            threatService.recordAttemptLog(
                    user.getUsername(),
                    request.getClientIp(),
                    request.getLocation(),
                    userAgent,
                    request.getDeviceFingerprint(),
                    "BLOCKED",
                    "Attempt while account locked. " + remainingMins + " min(s) remaining.",
                    false,
                    true
            );
            throw new IllegalArgumentException("Account is temporarily locked due to multiple failed login attempts. Try again in " + remainingMins + " minute(s) or contact administrator (SYSTEM).");
        }

        // Verify password with maximum 3 attempts rule
        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            int nextAttempts = user.getFailedAttempts() != null ? user.getFailedAttempts() + 1 : 1;
            String reason = (nextAttempts >= 3) ? "Account Temporarily Locked" : "Invalid Credentials";
            loginActivityService.recordLogin(
                    user.getUsername(),
                    user.getFullName(),
                    user.getEmail(),
                    clientIp,
                    userAgent,
                    location,
                    "FAILED",
                    reason,
                    request.getDeviceFingerprint()
            );
            threatService.handleFailedLogin(user, request);
            throw new IllegalArgumentException("Invalid email/username or password.");
        }

        // If Two-Factor Authentication is enabled, issue a temporary single-use MFA challenge (Step 1 complete)
        if (Boolean.TRUE.equals(user.getMfaEnabled())) {
            if (user.getTotpSecret() == null || user.getTotpSecret().isBlank()) {
                // User has not enrolled an authenticator app (e.g. from older system). Auto-reset to false so they can log in and pair cleanly in Settings.
                user.setMfaEnabled(false);
                userRepository.save(user);
            } else {
                String mfaToken = mfaChallengeService.createChallenge(
                        user.getId(),
                        user.getEmail(),
                        user.getUsername(),
                        clientIp,
                        userAgent,
                        request.getDeviceFingerprint()
                );
                return AuthResponse.mfaRequired(mfaToken, "Two-factor authentication required. Please enter your 6-digit authenticator code.");
            }
        }

        // Record successful login activity
        loginActivityService.recordLogin(
                user.getUsername(),
                user.getFullName(),
                user.getEmail(),
                clientIp,
                userAgent,
                location,
                "SUCCESS",
                null,
                request.getDeviceFingerprint()
        );

        // Process successful login, reset attempts, track device and location
        threatService.handleSuccessfulLogin(user, request);
        com.securevault.model.UserSession dbSession = securityMonitoringService.recordSession(
                user,
                request.getClientIp(),
                userAgent,
                request.getDeviceFingerprint()
        );

        // Idempotently seed default categories for this user if missing
        categoryService.seedDefaultCategoriesForUser(user.getId());

        // Initialize vault state as unlocked on fresh login
        vaultLockService.onUserLogin(user.getId());

        user.setLastActiveAt(LocalDateTime.now());
        userRepository.save(user);

        Long sessionId = dbSession != null ? dbSession.getSessionId() : null;
        String token = jwtUtils.generateToken(user.getEmail(), user.getUsername(), user.getId(), sessionId);
        UserDto userDto = toDto(user);

        AuthResponse authResponse = AuthResponse.success("Welcome back! Login successful.", token, userDto);
        if (dbSession != null && dbSession.getRawRefreshToken() != null) {
            authResponse.setRefreshToken(dbSession.getRawRefreshToken());
        }
        return authResponse;
    }

    @Transactional
    public AuthResponse refreshToken(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new IllegalArgumentException("Refresh token is required.");
        }
        if (sessionRepository == null) {
            throw new IllegalStateException("Session repository not configured.");
        }

        String hash;
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(rawRefreshToken.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            hash = sb.toString();
        } catch (Exception e) {
            throw new IllegalArgumentException("Unable to process refresh token.");
        }

        UserSession session = sessionRepository.findByRefreshTokenHash(hash)
                .orElseThrow(() -> new IllegalArgumentException("Invalid refresh token."));

        if (session.getRevokedAt() != null) {
            throw new com.securevault.exception.RevokedSessionException("Session has been revoked. Please sign in again.");
        }

        if (session.getExpiresAt() != null && session.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new IllegalArgumentException("Session has expired. Please sign in again.");
        }

        User user = userRepository.findById(session.getUserId())
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));

        if (Boolean.FALSE.equals(user.getIsActive())) {
            throw new IllegalArgumentException("Account is suspended.");
        }

        LocalDateTime now = LocalDateTime.now();
        session.setLastActiveAt(now);
        sessionRepository.save(session);

        String token = jwtUtils.generateToken(user.getEmail(), user.getUsername(), user.getId(), session.getSessionId());
        UserDto userDto = toDto(user);
        AuthResponse response = AuthResponse.success("Token refreshed successfully.", token, userDto);
        response.setRefreshToken(rawRefreshToken);
        return response;
    }

    @Transactional(readOnly = true)
    public UserDto getUserByToken(String token) {
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }

        if (token == null || !jwtUtils.validateToken(token)) {
            throw new IllegalArgumentException("Invalid or expired session token.");
        }

        String email = jwtUtils.getEmailFromToken(token);
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        return toDto(user);
    }

    @Transactional
    public void logout(String token) {
        if (token != null && token.startsWith("Bearer ")) {
            token = token.substring(7);
        }
        if (token != null && jwtUtils.validateToken(token)) {
            try {
                String email = jwtUtils.getEmailFromToken(token);
                userRepository.findByEmail(email).ifPresent(user -> {
                    securityMonitoringService.revokeUserSessions(user.getId(), user.getUsername());
                    loginActivityService.recordLogout(user.getUsername());
                });
            } catch (Exception ignored) {}
        }
    }

    public UserDto toDto(User user) {
        String role = user.getRole();
        if (role != null && "ADMIN".equalsIgnoreCase(role)) {
            role = "ADMIN";
        } else {
            role = "USER";
        }

        LocalDateTime lastActive = user.getLastActiveAt();
        if (lastActive == null) {
            lastActive = user.getCreatedAt() != null ? user.getCreatedAt() : LocalDateTime.now();
        }

        return new UserDto(
                user.getId(),
                user.getFullName(),
                user.getUsername(),
                user.getEmail(),
                role,
                user.getIsActive(),
                user.getCreatedAt(),
                lastActive
        );
    }

    @Transactional(readOnly = true)
    public java.util.List<UserDto> getAllUsers() {
        return userRepository.findAll().stream()
                .map(this::toDto)
                .toList();
    }

    @Transactional
    public UserDto updateUserRole(String id, String role) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + id));
        user.setRole(role.toLowerCase());
        User saved = userRepository.save(user);
        String currentAdmin = SecurityUtils.getCurrentUsername();
        securityMonitoringService.logAdminAction(currentAdmin, "ROLE_UPDATE", "USER: @" + user.getUsername() + " -> " + role.toUpperCase(), "SUCCESS");
        return toDto(saved);
    }

    @Transactional
    public UserDto toggleUserStatus(String id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + id));

        // Requirement 9: Safety Guard - Administrator cannot suspend their own account
        String currentAdminId = null;
        String currentAdminUsername = null;
        try {
            currentAdminId = com.securevault.security.SecurityUtils.getCurrentUserId();
            currentAdminUsername = com.securevault.security.SecurityUtils.getCurrentUsername();
        } catch (Exception ignored) {}

        if (id.equals(currentAdminId) ||
            (currentAdminUsername != null && (currentAdminUsername.equalsIgnoreCase(user.getUsername()) || currentAdminUsername.equalsIgnoreCase(user.getEmail())))) {
            throw new IllegalArgumentException("Safety Guard: Your primary administrator account cannot be suspended.");
        }

        user.setIsActive(user.getIsActive() == null || !user.getIsActive());
        User saved = userRepository.save(user);

        // Requirement 1, 2, 3, 8: Audit log the toggle action with proper Admin (actor) and Target User (resource)
        String statusStr = Boolean.TRUE.equals(saved.getIsActive()) ? "ACTIVATED" : "SUSPENDED";
        String targetFullName = (saved.getFullName() != null && !saved.getFullName().isBlank())
                ? saved.getFullName()
                : saved.getUsername();
        String details = "Administrator " + (currentAdminUsername != null ? "@" + currentAdminUsername : "admin")
                + " changed account active status of " + targetFullName + " to " + statusStr + ".";
        String reason = "User status changed to " + statusStr;

        if (auditLogService != null) {
            auditLogService.logAction(
                    currentAdminId,
                    currentAdminUsername != null ? currentAdminUsername : "admin",
                    "USER_STATUS_TOGGLED",
                    saved.getId(),
                    "USER",
                    targetFullName,
                    "Web Browser",
                    "127.0.0.1",
                    reason,
                    details,
                    "SUCCESS"
            );
        }

        return toDto(saved);
    }

    @Transactional
    public UserDto unlockUser(String id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + id));
        threatService.unlockUserAccount(user);
        String currentAdmin = SecurityUtils.getCurrentUsername();
        securityMonitoringService.logAdminAction(currentAdmin, "USER_UNLOCK", "USER: @" + user.getUsername(), "SUCCESS");
        return toDto(user);
    }

    @Transactional
    public void deleteUser(String id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + id));

        // Requirement 9: Safety Guard - The primary administrator account cannot be deleted
        String currentAdminId = null;
        String currentAdminUsername = null;
        try {
            currentAdminId = com.securevault.security.SecurityUtils.getCurrentUserId();
            currentAdminUsername = com.securevault.security.SecurityUtils.getCurrentUsername();
        } catch (Exception ignored) {}

        if (id.equals(currentAdminId) ||
            (currentAdminUsername != null && (currentAdminUsername.equalsIgnoreCase(user.getUsername()) || currentAdminUsername.equalsIgnoreCase(user.getEmail())))) {
            throw new IllegalArgumentException("Safety Guard: The primary administrator account cannot be deleted.");
        }

        String username = user.getUsername();
        String email = user.getEmail();
        String targetFullName = (user.getFullName() != null && !user.getFullName().isBlank())
                ? user.getFullName()
                : username;

        // Requirement 5 & 10: Clean user data and preserve audit history with user_id set to NULL
        cleanUserAssociations(id);
        userRepository.delete(user);

        // Requirement 1, 2, 3, 8: Audit log the permanent user deletion
        String details = "Administrator permanently deleted user account: " + targetFullName + " (@" + username + ", " + email + ").";
        String reason = "User account permanently deleted";

        if (auditLogService != null) {
            auditLogService.logAction(
                    currentAdminId,
                    currentAdminUsername != null ? currentAdminUsername : "admin",
                    "USER_DELETED",
                    id,
                    "USER",
                    targetFullName,
                    "Web Browser",
                    "127.0.0.1",
                    reason,
                    details,
                    "SUCCESS"
            );
        }
    }

    private void cleanUserAssociations(String userId) {
        if (jdbcTemplate == null || userId == null) return;

        // Requirement 5, 6, 10: DO NOT delete audit records!
        // Instead, set user_id = NULL on audit_logs where this deleted user was the actor,
        // preserving all usernames, actions, dates, and details for complete audit trail.
        safeUpdate("UPDATE audit_logs SET user_id = NULL WHERE user_id = ?", userId);

        // Clean dependent rows across existing tables
        safeDelete("DELETE FROM share_activity_logs WHERE actor_user_id = ? OR recipient_user_id = ?", userId, userId);
        safeDelete("DELETE FROM credential_shares WHERE owner_user_id = ? OR recipient_user_id = ?", userId, userId);
        safeDelete("DELETE FROM credential_shares WHERE owner_id = ? OR shared_with_user_id = ?", userId, userId);
        safeDelete("DELETE FROM credential_tags WHERE credential_id IN (SELECT credential_id FROM vault_credentials WHERE user_id = ?)", userId);
        safeDelete("DELETE FROM credential_breach_status WHERE credential_id IN (SELECT credential_id FROM vault_credentials WHERE user_id = ?)", userId);
        safeDelete("DELETE FROM vault_credentials WHERE user_id = ?", userId);
        safeDelete("DELETE FROM vault_items WHERE vault_id IN (SELECT vault_id FROM vaults WHERE user_id = ?)", userId);
        safeDelete("DELETE FROM folders WHERE user_id = ?", userId);
        safeDelete("DELETE FROM categories WHERE user_id = ?", userId);
        safeDelete("DELETE FROM tags WHERE user_id = ?", userId);
        safeDelete("DELETE FROM vaults WHERE user_id = ?", userId);
        safeDelete("DELETE FROM user_notifications WHERE user_id = ?", userId);
        safeDelete("DELETE FROM email_breach_status WHERE user_id = ?", userId);
        safeDelete("DELETE FROM login_activities WHERE user_id = ?", userId);
        safeDelete("DELETE FROM sessions WHERE user_id = ?", userId);
        safeDelete("DELETE FROM security_events WHERE user_id = ?", userId);
    }

    private void safeDelete(String sql, Object... params) {
        try {
            String[] parts = sql.trim().split("\\s+");
            if (parts.length >= 3 && "FROM".equalsIgnoreCase(parts[1])) {
                String tableName = parts[2].toLowerCase();
                if (!tableExists(tableName)) {
                    return;
                }
            }
            jdbcTemplate.update(sql, params);
        } catch (Exception ignored) {
        }
    }

    private void safeUpdate(String sql, Object... params) {
        try {
            String[] parts = sql.trim().split("\\s+");
            if (parts.length >= 2 && "UPDATE".equalsIgnoreCase(parts[0])) {
                String tableName = parts[1].toLowerCase();
                if (!tableExists(tableName)) {
                    return;
                }
            }
            jdbcTemplate.update(sql, params);
        } catch (Exception ignored) {
        }
    }

    private boolean tableExists(String tableName) {
        if (jdbcTemplate == null || tableName == null) return false;
        try {
            Integer count = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = ?",
                    Integer.class,
                    tableName
            );
            return count != null && count > 0;
        } catch (Exception e) {
            try {
                jdbcTemplate.queryForList("SELECT 1 FROM " + tableName + " WHERE 1=0");
                return true;
            } catch (Exception ex) {
                return false;
            }
        }
    }

    @Transactional
    public UserDto updateUserDetails(String id, String fullName, String email) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + id));
        if (fullName != null && !fullName.isBlank()) {
            user.setFullName(fullName.trim());
        }
        if (email != null && !email.isBlank()) {
            user.setEmail(email.trim().toLowerCase());
        }
        User saved = userRepository.save(user);
        String currentAdmin = SecurityUtils.getCurrentUsername();
        securityMonitoringService.logAdminAction(currentAdmin, "USER_UPDATE", "USER: @" + user.getUsername(), "SUCCESS");
        return toDto(saved);
    }

    @Transactional
    public Map<String, Object> updateCurrentUserProfile(String userId, String fullName, String email, String currentPassword) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));

        boolean nameChanged = false;
        boolean emailChanged = false;

        if (fullName != null) {
            String trimmedName = fullName.trim();
            if (trimmedName.isBlank()) {
                throw new IllegalArgumentException("Full name cannot be blank.");
            }
            if (!trimmedName.equals(user.getFullName())) {
                user.setFullName(trimmedName);
                nameChanged = true;
            }
        }

        if (email != null) {
            String trimmedEmail = email.trim().toLowerCase();
            if (trimmedEmail.isBlank()) {
                throw new IllegalArgumentException("Email address cannot be blank.");
            }
            if (!trimmedEmail.matches("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) {
                throw new IllegalArgumentException("Please provide a valid email address.");
            }
            if (!trimmedEmail.equalsIgnoreCase(user.getEmail())) {
                Optional<User> existing = userRepository.findByEmail(trimmedEmail);
                if (existing.isPresent() && !existing.get().getId().equals(user.getId())) {
                    throw new IllegalArgumentException("Email address is already in use by another account.");
                }
                if (currentPassword == null || currentPassword.isBlank()) {
                    throw new IllegalArgumentException("Current password is required to verify your identity before updating your email address.");
                }
                if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
                    throw new IllegalArgumentException("Incorrect current password. Email address was not changed.");
                }
                user.setEmail(trimmedEmail);
                emailChanged = true;
            }
        }

        User saved = userRepository.save(user);

        securityMonitoringService.logAdminAction(
                "@" + user.getUsername(),
                "PROFILE_UPDATE",
                "USER: @" + user.getUsername(),
                "SUCCESS"
        );

        UserDto dto = toDto(saved);
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("user", dto);
        result.put("message", "Profile updated successfully.");

        if (emailChanged) {
            String newToken = jwtUtils.generateToken(saved.getEmail(), saved.getUsername(), saved.getId());
            result.put("token", newToken);
        }

        return result;
    }

    @Transactional
    public ApiResponse changePassword(String userIdentifier, ChangePasswordRequest request) {
        if (request.getNewPassword() == null || !request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new IllegalArgumentException("New password and confirm password do not match.");
        }

        User user = userRepository.findByEmail(userIdentifier.toLowerCase())
                .or(() -> userRepository.findByUsername(userIdentifier))
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));

        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            throw new IllegalArgumentException("Current password is incorrect.");
        }

        if (passwordEncoder.matches(request.getNewPassword(), user.getPassword())) {
            throw new IllegalArgumentException("New password cannot be identical to your current password.");
        }

        PasswordValidator.ValidationResult valResult = PasswordValidator.validate(
                request.getNewPassword(),
                user.getFullName(),
                user.getEmail()
        );

        if (!valResult.valid()) {
            throw new IllegalArgumentException(valResult.errors().get(0));
        }

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        threatService.recordAttemptLog(
                user.getUsername(),
                "127.0.0.1",
                "Internal Web Client",
                "Chrome Desktop",
                "DEV-FINGERPRINT-PASS-UPDATE",
                "SUCCESS",
                "Master password changed and re-encrypted with BCrypt adaptive salt.",
                true,
                false
        );

        securityMonitoringService.logAdminAction(
                "@" + user.getUsername(),
                "PASSWORD_CHANGE",
                "USER: @" + user.getUsername(),
                "SUCCESS"
        );

        return new ApiResponse(true, "Master password changed successfully!");
    }

    public Map<String, Object> bulkImportUsers(List<Map<String, String>> users) {
        int total = (users != null) ? users.size() : 0;
        int successful = 0;
        int failed = 0;
        List<Map<String, Object>> results = new ArrayList<>();
        Set<String> batchEmails = new HashSet<>();
        Set<String> batchUsernames = new HashSet<>();

        if (users != null) {
            int rowNum = 0;
            for (Map<String, String> row : users) {
                rowNum++;
                String rawFullName = row.getOrDefault("fullName", "").trim();
                String rawUsername = row.getOrDefault("username", "").trim();
                String rawEmail = row.getOrDefault("email", "").trim().toLowerCase();
                String rawPassword = row.getOrDefault("password", "").trim();

                if (rawFullName.isEmpty() && !rawUsername.isEmpty()) {
                    rawFullName = rawUsername;
                }

                // 1. Validate required email
                if (rawEmail.isEmpty()) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Email address is required."));
                    continue;
                }

                // 2. Validate email format
                if (!rawEmail.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Invalid email address format: " + rawEmail));
                    continue;
                }

                // 3. Resolve username if not provided
                if (rawUsername.isEmpty()) {
                    rawUsername = rawEmail.split("@")[0].replaceAll("[^a-zA-Z0-9_]", "");
                    if (rawUsername.length() < 3) rawUsername += "_usr";
                }

                // 4. Duplicate checks in batch
                if (batchEmails.contains(rawEmail)) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Duplicate email within imported file: " + rawEmail));
                    continue;
                }
                if (batchUsernames.contains(rawUsername.toLowerCase())) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Duplicate username within imported file: " + rawUsername));
                    continue;
                }

                // 5. Duplicate checks in database
                if (userRepository.existsByEmail(rawEmail)) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Email is already registered: " + rawEmail));
                    continue;
                }
                if (userRepository.existsByUsername(rawUsername)) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Username is already taken: " + rawUsername));
                    continue;
                }

                // 6. Password handling & validation
                String resolvedPassword = rawPassword;
                if (resolvedPassword.isEmpty()) {
                    // Auto-generate strong secure initial password: min 13 chars with uppercase, lowercase, digit, special char
                    resolvedPassword = "Sv#" + UUID.randomUUID().toString().replace("-", "").substring(0, 8) + "9!";
                } else {
                    PasswordValidator.ValidationResult valResult = PasswordValidator.validate(resolvedPassword, rawFullName, rawEmail);
                    if (!valResult.valid()) {
                        failed++;
                        results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Password invalid: " + valResult.errors().get(0)));
                        continue;
                    }
                }

                // 7. Persist normal User account
                try {
                    batchEmails.add(rawEmail);
                    batchUsernames.add(rawUsername.toLowerCase());

                    User newUser = new User();
                    newUser.setId(UUID.randomUUID().toString());
                    newUser.setFullName(rawFullName.isEmpty() ? rawUsername : rawFullName);
                    newUser.setUsername(rawUsername);
                    newUser.setEmail(rawEmail);
                    newUser.setPassword(passwordEncoder.encode(resolvedPassword));
                    newUser.setRole("user"); // Strictly normal user account
                    newUser.setIsActive(true);
                    newUser.setMfaEnabled(false);
                    newUser.setCreatedAt(LocalDateTime.now());
                    newUser.setLastActiveAt(LocalDateTime.now());

                    User saved = userRepository.save(newUser);
                    try {
                        categoryService.seedDefaultCategoriesForUser(saved.getId());
                    } catch (Exception ignored) {}

                    try {
                        securityMonitoringService.logAdminAction("@ADMIN", "BULK_USER_IMPORT", "Imported user @" + rawUsername + " (" + rawEmail + ")", "SUCCESS");
                    } catch (Exception ignored) {}

                    successful++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "SUCCESS", "Account registered successfully."));
                } catch (Exception ex) {
                    failed++;
                    results.add(buildImportResult(rowNum, rawFullName, rawUsername, rawEmail, "FAILED", "Failed to save user: " + ex.getMessage()));
                }
            }
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("totalProcessed", total);
        response.put("successfulCount", successful);
        response.put("failedCount", failed);
        response.put("results", results);
        return response;
    }

    private Map<String, Object> buildImportResult(int row, String fullName, String username, String email, String status, String message) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("row", row);
        map.put("fullName", fullName);
        map.put("username", username);
        map.put("email", email);
        map.put("status", status);
        map.put("message", message);
        return map;
    }
}
