package com.securevault.controller;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.ChangePasswordRequest;
import com.securevault.dto.UpdateProfileRequest;
import com.securevault.dto.UserDto;
import com.securevault.model.AuditLog;
import com.securevault.model.Credential;
import com.securevault.model.CredentialShare;
import com.securevault.model.SecurityEvent;
import com.securevault.model.ShareActivityLog;
import com.securevault.model.User;
import com.securevault.model.UserNotification;
import com.securevault.model.UserSession;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.CredentialShareRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.SessionRepository;
import com.securevault.repository.ShareActivityLogRepository;
import com.securevault.repository.UserNotificationRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import com.securevault.security.SecurityUtils;
import com.securevault.service.AuthService;
import com.securevault.service.breach.BreachMonitoringService;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Endpoints scoped strictly to the authenticated JWT user for personal Dashboard
 * activity telemetry, audit history, breach alerts, and in-app sharing notifications.
 */
@RestController
@RequestMapping("/api/user")
public class UserPortalController {

    private static final DateTimeFormatter DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final AuditLogRepository auditLogRepository;
    private final SecurityEventRepository securityEventRepository;
    private final UserRepository userRepository;
    private final ShareActivityLogRepository shareActivityLogRepository;
    private final UserNotificationRepository userNotificationRepository;
    private final CredentialShareRepository credentialShareRepository;
    private final CredentialRepository credentialRepository;
    private final com.securevault.service.AuditLogService auditLogService;
    private final AuthService authService;
    private final SessionRepository sessionRepository;
    private final JwtUtils jwtUtils;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.securevault.service.DeviceService deviceService;

    public UserPortalController(AuditLogRepository auditLogRepository,
                                SecurityEventRepository securityEventRepository,
                                UserRepository userRepository,
                                ShareActivityLogRepository shareActivityLogRepository,
                                UserNotificationRepository userNotificationRepository,
                                CredentialShareRepository credentialShareRepository,
                                CredentialRepository credentialRepository,
                                com.securevault.service.AuditLogService auditLogService,
                                AuthService authService,
                                SessionRepository sessionRepository,
                                JwtUtils jwtUtils) {
        this.auditLogRepository = auditLogRepository;
        this.securityEventRepository = securityEventRepository;
        this.userRepository = userRepository;
        this.shareActivityLogRepository = shareActivityLogRepository;
        this.userNotificationRepository = userNotificationRepository;
        this.credentialShareRepository = credentialShareRepository;
        this.credentialRepository = credentialRepository;
        this.auditLogService = auditLogService;
        this.authService = authService;
        this.sessionRepository = sessionRepository;
        this.jwtUtils = jwtUtils;
    }

    /**
     * GET /api/user/profile
     * Loads the currently authenticated user's profile details fresh from the database.
     */
    @GetMapping("/profile")
    public ResponseEntity<UserDto> getProfile() {
        String userId = SecurityUtils.getCurrentUserId();
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));
        return ResponseEntity.ok(authService.toDto(user));
    }

    /**
     * PUT /api/user/profile
     * Updates full name and email for the currently authenticated user.
     * Enforces password verification if changing email address.
     */
    @PutMapping("/profile")
    public ResponseEntity<Map<String, Object>> updateProfile(@Valid @RequestBody UpdateProfileRequest request) {
        String userId = SecurityUtils.getCurrentUserId();
        Map<String, Object> result = authService.updateCurrentUserProfile(
                userId,
                request.getFullName(),
                request.getEmail(),
                request.getCurrentPassword()
        );
        return ResponseEntity.ok(result);
    }

    /**
     * POST /api/user/change-password
     * Changes login password for the currently authenticated user.
     */
    @PostMapping("/change-password")
    public ResponseEntity<ApiResponse> changePassword(@Valid @RequestBody ChangePasswordRequest request) {
        String userId = SecurityUtils.getCurrentUserId();
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User account not found."));
        ApiResponse response = authService.changePassword(user.getEmail(), request);
        return ResponseEntity.ok(response);
    }

    /**
     * GET /api/user/sessions
     * Scoped strictly to the authenticated user.
     * Returns list of actual authenticated sessions in MySQL.
     */
    @GetMapping("/sessions")
    public ResponseEntity<List<Map<String, Object>>> getActiveSessions(
            @RequestHeader(value = "Authorization", required = false) String token) {
        String userId = SecurityUtils.getCurrentUserId();
        LocalDateTime now = LocalDateTime.now();
        List<UserSession> sessions = sessionRepository.findByUserIdAndRevokedAtIsNullAndExpiresAtAfterOrderByCreatedAtDesc(userId, now);

        Long currentSessionId = null;
        if (token != null && token.startsWith("Bearer ")) {
            currentSessionId = jwtUtils.getSessionIdFromToken(token.substring(7));
        }

        List<Map<String, Object>> result = new ArrayList<>();
        for (UserSession s : sessions) {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("sessionId", s.getSessionId());
            map.put("browser", (s.getBrowser() != null && !s.getBrowser().isBlank()) ? s.getBrowser() : "Web Browser");
            String loc = s.getLocation();
            if (loc == null || loc.isBlank() || loc.toLowerCase().contains("unavailable") || loc.toLowerCase().contains("localhost")) {
                loc = "Location Unavailable";
            }
            map.put("location", loc);
            map.put("ipAddress", (s.getIpAddress() != null && !s.getIpAddress().isBlank()) ? s.getIpAddress() : "127.0.0.1");
            map.put("createdAt", s.getCreatedAt() != null ? s.getCreatedAt().format(DTF) : now.format(DTF));

            LocalDateTime lastActive = s.getLastActiveAt() != null ? s.getLastActiveAt() : s.getCreatedAt();
            long minsAgo = java.time.Duration.between(lastActive, now).toMinutes();
            String lastActiveStr;
            if (minsAgo < 1) {
                lastActiveStr = "Active now";
            } else if (minsAgo < 60) {
                lastActiveStr = minsAgo + " minute" + (minsAgo == 1 ? "" : "s") + " ago";
            } else {
                long hoursAgo = minsAgo / 60;
                if (hoursAgo < 24) {
                    lastActiveStr = hoursAgo + " hour" + (hoursAgo == 1 ? "" : "s") + " ago";
                } else {
                    lastActiveStr = lastActive.format(DTF);
                }
            }
            map.put("lastActiveAt", lastActiveStr);
            boolean isCurrent = (currentSessionId != null && currentSessionId.equals(s.getSessionId()));
            map.put("isCurrent", isCurrent);
            result.add(map);
        }

        // If at least one session exists and none matched currentSessionId, mark the latest as current
        if (!result.isEmpty() && result.stream().noneMatch(m -> Boolean.TRUE.equals(m.get("isCurrent")))) {
            result.get(0).put("isCurrent", true);
        }

        return ResponseEntity.ok(result);
    }

    /**
     * DELETE /api/user/sessions/{sessionId}
     * Revokes an individual session server-side.
     */
    @DeleteMapping("/sessions/{sessionId}")
    public ResponseEntity<Map<String, Object>> revokeSession(
            @PathVariable Long sessionId,
            @RequestHeader(value = "Authorization", required = false) String token) {
        String userId = SecurityUtils.getCurrentUserId();
        UserSession session = sessionRepository.findBySessionIdAndUserId(sessionId, userId)
                .orElseThrow(() -> new IllegalArgumentException("Session not found or does not belong to your account."));

        if (session.getRevokedAt() != null) {
            return ResponseEntity.ok(Map.of("success", true, "message", "Session was already revoked."));
        }

        session.setRevokedAt(LocalDateTime.now());
        sessionRepository.save(session);

        try {
            AuditLog auditLog = new AuditLog(
                    userId,
                    "SESSION_REVOKED",
                    String.valueOf(sessionId),
                    "SECURITY",
                    "User manually revoked active session ID " + sessionId + " (" + session.getBrowser() + ").",
                    session.getIpAddress() != null ? session.getIpAddress() : "127.0.0.1",
                    "SUCCESS"
            );
            auditLogRepository.save(auditLog);
        } catch (Exception ignored) {}

        return ResponseEntity.ok(Map.of(
                "success", true,
                "message", "Session revoked successfully."
        ));
    }

    /**
     * POST /api/user/sessions/revoke-others
     * Logs out from all other sessions, preserving the current session.
     */
    @PostMapping("/sessions/revoke-others")
    public ResponseEntity<Map<String, Object>> revokeOtherSessions(
            @RequestHeader(value = "Authorization", required = false) String token) {
        String userId = SecurityUtils.getCurrentUserId();
        Long currentSessionId = null;
        if (token != null && token.startsWith("Bearer ")) {
            currentSessionId = jwtUtils.getSessionIdFromToken(token.substring(7));
        }

        List<UserSession> otherSessions;
        if (currentSessionId != null) {
            otherSessions = sessionRepository.findByUserIdAndSessionIdNotAndRevokedAtIsNull(userId, currentSessionId);
        } else {
            otherSessions = sessionRepository.findByUserIdAndRevokedAtIsNull(userId);
            if (!otherSessions.isEmpty()) {
                otherSessions.remove(0); // preserve the latest
            }
        }

        int count = 0;
        LocalDateTime now = LocalDateTime.now();
        for (UserSession s : otherSessions) {
            s.setRevokedAt(now);
            sessionRepository.save(s);
            count++;
        }

        try {
            AuditLog auditLog = new AuditLog(
                    userId,
                    "OTHER_SESSIONS_REVOKED",
                    null,
                    "SECURITY",
                    "User logged out from all other active sessions (" + count + " session(s) revoked).",
                    "127.0.0.1",
                    "SUCCESS"
            );
            auditLogRepository.save(auditLog);
        } catch (Exception ignored) {}

        return ResponseEntity.ok(Map.of(
                "success", true,
                "revokedCount", count,
                "message", "Successfully logged out from " + count + " other session" + (count == 1 ? "" : "s") + "."
        ));
    }

    /**
     * GET /api/user/devices
     * Scoped strictly to the authenticated user.
     * Returns list of registered devices in MySQL devices table.
     */
    @GetMapping("/devices")
    public ResponseEntity<List<Map<String, Object>>> getRegisteredDevices() {
        String userId = SecurityUtils.getCurrentUserId();
        List<Map<String, Object>> result = new ArrayList<>();
        if (deviceService != null) {
            List<com.securevault.model.Device> devices = deviceService.getDevicesForUser(userId);
            for (com.securevault.model.Device dev : devices) {
                Map<String, Object> map = new LinkedHashMap<>();
                map.put("deviceId", dev.getDeviceId());
                map.put("deviceName", dev.getDeviceName() != null ? dev.getDeviceName() : "Unknown Device");
                map.put("deviceType", dev.getDeviceType() != null ? dev.getDeviceType() : "Desktop");
                map.put("deviceOs", dev.getDeviceOs() != null ? dev.getDeviceOs() : "Unknown");
                map.put("browserInfo", dev.getBrowserInfo());
                map.put("ipAddress", dev.getIpAddress() != null ? dev.getIpAddress() : "127.0.0.1");
                map.put("firstSeen", dev.getFirstSeen() != null ? dev.getFirstSeen().format(DTF) : "Recent");
                map.put("lastSeen", dev.getLastSeen() != null ? dev.getLastSeen().format(DTF) : "Recent");
                map.put("isTrusted", Boolean.TRUE.equals(dev.getIsTrusted()));
                map.put("isRecognized", Boolean.TRUE.equals(dev.getIsRecognized()));
                result.add(map);
            }
        }
        return ResponseEntity.ok(result);
    }

    /**
     * POST /api/user/devices/{deviceId}/trust
     * Updates trust status for an authenticated user's device.
     */
    @PostMapping("/devices/{deviceId}/trust")
    public ResponseEntity<Map<String, Object>> updateDeviceTrust(
            @PathVariable String deviceId,
            @RequestBody(required = false) Map<String, Object> body) {
        String userId = SecurityUtils.getCurrentUserId();
        boolean isTrusted = true;
        if (body != null && body.containsKey("isTrusted")) {
            isTrusted = Boolean.parseBoolean(String.valueOf(body.get("isTrusted")));
        }
        if (deviceService != null) {
            com.securevault.model.Device updated = deviceService.updateDeviceTrust(userId, deviceId, isTrusted);
            return ResponseEntity.ok(Map.of(
                    "success", true,
                    "isTrusted", updated.getIsTrusted(),
                    "message", "Device trust status updated."
            ));
        }
        return ResponseEntity.ok(Map.of("success", true, "message", "Device trust status updated."));
    }

    /**
     * DELETE /api/user/devices/{deviceId}
     * Removes/unregisters a device for the authenticated user.
     * MySQL foreign key fk_sessions_device will set sessions.device_id to NULL.
     */
    @DeleteMapping("/devices/{deviceId}")
    public ResponseEntity<Map<String, Object>> removeDevice(@PathVariable String deviceId) {
        String userId = SecurityUtils.getCurrentUserId();
        if (deviceService != null) {
            deviceService.removeDevice(userId, deviceId);
            try {
                AuditLog auditLog = new AuditLog(
                        userId,
                        "DEVICE_REMOVED",
                        deviceId,
                        "SECURITY",
                        "User unregistered device ID " + deviceId + ".",
                        "127.0.0.1",
                        "SUCCESS"
                );
                auditLogRepository.save(auditLog);
            } catch (Exception ignored) {}
        }
        return ResponseEntity.ok(Map.of(
                "success", true,
                "message", "Device unregistered successfully."
        ));
    }

    /**
     * GET /api/user/audit-logs
     * Scoped strictly to the authenticated JWT principal.
     * Users can view their own forensic audit logs. They cannot access other users' logs.
     */
    @GetMapping("/audit-logs")
    public ResponseEntity<Map<String, Object>> getUserAuditLogs(
            @RequestParam(required = false) String search,
            @RequestParam(required = false, defaultValue = "ALL") String action,
            @RequestParam(required = false, defaultValue = "all") String dateRange,
            @RequestParam(required = false) String startDate,
            @RequestParam(required = false) String endDate,
            @RequestParam(required = false, defaultValue = "performedAt") String sortField,
            @RequestParam(required = false, defaultValue = "desc") String sortDir,
            @RequestParam(required = false, defaultValue = "0") int page,
            @RequestParam(required = false, defaultValue = "10") int size
    ) {
        String currentUserId;
        try {
            currentUserId = SecurityUtils.getCurrentUserId();
        } catch (Exception e) {
            currentUserId = SecurityUtils.getCurrentUsername();
        }
        return ResponseEntity.ok(auditLogService.getUserAuditLogsPage(
                currentUserId, search, action, dateRange, startDate, endDate, sortField, sortDir, page, size
        ));
    }

    /**
     * GET /api/user/audit-logs/export
     * Exports the authenticated user's own forensic audit logs as CSV.
     */
    @GetMapping("/audit-logs/export")
    public ResponseEntity<byte[]> exportUserAuditLogs(
            @RequestParam(required = false) String search,
            @RequestParam(required = false, defaultValue = "ALL") String action,
            @RequestParam(required = false, defaultValue = "all") String dateRange,
            @RequestParam(required = false) String startDate,
            @RequestParam(required = false) String endDate,
            @RequestParam(required = false, defaultValue = "performedAt") String sortField,
            @RequestParam(required = false, defaultValue = "desc") String sortDir
    ) {
        String currentUserId;
        try {
            currentUserId = SecurityUtils.getCurrentUserId();
        } catch (Exception e) {
            currentUserId = SecurityUtils.getCurrentUsername();
        }
        byte[] csvBytes = auditLogService.exportUserAuditLogsCsv(
                currentUserId, search, action, dateRange, startDate, endDate, sortField, sortDir
        );
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=user-audit-logs.csv")
                .contentType(MediaType.parseMediaType("text/csv; charset=UTF-8"))
                .body(csvBytes);
    }

    /**
     * GET /api/user/activity
     * Returns the authenticated user's own vault audit events and sharing activity history.
     */
    @GetMapping("/activity")
    public ResponseEntity<List<Map<String, Object>>> getCurrentUserActivity() {
        String userId = SecurityUtils.getCurrentUserId();
        String currentUsername = userRepository.findById(userId)
                .map(User::getUsername)
                .orElse(userId);

        List<AuditLog> userLogs = auditLogRepository.findTop50ByUserIdOrderByCreatedAtDesc(userId);
        List<Map<String, Object>> result = new ArrayList<>();
        Set<String> seenSignatures = new HashSet<>();

        for (AuditLog al : userLogs) {
            String ts = al.getCreatedAt() != null ? al.getCreatedAt().format(DTF) : LocalDateTime.now().format(DTF);
            String action = al.getAction() != null ? al.getAction() : "AUDIT_EVENT";
            String details = al.getDetails() != null ? al.getDetails() : "";
            seenSignatures.add(action + "|" + details);

            Map<String, Object> item = new LinkedHashMap<>();
            String rawId = al.getLogId() != null ? al.getLogId() : al.getId();
            item.put("id", rawId != null ? rawId : UUID.randomUUID().toString());
            item.put("timestamp", ts);
            item.put("actor", currentUsername);
            item.put("action", action);
            item.put("resource", al.getResourceType() != null ? al.getResourceType() : "VAULT");
            item.put("ipAddress", al.getIpAddress() != null ? al.getIpAddress() : "127.0.0.1");
            item.put("status", al.getStatus() != null ? al.getStatus() : "SUCCESS");
            item.put("details", details);
            result.add(item);
        }

        List<ShareActivityLog> shareLogs = shareActivityLogRepository
                .findTop100ByActorUserIdOrRecipientUserIdOrderByCreatedAtDesc(userId, userId);
        for (ShareActivityLog sl : shareLogs) {
            String action = sl.getActionType() != null ? sl.getActionType() : "CREDENTIAL_SHARED";
            String details = sl.getDetails() != null ? sl.getDetails() : "";
            String sig = action + "|" + details;
            if (seenSignatures.contains(sig)) {
                continue;
            }
            seenSignatures.add(sig);

            String actorName = sl.getActorUserId() != null
                    ? userRepository.findById(sl.getActorUserId()).map(User::getUsername).orElse(sl.getActorUserId())
                    : "system";

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", sl.getId());
            item.put("timestamp", sl.getCreatedAt() != null ? sl.getCreatedAt().format(DTF) : LocalDateTime.now().format(DTF));
            item.put("actor", actorName);
            item.put("action", action);
            item.put("resource", "CREDENTIAL_SHARE");
            item.put("ipAddress", sl.getIpAddress() != null ? sl.getIpAddress() : "127.0.0.1");
            item.put("status", "SUCCESS");
            item.put("details", details);
            result.add(item);
        }

        result.sort((a, b) -> String.valueOf(b.get("timestamp")).compareTo(String.valueOf(a.get("timestamp"))));
        return ResponseEntity.ok(result);
    }

    /**
     * GET /api/user/notifications
     * Returns ONLY breach notifications:
     * - Admins: BREACH_ADMIN_ALERT notifications (and any personal BREACH_USER_NOTICE).
     * - Users: ONLY BREACH_USER_NOTICE notifications explicitly sent by an administrator.
     */
    @GetMapping("/notifications")
    public ResponseEntity<Map<String, Object>> getCurrentUserNotifications() {
        String userId = SecurityUtils.getCurrentUserId();
        boolean isAdmin = SecurityUtils.isAdmin();
        List<Map<String, Object>> notifications = new ArrayList<>();

        List<SecurityEvent> securityEvents = securityEventRepository.findByUserIdOrderByEventTimestampDesc(userId);
        for (SecurityEvent ev : securityEvents) {
            if (ev == null) continue;
            String type = ev.getEventType() != null ? ev.getEventType().toUpperCase(Locale.ROOT) : "";

            boolean includeAsAdminAlert = isAdmin && BreachMonitoringService.EVENT_TYPE_ADMIN_ALERT.equals(type);
            boolean includeAsUserNotice = BreachMonitoringService.EVENT_TYPE_USER_NOTICE.equals(type);
            if (!includeAsAdminAlert && !includeAsUserNotice) {
                continue;
            }

            String risk = ev.getRiskLevel() != null ? ev.getRiskLevel().toUpperCase(Locale.ROOT) : "HIGH";
            String severity = "HIGH".equals(risk) || "CRITICAL".equals(risk) ? "CRITICAL" : "HIGH";
            String raw = ev.getDetails() != null && !ev.getDetails().isBlank() ? ev.getDetails() : "";
            String[] parts = raw.split("\\r?\\n", 2);

            String title = includeAsAdminAlert
                    ? (!parts[0].isBlank() ? parts[0] : "New Breach Waiting for Review")
                    : "Breached Password Alert";
            String msgBody = includeAsAdminAlert
                    ? (parts.length > 1 && !parts[1].isBlank() ? parts[1] : raw)
                    : raw;
            String targetTab = includeAsAdminAlert ? "breaches" : "vault";
            String targetLabel = includeAsAdminAlert ? "Review in Breach Monitoring" : "Open My Passwords";

            LocalDateTime ts = ev.getEventTimestamp() != null ? ev.getEventTimestamp() : LocalDateTime.now();
            Map<String, Object> item = buildNotificationItem(
                    "sec-" + (ev.getEventId() != null ? ev.getEventId() : ev.getId()),
                    "BREACH",
                    severity,
                    title,
                    msgBody,
                    ts,
                    targetLabel,
                    targetTab,
                    "ALL"
            );
            if (includeAsAdminAlert && ev.getDeviceIdentifier() != null) {
                item.put("caseId", ev.getDeviceIdentifier());
            }
            notifications.add(item);
        }

        List<UserNotification> shareNotifications = userNotificationRepository.findByUserIdOrderByCreatedAtDesc(userId);
        for (UserNotification un : shareNotifications) {
            if (un == null) continue;
            LocalDateTime ts = un.getCreatedAt() != null ? un.getCreatedAt() : LocalDateTime.now();

            String ownerFullName = null;
            String ownerUsername = null;
            String recipientFullName = null;
            String recipientUsername = null;
            String credentialTitle = null;
            String categoryName = "General";
            String permission = "View";
            String status = "Active";
            String sharedAt = ts.format(DTF);
            String expiresAt = "Until manually revoked";
            String durationType = "UNTIL_REVOKED";
            boolean isOwner = false;

            if (un.getShareId() != null) {
                CredentialShare cs = credentialShareRepository.findById(un.getShareId()).orElse(null);
                if (cs != null) {
                    if (userId.equals(cs.getOwnerUserId())) {
                        isOwner = true;
                    }
                    ownerFullName = cs.getOwnerFullName();
                    if (ownerFullName == null || ownerFullName.isBlank() || ownerFullName.equals(cs.getOwnerUsername())) {
                        ownerFullName = userRepository.findById(cs.getOwnerUserId())
                                .map(User::getFullName)
                                .filter(fn -> !fn.isBlank())
                                .orElse(cs.getOwnerUsername());
                    }
                    ownerUsername = cs.getOwnerUsername();

                    recipientFullName = cs.getRecipientFullName();
                    if (recipientFullName == null || recipientFullName.isBlank() || recipientFullName.equals(cs.getRecipientUsername())) {
                        recipientFullName = userRepository.findById(cs.getRecipientUserId())
                                .map(User::getFullName)
                                .filter(fn -> !fn.isBlank())
                                .orElse(cs.getRecipientUsername());
                    }
                    recipientUsername = cs.getRecipientUsername();

                    credentialTitle = cs.getCredentialTitle();
                    if (cs.getCategoryName() != null && !cs.getCategoryName().isBlank()) {
                        categoryName = cs.getCategoryName();
                    }
                    permission = Boolean.TRUE.equals(cs.getCanEdit()) ? "Edit" : "View";

                    String rawStatus = cs.getStatus() != null ? cs.getStatus().toUpperCase(Locale.ROOT) : "ACTIVE";
                    if ("ACTIVE".equals(rawStatus) && cs.getExpiresAt() != null && cs.getExpiresAt().isBefore(LocalDateTime.now())) {
                        rawStatus = "EXPIRED";
                    }
                    status = "REVOKED".equals(rawStatus) ? "Revoked" : "EXPIRED".equals(rawStatus) ? "Expired" : "Active";

                    if (cs.getSharedAt() != null) {
                        sharedAt = cs.getSharedAt().format(DTF);
                    }
                    if (cs.getExpiresAt() != null) {
                        expiresAt = cs.getExpiresAt().format(DTF);
                    }
                    if (cs.getDurationType() != null) {
                        durationType = cs.getDurationType();
                    }
                }
            }

            if (credentialTitle == null && un.getCredentialId() != null) {
                Optional<Credential> credOpt = credentialRepository.findById(un.getCredentialId());
                if (credOpt.isPresent()) {
                    Credential c = credOpt.get();
                    if (c.getTitle() != null && !c.getTitle().isBlank()) {
                        credentialTitle = c.getTitle();
                    }
                    if (c.getCategoryName() != null && !c.getCategoryName().isBlank()) {
                        categoryName = c.getCategoryName();
                    }
                }
            }

            // Fallback parsing from un.getTitle() and un.getMessage() if not resolved from cs
            if (credentialTitle == null && un.getTitle() != null) {
                int colonIdx = un.getTitle().indexOf(':');
                if (colonIdx >= 0 && colonIdx < un.getTitle().length() - 1) {
                    credentialTitle = un.getTitle().substring(colonIdx + 1).trim();
                } else {
                    credentialTitle = "Saved credential";
                }
            }

            // Determine vault navigation: owner actions go to "Shared by Me", recipient actions go to "Shared with Me"
            boolean isOwnerNotice = isOwner || (un.getTitle() != null && (
                    un.getTitle().startsWith("Credential shared:") ||
                    un.getTitle().startsWith("Credential share expired:") ||
                    un.getTitle().startsWith("Password changed:") ||
                    un.getTitle().startsWith("Shared Password Changed:") ||
                    un.getTitle().startsWith("Shared credential updated:")));
            String vaultNav = isOwnerNotice ? "SHARED_BY_ME" : "SHARED_WITH_ME";
            String actionLabel = isOwnerNotice ? "Open Shared by Me" : "Open Shared with Me";

            Map<String, Object> item = buildNotificationItem(
                    "notif-" + un.getId(),
                    "SHARING",
                    un.getSeverity() != null ? un.getSeverity() : "INFO",
                    un.getTitle(),
                    un.getMessage(),
                    ts,
                    actionLabel,
                    "vault",
                    vaultNav
            );
            item.put("notificationType", un.getNotificationType());
            item.put("isRead", Boolean.TRUE.equals(un.getIsRead()));
            if (un.getShareId() != null) {
                item.put("shareId", un.getShareId());
            }
            if (un.getCredentialId() != null) {
                item.put("credentialId", un.getCredentialId());
            }
            item.put("sharedBy", ownerFullName != null ? ownerFullName : "—");
            item.put("sharedByUsername", ownerUsername != null ? ownerUsername : "");
            item.put("sharedWith", recipientFullName != null ? recipientFullName : "—");
            item.put("sharedWithUsername", recipientUsername != null ? recipientUsername : "");
            item.put("credentialName", credentialTitle != null ? credentialTitle : "Saved credential");
            item.put("categoryName", categoryName);
            item.put("permission", permission);
            item.put("status", status);
            item.put("sharedAt", sharedAt);
            item.put("expiresAt", expiresAt);
            item.put("durationType", durationType);

            notifications.add(item);
        }

        notifications.sort((a, b) -> String.valueOf(b.get("timestamp")).compareTo(String.valueOf(a.get("timestamp"))));

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("notifications", notifications);
        response.put("totalCount", notifications.size());
        response.put("alertCount", notifications.size());
        return ResponseEntity.ok(response);
    }

    /**
     * PATCH /api/user/notifications/{notificationId}/read
     * Marks a persisted sharing notification as read for the authenticated JWT user.
     */
    @PatchMapping("/notifications/{notificationId}/read")
    @Transactional
    public ResponseEntity<Map<String, Object>> markNotificationRead(@PathVariable String notificationId) {
        String userId = SecurityUtils.getCurrentUserId();
        String targetRawId = notificationId != null ? notificationId.trim() : "";
        if (targetRawId.startsWith("notif-")) {
            String rawId = targetRawId.substring(6);
            userNotificationRepository.findByIdAndUserId(rawId, userId).ifPresent(n -> {
                n.setIsRead(true);
                userNotificationRepository.save(n);
            });
        }
        return ResponseEntity.ok(Map.of("ok", true));
    }

    /**
     * PATCH /api/user/notifications/read-all
     * Marks all persisted sharing notifications as read for the authenticated JWT user.
     */
    @PatchMapping("/notifications/read-all")
    @Transactional
    public ResponseEntity<Map<String, Object>> markAllNotificationsRead() {
        String userId = SecurityUtils.getCurrentUserId();
        List<UserNotification> list = userNotificationRepository.findByUserIdOrderByCreatedAtDesc(userId);
        for (UserNotification n : list) {
            n.setIsRead(true);
        }
        if (!list.isEmpty()) {
            userNotificationRepository.saveAll(list);
        }
        return ResponseEntity.ok(Map.of("ok", true));
    }

    /**
     * DELETE /api/user/notifications/{notificationId}
     * Deletes a single breach or sharing notification belonging strictly to the authenticated JWT user.
     */
    @DeleteMapping("/notifications/{notificationId}")
    @Transactional
    public ResponseEntity<Map<String, Object>> deleteCurrentUserNotification(@PathVariable String notificationId) {
        String userId = SecurityUtils.getCurrentUserId();
        boolean isAdmin = SecurityUtils.isAdmin();
        String targetRawId = notificationId != null ? notificationId.trim() : "";

        if (targetRawId.startsWith("notif-")) {
            String rawId = targetRawId.substring(6);
            Optional<UserNotification> unOpt = userNotificationRepository.findByIdAndUserId(rawId, userId);
            if (unOpt.isPresent()) {
                userNotificationRepository.delete(unOpt.get());
                return ResponseEntity.ok(Map.of(
                        "deletedCount", 1,
                        "message", "Notification deleted."
                ));
            }
        }

        // Direct lookup for raw UserNotification ID
        Optional<UserNotification> directUnOpt = userNotificationRepository.findByIdAndUserId(targetRawId, userId);
        if (directUnOpt.isPresent()) {
            userNotificationRepository.delete(directUnOpt.get());
            return ResponseEntity.ok(Map.of(
                    "deletedCount", 1,
                    "message", "Notification deleted."
            ));
        }

        String secId = targetRawId;
        if (secId.startsWith("sec-")) {
            secId = secId.substring(4);
        }
        if (secId.isBlank()) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.NOT_FOUND).body(Map.of("deletedCount", 0, "message", "Notification not found."));
        }

        List<SecurityEvent> securityEvents = securityEventRepository.findByUserIdOrderByEventTimestampDesc(userId);
        List<SecurityEvent> toDelete = new ArrayList<>();
        for (SecurityEvent ev : securityEvents) {
            if (ev == null) continue;
            if (!isDeletableBreachNotificationType(ev.getEventType(), isAdmin)) {
                continue;
            }
            if (secId.equals(ev.getEventId()) || secId.equals(ev.getId()) || targetRawId.equals(ev.getEventId()) || targetRawId.equals(ev.getId())) {
                toDelete.add(ev);
            }
        }

        if (!toDelete.isEmpty()) {
            securityEventRepository.deleteAll(toDelete);
            return ResponseEntity.ok(Map.of(
                    "deletedCount", toDelete.size(),
                    "message", "Notification deleted."
            ));
        }

        return ResponseEntity.status(org.springframework.http.HttpStatus.NOT_FOUND).body(Map.of(
                "deletedCount", 0,
                "message", "Notification not found."
        ));
    }

    /**
     * DELETE /api/user/notifications
     * Clears all breach and sharing notifications belonging strictly to the authenticated JWT user.
     */
    @DeleteMapping("/notifications")
    @Transactional
    public ResponseEntity<Map<String, Object>> clearAllCurrentUserNotifications() {
        String userId = SecurityUtils.getCurrentUserId();
        boolean isAdmin = SecurityUtils.isAdmin();
        List<SecurityEvent> securityEvents = securityEventRepository.findByUserIdOrderByEventTimestampDesc(userId);
        List<SecurityEvent> toDelete = new ArrayList<>();
        for (SecurityEvent ev : securityEvents) {
            if (ev != null && isDeletableBreachNotificationType(ev.getEventType(), isAdmin)) {
                toDelete.add(ev);
            }
        }
        if (!toDelete.isEmpty()) {
            securityEventRepository.deleteAll(toDelete);
        }
        List<UserNotification> shareNotifications = userNotificationRepository.findByUserIdOrderByCreatedAtDesc(userId);
        int shareCount = shareNotifications.size();
        if (!shareNotifications.isEmpty()) {
            userNotificationRepository.deleteAll(shareNotifications);
        }
        return ResponseEntity.ok(Map.of(
                "deletedCount", toDelete.size() + shareCount,
                "message", "All notifications cleared."
        ));
    }

    private boolean isDeletableBreachNotificationType(String rawType, boolean isAdmin) {
        String type = rawType != null ? rawType.toUpperCase(Locale.ROOT) : "";
        boolean isAdminAlert = isAdmin && BreachMonitoringService.EVENT_TYPE_ADMIN_ALERT.equals(type);
        boolean isUserNotice = BreachMonitoringService.EVENT_TYPE_USER_NOTICE.equals(type);
        return isAdminAlert || isUserNotice;
    }

    private Map<String, Object> buildNotificationItem(String id,
                                                      String category,
                                                      String severity,
                                                      String title,
                                                      String message,
                                                      LocalDateTime timestamp,
                                                      String actionLabel,
                                                      String actionTab,
                                                      String vaultNav) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", id);
        item.put("category", category);
        item.put("severity", severity);
        item.put("title", title);
        item.put("message", message);
        item.put("timestamp", timestamp != null ? timestamp.format(DTF) : LocalDateTime.now().format(DTF));
        item.put("actionLabel", actionLabel);
        item.put("actionTab", actionTab);
        item.put("vaultNav", vaultNav);
        return item;
    }

    private void syncMissingShareNotifications(String userId) {
        if (userId == null || userId.isBlank()) return;
        try {
            List<CredentialShare> ownerShares = credentialShareRepository.findByOwnerUserIdOrderBySharedAtDesc(userId);
            for (CredentialShare cs : ownerShares) {
                if (cs.getId() != null && !userNotificationRepository.existsByUserIdAndShareId(userId, cs.getId())) {
                    String recipientName = cs.getRecipientFullName() != null && !cs.getRecipientFullName().isBlank()
                            ? cs.getRecipientFullName()
                            : (cs.getRecipientUsername() != null ? cs.getRecipientUsername() : "Recipient");
                    String cat = cs.getCategoryName() != null && !cs.getCategoryName().isBlank() ? cs.getCategoryName() : "General";
                    String perm = Boolean.TRUE.equals(cs.getCanEdit()) ? "Edit" : "View";
                    String rawStatus = cs.getStatus() != null ? cs.getStatus().toUpperCase(Locale.ROOT) : "ACTIVE";
                    if ("ACTIVE".equals(rawStatus) && cs.getExpiresAt() != null && cs.getExpiresAt().isBefore(LocalDateTime.now())) {
                        rawStatus = "EXPIRED";
                    }
                    String stLabel = "REVOKED".equals(rawStatus) ? "Revoked" : "EXPIRED".equals(rawStatus) ? "Expired" : "Active";
                    String accessTxt = cs.getExpiresAt() != null ? "Expires " + cs.getExpiresAt().format(DTF) : "Until manually revoked";
                    String msg = "You shared \"" + cs.getCredentialTitle() + "\" with " + recipientName
                            + " • Category: " + cat + " • Permission: " + perm + " • Status: " + stLabel + " • Access: " + accessTxt + ".";

                    UserNotification un = new UserNotification();
                    un.setId(UUID.randomUUID().toString());
                    un.setUserId(userId);
                    un.setShareId(cs.getId());
                    un.setCredentialId(cs.getCredentialId());
                    un.setNotificationType("CREDENTIAL_SHARED");
                    un.setTitle("Credential shared: " + cs.getCredentialTitle());
                    un.setMessage(msg);
                    un.setSeverity("INFO");
                    un.setIsRead(false);
                    un.setCreatedAt(cs.getSharedAt() != null ? cs.getSharedAt() : LocalDateTime.now());
                    userNotificationRepository.save(un);
                }
            }

            List<CredentialShare> recipientShares = credentialShareRepository.findByRecipientUserIdOrderBySharedAtDesc(userId);
            for (CredentialShare cs : recipientShares) {
                if (cs.getId() != null && !userNotificationRepository.existsByUserIdAndShareId(userId, cs.getId())) {
                    String ownerName = cs.getOwnerFullName() != null && !cs.getOwnerFullName().isBlank()
                            ? cs.getOwnerFullName()
                            : (cs.getOwnerUsername() != null ? cs.getOwnerUsername() : "User");
                    String cat = cs.getCategoryName() != null && !cs.getCategoryName().isBlank() ? cs.getCategoryName() : "General";
                    String perm = Boolean.TRUE.equals(cs.getCanEdit()) ? "Edit" : "View";
                    String rawStatus = cs.getStatus() != null ? cs.getStatus().toUpperCase(Locale.ROOT) : "ACTIVE";
                    if ("ACTIVE".equals(rawStatus) && cs.getExpiresAt() != null && cs.getExpiresAt().isBefore(LocalDateTime.now())) {
                        rawStatus = "EXPIRED";
                    }
                    String stLabel = "REVOKED".equals(rawStatus) ? "Revoked" : "EXPIRED".equals(rawStatus) ? "Expired" : "Active";
                    String accessTxt = cs.getExpiresAt() != null ? "Expires " + cs.getExpiresAt().format(DTF) : "Until manually revoked";
                    String msg = ownerName + " shared \"" + cs.getCredentialTitle() + "\" with you"
                            + " • Category: " + cat + " • Permission: " + perm + " • Status: " + stLabel + " • Access: " + accessTxt + ".";

                    UserNotification un = new UserNotification();
                    un.setId(UUID.randomUUID().toString());
                    un.setUserId(userId);
                    un.setShareId(cs.getId());
                    un.setCredentialId(cs.getCredentialId());
                    un.setNotificationType("CREDENTIAL_SHARED");
                    un.setTitle("Credential shared with you: " + cs.getCredentialTitle());
                    un.setMessage(msg);
                    un.setSeverity("INFO");
                    un.setIsRead(false);
                    un.setCreatedAt(cs.getSharedAt() != null ? cs.getSharedAt() : LocalDateTime.now());
                    userNotificationRepository.save(un);
                }
            }
        } catch (Exception ignored) {
        }
    }
}
