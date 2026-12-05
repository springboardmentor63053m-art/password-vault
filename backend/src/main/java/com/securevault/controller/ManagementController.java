package com.securevault.controller;

import com.securevault.dto.UserDto;
import com.securevault.model.User;
import com.securevault.service.AuthService;
import com.securevault.service.ThreatService;
import com.securevault.service.AuditLogService;
import com.securevault.security.SecurityUtils;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

@RestController
@RequestMapping("/api")
public class ManagementController {

    private final AuthService authService;
    private final ThreatService threatService;
    private final com.securevault.service.SecurityMonitoringService securityMonitoringService;
    private final com.securevault.service.LoginActivityService loginActivityService;
    private final com.securevault.service.CredentialSharingActivityService credentialSharingActivityService;
    private final com.securevault.service.SuspiciousActivityDetectionService suspiciousActivityDetectionService;
    private final com.securevault.repository.AuditLogRepository auditLogRepository;
    private final com.securevault.repository.UserRepository userRepository;
    private final com.securevault.service.IpBlockingService ipBlockingService;
    private final AuditLogService auditLogService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    @Value("${app.features.enable-simulation:false}")
    private boolean enableSimulationEndpoints;

    public ManagementController(AuthService authService,
                                ThreatService threatService,
                                com.securevault.service.SecurityMonitoringService securityMonitoringService,
                                com.securevault.service.LoginActivityService loginActivityService,
                                com.securevault.service.CredentialSharingActivityService credentialSharingActivityService,
                                com.securevault.service.SuspiciousActivityDetectionService suspiciousActivityDetectionService,
                                com.securevault.repository.AuditLogRepository auditLogRepository,
                                com.securevault.repository.UserRepository userRepository,
                                com.securevault.service.IpBlockingService ipBlockingService,
                                AuditLogService auditLogService) {
        this.authService = authService;
        this.threatService = threatService;
        this.securityMonitoringService = securityMonitoringService;
        this.loginActivityService = loginActivityService;
        this.credentialSharingActivityService = credentialSharingActivityService;
        this.suspiciousActivityDetectionService = suspiciousActivityDetectionService;
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
        this.ipBlockingService = ipBlockingService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/users")
    public ResponseEntity<List<UserDto>> getUsers() {
        return ResponseEntity.ok(authService.getAllUsers());
    }

    @PostMapping("/users/bulk-import")
    public ResponseEntity<Map<String, Object>> bulkImportUsers(
            @RequestBody List<Map<String, String>> users,
            HttpServletRequest request) {
        Map<String, Object> result = authService.bulkImportUsers(users);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            String adminUsername = SecurityUtils.getCurrentUsername();
            String clientIp = getClientIp(request);
            String userAgent = request != null ? request.getHeader("User-Agent") : null;
            auditLogService.logAction(
                    adminId,
                    adminUsername,
                    "USERS_IMPORTED",
                    null,
                    "USER",
                    "User Accounts",
                    userAgent,
                    clientIp,
                    "Administrator executed bulk import of " + (users != null ? users.size() : 0) + " user accounts.",
                    "Bulk user import executed",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(result);
    }

    @PatchMapping("/users/{id}/role")
    public ResponseEntity<UserDto> updateUserRole(
            @PathVariable String id,
            @RequestBody Map<String, String> body,
            HttpServletRequest request) {
        String role = body.getOrDefault("role", "user");
        UserDto updated = authService.updateUserRole(id, role);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            String adminUsername = SecurityUtils.getCurrentUsername();
            String targetFullName = (updated.getFullName() != null && !updated.getFullName().isBlank())
                    ? updated.getFullName()
                    : updated.getUsername();
            String clientIp = getClientIp(request);
            String userAgent = request != null ? request.getHeader("User-Agent") : null;
            auditLogService.logAction(
                    adminId,
                    adminUsername,
                    "USER_ROLE_UPDATED",
                    id,
                    "USER",
                    targetFullName,
                    userAgent,
                    clientIp,
                    "Administrator changed role of " + targetFullName + " to " + role.toUpperCase() + ".",
                    "Role changed to " + role.toUpperCase(),
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(updated);
    }

    @RequestMapping(value = "/users/{id}/status", method = {RequestMethod.PATCH, RequestMethod.PUT, RequestMethod.POST})
    public ResponseEntity<UserDto> toggleUserStatus(
            @PathVariable String id,
            HttpServletRequest request) {
        UserDto updated = authService.toggleUserStatus(id);
        return ResponseEntity.ok(updated);
    }

    @PatchMapping("/users/{id}/unlock")
    public ResponseEntity<UserDto> unlockUser(
            @PathVariable String id,
            HttpServletRequest request) {
        UserDto updated = authService.unlockUser(id);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            String adminUsername = SecurityUtils.getCurrentUsername();
            String targetFullName = (updated.getFullName() != null && !updated.getFullName().isBlank())
                    ? updated.getFullName()
                    : updated.getUsername();
            String clientIp = getClientIp(request);
            String userAgent = request != null ? request.getHeader("User-Agent") : null;
            auditLogService.logAction(
                    adminId,
                    adminUsername,
                    "USER_UNLOCKED",
                    id,
                    "USER",
                    targetFullName,
                    userAgent,
                    clientIp,
                    "Administrator unlocked account for " + targetFullName + " and reset failed login attempts.",
                    "Account unlocked and reset",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(updated);
    }

    @PutMapping("/users/{id}")
    public ResponseEntity<UserDto> updateUser(
            @PathVariable String id,
            @RequestBody Map<String, String> body,
            HttpServletRequest request) {
        UserDto updated = authService.updateUserDetails(id, body.get("fullName"), body.get("email"));
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            String adminUsername = SecurityUtils.getCurrentUsername();
            String targetFullName = (updated.getFullName() != null && !updated.getFullName().isBlank())
                    ? updated.getFullName()
                    : updated.getUsername();
            String clientIp = getClientIp(request);
            String userAgent = request != null ? request.getHeader("User-Agent") : null;
            auditLogService.logAction(
                    adminId,
                    adminUsername,
                    "USER_UPDATED",
                    id,
                    "USER",
                    targetFullName,
                    userAgent,
                    clientIp,
                    "Administrator updated profile details for " + targetFullName + ".",
                    "Profile updated: " + updated.getEmail(),
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(updated);
    }

    @RequestMapping(value = "/users/{id}", method = {RequestMethod.DELETE, RequestMethod.POST})
    public ResponseEntity<Map<String, Object>> deleteUser(
            @PathVariable String id,
            HttpServletRequest request) {
        authService.deleteUser(id);
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("success", true);
        resp.put("message", "User deleted successfully.");
        return ResponseEntity.ok(resp);
    }

    @GetMapping("/system/stats")
    public ResponseEntity<Map<String, Object>> getSystemStats() {
        List<UserDto> users = authService.getAllUsers();
        long adminCount = users.stream().filter(u -> "ADMIN".equalsIgnoreCase(u.getRole())).count();
        long activeCount = users.stream().filter(u -> Boolean.TRUE.equals(u.getIsActive())).count();

        Map<String, Object> threatMetrics = threatService.getThreatMetrics();
        long activeThreats = threatMetrics != null && threatMetrics.get("activeThreats") instanceof Number
                ? ((Number) threatMetrics.get("activeThreats")).longValue() : 0L;
        long blockedToday = threatMetrics != null && threatMetrics.get("blockedAttempts") instanceof Number
                ? ((Number) threatMetrics.get("blockedAttempts")).longValue() : 0L;

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalUsers", users.size());
        stats.put("adminUsers", adminCount);
        stats.put("standardUsers", users.size() - adminCount);
        stats.put("activeUsers", activeCount);
        stats.put("encryptionAlgorithm", "AES-256-GCM Hardware Accelerated");
        stats.put("vaultStatus", "OPERATIONAL & ENCRYPTED");
        stats.put("activeThreats", activeThreats);
        stats.put("blockedIntrusionsToday", blockedToday);
        stats.put("lastIntegrityCheck", LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));

        return ResponseEntity.ok(stats);
    }

    @GetMapping("/system/audit-logs")
    public ResponseEntity<Map<String, Object>> getAuditLogs(
            @RequestParam(required = false) String search,
            @RequestParam(required = false, defaultValue = "ALL") String action,
            @RequestParam(required = false, defaultValue = "ALL") String user,
            @RequestParam(required = false, defaultValue = "all") String dateRange,
            @RequestParam(required = false) String startDate,
            @RequestParam(required = false) String endDate,
            @RequestParam(required = false, defaultValue = "performedAt") String sortField,
            @RequestParam(required = false, defaultValue = "desc") String sortDir,
            @RequestParam(required = false, defaultValue = "0") int page,
            @RequestParam(required = false, defaultValue = "10") int size
    ) {
        if (!SecurityUtils.isAdmin()) {
            return ResponseEntity.status(403).body(Map.of("message", "Access denied: Administrator privileges required."));
        }
        return ResponseEntity.ok(auditLogService.getAuditLogsPage(
                search, action, user, dateRange, startDate, endDate, sortField, sortDir, page, size
        ));
    }

    @GetMapping("/system/audit-logs/export")
    public ResponseEntity<byte[]> exportAuditLogs(
            @RequestParam(required = false) String search,
            @RequestParam(required = false, defaultValue = "ALL") String action,
            @RequestParam(required = false, defaultValue = "ALL") String user,
            @RequestParam(required = false, defaultValue = "all") String dateRange,
            @RequestParam(required = false) String startDate,
            @RequestParam(required = false) String endDate,
            @RequestParam(required = false, defaultValue = "performedAt") String sortField,
            @RequestParam(required = false, defaultValue = "desc") String sortDir,
            HttpServletRequest request
    ) {
        if (!SecurityUtils.isAdmin()) {
            return ResponseEntity.status(403).body(null);
        }
        byte[] csvBytes = auditLogService.exportAuditLogsCsv(
                search, action, user, dateRange, startDate, endDate, sortField, sortDir
        );
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            String adminUsername = SecurityUtils.getCurrentUsername();
            String clientIp = getClientIp(request);
            String userAgent = request != null ? request.getHeader("User-Agent") : null;
            auditLogService.logAction(
                    adminId,
                    adminUsername,
                    "AUDIT_LOGS_EXPORTED",
                    null,
                    "AUDIT_LOGS",
                    "Audit Log Records",
                    userAgent,
                    clientIp,
                    "Administrator exported forensic audit trail to CSV.",
                    "Audit log records exported",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"audit-logs-" + LocalDate.now() + ".csv\"")
                .contentType(MediaType.parseMediaType("text/csv; charset=UTF-8"))
                .body(csvBytes);
    }

    @GetMapping("/security/monitoring")
    public ResponseEntity<Map<String, Object>> getSecurityMonitoring() {
        return ResponseEntity.ok(securityMonitoringService.getSecurityMonitoringData());
    }

    @GetMapping("/security/login-activity")
    public ResponseEntity<Map<String, Object>> getLoginActivity(
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "ALL") String status,
            @RequestParam(defaultValue = "ALL") String browser,
            @RequestParam(defaultValue = "ALL") String dateRange,
            @RequestParam(required = false) String startDate,
            @RequestParam(required = false) String endDate,
            @RequestParam(defaultValue = "newest") String sort,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size
    ) {
        return ResponseEntity.ok(loginActivityService.getLoginActivityPage(
                search, status, browser, dateRange, startDate, endDate, sort, page, size
        ));
    }

    @GetMapping("/security/sharing-activity")
    public ResponseEntity<Map<String, Object>> getSharingActivity(
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "ALL") String status,
            @RequestParam(defaultValue = "ALL") String permission,
            @RequestParam(defaultValue = "newest") String sort,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size
    ) {
        return ResponseEntity.ok(credentialSharingActivityService.getSharingActivityPage(
                search, status, permission, sort, page, size
        ));
    }

    @GetMapping("/security/suspicious-activity")
    public ResponseEntity<Map<String, Object>> getSuspiciousActivity(
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "ALL") String status,
            @RequestParam(defaultValue = "ALL") String severity,
            @RequestParam(defaultValue = "newest") String sort,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size
    ) {
        if (!SecurityUtils.isAdmin()) {
            return ResponseEntity.status(403).body(Map.of("message", "Access denied: Administrator privileges required."));
        }
        return ResponseEntity.ok(suspiciousActivityDetectionService.getSuspiciousActivityPage(
                search, status, severity, sort, page, size
        ));
    }

    @GetMapping("/security/suspicious-activity/{id}/details")
    public ResponseEntity<?> getSuspiciousActivityDetails(@PathVariable String id) {
        if (!SecurityUtils.isAdmin()) {
            return ResponseEntity.status(403).body(Map.of("message", "Access denied: Administrator privileges required."));
        }
        return suspiciousActivityDetectionService.getAlertDetails(id)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(404).body(null));
    }

    @PatchMapping("/security/suspicious-activity/{id}/status")
    public ResponseEntity<?> updateSuspiciousActivityStatus(
            @PathVariable String id,
            @RequestBody(required = false) Map<String, String> body
    ) {
        if (!SecurityUtils.isAdmin()) {
            return ResponseEntity.status(403).body(Map.of("message", "Access denied: Administrator privileges required."));
        }
        String status = body != null ? body.get("status") : null;
        String notes = body != null ? body.get("notes") : null;
        String admin = SecurityUtils.getCurrentUsername();
        if (admin == null || admin.isBlank()) {
            admin = "SYSTEM";
        }

        return suspiciousActivityDetectionService.updateAlertStatus(id, status, notes, admin)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(404).body(null));
    }

    @PostMapping("/security/sessions/{id}/revoke")
    public ResponseEntity<Map<String, Object>> revokeSession(
            @PathVariable String id,
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request) {
        String admin = (body != null && body.containsKey("admin")) ? body.get("admin") : SecurityUtils.getCurrentUsername();
        boolean success = securityMonitoringService.revokeSession(id, admin);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            auditLogService.logAction(
                    adminId,
                    admin,
                    "SESSION_REVOKED",
                    id,
                    "USER_SESSION",
                    "Session: " + id,
                    request != null ? request.getHeader("User-Agent") : null,
                    getClientIp(request),
                    "Administrator revoked active user session " + id + ".",
                    "Session revoked",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(Map.of("success", success, "message", "Session " + id + " revoked successfully."));
    }

    @PostMapping("/security/devices/{id}/trust")
    public ResponseEntity<Map<String, Object>> updateDeviceTrust(
            @PathVariable String id,
            @RequestBody Map<String, String> body,
            HttpServletRequest request) {
        String status = body.getOrDefault("status", "TRUSTED");
        String admin = body.getOrDefault("admin", SecurityUtils.getCurrentUsername());
        boolean success = securityMonitoringService.updateDeviceTrust(id, status, admin);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            auditLogService.logAction(
                    adminId,
                    admin,
                    "DEVICE_TRUST_UPDATED",
                    id,
                    "USER_DEVICE",
                    "Device: " + id,
                    request != null ? request.getHeader("User-Agent") : null,
                    getClientIp(request),
                    "Administrator updated device trust status to " + status + ".",
                    "Trust status: " + status,
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(Map.of("success", success, "message", "Device trust status updated to " + status));
    }

    @DeleteMapping("/security/devices/{id}")
    public ResponseEntity<Map<String, Object>> removeDevice(
            @PathVariable String id,
            @RequestParam(required = false) String admin,
            HttpServletRequest request) {
        String finalAdmin = admin != null ? admin : SecurityUtils.getCurrentUsername();
        boolean success = securityMonitoringService.removeDevice(id, finalAdmin);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            auditLogService.logAction(
                    adminId,
                    finalAdmin,
                    "DEVICE_REMOVED",
                    id,
                    "USER_DEVICE",
                    "Device: " + id,
                    request != null ? request.getHeader("User-Agent") : null,
                    getClientIp(request),
                    "Administrator removed device " + id + " from trusted registry.",
                    "Device removed",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(Map.of("success", success, "message", "Device removed."));
    }

    @PostMapping("/security/audit/scan")
    public ResponseEntity<Map<String, Object>> runSecurityScan(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request) {
        String admin = (body != null && body.containsKey("admin")) ? body.get("admin") : SecurityUtils.getCurrentUsername();
        Map<String, Object> result = securityMonitoringService.executeSecurityAudit(admin);
        try {
            String adminId = SecurityUtils.getCurrentUserId();
            auditLogService.logAction(
                    adminId,
                    admin,
                    "SECURITY_SCAN_EXECUTED",
                    null,
                    "SYSTEM_SECURITY",
                    "Cryptographic Security Audit",
                    request != null ? request.getHeader("User-Agent") : null,
                    getClientIp(request),
                    "Administrator executed complete cryptographic security audit.",
                    "Full scan executed",
                    "SUCCESS"
            );
        } catch (Exception ignored) {}
        return ResponseEntity.ok(result);
    }

    @GetMapping("/system/threats")
    public ResponseEntity<Map<String, Object>> getThreatAnalytics(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        return ResponseEntity.ok(threatService.getThreatDashboard(dateRange));
    }

    @GetMapping("/system/threats/summary")
    public ResponseEntity<Map<String, Object>> getThreatSummary(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        Map<String, Object> dashboard = threatService.getThreatDashboard(dateRange);
        @SuppressWarnings("unchecked")
        Map<String, Object> summary = (Map<String, Object>) dashboard.get("summaryCards");
        return ResponseEntity.ok(summary != null ? summary : dashboard);
    }

    @GetMapping("/system/threats/trends")
    public ResponseEntity<Object> getThreatTrends(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        Map<String, Object> dashboard = threatService.getThreatDashboard(dateRange);
        return ResponseEntity.ok(dashboard.getOrDefault("threatTrends", List.of()));
    }

    @GetMapping("/system/threats/distribution")
    public ResponseEntity<Object> getThreatTypeDistribution(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        Map<String, Object> dashboard = threatService.getThreatDashboard(dateRange);
        return ResponseEntity.ok(dashboard.getOrDefault("threatTypeDistribution", List.of()));
    }

    @GetMapping("/system/threats/devices")
    public ResponseEntity<Map<String, Object>> getDeviceAndLocationAnalysis(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        return ResponseEntity.ok(threatService.getDeviceAndLocationAnalysis(dateRange));
    }

    @GetMapping("/system/threats/ips")
    public ResponseEntity<List<Map<String, Object>>> getIpRiskAnalysis(
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        return ResponseEntity.ok(threatService.getIpRiskAnalysis(dateRange));
    }

    @GetMapping("/system/threats/ips/{ip}/details")
    public ResponseEntity<Map<String, Object>> getIpDetails(
            @PathVariable String ip,
            @RequestParam(required = false, defaultValue = "7d") String dateRange) {
        return ResponseEntity.ok(threatService.getIpDetails(ip, dateRange));
    }

    @PostMapping("/system/threats/ips/block")
    public ResponseEntity<Map<String, Object>> blockIp(
            @RequestBody Map<String, String> body,
            Principal principal,
            HttpServletRequest request) {
        String ipAddress = body.get("ipAddress");
        String reason = body.getOrDefault("reason", "Flagged for anomalous security threats");
        String adminUsername = principal != null ? principal.getName() : SecurityUtils.getCurrentUsername();

        try {
            var blocked = ipBlockingService.blockIp(ipAddress, reason, adminUsername);
            try {
                String adminId = SecurityUtils.getCurrentUserId();
                String clientIp = getClientIp(request);
                String userAgent = request != null ? request.getHeader("User-Agent") : null;
                auditLogService.logAction(
                        adminId,
                        adminUsername,
                        "IP_BLOCKED",
                        ipAddress,
                        "SECURITY_PERIMETER",
                        "IP " + ipAddress,
                        userAgent,
                        clientIp,
                        "Administrator blocked IP address at perimeter: " + reason,
                        reason,
                        "SUCCESS"
                );
            } catch (Exception ignored) {}

            return ResponseEntity.ok(Map.of(
                    "success", true,
                    "message", "IP address " + ipAddress + " has been blocked at perimeter.",
                    "status", "BLOCKED",
                    "ipAddress", ipAddress,
                    "blockedBy", blocked.getBlockedBy() != null ? blocked.getBlockedBy() : adminUsername,
                    "reason", blocked.getReason() != null ? blocked.getReason() : reason
            ));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "message", e.getMessage()
            ));
        }
    }

    @PostMapping("/system/threats/ips/unblock")
    public ResponseEntity<Map<String, Object>> unblockIp(
            @RequestBody Map<String, String> body,
            Principal principal,
            HttpServletRequest request) {
        String ipAddress = body.get("ipAddress");
        String adminUsername = principal != null ? principal.getName() : SecurityUtils.getCurrentUsername();

        try {
            boolean unblocked = ipBlockingService.unblockIp(ipAddress, adminUsername);
            try {
                String adminId = SecurityUtils.getCurrentUserId();
                String clientIp = getClientIp(request);
                String userAgent = request != null ? request.getHeader("User-Agent") : null;
                auditLogService.logAction(
                        adminId,
                        adminUsername,
                        "IP_UNBLOCKED",
                        ipAddress,
                        "SECURITY_PERIMETER",
                        "IP " + ipAddress,
                        userAgent,
                        clientIp,
                        "Administrator unblocked perimeter IP address " + ipAddress + ".",
                        "Perimeter access unblocked",
                        "SUCCESS"
                );
            } catch (Exception ignored) {}

            return ResponseEntity.ok(Map.of(
                    "success", unblocked,
                    "message", unblocked ? "IP address " + ipAddress + " unblocked. Perimeter access restored." : "IP address was not actively blocked.",
                    "status", "ACTIVE",
                    "ipAddress", ipAddress != null ? ipAddress : ""
            ));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "message", e.getMessage()
            ));
        }
    }

    @PatchMapping("/system/threats/{id}/status")
    public ResponseEntity<Map<String, Object>> updateThreatStatus(
            @PathVariable String id,
            @RequestBody Map<String, String> body) {
        String status = body.getOrDefault("status", "OPEN");
        String notes = body.getOrDefault("notes", "");
        String currentAdmin = SecurityUtils.getCurrentUsername();
        String reviewer = (currentAdmin != null && !currentAdmin.isBlank()) ? currentAdmin : body.getOrDefault("reviewer", "SYSTEM");
        boolean updated = threatService.updateAlertStatus(id, status, notes, reviewer);
        return ResponseEntity.ok(Map.of("success", updated, "status", status, "message", "Alert status updated successfully."));
    }

    @PostMapping("/system/events")
    public ResponseEntity<Map<String, Object>> logSecurityEvent(@RequestBody Map<String, String> body) {
        if (!enableSimulationEndpoints) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("success", false, "message", "Simulation and synthetic event endpoints are disabled in this environment."));
        }
        String userId = body.get("userId");
        String eventType = body.getOrDefault("eventType", "SUSPICIOUS_ACTIVITY");
        String sourceIp = body.getOrDefault("sourceIp", "127.0.0.1");
        String device = body.getOrDefault("device", "Unknown Device");
        String result = body.getOrDefault("result", "FAILURE");
        String details = body.getOrDefault("details", "Custom logged security event");

        var event = threatService.logSecurityEvent(userId, eventType, sourceIp, device, result, details);
        return ResponseEntity.ok(Map.of("success", true, "eventId", event.getEventId(), "message", "Security event recorded."));
    }

    @PostMapping("/system/threats/{id}/resolve")
    public ResponseEntity<Map<String, Object>> resolveThreat(@PathVariable String id) {
        boolean resolved = threatService.resolveIncident(id);
        return ResponseEntity.ok(Map.of("success", resolved, "message", "Threat incident marked as resolved."));
    }

    @PostMapping("/system/threats/{id}/block")
    public ResponseEntity<Map<String, Object>> blockThreat(@PathVariable String id) {
        boolean blocked = threatService.blockThreat(id);
        return ResponseEntity.ok(Map.of("success", blocked, "message", "Threat blocked and IP neutralized."));
    }

    @PostMapping("/system/threats/simulate")
    public ResponseEntity<Map<String, Object>> simulateAttack(@RequestBody Map<String, Object> attack) {
        if (!enableSimulationEndpoints) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("success", false, "message", "Simulation and synthetic event endpoints are disabled in this environment."));
        }
        threatService.registerNewThreat(attack);
        return ResponseEntity.ok(Map.of("success", true, "message", "Threat incident registered."));
    }

    private String getClientIp(HttpServletRequest request) {
        if (request == null) return "127.0.0.1";
        return AuditLogService.sanitizeIp(IpAddressUtils.getClientIp(request, trustedProxies));
    }
}
