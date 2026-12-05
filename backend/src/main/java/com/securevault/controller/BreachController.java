package com.securevault.controller;

import com.securevault.dto.breach.*;
import com.securevault.security.SecurityUtils;
import com.securevault.service.breach.BreachMonitoringService;
import com.securevault.service.breach.BreachReportService;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class BreachController {

    private final BreachMonitoringService breachMonitoringService;
    private final BreachReportService breachReportService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public BreachController(BreachMonitoringService breachMonitoringService,
                            BreachReportService breachReportService) {
        this.breachMonitoringService = breachMonitoringService;
        this.breachReportService = breachReportService;
    }

    /**
     * GET /api/breach/summary
     * Returns authenticated user's own breach counts, health score, and admin-approved notices.
     */
    @GetMapping("/breach/summary")
    public ResponseEntity<UserBreachSummaryDto> getUserBreachSummary() {
        String currentUserId = SecurityUtils.getCurrentUserId();
        return ResponseEntity.ok(breachMonitoringService.getUserSummary(currentUserId));
    }

    /**
     * POST /api/breach/scan
     * Scans only the authenticated user's credentials (rate limited). Never sends automatic notifications.
     */
    @PostMapping("/breach/scan")
    public ResponseEntity<UserBreachScanResponseDto> triggerUserBreachScan(HttpServletRequest request) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        String clientIp = getClientIp(request);
        return ResponseEntity.ok(breachMonitoringService.scanForUser(currentUserId, clientIp));
    }

    /**
     * GET /api/admin/breach/summary
     */
    @GetMapping("/admin/breach/summary")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<AdminBreachSummaryDto> getAdminBreachSummary() {
        SecurityUtils.requireAdmin();
        return ResponseEntity.ok(breachMonitoringService.getAdminSummary());
    }

    /**
     * GET /api/admin/breach/trend
     */
    @GetMapping("/admin/breach/trend")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<AdminBreachTrendPointDto>> getAdminBreachTrend() {
        SecurityUtils.requireAdmin();
        return ResponseEntity.ok(breachMonitoringService.getAdminTrend());
    }

    /**
     * GET /api/admin/breach/recent
     */
    @GetMapping("/admin/breach/recent")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<AdminRecentBreachEventDto>> getAdminRecentBreaches() {
        SecurityUtils.requireAdmin();
        return ResponseEntity.ok(breachMonitoringService.getAdminRecentEvents());
    }

    /**
     * POST /api/admin/breach/scan
     */
    @PostMapping("/admin/breach/scan")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<AdminBreachSummaryDto> triggerAdminFullScan() {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        breachMonitoringService.runFullScan("MANUAL_ADMIN", adminUserId);
        return ResponseEntity.ok(breachMonitoringService.getAdminSummary());
    }

    /**
     * GET /api/admin/breach/progress
     */
    @GetMapping("/admin/breach/progress")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<AdminScanProgressDto> getAdminScanProgress() {
        SecurityUtils.requireAdmin();
        return ResponseEntity.ok(breachMonitoringService.getScanProgress());
    }

    /**
     * GET /api/admin/breach/alerts
     * Returns unread/recent admin-only breach alerts for the header bell icon.
     */
    @GetMapping({"/admin/breach/alerts", "/admin/notifications"})
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> getAdminBreachAlerts() {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        return ResponseEntity.ok(breachMonitoringService.getAdminAlerts(adminUserId));
    }

    /**
     * PATCH /api/admin/notifications (and POST /api/admin/breach/alerts/read)
     * Marks either one notification (via body.id / body.eventId) or all unread admin notifications as read.
     */
    @RequestMapping(value = "/admin/notifications", method = {RequestMethod.PATCH, RequestMethod.POST})
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> patchAdminNotifications(
            @RequestBody(required = false) Map<String, String> body) {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        String targetId = body != null ? (body.get("eventId") != null ? body.get("eventId") : body.get("id")) : null;
        if (targetId != null && !targetId.isBlank()) {
            return ResponseEntity.ok(breachMonitoringService.markAdminNotificationRead(adminUserId, targetId.trim()));
        }
        return ResponseEntity.ok(breachMonitoringService.markAdminAlertsRead(adminUserId));
    }

    /**
     * PATCH /api/admin/notifications/{id}/read
     * Marks a single admin breach notification item as read.
     */
    @PatchMapping("/admin/notifications/{eventId}/read")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> markSingleAdminNotificationRead(@PathVariable String eventId) {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        return ResponseEntity.ok(breachMonitoringService.markAdminNotificationRead(adminUserId, eventId));
    }

    /**
     * POST /api/admin/breach/alerts/read
     * Marks the signed-in admin's unread breach alerts as read.
     */
    @PostMapping("/admin/breach/alerts/read")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> markAdminAlertsRead() {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        return ResponseEntity.ok(breachMonitoringService.markAdminAlertsRead(adminUserId));
    }

    /**
     * POST /api/admin/breach/notify-user
     * Explicit admin action to send a zero-secret notice to one affected user.
     */
    @PostMapping("/admin/breach/notify-user")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<AdminNotifyResponseDto> notifySingleUser(@RequestBody NotifyUserRequest request) {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        String userId = request != null ? request.getUserId() : null;
        String note = request != null ? request.getNote() : null;
        List<String> caseIds = request != null ? request.getCaseIds() : null;
        return ResponseEntity.ok(breachMonitoringService.notifyUser(adminUserId, userId, note, caseIds));
    }

    /**
     * POST /api/admin/breach/notify-users
     * Explicit admin action to notify several selected users.
     */
    @PostMapping("/admin/breach/notify-users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<AdminNotifyResponseDto> notifyMultipleUsers(@RequestBody NotifyUsersRequest request) {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        List<String> userIds = request != null ? request.getUserIds() : null;
        String note = request != null ? request.getNote() : null;
        List<String> caseIds = request != null ? request.getCaseIds() : null;
        return ResponseEntity.ok(breachMonitoringService.notifyUsers(adminUserId, userIds, note, caseIds));
    }

    /**
     * GET /api/admin/breach/report?format=pdf|xlsx
     * Exports privacy-safe breach summary, events, and scan history in PDF or Excel format.
     */
    @GetMapping("/admin/breach/report")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<byte[]> exportReport(@RequestParam(defaultValue = "pdf") String format) throws IOException {
        SecurityUtils.requireAdmin();
        String adminUserId = SecurityUtils.getCurrentUserId();
        String normalized = format != null ? format.trim().toLowerCase(Locale.ROOT) : "pdf";
        if (!"pdf".equals(normalized) && !"xlsx".equals(normalized)) {
            return ResponseEntity.badRequest().build();
        }

        AdminBreachSummaryDto summary = breachMonitoringService.getAdminSummary();
        List<AdminRecentBreachEventDto> events = breachMonitoringService.getAdminRecentEvents();
        breachMonitoringService.recordReportExportAudit(adminUserId, normalized);

        if ("xlsx".equals(normalized)) {
            byte[] bytes = breachReportService.generateExcelReport(summary, events);
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"breach-monitoring-report.xlsx\"")
                    .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                    .body(bytes);
        }

        byte[] bytes = breachReportService.generatePdfReport(summary, events);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"breach-monitoring-report.pdf\"")
                .contentType(MediaType.APPLICATION_PDF)
                .body(bytes);
    }

    private String getClientIp(HttpServletRequest request) {
        return IpAddressUtils.getClientIp(request, trustedProxies);
    }
}
