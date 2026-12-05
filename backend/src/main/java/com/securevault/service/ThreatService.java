package com.securevault.service;

import com.securevault.dto.LoginRequest;
import com.securevault.model.SecurityAlert;
import com.securevault.model.BlockedIp;
import com.securevault.model.SecurityEvent;
import com.securevault.model.User;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.UserRepository;
import com.securevault.model.LoginActivity;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.util.BrowserDetector;
import com.securevault.util.DeviceAndLocationDetector;
import com.securevault.util.IpAddressUtils;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

@Service
public class ThreatService {

    public static final int MAX_FAILED_ATTEMPTS = 3;
    public static final int LOCKOUT_MINUTES = 15;
    private static final DateTimeFormatter ISO_DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final UserRepository userRepository;
    private final SecurityEventRepository securityEventRepository;
    private final SecurityAlertRepository securityAlertRepository;
    private final IpBlockingService ipBlockingService;
    private final LoginActivityRepository loginActivityRepository;

    // Thread-safe high-performance in-memory cache for live events & alerts
    private final List<SecurityAlert> alertsCache = new CopyOnWriteArrayList<>();
    private final List<SecurityEvent> eventsCache = new CopyOnWriteArrayList<>();
    private final Set<String> untrustedDeviceFingerprints = ConcurrentHashMap.newKeySet();

    @org.springframework.beans.factory.annotation.Autowired
    public ThreatService(UserRepository userRepository,
                         SecurityEventRepository securityEventRepository,
                         SecurityAlertRepository securityAlertRepository,
                         IpBlockingService ipBlockingService,
                         LoginActivityRepository loginActivityRepository) {
        this.userRepository = userRepository;
        this.securityEventRepository = securityEventRepository;
        this.securityAlertRepository = securityAlertRepository;
        this.ipBlockingService = ipBlockingService;
        this.loginActivityRepository = loginActivityRepository;
        initSeedData();
    }

    public ThreatService(UserRepository userRepository,
                         SecurityEventRepository securityEventRepository,
                         SecurityAlertRepository securityAlertRepository,
                         IpBlockingService ipBlockingService) {
        this(userRepository, securityEventRepository, securityAlertRepository, ipBlockingService, null);
    }

    private void initSeedData() {
        // Zero dummy data: purge any legacy alerts with hardcoded fake locations or devices
        try {
            List<SecurityAlert> dummyAlerts = securityAlertRepository.findAll().stream()
                    .filter(a -> (a.getLocation() != null && (a.getLocation().contains("Frankfurt") || a.getLocation().contains("Chennai"))) ||
                                 (a.getDevice() != null && a.getDevice().contains("Chrome 124 / Windows 11")))
                    .collect(Collectors.toList());
            if (!dummyAlerts.isEmpty()) {
                securityAlertRepository.deleteAll(dummyAlerts);
            }
        } catch (Exception ignored) {}

        // Purge legacy alerts where normal successful logins were incorrectly recorded as alerts
        try {
            List<SecurityAlert> legacyAlerts = securityAlertRepository.findAll().stream()
                    .filter(a -> "INFO-NEW-DEVICE".equalsIgnoreCase(a.getRuleCode()) ||
                                 "RULE-NEW-DEVICE".equalsIgnoreCase(a.getRuleCode()) ||
                                 "RULE_UNFAMILIAR_DEVICE".equalsIgnoreCase(a.getRuleCode()) ||
                                 "NEW_DEVICE".equalsIgnoreCase(a.getThreatType()) ||
                                 "NEW_DEVICE_INFO".equalsIgnoreCase(a.getThreatType()))
                    .collect(Collectors.toList());
            if (!legacyAlerts.isEmpty()) {
                securityAlertRepository.deleteAll(legacyAlerts);
            }
        } catch (Exception ignored) {}
    }

    public synchronized void clearCache() {
        alertsCache.clear();
        eventsCache.clear();
        untrustedDeviceFingerprints.clear();
    }

    public static boolean isQualifyingThreat(SecurityAlert alert) {
        if (alert == null) return false;
        String sev = alert.getSeverity() != null ? alert.getSeverity().trim().toUpperCase(Locale.ROOT) : "";
        if ("INFO".equals(sev) || "INFORMATIONAL".equals(sev)) {
            return false;
        }

        String type = alert.getThreatType() != null ? alert.getThreatType().trim().toUpperCase(Locale.ROOT) : "";
        String rule = alert.getRuleCode() != null ? alert.getRuleCode().trim().toUpperCase(Locale.ROOT) : "";

        // Normal authentication events are NOT security threats
        if ("LOGIN_SUCCESS".equalsIgnoreCase(type) || "LOGIN_FAILURE".equalsIgnoreCase(type) || "LOGOUT".equalsIgnoreCase(type)) {
            return false;
        }
        if ("LOGIN_SUCCESS".equalsIgnoreCase(rule) || "LOGIN_FAILURE".equalsIgnoreCase(rule) || "LOGOUT".equalsIgnoreCase(rule)) {
            return false;
        }

        // Informational device registration is NOT a security threat
        if ("NEW_DEVICE_INFO".equalsIgnoreCase(type) || rule.contains("INFO-NEW-DEVICE")) {
            return false;
        }

        // Unusual location requires verified reliable location
        if (("LOCATION".equalsIgnoreCase(type) || rule.contains("LOCATION"))
                && !DeviceAndLocationDetector.isReliableLocation(alert.getLocation())) {
            return false;
        }

        return "CRITICAL".equalsIgnoreCase(sev) || "HIGH".equalsIgnoreCase(sev) || "MEDIUM".equalsIgnoreCase(sev) || "LOW".equalsIgnoreCase(sev);
    }

    private SecurityEvent createEvent(String userId, String eventType, String sourceIp, String device, String result, String details, LocalDateTime time) {
        SecurityEvent ev = new SecurityEvent(userId, eventType, sourceIp, device, result, details);
        ev.setEventTimestamp(time);
        eventsCache.add(0, ev);
        return ev;
    }

    public synchronized SecurityEvent logSecurityEvent(String userId, String eventType, String sourceIp, String device, String result, String details) {
        SecurityEvent event = new SecurityEvent(userId, eventType, sourceIp, device, result, details);
        eventsCache.add(0, event);
        if (eventsCache.size() > 500) {
            eventsCache.remove(eventsCache.size() - 1);
        }
        try {
            securityEventRepository.save(event);
        } catch (Exception ignored) {}

        // Evaluate rule engine against latest events
        evaluateDetectionRules(event);
        return event;
    }

    /**
     * Evaluates security events against the 5 Rule-Based Detection Rules:
     * A. Repeated Failed Login Attempts
     * B. Repeated Unauthorized Access Attempts
     * C. New or Unrecognized Device Login
     * D. Unusual Login Location
     * E. Suspicious Credential-Sharing Activity
     */
    private synchronized void evaluateDetectionRules(SecurityEvent newEvent) {
        LocalDateTime window5m = LocalDateTime.now().minusMinutes(5);

        // RULE A: Repeated Failed Login Attempts
        if ("LOGIN_FAILURE".equals(newEvent.getEventType()) && newEvent.getUserId() != null) {
            long recentFails = eventsCache.stream()
                    .filter(e -> "LOGIN_FAILURE".equals(e.getEventType()))
                    .filter(e -> newEvent.getUserId().equalsIgnoreCase(e.getUserId()))
                    .filter(e -> e.getEventTimestamp().isAfter(window5m))
                    .count();

            if (recentFails >= MAX_FAILED_ATTEMPTS) {
                createRuleAlert(
                        "RULE-FAILED-LOGINS",
                        "MULTIPLE_ATTEMPTS",
                        "Repeated Failed Login Attempts & Account Lockout",
                        recentFails + " failed login attempts detected in 5 minutes for @" + newEvent.getUserId() + ". Exceeded max threshold of " + MAX_FAILED_ATTEMPTS + ".",
                        "CRITICAL",
                        newEvent.getUserId(),
                        newEvent.getSourceIp(),
                        newEvent.getDeviceIdentifier(),
                        "Threshold of " + MAX_FAILED_ATTEMPTS + " failed authentication attempts breached within 5 minutes.",
                        94,
                        "15-Minute Temporary Account Lockout Enforced"
                );
            }
        }

        // RULE B: Repeated Unauthorized Access Attempts
        if ("ACCESS_DENIED".equals(newEvent.getEventType())) {
            long recentDenials = eventsCache.stream()
                    .filter(e -> "ACCESS_DENIED".equals(e.getEventType()))
                    .filter(e -> (newEvent.getUserId() != null && newEvent.getUserId().equalsIgnoreCase(e.getUserId())) ||
                                 (newEvent.getSourceIp() != null && newEvent.getSourceIp().equals(e.getSourceIp())))
                    .filter(e -> e.getEventTimestamp().isAfter(LocalDateTime.now().minusMinutes(10)))
                    .count();

            if (recentDenials >= 2) {
                createRuleAlert(
                        "RULE-UNAUTHORIZED-ACCESS",
                        "ACCESS_DENIED",
                        "Repeated Unauthorized Vault Access Attempts",
                        "Multiple 403 Forbidden access attempts detected from " + newEvent.getSourceIp() + " attempting to query restricted credentials.",
                        "HIGH",
                        newEvent.getUserId(),
                        newEvent.getSourceIp(),
                        newEvent.getDeviceIdentifier(),
                        "Repeated authorization denials (>2 in 10 minutes) detected on protected vault resources.",
                        84,
                        "Perimeter Access Suspended & Audit Warning Logged"
                );
            }
        }

        // RULE E: Suspicious Credential Sharing
        if ("CREDENTIAL_SHARED".equals(newEvent.getEventType())) {
            long recentShares = eventsCache.stream()
                    .filter(e -> "CREDENTIAL_SHARED".equals(e.getEventType()))
                    .filter(e -> newEvent.getUserId() != null && newEvent.getUserId().equalsIgnoreCase(e.getUserId()))
                    .filter(e -> e.getEventTimestamp().isAfter(window5m))
                    .count();

            if (recentShares >= 3) {
                createRuleAlert(
                        "RULE-SUSPICIOUS-SHARING",
                        "CREDENTIAL_SHARING",
                        "Suspicious Bulk Credential-Sharing Anomaly",
                        "High rate of credential sharing detected (" + recentShares + " shares in 5 minutes) by @" + newEvent.getUserId() + ".",
                        "HIGH",
                        newEvent.getUserId(),
                        newEvent.getSourceIp(),
                        newEvent.getDeviceIdentifier(),
                        "Credential-sharing velocity exceeded maximum safe operational limit (>3 in 5 minutes).",
                        88,
                        "Temporary Sharing Restrictions Enforced"
                );
            }
        }
    }

    private String generateUniqueAlertId() {
        for (int i = 0; i < 20; i++) {
            String candidate = "ALT-" + (10000 + new java.util.Random().nextInt(90000));
            boolean inCache = alertsCache.stream().anyMatch(a -> candidate.equalsIgnoreCase(a.getAlertId()));
            if (!inCache) {
                try {
                    if (!securityAlertRepository.existsByAlertId(candidate)) {
                        return candidate;
                    }
                } catch (Exception e) {
                    return candidate;
                }
            }
        }
        return "ALT-" + (System.currentTimeMillis() % 10000000);
    }

    private void createRuleAlert(String ruleCode, String type, String title, String desc, String sev,
                                 String targetUser, String ip, String device, String reason, int risk, String action) {
        createRuleAlert(ruleCode, type, title, desc, sev, targetUser, ip, device, null, reason, risk, action);
    }

    private void createRuleAlert(String ruleCode, String type, String title, String desc, String sev,
                                 String targetUser, String ip, String device, String location, String reason, int risk, String action) {
        // Prevent duplicate alerts in short period or active duplicate investigations
        boolean duplicate = alertsCache.stream()
                .anyMatch(a -> ruleCode.equals(a.getRuleCode()) &&
                               targetUser != null && targetUser.equalsIgnoreCase(a.getTargetUser()) &&
                               a.getCreatedAt().isAfter(LocalDateTime.now().minusMinutes(5)));
        if (!duplicate && securityAlertRepository != null && targetUser != null) {
            try {
                duplicate = securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(
                        ruleCode, targetUser, List.of("NEW", "OPEN", "INVESTIGATING"));
            } catch (Exception ignored) {}
        }
        if (duplicate) return;

        SecurityAlert alert = new SecurityAlert();
        alert.setAlertId(generateUniqueAlertId());
        alert.setRuleCode(ruleCode);
        alert.setThreatType(type);
        alert.setAlertTitle(title);
        alert.setDescription(desc);
        alert.setSeverity(sev);
        alert.setTargetUser(targetUser);
        alert.setOriginIp(ip);
        alert.setLocation(DeviceAndLocationDetector.isReliableLocation(location) ? location : null);
        alert.setDevice(device != null && !device.isBlank() ? device : null);
        alert.setDeviceFingerprint(device != null && !device.isBlank() ? "FP-" + Math.abs(device.hashCode()) : (ip != null ? "FP-" + Math.abs(ip.hashCode()) : null));
        alert.setDetectionReason(reason);
        alert.setInvestigationStatus("OPEN");
        alert.setRiskRate(risk);
        alert.setActionTaken(action);
        alert.setReviewerNotes("Automatically flagged by rule " + ruleCode + ". Requires administrator review.");
        alert.setAssignedReviewer("SYSTEM");

        alertsCache.add(0, alert);
        try {
            securityAlertRepository.save(alert);
        } catch (Exception ignored) {}
    }

    /**
     * Primary Analytics API: Calculates the 5 Security Summary Cards,
     * Threat Trends & Analytics charts, and filtered Alerts list based on selected Date Range.
     */
    public synchronized Map<String, Object> getThreatDashboard(String dateRange) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start;
        LocalDateTime end = now;
        LocalDateTime prevStart;
        LocalDateTime prevEnd;

        // Support "today", "24h", "7d", "30d", "90d", "all"
        if ("today".equalsIgnoreCase(dateRange) || "24h".equalsIgnoreCase(dateRange)) {
            // Compare today from 00:00 to current time against yesterday from 00:00 to equivalent time yesterday
            start = now.toLocalDate().atStartOfDay();
            end = now;
            prevStart = now.toLocalDate().minusDays(1).atStartOfDay();
            prevEnd = now.minusDays(1);
        } else if ("30d".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(30);
            end = now;
            prevStart = now.minusDays(60);
            prevEnd = now.minusDays(30);
        } else if ("90d".equalsIgnoreCase(dateRange) || "all".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(90);
            end = now;
            prevStart = now.minusDays(180);
            prevEnd = now.minusDays(90);
        } else {
            // default: 7 days ("7d")
            start = now.minusDays(7);
            end = now;
            prevStart = now.minusDays(14);
            prevEnd = now.minusDays(7);
        }

        // Query actual database records from security_alerts for current and previous periods
        List<SecurityAlert> dbAlerts = securityAlertRepository.findByCreatedAtBetweenOrderByCreatedAtDesc(start, end);
        Map<String, SecurityAlert> currentAlertsMap = new LinkedHashMap<>();
        if (dbAlerts != null) {
            for (SecurityAlert a : dbAlerts) {
                if (a.getAlertId() != null) currentAlertsMap.put(a.getAlertId(), a);
            }
        }
        for (SecurityAlert a : alertsCache) {
            if (a.getCreatedAt() != null && !a.getCreatedAt().isBefore(start) && !a.getCreatedAt().isAfter(end)) {
                if (a.getAlertId() != null) currentAlertsMap.putIfAbsent(a.getAlertId(), a);
            }
        }
        List<SecurityAlert> periodAlerts = new ArrayList<>(currentAlertsMap.values());

        // Previous period alerts for trend calculation
        List<SecurityAlert> dbPrevAlerts = securityAlertRepository.findByCreatedAtBetweenOrderByCreatedAtDesc(prevStart, prevEnd);
        Map<String, SecurityAlert> prevAlertsMap = new LinkedHashMap<>();
        if (dbPrevAlerts != null) {
            for (SecurityAlert a : dbPrevAlerts) {
                if (a.getAlertId() != null) prevAlertsMap.put(a.getAlertId(), a);
            }
        }
        for (SecurityAlert a : alertsCache) {
            if (a.getCreatedAt() != null && !a.getCreatedAt().isBefore(prevStart) && !a.getCreatedAt().isAfter(prevEnd)) {
                if (a.getAlertId() != null) prevAlertsMap.putIfAbsent(a.getAlertId(), a);
            }
        }
        List<SecurityAlert> prevPeriodAlerts = new ArrayList<>(prevAlertsMap.values());

        // Security events from database and cache (without double-counting against alerts)
        List<SecurityEvent> dbEvents = securityEventRepository.findByEventTimestampBetweenOrderByEventTimestampDesc(start, end);
        Map<String, SecurityEvent> currentEventsMap = new LinkedHashMap<>();
        if (dbEvents != null) {
            for (SecurityEvent e : dbEvents) {
                if (e.getEventId() != null) currentEventsMap.put(e.getEventId(), e);
            }
        }
        for (SecurityEvent e : eventsCache) {
            if (e.getEventTimestamp() != null && !e.getEventTimestamp().isBefore(start) && !e.getEventTimestamp().isAfter(end)) {
                if (e.getEventId() != null) currentEventsMap.putIfAbsent(e.getEventId(), e);
            }
        }
        List<SecurityEvent> periodEvents = new ArrayList<>(currentEventsMap.values());

        // -------------------------------------------------------------------------
        // THE 4 THREAT ANALYTICS SUMMARY CARDS (Calculated from actual database records)
        // -------------------------------------------------------------------------

        // Filter alerts to genuine, qualifying security threats (excludes informational events and normal logins)
        List<SecurityAlert> periodThreats = periodAlerts.stream()
                .filter(ThreatService::isQualifyingThreat)
                .collect(Collectors.toList());

        List<SecurityAlert> prevPeriodThreats = prevPeriodAlerts.stream()
                .filter(ThreatService::isQualifyingThreat)
                .collect(Collectors.toList());

        // Card 1: Total Threats (events matching existing backend threat-detection rules)
        long totalThreats = periodThreats.size();

        // Card 2: Critical Threats (threats classified with Critical severity)
        long criticalThreats = periodThreats.stream()
                .filter(a -> "CRITICAL".equalsIgnoreCase(a.getSeverity()))
                .count();

        // Card 3: High-Risk IPs (distinct non-loopback IP addresses identified as high-risk based on backend rules)
        Set<String> highRiskIps = periodThreats.stream()
                .filter(a -> "CRITICAL".equalsIgnoreCase(a.getSeverity()) ||
                             "HIGH".equalsIgnoreCase(a.getSeverity()) ||
                             (a.getRiskRate() != null && a.getRiskRate() >= 70))
                .map(SecurityAlert::getOriginIp)
                .filter(ip -> ip != null && !ip.isBlank() && !"unknown".equalsIgnoreCase(ip) && !"N/A".equalsIgnoreCase(ip) && !IpAddressUtils.isLoopbackIp(ip))
                .collect(Collectors.toSet());
        long highRiskIpsCount = highRiskIps.size();

        // Card 4: Threat Trend (((Current - Previous) / Previous) * 100)
        long prevThreats = prevPeriodThreats.size();
        Double trendPercentage = null;
        String trendDirection; // "UP", "DOWN", "NEUTRAL"
        String trendLabel;
        boolean hasPreviousData = prevThreats > 0;

        if (prevThreats == 0) {
            trendLabel = "No previous data";
            if (totalThreats > 0) {
                trendDirection = "UP";
                trendPercentage = 100.0;
            } else {
                trendDirection = "NEUTRAL";
                trendPercentage = 0.0;
            }
        } else {
            double change = (((double) (totalThreats - prevThreats)) / (double) prevThreats) * 100.0;
            double rounded = Math.round(change * 10.0) / 10.0;
            trendPercentage = rounded;
            if (rounded > 0) {
                trendDirection = "UP";
                trendLabel = "+" + String.format(Locale.US, "%.1f", rounded) + "%";
            } else if (rounded < 0) {
                trendDirection = "DOWN";
                trendLabel = String.format(Locale.US, "%.1f", rounded) + "%";
            } else {
                trendDirection = "NEUTRAL";
                trendLabel = "0.0%";
            }
        }

        // 1. The Legacy Security Summary Counters (retained for backward compatibility):
        long totalSecurityAlerts = totalThreats;
        long highSeverityAlerts = periodThreats.stream()
                .filter(a -> "HIGH".equalsIgnoreCase(a.getSeverity()) || "CRITICAL".equalsIgnoreCase(a.getSeverity()))
                .count();
        long failedLoginAttempts = periodEvents.stream()
                .filter(e -> "LOGIN_FAILURE".equalsIgnoreCase(e.getEventType()) || "BLOCKED".equalsIgnoreCase(e.getResult()))
                .count();
        long openInvestigations = periodThreats.stream()
                .filter(a -> "OPEN".equalsIgnoreCase(a.getInvestigationStatus()) || "INVESTIGATING".equalsIgnoreCase(a.getInvestigationStatus()) || "NEW".equalsIgnoreCase(a.getInvestigationStatus()))
                .count();
        long suspiciousActivities = periodEvents.stream()
                .filter(e -> "BLOCKED".equalsIgnoreCase(e.getResult()) ||
                             "ACCESS_DENIED".equalsIgnoreCase(e.getEventType()) ||
                             "CREDENTIAL_SHARED".equalsIgnoreCase(e.getEventType()) ||
                             "MFA_FAILURE".equalsIgnoreCase(e.getEventType()))
                .count();

        // 2. Threat Trends and Analytics Charts Data:
        // A. Threat Trends Over Time (Grouped by Date and Severity with Zero-Fill)
        List<Map<String, Object>> threatTrends = new ArrayList<>();
        List<Map<String, Object>> alertsByDay = new ArrayList<>();

        if ("today".equalsIgnoreCase(dateRange) || "24h".equalsIgnoreCase(dateRange)) {
            // For Today: 8 interval buckets of 3 hours covering the entire day [00:00 to 24:00]
            LocalDate today = now.toLocalDate();
            for (int h = 0; h < 24; h += 3) {
                LocalDateTime slotStart = today.atTime(h, 0, 0);
                LocalDateTime slotEnd = (h + 3 == 24) ? today.plusDays(1).atStartOfDay() : today.atTime(h + 3, 0, 0);
                String timeLabel = String.format("%02d:00", h);
                String fullDate = today.format(DateTimeFormatter.ofPattern("yyyy-MM-dd")) + " " + timeLabel;
                String label = today.format(DateTimeFormatter.ofPattern("MMM dd")) + " at " + timeLabel;

                long lowCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(slotStart) && a.getCreatedAt().isBefore(slotEnd) && "LOW".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long medCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(slotStart) && a.getCreatedAt().isBefore(slotEnd) && "MEDIUM".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long highCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(slotStart) && a.getCreatedAt().isBefore(slotEnd) && "HIGH".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long critCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(slotStart) && a.getCreatedAt().isBefore(slotEnd) && "CRITICAL".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long totalCount = lowCount + medCount + highCount + critCount;

                Map<String, Object> point = new LinkedHashMap<>();
                point.put("date", timeLabel);
                point.put("fullDate", fullDate);
                point.put("label", label);
                point.put("dayOfWeek", today.format(DateTimeFormatter.ofPattern("EEE")));
                point.put("low", lowCount);
                point.put("medium", medCount);
                point.put("high", highCount);
                point.put("critical", critCount);
                point.put("total", totalCount);
                threatTrends.add(point);

                alertsByDay.add(Map.of("date", timeLabel, "alerts", totalCount));
            }
        } else {
            int totalDays = "90d".equalsIgnoreCase(dateRange) ? 90 : ("30d".equalsIgnoreCase(dateRange) ? 30 : 7);
            DateTimeFormatter dayFormatter = DateTimeFormatter.ofPattern("MMM dd");
            DateTimeFormatter fullDateFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd");
            DateTimeFormatter labelFormatter = DateTimeFormatter.ofPattern("EEEE, MMM dd, yyyy");

            for (int i = totalDays - 1; i >= 0; i--) {
                LocalDate d = now.toLocalDate().minusDays(i);
                LocalDateTime dayStart = d.atStartOfDay();
                LocalDateTime dayEnd = d.plusDays(1).atStartOfDay();

                String dayLabel = d.format(dayFormatter);
                String fullDateStr = d.format(fullDateFormatter);
                String labelStr = d.format(labelFormatter);
                String dowStr = d.format(DateTimeFormatter.ofPattern("EEE"));

                long lowCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(dayStart) && a.getCreatedAt().isBefore(dayEnd) && "LOW".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long medCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(dayStart) && a.getCreatedAt().isBefore(dayEnd) && "MEDIUM".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long highCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(dayStart) && a.getCreatedAt().isBefore(dayEnd) && "HIGH".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long critCount = periodThreats.stream()
                        .filter(a -> a.getCreatedAt() != null && !a.getCreatedAt().isBefore(dayStart) && a.getCreatedAt().isBefore(dayEnd) && "CRITICAL".equalsIgnoreCase(a.getSeverity()))
                        .count();
                long totalCount = lowCount + medCount + highCount + critCount;

                Map<String, Object> point = new LinkedHashMap<>();
                point.put("date", dayLabel);
                point.put("fullDate", fullDateStr);
                point.put("label", labelStr);
                point.put("dayOfWeek", dowStr);
                point.put("low", lowCount);
                point.put("medium", medCount);
                point.put("high", highCount);
                point.put("critical", critCount);
                point.put("total", totalCount);
                threatTrends.add(point);

                alertsByDay.add(Map.of("date", dayLabel, "alerts", totalCount));
            }
        }

        // B. Successful vs Failed Login Attempts Trend
        List<Map<String, Object>> authTrend = new ArrayList<>();
        int authDaysBack = ("today".equalsIgnoreCase(dateRange) || "24h".equalsIgnoreCase(dateRange)) ? 1 : 7;
        for (int i = authDaysBack - 1; i >= 0; i--) {
            LocalDateTime dStart = now.minusDays(i).withHour(0).withMinute(0).withSecond(0);
            LocalDateTime dEnd = dStart.plusDays(1);
            String label = dStart.format(DateTimeFormatter.ofPattern("EEE"));

            long successCount = periodEvents.stream()
                    .filter(e -> "LOGIN_SUCCESS".equalsIgnoreCase(e.getEventType()) && e.getEventTimestamp().isAfter(dStart) && e.getEventTimestamp().isBefore(dEnd))
                    .count();
            long failCount = periodEvents.stream()
                    .filter(e -> "LOGIN_FAILURE".equalsIgnoreCase(e.getEventType()) && e.getEventTimestamp().isAfter(dStart) && e.getEventTimestamp().isBefore(dEnd))
                    .count();

            if (loginActivityRepository != null) {
                try {
                    List<LoginActivity> dayActivities = loginActivityRepository.findByLoginTimeAfterOrderByLoginTimeDesc(dStart);
                    long successFromActivities = dayActivities.stream()
                            .filter(a -> a.getLoginTime() != null && a.getLoginTime().isBefore(dEnd) && "SUCCESS".equalsIgnoreCase(a.getStatus()))
                            .count();
                    long failFromActivities = dayActivities.stream()
                            .filter(a -> a.getLoginTime() != null && a.getLoginTime().isBefore(dEnd) && "FAILED".equalsIgnoreCase(a.getStatus()))
                            .count();
                    successCount = Math.max(successCount, successFromActivities);
                    failCount = Math.max(failCount, failFromActivities);
                } catch (Exception ignored) {}
            }

            authTrend.add(Map.of(
                    "day", label,
                    "success", successCount,
                    "failed", failCount
            ));
        }

        // C. Alerts Grouped by Severity: Critical, High, Medium, Low
        Map<String, Long> severityBreakdown = new LinkedHashMap<>();
        severityBreakdown.put("CRITICAL", periodThreats.stream().filter(a -> "CRITICAL".equalsIgnoreCase(a.getSeverity())).count());
        severityBreakdown.put("HIGH", periodThreats.stream().filter(a -> "HIGH".equalsIgnoreCase(a.getSeverity())).count());
        severityBreakdown.put("MEDIUM", periodThreats.stream().filter(a -> "MEDIUM".equalsIgnoreCase(a.getSeverity())).count());
        severityBreakdown.put("LOW", periodThreats.stream().filter(a -> "LOW".equalsIgnoreCase(a.getSeverity())).count());

        // D. Threat Events Grouped by Type & Distribution
        Map<String, Long> typeBreakdown = new LinkedHashMap<>();
        for (SecurityAlert alert : periodThreats) {
            String type = alert.getThreatType() != null ? alert.getThreatType() : "OTHER";
            typeBreakdown.put(type, typeBreakdown.getOrDefault(type, 0L) + 1);
        }

        List<Map<String, Object>> threatTypeDistribution = new ArrayList<>();
        if (totalThreats > 0) {
            for (Map.Entry<String, Long> entry : typeBreakdown.entrySet()) {
                String typeKey = entry.getKey();
                long count = entry.getValue();
                double pct = Math.round((count * 1000.0) / totalThreats) / 10.0;

                Map<String, Object> item = new LinkedHashMap<>();
                item.put("type", typeKey);
                item.put("name", getThreatTypeDisplayName(typeKey));
                item.put("label", getThreatTypeDisplayName(typeKey));
                item.put("count", count);
                item.put("percentage", pct);
                threatTypeDistribution.add(item);
            }

            // Sort descending: highest-occurring threat type first
            threatTypeDistribution.sort((a, b) -> Long.compare((Long) b.get("count"), (Long) a.get("count")));

            // Mark top threat
            if (!threatTypeDistribution.isEmpty()) {
                threatTypeDistribution.get(0).put("isTop", true);
            }
        }

        // E. Open vs Resolved Alerts Status
        Map<String, Long> statusBreakdown = new LinkedHashMap<>();
        statusBreakdown.put("OPEN", periodAlerts.stream().filter(a -> "OPEN".equalsIgnoreCase(a.getInvestigationStatus())).count());
        statusBreakdown.put("INVESTIGATING", periodAlerts.stream().filter(a -> "INVESTIGATING".equalsIgnoreCase(a.getInvestigationStatus())).count());
        statusBreakdown.put("RESOLVED", periodAlerts.stream().filter(a -> "RESOLVED".equalsIgnoreCase(a.getInvestigationStatus())).count());
        statusBreakdown.put("FALSE_POSITIVE", periodAlerts.stream().filter(a -> "FALSE_POSITIVE".equalsIgnoreCase(a.getInvestigationStatus())).count());

        // Format alerts for JSON response
        List<Map<String, Object>> alertsJson = periodAlerts.stream().map(this::alertToMap).collect(Collectors.toList());
        List<Map<String, Object>> eventsJson = periodEvents.stream().limit(50).map(this::eventToMap).collect(Collectors.toList());

        Map<String, Object> result = new LinkedHashMap<>();
        // The 4 Threat Analytics Summary Cards
        Map<String, Object> summaryCards = new LinkedHashMap<>();
        summaryCards.put("totalThreats", totalThreats);
        summaryCards.put("criticalThreats", criticalThreats);
        summaryCards.put("highRiskIps", highRiskIpsCount);

        Map<String, Object> threatTrendMap = new LinkedHashMap<>();
        threatTrendMap.put("percentage", trendPercentage);
        threatTrendMap.put("direction", trendDirection);
        threatTrendMap.put("label", trendLabel);
        threatTrendMap.put("currentPeriodThreats", totalThreats);
        threatTrendMap.put("previousPeriodThreats", prevThreats);
        threatTrendMap.put("hasPreviousData", hasPreviousData);
        summaryCards.put("threatTrend", threatTrendMap);

        result.put("summaryCards", summaryCards);
        result.put("totalThreats", totalThreats);
        result.put("criticalThreats", criticalThreats);
        result.put("highRiskIps", highRiskIpsCount);
        result.put("threatTrend", threatTrendMap);
        result.put("threatTrendPercentage", trendPercentage);
        result.put("threatTrendDirection", trendDirection);
        result.put("threatTrendLabel", trendLabel);
        result.put("previousPeriodThreats", prevThreats);

        // Security Summary Counters (retained for backward compatibility)
        result.put("totalSecurityAlerts", totalSecurityAlerts);
        result.put("highSeverityAlerts", highSeverityAlerts);
        result.put("failedLoginAttempts", failedLoginAttempts);
        result.put("openInvestigations", openInvestigations);
        result.put("suspiciousActivities", suspiciousActivities);

        // Date range metadata
        result.put("selectedDateRange", dateRange);
        result.put("maxAllowedAttempts", MAX_FAILED_ATTEMPTS);
        result.put("lockoutPeriodMinutes", LOCKOUT_MINUTES);

        // Threat Trends & Analytics
        result.put("threatTrends", threatTrends);
        result.put("threatTypeDistribution", threatTypeDistribution);
        result.put("ipRiskAnalysis", getIpRiskAnalysis(dateRange));
        result.put("deviceAndLocationAnalysis", getDeviceAndLocationAnalysis(dateRange));
        result.put("alertsByDay", alertsByDay);
        result.put("authAttemptsTrend", authTrend);
        result.put("severityBreakdown", severityBreakdown);
        result.put("typeBreakdown", typeBreakdown);
        result.put("statusBreakdown", statusBreakdown);

        // Core Alerts & Events lists
        result.put("alerts", alertsJson);
        result.put("incidents", alertsJson); // backward-compatible alias
        result.put("securityEvents", eventsJson);
        result.put("loginAttempts", eventsJson); // backward-compatible alias

        // Backward compatibility for existing cards if referenced
        result.put("activeThreats", openInvestigations);
        result.put("blockedAttempts", failedLoginAttempts);
        result.put("untrustedDevices", untrustedDeviceFingerprints.size());
        result.put("resolvedIncidents", statusBreakdown.get("RESOLVED"));

        return result;
    }

    private Map<String, Object> alertToMap(SecurityAlert alert) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", alert.getAlertId());
        m.put("alertId", alert.getAlertId());
        m.put("ruleCode", alert.getRuleCode());
        m.put("type", alert.getThreatType());
        m.put("typeName", alert.getAlertTitle());
        m.put("title", alert.getAlertTitle());
        m.put("description", alert.getDescription());
        m.put("details", alert.getDescription());
        m.put("severity", alert.getSeverity());
        m.put("targetUser", alert.getTargetUser());
        m.put("affectedUser", alert.getTargetUser());
        m.put("originIp", alert.getOriginIp());
        m.put("location", alert.getLocation());
        m.put("coordinates", alert.getCoordinates());
        m.put("device", alert.getDevice());
        m.put("deviceFingerprint", alert.getDeviceFingerprint());
        m.put("detectionReason", alert.getDetectionReason());
        m.put("relatedEventIds", alert.getRelatedEventIds());
        m.put("investigationStatus", alert.getInvestigationStatus());
        m.put("status", alert.getInvestigationStatus());
        m.put("reviewerNotes", alert.getReviewerNotes());
        m.put("assignedReviewer", alert.getAssignedReviewer());
        m.put("actionTaken", alert.getActionTaken());
        m.put("riskRate", alert.getRiskRate());
        m.put("createdAt", alert.getFormattedCreatedAt());
        m.put("timestamp", alert.getCreatedAt() != null ? alert.getCreatedAt().format(ISO_DTF) : "");
        m.put("loginTime", alert.getCreatedAt() != null ? alert.getCreatedAt().format(DateTimeFormatter.ofPattern("MMM dd, yyyy HH:mm:ss")) : "");
        return m;
    }

    private Map<String, Object> eventToMap(SecurityEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getEventId());
        m.put("eventId", e.getEventId());
        m.put("user", e.getUserId());
        m.put("userId", e.getUserId());
        m.put("eventType", e.getEventType());
        m.put("timestamp", e.getFormattedTimestamp());
        m.put("ipAddress", e.getSourceIp());
        m.put("device", e.getDeviceIdentifier());
        m.put("deviceFingerprint", e.getDeviceIdentifier());
        m.put("result", e.getResult());
        m.put("status", e.getResult());
        m.put("reason", e.getDetails());
        m.put("details", e.getDetails());
        m.put("isNewDevice", "NEW_DEVICE_DETECTED".equalsIgnoreCase(e.getEventType()));
        m.put("isUnusual", "BLOCKED".equalsIgnoreCase(e.getResult()));
        m.put("location", null);
        return m;
    }

    public String getThreatTypeDisplayName(String type) {
        if (type == null || type.isBlank()) {
            return "Suspicious Activity";
        }
        switch (type.trim().toUpperCase(Locale.ROOT)) {
            case "MULTIPLE_ATTEMPTS":
                return "Multiple Failed Login Attempts";
            case "NEW_DEVICE":
                return "Unfamiliar Device Login";
            case "NEW_DEVICE_INFO":
                return "New Device Profile Registered";
            case "LOCATION":
                return "Unusual Location Login";
            case "MULTI_IP":
                return "Multiple IP Login Attempts";
            case "UNUSUAL_SESSION":
                return "Unusual Session Activity";
            case "MFA_FAILURE":
                return "Repeated MFA Failures";
            case "ACCESS_DENIED":
                return "Unauthorized Access Attempts";
            case "CREDENTIAL_SHARING":
                return "Suspicious Credential Sharing";
            default:
                String[] words = type.replace('_', ' ').split("\\s+");
                StringBuilder sb = new StringBuilder();
                for (String w : words) {
                    if (!w.isEmpty()) {
                        sb.append(Character.toUpperCase(w.charAt(0)));
                        if (w.length() > 1) {
                            sb.append(w.substring(1).toLowerCase(Locale.ROOT));
                        }
                        sb.append(" ");
                    }
                }
                return sb.toString().trim();
        }
    }

    public String formatDeviceSummary(String browser, String os, String rawUserAgent) {
        String b = (browser != null && !browser.isBlank() && !"Unknown".equalsIgnoreCase(browser) && !"Other / Unknown".equalsIgnoreCase(browser))
                ? browser
                : (rawUserAgent != null ? BrowserDetector.detectBrowser(rawUserAgent) : null);
        if ("Google Chrome".equalsIgnoreCase(b)) b = "Chrome";
        if ("Microsoft Edge".equalsIgnoreCase(b)) b = "Edge";
        if ("Mozilla Firefox".equalsIgnoreCase(b)) b = "Firefox";

        String o = (os != null && !os.isBlank() && !"Unknown".equalsIgnoreCase(os))
                ? os
                : (rawUserAgent != null ? DeviceAndLocationDetector.detectOperatingSystem(rawUserAgent) : null);

        if ((b == null || "Unknown".equalsIgnoreCase(b) || "Other / Unknown".equalsIgnoreCase(b))
                && (o == null || "Unknown".equalsIgnoreCase(o))) {
            return "Standard Browser Client";
        }
        if (o == null || "Unknown".equalsIgnoreCase(o)) {
            return b;
        }
        if (b == null || "Unknown".equalsIgnoreCase(b) || "Other / Unknown".equalsIgnoreCase(b)) {
            return o + " Device";
        }
        return b + " on " + o;
    }

    public synchronized boolean updateAlertStatus(String alertId, String newStatus, String reviewerNotes, String reviewer) {
        for (SecurityAlert alert : alertsCache) {
            if (alert.getAlertId().equalsIgnoreCase(alertId)) {
                alert.setInvestigationStatus(newStatus);
                if (reviewerNotes != null && !reviewerNotes.isBlank()) {
                    alert.setReviewerNotes(reviewerNotes);
                }
                if (reviewer != null && !reviewer.isBlank()) {
                    alert.setAssignedReviewer(reviewer);
                }
                if ("RESOLVED".equalsIgnoreCase(newStatus)) {
                    alert.setActionTaken("Resolved & Closed by Admin (" + (reviewer != null ? reviewer : "SYSTEM") + ")");
                } else if ("FALSE_POSITIVE".equalsIgnoreCase(newStatus)) {
                    alert.setActionTaken("Marked as False Positive by Admin (" + (reviewer != null ? reviewer : "SYSTEM") + ")");
                }
                try {
                    securityAlertRepository.save(alert);
                } catch (Exception ignored) {}
                return true;
            }
        }
        return false;
    }

    public synchronized boolean resolveIncident(String incidentId) {
        String actor = com.securevault.security.SecurityUtils.getCurrentUsername();
        return updateAlertStatus(incidentId, "RESOLVED", "Incident resolved and perimeter secured.", actor != null ? actor : "SYSTEM");
    }

    public synchronized boolean blockThreat(String incidentId) {
        for (SecurityAlert alert : alertsCache) {
            if (alert.getAlertId().equalsIgnoreCase(incidentId)) {
                alert.setInvestigationStatus("RESOLVED");
                alert.setActionTaken("IP (" + alert.getOriginIp() + ") Permanently Blacklisted at Perimeter");
                alert.setReviewerNotes("Firewall drop rule applied to origin IP.");
                try {
                    securityAlertRepository.save(alert);
                } catch (Exception ignored) {}
                return true;
            }
        }
        return false;
    }

    public synchronized void registerNewThreat(Map<String, Object> threatMap) {
        SecurityAlert alert = new SecurityAlert();
        alert.setAlertId(String.valueOf(threatMap.getOrDefault("id", generateUniqueAlertId())));
        alert.setRuleCode(String.valueOf(threatMap.getOrDefault("ruleCode", "RULE-CUSTOM")));
        alert.setThreatType(String.valueOf(threatMap.getOrDefault("type", "SUSPICIOUS_ACTIVITY")));
        alert.setAlertTitle(String.valueOf(threatMap.getOrDefault("typeName", "Suspicious Activity")));
        alert.setDescription(String.valueOf(threatMap.getOrDefault("details", "")));
        alert.setSeverity(String.valueOf(threatMap.getOrDefault("severity", "MEDIUM")));
        alert.setTargetUser(String.valueOf(threatMap.getOrDefault("targetUser", "unknown")));
        alert.setOriginIp(String.valueOf(threatMap.getOrDefault("originIp", "127.0.0.1")));
        alert.setLocation(String.valueOf(threatMap.getOrDefault("location", "Unknown Location")));
        alert.setCoordinates(String.valueOf(threatMap.getOrDefault("coordinates", "")));
        alert.setDevice(String.valueOf(threatMap.getOrDefault("device", "")));
        alert.setDeviceFingerprint(String.valueOf(threatMap.getOrDefault("deviceFingerprint", "")));
        alert.setDetectionReason(String.valueOf(threatMap.getOrDefault("detectionReason", "Automated threat rule triggered.")));
        alert.setInvestigationStatus(String.valueOf(threatMap.getOrDefault("status", "OPEN")));
        alert.setRiskRate(threatMap.get("riskRate") instanceof Number ? ((Number) threatMap.get("riskRate")).intValue() : 75);
        alert.setActionTaken(String.valueOf(threatMap.getOrDefault("actionTaken", "Under Review")));

        alertsCache.add(0, alert);
        try {
            securityAlertRepository.save(alert);
        } catch (Exception ignored) {}
    }

    public synchronized void handleFailedLogin(User user, LoginRequest request) {
        int currentAttempts = user.getFailedAttempts() + 1;
        user.setFailedAttempts(currentAttempts);

        String ip = (request.getClientIp() != null && !request.getClientIp().isBlank()) ? request.getClientIp() : null;
        String loc = (request.getLocation() != null && !request.getLocation().isBlank() && DeviceAndLocationDetector.isReliableLocation(request.getLocation())) ? request.getLocation() : null;
        String dev = (request.getUserAgent() != null && !request.getUserAgent().isBlank())
                ? request.getUserAgent()
                : (request.getDevice() != null && !request.getDevice().isBlank() ? request.getDevice() : null);
        String fp = (request.getDeviceFingerprint() != null && !request.getDeviceFingerprint().isBlank()) ? request.getDeviceFingerprint().trim() : null;

        // Log security event
        logSecurityEvent(user.getUsername(), "LOGIN_FAILURE", ip, fp, (currentAttempts >= MAX_FAILED_ATTEMPTS ? "BLOCKED" : "FAILURE"),
                "Incorrect password entered (" + currentAttempts + "/" + MAX_FAILED_ATTEMPTS + ")");

        if (currentAttempts >= MAX_FAILED_ATTEMPTS) {
            user.setLockedUntil(LocalDateTime.now().plusMinutes(LOCKOUT_MINUTES));
            userRepository.save(user);

            createRuleAlert(
                    "RULE-FAILED-LOGINS",
                    "MULTIPLE_ATTEMPTS",
                    "Repeated Failed Login Attempts (Account Locked)",
                    currentAttempts + " consecutive incorrect password attempts within 5 minutes. Temporary " + LOCKOUT_MINUTES + "-minute account lockout enforced.",
                    "CRITICAL",
                    user.getUsername(),
                    ip,
                    dev,
                    loc,
                    "Rule RULE-FAILED-LOGINS triggered: >" + MAX_FAILED_ATTEMPTS + " consecutive failed attempts.",
                    96,
                    "Account Locked for " + LOCKOUT_MINUTES + " Minutes"
            );

            throw new IllegalArgumentException("Account temporarily locked for " + LOCKOUT_MINUTES + " minutes due to " + MAX_FAILED_ATTEMPTS + " consecutive incorrect password attempts. Please contact your system administrator.");
        } else {
            userRepository.save(user);
            int remaining = MAX_FAILED_ATTEMPTS - currentAttempts;
            throw new IllegalArgumentException("Invalid password. (" + remaining + " attempt" + (remaining > 1 ? "s" : "") + " remaining before " + LOCKOUT_MINUTES + "-minute account lockout)");
        }
    }

    public synchronized void handleSuccessfulLogin(User user, LoginRequest request) {
        user.setFailedAttempts(0);
        user.setLockedUntil(null);

        String ip = (request.getClientIp() != null && !request.getClientIp().isBlank()) ? request.getClientIp() : null;
        String loc = (request.getLocation() != null && !request.getLocation().isBlank() && DeviceAndLocationDetector.isReliableLocation(request.getLocation())) ? request.getLocation() : null;
        String dev = (request.getUserAgent() != null && !request.getUserAgent().isBlank())
                ? request.getUserAgent()
                : (request.getDevice() != null && !request.getDevice().isBlank() ? request.getDevice() : null);
        String fp = (request.getDeviceFingerprint() != null && !request.getDeviceFingerprint().isBlank()) ? request.getDeviceFingerprint().trim() : null;

        String known = user.getKnownDevices();
        if (fp != null && !fp.isBlank() && !"unknown".equalsIgnoreCase(fp) && !"null".equalsIgnoreCase(fp)) {
            String cleanFp = fp.trim();
            Set<String> knownSet = new LinkedHashSet<>();
            if (known != null && !known.isBlank()) {
                Arrays.stream(known.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isBlank())
                        .forEach(knownSet::add);
            }
            boolean isAlreadyKnown = knownSet.stream().anyMatch(k -> k.equalsIgnoreCase(cleanFp));
            if (!isAlreadyKnown) {
                // Register the new device into the user's known devices profile without duplicates
                knownSet.add(cleanFp);
                user.setKnownDevices(String.join(",", knownSet));
                userRepository.save(user);

                // Normal successful login from a new browser/client: keep user profile updated without creating an alert.
                // Do not classify a successful login as suspicious activity solely because of a new browser.
            }
        }

        // Unusual location detection: ONLY when BOTH current location and baseline location are verified reliable locations!
        boolean currentLocReliable = loc != null && DeviceAndLocationDetector.isReliableLocation(loc);
        boolean baselineLocReliable = user.getLastLoginLocation() != null && DeviceAndLocationDetector.isReliableLocation(user.getLastLoginLocation());
        boolean isLocationAnomaly = currentLocReliable && baselineLocReliable && !user.getLastLoginLocation().equalsIgnoreCase(loc);

        if (isLocationAnomaly) {
            logSecurityEvent(user.getUsername(), "UNUSUAL_LOCATION", ip, fp, "SUCCESS",
                    "Geographic shift from " + user.getLastLoginLocation() + " to " + loc);

            createRuleAlert(
                    "RULE-UNUSUAL-LOCATION",
                    "LOCATION",
                    "Unusual Login Location Detected",
                    "Unusual access pattern detected: Geographic shift from prior location (" + user.getLastLoginLocation() + ") to (" + loc + ").",
                    "MEDIUM",
                    user.getUsername(),
                    ip,
                    dev,
                    loc,
                    "Rule RULE-UNUSUAL-LOCATION triggered: Verified geographic location deviated from established user baseline.",
                    65,
                    "Session Flagged for Audit Review"
            );
        }

        logSecurityEvent(user.getUsername(), "LOGIN_SUCCESS", ip, fp, "SUCCESS", "User authenticated successfully via BCrypt");

        user.setLastLoginIp(ip);
        if (currentLocReliable) {
            user.setLastLoginLocation(loc);
        }
        user.setLastLoginDevice(dev);
        userRepository.save(user);
    }

    public synchronized void unlockUserAccount(User user) {
        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        String actor = com.securevault.security.SecurityUtils.getCurrentUsername();
        String adminLabel = (actor != null && !actor.isBlank()) ? actor : "SYSTEM";
        for (SecurityAlert alert : alertsCache) {
            if ("MULTIPLE_ATTEMPTS".equals(alert.getThreatType()) && user.getUsername().equalsIgnoreCase(alert.getTargetUser())) {
                alert.setInvestigationStatus("RESOLVED");
                alert.setActionTaken("Account Unlocked by Admin (" + adminLabel + ")");
                try {
                    securityAlertRepository.save(alert);
                } catch (Exception ignored) {}
            }
        }
    }

    public synchronized void recordAttemptLog(String user, String ip, String loc, String device, String fingerprint, String status, String reason, boolean isNewDevice, boolean isUnusual) {
        String eventType = "SUCCESS".equalsIgnoreCase(status) ? "LOGIN_SUCCESS" : ("BLOCKED".equalsIgnoreCase(status) ? "LOGIN_BLOCKED" : "LOGIN_FAILURE");
        logSecurityEvent(user, eventType, ip, (fingerprint != null && !fingerprint.isBlank()) ? fingerprint : device, status, reason);
    }

    public boolean isReliableLocation(String loc) {
        return DeviceAndLocationDetector.isReliableLocation(loc);
    }

    public synchronized List<Map<String, Object>> getIpRiskAnalysis(String dateRange) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start;
        LocalDateTime end = now;

        if ("today".equalsIgnoreCase(dateRange) || "24h".equalsIgnoreCase(dateRange)) {
            start = now.toLocalDate().atStartOfDay();
        } else if ("30d".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(30);
        } else if ("90d".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(90);
        } else {
            start = now.minusDays(7);
        }

        // 1. Fetch period alerts
        List<SecurityAlert> dbAlerts = securityAlertRepository.findByCreatedAtBetweenOrderByCreatedAtDesc(start, end);
        Map<String, SecurityAlert> currentAlertsMap = new LinkedHashMap<>();
        if (dbAlerts != null) {
            for (SecurityAlert a : dbAlerts) {
                if (a.getAlertId() != null) currentAlertsMap.put(a.getAlertId(), a);
            }
        }
        for (SecurityAlert a : alertsCache) {
            if (a.getCreatedAt() != null && !a.getCreatedAt().isBefore(start) && !a.getCreatedAt().isAfter(end)) {
                if (a.getAlertId() != null) currentAlertsMap.putIfAbsent(a.getAlertId(), a);
            }
        }
        List<SecurityAlert> periodAlerts = new ArrayList<>(currentAlertsMap.values());

        // 2. Fetch period events
        List<SecurityEvent> dbEvents = securityEventRepository.findByEventTimestampBetweenOrderByEventTimestampDesc(start, end);
        Map<String, SecurityEvent> currentEventsMap = new LinkedHashMap<>();
        if (dbEvents != null) {
            for (SecurityEvent e : dbEvents) {
                if (e.getEventId() != null) currentEventsMap.put(e.getEventId(), e);
            }
        }
        for (SecurityEvent e : eventsCache) {
            if (e.getEventTimestamp() != null && !e.getEventTimestamp().isBefore(start) && !e.getEventTimestamp().isAfter(end)) {
                if (e.getEventId() != null) currentEventsMap.putIfAbsent(e.getEventId(), e);
            }
        }
        List<SecurityEvent> periodEvents = new ArrayList<>(currentEventsMap.values());

        // 3. Active blocked IPs map
        Map<String, BlockedIp> blockedIpsMap = ipBlockingService != null ? ipBlockingService.getActiveBlockedIpsMap() : Collections.emptyMap();

        // 4. Collect candidate IPs
        Set<String> candidateIps = new LinkedHashSet<>();
        for (SecurityAlert a : periodAlerts) {
            String ip = a.getOriginIp();
            if (ip != null && !ip.isBlank() && !"unknown".equalsIgnoreCase(ip) && !"N/A".equalsIgnoreCase(ip)) {
                candidateIps.add(ip.trim());
            }
        }
        for (SecurityEvent e : periodEvents) {
            String ip = e.getSourceIp();
            if (ip != null && !ip.isBlank() && !"unknown".equalsIgnoreCase(ip) && !"N/A".equalsIgnoreCase(ip)) {
                String et = e.getEventType() != null ? e.getEventType().toUpperCase(Locale.ROOT) : "";
                String res = e.getResult() != null ? e.getResult().toUpperCase(Locale.ROOT) : "";
                if (et.contains("FAIL") || et.contains("DENIED") || et.contains("SUSPICIOUS") || et.contains("BLOCKED")
                        || res.contains("FAIL") || res.contains("BLOCK")) {
                    candidateIps.add(ip.trim());
                }
            }
        }
        candidateIps.addAll(blockedIpsMap.keySet());

        List<Map<String, Object>> resultList = new ArrayList<>();
        DateTimeFormatter displayDtf = DateTimeFormatter.ofPattern("MMM dd, yyyy HH:mm");

        for (String ip : candidateIps) {
            boolean isLoopback = IpAddressUtils.isLoopbackIp(ip);
            boolean isPrivate = !isLoopback && IpAddressUtils.isPrivateIp(ip);
            String ipType = IpAddressUtils.getIpType(ip);
            String ipTypeLabel = IpAddressUtils.getIpTypeLabel(ip);

            List<SecurityAlert> allIpAlerts = periodAlerts.stream()
                    .filter(a -> ip.equalsIgnoreCase(a.getOriginIp()))
                    .collect(Collectors.toList());

            List<SecurityAlert> ipAlerts = allIpAlerts.stream()
                    .filter(ThreatService::isQualifyingThreat)
                    .collect(Collectors.toList());

            List<SecurityEvent> ipEvents = periodEvents.stream()
                    .filter(e -> ip.equalsIgnoreCase(e.getSourceIp()))
                    .collect(Collectors.toList());

            // Deduplicate alerts to count unique threat incidents
            Set<String> uniqueThreatKeys = new LinkedHashSet<>();
            for (SecurityAlert a : ipAlerts) {
                String key;
                if (a.getRelatedEventIds() != null && !a.getRelatedEventIds().isBlank()) {
                    key = "REL:" + a.getRuleCode() + ":" + a.getRelatedEventIds();
                } else {
                    long epochSlot = a.getCreatedAt() != null ? a.getCreatedAt().toEpochSecond(java.time.ZoneOffset.UTC) / 900 : 0;
                    key = "RULE:" + a.getRuleCode() + ":" + (a.getTargetUser() != null ? a.getTargetUser().toLowerCase(Locale.ROOT) : "") + ":" + epochSlot;
                }
                uniqueThreatKeys.add(key);
            }
            long totalUniqueThreats = uniqueThreatKeys.size();

            // Authentic failed logins count without artificial multipliers
            long failedFromEvents = ipEvents.stream()
                    .filter(e -> "LOGIN_FAILURE".equalsIgnoreCase(e.getEventType()) ||
                                 "BLOCKED".equalsIgnoreCase(e.getResult()) ||
                                 "FAILURE".equalsIgnoreCase(e.getResult()))
                    .count();

            long failedFromActivities = 0;
            if (loginActivityRepository != null) {
                try {
                    List<LoginActivity> periodActivities = loginActivityRepository.findByLoginTimeAfterOrderByLoginTimeDesc(start);
                    failedFromActivities = periodActivities.stream()
                            .filter(la -> "FAILED".equalsIgnoreCase(la.getStatus()))
                            .filter(la -> isLoopback ? IpAddressUtils.isLoopbackIp(la.getIpAddress()) : ip.equalsIgnoreCase(la.getIpAddress()))
                            .count();
                } catch (Exception ignored) {}
            }
            long failedLogins = Math.max(failedFromEvents, failedFromActivities);

            // Accounts targeted: distinct usernames
            Set<String> distinctUsers = new LinkedHashSet<>();
            for (SecurityAlert a : ipAlerts) {
                if (a.getTargetUser() != null && !a.getTargetUser().isBlank() && !"unknown".equalsIgnoreCase(a.getTargetUser())) {
                    distinctUsers.add(a.getTargetUser().toLowerCase(Locale.ROOT));
                }
            }
            for (SecurityEvent e : ipEvents) {
                if (e.getUserId() != null && !e.getUserId().isBlank() && !"unknown".equalsIgnoreCase(e.getUserId())) {
                    distinctUsers.add(e.getUserId().toLowerCase(Locale.ROOT));
                }
            }
            int accountsTargeted = Math.max(distinctUsers.isEmpty() && totalUniqueThreats > 0 ? 1 : 0, distinctUsers.size());

            // First Seen and Last Seen timestamps
            LocalDateTime firstSeenDt = null;
            LocalDateTime lastSeenDt = null;
            for (SecurityAlert a : ipAlerts) {
                LocalDateTime t = a.getCreatedAt();
                if (t != null) {
                    if (firstSeenDt == null || t.isBefore(firstSeenDt)) firstSeenDt = t;
                    if (lastSeenDt == null || t.isAfter(lastSeenDt)) lastSeenDt = t;
                }
            }
            for (SecurityEvent e : ipEvents) {
                LocalDateTime t = e.getEventTimestamp();
                if (t != null) {
                    if (firstSeenDt == null || t.isBefore(firstSeenDt)) firstSeenDt = t;
                    if (lastSeenDt == null || t.isAfter(lastSeenDt)) lastSeenDt = t;
                }
            }
            if (firstSeenDt == null) firstSeenDt = now;
            if (lastSeenDt == null) lastSeenDt = now;

            // Location: verified reliable location only
            String resolvedLocation = null;
            if (!isLoopback) {
                for (SecurityAlert a : ipAlerts) {
                    if (DeviceAndLocationDetector.isReliableLocation(a.getLocation())) {
                        resolvedLocation = a.getLocation();
                        break;
                    }
                }
            }
            String locationDisplay = (resolvedLocation != null) ? resolvedLocation : "Location unavailable";
            boolean isLocationAvailable = (resolvedLocation != null);

            // Risk Level and Detailed Explanation
            String riskLevel;
            int riskScore;
            String riskExplanation;
            List<String> riskFactors = new ArrayList<>();

            if (isLoopback) {
                riskLevel = "LOW";
                riskScore = 15;
                riskExplanation = "Localhost / Development Traffic: Originates from the local loopback interface (" + ip + "). Authentications, test failures, and testing alerts represent local software development rather than an external network perimeter threat.";
                riskFactors.add("Originates from local loopback interface (internal development host)");
                if (failedLogins > 0) {
                    riskFactors.add(failedLogins + " failed login attempt(s) recorded in audit logs during local testing");
                }
                if (accountsTargeted > 0) {
                    riskFactors.add(accountsTargeted + " user account(s) targeted in test scenarios");
                }
                if (totalUniqueThreats > 0) {
                    riskFactors.add(totalUniqueThreats + " threat rule detection(s) recorded during development testing");
                }
                riskFactors.add("Loopback address cannot be blocked (protected from administrator self-lockout)");
            } else if (isPrivate) {
                boolean severe = failedLogins >= 10 || totalUniqueThreats >= 4;
                riskLevel = severe ? "MEDIUM" : "LOW";
                riskScore = severe ? 55 : 25;
                riskExplanation = "Private Network Traffic: Originates from internal intranet (" + ip + "). Monitored for internal policy deviations.";
                riskFactors.add("Originates from private network IP space (internal LAN)");
                if (failedLogins > 0) riskFactors.add(failedLogins + " failed login attempt(s) observed");
                if (accountsTargeted > 0) riskFactors.add(accountsTargeted + " distinct account(s) targeted");
            } else {
                boolean hasCriticalAlert = ipAlerts.stream().anyMatch(a -> "CRITICAL".equalsIgnoreCase(a.getSeverity()) || (a.getRiskRate() != null && a.getRiskRate() >= 90));
                boolean hasHighAlert = ipAlerts.stream().anyMatch(a -> "HIGH".equalsIgnoreCase(a.getSeverity()) || (a.getRiskRate() != null && a.getRiskRate() >= 75));
                boolean hasMediumAlert = ipAlerts.stream().anyMatch(a -> "MEDIUM".equalsIgnoreCase(a.getSeverity()) || (a.getRiskRate() != null && a.getRiskRate() >= 50));

                if (hasCriticalAlert || (failedLogins >= 10 && accountsTargeted >= 3)) {
                    riskLevel = "CRITICAL";
                    riskScore = 95;
                    riskExplanation = "Critical external security risk: High-severity threat alerts detected, indicating potential brute force, credential stuffing, or unauthorized perimeter probing.";
                    riskFactors.add("External public IP origin");
                    riskFactors.add("Critical security alert(s) triggered at perimeter");
                    if (failedLogins > 0) riskFactors.add(failedLogins + " failed login attempt(s) recorded");
                    if (accountsTargeted > 1) riskFactors.add(accountsTargeted + " distinct user accounts targeted");
                } else if (hasHighAlert || totalUniqueThreats >= 3 || failedLogins >= 5) {
                    riskLevel = "HIGH";
                    riskScore = 80;
                    riskExplanation = "Elevated external security risk: Repeated authentication failures or multiple high-severity alerts detected from this public IP.";
                    riskFactors.add("External public IP origin");
                    riskFactors.add(totalUniqueThreats + " unique security threat incident(s) detected");
                    if (failedLogins > 0) riskFactors.add(failedLogins + " failed authentication attempt(s)");
                } else if (hasMediumAlert || totalUniqueThreats >= 2 || failedLogins >= 2) {
                    riskLevel = "MEDIUM";
                    riskScore = 60;
                    riskExplanation = "Moderate external anomaly: Authentication deviations or unrecognized device access detected.";
                    riskFactors.add("External public IP origin");
                    if (failedLogins > 0) riskFactors.add(failedLogins + " failed authentication attempt(s)");
                } else {
                    riskLevel = "LOW";
                    riskScore = 20;
                    riskExplanation = "Low risk: Routine or isolated activity with no severe threat indicators.";
                    riskFactors.add("External public IP origin with minimal risk indicators");
                }
            }

            // Enforcement status
            boolean isBlocked = (ipBlockingService != null && ipBlockingService.isIpBlocked(ip)) || blockedIpsMap.containsKey(ip);
            BlockedIp blockRecord = blockedIpsMap.get(ip);
            if (blockRecord == null && ipBlockingService != null) {
                blockRecord = ipBlockingService.getBlockedIpInfo(ip);
            }

            String status = isBlocked ? "BLOCKED" : "ACTIVE";
            String statusLabel = isBlocked ? "Blocked" : "Not Blocked";
            String enforcementStatus;
            if (isBlocked) {
                enforcementStatus = "Enforced (HTTP 403 Forbidden at Perimeter)";
            } else if (isLoopback) {
                enforcementStatus = "Loopback Protected (Blocking Disabled)";
            } else {
                enforcementStatus = "Not Blocked (Traffic Permitted)";
            }

            // Supported threat categories (only valid events with genuine evidence)
            Set<String> categories = new LinkedHashSet<>();
            for (SecurityAlert a : ipAlerts) {
                String type = a.getThreatType();
                String rule = a.getRuleCode() != null ? a.getRuleCode() : "";

                // Suppress Unusual Location if location is unavailable or loopback
                if ("LOCATION".equalsIgnoreCase(type) || rule.contains("LOCATION")) {
                    if (DeviceAndLocationDetector.isReliableLocation(a.getLocation())) {
                        categories.add(getThreatTypeDisplayName(type));
                    }
                    continue;
                }

                // Suppress Unfamiliar Device if fingerprint is missing/null
                if ("NEW_DEVICE".equalsIgnoreCase(type) || rule.contains("DEVICE")) {
                    String fp = a.getDeviceFingerprint();
                    if (fp != null && !fp.isBlank() && !"unknown".equalsIgnoreCase(fp) && !"null".equalsIgnoreCase(fp)) {
                        categories.add(getThreatTypeDisplayName(type));
                    }
                    continue;
                }

                categories.add(getThreatTypeDisplayName(type));
            }
            if (categories.isEmpty() && failedLogins > 0) {
                categories.add("Multiple Failed Login Attempts");
            }

            // Activity timeline with clean deduplication, readable naming, and device formatting
            Map<String, Map<String, Object>> dedupTimeline = new LinkedHashMap<>();

            // A. Process all security alerts recorded for this IP
            for (SecurityAlert a : allIpAlerts) {
                String type = a.getThreatType() != null ? a.getThreatType() : "";
                String rule = a.getRuleCode() != null ? a.getRuleCode() : "";
                String sev = a.getSeverity() != null ? a.getSeverity().toUpperCase(Locale.ROOT) : "MEDIUM";
                String user = a.getTargetUser() != null ? a.getTargetUser() : "unknown";

                String title;
                String category;
                String severity = sev;
                boolean isThreat;
                String explanation;

                if ("RULE-FAILED-LOGINS".equalsIgnoreCase(rule) || "MULTIPLE_ATTEMPTS".equalsIgnoreCase(type)) {
                    title = "Account locked";
                    category = "SECURITY_THREAT";
                    severity = "CRITICAL";
                    isThreat = true;
                    explanation = (a.getDescription() != null && !a.getDescription().isBlank())
                            ? a.getDescription()
                            : "Account locked after exceeding maximum failed login attempts.";
                } else if ("INFO-NEW-DEVICE".equalsIgnoreCase(rule) || "RULE-NEW-DEVICE".equalsIgnoreCase(rule)
                        || "NEW_DEVICE_INFO".equalsIgnoreCase(type) || "NEW_DEVICE".equalsIgnoreCase(type)
                        || rule.contains("DEVICE") || type.contains("DEVICE")) {
                    title = "New device detected";
                    category = "INFORMATIONAL";
                    severity = "INFO";
                    isThreat = false;
                    explanation = "New device detected";
                } else if ("RULE-UNUSUAL-LOCATION".equalsIgnoreCase(rule) || "LOCATION".equalsIgnoreCase(type)
                        || rule.contains("LOCATION") || type.contains("LOCATION")) {
                    title = "Unusual login location detected";
                    boolean reliable = DeviceAndLocationDetector.isReliableLocation(a.getLocation());
                    if (reliable) {
                        category = "SECURITY_THREAT";
                        severity = "HIGH";
                        isThreat = true;
                        explanation = "Unusual login location detected";
                    } else {
                        category = "INFORMATIONAL";
                        severity = "INFO";
                        isThreat = false;
                        explanation = "Unusual login location detected";
                    }
                } else if ("RULE-UNAUTHORIZED-ACCESS".equalsIgnoreCase(rule) || "ACCESS_DENIED".equalsIgnoreCase(type)) {
                    title = "Access denied";
                    category = "SECURITY_THREAT";
                    severity = "HIGH";
                    isThreat = true;
                    explanation = (a.getDescription() != null && !a.getDescription().isBlank())
                            ? a.getDescription()
                            : "Unauthorized access denied.";
                } else {
                    title = a.getAlertTitle() != null ? a.getAlertTitle() : "Suspicious activity detected";
                    isThreat = ThreatService.isQualifyingThreat(a);
                    category = isThreat ? "SECURITY_THREAT" : "INFORMATIONAL";
                    explanation = (a.getDescription() != null && !a.getDescription().isBlank())
                            ? a.getDescription()
                            : "Suspicious activity detected.";
                }

                String deviceSummary = formatDeviceSummary(null, null, a.getDevice());

                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", a.getAlertId());
                item.put("type", "SECURITY_ALERT");
                item.put("eventType", type);
                item.put("title", title);
                item.put("category", category);
                item.put("severity", severity);
                item.put("isThreat", isThreat);
                item.put("timestamp", a.getCreatedAt() != null ? a.getCreatedAt().format(displayDtf) : "");
                item.put("rawTimestamp", a.getCreatedAt() != null ? a.getCreatedAt().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME) : "");
                item.put("user", user);
                item.put("account", user);
                item.put("targetUser", user);
                item.put("details", explanation);
                item.put("explanation", explanation);
                item.put("description", explanation);
                item.put("device", deviceSummary);
                item.put("rawUserAgent", a.getDevice());
                item.put("status", a.getInvestigationStatus());

                // Unique deduplication slot per alert
                long epochSlot = a.getCreatedAt() != null ? a.getCreatedAt().toEpochSecond(java.time.ZoneOffset.UTC) / 60 : 0;
                String dedupKey;
                if ("INFO-NEW-DEVICE".equalsIgnoreCase(rule) || "RULE-NEW-DEVICE".equalsIgnoreCase(rule)
                        || "NEW_DEVICE_INFO".equalsIgnoreCase(type) || "NEW_DEVICE".equalsIgnoreCase(type)
                        || rule.contains("DEVICE") || type.contains("DEVICE")) {
                    dedupKey = "NEW_DEVICE:" + user.toLowerCase(Locale.ROOT) + ":" + epochSlot;
                } else if ("RULE-UNUSUAL-LOCATION".equalsIgnoreCase(rule) || "LOCATION".equalsIgnoreCase(type)
                        || rule.contains("LOCATION") || type.contains("LOCATION")) {
                    dedupKey = "LOCATION:" + user.toLowerCase(Locale.ROOT) + ":" + epochSlot;
                } else if ("RULE-FAILED-LOGINS".equalsIgnoreCase(rule) || "MULTIPLE_ATTEMPTS".equalsIgnoreCase(type)) {
                    dedupKey = "LOCKOUT:" + user.toLowerCase(Locale.ROOT) + ":" + epochSlot;
                } else {
                    dedupKey = rule + ":" + user.toLowerCase(Locale.ROOT) + ":" + epochSlot + ":" + a.getAlertId();
                }
                dedupTimeline.put(dedupKey, item);
            }

            // B. Process security events for this IP
            for (SecurityEvent e : ipEvents) {
                String et = e.getEventType() != null ? e.getEventType().toUpperCase(Locale.ROOT) : "";
                String user = e.getUserId() != null ? e.getUserId() : "unknown";
                long epochSlot = e.getEventTimestamp() != null ? e.getEventTimestamp().toEpochSecond(java.time.ZoneOffset.UTC) / 60 : 0;

                String title;
                String category;
                String severity;
                boolean isThreat = false;
                String explanation;

                if ("LOGIN_SUCCESS".equals(et)) {
                    title = "Logged in successfully";
                    category = "NORMAL";
                    severity = "NORMAL";
                    explanation = (e.getDetails() != null && !e.getDetails().isBlank()) ? e.getDetails() : "Logged in successfully";
                } else if ("LOGIN_FAILURE".equals(et)) {
                    String failureDetail = e.getDetails();
                    if (failureDetail != null && !failureDetail.isBlank()) {
                        String lower = failureDetail.toLowerCase(Locale.ROOT);
                        if (lower.contains("account not found") || lower.contains("not found")) {
                            title = "Failed login – Account not found";
                        } else if (lower.contains("incorrect password") || lower.contains("invalid password") || lower.contains("invalid credentials")) {
                            title = "Failed login – Incorrect password";
                        } else if (lower.contains("locked") || lower.contains("lockout")) {
                            title = "Failed login – Account locked";
                        } else {
                            title = "Failed login – " + failureDetail;
                        }
                    } else {
                        title = "Failed login";
                    }
                    category = "AUTH_FAILURE";
                    severity = "WARNING";
                    explanation = title;
                } else if ("NEW_DEVICE_DETECTED".equals(et)) {
                    title = "New device detected";
                    category = "INFORMATIONAL";
                    severity = "INFO";
                    explanation = "New device detected";
                } else if ("LOGOUT".equals(et)) {
                    title = "Logged out";
                    category = "NORMAL";
                    severity = "NORMAL";
                    explanation = "Logged out";
                } else if ("ACCESS_DENIED".equals(et)) {
                    title = "Access denied";
                    category = "SECURITY_THREAT";
                    severity = "HIGH";
                    isThreat = true;
                    explanation = (e.getDetails() != null && !e.getDetails().isBlank()) ? e.getDetails() : "Unauthorized vault access denied.";
                } else {
                    title = e.getEventType();
                    boolean blockedResult = "BLOCKED".equalsIgnoreCase(e.getResult());
                    category = blockedResult ? "SECURITY_THREAT" : "INFORMATIONAL";
                    severity = blockedResult ? "HIGH" : "INFO";
                    isThreat = blockedResult;
                    explanation = e.getDetails();
                }

                // Check if this event was already represented by an alert
                boolean alreadyRepresented = false;
                if ("NEW_DEVICE_DETECTED".equals(et)) {
                    for (String key : dedupTimeline.keySet()) {
                        if (key.startsWith("NEW_DEVICE:") || key.startsWith("INFO-NEW-DEVICE:") || key.startsWith("RULE-NEW-DEVICE:")) {
                            if (key.contains(":" + user.toLowerCase(Locale.ROOT) + ":")) {
                                alreadyRepresented = true;
                                break;
                            }
                        }
                    }
                } else if ("LOGIN_FAILURE".equals(et) && "BLOCKED".equalsIgnoreCase(e.getResult())) {
                    for (String key : dedupTimeline.keySet()) {
                        if ((key.startsWith("LOCKOUT:") || key.startsWith("RULE-FAILED-LOGINS:"))
                                && key.contains(":" + user.toLowerCase(Locale.ROOT) + ":" + epochSlot)) {
                            alreadyRepresented = true;
                            break;
                        }
                    }
                }

                if (alreadyRepresented) {
                    continue;
                }

                String deviceSummary = formatDeviceSummary(null, null, e.getDeviceIdentifier());

                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", e.getEventId());
                item.put("type", "SECURITY_EVENT");
                item.put("eventType", et);
                item.put("title", title);
                item.put("category", category);
                item.put("severity", severity);
                item.put("isThreat", isThreat);
                item.put("timestamp", e.getEventTimestamp() != null ? e.getEventTimestamp().format(displayDtf) : "");
                item.put("rawTimestamp", e.getEventTimestamp() != null ? e.getEventTimestamp().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME) : "");
                item.put("user", user);
                item.put("account", user);
                item.put("targetUser", user);
                item.put("details", explanation);
                item.put("explanation", explanation);
                item.put("description", explanation);
                item.put("device", deviceSummary);
                item.put("rawUserAgent", e.getDeviceIdentifier());
                item.put("status", e.getResult());

                long secondSlot = e.getEventTimestamp() != null ? e.getEventTimestamp().toEpochSecond(java.time.ZoneOffset.UTC) : 0;
                String eventKey = "EVT:" + et + ":" + user.toLowerCase(Locale.ROOT) + ":" + secondSlot + ":" + e.getEventId();
                dedupTimeline.put(eventKey, item);
            }

            List<Map<String, Object>> timeline = new ArrayList<>(dedupTimeline.values());
            timeline.sort((t1, t2) -> String.valueOf(t2.get("rawTimestamp")).compareTo(String.valueOf(t1.get("rawTimestamp"))));

            Map<String, Object> ipRecord = new LinkedHashMap<>();
            ipRecord.put("ipAddress", ip);
            ipRecord.put("ipType", ipType);
            ipRecord.put("ipTypeLabel", ipTypeLabel);
            ipRecord.put("isLocalhost", isLoopback);
            ipRecord.put("isPrivate", isPrivate);
            ipRecord.put("location", locationDisplay);
            ipRecord.put("isLocationAvailable", isLocationAvailable);
            ipRecord.put("totalThreats", totalUniqueThreats);
            ipRecord.put("alertCount", ipAlerts.size());
            ipRecord.put("eventCount", ipEvents.size());
            ipRecord.put("failedLogins", failedLogins);
            ipRecord.put("accountsTargeted", accountsTargeted);
            ipRecord.put("firstSeen", firstSeenDt.format(displayDtf));
            ipRecord.put("lastSeen", lastSeenDt.format(displayDtf));
            ipRecord.put("firstSeenRaw", firstSeenDt.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
            ipRecord.put("lastSeenRaw", lastSeenDt.format(DateTimeFormatter.ISO_LOCAL_DATE_TIME));
            ipRecord.put("riskLevel", riskLevel);
            ipRecord.put("riskScore", riskScore);
            ipRecord.put("riskExplanation", riskExplanation);
            ipRecord.put("riskFactors", riskFactors);
            ipRecord.put("status", status);
            ipRecord.put("statusLabel", statusLabel);
            ipRecord.put("enforcementStatus", enforcementStatus);
            ipRecord.put("isBlocked", isBlocked);
            ipRecord.put("blockedBy", blockRecord != null ? blockRecord.getBlockedBy() : null);
            ipRecord.put("blockedAt", (blockRecord != null && blockRecord.getBlockedAt() != null) ? blockRecord.getBlockedAt().format(displayDtf) : null);
            ipRecord.put("blockReason", blockRecord != null ? blockRecord.getReason() : null);
            ipRecord.put("threatCategories", new ArrayList<>(categories));
            ipRecord.put("timeline", timeline.stream().limit(50).collect(Collectors.toList()));

            resultList.add(ipRecord);
        }

        resultList.sort((a, b) -> {
            int cmp = Long.compare((Long) b.get("totalThreats"), (Long) a.get("totalThreats"));
            if (cmp != 0) return cmp;
            return String.valueOf(b.get("lastSeenRaw")).compareTo(String.valueOf(a.get("lastSeenRaw")));
        });

        return resultList;
    }

    public synchronized Map<String, Object> getIpDetails(String ip, String dateRange) {
        if (ip == null || ip.isBlank()) return Collections.emptyMap();
        List<Map<String, Object>> list = getIpRiskAnalysis(dateRange);
        for (Map<String, Object> item : list) {
            if (ip.trim().equalsIgnoreCase(String.valueOf(item.get("ipAddress")))) {
                return item;
            }
        }
        return Collections.emptyMap();
    }

    public synchronized Map<String, Object> getDeviceAndLocationAnalysis(String dateRange) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start;
        LocalDateTime end = now;

        if ("today".equalsIgnoreCase(dateRange) || "24h".equalsIgnoreCase(dateRange)) {
            start = now.toLocalDate().atStartOfDay();
        } else if ("30d".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(30);
        } else if ("90d".equalsIgnoreCase(dateRange) || "all".equalsIgnoreCase(dateRange)) {
            start = now.minusDays(90);
        } else {
            start = now.minusDays(7);
        }

        // 1. Fetch period alerts
        List<SecurityAlert> dbAlerts = securityAlertRepository.findByCreatedAtBetweenOrderByCreatedAtDesc(start, end);
        Map<String, SecurityAlert> currentAlertsMap = new LinkedHashMap<>();
        if (dbAlerts != null) {
            for (SecurityAlert a : dbAlerts) {
                if (a.getAlertId() != null) currentAlertsMap.put(a.getAlertId(), a);
            }
        }
        for (SecurityAlert a : alertsCache) {
            if (a.getCreatedAt() != null && !a.getCreatedAt().isBefore(start) && !a.getCreatedAt().isAfter(end)) {
                if (a.getAlertId() != null) currentAlertsMap.putIfAbsent(a.getAlertId(), a);
            }
        }
        List<SecurityAlert> periodAlerts = new ArrayList<>(currentAlertsMap.values());
        List<SecurityAlert> periodThreats = periodAlerts.stream()
                .filter(ThreatService::isQualifyingThreat)
                .collect(Collectors.toList());
        int totalThreats = periodThreats.size();

        // 2. Map of user known devices for accurate familiarity categorization
        Map<String, Set<String>> userKnownDevices = new HashMap<>();
        try {
            List<User> allUsers = userRepository.findAll();
            for (User u : allUsers) {
                if (u.getKnownDevices() != null && !u.getKnownDevices().isBlank()) {
                    Set<String> set = Arrays.stream(u.getKnownDevices().split(","))
                            .map(String::trim)
                            .filter(s -> !s.isBlank())
                            .map(s -> s.toLowerCase(Locale.ROOT))
                            .collect(Collectors.toSet());
                    if (u.getUsername() != null && !u.getUsername().isBlank()) {
                        userKnownDevices.put(u.getUsername().toLowerCase(Locale.ROOT), set);
                    }
                    if (u.getEmail() != null && !u.getEmail().isBlank()) {
                        userKnownDevices.put(u.getEmail().toLowerCase(Locale.ROOT), set);
                    }
                }
            }
        } catch (Exception ignored) {}

        // --- A. Operating System Distribution ---
        Map<String, Integer> osCounts = new LinkedHashMap<>();
        osCounts.put("Windows", 0);
        osCounts.put("Android", 0);
        osCounts.put("macOS", 0);
        osCounts.put("iOS", 0);
        osCounts.put("Linux", 0);
        osCounts.put("Unknown", 0);

        // --- B. Browser Distribution ---
        Map<String, Integer> browserCounts = new LinkedHashMap<>();
        browserCounts.put("Google Chrome", 0);
        browserCounts.put("Microsoft Edge", 0);
        browserCounts.put("Mozilla Firefox", 0);
        browserCounts.put("Safari", 0);
        browserCounts.put("Other / Unknown", 0);

        // --- C. Location Analysis ---
        Map<String, Integer> locationCounts = new HashMap<>();

        // --- D. Device Familiarity Analysis ---
        Map<String, Integer> familiarityCounts = new LinkedHashMap<>();
        familiarityCounts.put("Known Devices", 0);
        familiarityCounts.put("New / Unrecognized Devices", 0);
        familiarityCounts.put("Unknown Devices", 0);

        Set<String> uniqueDevices = new HashSet<>();

        for (SecurityAlert alert : periodThreats) {
            String deviceRaw = alert.getDevice();
            String fp = alert.getDeviceFingerprint();
            String targetUser = alert.getTargetUser() != null ? alert.getTargetUser().toLowerCase(Locale.ROOT) : null;

            // Resolve authentic device metadata from linked login activity if alert fields are missing or partial
            boolean osIsUnknown = (deviceRaw == null || deviceRaw.isBlank() || "Unknown".equalsIgnoreCase(DeviceAndLocationDetector.detectOperatingSystem(deviceRaw)));
            boolean fpIsMissing = (fp == null || fp.isBlank() || "unknown".equalsIgnoreCase(fp) || "null".equalsIgnoreCase(fp));

            if (osIsUnknown || fpIsMissing) {
                LoginActivity linkedLa = findLinkedLoginActivity(alert);
                if (linkedLa != null) {
                    if (osIsUnknown) {
                        String laOs = linkedLa.getOperatingSystem();
                        String laBrowser = linkedLa.getBrowser();
                        String laUa = linkedLa.getUserAgent();
                        if (laOs == null || laOs.isBlank() || "Unknown".equalsIgnoreCase(laOs)) {
                            if (laUa != null && !laUa.isBlank()) {
                                laOs = DeviceAndLocationDetector.detectOperatingSystem(laUa);
                            }
                        }
                        if (laBrowser == null || laBrowser.isBlank() || "Unknown".equalsIgnoreCase(laBrowser)) {
                            if (laUa != null && !laUa.isBlank()) {
                                laBrowser = DeviceAndLocationDetector.detectBrowser(laUa);
                            }
                        }
                        if (laOs != null && !laOs.isBlank() && !"Unknown".equalsIgnoreCase(laOs)) {
                            deviceRaw = (laBrowser != null ? laBrowser : "Unknown") + " / " + laOs;
                        } else if (laUa != null && !laUa.isBlank()) {
                            deviceRaw = laUa;
                        } else if (laBrowser != null && !laBrowser.isBlank()) {
                            deviceRaw = laBrowser;
                        }
                    }
                    if (fpIsMissing && linkedLa.getDeviceFingerprint() != null && !linkedLa.getDeviceFingerprint().isBlank()) {
                        fp = linkedLa.getDeviceFingerprint();
                    }
                }
            }

            // Distinct physical device tracking
            if (fp != null && !fp.isBlank() && !"unknown".equalsIgnoreCase(fp) && !"null".equalsIgnoreCase(fp)) {
                uniqueDevices.add(fp);
            } else if (alert.getOriginIp() != null && !alert.getOriginIp().isBlank()) {
                uniqueDevices.add("IP-" + alert.getOriginIp());
            }

            // A. OS Detection
            String os = DeviceAndLocationDetector.detectOperatingSystem(deviceRaw);
            osCounts.put(os, osCounts.getOrDefault(os, 0) + 1);

            // B. Browser Detection
            String browser = DeviceAndLocationDetector.detectBrowser(deviceRaw);
            browserCounts.put(browser, browserCounts.getOrDefault(browser, 0) + 1);

            // C. Location Detection
            String loc = alert.getLocation();
            String sanitizedLoc = DeviceAndLocationDetector.sanitizeLocation(loc);
            locationCounts.put(sanitizedLoc, locationCounts.getOrDefault(sanitizedLoc, 0) + 1);

            // D. Device Familiarity: Exact 3 Categories
            boolean isMissingFp = (fp == null || fp.isBlank() || "unknown".equalsIgnoreCase(fp) || "null".equalsIgnoreCase(fp));
            if (isMissingFp) {
                // Missing device identifier classified strictly as Unknown Devices
                familiarityCounts.put("Unknown Devices", familiarityCounts.get("Unknown Devices") + 1);
            } else {
                String fpLower = fp.trim().toLowerCase(Locale.ROOT);
                boolean isKnown = targetUser != null 
                        && userKnownDevices.containsKey(targetUser) 
                        && userKnownDevices.get(targetUser).contains(fpLower);
                if (isKnown) {
                    familiarityCounts.put("Known Devices", familiarityCounts.get("Known Devices") + 1);
                } else {
                    // Valid identifier exists but does not match registered trusted device for this user
                    familiarityCounts.put("New / Unrecognized Devices", familiarityCounts.get("New / Unrecognized Devices") + 1);
                }
            }
        }

        // Color palettes
        Map<String, String> osColors = Map.of(
                "Windows", "#0284c7",
                "Android", "#16a34a",
                "macOS", "#8b5cf6",
                "iOS", "#ec4899",
                "Linux", "#ea580c",
                "Unknown", "#64748b"
        );

        Map<String, String> browserColors = Map.of(
                "Google Chrome", "#166534",
                "Microsoft Edge", "#0284c7",
                "Mozilla Firefox", "#ea580c",
                "Safari", "#8b5cf6",
                "Other / Unknown", "#64748b"
        );

        Map<String, String> familiarityColors = Map.of(
                "Known Devices", "#166534",
                "New / Unrecognized Devices", "#ea580c",
                "Unknown Devices", "#64748b"
        );

        // Format OS list
        List<Map<String, Object>> osList = new ArrayList<>();
        if (totalThreats > 0) {
            for (Map.Entry<String, Integer> e : osCounts.entrySet()) {
                if (e.getValue() == 0) continue;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("name", e.getKey());
                item.put("count", e.getValue());
                double pct = (e.getValue() * 100.0 / totalThreats);
                item.put("percentage", Math.round(pct * 10.0) / 10.0);
                item.put("color", osColors.getOrDefault(e.getKey(), "#64748b"));
                osList.add(item);
            }
            osList.sort((a, b) -> Integer.compare((Integer) b.get("count"), (Integer) a.get("count")));
        }

        // Format Browser list
        List<Map<String, Object>> browserList = new ArrayList<>();
        if (totalThreats > 0) {
            for (Map.Entry<String, Integer> e : browserCounts.entrySet()) {
                if (e.getValue() == 0) continue;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("name", e.getKey());
                item.put("count", e.getValue());
                double pct = (e.getValue() * 100.0 / totalThreats);
                item.put("percentage", Math.round(pct * 10.0) / 10.0);
                item.put("color", browserColors.getOrDefault(e.getKey(), "#64748b"));
                browserList.add(item);
            }
            browserList.sort((a, b) -> Integer.compare((Integer) b.get("count"), (Integer) a.get("count")));
        }

        // Format Location list (sorted descending by count)
        List<Map<String, Object>> locationList = new ArrayList<>();
        if (totalThreats > 0) {
            for (Map.Entry<String, Integer> e : locationCounts.entrySet()) {
                if (e.getValue() == 0) continue;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("name", e.getKey());
                item.put("count", e.getValue());
                double pct = (e.getValue() * 100.0 / totalThreats);
                item.put("percentage", Math.round(pct * 10.0) / 10.0);
                item.put("isUnknown", "Unknown".equalsIgnoreCase(e.getKey()));
                locationList.add(item);
            }
            locationList.sort((a, b) -> {
                int cmp = Integer.compare((Integer) b.get("count"), (Integer) a.get("count"));
                if (cmp != 0) return cmp;
                return ((String) a.get("name")).compareTo((String) b.get("name"));
            });
        }

        // Format Device Familiarity list
        List<Map<String, Object>> familiarityList = new ArrayList<>();
        if (totalThreats > 0) {
            for (Map.Entry<String, Integer> e : familiarityCounts.entrySet()) {
                if (e.getValue() == 0) continue;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("name", e.getKey());
                item.put("count", e.getValue());
                double pct = (e.getValue() * 100.0 / totalThreats);
                item.put("percentage", Math.round(pct * 10.0) / 10.0);
                item.put("color", familiarityColors.getOrDefault(e.getKey(), "#64748b"));
                familiarityList.add(item);
            }
        }

        int uniqueDevicesCount = uniqueDevices.isEmpty() ? (totalThreats > 0 ? 1 : 0) : uniqueDevices.size();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("selectedDateRange", dateRange);
        response.put("totalThreats", totalThreats);
        response.put("uniqueDevicesCount", uniqueDevicesCount);
        response.put("operatingSystems", osList);
        response.put("osTotal", totalThreats);
        response.put("browsers", browserList);
        response.put("browserTotal", totalThreats);
        response.put("locations", locationList);
        response.put("locationTotal", totalThreats);
        response.put("deviceFamiliarity", familiarityList);
        response.put("deviceFamiliarityTotal", totalThreats);

        return response;
    }

    private LoginActivity findLinkedLoginActivity(SecurityAlert alert) {
        if (loginActivityRepository == null || alert == null) return null;
        try {
            String related = alert.getRelatedEventIds();
            if (related != null && !related.isBlank()) {
                for (String p : related.split(",")) {
                    String clean = p.trim();
                    if (clean.toUpperCase().startsWith("LOG-")) {
                        try {
                            Long logId = Long.parseLong(clean.substring(4));
                            Optional<LoginActivity> laOpt = loginActivityRepository.findById(logId);
                            if (laOpt.isPresent()) return laOpt.get();
                        } catch (NumberFormatException ignored) {}
                    }
                }
            }
            if (alert.getTargetUser() != null && alert.getCreatedAt() != null) {
                LocalDateTime startWin = alert.getCreatedAt().minusSeconds(30);
                LocalDateTime endWin = alert.getCreatedAt().plusSeconds(30);
                List<LoginActivity> matches = loginActivityRepository
                        .findByLoginTimeAfterOrderByLoginTimeDesc(startWin).stream()
                        .filter(la -> alert.getTargetUser().equalsIgnoreCase(la.getUsername()) &&
                                      la.getLoginTime() != null &&
                                      !la.getLoginTime().isAfter(endWin))
                        .collect(Collectors.toList());
                if (!matches.isEmpty()) return matches.get(0);
            }
        } catch (Exception ignored) {}
        return null;
    }

    public synchronized Map<String, Object> getThreatMetrics() {
        return getThreatDashboard("7d");
    }
}
