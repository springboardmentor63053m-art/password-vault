package com.securevault.service;

import com.securevault.dto.SuspiciousActivityDto;
import com.securevault.model.AuditLog;
import com.securevault.model.LoginActivity;
import com.securevault.model.SecurityAlert;
import com.securevault.model.SecurityEvent;
import com.securevault.model.User;
import com.securevault.model.UserSession;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.SessionRepository;
import com.securevault.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Operational Security Monitoring Service for Suspicious Activity Detection.
 * Continuously evaluates authentic user logins, session events, and security logs
 * using predefined rules without creating threat-analytics predictions or synthetic records.
 */
@Service
public class SuspiciousActivityDetectionService {

    private static final DateTimeFormatter DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static final String RULE_FAILED_LOGINS = "RULE_FAILED_LOGINS";
    public static final String RULE_UNFAMILIAR_DEVICE = "RULE_UNFAMILIAR_DEVICE";
    public static final String RULE_UNUSUAL_LOCATION = "RULE_UNUSUAL_LOCATION";
    public static final String RULE_MULTI_IP_LOGINS = "RULE_MULTI_IP_LOGINS";
    public static final String RULE_UNUSUAL_SESSION = "RULE_UNUSUAL_SESSION";
    public static final String RULE_MFA_FAILURE = "RULE_MFA_FAILURE";

    private final SecurityAlertRepository securityAlertRepository;
    private final LoginActivityRepository loginActivityRepository;
    private final SecurityEventRepository securityEventRepository;
    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final AuditLogRepository auditLogRepository;
    private final SecurityMonitoringService securityMonitoringService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private GeoLocationService geoLocationService;

    public SuspiciousActivityDetectionService(
            SecurityAlertRepository securityAlertRepository,
            LoginActivityRepository loginActivityRepository,
            SecurityEventRepository securityEventRepository,
            UserRepository userRepository,
            SessionRepository sessionRepository,
            AuditLogRepository auditLogRepository,
            SecurityMonitoringService securityMonitoringService) {
        this.securityAlertRepository = securityAlertRepository;
        this.loginActivityRepository = loginActivityRepository;
        this.securityEventRepository = securityEventRepository;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.auditLogRepository = auditLogRepository;
        this.securityMonitoringService = securityMonitoringService;
    }

    /**
     * Executes operational detection rules across actual database activity.
     * Deduplicates to prevent generating identical active alerts.
     */
    @Transactional
    public synchronized void runOperationalDetection() {
        try {
            LocalDateTime window = LocalDateTime.now().minusHours(24);
            List<LoginActivity> recentActivities = loginActivityRepository.findByLoginTimeAfterOrderByLoginTimeDesc(window);

            detectMultipleFailedLogins(recentActivities);
            detectUnfamiliarDevices(recentActivities);
            detectUnusualLocations(recentActivities);
            detectMultiIpLogins(recentActivities);
            detectUnusualSessionActivity();
            detectRepeatedMfaFailures();
        } catch (Exception e) {
            // Operational safeguard: do not block dashboard query on transient detection error
        }
    }

    /**
     * Rule 1: Multiple failed login attempts (>= 3 attempts).
     */
    private void detectMultipleFailedLogins(List<LoginActivity> activities) {
        Map<String, List<LoginActivity>> failedByUser = activities.stream()
                .filter(a -> "FAILED".equalsIgnoreCase(a.getStatus()) && a.getUsername() != null)
                .collect(Collectors.groupingBy(a -> a.getUsername().toLowerCase(Locale.ROOT)));

        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (Map.Entry<String, List<LoginActivity>> entry : failedByUser.entrySet()) {
            String username = entry.getKey();
            List<LoginActivity> fails = entry.getValue();
            if (fails.size() >= 3) {
                // Deduplicate: prevent duplicate alerts for the same underlying failed-login incident
                if (securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(RULE_FAILED_LOGINS, username, activeStatuses)) {
                    continue;
                }
                Optional<SecurityAlert> recentAlertOpt = securityAlertRepository.findTopByRuleCodeAndTargetUserOrderByCreatedAtDesc(RULE_FAILED_LOGINS, username);
                if (recentAlertOpt.isPresent()) {
                    SecurityAlert recentAlert = recentAlertOpt.get();
                    if (recentAlert.getCreatedAt() != null && recentAlert.getCreatedAt().isAfter(LocalDateTime.now().minusHours(12))) {
                        continue;
                    }
                }

                LoginActivity latest = fails.get(0);
                String userDisplayName = resolveUserFullName(username);

                SecurityAlert alert = new SecurityAlert();
                alert.setAlertId("ALT-" + (10000 + (int) (Math.random() * 89999)));
                alert.setRuleCode(RULE_FAILED_LOGINS);
                alert.setThreatType("MULTIPLE_ATTEMPTS");
                alert.setAlertTitle("Multiple Failed Login Attempts");
                alert.setDescription(String.format("%d consecutive failed login attempts recorded for %s (%s) from IP %s using %s.",
                        fails.size(), userDisplayName, username, latest.getIpAddress() != null ? latest.getIpAddress() : "unknown IP",
                        latest.getBrowser() != null ? latest.getBrowser() : "unknown client"));
                alert.setSeverity("HIGH");
                alert.setTargetUser(username);
                alert.setOriginIp(latest.getIpAddress());
                String osName = latest.getOperatingSystem();
                if (osName == null || osName.isBlank() || "Unknown".equalsIgnoreCase(osName)) {
                    if (latest.getUserAgent() != null && !latest.getUserAgent().isBlank()) {
                        osName = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(latest.getUserAgent());
                    } else {
                        osName = "Unknown";
                    }
                }
                String browserName = latest.getBrowser() != null && !latest.getBrowser().isBlank() ? latest.getBrowser() : "Unknown";
                String deviceDisplay = browserName + " / " + osName;
                alert.setDevice(deviceDisplay);
                alert.setDeviceFingerprint(latest.getDeviceFingerprint());
                alert.setLocation(isReliableLocation(latest.getLocation()) ? latest.getLocation() : null);
                alert.setDetectionReason(String.format("Operational policy threshold breached: %d failed authentication attempts within rolling 24-hour observation window.", fails.size()));
                alert.setInvestigationStatus("NEW");
                alert.setCreatedAt(latest.getLoginTime() != null ? latest.getLoginTime() : LocalDateTime.now());
                alert.setRiskRate(85);

                List<String> eventIds = fails.stream().limit(5).map(f -> "LOG-" + f.getId()).collect(Collectors.toList());
                alert.setRelatedEventIds(String.join(",", eventIds));

                securityAlertRepository.save(alert);
            }
        }
    }

    /**
     * Rule 2: Login from unfamiliar device.
     */
    private void detectUnfamiliarDevices(List<LoginActivity> activities) {
        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (LoginActivity la : activities) {
            if (!"SUCCESS".equalsIgnoreCase(la.getStatus()) || la.getUsername() == null) {
                continue;
            }
            String username = la.getUsername().toLowerCase(Locale.ROOT);
            User user = userRepository.findByUsername(username).orElse(null);
            if (user == null) continue;

            String deviceFp = la.getDeviceFingerprint();
            // Do not classify a missing device identifier as a New / Unrecognized Device
            if (deviceFp == null || deviceFp.isBlank() || "unknown".equalsIgnoreCase(deviceFp)) {
                continue;
            }

            String known = user.getKnownDevices();
            Set<String> knownSet = new LinkedHashSet<>();
            if (known != null && !known.isBlank()) {
                Arrays.stream(known.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isBlank())
                        .forEach(knownSet::add);
            }
            boolean isKnown = knownSet.stream().anyMatch(k -> k.equalsIgnoreCase(deviceFp.trim()));

            if (!isKnown) {
                // Ensure device is registered to user's known profile without duplicates
                knownSet.add(deviceFp.trim());
                user.setKnownDevices(String.join(",", knownSet));
                userRepository.save(user);
            }
            // Do NOT generate duplicate alerts here: ThreatService.handleSuccessfulLogin already
            // records the informational registration. Emitting an alert here would generate duplicate alerts.
        }
    }

    /**
     * Rule 3: Login from unusual location (only when reliable).
     */
    private void detectUnusualLocations(List<LoginActivity> activities) {
        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (LoginActivity la : activities) {
            if (la.getUsername() == null || !isReliableLocation(la.getLocation())) {
                continue;
            }
            String username = la.getUsername().toLowerCase(Locale.ROOT);
            User user = userRepository.findByUsername(username).orElse(null);
            if (user == null) continue;

            String currentLocation = la.getLocation().trim();
            String baselineLocation = user.getLastLoginLocation();

            if (isReliableLocation(baselineLocation) && !baselineLocation.equalsIgnoreCase(currentLocation)) {
                if (securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(RULE_UNUSUAL_LOCATION, username, activeStatuses)) {
                    continue;
                }

                SecurityAlert alert = new SecurityAlert();
                alert.setAlertId("ALT-" + (10000 + (int) (Math.random() * 89999)));
                alert.setRuleCode(RULE_UNUSUAL_LOCATION);
                alert.setThreatType("LOCATION");
                alert.setAlertTitle("Login from Unusual Location");
                alert.setDescription(String.format("Authentication detected from location (%s), differing from registered baseline (%s) for %s.",
                        currentLocation, baselineLocation, resolveUserFullName(username)));
                alert.setSeverity("MEDIUM");
                alert.setTargetUser(username);
                alert.setOriginIp(la.getIpAddress());
                String osName = la.getOperatingSystem();
                if (osName == null || osName.isBlank() || "Unknown".equalsIgnoreCase(osName)) {
                    if (la.getUserAgent() != null && !la.getUserAgent().isBlank()) {
                        osName = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(la.getUserAgent());
                    } else {
                        osName = "Unknown";
                    }
                }
                String browserName = la.getBrowser() != null && !la.getBrowser().isBlank() ? la.getBrowser() : "Unknown";
                String deviceDisplay = browserName + " / " + osName;
                alert.setDevice(deviceDisplay);
                alert.setDeviceFingerprint(la.getDeviceFingerprint());
                alert.setLocation(currentLocation);
                alert.setDetectionReason(String.format("Geographic deviation identified against baseline location '%s'.", baselineLocation));
                alert.setInvestigationStatus("NEW");
                alert.setCreatedAt(la.getLoginTime() != null ? la.getLoginTime() : LocalDateTime.now());
                alert.setRiskRate(65);
                alert.setRelatedEventIds("LOG-" + la.getId());

                securityAlertRepository.save(alert);
            }
        }
    }

    /**
     * Rule 4: Multiple login attempts from different IP addresses within 4 hours.
     */
    private void detectMultiIpLogins(List<LoginActivity> activities) {
        LocalDateTime fourHoursAgo = LocalDateTime.now().minusHours(4);
        Map<String, List<LoginActivity>> userLoginsRecent = activities.stream()
                .filter(a -> a.getUsername() != null && a.getLoginTime() != null && a.getLoginTime().isAfter(fourHoursAgo) && a.getIpAddress() != null && !a.getIpAddress().isBlank())
                .collect(Collectors.groupingBy(a -> a.getUsername().toLowerCase(Locale.ROOT)));

        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (Map.Entry<String, List<LoginActivity>> entry : userLoginsRecent.entrySet()) {
            String username = entry.getKey();
            List<LoginActivity> logs = entry.getValue();

            Set<String> distinctIps = logs.stream()
                    .map(LoginActivity::getIpAddress)
                    .filter(ip -> ip != null && !ip.isBlank() && !com.securevault.util.IpAddressUtils.isLoopbackIp(ip))
                    .collect(Collectors.toSet());

            if (distinctIps.size() >= 2) {
                if (securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(RULE_MULTI_IP_LOGINS, username, activeStatuses)) {
                    continue;
                }

                LoginActivity latest = logs.get(0);
                SecurityAlert alert = new SecurityAlert();
                alert.setAlertId("ALT-" + (10000 + (int) (Math.random() * 89999)));
                alert.setRuleCode(RULE_MULTI_IP_LOGINS);
                alert.setThreatType("MULTI_IP");
                alert.setAlertTitle("Multiple Login Attempts from Different IP Addresses");
                alert.setDescription(String.format("Multiple authentication attempts observed across %d distinct IP addresses (%s) for %s in a 4-hour window.",
                        distinctIps.size(), String.join(", ", distinctIps), resolveUserFullName(username)));
                alert.setSeverity("HIGH");
                alert.setTargetUser(username);
                alert.setOriginIp(latest.getIpAddress());
                String osName = latest.getOperatingSystem();
                if (osName == null || osName.isBlank() || "Unknown".equalsIgnoreCase(osName)) {
                    if (latest.getUserAgent() != null && !latest.getUserAgent().isBlank()) {
                        osName = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(latest.getUserAgent());
                    } else {
                        osName = "Unknown";
                    }
                }
                String browserName = latest.getBrowser() != null && !latest.getBrowser().isBlank() ? latest.getBrowser() : "Unknown";
                String deviceDisplay = browserName + " / " + osName;
                alert.setDevice(deviceDisplay);
                alert.setDeviceFingerprint(latest.getDeviceFingerprint());
                alert.setLocation(isReliableLocation(latest.getLocation()) ? latest.getLocation() : null);
                alert.setDetectionReason(String.format("Rapid IP diversity: %d separate IP addresses actively routed login requests for this account.", distinctIps.size()));
                alert.setInvestigationStatus("NEW");
                alert.setCreatedAt(latest.getLoginTime() != null ? latest.getLoginTime() : LocalDateTime.now());
                alert.setRiskRate(80);

                List<String> eventIds = logs.stream().limit(5).map(l -> "LOG-" + l.getId()).collect(Collectors.toList());
                alert.setRelatedEventIds(String.join(",", eventIds));

                securityAlertRepository.save(alert);
            }
        }
    }

    /**
     * Rule 5: Unusual concurrent active sessions.
     */
    private void detectUnusualSessionActivity() {
        LocalDateTime now = LocalDateTime.now();
        List<UserSession> activeDbSessions = sessionRepository.findByRevokedAtIsNullAndExpiresAtAfter(now);
        Map<String, List<UserSession>> sessionsByUser = activeDbSessions.stream()
                .filter(s -> s.getUserId() != null)
                .collect(Collectors.groupingBy(UserSession::getUserId));

        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (Map.Entry<String, List<UserSession>> entry : sessionsByUser.entrySet()) {
            String userId = entry.getKey();
            List<UserSession> sessions = entry.getValue();

            if (sessions.size() > 2) { // 3 or more simultaneous active sessions
                User user = userRepository.findById(userId).orElse(null);
                String username = user != null ? user.getUsername() : userId;

                if (securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(RULE_UNUSUAL_SESSION, username, activeStatuses)) {
                    continue;
                }

                SecurityAlert alert = new SecurityAlert();
                alert.setAlertId("ALT-" + (10000 + (int) (Math.random() * 89999)));
                alert.setRuleCode(RULE_UNUSUAL_SESSION);
                alert.setThreatType("UNUSUAL_SESSION");
                alert.setAlertTitle("Unusual Concurrent Session Activity");
                alert.setDescription(String.format("%d concurrent active JWT sessions currently valid for user %s.",
                        sessions.size(), resolveUserFullName(username)));
                alert.setSeverity("MEDIUM");
                alert.setTargetUser(username);
                alert.setOriginIp(user != null ? user.getLastLoginIp() : "127.0.0.1");
                alert.setDevice(user != null ? user.getLastLoginDevice() : "Multiple Devices");
                alert.setLocation(user != null && isReliableLocation(user.getLastLoginLocation()) ? user.getLastLoginLocation() : null);
                alert.setDetectionReason(String.format("Unusual session concurrency: %d active bearer sessions exceed typical single-user profile.", sessions.size()));
                alert.setInvestigationStatus("NEW");
                alert.setCreatedAt(now);
                alert.setRiskRate(70);

                securityAlertRepository.save(alert);
            }
        }
    }

    /**
     * Rule 6: Repeated MFA failures (Architecture ready; dormant until MFA activation).
     */
    private void detectRepeatedMfaFailures() {
        // Dormant rule - evaluates SecurityEvents when MFA is explicitly enabled by the user in the future
        LocalDateTime window = LocalDateTime.now().minusHours(24);
        List<SecurityEvent> mfaFails = securityEventRepository.findByEventTypeInAndEventTimestampAfter(List.of("MFA_FAILURE", "MFA_BLOCKED"), window);
        if (mfaFails.isEmpty()) {
            return;
        }

        Map<String, List<SecurityEvent>> failsByUser = mfaFails.stream()
                .filter(ev -> ev.getUserId() != null)
                .collect(Collectors.groupingBy(SecurityEvent::getUserId));

        List<String> activeStatuses = List.of("NEW", "OPEN", "INVESTIGATING");

        for (Map.Entry<String, List<SecurityEvent>> entry : failsByUser.entrySet()) {
            String userId = entry.getKey();
            List<SecurityEvent> fails = entry.getValue();
            if (fails.size() >= 3) {
                User user = userRepository.findById(userId).orElse(null);
                String username = user != null ? user.getUsername() : userId;

                if (securityAlertRepository.existsByRuleCodeAndTargetUserAndInvestigationStatusIn(RULE_MFA_FAILURE, username, activeStatuses)) {
                    continue;
                }

                SecurityEvent latest = fails.get(0);
                SecurityAlert alert = new SecurityAlert();
                alert.setAlertId("ALT-" + (10000 + (int) (Math.random() * 89999)));
                alert.setRuleCode(RULE_MFA_FAILURE);
                alert.setThreatType("MFA_FAILURE");
                alert.setAlertTitle("Repeated MFA Verification Failures");
                alert.setDescription(String.format("%d repeated second-factor MFA authentication challenges failed for %s.",
                        fails.size(), resolveUserFullName(username)));
                alert.setSeverity("HIGH");
                alert.setTargetUser(username);
                alert.setOriginIp(latest.getSourceIp());
                alert.setDevice(latest.getDeviceIdentifier());
                alert.setDetectionReason(String.format("Repeated MFA challenge rejections (%d times) inside 24-hour observation window.", fails.size()));
                alert.setInvestigationStatus("NEW");
                alert.setCreatedAt(latest.getEventTimestamp());
                alert.setRiskRate(85);

                securityAlertRepository.save(alert);
            }
        }
    }

    /**
     * Retrieves paginated suspicious activity alerts with operational filtering.
     */
    @Transactional
    public Map<String, Object> getSuspiciousActivityPage(
            String search,
            String statusFilter,
            String severityFilter,
            String sortOrder,
            int page,
            int size) {

        // Trigger detection cycle to capture any recent events
        runOperationalDetection();

        List<SecurityAlert> allAlerts = securityAlertRepository.findAllByOrderByCreatedAtDesc();

        // Filter and map to DTOs (Exclude false-positive unfamiliar device alerts for normal successful logins)
        List<SuspiciousActivityDto> dtos = new ArrayList<>();
        int totalNew = 0;
        int totalInvestigating = 0;
        int totalResolved = 0;
        int totalDismissed = 0;

        for (SecurityAlert alert : allAlerts) {
            String rc = alert.getRuleCode() != null ? alert.getRuleCode().toUpperCase(Locale.ROOT) : "";
            String tt = alert.getThreatType() != null ? alert.getThreatType().toUpperCase(Locale.ROOT) : "";
            if ("INFO-NEW-DEVICE".equals(rc) || "RULE-NEW-DEVICE".equals(rc) || "RULE_UNFAMILIAR_DEVICE".equals(rc)
                    || "NEW_DEVICE_INFO".equals(tt) || "NEW_DEVICE".equals(tt)) {
                continue;
            }

            SuspiciousActivityDto dto = toDto(alert);

            // Count summary by normalized status
            switch (dto.getStatus().toUpperCase(Locale.ROOT)) {
                case "NEW":
                    totalNew++;
                    break;
                case "INVESTIGATING":
                    totalInvestigating++;
                    break;
                case "RESOLVED":
                    totalResolved++;
                    break;
                case "DISMISSED":
                    totalDismissed++;
                    break;
            }

            // Apply search filter
            if (search != null && !search.isBlank()) {
                String q = search.trim().toLowerCase(Locale.ROOT);
                boolean matches = (dto.getUser() != null && dto.getUser().toLowerCase(Locale.ROOT).contains(q))
                        || (dto.getUsername() != null && dto.getUsername().toLowerCase(Locale.ROOT).contains(q))
                        || (dto.getIpAddress() != null && dto.getIpAddress().toLowerCase(Locale.ROOT).contains(q))
                        || (dto.getDevice() != null && dto.getDevice().toLowerCase(Locale.ROOT).contains(q))
                        || (dto.getActivityType() != null && dto.getActivityType().toLowerCase(Locale.ROOT).contains(q))
                        || (dto.getLocation() != null && dto.getLocation().toLowerCase(Locale.ROOT).contains(q));
                if (!matches) continue;
            }

            // Apply status filter
            if (statusFilter != null && !statusFilter.equalsIgnoreCase("ALL")) {
                if (!dto.getStatus().equalsIgnoreCase(statusFilter) && !dto.getRawStatus().equalsIgnoreCase(statusFilter)) {
                    continue;
                }
            }

            // Apply severity filter
            if (severityFilter != null && !severityFilter.equalsIgnoreCase("ALL")) {
                if (!dto.getSeverity().equalsIgnoreCase(severityFilter)) {
                    continue;
                }
            }

            dtos.add(dto);
        }

        // Apply sorting
        if ("oldest".equalsIgnoreCase(sortOrder)) {
            dtos.sort(Comparator.comparing(SuspiciousActivityDto::getDetectedAt));
        } else {
            dtos.sort(Comparator.comparing(SuspiciousActivityDto::getDetectedAt).reversed());
        }

        int totalElements = dtos.size();
        int safePage = Math.max(0, page);
        int safeSize = size > 0 ? size : 10;
        int totalPages = (int) Math.ceil((double) totalElements / safeSize);
        int fromIndex = Math.min(safePage * safeSize, totalElements);
        int toIndex = Math.min(fromIndex + safeSize, totalElements);

        List<SuspiciousActivityDto> pageContent = dtos.subList(fromIndex, toIndex);

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalAlerts", allAlerts.size());
        summary.put("newAlerts", totalNew);
        summary.put("investigatingAlerts", totalInvestigating);
        summary.put("resolvedAlerts", totalResolved);
        summary.put("dismissedAlerts", totalDismissed);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("content", pageContent);
        response.put("page", safePage);
        response.put("size", safeSize);
        response.put("totalElements", totalElements);
        response.put("totalPages", totalPages);
        response.put("summary", summary);

        return response;
    }

    /**
     * Retrieves detailed alert info including related security events timeline.
     */
    @Transactional(readOnly = true)
    public Optional<SuspiciousActivityDto> getAlertDetails(String alertIdentifier) {
        if (alertIdentifier == null || alertIdentifier.isBlank()) return Optional.empty();

        SecurityAlert alert = securityAlertRepository.findByAlertId(alertIdentifier)
                .or(() -> securityAlertRepository.findById(alertIdentifier))
                .orElse(null);

        if (alert == null) return Optional.empty();

        SuspiciousActivityDto dto = toDto(alert);

        // Fetch related security events and login activities
        List<Map<String, Object>> relatedEvents = new ArrayList<>();
        String targetUser = alert.getTargetUser();
        String originIp = alert.getOriginIp();

        if (targetUser != null && !targetUser.isBlank()) {
            List<LoginActivity> userLogs = loginActivityRepository.findTop10ByUsernameOrderByLoginTimeDesc(targetUser);
            for (LoginActivity la : userLogs) {
                Map<String, Object> ev = new LinkedHashMap<>();
                ev.put("id", "LOG-" + la.getId());
                ev.put("timestamp", la.getLoginTime() != null ? la.getLoginTime().format(DTF) : "—");
                ev.put("eventType", "LOGIN_" + (la.getStatus() != null ? la.getStatus().toUpperCase(Locale.ROOT) : "ATTEMPT"));
                ev.put("ipAddress", la.getIpAddress() != null ? la.getIpAddress() : "—");
                String b = la.getBrowser() != null && !la.getBrowser().isBlank() ? la.getBrowser() : "Unknown";
                String os = la.getOperatingSystem() != null && !la.getOperatingSystem().isBlank() ? la.getOperatingSystem() : "Unknown";
                ev.put("browser", b);
                ev.put("operatingSystem", os);
                ev.put("device", b + " on " + os);
                ev.put("status", la.getStatus() != null ? la.getStatus() : "UNKNOWN");
                ev.put("details", "SUCCESS".equalsIgnoreCase(la.getStatus())
                        ? "Successful login authentication"
                        : (la.getFailureReason() != null ? la.getFailureReason() : "Failed login authentication"));
                relatedEvents.add(ev);
            }
        }

        if (originIp != null && !originIp.isBlank() && relatedEvents.size() < 5) {
            List<SecurityEvent> ipEvents = securityEventRepository.findTop10BySourceIpOrderByEventTimestampDesc(originIp);
            for (SecurityEvent se : ipEvents) {
                Map<String, Object> ev = new LinkedHashMap<>();
                ev.put("id", se.getEventId() != null ? se.getEventId() : "EVT-" + se.getId());
                ev.put("timestamp", se.getEventTimestamp() != null ? se.getEventTimestamp().format(DTF) : "—");
                ev.put("eventType", se.getEventType() != null ? se.getEventType() : "SECURITY_EVENT");
                ev.put("ipAddress", se.getSourceIp() != null ? se.getSourceIp() : "—");
                String b = com.securevault.util.BrowserDetector.detectBrowser(se.getDeviceIdentifier());
                String os = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(se.getDeviceIdentifier());
                if (b == null || b.isBlank()) b = "Unknown";
                if (os == null || os.isBlank()) os = "Unknown";
                ev.put("browser", b);
                ev.put("operatingSystem", os);
                ev.put("device", b + " on " + os);
                ev.put("status", se.getResult() != null ? se.getResult() : "INFO");
                ev.put("details", se.getDetails() != null ? se.getDetails() : "Security event captured");
                relatedEvents.add(ev);
            }
        }

        relatedEvents.sort((a, b) -> String.valueOf(b.get("timestamp")).compareTo(String.valueOf(a.get("timestamp"))));
        dto.setRelatedEvents(relatedEvents.stream().limit(8).collect(Collectors.toList()));

        return Optional.of(dto);
    }

    /**
     * Updates an alert status to INVESTIGATING, RESOLVED, or DISMISSED with audit tracking.
     */
    @Transactional
    public Optional<SuspiciousActivityDto> updateAlertStatus(
            String alertIdentifier,
            String newStatusRaw,
            String notes,
            String adminUsername) {

        if (alertIdentifier == null || alertIdentifier.isBlank() || newStatusRaw == null) {
            return Optional.empty();
        }

        SecurityAlert alert = securityAlertRepository.findByAlertId(alertIdentifier)
                .or(() -> securityAlertRepository.findById(alertIdentifier))
                .orElse(null);

        if (alert == null) return Optional.empty();

        String standardizedStatus = standardizeStatus(newStatusRaw);
        String previousStatus = alert.getInvestigationStatus();

        alert.setInvestigationStatus(standardizedStatus);
        if (notes != null && !notes.isBlank()) {
            alert.setReviewerNotes(notes.trim());
        }
        if (adminUsername != null && !adminUsername.isBlank()) {
            alert.setAssignedReviewer(adminUsername);
        }
        alert.setActionTaken(String.format("Status transitioned from %s to %s by %s.",
                previousStatus != null ? previousStatus : "NEW", standardizedStatus, adminUsername != null ? adminUsername : "Admin"));

        SecurityAlert saved = securityAlertRepository.save(alert);

        // Record persistent audit log entry
        try {
            User adminUser = adminUsername != null ? userRepository.findByUsername(adminUsername).or(() -> userRepository.findByEmail(adminUsername)).orElse(null) : null;
            AuditLog audit = new AuditLog();
            audit.setUserId(adminUser != null ? adminUser.getId() : null);
            audit.setUsername(adminUser != null ? adminUser.getUsername() : adminUsername);
            audit.setAction("SUSPICIOUS_ALERT_" + standardizedStatus);
            audit.setResourceType("SECURITY_ALERT");
            audit.setResourceId(saved.getAlertId());
            audit.setDetails(String.format("Admin %s updated alert %s (%s) status to %s.%s",
                    adminUsername != null ? adminUsername : "SYSTEM",
                    saved.getAlertId(),
                    saved.getAlertTitle(),
                    standardizedStatus,
                    notes != null && !notes.isBlank() ? " Notes: " + notes.trim() : ""));
            audit.setStatus("SUCCESS");
            audit.setIpAddress("System");
            auditLogRepository.save(audit);

            // Log into security monitoring telemetry
            securityMonitoringService.logAdminAction(
                    adminUsername != null ? adminUsername : "SYSTEM",
                    "ALERT_STATUS_" + standardizedStatus,
                    "ALERT: " + saved.getAlertId() + " (" + saved.getTargetUser() + ")",
                    "SUCCESS"
            );
        } catch (Exception ignored) {
        }

        return Optional.of(toDto(saved));
    }

    /**
     * Converts SecurityAlert entity to SuspiciousActivityDto with normalized labels.
     */
    private SuspiciousActivityDto toDto(SecurityAlert alert) {
        SuspiciousActivityDto dto = new SuspiciousActivityDto();
        dto.setId(alert.getId());
        dto.setAlertId(alert.getAlertId());

        String targetUser = alert.getTargetUser();
        String userFullName = resolveUserFullName(targetUser);
        dto.setUser(userFullName);
        dto.setUsername(targetUser != null ? targetUser : "—");

        if (targetUser != null) {
            userRepository.findByUsername(targetUser).ifPresent(u -> dto.setUserEmail(u.getEmail()));
        }

        dto.setRuleCode(alert.getRuleCode());
        dto.setActivityType(normalizeActivityType(alert.getRuleCode(), alert.getThreatType(), alert.getAlertTitle()));

        // Display IP Address separately
        String originIp = alert.getOriginIp() != null && !alert.getOriginIp().isBlank() ? alert.getOriginIp().trim() : "—";
        dto.setIpAddress(originIp);

        // Extract Browser Name and Operating System from device/user-agent without exposing raw user-agent
        String rawDeviceStr = alert.getDevice();
        String detectedBrowser = com.securevault.util.BrowserDetector.detectBrowser(rawDeviceStr);
        String detectedOs = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(rawDeviceStr);

        if (detectedBrowser == null || detectedBrowser.isBlank()) {
            detectedBrowser = "Unknown";
        }
        if (detectedOs == null || detectedOs.isBlank()) {
            detectedOs = "Unknown";
        }
        dto.setBrowser(detectedBrowser);
        dto.setOperatingSystem(detectedOs);
        dto.setDevice(detectedBrowser + " on " + detectedOs);

        // Requirement 1: Remove Device ID and Device Fingerprint completely
        dto.setDeviceFingerprint(null);

        // Location Requirements:
        // - Resolve public IP addresses to approximate city, region, country
        // - For localhost/private IP addresses, display "Localhost"
        // - If lookup fails or location unavailable, display "Location Unavailable"
        // - Never invent or guess false locations
        if (com.securevault.util.IpAddressUtils.isLocalOrPrivateIp(originIp)) {
            dto.setLocation("Localhost");
        } else if (isReliableLocation(alert.getLocation())) {
            dto.setLocation(alert.getLocation().trim());
        } else if (!"—".equals(originIp) && geoLocationService != null) {
            String resolved = geoLocationService.resolveLocation(originIp);
            if (isReliableLocation(resolved)) {
                dto.setLocation(resolved.trim());
            } else {
                dto.setLocation("Location Unavailable");
            }
        } else {
            dto.setLocation("Location Unavailable");
        }

        dto.setDetectedAt(alert.getCreatedAt() != null ? alert.getCreatedAt().format(DTF) : LocalDateTime.now().format(DTF));
        dto.setSeverity(normalizeSeverity(alert.getSeverity()));

        String rawSt = alert.getInvestigationStatus() != null ? alert.getInvestigationStatus().toUpperCase(Locale.ROOT) : "NEW";
        dto.setRawStatus(rawSt);
        dto.setStatus(mapStatusLabel(rawSt));

        dto.setDescription(alert.getDescription());
        String rawReason = alert.getDetectionReason() != null ? alert.getDetectionReason() : alert.getDescription();
        if (rawReason != null) {
            // Remove device IDs, fingerprints, and hardware references from detection reason
            rawReason = rawReason.replaceAll("(?i)Device identifier\\s+[a-zA-Z0-9_#-]+\\s*", "");
            rawReason = rawReason.replaceAll("(?i)(FP|DEV|DID)-[a-zA-Z0-9_-]+", "");
            rawReason = rawReason.replaceAll("(?i)\\b(device fingerprint|device id):?\\s*[a-zA-Z0-9_-]+", "");
            rawReason = rawReason.replaceAll("\\s{2,}", " ").trim();
        }
        dto.setDetectionReason(rawReason);
        dto.setReviewerNotes(alert.getReviewerNotes());
        dto.setAssignedReviewer(alert.getAssignedReviewer());
        dto.setActionTaken(alert.getActionTaken());

        return dto;
    }

    private String resolveUserFullName(String usernameOrEmail) {
        if (usernameOrEmail == null || usernameOrEmail.isBlank()) return "Unknown User";
        return userRepository.findByUsername(usernameOrEmail)
                .or(() -> userRepository.findByEmail(usernameOrEmail))
                .map(User::getFullName)
                .filter(fn -> !fn.isBlank())
                .orElse(usernameOrEmail);
    }

    private boolean isReliableLocation(String loc) {
        return com.securevault.util.DeviceAndLocationDetector.isReliableLocation(loc);
    }

    private String normalizeActivityType(String ruleCode, String threatType, String alertTitle) {
        if (ruleCode != null) {
            String rc = ruleCode.toUpperCase(Locale.ROOT);
            if (rc.contains("FAILED") || rc.contains("LOCKOUT")) return "Multiple Failed Logins";
            if (rc.contains("DEVICE")) return "Unfamiliar Device";
            if (rc.contains("LOCATION")) return "Unusual Location";
            if (rc.contains("MULTI_IP") || rc.contains("IP")) return "Multi-IP Login Attempts";
            if (rc.contains("SESSION")) return "Unusual Session Activity";
            if (rc.contains("MFA")) return "Repeated MFA Failures";
        }
        if (threatType != null) {
            String tt = threatType.toUpperCase(Locale.ROOT);
            if (tt.contains("ATTEMPTS") || tt.contains("FAILED")) return "Multiple Failed Logins";
            if (tt.contains("DEVICE")) return "Unfamiliar Device";
            if (tt.contains("LOCATION")) return "Unusual Location";
            if (tt.contains("MULTI_IP")) return "Multi-IP Login Attempts";
            if (tt.contains("SESSION")) return "Unusual Session Activity";
            if (tt.contains("MFA")) return "Repeated MFA Failures";
        }
        return alertTitle != null ? alertTitle : "Suspicious Activity";
    }

    private String normalizeSeverity(String raw) {
        if (raw == null) return "Medium";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (s.equals("CRITICAL") || s.equals("HIGH")) return "High";
        if (s.equals("MEDIUM")) return "Medium";
        return "Low";
    }

    private String mapStatusLabel(String raw) {
        if (raw == null) return "New";
        switch (raw) {
            case "INVESTIGATING":
                return "Investigating";
            case "RESOLVED":
                return "Resolved";
            case "DISMISSED":
            case "FALSE_POSITIVE":
                return "Dismissed";
            case "NEW":
            case "OPEN":
            default:
                return "New";
        }
    }

    private String standardizeStatus(String input) {
        if (input == null) return "NEW";
        String s = input.trim().toUpperCase(Locale.ROOT);
        switch (s) {
            case "INVESTIGATING":
                return "INVESTIGATING";
            case "RESOLVED":
                return "RESOLVED";
            case "DISMISSED":
            case "FALSE_POSITIVE":
                return "DISMISSED";
            case "NEW":
            case "OPEN":
            default:
                return "NEW";
        }
    }
}
