package com.securevault.service.breach;

import com.securevault.config.HibpProperties;
import com.securevault.dto.breach.*;
import com.securevault.exception.RateLimitExceededException;
import com.securevault.model.*;
import com.securevault.repository.*;
import com.securevault.security.AesGcmEncryptionService;
import com.securevault.security.SecurityUtils;
import com.securevault.service.EmailService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

/**
 * Core Breach Monitoring orchestration service:
 * - Password check via HIBP k-anonymity (/range/{prefix}), prefix-grouped, padding ignored.
 * - Website domain check against daily cached known_breaches table.
 * - Optional login email check when hibp.api-key is configured.
 * - Admin-only notification flow: new detections alert ADMINS only and NEVER auto-notify users.
 * - Users receive breach notices only when an administrator explicitly notifies them.
 * - Writes BREACH_SCAN_STARTED, BREACH_DETECTED, BREACH_USER_NOTIFIED, BREACH_REPORT_EXPORTED audit logs.
 */
@Service
public class BreachMonitoringService {

    private static final Logger log = LoggerFactory.getLogger(BreachMonitoringService.class);

    public static final String EVENT_TYPE_BREACH_DETECTED = "BREACH_DETECTED";
    public static final String EVENT_TYPE_ADMIN_ALERT = "BREACH_ADMIN_ALERT";
    public static final String EVENT_TYPE_USER_NOTICE = "BREACH_USER_NOTICE";

    public static final String AUDIT_ACTION_SCAN_STARTED = "BREACH_SCAN_STARTED";
    public static final String AUDIT_ACTION_SCAN_COMPLETED = "BREACH_SCAN_COMPLETED";
    public static final String AUDIT_ACTION_BREACH_DETECTED = "BREACH_DETECTED";
    public static final String AUDIT_ACTION_USER_NOTIFIED = "BREACH_USER_NOTIFIED";
    public static final String AUDIT_ACTION_REPORT_EXPORTED = "BREACH_REPORT_EXPORTED";

    public static final String USER_NOTIFICATION_TEMPLATE =
            "A password stored in your vault was found in a known data breach. " +
            "Open your vault, look for the warning icon and change that password.";

    private final CredentialRepository credentialRepository;
    private final CredentialBreachStatusRepository breachStatusRepository;
    private final EmailBreachStatusRepository emailBreachStatusRepository;
    private final KnownBreachRepository knownBreachRepository;
    private final BreachScanRunRepository scanRunRepository;
    private final SecurityEventRepository securityEventRepository;
    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;
    private final AesGcmEncryptionService encryptionService;
    private final HibpClient hibpClient;
    private final HibpProperties hibpProperties;

    @Autowired(required = false)
    private EmailService emailService;

    private static final DateTimeFormatter ADMIN_ALERT_DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final ConcurrentHashMap<String, Instant> userLastScanAt = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ReentrantLock> userScanLocks = new ConcurrentHashMap<>();
    private final ReentrantLock fullScanLock = new ReentrantLock();
    private final Object knownBreachSyncLock = new Object();

    private volatile boolean fullScanRunning = false;
    private final AtomicInteger fullScanProcessed = new AtomicInteger(0);
    private final AtomicInteger fullScanTotal = new AtomicInteger(0);

    public BreachMonitoringService(CredentialRepository credentialRepository,
                                   CredentialBreachStatusRepository breachStatusRepository,
                                   EmailBreachStatusRepository emailBreachStatusRepository,
                                   KnownBreachRepository knownBreachRepository,
                                   BreachScanRunRepository scanRunRepository,
                                   SecurityEventRepository securityEventRepository,
                                   AuditLogRepository auditLogRepository,
                                   UserRepository userRepository,
                                   AesGcmEncryptionService encryptionService,
                                   HibpClient hibpClient,
                                   HibpProperties hibpProperties) {
        this.credentialRepository = credentialRepository;
        this.breachStatusRepository = breachStatusRepository;
        this.emailBreachStatusRepository = emailBreachStatusRepository;
        this.knownBreachRepository = knownBreachRepository;
        this.scanRunRepository = scanRunRepository;
        this.securityEventRepository = securityEventRepository;
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
        this.encryptionService = encryptionService;
        this.hibpClient = hibpClient;
        this.hibpProperties = hibpProperties;
    }

    /**
     * Checks a single credential (called asynchronously after save/update commit).
     * Never throws back to callers on HIBP failure.
     */
    public void checkSingleCredentialSafe(String credentialId, String triggeredBy, String triggerUserId) {
        if (credentialId == null || credentialId.isBlank()) {
            return;
        }
        try {
            Optional<Credential> opt = credentialRepository.findById(credentialId);
            if (opt.isEmpty()) {
                return;
            }
            scanCredentials(List.of(opt.get()), triggeredBy, triggerUserId, false, false);
        } catch (Exception ex) {
            log.warn("Async breach check failed safely for credential {}: {}", credentialId, ex.getMessage());
        }
    }

    /**
     * Triggered by an authenticated user via POST /api/breach/scan.
     * Scans only that user's vault passively; never sends automatic user notifications.
     */
    public UserBreachScanResponseDto scanForUser(String userId, String clientIp) {
        long cooldownSeconds = Math.max(0L, hibpProperties.getUserScanCooldownSeconds());
        if (cooldownSeconds > 0) {
            Instant lastScan = userLastScanAt.get(userId);
            if (lastScan != null) {
                long elapsed = Duration.between(lastScan, Instant.now()).getSeconds();
                if (elapsed < cooldownSeconds) {
                    long remaining = cooldownSeconds - elapsed;
                    throw new RateLimitExceededException(
                            "Scan rate limit exceeded. Please wait " + remaining + " seconds before scanning again.",
                            remaining
                    );
                }
            }
        }

        ReentrantLock lock = userScanLocks.computeIfAbsent(userId, k -> new ReentrantLock());
        if (!lock.tryLock()) {
            throw new RateLimitExceededException("A breach scan is already running for your vault.", 5);
        }

        try {
            if (cooldownSeconds > 0) {
                userLastScanAt.put(userId, Instant.now());
            }
            List<Credential> credentials = credentialRepository.findByUserIdOrderByCreatedAtDesc(userId);
            BreachScanRun run = scanCredentials(credentials, "MANUAL_USER", userId, true, false);

            UserBreachScanResponseDto resp = new UserBreachScanResponseDto();
            resp.setScanId(run.getScanId());
            resp.setStatus(run.getStatus());
            resp.setScannedCount(run.getScannedCount());
            resp.setCompromisedCount(run.getCompromisedCount());
            resp.setStartedAt(run.getStartedAt());
            resp.setFinishedAt(run.getFinishedAt());
            resp.setSummary(getUserSummary(userId));
            return resp;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Runs a full scan across all stored credentials (used by Admin manual scan & Nightly scheduler).
     */
    public BreachScanRun runFullScan(String triggeredBy, String actorUserId) {
        if (!fullScanLock.tryLock()) {
            throw new RateLimitExceededException("A full breach scan is already in progress.", 10);
        }
        fullScanRunning = true;
        try {
            List<Credential> allCredentials = credentialRepository.findAll();
            fullScanTotal.set(allCredentials.size());
            fullScanProcessed.set(0);
            return scanCredentials(allCredentials, triggeredBy, actorUserId, true, true);
        } finally {
            fullScanRunning = false;
            fullScanLock.unlock();
        }
    }

    public AdminScanProgressDto getScanProgress() {
        return new AdminScanProgressDto(fullScanRunning, fullScanProcessed.get(), fullScanTotal.get());
    }

    public BreachScanRun scanCredentials(List<Credential> credentials,
                                         String triggeredBy,
                                         String triggerUserId,
                                         boolean checkEmails) {
        return scanCredentials(credentials, triggeredBy, triggerUserId, checkEmails, false);
    }

    private BreachScanRun scanCredentials(List<Credential> credentials,
                                          String triggeredBy,
                                          String triggerUserId,
                                          boolean checkEmails,
                                          boolean trackFullProgress) {
        String effectiveTrigger = triggeredBy != null ? triggeredBy : "MANUAL_ADMIN";
        String auditActor = (triggerUserId != null && !triggerUserId.isBlank()) ? triggerUserId : "SYSTEM";

        BreachScanRun scanRun = new BreachScanRun();
        scanRun.setScanId(UUID.randomUUID().toString());
        scanRun.setStartedAt(LocalDateTime.now());
        scanRun.setStatus("RUNNING");
        scanRun.setTriggeredBy(effectiveTrigger);
        scanRun.setScannedCount(0);
        scanRun.setCompromisedCount(0);
        scanRun.setFailedChecksCount(0);
        scanRun.setDurationMs(0L);
        scanRun = scanRunRepository.save(scanRun);

        saveAuditLog(auditActor, AUDIT_ACTION_SCAN_STARTED, scanRun.getScanId(),
                "Breach scan started (" + effectiveTrigger + ") for " + credentials.size() + " credential(s).", "SUCCESS");

        boolean anyErrors = false;
        int compromisedInRun = 0;
        int failedChecksInRun = 0;

        try {
            syncKnownBreachesIfStale(false);
            Map<String, KnownBreach> domainMap = buildDomainLookupMap(knownBreachRepository.findAll());

            List<String> credIds = credentials.stream().map(Credential::getId).collect(Collectors.toList());
            Map<String, CredentialBreachStatus> existingMap = new HashMap<>();
            if (!credIds.isEmpty()) {
                for (CredentialBreachStatus s : breachStatusRepository.findByCredentialIdIn(credIds)) {
                    existingMap.put(s.getCredentialId(), s);
                }
            }

            Map<String, List<HibpCryptoUtils.PrefixTarget>> prefixGroups = new LinkedHashMap<>();
            Map<String, String> decryptErrors = new HashMap<>();

            for (Credential cred : credentials) {
                if (cred.getPasswordCiphertext() == null || cred.getPasswordNonce() == null) {
                    continue;
                }
                String plaintext = null;
                try {
                    plaintext = encryptionService.decrypt(
                            cred.getId(), "password", cred.getPasswordCiphertext(), cred.getPasswordNonce());
                    if (plaintext != null && !plaintext.isEmpty()) {
                        HibpCryptoUtils.SplitHash split = HibpCryptoUtils.hashAndSplit(plaintext);
                        prefixGroups.computeIfAbsent(split.getPrefix(), k -> new ArrayList<>())
                                .add(new HibpCryptoUtils.PrefixTarget(cred.getId(), split.getSuffix()));
                    }
                } catch (Exception e) {
                    anyErrors = true;
                    decryptErrors.put(cred.getId(), "Credential decryption error during breach scan");
                    log.warn("Could not decrypt credential {} for breach scan", cred.getId());
                } finally {
                    plaintext = null;
                }
            }

            Map<String, Map<String, Long>> prefixRanges = new HashMap<>();
            Map<String, String> prefixErrors = new HashMap<>();

            int callIdx = 0;
            for (String prefix : prefixGroups.keySet()) {
                if (callIdx > 0) {
                    hibpClient.paceDelay();
                }
                callIdx++;
                try {
                    Map<String, Long> range = hibpClient.fetchPwnedPasswordRange(prefix);
                    prefixRanges.put(prefix, range);
                } catch (Exception e) {
                    anyErrors = true;
                    String msg = sanitizeErrorMessage("HIBP password range lookup failed: " + e.getMessage());
                    prefixErrors.put(prefix, msg);
                    log.warn("HIBP range check failed for a prefix batch: {}", msg);
                }
            }

            Map<String, Long> credentialPasswordCounts = new HashMap<>();
            Map<String, String> credentialPasswordErrors = new HashMap<>(decryptErrors);

            for (Map.Entry<String, List<HibpCryptoUtils.PrefixTarget>> entry : prefixGroups.entrySet()) {
                String prefix = entry.getKey();
                String err = prefixErrors.get(prefix);
                Map<String, Long> range = prefixRanges.getOrDefault(prefix, Collections.emptyMap());

                for (HibpCryptoUtils.PrefixTarget target : entry.getValue()) {
                    if (err != null) {
                        credentialPasswordErrors.put(target.getCredentialId(), err);
                    } else {
                        long seen = range.getOrDefault(target.getSuffix(), 0L);
                        credentialPasswordCounts.put(target.getCredentialId(), seen);
                    }
                }
            }

            prefixGroups.clear();
            prefixRanges.clear();

            LocalDateTime checkTime = LocalDateTime.now();
            List<CredentialBreachStatus> statusesToSave = new ArrayList<>();
            List<CredentialBreachStatus> newlyDetectedStatuses = new ArrayList<>();
            Map<String, Credential> credById = new HashMap<>();

            for (Credential cred : credentials) {
                credById.put(cred.getId(), cred);
                CredentialBreachStatus existing = existingMap.get(cred.getId());
                boolean wasCompromised = existing != null && existing.isCompromised();
                String prevCaseStatus = existing != null ? existing.getCaseStatus() : "SAFE";

                CredentialBreachStatus status = existing != null ? existing : new CredentialBreachStatus(cred.getId());
                status.setCheckedAt(checkTime);

                KnownBreach matchedSite = matchWebsiteDomain(cred.getWebsiteUrl(), domainMap);
                String siteBreachName = matchedSite != null ? matchedSite.getBreachName() : null;
                status.setSiteBreachName(siteBreachName);

                String pwdErr = credentialPasswordErrors.get(cred.getId());
                if (pwdErr != null) {
                    failedChecksInRun++;
                    anyErrors = true;
                    status.setLastError(pwdErr);
                    if (siteBreachName != null) {
                        status.setCompromised(true);
                        if (!wasCompromised) {
                            status.setCaseStatus("NEW");
                            status.setDetectedAt(checkTime);
                            status.setNotifiedAt(null);
                            status.setNotifiedBy(null);
                            status.setResolvedAt(null);
                        } else if (!"NOTIFIED".equalsIgnoreCase(prevCaseStatus)) {
                            status.setCaseStatus("NEW");
                        }
                    } else if (existing == null) {
                        status.setCompromised(false);
                        status.setTimesSeen(0L);
                        status.setCaseStatus("SAFE");
                    } else {
                        status.setCaseStatus(prevCaseStatus);
                    }
                } else {
                    long timesSeen = credentialPasswordCounts.getOrDefault(cred.getId(), 0L);
                    status.setTimesSeen(timesSeen);
                    status.setLastError(null);
                    boolean isCompromisedNow = timesSeen > 0 || siteBreachName != null;
                    status.setCompromised(isCompromisedNow);

                    if (!wasCompromised && isCompromisedNow) {
                        status.setCaseStatus("NEW");
                        status.setDetectedAt(checkTime);
                        status.setNotifiedAt(null);
                        status.setNotifiedBy(null);
                        status.setResolvedAt(null);
                    } else if (wasCompromised && isCompromisedNow) {
                        if ("NOTIFIED".equalsIgnoreCase(prevCaseStatus) || status.getNotifiedAt() != null) {
                            status.setCaseStatus("NOTIFIED");
                        } else {
                            status.setCaseStatus("NEW");
                        }
                        if (status.getDetectedAt() == null) {
                            status.setDetectedAt(checkTime);
                        }
                    } else if (wasCompromised) {
                        status.setCaseStatus("FIXED");
                        status.setResolvedAt(checkTime);
                    } else if ("FIXED".equalsIgnoreCase(prevCaseStatus)) {
                        status.setCaseStatus("FIXED");
                    } else {
                        status.setCaseStatus("SAFE");
                    }
                }

                if (status.isCompromised()) {
                    compromisedInRun++;
                }

                statusesToSave.add(status);

                if (!wasCompromised && status.isCompromised()) {
                    newlyDetectedStatuses.add(status);
                }

                if (trackFullProgress) {
                    fullScanProcessed.incrementAndGet();
                }
            }

            credentialPasswordCounts.clear();
            if (!statusesToSave.isEmpty()) {
                breachStatusRepository.saveAll(statusesToSave);
            }

            for (CredentialBreachStatus newlyDetected : newlyDetectedStatuses) {
                Credential c = credById.get(newlyDetected.getCredentialId());
                if (c != null) {
                    boolean isPwdBreach = newlyDetected.getTimesSeen() > 0
                            || newlyDetected.getSiteBreachName() == null
                            || newlyDetected.getSiteBreachName().isBlank();
                    emitAdminBreachAlertsOnly(
                            c.getUserId(),
                            c.getId(),
                            resolveServiceName(c),
                            c.getCategoryName(),
                            c.getWebsiteUrl(),
                            newlyDetected.getTimesSeen() > 0 ? "HIGH" : "MEDIUM",
                            isPwdBreach ? "Leaked password" : "Breached website",
                            newlyDetected.getDetectedAt() != null ? newlyDetected.getDetectedAt() : checkTime
                    );
                }
            }

            if (checkEmails && hibpProperties.hasApiKey()) {
                Set<String> userIds = credentials.stream()
                        .map(Credential::getUserId)
                        .filter(Objects::nonNull)
                        .collect(Collectors.toCollection(LinkedHashSet::new));
                if ("SCHEDULED_NIGHTLY".equals(effectiveTrigger) || "MANUAL_ADMIN".equals(effectiveTrigger)) {
                    userRepository.findAll().forEach(u -> userIds.add(u.getId()));
                }
                checkUserEmailsWithHibp(userIds);
            }

            LocalDateTime finishedAt = LocalDateTime.now();
            scanRun.setFinishedAt(finishedAt);
            scanRun.setDurationMs(Math.max(0L, Duration.between(scanRun.getStartedAt(), finishedAt).toMillis()));
            scanRun.setScannedCount(credentials.size());
            scanRun.setCompromisedCount(compromisedInRun);
            scanRun.setFailedChecksCount(failedChecksInRun);
            scanRun.setStatus(anyErrors ? "COMPLETED_WITH_ERRORS" : "COMPLETED");
            scanRun = scanRunRepository.save(scanRun);

            saveAuditLog(auditActor, AUDIT_ACTION_SCAN_COMPLETED, scanRun.getScanId(),
                    "Breach scan completed (" + scanRun.getStatus() + "): checked=" + credentials.size()
                            + ", compromised=" + compromisedInRun + ", errors=" + failedChecksInRun + ".",
                    anyErrors ? "WARNING" : "SUCCESS");

            return scanRun;
        } catch (Exception ex) {
            LocalDateTime finishedAt = LocalDateTime.now();
            scanRun.setFinishedAt(finishedAt);
            scanRun.setDurationMs(Math.max(0L, Duration.between(scanRun.getStartedAt(), finishedAt).toMillis()));
            scanRun.setFailedChecksCount(failedChecksInRun);
            scanRun.setStatus("FAILED");
            scanRun = scanRunRepository.save(scanRun);
            saveAuditLog(auditActor, AUDIT_ACTION_SCAN_COMPLETED, scanRun.getScanId(),
                    "Breach scan failed: " + sanitizeErrorMessage(ex.getMessage()), "FAILURE");
            return scanRun;
        }
    }

    /**
     * Daily-cached fetch of HIBP /api/v3/breaches. Non-fatal on outage: retains existing cached table rows.
     */
    public void syncKnownBreachesIfStale(boolean force) {
        synchronized (knownBreachSyncLock) {
            if (!force) {
                Optional<LocalDateTime> latestSync = knownBreachRepository.findLatestSyncedAt();
                if (latestSync.isPresent() && latestSync.get().isAfter(LocalDateTime.now().minusHours(24))) {
                    return;
                }
            }
            try {
                List<HibpClient.HibpBreachRecord> records = hibpClient.fetchAllBreaches();
                if (records == null || records.isEmpty()) {
                    return;
                }
                LocalDateTime now = LocalDateTime.now();
                Map<String, KnownBreach> entities = new LinkedHashMap<>(records.size());
                for (HibpClient.HibpBreachRecord rec : records) {
                    if (rec.getName() == null || rec.getName().isBlank()) {
                        continue;
                    }
                    String breachName = truncate(rec.getName().trim(), 150);
                    KnownBreach kb = new KnownBreach();
                    kb.setBreachName(breachName);
                    String domain = HibpCryptoUtils.extractNormalizedHost(rec.getDomain());
                    if (domain == null && rec.getDomain() != null && !rec.getDomain().isBlank()) {
                        domain = rec.getDomain().trim().toLowerCase(Locale.ROOT);
                    }
                    kb.setDomain(domain != null ? truncate(domain, 255) : null);
                    kb.setBreachDate(parseLocalDateSafe(rec.getBreachDate()));
                    kb.setPwnCount(rec.getPwnCount() != null ? rec.getPwnCount() : 0L);
                    kb.setAddedDate(parseLocalDateTimeSafe(rec.getAddedDate()));
                    kb.setSyncedAt(now);
                    entities.put(breachName, kb);
                }
                if (!entities.isEmpty()) {
                    knownBreachRepository.saveAll(entities.values());
                }
            } catch (Exception e) {
                log.warn("Failed to refresh known_breaches catalog from HIBP (continuing with cached data): {}", e.getMessage());
            }
        }
    }

    /**
     * User breach summary for authenticated owner (userId strictly from JWT).
     * Returns passive vault counts and only admin-approved breach notices (never automatic detection alerts).
     */
    @Transactional(readOnly = true)
    public UserBreachSummaryDto getUserSummary(String userId) {
        List<Credential> creds = credentialRepository.findByUserIdOrderByCreatedAtDesc(userId);
        List<String> credIds = creds.stream().map(Credential::getId).collect(Collectors.toList());

        Map<String, CredentialBreachStatus> statusMap = new HashMap<>();
        if (!credIds.isEmpty()) {
            for (CredentialBreachStatus s : breachStatusRepository.findByCredentialIdIn(credIds)) {
                statusMap.put(s.getCredentialId(), s);
            }
        }

        int total = creds.size();
        int breachedCount = 0;
        int passwordBreached = 0;
        int siteBreached = 0;
        int failedChecks = 0;
        LocalDateTime latestCheck = null;

        int weakCount = 0;
        int mediumCount = 0;
        int strongCount = 0;
        Map<String, Integer> inMemoryPasswordHashes = new HashMap<>();

        for (Credential c : creds) {
            CredentialBreachStatus s = statusMap.get(c.getId());
            if (s != null) {
                // Keep breach status hidden from the credential owner until an Admin reviews and notifies them
                boolean userVisibleBreach = s.isCompromised() && "NOTIFIED".equalsIgnoreCase(s.getCaseStatus());
                if (userVisibleBreach) {
                    breachedCount++;
                    if (s.getTimesSeen() > 0) passwordBreached++;
                    if (s.getSiteBreachName() != null && !s.getSiteBreachName().isBlank()) siteBreached++;
                }
                if (s.getLastError() != null && !s.getLastError().isBlank()) failedChecks++;
                if (s.getCheckedAt() != null && (latestCheck == null || s.getCheckedAt().isAfter(latestCheck))) {
                    latestCheck = s.getCheckedAt();
                }
            }

            if (c.getPasswordCiphertext() != null && c.getPasswordNonce() != null) {
                String pwd = null;
                try {
                    pwd = encryptionService.decrypt(c.getId(), "password", c.getPasswordCiphertext(), c.getPasswordNonce());
                    if (pwd != null && !pwd.isEmpty()) {
                        String strengthTier = classifyPasswordStrength(pwd);
                        if ("WEAK".equals(strengthTier)) weakCount++;
                        else if ("MEDIUM".equals(strengthTier)) mediumCount++;
                        else strongCount++;

                        String tempHash = HibpCryptoUtils.sha1UppercaseHex(pwd);
                        inMemoryPasswordHashes.merge(tempHash, 1, Integer::sum);
                    }
                } catch (Exception ignored) {
                } finally {
                    pwd = null;
                }
            }
        }

        int reusedCount = inMemoryPasswordHashes.values().stream().filter(cnt -> cnt > 1).mapToInt(Integer::intValue).sum();
        inMemoryPasswordHashes.clear();

        int healthScore = calculatePasswordHealthScore(total, breachedCount, weakCount, mediumCount, reusedCount);

        // Only expose notifications that an Administrator explicitly approved and sent to the user
        List<UserBreachAlertDto> alerts = new ArrayList<>();
        List<SecurityEvent> adminNotices = securityEventRepository.findByUserIdAndEventTypeOrderByEventTimestampDesc(
                userId, EVENT_TYPE_USER_NOTICE);
        for (SecurityEvent ev : adminNotices) {
            if (alerts.size() >= 10) break;
            alerts.add(new UserBreachAlertDto(
                    ev.getEventId(),
                    ev.getEventType(),
                    ev.getRiskLevel() != null ? ev.getRiskLevel() : "HIGH",
                    ev.getEventTimestamp(),
                    ev.getDetails()
            ));
        }

        List<String> emailBreaches = emailBreachStatusRepository.findByUserId(userId).stream()
                .filter(e -> "NOTIFIED".equalsIgnoreCase(e.getCaseStatus()))
                .map(EmailBreachStatus::getBreachName)
                .distinct()
                .collect(Collectors.toList());

        UserBreachSummaryDto dto = new UserBreachSummaryDto();
        dto.setTotalCredentials(total);
        dto.setBreachedCount(breachedCount);
        dto.setPasswordBreachedCount(passwordBreached);
        dto.setSiteBreachedCount(siteBreached);
        dto.setFailedChecksCount(failedChecks);
        dto.setWeakCount(weakCount);
        dto.setMediumCount(mediumCount);
        dto.setReusedCount(reusedCount);
        dto.setStrongCount(strongCount);
        dto.setPasswordHealthScore(healthScore);
        dto.setLastCheckedAt(latestCheck);
        dto.setEmailCheckEnabled(hibpProperties.hasApiKey());
        dto.setEmailBreachedCount(emailBreaches.size());
        dto.setEmailBreaches(emailBreaches);
        dto.setAlerts(alerts);
        return dto;
    }

    /**
     * Admin aggregate summary (strictly privacy-safe: NO passwords, usernames, credential titles, URLs, or hashes).
     */
    @Transactional(readOnly = true)
    public AdminBreachSummaryDto getAdminSummary() {
        AdminBreachSummaryDto dto = new AdminBreachSummaryDto();
        dto.setTotalCredentials(credentialRepository.count());

        List<CredentialBreachStatus> allCredStatuses = breachStatusRepository.findAll();
        long compromisedCreds = 0;
        long credNew = 0;
        long credNotified = 0;
        long credFixed = 0;
        long couldNotCheck = 0;

        Set<String> compromisedCredIds = new LinkedHashSet<>();
        for (CredentialBreachStatus s : allCredStatuses) {
            if (s.getLastError() != null && !s.getLastError().isBlank()) {
                couldNotCheck++;
            }
            if (s.isCompromised()) {
                compromisedCreds++;
                compromisedCredIds.add(s.getCredentialId());
                if ("NOTIFIED".equalsIgnoreCase(s.getCaseStatus()) || s.getNotifiedAt() != null) {
                    credNotified++;
                } else {
                    credNew++;
                }
            } else if ("FIXED".equalsIgnoreCase(s.getCaseStatus())) {
                credFixed++;
            }
        }

        List<EmailBreachStatus> emailStatuses = emailBreachStatusRepository.findAll();
        Set<String> affectedUserIds = new LinkedHashSet<>();
        if (!compromisedCredIds.isEmpty()) {
            for (Credential c : credentialRepository.findAllById(compromisedCredIds)) {
                if (c.getUserId() != null) {
                    affectedUserIds.add(c.getUserId());
                }
            }
        }

        long emailCompromised = 0;
        for (EmailBreachStatus eb : emailStatuses) {
            String st = eb.getCaseStatus() != null ? eb.getCaseStatus().toUpperCase(Locale.ROOT) : "NEW";
            if ("FIXED".equals(st)) {
                credFixed++;
            } else if ("NOTIFIED".equals(st)) {
                emailCompromised++;
                credNotified++;
                if (eb.getUserId() != null) affectedUserIds.add(eb.getUserId());
            } else {
                emailCompromised++;
                credNew++;
                if (eb.getUserId() != null) affectedUserIds.add(eb.getUserId());
            }
        }

        dto.setCompromisedCredentials(compromisedCreds + emailCompromised);
        dto.setAffectedUsersCount(affectedUserIds.size());
        dto.setNewCount(credNew);
        dto.setNotifiedCount(credNotified);
        dto.setFixedCount(credFixed);
        dto.setCouldNotCheckCount(couldNotCheck);

        long unreadAlerts = 0;
        try {
            String currentAdminId = SecurityUtils.getCurrentUserId();
            unreadAlerts = securityEventRepository.countByUserIdAndEventTypeAndResult(
                    currentAdminId, EVENT_TYPE_ADMIN_ALERT, "UNREAD");
        } catch (Exception ignored) {
        }
        dto.setUnreadAdminAlertsCount(unreadAlerts);

        Optional<BreachScanRun> lastRun = scanRunRepository.findTopByOrderByStartedAtDesc();
        if (lastRun.isPresent()) {
            BreachScanRun run = lastRun.get();
            dto.setLastScanAt(run.getFinishedAt() != null ? run.getFinishedAt() : run.getStartedAt());
            dto.setLastScanStatus(run.getStatus());
            boolean hadErrors = "FAILED".equalsIgnoreCase(run.getStatus())
                    || "COMPLETED_WITH_ERRORS".equalsIgnoreCase(run.getStatus())
                    || run.getFailedChecksCount() > 0;
            dto.setLastScanHadErrors(hadErrors);
        }

        dto.setNextScanAt(computeNextScheduledScanTime());
        dto.setScanProgress(getScanProgress());

        List<AdminScanHistoryDto> history = scanRunRepository.findTop50ByOrderByStartedAtDesc().stream()
                .map(run -> {
                    AdminScanHistoryDto item = new AdminScanHistoryDto();
                    item.setScanId(run.getScanId());
                    item.setStartedAt(run.getStartedAt());
                    item.setFinishedAt(run.getFinishedAt());
                    long dur = run.getDurationMs();
                    if (dur <= 0 && run.getStartedAt() != null && run.getFinishedAt() != null) {
                        dur = Math.max(0L, Duration.between(run.getStartedAt(), run.getFinishedAt()).toMillis());
                    }
                    item.setDurationMs(dur);
                    item.setScannedCount(run.getScannedCount());
                    item.setCompromisedCount(run.getCompromisedCount());
                    item.setFailedChecksCount(run.getFailedChecksCount());
                    item.setStatus(run.getStatus());
                    item.setTriggeredBy(run.getTriggeredBy());
                    return item;
                })
                .collect(Collectors.toList());
        dto.setScanHistory(history);

        return dto;
    }

    /**
     * Admin trend endpoint: compromised counts per scan run ordered oldest -> newest for charting.
     */
    @Transactional(readOnly = true)
    public List<AdminBreachTrendPointDto> getAdminTrend() {
        List<BreachScanRun> recent = new ArrayList<>(scanRunRepository.findTop50ByOrderByStartedAtDesc());
        Collections.reverse(recent);
        return recent.stream().map(run -> {
            AdminBreachTrendPointDto pt = new AdminBreachTrendPointDto();
            pt.setScanId(run.getScanId());
            pt.setTimestamp(run.getStartedAt());
            pt.setScannedCount(run.getScannedCount());
            pt.setCompromisedCount(run.getCompromisedCount());
            pt.setStatus(run.getStatus());
            pt.setTriggeredBy(run.getTriggeredBy());
            return pt;
        }).collect(Collectors.toList());
    }

    /**
     * Admin recent breach events: privacy-safe grouped list with plain user display name/email,
     * type (Leaked password / Breached website / Breached email), counts, dates, status (New / Notified / Fixed),
     * and 24-hour notification eligibility.
     * NEVER exposes credential titles, login usernames, URLs, passwords, or hashes.
     */
    @Transactional(readOnly = true)
    public List<AdminRecentBreachEventDto> getAdminRecentEvents() {
        List<CredentialBreachStatus> relevantCredStatuses = breachStatusRepository.findAll().stream()
                .filter(s -> s.isCompromised() || "FIXED".equalsIgnoreCase(s.getCaseStatus()))
                .collect(Collectors.toList());
        List<EmailBreachStatus> emailStatuses = emailBreachStatusRepository.findAll();

        if (relevantCredStatuses.isEmpty() && emailStatuses.isEmpty()) {
            return Collections.emptyList();
        }

        List<String> credIds = relevantCredStatuses.stream()
                .map(CredentialBreachStatus::getCredentialId)
                .collect(Collectors.toList());
        Map<String, Credential> credMap = new HashMap<>();
        if (!credIds.isEmpty()) {
            for (Credential c : credentialRepository.findAllById(credIds)) {
                credMap.put(c.getId(), c);
            }
        }

        Set<String> allUserIds = new LinkedHashSet<>();
        for (Credential c : credMap.values()) {
            if (c.getUserId() != null) allUserIds.add(c.getUserId());
        }
        for (CredentialBreachStatus s : relevantCredStatuses) {
            if (s.getNotifiedBy() != null) allUserIds.add(s.getNotifiedBy());
        }
        for (EmailBreachStatus eb : emailStatuses) {
            if (eb.getUserId() != null) allUserIds.add(eb.getUserId());
            if (eb.getNotifiedBy() != null) allUserIds.add(eb.getNotifiedBy());
        }

        Map<String, User> userMap = new HashMap<>();
        if (!allUserIds.isEmpty()) {
            for (User u : userRepository.findAllById(allUserIds)) {
                userMap.put(u.getId(), u);
            }
        }

        List<AdminRecentBreachEventDto> result = new ArrayList<>();

        // One row per breached (or recently fixed) credential
        for (CredentialBreachStatus s : relevantCredStatuses) {
            Credential cred = credMap.get(s.getCredentialId());
            if (cred == null || cred.getUserId() == null) continue;

            String uid = cred.getUserId();
            User u = userMap.get(uid);
            String safeName = formatSafeUserDisplayName(u, uid);
            String safeEmail = u != null && u.getEmail() != null ? u.getEmail() : "";

            String breachType = (s.getTimesSeen() > 0 || s.getSiteBreachName() == null || s.getSiteBreachName().isBlank())
                    ? "LEAKED_PASSWORD"
                    : "BREACHED_WEBSITE";
            String status = normalizeCaseStatus(s);
            LocalDateTime eventTs = "FIXED".equals(status) && s.getResolvedAt() != null
                    ? s.getResolvedAt()
                    : (s.getDetectedAt() != null ? s.getDetectedAt() : s.getCheckedAt());

            AdminRecentBreachEventDto dto = new AdminRecentBreachEventDto();
            dto.setCaseId(cred.getId());
            dto.setCaseKey("cred-" + cred.getId());
            dto.setUserId(uid);
            dto.setUser(safeName);
            dto.setUserName(safeName);
            dto.setUserEmail(safeEmail);
            dto.setCategory(cred.getCategoryName() != null && !cred.getCategoryName().isBlank()
                    ? cred.getCategoryName().trim() : "Other Websites");
            dto.setServiceName(resolveServiceName(cred));
            dto.setWebsiteUrl(cred.getWebsiteUrl());
            dto.setBreachType(breachType);
            dto.setTypeLabel(formatBreachTypeLabel(breachType));
            dto.setCount(1L);
            dto.setDetectedAt(eventTs);
            dto.setStatus(status);
            dto.setStatusLabel(formatStatusLabel(status));
            dto.setNotifiedAt(s.getNotifiedAt());

            if (s.getNotifiedBy() != null) {
                User adminActor = userMap.get(s.getNotifiedBy());
                dto.setNotifiedBy(formatSafeUserDisplayName(adminActor, s.getNotifiedBy()));
            }

            boolean isUserAdmin = u != null && ("ADMIN".equalsIgnoreCase(u.getRole()) || (u.getRole() != null && u.getRole().toUpperCase().contains("ADMIN")));
            dto.setAdmin(isUserAdmin);
            dto.setUserRole(u != null && u.getRole() != null ? u.getRole() : "user");
            dto.setCanNotify(!isUserAdmin && !"FIXED".equals(status));
            result.add(dto);
        }

        // One row per email breach case (when HIBP email check is enabled)
        for (EmailBreachStatus eb : emailStatuses) {
            if (eb.getUserId() == null) continue;
            String uid = eb.getUserId();
            User u = userMap.get(uid);
            String safeName = formatSafeUserDisplayName(u, uid);
            String safeEmail = u != null && u.getEmail() != null ? u.getEmail() : "";

            String rawStatus = eb.getCaseStatus() != null ? eb.getCaseStatus().toUpperCase(Locale.ROOT) : "NEW";
            final String status = ("FIXED".equals(rawStatus) || "NOTIFIED".equals(rawStatus)) ? rawStatus : "NEW";
            LocalDateTime eventTs = "FIXED".equals(status) && eb.getResolvedAt() != null
                    ? eb.getResolvedAt()
                    : eb.getDetectedAt();

            AdminRecentBreachEventDto dto = new AdminRecentBreachEventDto();
            dto.setCaseId(eb.getId());
            dto.setCaseKey("email-" + eb.getId());
            dto.setUserId(uid);
            dto.setUser(safeName);
            dto.setUserName(safeName);
            dto.setUserEmail(safeEmail);
            dto.setCategory("Account Email");
            dto.setServiceName(eb.getBreachName() != null && !eb.getBreachName().isBlank() ? eb.getBreachName() : "Account email");
            dto.setWebsiteUrl(null);
            dto.setBreachType("BREACHED_EMAIL");
            dto.setTypeLabel("Breached email");
            dto.setCount(1L);
            dto.setDetectedAt(eventTs);
            dto.setStatus(status);
            dto.setStatusLabel(formatStatusLabel(status));
            dto.setNotifiedAt(eb.getNotifiedAt());

            if (eb.getNotifiedBy() != null) {
                User adminActor = userMap.get(eb.getNotifiedBy());
                dto.setNotifiedBy(formatSafeUserDisplayName(adminActor, eb.getNotifiedBy()));
            }

            boolean isUserAdmin = u != null && ("ADMIN".equalsIgnoreCase(u.getRole()) || (u.getRole() != null && u.getRole().toUpperCase().contains("ADMIN")));
            dto.setAdmin(isUserAdmin);
            dto.setUserRole(u != null && u.getRole() != null ? u.getRole() : "user");
            dto.setCanNotify(!isUserAdmin && !"FIXED".equals(status));
            result.add(dto);
        }

        result.sort(Comparator.comparing(
                AdminRecentBreachEventDto::getDetectedAt,
                Comparator.nullsLast(Comparator.reverseOrder())));
        return result;
    }

    /**
     * Admin notification bell & inbox feed for currently signed-in admin.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getAdminAlerts(String adminUserId) {
        List<SecurityEvent> events = securityEventRepository.findByUserIdAndEventTypeOrderByEventTimestampDesc(
                adminUserId, EVENT_TYPE_ADMIN_ALERT);
        long unreadCount = events.stream().filter(e -> "UNREAD".equalsIgnoreCase(e.getResult())).count();

        Set<String> caseIds = events.stream().limit(30)
                .map(SecurityEvent::getDeviceIdentifier)
                .filter(id -> id != null && !id.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        Map<String, Credential> credMap = new HashMap<>();
        if (!caseIds.isEmpty()) {
            for (Credential c : credentialRepository.findAllById(caseIds)) {
                credMap.put(c.getId(), c);
            }
        }

        List<Map<String, Object>> alertItems = events.stream().limit(30).map(ev -> {
            String raw = ev.getDetails() != null ? ev.getDetails() : "New breach detected.";
            String[] parts = raw.split("\\r?\\n", 2);
            String line1 = parts[0];
            String line2 = parts.length > 1 ? parts[1] : (ev.getSourceIp() != null ? ev.getSourceIp() : "");

            Credential cred = ev.getDeviceIdentifier() != null ? credMap.get(ev.getDeviceIdentifier()) : null;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", ev.getEventId());
            m.put("eventId", ev.getEventId());
            m.put("caseId", ev.getDeviceIdentifier());
            m.put("message", line1);
            m.put("detailsLine", line2);
            if (cred != null) {
                m.put("category", cred.getCategoryName() != null && !cred.getCategoryName().isBlank()
                        ? cred.getCategoryName().trim() : "Other Websites");
                m.put("serviceName", resolveServiceName(cred));
                m.put("websiteUrl", cred.getWebsiteUrl());
            }
            m.put("typeLabel", ev.getSourceIp() != null ? ev.getSourceIp() : "Breach alert");
            m.put("riskLevel", ev.getRiskLevel());
            m.put("timestamp", ev.getEventTimestamp());
            m.put("unread", "UNREAD".equalsIgnoreCase(ev.getResult()));
            return m;
        }).collect(Collectors.toList());

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("unreadCount", unreadCount);
        resp.put("notifications", alertItems);
        resp.put("alerts", alertItems);
        return resp;
    }

    @Transactional
    public Map<String, Object> markAdminNotificationRead(String adminUserId, String eventId) {
        if (eventId == null || eventId.isBlank()) {
            return markAdminAlertsRead(adminUserId);
        }
        List<SecurityEvent> events = securityEventRepository.findByUserIdAndEventTypeOrderByEventTimestampDesc(
                adminUserId, EVENT_TYPE_ADMIN_ALERT);
        int updated = 0;
        for (SecurityEvent ev : events) {
            if (eventId.equals(ev.getEventId()) || eventId.equals(ev.getId())) {
                if ("UNREAD".equalsIgnoreCase(ev.getResult())) {
                    ev.setResult("READ");
                    securityEventRepository.save(ev);
                    updated++;
                }
            }
        }
        long remainingUnread = securityEventRepository.countByUserIdAndEventTypeAndResult(
                adminUserId, EVENT_TYPE_ADMIN_ALERT, "UNREAD");
        return Map.of("unreadCount", remainingUnread, "markedReadCount", updated);
    }

    @Transactional
    public Map<String, Object> markAdminAlertsRead(String adminUserId) {
        List<SecurityEvent> unread = securityEventRepository
                .findByUserIdAndEventTypeAndResultOrderByEventTimestampDesc(
                        adminUserId, EVENT_TYPE_ADMIN_ALERT, "UNREAD");
        for (SecurityEvent ev : unread) {
            ev.setResult("READ");
        }
        if (!unread.isEmpty()) {
            securityEventRepository.saveAll(unread);
        }
        return Map.of("unreadCount", 0L, "markedReadCount", unread.size());
    }

    /**
     * Admin explicitly notifies ONE affected user with the zero-secret template.
     */
    @Transactional
    public AdminNotifyResponseDto notifyUser(String adminUserId, String targetUserId, String optionalNote) {
        return notifyUser(adminUserId, targetUserId, optionalNote, null);
    }

    @Transactional
    public AdminNotifyResponseDto notifyUser(String adminUserId, String targetUserId, String optionalNote, List<String> selectedCaseIds) {
        if (targetUserId == null || targetUserId.isBlank()) {
            throw new IllegalArgumentException("User selection is required.");
        }
        NotifySingleResult res = notifySingleUserInternal(adminUserId, targetUserId.trim(), optionalNote, selectedCaseIds, true);

        AdminNotifyResponseDto dto = new AdminNotifyResponseDto();
        dto.setNotifiedCount(1);
        dto.setSkippedCooldownCount(0);
        dto.setNotifiedUserIds(List.of(targetUserId.trim()));
        dto.setSkippedUserIds(Collections.emptyList());
        dto.setNotificationMessage(res.message);
        dto.setMessage("Notification sent to " + res.safeDisplayName + ".");
        dto.setSummary(getAdminSummary());
        return dto;
    }

    /**
     * Admin explicitly notifies SEVERAL selected users in batch.
     */
    @Transactional
    public AdminNotifyResponseDto notifyUsers(String adminUserId, List<String> userIds, String optionalNote) {
        return notifyUsers(adminUserId, userIds, optionalNote, null);
    }

    @Transactional
    public AdminNotifyResponseDto notifyUsers(String adminUserId, List<String> userIds, String optionalNote, List<String> selectedCaseIds) {
        if (userIds == null || userIds.isEmpty()) {
            throw new IllegalArgumentException("Please select at least one user to notify.");
        }
        Set<String> uniqueIds = userIds.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));

        if (uniqueIds.isEmpty()) {
            throw new IllegalArgumentException("Please select at least one valid user.");
        }

        List<String> notifiedIds = new ArrayList<>();
        String lastSentMessage = buildUserNotificationMessage(optionalNote);

        for (String targetId : uniqueIds) {
            try {
                NotifySingleResult singleRes = notifySingleUserInternal(adminUserId, targetId, optionalNote, selectedCaseIds, false);
                notifiedIds.add(targetId);
                lastSentMessage = singleRes.message();
            } catch (IllegalArgumentException noActiveCases) {
                // Skip non-eligible selections in batch without blocking valid ones
            }
        }

        if (notifiedIds.isEmpty()) {
            throw new IllegalArgumentException("None of the selected users have active breaches needing notification.");
        }

        String summaryMsg = notifiedIds.size() == 1
                ? "Notification sent to 1 user."
                : "Notifications sent to " + notifiedIds.size() + " users.";

        AdminNotifyResponseDto dto = new AdminNotifyResponseDto();
        dto.setNotifiedCount(notifiedIds.size());
        dto.setSkippedCooldownCount(0);
        dto.setNotifiedUserIds(notifiedIds);
        dto.setSkippedUserIds(Collections.emptyList());
        dto.setNotificationMessage(lastSentMessage);
        dto.setMessage(summaryMsg);
        dto.setSummary(getAdminSummary());
        return dto;
    }

    @Transactional
    public void recordReportExportAudit(String adminUserId, String format) {
        saveAuditLog(
                adminUserId,
                AUDIT_ACTION_REPORT_EXPORTED,
                format != null ? format.toUpperCase(Locale.ROOT) : "PDF",
                "Admin exported Breach Monitoring summary report (" + (format != null ? format.toUpperCase(Locale.ROOT) : "PDF") + ").",
                "SUCCESS"
        );
    }

    private NotifySingleResult notifySingleUserInternal(String adminUserId,
                                                      String targetUserId,
                                                      String optionalNote,
                                                      List<String> selectedCaseIds,
                                                      boolean requireActiveOrThrow) {
        User targetUser = userRepository.findById(targetUserId)
                .orElseThrow(() -> new IllegalArgumentException("Selected user account could not be found."));

        if ("ADMIN".equalsIgnoreCase(targetUser.getRole()) || (targetUser.getRole() != null && targetUser.getRole().toUpperCase().contains("ADMIN"))) {
            throw new IllegalArgumentException("Administrators receive system alerts automatically and cannot be notified as standard users.");
        }

        LocalDateTime now = LocalDateTime.now();

        Set<String> caseFilter = (selectedCaseIds != null && !selectedCaseIds.isEmpty())
                ? selectedCaseIds.stream().filter(Objects::nonNull).map(String::trim).filter(s -> !s.isBlank()).collect(Collectors.toSet())
                : Collections.emptySet();

        List<Credential> userCreds = credentialRepository.findByUserIdOrderByCreatedAtDesc(targetUserId);
        Map<String, Credential> userCredMap = new HashMap<>();
        for (Credential c : userCreds) {
            userCredMap.put(c.getId(), c);
        }
        List<String> credIds = userCreds.stream().map(Credential::getId).collect(Collectors.toList());
        List<CredentialBreachStatus> compromisedCredStatuses = credIds.isEmpty()
                ? Collections.emptyList()
                : breachStatusRepository.findByCredentialIdIn(credIds).stream()
                        .filter(CredentialBreachStatus::isCompromised)
                        .filter(s -> caseFilter.isEmpty() || caseFilter.contains(s.getCredentialId()))
                        .collect(Collectors.toList());

        List<EmailBreachStatus> activeEmailStatuses = emailBreachStatusRepository.findByUserId(targetUserId).stream()
                .filter(e -> !"FIXED".equalsIgnoreCase(e.getCaseStatus()))
                .filter(e -> caseFilter.isEmpty() || caseFilter.contains(e.getId()))
                .collect(Collectors.toList());

        if (compromisedCredStatuses.isEmpty() && activeEmailStatuses.isEmpty()) {
            throw new IllegalArgumentException("This user does not have any active compromised items requiring notification.");
        }

        List<CredentialBreachStatus> newCredStatuses = compromisedCredStatuses.stream()
                .filter(s -> !"NOTIFIED".equalsIgnoreCase(s.getCaseStatus()) && s.getNotifiedAt() == null)
                .collect(Collectors.toList());
        List<EmailBreachStatus> newEmailStatuses = activeEmailStatuses.stream()
                .filter(eb -> !"NOTIFIED".equalsIgnoreCase(eb.getCaseStatus()) && eb.getNotifiedAt() == null)
                .collect(Collectors.toList());

        boolean hasUnnotifiedNewItems = !newCredStatuses.isEmpty() || !newEmailStatuses.isEmpty();

        List<CredentialBreachStatus> credsToNotify = (caseFilter.isEmpty() && hasUnnotifiedNewItems)
                ? newCredStatuses : compromisedCredStatuses;
        List<EmailBreachStatus> emailsToNotify = (caseFilter.isEmpty() && hasUnnotifiedNewItems)
                ? newEmailStatuses : activeEmailStatuses;

        Set<String> affectedServices = new LinkedHashSet<>();
        for (CredentialBreachStatus s : credsToNotify) {
            Credential c = userCredMap.get(s.getCredentialId());
            if (c != null) {
                affectedServices.add(resolveServiceName(c));
            }
            s.setCaseStatus("NOTIFIED");
            s.setNotifiedAt(now);
            s.setNotifiedBy(adminUserId);
        }
        if (!credsToNotify.isEmpty()) {
            breachStatusRepository.saveAll(credsToNotify);
        }

        for (EmailBreachStatus eb : emailsToNotify) {
            if (eb.getBreachName() != null && !eb.getBreachName().isBlank()) {
                affectedServices.add(eb.getBreachName());
            }
            eb.setCaseStatus("NOTIFIED");
            eb.setNotifiedAt(now);
            eb.setNotifiedBy(adminUserId);
        }
        if (!emailsToNotify.isEmpty()) {
            emailBreachStatusRepository.saveAll(emailsToNotify);
        }

        String message = buildPersonalizedUserNotificationMessage(new ArrayList<>(affectedServices), optionalNote);

        SecurityEvent userNotice = new SecurityEvent();
        userNotice.setUserId(targetUserId);
        userNotice.setEventType(EVENT_TYPE_USER_NOTICE);
        userNotice.setRiskLevel("HIGH");
        userNotice.setSourceIp(adminUserId);
        userNotice.setResult("ALERT");
        userNotice.setDetails(truncate(message, 1000));
        securityEventRepository.save(userNotice);

        saveAuditLog(
                adminUserId,
                AUDIT_ACTION_USER_NOTIFIED,
                targetUserId,
                "Admin (" + adminUserId + ") notified user (" + targetUserId + ") regarding compromised service(s): " + String.join(", ", affectedServices),
                "SUCCESS"
        );

        // If no NEW cases remain across the system, clear unread admin alerts cleanly
        boolean anyNewRemaining = breachStatusRepository.findByCompromisedTrue().stream()
                .anyMatch(s -> !"NOTIFIED".equalsIgnoreCase(s.getCaseStatus()) && s.getNotifiedAt() == null)
                || emailBreachStatusRepository.countByCaseStatus("NEW") > 0;
        if (!anyNewRemaining) {
            markAdminAlertsRead(adminUserId);
        }

        return new NotifySingleResult(formatSafeUserDisplayName(targetUser, targetUserId), message);
    }

    public String buildPersonalizedUserNotificationMessage(List<String> serviceNames, String optionalNote) {
        String base;
        if (serviceNames == null || serviceNames.isEmpty()) {
            base = USER_NOTIFICATION_TEMPLATE;
        } else if (serviceNames.size() == 1) {
            base = "Your password for " + serviceNames.get(0) + " was found in a known data breach. Open your vault and change it.";
        } else {
            base = "Your passwords for " + String.join(", ", serviceNames) + " were found in a known data breach. Open your vault and change them.";
        }

        if (optionalNote == null || optionalNote.isBlank()) {
            return base;
        }
        String sanitized = truncate(optionalNote.replaceAll("[\\r\\n\\t]+", " ").trim(), 240);
        if (sanitized.isBlank()) {
            return base;
        }
        return base + " Note from administrator: " + sanitized;
    }

    public String buildUserNotificationMessage(String optionalNote) {
        return buildPersonalizedUserNotificationMessage(Collections.emptyList(), optionalNote);
    }

    private void emitAdminBreachAlertsOnly(String affectedUserId,
                                             String caseId,
                                             String serviceName,
                                             String categoryName,
                                             String websiteUrl,
                                             String riskLevel,
                                             String typeLabel,
                                             LocalDateTime detectedAt) {
        User affectedUser = affectedUserId != null ? userRepository.findById(affectedUserId).orElse(null) : null;
        String safeUserName = formatSafeUserDisplayName(affectedUser, affectedUserId);
        String safeService = (serviceName != null && !serviceName.isBlank()) ? serviceName.trim() : "Saved credential";
        String safeCategory = (categoryName != null && !categoryName.isBlank()) ? categoryName.trim() : "Other Websites";
        String safeUrl = (websiteUrl != null && !websiteUrl.isBlank()) ? websiteUrl.trim() : "Not provided";
        String line1 = "User " + safeUserName + ": " + safeService + " is breached.";
        String datePart = detectedAt != null ? detectedAt.format(ADMIN_ALERT_DTF) : LocalDateTime.now().format(ADMIN_ALERT_DTF);
        String line2 = "Category: " + safeCategory + " • Name: " + safeService + " • URL: " + safeUrl + " • " + typeLabel + " • " + datePart;

        // Audit log (system) - excludes passwords, login usernames, notes, and hashes
        saveAuditLog(
                "SYSTEM",
                AUDIT_ACTION_BREACH_DETECTED,
                affectedUserId,
                line1 + " (Category: " + safeCategory + ", URL: " + safeUrl + ", " + typeLabel + ")",
                "ALERT"
        );

        // Notify every user with role ADMIN via security_events (NEVER notify the affected user)
        List<User> admins = userRepository.findByRoleIgnoreCase("ADMIN");
        if (admins.isEmpty()) {
            return;
        }
        List<SecurityEvent> adminAlerts = new ArrayList<>(admins.size());
        for (User admin : admins) {
            SecurityEvent ev = new SecurityEvent();
            ev.setUserId(admin.getId());
            ev.setEventType(EVENT_TYPE_ADMIN_ALERT);
            ev.setRiskLevel(riskLevel != null ? riskLevel : "HIGH");
            ev.setResult("UNREAD");
            ev.setSourceIp(truncate(typeLabel, 100));
            ev.setDeviceIdentifier(truncate(caseId, 255));
            ev.setDetails(truncate(line1 + "\n" + line2, 1000));
            adminAlerts.add(ev);

            if (emailService != null && emailService.isSmtpConfigured()) {
                emailService.sendAdminBreachAlertEmail(admin.getEmail(), line1, line2);
            }
        }
        securityEventRepository.saveAll(adminAlerts);
    }

    public String resolveServiceName(Credential cred) {
        if (cred == null) {
            return "Saved credential";
        }
        if (cred.getTitle() != null && !cred.getTitle().isBlank()) {
            String trimmed = cred.getTitle().trim();
            if (trimmed.toLowerCase(Locale.ROOT).startsWith("http://")
                    || trimmed.toLowerCase(Locale.ROOT).startsWith("https://")) {
                String domain = HibpCryptoUtils.extractNormalizedHost(trimmed);
                if (domain != null && !domain.isBlank()) {
                    return truncate(domain, 120);
                }
            }
            return truncate(trimmed, 120);
        }
        String host = HibpCryptoUtils.extractNormalizedHost(cred.getWebsiteUrl());
        if (host != null && !host.isBlank()) {
            return truncate(host, 120);
        }
        return "Saved credential";
    }

    private void checkUserEmailsWithHibp(Set<String> userIds) {
        int idx = 0;
        LocalDateTime now = LocalDateTime.now();
        for (String userId : userIds) {
            Optional<User> userOpt = userRepository.findById(userId);
            if (userOpt.isEmpty() || userOpt.get().getEmail() == null) {
                continue;
            }
            if (idx > 0) {
                hibpClient.paceDelay();
            }
            idx++;
            try {
                List<HibpClient.HibpBreachRecord> emailBreaches = hibpClient.fetchBreachesForEmail(userOpt.get().getEmail());
                Set<String> activeNames = emailBreaches == null
                        ? Collections.emptySet()
                        : emailBreaches.stream()
                                .map(HibpClient.HibpBreachRecord::getName)
                                .filter(n -> n != null && !n.isBlank())
                                .map(n -> truncate(n.trim(), 150))
                                .collect(Collectors.toCollection(LinkedHashSet::new));

                List<EmailBreachStatus> existing = emailBreachStatusRepository.findByUserId(userId);
                Map<String, EmailBreachStatus> existingByName = existing.stream()
                        .collect(Collectors.toMap(EmailBreachStatus::getBreachName, e -> e, (a, b) -> a));

                // Mark newly found email breaches (transition -> NEW, admin alerts only)
                for (String breachName : activeNames) {
                    EmailBreachStatus current = existingByName.get(breachName);
                    if (current == null) {
                        EmailBreachStatus eb = new EmailBreachStatus();
                        eb.setUserId(userId);
                        eb.setBreachName(breachName);
                        eb.setCaseStatus("NEW");
                        eb.setDetectedAt(now);
                        emailBreachStatusRepository.save(eb);
                        emitAdminBreachAlertsOnly(userId, eb.getId(), breachName, "Account Email", null, "MEDIUM", "Breached email", now);
                    } else if ("FIXED".equalsIgnoreCase(current.getCaseStatus())) {
                        current.setCaseStatus("NEW");
                        current.setDetectedAt(now);
                        current.setNotifiedAt(null);
                        current.setNotifiedBy(null);
                        current.setResolvedAt(null);
                        emailBreachStatusRepository.save(current);
                        emitAdminBreachAlertsOnly(userId, current.getId(), breachName, "Account Email", null, "MEDIUM", "Breached email", now);
                    }
                }

                // Mark resolved ones FIXED
                for (EmailBreachStatus old : existing) {
                    if (!activeNames.contains(old.getBreachName()) && !"FIXED".equalsIgnoreCase(old.getCaseStatus())) {
                        old.setCaseStatus("FIXED");
                        old.setResolvedAt(now);
                        emailBreachStatusRepository.save(old);
                    }
                }
            } catch (Exception ex) {
                log.warn("Optional email breach check skipped due to HIBP error for user {}: {}", userId, ex.getMessage());
            }
        }
    }

    public LocalDateTime computeNextScheduledScanTime() {
        String cron = hibpProperties.getScanCron();
        if (cron == null || cron.isBlank() || "-".equals(cron.trim())) {
            return null;
        }
        try {
            CronExpression expr = CronExpression.parse(cron.trim());
            return expr.next(LocalDateTime.now());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private void saveAuditLog(String userId, String action, String resourceId, String details, String status) {
        try {
            String resolvedUserId = userId;
            if (resolvedUserId == null || resolvedUserId.isBlank() || "SYSTEM".equalsIgnoreCase(resolvedUserId)
                    || !userRepository.existsById(resolvedUserId)) {
                resolvedUserId = userRepository.findAll().stream()
                        .sorted(Comparator.comparing(u -> "ADMIN".equalsIgnoreCase(u.getRole()) ? 0 : 1))
                        .map(User::getId)
                        .findFirst()
                        .orElse(null);
            }
            if (resolvedUserId == null) {
                log.debug("Skipping persistent audit log {} because no user record exists for fk_audit_logs_user.", action);
                return;
            }
            AuditLog auditLog = new AuditLog(
                    resolvedUserId,
                    action,
                    resourceId,
                    "BREACH_MONITOR",
                    truncate(details, 500),
                    "127.0.0.1",
                    status
            );
            auditLogRepository.save(auditLog);
        } catch (Exception e) {
            log.warn("Failed to record breach monitoring audit log {}: {}", action, e.getMessage());
        }
    }

    private String normalizeCaseStatus(CredentialBreachStatus s) {
        if (!s.isCompromised()) {
            return "FIXED".equalsIgnoreCase(s.getCaseStatus()) ? "FIXED" : "SAFE";
        }
        if ("NOTIFIED".equalsIgnoreCase(s.getCaseStatus()) || s.getNotifiedAt() != null) {
            return "NOTIFIED";
        }
        return "NEW";
    }

    private String formatSafeUserDisplayName(User user, String fallbackId) {
        if (user != null && user.getFullName() != null && !user.getFullName().isBlank()) {
            return user.getFullName().trim();
        }
        if (fallbackId != null && fallbackId.length() > 8) {
            return "User-" + fallbackId.substring(0, 8);
        }
        return fallbackId != null ? fallbackId : "Account User";
    }

    private String formatBreachTypeLabel(String breachType) {
        if ("BREACHED_WEBSITE".equals(breachType)) return "Breached website";
        if ("BREACHED_EMAIL".equals(breachType)) return "Breached email";
        return "Leaked password";
    }

    private String formatStatusLabel(String status) {
        if ("NOTIFIED".equalsIgnoreCase(status)) return "Notified";
        if ("FIXED".equalsIgnoreCase(status)) return "Fixed";
        return "New";
    }

    private Map<String, KnownBreach> buildDomainLookupMap(List<KnownBreach> allBreaches) {
        Map<String, KnownBreach> map = new HashMap<>();
        for (KnownBreach kb : allBreaches) {
            if (kb.getDomain() == null || kb.getDomain().isBlank()) {
                continue;
            }
            String d = kb.getDomain().trim().toLowerCase(Locale.ROOT);
            if (d.startsWith("www.") && d.length() > 4) {
                d = d.substring(4);
            }
            KnownBreach existing = map.get(d);
            if (existing == null || isBetterBreachMatch(kb, existing)) {
                map.put(d, kb);
            }
        }
        return map;
    }

    private boolean isBetterBreachMatch(KnownBreach candidate, KnownBreach current) {
        LocalDate d1 = candidate.getBreachDate();
        LocalDate d2 = current.getBreachDate();
        if (d1 != null && d2 != null) {
            int cmp = d1.compareTo(d2);
            if (cmp != 0) return cmp > 0;
        } else if (d1 != null) {
            return true;
        }
        long p1 = candidate.getPwnCount() != null ? candidate.getPwnCount() : 0L;
        long p2 = current.getPwnCount() != null ? current.getPwnCount() : 0L;
        return p1 > p2;
    }

    private KnownBreach matchWebsiteDomain(String websiteUrl, Map<String, KnownBreach> domainMap) {
        if (domainMap.isEmpty()) return null;
        String host = HibpCryptoUtils.extractNormalizedHost(websiteUrl);
        if (host == null) return null;

        KnownBreach exact = domainMap.get(host);
        if (exact != null) {
            return exact;
        }

        String cursor = host;
        while (true) {
            int dot = cursor.indexOf('.');
            if (dot < 0 || dot >= cursor.length() - 1) {
                break;
            }
            String parent = cursor.substring(dot + 1);
            if (!parent.contains(".")) {
                break;
            }
            KnownBreach parentMatch = domainMap.get(parent);
            if (parentMatch != null) {
                return parentMatch;
            }
            cursor = parent;
        }
        return null;
    }

    public static int calculatePasswordHealthScore(int total, int breachedCount, int weakCount, int reusedCount) {
        return calculatePasswordHealthScore(total, breachedCount, weakCount, 0, reusedCount);
    }

    public static int calculatePasswordHealthScore(int total, int breachedCount, int weakCount, int mediumCount, int reusedCount) {
        if (total <= 0) {
            return 100;
        }
        int effectiveWeak = Math.max(0, Math.min(total, weakCount));
        int effectiveMedium = Math.max(0, Math.min(total - effectiveWeak, mediumCount));
        int effectiveStrong = Math.max(0, total - effectiveWeak - effectiveMedium);

        double baseScore = (effectiveStrong * 100.0 + effectiveMedium * 70.0 + effectiveWeak * 35.0) / total;
        double penalty = 0.0;
        if (breachedCount > 0) {
            penalty += Math.min(55.0, 15.0 + (breachedCount * 40.0) / total);
        }
        if (reusedCount > 0) {
            penalty += Math.min(15.0, (reusedCount * 15.0) / total);
        }
        return (int) Math.max(0, Math.min(100, Math.round(baseScore - penalty)));
    }

    private String classifyPasswordStrength(String pwd) {
        if (pwd.length() < 8) return "WEAK";
        int classes = 0;
        if (pwd.chars().anyMatch(Character::isUpperCase)) classes++;
        if (pwd.chars().anyMatch(Character::isLowerCase)) classes++;
        if (pwd.chars().anyMatch(Character::isDigit)) classes++;
        if (pwd.chars().anyMatch(ch -> !Character.isLetterOrDigit(ch))) classes++;
        if (classes < 2 || (pwd.length() < 12 && classes < 3)) {
            return "WEAK";
        }
        if (pwd.length() >= 12 && classes >= 4) {
            return "STRONG";
        }
        if (pwd.length() >= 14 && classes >= 3) {
            return "STRONG";
        }
        return "MEDIUM";
    }

    private LocalDate parseLocalDateSafe(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return LocalDate.parse(s.trim());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private LocalDateTime parseLocalDateTimeSafe(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return OffsetDateTime.parse(s.trim()).atZoneSameInstant(ZoneOffset.UTC).toLocalDateTime();
        } catch (DateTimeParseException e) {
            try {
                return LocalDateTime.parse(s.trim());
            } catch (DateTimeParseException ignored) {
                return null;
            }
        }
    }

    private String sanitizeErrorMessage(String raw) {
        if (raw == null || raw.isBlank()) return "Breach check service unavailable";
        return truncate(raw.replaceAll("[\\r\\n]+", " ").trim(), 490);
    }

    private String truncate(String s, int maxLen) {
        if (s == null) return null;
        return s.length() <= maxLen ? s : s.substring(0, maxLen);
    }

    private record NotifySingleResult(String safeDisplayName, String message) {
    }
}
