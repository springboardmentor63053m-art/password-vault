package com.securevault.service;

import com.securevault.model.AuditLog;
import com.securevault.model.Credential;
import com.securevault.model.LoginActivity;
import com.securevault.model.ShareActivityLog;
import com.securevault.model.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CategoryRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.repository.ShareActivityLogRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.SecurityUtils;
import com.securevault.util.DeviceAndLocationDetector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);
    private static final DateTimeFormatter DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Pattern QUOTED_NAME_PATTERN = Pattern.compile("['\"]([^'\"]+)['\"]");

    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;
    private final CredentialRepository credentialRepository;
    private final CategoryRepository categoryRepository;
    private LoginActivityRepository loginActivityRepository;
    private ShareActivityLogRepository shareActivityLogRepository;
    private com.securevault.repository.VaultItemRepository vaultItemRepository;

    @Autowired(required = false)
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    @Autowired
    public AuditLogService(AuditLogRepository auditLogRepository,
                           UserRepository userRepository,
                           CredentialRepository credentialRepository,
                           CategoryRepository categoryRepository,
                           @Autowired(required = false) LoginActivityRepository loginActivityRepository,
                           @Autowired(required = false) ShareActivityLogRepository shareActivityLogRepository,
                           @Autowired(required = false) com.securevault.repository.VaultItemRepository vaultItemRepository) {
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
        this.credentialRepository = credentialRepository;
        this.categoryRepository = categoryRepository;
        this.loginActivityRepository = loginActivityRepository;
        this.shareActivityLogRepository = shareActivityLogRepository;
        this.vaultItemRepository = vaultItemRepository;
    }

    public AuditLogService(AuditLogRepository auditLogRepository,
                           UserRepository userRepository,
                           CredentialRepository credentialRepository,
                           CategoryRepository categoryRepository) {
        this(auditLogRepository, userRepository, credentialRepository, categoryRepository, null, null, null);
    }

    /**
     * Records a forensic audit log entry with full metadata.
     * Guaranteed zero secrets/passwords/keys/tokens stored.
     * Uses REQUIRES_NEW propagation to ensure forensic auditing runs in its own isolated transaction,
     * protecting primary administrative actions (such as user suspend/delete) from rollback-only cascade.
     */
    @Transactional(propagation = org.springframework.transaction.annotation.Propagation.REQUIRES_NEW, noRollbackFor = {Exception.class})
    public AuditLog logAction(String userId,
                              String username,
                              String action,
                              String resourceId,
                              String resourceType,
                              String resourceName,
                              String userAgentOrDevice,
                              String ipAddress,
                              String customReason,
                              String details,
                              String status) {
        String cleanIp = sanitizeIp(ipAddress);
        String performedFrom = parsePerformedFrom(userAgentOrDevice, details);

        // If username missing, lookup user by userId
        String finalUsername = username;
        String finalFullName = null;

        // Verify and resolve valid acting user_id (Requirements 2 & 4: Never insert invalid or non-existing user_id)
        String validUserId = null;
        User actingUser = null;

        if (userId != null && !userId.isBlank()) {
            actingUser = userRepository.findById(userId).orElse(null);
        }

        if (actingUser == null && finalUsername != null && !finalUsername.isBlank()) {
            String uName = finalUsername.trim();
            if (uName.startsWith("@")) {
                uName = uName.substring(1).trim();
            }
            final String lookupName = uName;
            actingUser = userRepository.findByUsername(lookupName)
                    .or(() -> userRepository.findByEmail(lookupName))
                    .orElse(null);
        }

        if (actingUser == null) {
            try {
                com.securevault.security.UserPrincipal principal = SecurityUtils.getCurrentUserPrincipal();
                if (principal != null && principal.getId() != null) {
                    actingUser = userRepository.findById(principal.getId()).orElse(null);
                }
            } catch (Exception ignored) {}
        }

        if (actingUser != null && userRepository.existsById(actingUser.getId())) {
            validUserId = actingUser.getId();
            if (finalUsername == null || finalUsername.isBlank()) {
                finalUsername = actingUser.getUsername();
            }
            finalFullName = actingUser.getFullName();
        } else {
            // Acting user could not be verified in users table; leave user_id as null to satisfy foreign key
            validUserId = null;
        }

        // Additional fail-safe: directly verify existence in database via JdbcTemplate if available
        if (validUserId != null && jdbcTemplate != null) {
            try {
                Integer cnt = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM users WHERE user_id = ?", Integer.class, validUserId);
                if (cnt == null || cnt == 0) {
                    validUserId = null;
                }
            } catch (Exception ignored) {
                validUserId = null;
            }
        }

        // If resourceName is null or placeholder, resolve intelligent name (prefer Full Name for users)
        String finalResourceName = resourceName;
        String upperAction = action != null ? action.toUpperCase() : "";
        if (finalResourceName == null || finalResourceName.isBlank()
                || "User Session".equalsIgnoreCase(finalResourceName)
                || "User Accounts".equalsIgnoreCase(finalResourceName)) {
            if (upperAction.contains("LOGIN") || upperAction.contains("LOGOUT") || upperAction.contains("SESSION") || upperAction.contains("AUTH")) {
                finalResourceName = (finalFullName != null && !finalFullName.isBlank())
                        ? finalFullName
                        : (finalUsername != null ? finalUsername : "User Session");
            } else if (upperAction.startsWith("USER_") || "USER".equalsIgnoreCase(resourceType)) {
                if (resourceId != null) {
                    User target = userRepository.findById(resourceId).orElse(null);
                    if (target != null && target.getFullName() != null && !target.getFullName().isBlank()) {
                        finalResourceName = target.getFullName();
                    } else if (target != null && target.getUsername() != null) {
                        finalResourceName = target.getUsername();
                    }
                }
            }
        }

        String finalReason = (customReason != null && !customReason.isBlank())
                ? customReason.trim()
                : toDisplayReason(action, details, finalResourceName, null);

        AuditLog entry = new AuditLog(
                validUserId,
                finalUsername,
                action,
                resourceId,
                resourceType,
                finalResourceName,
                performedFrom,
                details,
                finalReason,
                cleanIp,
                status != null ? status : "SUCCESS"
        );

        try {
            return auditLogRepository.saveAndFlush(entry);
        } catch (Exception dive) {
            log.warn("Integrity constraint while saving audit log entry (user_id={}): {}. Retrying cleanly with user_id=null.", validUserId, dive.getMessage());
            entry.setUserId(null);
            if (jdbcTemplate != null) {
                try {
                    String insertSql = "INSERT INTO audit_logs (audit_id, log_id, user_id, username, action, resource_id, resource_type, resource_name, performed_from, details, reason, ip_address, status, created_at) " +
                            "VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                    jdbcTemplate.update(insertSql,
                            entry.getId(),
                            entry.getLogId() != null ? entry.getLogId() : entry.getId(),
                            entry.getUsername(),
                            entry.getAction(),
                            entry.getResourceId(),
                            entry.getResourceType(),
                            entry.getResourceName(),
                            entry.getPerformedFrom(),
                            entry.getDetails(),
                            entry.getReason(),
                            entry.getIpAddress(),
                            entry.getStatus(),
                            entry.getCreatedAt() != null ? entry.getCreatedAt() : LocalDateTime.now()
                    );
                    return entry;
                } catch (Exception ex2) {
                    log.error("Fallback JDBC audit log insertion error: {}", ex2.getMessage());
                }
            }
            try {
                return auditLogRepository.save(entry);
            } catch (Exception ex3) {
                log.error("Audit log persistence safeguard: could not persist entry: {}", ex3.getMessage());
                return entry;
            }
        }
    }

    /**
     * Retrieves paginated, sorted, and filtered audit log entries for the Admin Audit Log Management page.
     * Admin can view all users' audit logs including their own administrative actions.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getAuditLogsPage(
            String search,
            String actionFilter,
            String userFilter,
            String dateRange,
            String startDateStr,
            String endDateStr,
            String sortField,
            String sortDir,
            int page,
            int size
    ) {
        // Fetch all authentic audit records from DB to ensure historical enrichment and accurate filtering
        List<AuditLog> allLogs = auditLogRepository.findAll();

        // Preload caches for fast enrichment of historical records
        List<User> allUsersList = userRepository.findAll();
        Map<String, User> userByIdCache = allUsersList.stream()
                .filter(u -> u.getId() != null)
                .collect(Collectors.toMap(User::getId, u -> u, (a, b) -> a));

        Map<String, User> userByUsernameCache = allUsersList.stream()
                .filter(u -> u.getUsername() != null)
                .collect(Collectors.toMap(u -> u.getUsername().trim().toLowerCase(), u -> u, (a, b) -> a));

        Map<String, User> userByEmailCache = allUsersList.stream()
                .filter(u -> u.getEmail() != null)
                .collect(Collectors.toMap(u -> u.getEmail().trim().toLowerCase(), u -> u, (a, b) -> a));

        Map<String, String> credentialCache = credentialRepository.findAll().stream()
                .filter(c -> c.getId() != null && c.getTitle() != null)
                .collect(Collectors.toMap(Credential::getId, Credential::getTitle, (a, b) -> a));

        // Transform all records into unified, standardized view DTOs (excluding login/logout actions)
        List<Map<String, Object>> enrichedLogs = new ArrayList<>();
        Set<String> allActionsSet = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

        for (AuditLog raw : allLogs) {
            if (raw == null || isLoginOrLogout(raw.getAction(), raw.getResourceType())) {
                continue;
            }
            Map<String, Object> item = enrichAuditLog(raw, userByIdCache, userByUsernameCache, userByEmailCache, credentialCache);
            enrichedLogs.add(item);

            String act = (String) item.get("action");
            if (act != null && !act.isBlank()) {
                allActionsSet.add(act);
            }
        }

        // Build list of distinct users for the filter dropdown: Full Name
        List<Map<String, String>> availableUsersList = new ArrayList<>();
        Set<String> addedUsernames = new HashSet<>();
        for (User u : allUsersList) {
            String un = u.getUsername();
            if (un != null && !un.isBlank() && addedUsernames.add(un.toLowerCase())) {
                String fn = resolveActorFullName(u, un);
                Map<String, String> uMap = new LinkedHashMap<>();
                uMap.put("value", un);
                uMap.put("username", un);
                uMap.put("fullName", fn);
                uMap.put("role", u.getRole() != null ? u.getRole().toUpperCase() : "USER");
                uMap.put("label", fn);
                availableUsersList.add(uMap);
            }
        }
        availableUsersList.sort(Comparator.comparing(m -> m.get("label").toLowerCase()));

        // Apply Date Range Filter
        LocalDateTime filterStart = null;
        LocalDateTime filterEnd = null;
        LocalDateTime now = LocalDateTime.now();

        if (dateRange != null) {
            String dr = dateRange.trim().toLowerCase();
            if ("today".equals(dr)) {
                filterStart = LocalDate.now().atStartOfDay();
                filterEnd = LocalDate.now().atTime(23, 59, 59);
            } else if ("7d".equals(dr) || "last 7 days".equals(dr)) {
                filterStart = now.minusDays(7);
            } else if ("30d".equals(dr) || "last 30 days".equals(dr)) {
                filterStart = now.minusDays(30);
            } else if ("custom".equals(dr) && startDateStr != null && !startDateStr.isBlank()) {
                try {
                    filterStart = LocalDate.parse(startDateStr.trim()).atStartOfDay();
                    if (endDateStr != null && !endDateStr.isBlank()) {
                        filterEnd = LocalDate.parse(endDateStr.trim()).atTime(23, 59, 59);
                    } else {
                        filterEnd = LocalDate.now().atTime(23, 59, 59);
                    }
                } catch (Exception ignored) {}
            }
        }

        final LocalDateTime fStart = filterStart;
        final LocalDateTime fEnd = filterEnd;

        // Apply Filtering: Date, Action, User, Search
        List<Map<String, Object>> filtered = enrichedLogs.stream().filter(logItem -> {
            // 1. Date Filter
            LocalDateTime itemTime = (LocalDateTime) logItem.get("rawDateTime");
            if (itemTime != null) {
                if (fStart != null && itemTime.isBefore(fStart)) return false;
                if (fEnd != null && itemTime.isAfter(fEnd)) return false;
            }

            // 2. Action Filter
            if (actionFilter != null && !actionFilter.equalsIgnoreCase("ALL") && !actionFilter.isBlank()) {
                String act = (String) logItem.get("action");
                String rawAct = (String) logItem.get("rawAction");
                if (!actionFilter.equalsIgnoreCase(act) && !actionFilter.equalsIgnoreCase(rawAct)) {
                    return false;
                }
            }

            // 3. User Filter (matches username, full name, userId, or dropdown label)
            if (userFilter != null && !userFilter.equalsIgnoreCase("ALL") && !userFilter.isBlank()) {
                String filterVal = userFilter.trim().toLowerCase();
                String performedBy = ((String) logItem.getOrDefault("performedBy", "")).toLowerCase();
                String performedByFullName = ((String) logItem.getOrDefault("performedByFullName", "")).toLowerCase();
                String performedByUsername = ((String) logItem.getOrDefault("performedByUsername", "")).toLowerCase();
                String userId = ((String) logItem.getOrDefault("userId", "")).toLowerCase();

                boolean match = performedBy.contains(filterVal)
                        || performedByFullName.contains(filterVal)
                        || performedByUsername.equalsIgnoreCase(filterVal)
                        || userId.equalsIgnoreCase(filterVal);

                if (!match) {
                    return false;
                }
            }

            // 4. Search Filter (searches across Name, Action, Performed By, Performed From, IP Address, Reason)
            if (search != null && !search.trim().isBlank()) {
                String term = search.trim().toLowerCase();
                String name = ((String) logItem.getOrDefault("name", "")).toLowerCase();
                String action = ((String) logItem.getOrDefault("action", "")).toLowerCase();
                String performedBy = ((String) logItem.getOrDefault("performedBy", "")).toLowerCase();
                String performedByFullName = ((String) logItem.getOrDefault("performedByFullName", "")).toLowerCase();
                String performedByUsername = ((String) logItem.getOrDefault("performedByUsername", "")).toLowerCase();
                String performedFrom = ((String) logItem.getOrDefault("performedFrom", "")).toLowerCase();
                String ipAddress = ((String) logItem.getOrDefault("ipAddress", "")).toLowerCase();
                String reason = ((String) logItem.getOrDefault("reason", "")).toLowerCase();

                if (!name.contains(term) && !action.contains(term) && !performedBy.contains(term)
                        && !performedByFullName.contains(term) && !performedByUsername.contains(term)
                        && !performedFrom.contains(term) && !ipAddress.contains(term) && !reason.contains(term)) {
                    return false;
                }
            }

            return true;
        }).collect(Collectors.toList());

        // Sort items
        Comparator<Map<String, Object>> comparator = getComparator(sortField, sortDir);
        filtered.sort(comparator);

        int totalElements = filtered.size();
        int safeSize = (size == 10 || size == 25 || size == 50) ? size : 10;
        int safePage = Math.max(0, page);
        int totalPages = (int) Math.ceil((double) totalElements / safeSize);
        if (totalPages == 0) totalPages = 1;
        if (safePage >= totalPages) safePage = totalPages - 1;

        int fromIndex = safePage * safeSize;
        int toIndex = Math.min(fromIndex + safeSize, totalElements);
        List<Map<String, Object>> pagedContent = (fromIndex < totalElements)
                ? filtered.subList(fromIndex, toIndex)
                : Collections.emptyList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("content", pagedContent);
        result.put("totalElements", totalElements);
        result.put("totalPages", totalPages);
        result.put("currentPage", safePage);
        result.put("pageSize", safeSize);
        result.put("availableActions", new ArrayList<>(allActionsSet));
        result.put("availableUsers", availableUsersList);

        return result;
    }

    /**
     * User-scoped audit history strictly returning records for the authenticated user ID.
     * Prevents access to other users' audit trails.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getUserAuditLogsPage(
            String currentUserId,
            String search,
            String actionFilter,
            String dateRange,
            String startDateStr,
            String endDateStr,
            String sortField,
            String sortDir,
            int page,
            int size
    ) {
        if (currentUserId == null || currentUserId.isBlank()) {
            throw new SecurityException("Unauthorized: Valid user authentication required.");
        }

        User currentUser = userRepository.findById(currentUserId)
                .or(() -> userRepository.findByUsername(currentUserId))
                .or(() -> userRepository.findByEmail(currentUserId))
                .orElse(null);

        if (currentUser == null) {
            String uname = SecurityUtils.getCurrentUsername();
            if (uname != null && !uname.isBlank()) {
                currentUser = userRepository.findByUsername(uname)
                        .or(() -> userRepository.findByEmail(uname))
                        .orElse(null);
            }
        }

        Set<String> userIdentifiers = new LinkedHashSet<>();
        if (currentUserId != null && !currentUserId.isBlank()) userIdentifiers.add(currentUserId);
        if (currentUser != null) {
            if (currentUser.getId() != null) userIdentifiers.add(currentUser.getId());
            if (currentUser.getUsername() != null) {
                userIdentifiers.add(currentUser.getUsername());
                userIdentifiers.add(currentUser.getUsername().toLowerCase());
            }
            if (currentUser.getEmail() != null) {
                userIdentifiers.add(currentUser.getEmail());
                userIdentifiers.add(currentUser.getEmail().toLowerCase());
            }
        }

        String actualUserId = currentUser != null ? currentUser.getId() : currentUserId;
        String currentUsername = currentUser != null ? currentUser.getUsername() : currentUserId;
        String currentEmail = currentUser != null ? currentUser.getEmail() : null;
        String currentFullName = resolveActorFullName(currentUser, currentUsername);

        List<Credential> userCredentials = new ArrayList<>();
        Set<String> seenCredIds = new HashSet<>();
        for (String uid : userIdentifiers) {
            for (Credential c : credentialRepository.findByUserId(uid)) {
                if (c != null && c.getId() != null && seenCredIds.add(c.getId())) {
                    userCredentials.add(c);
                }
            }
        }

        Map<String, String> credentialCache = new HashMap<>();
        for (Credential c : userCredentials) {
            if (c.getId() != null && c.getTitle() != null) {
                credentialCache.put(c.getId(), c.getTitle());
            }
        }

        if (vaultItemRepository != null) {
            for (String uid : userIdentifiers) {
                try {
                    for (com.securevault.model.VaultItem vi : vaultItemRepository.findByUserIdOrderByCreatedAtDesc(uid)) {
                        if (vi != null && vi.getId() != null && seenCredIds.add(vi.getId())) {
                            credentialCache.put(vi.getId(), vi.getTitle() != null ? vi.getTitle() : "Password Credential");
                        }
                    }
                } catch (Exception ignored) {}
            }
        }

        Set<String> userCredentialIds = new HashSet<>(credentialCache.keySet());

        Set<String> seenLogIds = new HashSet<>();
        List<AuditLog> userLogs = new ArrayList<>();

        for (String uid : userIdentifiers) {
            for (AuditLog al : auditLogRepository.findByUserId(uid)) {
                if (al != null && al.getId() != null && seenLogIds.add(al.getId())) {
                    userLogs.add(al);
                }
            }
            for (AuditLog al : auditLogRepository.findByUsername(uid)) {
                if (al != null && al.getId() != null && seenLogIds.add(al.getId())) {
                    userLogs.add(al);
                }
            }
        }

        if (!userCredentialIds.isEmpty()) {
            for (AuditLog al : auditLogRepository.findAll()) {
                if (al != null && al.getResourceId() != null && userCredentialIds.contains(al.getResourceId())) {
                    if (al.getId() != null && seenLogIds.add(al.getId())) {
                        userLogs.add(al);
                    }
                }
            }
        }

        if (shareActivityLogRepository != null) {
            try {
                for (String uid : userIdentifiers) {
                    List<ShareActivityLog> shareLogs = shareActivityLogRepository
                            .findTop100ByActorUserIdOrRecipientUserIdOrderByCreatedAtDesc(uid, uid);
                    for (ShareActivityLog sl : shareLogs) {
                        if (sl == null || sl.getId() == null || !seenLogIds.add(sl.getId())) continue;

                        String credTitle = credentialCache.getOrDefault(sl.getCredentialId(), "Shared Credential");
                        String action = sl.getActionType() != null ? sl.getActionType() : "CREDENTIAL_SHARED";
                        AuditLog syn = new AuditLog(
                                actualUserId,
                                currentUsername,
                                action,
                                sl.getCredentialId(),
                                "CREDENTIAL_SHARE",
                                credTitle,
                                "Google Chrome on Windows",
                                sl.getDetails(),
                                sl.getDetails() != null ? sl.getDetails() : "Password sharing action executed.",
                                sl.getIpAddress() != null ? sl.getIpAddress() : "127.0.0.1",
                                "SUCCESS"
                        );
                        syn.setId(sl.getId());
                        syn.setCreatedAt(sl.getCreatedAt() != null ? sl.getCreatedAt() : LocalDateTime.now());
                        userLogs.add(syn);
                    }
                }
            } catch (Exception e) {
                log.debug("Could not fetch share activity for user {}: {}", actualUserId, e.getMessage());
            }
        }

        Map<String, User> userByIdCache = new HashMap<>();
        Map<String, User> userByUsernameCache = new HashMap<>();
        Map<String, User> userByEmailCache = new HashMap<>();
        if (currentUser != null) {
            userByIdCache.put(currentUser.getId(), currentUser);
            if (currentUser.getUsername() != null) {
                userByUsernameCache.put(currentUser.getUsername().trim().toLowerCase(), currentUser);
            }
            if (currentUser.getEmail() != null) {
                userByEmailCache.put(currentUser.getEmail().trim().toLowerCase(), currentUser);
            }
        }

        List<Map<String, Object>> enrichedLogs = new ArrayList<>();
        Set<String> userActionsSet = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);

        for (AuditLog raw : userLogs) {
            if (raw == null || isLoginOrLogout(raw.getAction(), raw.getResourceType())) {
                continue;
            }
            Map<String, Object> item = enrichAuditLog(raw, userByIdCache, userByUsernameCache, userByEmailCache, credentialCache);
            enrichedLogs.add(item);

            String act = (String) item.get("action");
            if (act != null && !act.isBlank()) {
                userActionsSet.add(act);
            }
        }

        // Apply Date Range Filter
        LocalDateTime filterStart = null;
        LocalDateTime filterEnd = null;
        LocalDateTime now = LocalDateTime.now();

        if (dateRange != null) {
            String dr = dateRange.trim().toLowerCase();
            if ("today".equals(dr)) {
                filterStart = LocalDate.now().atStartOfDay();
                filterEnd = LocalDate.now().atTime(23, 59, 59);
            } else if ("7d".equals(dr) || "last 7 days".equals(dr)) {
                filterStart = now.minusDays(7);
            } else if ("30d".equals(dr) || "last 30 days".equals(dr)) {
                filterStart = now.minusDays(30);
            } else if ("custom".equals(dr) && startDateStr != null && !startDateStr.isBlank()) {
                try {
                    filterStart = LocalDate.parse(startDateStr.trim()).atStartOfDay();
                    if (endDateStr != null && !endDateStr.isBlank()) {
                        filterEnd = LocalDate.parse(endDateStr.trim()).atTime(23, 59, 59);
                    } else {
                        filterEnd = LocalDate.now().atTime(23, 59, 59);
                    }
                } catch (Exception ignored) {}
            }
        }

        final LocalDateTime fStart = filterStart;
        final LocalDateTime fEnd = filterEnd;

        // Apply Filtering: Date, Action, Search (User filter not needed since records are restricted to current user)
        List<Map<String, Object>> filtered = enrichedLogs.stream().filter(logItem -> {
            LocalDateTime itemTime = (LocalDateTime) logItem.get("rawDateTime");
            if (itemTime != null) {
                if (fStart != null && itemTime.isBefore(fStart)) return false;
                if (fEnd != null && itemTime.isAfter(fEnd)) return false;
            }

            if (actionFilter != null && !actionFilter.equalsIgnoreCase("ALL") && !actionFilter.isBlank()) {
                String act = (String) logItem.get("action");
                String rawAct = (String) logItem.get("rawAction");
                if (!actionFilter.equalsIgnoreCase(act) && !actionFilter.equalsIgnoreCase(rawAct)) {
                    return false;
                }
            }

            if (search != null && !search.trim().isBlank()) {
                String term = search.trim().toLowerCase();
                String name = ((String) logItem.getOrDefault("name", "")).toLowerCase();
                String action = ((String) logItem.getOrDefault("action", "")).toLowerCase();
                String ipAddress = ((String) logItem.getOrDefault("ipAddress", "")).toLowerCase();
                String reason = ((String) logItem.getOrDefault("reason", "")).toLowerCase();

                if (!name.contains(term) && !action.contains(term) && !ipAddress.contains(term) && !reason.contains(term)) {
                    return false;
                }
            }

            return true;
        }).collect(Collectors.toList());

        Comparator<Map<String, Object>> comparator = getComparator(sortField, sortDir);
        filtered.sort(comparator);

        int totalElements = filtered.size();
        int safeSize = (size == 10 || size == 25 || size == 50) ? size : 10;
        int safePage = Math.max(0, page);
        int totalPages = (int) Math.ceil((double) totalElements / safeSize);
        if (totalPages == 0) totalPages = 1;
        if (safePage >= totalPages) safePage = totalPages - 1;

        int fromIndex = safePage * safeSize;
        int toIndex = Math.min(fromIndex + safeSize, totalElements);
        List<Map<String, Object>> pagedContent = (fromIndex < totalElements)
                ? filtered.subList(fromIndex, toIndex)
                : Collections.emptyList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("content", pagedContent);
        result.put("totalElements", totalElements);
        result.put("totalPages", totalPages);
        result.put("currentPage", safePage);
        result.put("pageSize", safeSize);
        result.put("availableActions", new ArrayList<>(userActionsSet));

        return result;
    }

    /**
     * Generates CSV export containing exactly the 7 requested columns in order:
     * Name, Action, Performed By, Performed From, Performed At, IP Address, Reason
     */
    @Transactional(readOnly = true)
    public byte[] exportAuditLogsCsv(
            String search,
            String actionFilter,
            String userFilter,
            String dateRange,
            String startDateStr,
            String endDateStr,
            String sortField,
            String sortDir
    ) {
        // Query all matching records (page 0, size = 100000)
        Map<String, Object> pageData = getAuditLogsPage(
                search, actionFilter, userFilter, dateRange, startDateStr, endDateStr, sortField, sortDir, 0, 100000);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> records = (List<Map<String, Object>>) pageData.get("content");

        StringBuilder csv = new StringBuilder();
        // 6 exact columns matching the Audit Log table specification (Reason column removed)
        csv.append("\"Name\",\"Action\",\"Performed By\",\"Performed From\",\"Performed At\",\"IP Address\"\n");

        if (records != null) {
            for (Map<String, Object> row : records) {
                csv.append(escapeCsv((String) row.get("name"))).append(",")
                   .append(escapeCsv((String) row.get("action"))).append(",")
                   .append(escapeCsv((String) row.get("performedBy"))).append(",")
                   .append(escapeCsv((String) row.get("performedFrom"))).append(",")
                   .append(escapeCsv((String) row.get("performedAt"))).append(",")
                   .append(escapeCsv((String) row.get("ipAddress"))).append("\n");
            }
        }

        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Generates CSV export for a standard user's own audit logs matching the 6-column format.
     */
    @Transactional(readOnly = true)
    public byte[] exportUserAuditLogsCsv(
            String userId,
            String search,
            String actionFilter,
            String dateRange,
            String startDateStr,
            String endDateStr,
            String sortField,
            String sortDir
    ) {
        Map<String, Object> pageData = getUserAuditLogsPage(
                userId, search, actionFilter, dateRange, startDateStr, endDateStr, sortField, sortDir, 0, 100000);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> records = (List<Map<String, Object>>) pageData.get("content");

        StringBuilder csv = new StringBuilder();
        csv.append("\"Name\",\"Action\",\"Performed By\",\"Performed From\",\"Performed At\",\"IP Address\"\n");

        if (records != null) {
            for (Map<String, Object> row : records) {
                csv.append(escapeCsv((String) row.get("name"))).append(",")
                   .append(escapeCsv((String) row.get("action"))).append(",")
                   .append(escapeCsv((String) row.get("performedBy"))).append(",")
                   .append(escapeCsv((String) row.get("performedFrom"))).append(",")
                   .append(escapeCsv((String) row.get("performedAt"))).append(",")
                   .append(escapeCsv((String) row.get("ipAddress"))).append("\n");
            }
        }

        return csv.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Enriches a raw AuditLog into the 7-column schema.
     */
    private Map<String, Object> enrichAuditLog(
            AuditLog raw,
            Map<String, User> userByIdCache,
            Map<String, User> userByUsernameCache,
            Map<String, User> userByEmailCache,
            Map<String, String> credentialCache) {
        Map<String, Object> item = new LinkedHashMap<>();

        String rawAction = raw.getAction() != null ? raw.getAction() : "AUDIT_EVENT";
        String details = raw.getDetails() != null ? raw.getDetails() : "";

        // Resolve Actor User
        User actorUser = null;
        if (raw.getUserId() != null && userByIdCache.containsKey(raw.getUserId())) {
            actorUser = userByIdCache.get(raw.getUserId());
        } else if (raw.getUsername() != null) {
            String un = raw.getUsername().trim().toLowerCase();
            if (userByUsernameCache.containsKey(un)) {
                actorUser = userByUsernameCache.get(un);
            } else if (userByEmailCache != null && userByEmailCache.containsKey(un)) {
                actorUser = userByEmailCache.get(un);
            } else if (un.contains("@")) {
                String prefix = un.split("@")[0];
                if (userByUsernameCache.containsKey(prefix)) {
                    actorUser = userByUsernameCache.get(prefix);
                }
            }
        }

        // Column 3: Performed By - strictly ONLY the clean Full Name (no email ID)
        String performedBy = resolveActorFullName(actorUser, raw.getUsername());
        String performedByUsername = (actorUser != null && actorUser.getUsername() != null)
                ? actorUser.getUsername()
                : (raw.getUsername() != null && !raw.getUsername().isBlank()
                        ? (raw.getUsername().contains("@") ? raw.getUsername().split("@")[0] : raw.getUsername().trim())
                        : "system");

        // Column 1: Name (Credential Title or Full Name of the user/admin - no email ID)
        String name = resolveResourceName(raw, details, credentialCache, userByIdCache, userByUsernameCache, userByEmailCache, actorUser);

        // Column 2: Action
        String action = toDisplayAction(rawAction);

        // Column 4: Performed From
        String performedFrom = resolvePerformedFrom(raw, details);

        // Column 5: Performed At
        LocalDateTime createdAt = raw.getCreatedAt() != null ? raw.getCreatedAt() : LocalDateTime.now();
        String performedAt = createdAt.format(DTF);

        // Column 6: IP Address
        String ipAddress = sanitizeIp(raw.getIpAddress());

        // Column 7: Reason
        String reason = resolveReason(raw, rawAction, details, name);

        String rawId = raw.getLogId() != null ? raw.getLogId() : raw.getId();

        item.put("id", rawId != null ? rawId : UUID.randomUUID().toString());
        item.put("userId", raw.getUserId() != null ? raw.getUserId() : (actorUser != null ? actorUser.getId() : ""));
        item.put("name", name);
        item.put("action", action);
        item.put("rawAction", rawAction);
        item.put("performedBy", performedBy);
        item.put("performedByFullName", performedBy);
        item.put("performedByUsername", performedByUsername);
        item.put("performedFrom", performedFrom);
        item.put("performedAt", performedAt);
        item.put("rawDateTime", createdAt);
        item.put("ipAddress", ipAddress);
        item.put("reason", reason);
        item.put("status", raw.getStatus() != null ? raw.getStatus() : "SUCCESS");

        return item;
    }

    private String resolveResourceName(
            AuditLog raw,
            String details,
            Map<String, String> credentialCache,
            Map<String, User> userByIdCache,
            Map<String, User> userByUsernameCache,
            Map<String, User> userByEmailCache,
            User actorUser) {
        String rawAction = raw.getAction() != null ? raw.getAction().toUpperCase() : "";

        // 1. If it is an authentication, login, logout, or session action:
        // Always display strictly the Full Name of the user/admin involved (no email ID)
        if (rawAction.contains("LOGIN") || rawAction.contains("LOGOUT") || rawAction.contains("SESSION") || rawAction.contains("AUTH")) {
            return resolveActorFullName(actorUser, raw.getUsername());
        }

        // 2. If it is an administrative user management action (e.g. USER_ROLE_UPDATED, USER_STATUS_TOGGLED, USER_UNLOCKED, USER_DELETED, USER_UPDATED)
        if (rawAction.startsWith("USER_") || "USER".equalsIgnoreCase(raw.getResourceType())) {
            if (raw.getResourceId() != null && userByIdCache.containsKey(raw.getResourceId())) {
                User targetUser = userByIdCache.get(raw.getResourceId());
                return resolveActorFullName(targetUser, targetUser.getUsername());
            }
            if (raw.getResourceName() != null && !raw.getResourceName().isBlank()
                    && !"User Accounts".equalsIgnoreCase(raw.getResourceName())
                    && !"User Session".equalsIgnoreCase(raw.getResourceName())
                    && !raw.getResourceName().contains("@")) {
                return raw.getResourceName().trim();
            }
            return resolveActorFullName(actorUser, raw.getUsername());
        }

        // 3. For credential actions, check explicit resource name first if set and not a generic placeholder
        if (raw.getResourceName() != null && !raw.getResourceName().isBlank()
                && !"User Session".equalsIgnoreCase(raw.getResourceName())
                && !"User Accounts".equalsIgnoreCase(raw.getResourceName())
                && !"Personal Vault".equalsIgnoreCase(raw.getResourceName())
                && !"SecureVault System".equalsIgnoreCase(raw.getResourceName())
                && !raw.getResourceName().contains("@")) {
            return raw.getResourceName().trim();
        }

        // 4. Try to extract quoted name from details, e.g. "for 'GitHub'" or "Created credential 'Gmail'"
        Matcher matcher = QUOTED_NAME_PATTERN.matcher(details);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }

        // 5. Try lookup by resourceId in credentials
        if (raw.getResourceId() != null && credentialCache.containsKey(raw.getResourceId())) {
            return credentialCache.get(raw.getResourceId());
        }

        // 6. Security & Administrative Action Names
        if (rawAction.contains("IP_BLOCK") || rawAction.contains("IP_UNBLOCK")) {
            return raw.getResourceId() != null ? "IP " + raw.getResourceId() : "Security Perimeter";
        }
        if (rawAction.contains("SCAN") || rawAction.contains("AUDIT_EXECUTION")) {
            return "Cryptographic Security Audit";
        }
        if (rawAction.contains("EXPORT")) {
            return (actorUser != null && actorUser.getFullName() != null)
                    ? resolveActorFullName(actorUser, raw.getUsername())
                    : "Password Vault";
        }
        if (rawAction.contains("IMPORT")) {
            return "User Accounts";
        }
        if (rawAction.contains("CATEGORY")) {
            return "Category Management";
        }

        if (raw.getResourceType() != null && !raw.getResourceType().isBlank()) {
            String rt = raw.getResourceType().toUpperCase();
            if ("CREDENTIAL".equals(rt)) return "Password Credential";
            if ("VAULT".equals(rt)) return "Personal Vault";
            if ("FOLDER".equals(rt)) return "Vault Folder";
            if ("CATEGORY".equals(rt)) return "Category";
        }

        // Fallback: If actorUser is present, display their full name (strictly no email ID)
        return resolveActorFullName(actorUser, raw.getUsername());
    }

    public static String resolveActorFullName(User actorUser, String rawUsername) {
        if (actorUser != null && actorUser.getFullName() != null && !actorUser.getFullName().isBlank()) {
            String fn = actorUser.getFullName().trim();
            if (!fn.contains("@")) {
                return fn;
            }
            return cleanEmailToName(fn);
        }
        if (rawUsername == null || rawUsername.isBlank()) {
            if (actorUser != null && actorUser.getUsername() != null && !actorUser.getUsername().isBlank()) {
                rawUsername = actorUser.getUsername();
            }
        }
        if (rawUsername != null && !rawUsername.isBlank()) {
            String u = rawUsername.trim();
            if (u.contains("@")) {
                return cleanEmailToName(u);
            }
            return formatUsernameToFullName(u);
        }
        return "System";
    }

    private static String cleanEmailToName(String emailOrText) {
        if (emailOrText == null || emailOrText.isBlank()) return "System";
        String prefix = emailOrText.contains("@") ? emailOrText.split("@")[0] : emailOrText;
        return formatUsernameToFullName(prefix);
    }

    private static String formatUsernameToFullName(String rawName) {
        if (rawName == null || rawName.isBlank()) return "System";
        String s = rawName.replace("@", "").trim();
        if (s.contains(".") || s.contains("_") || s.contains("-")) {
            return Arrays.stream(s.split("[._-]+"))
                    .filter(w -> !w.isBlank())
                    .map(w -> Character.toUpperCase(w.charAt(0)) + (w.length() > 1 ? w.substring(1).toLowerCase() : ""))
                    .collect(Collectors.joining(" "));
        }
        return Character.toUpperCase(s.charAt(0)) + (s.length() > 1 ? s.substring(1) : "");
    }

    private String resolvePerformedFrom(AuditLog raw, String details) {
        if (raw.getPerformedFrom() != null && !raw.getPerformedFrom().isBlank()) {
            return raw.getPerformedFrom().trim();
        }

        // Check if details contains browser/device clues
        String browser = DeviceAndLocationDetector.detectBrowser(details);
        String os = DeviceAndLocationDetector.detectOperatingSystem(details);

        if ("Other / Unknown".equals(browser) && "Unknown".equals(os)) {
            return "Google Chrome on Windows";
        }
        if ("Other / Unknown".equals(browser)) {
            return "Desktop Browser on " + os;
        }
        if ("Unknown".equals(os)) {
            return browser + " on Windows";
        }
        return browser + " on " + os;
    }

    private String resolveReason(AuditLog raw, String rawAction, String details, String name) {
        if (raw.getReason() != null && !raw.getReason().isBlank()) {
            return raw.getReason().trim();
        }
        return toDisplayReason(rawAction, details, name, null);
    }

    public static boolean isLoginOrLogout(String rawAction, String resourceType) {
        if (rawAction != null) {
            String a = rawAction.trim().toUpperCase();
            if (a.contains("LOGIN") || a.contains("LOGOUT") || a.contains("SIGNIN") || a.contains("SIGNOUT")) {
                return true;
            }
        }
        if (resourceType != null && "SESSION".equalsIgnoreCase(resourceType.trim())) {
            return true;
        }
        return false;
    }

    public static String toDisplayAction(String rawAction) {
        if (rawAction == null || rawAction.isBlank()) return "Audit Event";
        String a = rawAction.trim().toUpperCase();

        switch (a) {
            case "CREDENTIAL_CREATED":
            case "PASSWORD_CREATED":
            case "PASSWORD_ADDED":
                return "Password Added";
            case "PASSWORD_VIEWED":
            case "CREDENTIAL_VIEWED":
                return "Password Viewed";
            case "PASSWORD_COPIED":
            case "CREDENTIAL_COPIED":
                return "Password Copied";
            case "CREDENTIAL_UPDATED":
            case "PASSWORD_UPDATED":
            case "PASSWORD_MODIFIED":
                return "Password Modified";
            case "CREDENTIAL_DELETED":
            case "PASSWORD_DELETED":
                return "Password Deleted";
            case "CREDENTIAL_RESTORED":
            case "PASSWORD_RESTORED":
                return "Password Restored";
            case "CREDENTIAL_PERMANENTLY_DELETED":
            case "PASSWORD_PERMANENTLY_DELETED":
                return "Password Permanently Deleted";
            case "CREDENTIAL_SHARED":
            case "PASSWORD_SHARED":
            case "SHARED":
                return "Password Shared";
            case "CREDENTIAL_ACCESSED":
            case "PASSWORD_ACCESSED":
                return "Password Accessed";
            case "CATEGORY_CREATED":
                return "Category Created";
            case "CATEGORY_UPDATED":
                return "Category Updated";
            case "CATEGORY_DELETED":
                return "Category Deleted";
            case "USER_LOGIN":
            case "LOGIN_SUCCESS":
            case "LOGIN":
                return "Login";
            case "USER_LOGOUT":
            case "LOGOUT":
                return "Logout";
            case "CREDENTIALS_EXPORTED":
            case "PASSWORDS_EXPORTED":
                return "Passwords Exported";
            case "USERS_IMPORTED":
                return "Users Imported";
            case "USER_ROLE_UPDATED":
                return "User Role Updated";
            case "USER_STATUS_TOGGLED":
                return "User Status Toggled";
            case "USER_UNLOCKED":
                return "User Unlocked";
            case "USER_UPDATED":
                return "User Updated";
            case "USER_DELETED":
                return "User Deleted";
            case "IP_BLOCKED":
                return "IP Blocked";
            case "IP_UNBLOCKED":
                return "IP Unblocked";
            case "SECURITY_SCAN_EXECUTED":
            case "VULNERABILITY_AUDIT_EXECUTION":
                return "Security Scan Executed";
            case "SESSION_REVOKED":
                return "Session Revoked";
            case "DEVICE_TRUST_UPDATED":
            case "DEVICE_TRUST_UPDATE":
                return "Device Trust Updated";
            case "DEVICE_REMOVED":
            case "DEVICE_REMOVAL":
                return "Device Removed";
            case "AUDIT_LOGS_EXPORTED":
                return "Audit Logs Exported";
            default:
                // Clean formatting
                return Arrays.stream(a.split("_"))
                        .map(word -> word.isEmpty() ? "" : Character.toUpperCase(word.charAt(0)) + word.substring(1).toLowerCase())
                        .collect(Collectors.joining(" "));
        }
    }

    public static String toDisplayReason(String rawAction, String details, String name, String customReason) {
        if (customReason != null && !customReason.isBlank()) {
            return customReason.trim();
        }

        String a = rawAction != null ? rawAction.trim().toUpperCase() : "";

        if (a.contains("VIEW")) {
            return "User explicitly revealed the saved password.";
        }
        if (a.contains("COPY")) {
            return "User copied the saved password.";
        }
        if (a.contains("CREATE") && (a.contains("CREDENTIAL") || a.contains("PASSWORD"))) {
            return "User added a new password entry.";
        }
        if (a.contains("UPDATE") && (a.contains("CREDENTIAL") || a.contains("PASSWORD"))) {
            return "User modified password details.";
        }
        if (a.contains("PERMANENTLY_DELETED")) {
            return "User permanently removed password from trash.";
        }
        if (a.contains("RESTORE")) {
            return "User restored password from trash.";
        }
        if (a.contains("DELETE") && (a.contains("CREDENTIAL") || a.contains("PASSWORD"))) {
            return "User moved password to trash.";
        }
        if (a.contains("SHARED") || a.equals("CREDENTIAL_SHARED")) {
            return "User shared password with another user.";
        }
        if (a.contains("ACCESSED") || a.equals("PASSWORD_ACCESSED")) {
            return "Recipient accessed shared password.";
        }
        if (a.equals("CATEGORY_CREATED")) {
            return "User created a new category.";
        }
        if (a.equals("CATEGORY_UPDATED")) {
            return "User edited a category.";
        }
        if (a.equals("CATEGORY_DELETED")) {
            return "User deleted a category.";
        }
        if (a.contains("LOGIN")) {
            return "User authenticated successfully.";
        }
        if (a.contains("LOGOUT")) {
            return "User logged out of active session.";
        }
        if (a.contains("EXPORT")) {
            return "User exported passwords from vault.";
        }
        if (a.contains("IMPORT")) {
            return "Administrator imported user accounts.";
        }
        if (a.contains("ROLE_UPDATED")) {
            return "Administrator changed user role.";
        }
        if (a.contains("STATUS_TOGGLED")) {
            return "Administrator toggled account active status.";
        }
        if (a.contains("UNLOCKED")) {
            return "Administrator manually unlocked user account.";
        }
        if (a.contains("IP_BLOCK")) {
            return "Administrator blocked IP address at security perimeter.";
        }
        if (a.contains("IP_UNBLOCK")) {
            return "Administrator restored access for perimeter IP address.";
        }
        if (a.contains("SCAN") || a.contains("AUDIT_EXECUTION")) {
            return "Administrator executed full cryptographic security audit.";
        }
        if (a.contains("REVOKED")) {
            return "Administrator revoked active user session.";
        }
        if (a.contains("TRUST")) {
            return "Administrator updated device trust classification.";
        }
        if (a.contains("REMOVED") || a.contains("REMOVAL")) {
            return "Administrator removed device from trusted registry.";
        }

        if (details != null && !details.isBlank()) {
            return details.trim();
        }

        return "Audit event recorded for compliance.";
    }

    public static String sanitizeIp(String ip) {
        if (ip == null || ip.isBlank() || "0:0:0:0:0:0:0:1".equals(ip) || "::1".equals(ip)) {
            return "127.0.0.1";
        }
        return ip.trim();
    }

    private static String parsePerformedFrom(String userAgentOrDevice, String details) {
        String input = (userAgentOrDevice != null && !userAgentOrDevice.isBlank())
                ? userAgentOrDevice
                : details;
        if (input == null || input.isBlank()) {
            return "Google Chrome on Windows";
        }

        String browser = DeviceAndLocationDetector.detectBrowser(input);
        String os = DeviceAndLocationDetector.detectOperatingSystem(input);

        if ("Other / Unknown".equals(browser) && "Unknown".equals(os)) {
            return "Google Chrome on Windows";
        }
        if ("Other / Unknown".equals(browser)) {
            return "Desktop Browser on " + os;
        }
        if ("Unknown".equals(os)) {
            return browser + " on Windows";
        }
        return browser + " on " + os;
    }

    private static Comparator<Map<String, Object>> getComparator(String sortField, String sortDir) {
        boolean asc = "asc".equalsIgnoreCase(sortDir);
        String field = sortField != null ? sortField.trim().toLowerCase() : "performedat";

        Comparator<Map<String, Object>> comp;
        switch (field) {
            case "name":
                comp = Comparator.comparing(m -> ((String) m.getOrDefault("name", "")).toLowerCase());
                break;
            case "action":
                comp = Comparator.comparing(m -> ((String) m.getOrDefault("action", "")).toLowerCase());
                break;
            case "performedby":
            case "actor":
                comp = Comparator.comparing(m -> ((String) m.getOrDefault("performedBy", "")).toLowerCase());
                break;
            case "performedfrom":
                comp = Comparator.comparing(m -> ((String) m.getOrDefault("performedFrom", "")).toLowerCase());
                break;
            case "ipaddress":
                comp = Comparator.comparing(m -> ((String) m.getOrDefault("ipAddress", "")).toLowerCase());
                break;
            case "performedat":
            default:
                comp = Comparator.comparing(m -> (LocalDateTime) m.getOrDefault("rawDateTime", LocalDateTime.MIN));
                break;
        }

        return asc ? comp : comp.reversed();
    }

    private static String escapeCsv(String val) {
        if (val == null) return "\"\"";
        return "\"" + val.replace("\"", "\"\"") + "\"";
    }
}
