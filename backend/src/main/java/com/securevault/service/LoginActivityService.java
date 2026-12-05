package com.securevault.service;

import com.securevault.dto.LoginActivityDto;
import com.securevault.model.LoginActivity;
import com.securevault.model.SecurityEvent;
import com.securevault.model.User;
import com.securevault.model.UserSession;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.SessionRepository;
import com.securevault.repository.UserRepository;
import com.securevault.util.BrowserDetector;
import jakarta.annotation.PostConstruct;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class LoginActivityService {

    private final LoginActivityRepository loginActivityRepository;
    private final SecurityEventRepository securityEventRepository;
    private final UserRepository userRepository;
    private final GeoLocationService geoLocationService;
    private final SessionRepository sessionRepository;

    public LoginActivityService(LoginActivityRepository loginActivityRepository,
                                SecurityEventRepository securityEventRepository,
                                UserRepository userRepository,
                                GeoLocationService geoLocationService,
                                SessionRepository sessionRepository) {
        this.loginActivityRepository = loginActivityRepository;
        this.securityEventRepository = securityEventRepository;
        this.userRepository = userRepository;
        this.geoLocationService = geoLocationService;
        this.sessionRepository = sessionRepository;
    }

    @PostConstruct
    public void initHistoricalRecords() {
        try {
            if (loginActivityRepository.count() == 0) {
                // Migrate real historical login attempts from security_events
                List<SecurityEvent> events = securityEventRepository.findByEventTypeOrderByEventTimestampDesc("LOGIN_SUCCESS");
                events.addAll(securityEventRepository.findByEventTypeOrderByEventTimestampDesc("LOGIN_FAILURE"));

                List<LoginActivity> records = new ArrayList<>();
                for (SecurityEvent ev : events) {
                    String username = ev.getUserId();
                    String email = null;
                    String fullName = username;
                    if (username != null) {
                        Optional<User> uOpt = userRepository.findByUsername(username);
                        if (uOpt.isPresent()) {
                            email = uOpt.get().getEmail();
                            fullName = uOpt.get().getFullName() != null ? uOpt.get().getFullName() : username;
                        } else if (username.contains("@")) {
                            email = username;
                        }
                    }

                    String browser = BrowserDetector.detectBrowser(ev.getDeviceIdentifier());
                    if ("Unknown".equalsIgnoreCase(browser) || "Other".equalsIgnoreCase(browser)) {
                        browser = BrowserDetector.detectBrowser(ev.getDetails());
                    }

                    String status = "SUCCESS".equalsIgnoreCase(ev.getResult()) ? "SUCCESS" : "FAILED";
                    String reason = null;
                    if ("FAILED".equals(status)) {
                        String details = ev.getDetails() != null ? ev.getDetails() : "";
                        if (details.toLowerCase().contains("lockout") || details.toLowerCase().contains("locked")) {
                            reason = "Account Temporarily Locked";
                        } else if (details.toLowerCase().contains("suspended") || details.toLowerCase().contains("inactive")) {
                            reason = "Account Suspended";
                        } else if (details.toLowerCase().contains("not found")) {
                            reason = "Account Not Found";
                        } else {
                            reason = "Invalid Credentials";
                        }
                    }

                    String ip = ev.getSourceIp() != null ? ev.getSourceIp() : "127.0.0.1";
                    String loc = geoLocationService.resolveLocation(ip);

                    records.add(new LoginActivity(
                            username,
                            fullName,
                            email,
                            ev.getEventTimestamp(),
                            ip,
                            browser,
                            loc,
                            status,
                            reason
                    ));
                }

                if (!records.isEmpty()) {
                    loginActivityRepository.saveAll(records);
                }
            }
        } catch (Exception e) {
            // Non-critical background migration fallback
        }
    }

    /**
     * Resolves currently active usernames based on valid non-revoked sessions.
     */
    public Set<String> getActiveUsernames() {
        try {
            LocalDateTime now = LocalDateTime.now();
            List<UserSession> activeSessions = sessionRepository.findByRevokedAtIsNullAndExpiresAtAfter(now);
            Set<String> activeUsernames = new HashSet<>();
            for (UserSession s : activeSessions) {
                userRepository.findById(s.getUserId()).ifPresent(u -> {
                    if (u.getUsername() != null) activeUsernames.add(u.getUsername().toLowerCase());
                    if (u.getEmail() != null) activeUsernames.add(u.getEmail().toLowerCase());
                });
            }
            return activeUsernames;
        } catch (Exception e) {
            return Collections.emptySet();
        }
    }

    /**
     * Records logout time for any open active sessions of the user.
     */
    @Transactional
    public synchronized void recordLogout(String username) {
        if (username == null || username.isBlank()) return;
        try {
            List<LoginActivity> openActs = loginActivityRepository
                    .findByUsernameAndStatusAndLogoutTimeIsNull(username, "SUCCESS");
            if (openActs.isEmpty() && username.contains("@")) {
                openActs = loginActivityRepository.findByEmailAndStatusAndLogoutTimeIsNull(username, "SUCCESS");
            }
            LocalDateTime now = LocalDateTime.now();
            for (LoginActivity act : openActs) {
                act.setLogoutTime(now);
            }
            if (!openActs.isEmpty()) {
                loginActivityRepository.saveAll(openActs);
            }
        } catch (Exception ignored) {}
    }

    /**
     * Records exactly one login activity attempt.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized LoginActivity recordLogin(String username, String fullName, String email, String ip,
                                                  String userAgent, String location, String status,
                                                  String failureReason, String deviceFingerprint) {
        String browser = BrowserDetector.detectBrowser(userAgent);
        String os = com.securevault.util.DeviceAndLocationDetector.detectOperatingSystem(userAgent);
        String safeIp = (ip != null && !ip.isBlank()) ? ip.trim() : "127.0.0.1";

        String safeFullName = fullName;
        if (safeFullName == null || safeFullName.isBlank()) {
            if (username != null) {
                Optional<User> uOpt = userRepository.findByUsername(username);
                if (uOpt.isEmpty() && email != null) {
                    uOpt = userRepository.findByEmail(email);
                }
                if (uOpt.isPresent() && uOpt.get().getFullName() != null && !uOpt.get().getFullName().isBlank()) {
                    safeFullName = uOpt.get().getFullName();
                } else {
                    safeFullName = username;
                }
            }
        }

        // Resolve location: use provided valid location or perform IP geolocation lookup
        String safeLocation = (location != null && !location.isBlank()
                && !location.equalsIgnoreCase("Not available")
                && !location.equalsIgnoreCase("Unknown")
                && !location.equalsIgnoreCase("Unavailable"))
                ? location.trim()
                : geoLocationService.resolveLocation(safeIp);

        String safeStatus = "SUCCESS".equalsIgnoreCase(status) ? "SUCCESS" : "FAILED";
        String safeReason = "SUCCESS".equalsIgnoreCase(safeStatus) ? null : failureReason;

        // If successful login, close previous open login session for this user
        if ("SUCCESS".equalsIgnoreCase(safeStatus) && username != null) {
            recordLogout(username);
        }

        LoginActivity activity = new LoginActivity(
                username,
                safeFullName,
                email,
                LocalDateTime.now(),
                null, // Initially null for fresh login; will show as Active while session is alive
                safeIp,
                browser,
                os,
                safeLocation,
                safeStatus,
                safeReason,
                deviceFingerprint,
                userAgent
        );

        return loginActivityRepository.save(activity);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized LoginActivity recordLogin(String username, String fullName, String email, String ip,
                                                  String userAgent, String location, String status,
                                                  String failureReason) {
        return recordLogin(username, fullName, email, ip, userAgent, location, status, failureReason, null);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized LoginActivity recordLogin(String username, String email, String ip,
                                                  String userAgent, String location, String status,
                                                  String failureReason) {
        return recordLogin(username, null, email, ip, userAgent, location, status, failureReason, null);
    }

    /**
     * Paginated search, filter, and sorting for login activities.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getLoginActivityPage(String search, String status, String browser,
                                                    String dateRange, String startDateStr, String endDateStr,
                                                    String sortOrder, int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = (size == 5 || size == 10 || size == 25 || size == 50) ? size : 10;

        Sort sort = "oldest".equalsIgnoreCase(sortOrder)
                ? Sort.by("loginTime").ascending()
                : Sort.by("loginTime").descending();

        Pageable pageable = PageRequest.of(safePage, safeSize, sort);

        Set<String> activeUsernames = getActiveUsernames();

        Specification<LoginActivity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();

            // 1. Search by full name, username, email, or IP address
            if (search != null && !search.trim().isEmpty()) {
                String term = "%" + search.trim().toLowerCase() + "%";
                Predicate userPredicate = cb.like(cb.lower(root.get("username")), term);
                Predicate fullPredicate = cb.like(cb.lower(root.get("fullName")), term);
                Predicate emailPredicate = cb.like(cb.lower(root.get("email")), term);
                Predicate ipPredicate = cb.like(root.get("ipAddress"), "%" + search.trim() + "%");
                predicates.add(cb.or(userPredicate, fullPredicate, emailPredicate, ipPredicate));
            }

            // 2. Filter by Login Status (All / Active / Success / Failed)
            if (status != null && !status.trim().equalsIgnoreCase("ALL") && !status.trim().isEmpty()) {
                String st = status.trim().toUpperCase();
                if ("ACTIVE".equals(st)) {
                    predicates.add(cb.equal(cb.upper(root.get("status")), "SUCCESS"));
                    predicates.add(cb.isNull(root.get("logoutTime")));
                    if (!activeUsernames.isEmpty()) {
                        predicates.add(cb.lower(root.get("username")).in(activeUsernames));
                    } else {
                        predicates.add(cb.disjunction());
                    }
                } else if ("SUCCESS".equals(st)) {
                    predicates.add(cb.equal(cb.upper(root.get("status")), "SUCCESS"));
                } else if ("FAILED".equals(st)) {
                    predicates.add(cb.equal(cb.upper(root.get("status")), "FAILED"));
                } else {
                    predicates.add(cb.equal(cb.upper(root.get("status")), st));
                }
            }

            // 3. Filter by Browser
            if (browser != null && !browser.trim().equalsIgnoreCase("ALL") && !browser.trim().isEmpty()) {
                predicates.add(cb.equal(cb.lower(root.get("browser")), browser.trim().toLowerCase()));
            }

            // 4. Filter by Date Range
            LocalDateTime now = LocalDateTime.now();
            if ("TODAY".equalsIgnoreCase(dateRange)) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("loginTime"), LocalDate.now().atStartOfDay()));
            } else if ("7D".equalsIgnoreCase(dateRange)) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("loginTime"), now.minusDays(7)));
            } else if ("30D".equalsIgnoreCase(dateRange)) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("loginTime"), now.minusDays(30)));
            } else if (startDateStr != null && !startDateStr.isBlank()) {
                try {
                    LocalDate sDate = LocalDate.parse(startDateStr.trim());
                    predicates.add(cb.greaterThanOrEqualTo(root.get("loginTime"), sDate.atStartOfDay()));
                } catch (Exception ignored) {}

                if (endDateStr != null && !endDateStr.isBlank()) {
                    try {
                        LocalDate eDate = LocalDate.parse(endDateStr.trim());
                        predicates.add(cb.lessThanOrEqualTo(root.get("loginTime"), eDate.plusDays(1).atStartOfDay()));
                    } catch (Exception ignored) {}
                }
            }

            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<LoginActivity> pageResult = loginActivityRepository.findAll(spec, pageable);

        List<LoginActivityDto> dtos = pageResult.getContent().stream()
                .map(act -> {
                    LoginActivityDto dto = new LoginActivityDto(act);
                    boolean isUserActive = (act.getUsername() != null && activeUsernames.contains(act.getUsername().toLowerCase()))
                            || (act.getEmail() != null && activeUsernames.contains(act.getEmail().toLowerCase()));
                    boolean isActive = "SUCCESS".equalsIgnoreCase(act.getStatus())
                            && act.getLogoutTime() == null
                            && isUserActive;
                    dto.setActive(isActive);
                    return dto;
                })
                .collect(Collectors.toList());

        List<String> distinctBrowsers = loginActivityRepository.findDistinctBrowsers();
        if (distinctBrowsers == null || distinctBrowsers.isEmpty()) {
            distinctBrowsers = List.of("Chrome", "Edge", "Firefox", "Safari");
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("content", dtos);
        result.put("page", pageResult.getNumber());
        result.put("size", pageResult.getSize());
        result.put("totalElements", pageResult.getTotalElements());
        result.put("totalPages", pageResult.getTotalPages());
        result.put("first", pageResult.isFirst());
        result.put("last", pageResult.isLast());
        result.put("availableBrowsers", distinctBrowsers);

        return result;
    }
}
