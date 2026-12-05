package com.securevault.service;

import com.securevault.model.AuditLog;
import com.securevault.model.Credential;
import com.securevault.model.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CategoryRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.SecurityUtils;
import com.securevault.security.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Proxy;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Audit Log Management Role-Based Access Control & Full Name Verification Tests")
public class AuditLogRbacTest {

    private AuditLogRepository auditLogRepo;
    private UserRepository userRepo;
    private CredentialRepository credRepo;
    private CategoryRepository catRepo;
    private AuditLogService auditLogService;

    private User adminUser;
    private User regularUser1;
    private User regularUser2;
    private List<AuditLog> dbLogs;

    @BeforeEach
    void setUp() {
        adminUser = new User();
        adminUser.setId("admin-uuid-1");
        adminUser.setUsername("nksruthi06");
        adminUser.setFullName("Vishva Sruthi N K");
        adminUser.setEmail("nksruthi06@gmail.com");
        adminUser.setRole("ADMIN");

        regularUser1 = new User();
        regularUser1.setId("user-uuid-1");
        regularUser1.setUsername("alice_smith");
        regularUser1.setFullName("Alice Smith");
        regularUser1.setEmail("alice@example.com");
        regularUser1.setRole("USER");

        regularUser2 = new User();
        regularUser2.setId("user-uuid-2");
        regularUser2.setUsername("bob_jones");
        regularUser2.setFullName("Bob Jones");
        regularUser2.setEmail("bob@example.com");
        regularUser2.setRole("USER");

        dbLogs = new ArrayList<>();

        auditLogRepo = (AuditLogRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{AuditLogRepository.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if ("findAll".equals(m)) {
                        return new ArrayList<>(dbLogs);
                    }
                    if ("findByUserId".equals(m)) {
                        String uId = (String) args[0];
                        return dbLogs.stream().filter(l -> uId.equals(l.getUserId())).toList();
                    }
                    if ("findByUsername".equals(m)) {
                        String un = (String) args[0];
                        return dbLogs.stream().filter(l -> un.equalsIgnoreCase(l.getUsername())).toList();
                    }
                    if ("save".equals(m)) {
                        AuditLog saved = (AuditLog) args[0];
                        if (saved.getId() == null) saved.setId(UUID.randomUUID().toString());
                        dbLogs.add(saved);
                        return saved;
                    }
                    return null;
                }
        );

        userRepo = (UserRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{UserRepository.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if ("findAll".equals(m)) {
                        return List.of(adminUser, regularUser1, regularUser2);
                    }
                    if ("findById".equals(m)) {
                        String id = (String) args[0];
                        if ("admin-uuid-1".equals(id)) return Optional.of(adminUser);
                        if ("user-uuid-1".equals(id)) return Optional.of(regularUser1);
                        if ("user-uuid-2".equals(id)) return Optional.of(regularUser2);
                        return Optional.empty();
                    }
                    if ("findByUsername".equals(m)) {
                        String un = (String) args[0];
                        if ("nksruthi06".equalsIgnoreCase(un)) return Optional.of(adminUser);
                        if ("alice_smith".equalsIgnoreCase(un)) return Optional.of(regularUser1);
                        if ("bob_jones".equalsIgnoreCase(un)) return Optional.of(regularUser2);
                        return Optional.empty();
                    }
                    return null;
                }
        );

        credRepo = (CredentialRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{CredentialRepository.class},
                (proxy, method, args) -> {
                    if ("findAll".equals(method.getName()) || "findByUserId".equals(method.getName())) {
                        return Collections.emptyList();
                    }
                    return null;
                }
        );

        catRepo = (CategoryRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{CategoryRepository.class},
                (proxy, method, args) -> Collections.emptyList()
        );

        auditLogService = new AuditLogService(auditLogRepo, userRepo, credRepo, catRepo);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Admin sees all audit logs with Full Name displayed for user session and admin actions")
    void testAdminViewsAllLogsWithFullName() {
        AuditLog log1 = new AuditLog("user-uuid-1", "alice_smith", "PASSWORD_VIEWED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Viewed password for 'GitHub'", null, "127.0.0.1", "SUCCESS");
        log1.setId("log-1");
        dbLogs.add(log1);

        AuditLog log2 = new AuditLog("admin-uuid-1", "nksruthi06", "USER_ROLE_UPDATED", "user-uuid-1", "USER", null,
                "Google Chrome on Windows", "Role updated", null, "127.0.0.1", "SUCCESS");
        log2.setId("log-2");
        dbLogs.add(log2);

        Map<String, Object> result = auditLogService.getAuditLogsPage(
                null, "ALL", "ALL", "all", null, null, "performedAt", "desc", 0, 10
        );

        assertNotNull(result);
        assertEquals(2, result.get("totalElements"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> content = (List<Map<String, Object>>) result.get("content");
        assertEquals(2, content.size());

        // Alice Password Viewed: Name displays Credential Name, Performed By displays Full Name
        Map<String, Object> aliceLog = content.stream()
                .filter(c -> "Password Viewed".equals(c.get("action")))
                .findFirst()
                .orElseThrow();
        assertEquals("GitHub", aliceLog.get("name"));
        assertEquals("Alice Smith", aliceLog.get("performedBy"));
        assertEquals("Alice Smith", aliceLog.get("performedByFullName"));
        assertEquals("alice_smith", aliceLog.get("performedByUsername"));

        // Admin Action: Target user's Full Name in Name column, Admin's Full Name in Performed By
        Map<String, Object> adminActionLog = content.stream()
                .filter(c -> "User Role Updated".equals(c.get("action")))
                .findFirst()
                .orElseThrow();
        assertEquals("Alice Smith", adminActionLog.get("name"));
        assertEquals("Vishva Sruthi N K", adminActionLog.get("performedBy"));
        assertEquals("Vishva Sruthi N K", adminActionLog.get("performedByFullName"));
        assertEquals("nksruthi06", adminActionLog.get("performedByUsername"));
    }

    @Test
    @DisplayName("Admin can filter audit logs by individual username")
    void testAdminFiltersByIndividualUser() {
        AuditLog log1 = new AuditLog("user-uuid-1", "alice_smith", "PASSWORD_VIEWED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        log1.setId("log-1");
        dbLogs.add(log1);

        AuditLog log2 = new AuditLog("user-uuid-2", "bob_jones", "PASSWORD_VIEWED", "cred-2", "CREDENTIAL", "Gmail",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        log2.setId("log-2");
        dbLogs.add(log2);

        // Filter for alice_smith
        Map<String, Object> result = auditLogService.getAuditLogsPage(
                null, "ALL", "alice_smith", "all", null, null, "performedAt", "desc", 0, 10
        );

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> content = (List<Map<String, Object>>) result.get("content");
        assertEquals(1, content.size());
        assertEquals("Alice Smith", content.get(0).get("performedBy"));
        assertEquals("alice_smith", content.get(0).get("performedByUsername"));
    }

    @Test
    @DisplayName("User can only query their own audit logs and never other users' logs")
    void testUserOnlyQueriesOwnLogs() {
        AuditLog aliceLog = new AuditLog("user-uuid-1", "alice_smith", "PASSWORD_VIEWED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        aliceLog.setId("alice-log-1");
        dbLogs.add(aliceLog);

        AuditLog bobLog = new AuditLog("user-uuid-2", "bob_jones", "PASSWORD_VIEWED", "cred-2", "CREDENTIAL", "Gmail",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        bobLog.setId("bob-log-1");
        dbLogs.add(bobLog);

        // User 1 requests their own logs
        Map<String, Object> result = auditLogService.getUserAuditLogsPage(
                "user-uuid-1", null, "ALL", "all", null, null, "performedAt", "desc", 0, 10
        );

        assertNotNull(result);
        assertEquals(1, result.get("totalElements"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> content = (List<Map<String, Object>>) result.get("content");
        assertEquals(1, content.size());
        assertEquals("GitHub", content.get(0).get("name"));
        assertEquals("Password Viewed", content.get(0).get("action"));
        assertEquals("Alice Smith", content.get(0).get("performedBy"));
    }

    @Test
    @DisplayName("User can export their own audit logs to CSV with 6 columns and never sees other users' data")
    void testUserExportOwnAuditLogsCsv() {
        AuditLog aliceLog = new AuditLog("user-uuid-1", "alice_smith", "PASSWORD_COPIED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Copied password", null, "127.0.0.1", "SUCCESS");
        aliceLog.setId("alice-log-copy-1");
        dbLogs.add(aliceLog);

        AuditLog bobLog = new AuditLog("user-uuid-2", "bob_jones", "PASSWORD_COPIED", "cred-2", "CREDENTIAL", "Gmail",
                "Google Chrome on Windows", "Copied password", null, "127.0.0.1", "SUCCESS");
        bobLog.setId("bob-log-copy-2");
        dbLogs.add(bobLog);

        byte[] csvBytes = auditLogService.exportUserAuditLogsCsv(
                "user-uuid-1", null, "ALL", "all", null, null, "performedAt", "desc"
        );

        assertNotNull(csvBytes);
        String csvContent = new String(csvBytes, java.nio.charset.StandardCharsets.UTF_8);
        String[] lines = csvContent.split("\n");

        assertEquals("\"Name\",\"Action\",\"Performed By\",\"Performed From\",\"Performed At\",\"IP Address\"", lines[0].trim());
        // Contains Alice's record
        assertTrue(csvContent.contains("\"GitHub\""));
        assertTrue(csvContent.contains("\"Alice Smith\""));
        // Never contains Bob's record
        assertFalse(csvContent.contains("\"Gmail\""));
        assertFalse(csvContent.contains("\"Bob Jones\""));
    }

    @Test
    @DisplayName("Backend Security: SecurityUtils enforces role-based access for Admin vs User")
    void testSecurityUtilsRoleEnforcement() {
        // 1. Authenticate as Standard User
        UserPrincipal userPrincipal = UserPrincipal.create(regularUser1);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(userPrincipal, null, userPrincipal.getAuthorities())
        );

        assertFalse(SecurityUtils.isAdmin());
        assertEquals("user-uuid-1", SecurityUtils.getCurrentUserId());
        assertEquals("alice_smith", SecurityUtils.getCurrentUsername());
        assertEquals("Alice Smith", SecurityUtils.getCurrentFullName());

        // Standard user calling requireAdmin() must throw SecurityException
        assertThrows(SecurityException.class, SecurityUtils::requireAdmin);

        // 2. Authenticate as Admin User
        UserPrincipal adminPrincipal = UserPrincipal.create(adminUser);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(adminPrincipal, null, adminPrincipal.getAuthorities())
        );

        assertTrue(SecurityUtils.isAdmin());
        assertEquals("admin-uuid-1", SecurityUtils.getCurrentUserId());
        assertEquals("nksruthi06", SecurityUtils.getCurrentUsername());
        assertEquals("Vishva Sruthi N K", SecurityUtils.getCurrentFullName());

        // Admin calling requireAdmin() succeeds without throwing exception
        assertDoesNotThrow(SecurityUtils::requireAdmin);
    }

    @Test
    @DisplayName("Admin audit log export generates exact 6 columns with Full Name in Name and Performed By")
    void testExportAuditLogsCsv() {
        AuditLog adminActionLog = new AuditLog("admin-uuid-1", "nksruthi06", "PASSWORDS_EXPORTED", null, "VAULT", null,
                "Google Chrome on Windows", "Admin exported vault", null, "127.0.0.1", "SUCCESS");
        adminActionLog.setId("admin-export-1");
        dbLogs.add(adminActionLog);

        byte[] csvBytes = auditLogService.exportAuditLogsCsv(
                null, "ALL", "ALL", "all", null, null, "performedAt", "desc"
        );

        assertNotNull(csvBytes);
        String csvContent = new String(csvBytes, java.nio.charset.StandardCharsets.UTF_8);
        String[] lines = csvContent.split("\n");

        // Header line: 6 exact columns in order (Reason column removed)
        assertEquals("\"Name\",\"Action\",\"Performed By\",\"Performed From\",\"Performed At\",\"IP Address\"", lines[0].trim());

        // Data line: Full name of admin displayed
        assertTrue(lines[1].contains("\"Vishva Sruthi N K\""));
        assertTrue(lines[1].contains("\"Passwords Exported\""));
        assertTrue(lines[1].contains("\"127.0.0.1\""));
    }

    @Test
    @DisplayName("Performed By column displays strictly the Full Name and never contains an email ID")
    void testPerformedByStrictlyFullNameNoEmailId() {
        // Log where username was stored as email address:
        AuditLog emailUserLog = new AuditLog("admin-uuid-1", "nksruthi06@gmail.com", "PASSWORD_VIEWED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        emailUserLog.setId("email-user-log-1");
        dbLogs.add(emailUserLog);

        // Log with external email address not in database
        AuditLog externalEmailLog = new AuditLog(null, "external.auditor@consulting.org", "PASSWORDS_EXPORTED", null, "VAULT", null,
                "Google Chrome on Windows", "Exported vault", null, "127.0.0.1", "SUCCESS");
        externalEmailLog.setId("external-log-2");
        dbLogs.add(externalEmailLog);

        Map<String, Object> result = auditLogService.getAuditLogsPage(
                null, "ALL", "ALL", "all", null, null, "performedAt", "desc", 0, 10
        );

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> content = (List<Map<String, Object>>) result.get("content");
        assertEquals(2, content.size());

        Map<String, Object> adminLog = content.stream()
                .filter(c -> "Password Viewed".equals(c.get("action")))
                .findFirst()
                .orElseThrow();
        // Must be strictly the full name: Vishva Sruthi N K
        assertEquals("Vishva Sruthi N K", adminLog.get("performedBy"));
        assertEquals("Vishva Sruthi N K", adminLog.get("performedByFullName"));
        assertFalse(String.valueOf(adminLog.get("performedBy")).contains("@"));
        assertFalse(String.valueOf(adminLog.get("performedBy")).contains("gmail.com"));

        Map<String, Object> extLog = content.stream()
                .filter(c -> "Passwords Exported".equals(c.get("action")))
                .findFirst()
                .orElseThrow();
        assertEquals("External Auditor", extLog.get("performedBy"));
        assertEquals("External Auditor", extLog.get("performedByFullName"));
        assertFalse(String.valueOf(extLog.get("performedBy")).contains("@"));
    }

    @Test
    @DisplayName("Login and logout actions are completely excluded from Audit Log Management")
    void testLoginAndLogoutNeverAppearInAuditLogs() {
        AuditLog loginLog = new AuditLog("user-uuid-1", "alice_smith", "LOGIN_SUCCESS", null, "SESSION", null,
                "Google Chrome on Windows", "Logged in", null, "127.0.0.1", "SUCCESS");
        loginLog.setId("login-1");
        dbLogs.add(loginLog);

        AuditLog logoutLog = new AuditLog("user-uuid-1", "alice_smith", "LOGOUT", null, "SESSION", null,
                "Google Chrome on Windows", "Logged out", null, "127.0.0.1", "SUCCESS");
        logoutLog.setId("logout-1");
        dbLogs.add(logoutLog);

        AuditLog credLog = new AuditLog("user-uuid-1", "alice_smith", "PASSWORD_VIEWED", "cred-1", "CREDENTIAL", "GitHub",
                "Google Chrome on Windows", "Viewed password", null, "127.0.0.1", "SUCCESS");
        credLog.setId("cred-view-1");
        dbLogs.add(credLog);

        // Admin page check
        Map<String, Object> adminResult = auditLogService.getAuditLogsPage(
                null, "ALL", "ALL", "all", null, null, "performedAt", "desc", 0, 10
        );
        assertEquals(1, adminResult.get("totalElements"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> adminContent = (List<Map<String, Object>>) adminResult.get("content");
        assertEquals("Password Viewed", adminContent.get(0).get("action"));

        // User page check
        Map<String, Object> userResult = auditLogService.getUserAuditLogsPage(
                "user-uuid-1", null, "ALL", "all", null, null, "performedAt", "desc", 0, 10
        );
        assertEquals(1, userResult.get("totalElements"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> userContent = (List<Map<String, Object>>) userResult.get("content");
        assertEquals("Password Viewed", userContent.get(0).get("action"));
    }
}
