package com.securevault.service.breach;

import com.securevault.config.HibpProperties;
import com.securevault.model.*;
import com.securevault.repository.*;
import com.securevault.security.JwtUtils;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestExecutionListeners;
import org.springframework.test.context.event.ApplicationEventsTestExecutionListener;
import org.springframework.test.context.event.EventPublishingTestExecutionListener;
import org.springframework.test.context.jdbc.SqlScriptsTestExecutionListener;
import org.springframework.test.context.support.CommonCachesTestExecutionListener;
import org.springframework.test.context.support.DependencyInjectionTestExecutionListener;
import org.springframework.test.context.support.DirtiesContextBeforeModesTestExecutionListener;
import org.springframework.test.context.support.DirtiesContextTestExecutionListener;
import org.springframework.test.context.transaction.TransactionalTestExecutionListener;
import org.springframework.test.context.web.ServletTestExecutionListener;
import org.springframework.test.web.servlet.MockMvc;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:breach_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false",
        "hibp.request-delay-ms=0",
        "hibp.retry-backoff-ms=5",
        "hibp.max-retries=2",
        "hibp.user-scan-cooldown-seconds=0"
})
@AutoConfigureMockMvc
@TestExecutionListeners(
        mergeMode = TestExecutionListeners.MergeMode.REPLACE_DEFAULTS,
        listeners = {
                ServletTestExecutionListener.class,
                DirtiesContextBeforeModesTestExecutionListener.class,
                ApplicationEventsTestExecutionListener.class,
                DependencyInjectionTestExecutionListener.class,
                DirtiesContextTestExecutionListener.class,
                TransactionalTestExecutionListener.class,
                SqlScriptsTestExecutionListener.class,
                EventPublishingTestExecutionListener.class,
                CommonCachesTestExecutionListener.class
        }
)
@DisplayName("Essential Breach & RBAC Integration Tests")
class BreachMonitoringIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private VaultRepository vaultRepository;
    @Autowired private CredentialRepository credentialRepository;
    @Autowired private CredentialBreachStatusRepository breachStatusRepository;
    @Autowired private EmailBreachStatusRepository emailBreachStatusRepository;
    @Autowired private BreachScanRunRepository scanRunRepository;
    @Autowired private KnownBreachRepository knownBreachRepository;
    @Autowired private SecurityEventRepository securityEventRepository;
    @Autowired private AuditLogRepository auditLogRepository;
    @Autowired private BreachMonitoringService breachMonitoringService;
    @Autowired private HibpClient hibpClient;
    @Autowired private HibpProperties hibpProperties;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private JwtUtils jwtUtils;

    private final AtomicBoolean simulateOutage = new AtomicBoolean(false);
    private User normalUser;
    private User adminUser;
    private String normalJwt;
    private String adminJwt;

    @BeforeEach
    void setUp() {
        simulateOutage.set(false);
        hibpProperties.setApiKey("");
        hibpClient.getRestTemplate().setRequestFactory((URI uri, HttpMethod method) ->
                new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        if (simulateOutage.get()) {
                            return new MockClientHttpResponse("Unavailable".getBytes(StandardCharsets.UTF_8), HttpStatus.SERVICE_UNAVAILABLE);
                        }
                        if (uri.getPath().contains("/range/") && uri.getPath().endsWith("/5BAA6")) {
                            String body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n";
                            return new MockClientHttpResponse(body.getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                        }
                        if (uri.getPath().endsWith("/breaches")) {
                            MockClientHttpResponse resp = new MockClientHttpResponse("[]".getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                            resp.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                            return resp;
                        }
                        return new MockClientHttpResponse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n".getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                    }
                });

        breachStatusRepository.deleteAll();
        emailBreachStatusRepository.deleteAll();
        credentialRepository.deleteAll();
        scanRunRepository.deleteAll();
        knownBreachRepository.deleteAll();
        securityEventRepository.deleteAll();
        auditLogRepository.deleteAll();
        vaultRepository.deleteAll();
        userRepository.deleteAll();

        normalUser = userRepository.save(buildUser("Alice Example", "alice_user", "alice@example.com", "USER"));
        adminUser = userRepository.save(buildUser("Admin Ops", "admin_ops", "admin@example.com", "ADMIN"));
        normalJwt = jwtUtils.generateToken(normalUser.getEmail(), normalUser.getUsername(), normalUser.getId());
        adminJwt = jwtUtils.generateToken(adminUser.getEmail(), adminUser.getUsername(), adminUser.getId());
    }

    @Test
    @DisplayName("RBAC denies standard users on admin endpoints, admin views stay free of secrets, and HIBP outage never blocks saving")
    void testRbacPrivacyAndOutageSafety() throws Exception {
        mockMvc.perform(get("/api/admin/breach/summary")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/admin/breach/summary").header("Authorization", "Bearer " + normalJwt)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/users").header("Authorization", "Bearer " + normalJwt)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/security/monitoring").header("Authorization", "Bearer " + normalJwt)).andExpect(status().isForbidden());

        simulateOutage.set(true);
        createCredentialViaApi(normalJwt, "BankPortal", "Banking", "alice_secret_login", "password", "https://bank.example.com/login");
        waitForStatusCount(1);

        Credential saved = credentialRepository.findByUserIdOrderByCreatedAtDesc(normalUser.getId()).get(0);
        assertNotNull(breachStatusRepository.findById(saved.getId()).orElseThrow().getLastError());

        simulateOutage.set(false);
        breachMonitoringService.runFullScan("MANUAL_ADMIN", adminUser.getId());

        String recentJson = mockMvc.perform(get("/api/admin/breach/recent").header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andReturn().getResponse().getContentAsString();

        assertTrue(recentJson.contains("BankPortal"));
        assertTrue(recentJson.contains("Banking"));
        assertTrue(recentJson.contains("https://bank.example.com/login"));
        assertFalse(recentJson.contains("alice_secret_login"));
        assertFalse(recentJson.contains("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"));
        assertFalse(recentJson.contains("\"password\""));
    }

    @Test
    @DisplayName("Breach lifecycle: hidden from user until admin notifies, case selection, notification delete, and FIXED status")
    void testBreachLifecycleAndNotificationFlow() throws Exception {
        createCredentialViaApi(normalJwt, "Facebook", "Social Media", "alice_fb", "password", "https://facebook.com");
        createCredentialViaApi(normalJwt, "GitHub", "Development", "alice_gh", "password", "https://github.com");
        waitForStatusCount(2);
        waitForAdminAlertCount(adminUser.getId(), 2);

        // Before admin notifies: user sees zero breach warnings in vault, summary, and notifications
        mockMvc.perform(get("/api/breach/summary").header("Authorization", "Bearer " + normalJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.breachedCount").value(0));
        mockMvc.perform(get("/api/credentials").header("Authorization", "Bearer " + normalJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].breached").value(false))
                .andExpect(jsonPath("$[1].breached").value(false));
        mockMvc.perform(get("/api/user/notifications").header("Authorization", "Bearer " + normalJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.notifications", hasSize(0)));

        // Admin checks Facebook only and notifies Alice
        List<Credential> creds = credentialRepository.findByUserIdOrderByCreatedAtDesc(normalUser.getId());
        Credential fb = creds.stream().filter(c -> "Facebook".equals(c.getTitle())).findFirst().orElseThrow();
        Credential gh = creds.stream().filter(c -> "GitHub".equals(c.getTitle())).findFirst().orElseThrow();

        mockMvc.perform(post("/api/admin/breach/notify-user")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"userId\":\"" + normalUser.getId() + "\",\"caseIds\":[\"" + fb.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.notificationMessage", containsString("Facebook")))
                .andExpect(jsonPath("$.notificationMessage", not(containsString("GitHub"))));

        assertEquals("NOTIFIED", breachStatusRepository.findById(fb.getId()).orElseThrow().getCaseStatus());
        assertEquals("NEW", breachStatusRepository.findById(gh.getId()).orElseThrow().getCaseStatus());

        // User now sees Facebook breach and notification, and can delete their own notification
        mockMvc.perform(get("/api/breach/summary").header("Authorization", "Bearer " + normalJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.breachedCount").value(1));

        SecurityEvent userNotice = securityEventRepository.findByUserIdAndEventTypeOrderByEventTimestampDesc(
                normalUser.getId(), BreachMonitoringService.EVENT_TYPE_USER_NOTICE).get(0);
        String noticeId = "sec-" + userNotice.getEventId();

        mockMvc.perform(delete("/api/user/notifications/" + noticeId).header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/api/user/notifications/" + noticeId).header("Authorization", "Bearer " + normalJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedCount").value(1));

        // User updates Facebook password to a safe one -> scan marks Facebook FIXED
        mockMvc.perform(put("/api/credentials/" + fb.getId())
                        .header("Authorization", "Bearer " + normalJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Facebook\",\"category\":\"Social Media\",\"username\":\"alice_fb\",\"password\":\"UniqueSafe!Pass2026\",\"websiteUrl\":\"https://facebook.com\"}"))
                .andExpect(status().isOk());

        breachMonitoringService.runFullScan("MANUAL_ADMIN", adminUser.getId());
        assertEquals("FIXED", breachStatusRepository.findById(fb.getId()).orElseThrow().getCaseStatus());
    }

    private User buildUser(String fullName, String username, String email, String role) {
        User u = new User(fullName, username, email, passwordEncoder.encode("MasterPass!123"));
        u.setRole(role);
        u.setIsActive(true);
        return u;
    }

    private void createCredentialViaApi(String jwt, String title, String category, String username, String password, String websiteUrl) throws Exception {
        String body = String.format(
                "{\"title\":\"%s\",\"category\":\"%s\",\"username\":\"%s\",\"password\":\"%s\",\"websiteUrl\":\"%s\"}",
                title, category, username, password, websiteUrl);
        mockMvc.perform(post("/api/credentials")
                        .header("Authorization", "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated());
    }

    private void waitForStatusCount(int expected) throws InterruptedException {
        for (int i = 0; i < 40 && breachStatusRepository.count() < expected; i++) Thread.sleep(50);
    }

    private void waitForAdminAlertCount(String adminId, int expected) throws InterruptedException {
        for (int i = 0; i < 40 && securityEventRepository.countByUserIdAndEventTypeAndResult(
                adminId, BreachMonitoringService.EVENT_TYPE_ADMIN_ALERT, "UNREAD") < expected; i++) Thread.sleep(50);
    }
}
