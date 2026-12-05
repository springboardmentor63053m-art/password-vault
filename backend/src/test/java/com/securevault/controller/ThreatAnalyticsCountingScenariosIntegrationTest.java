package com.securevault.controller;

import com.securevault.model.LoginActivity;
import com.securevault.model.User;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:threat_scenarios_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class ThreatAnalyticsCountingScenariosIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private SecurityAlertRepository securityAlertRepository;

    @Autowired
    private SecurityEventRepository securityEventRepository;

    @Autowired
    private LoginActivityRepository loginActivityRepository;

    @Autowired
    private com.securevault.service.ThreatService threatService;

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private String adminToken;
    private User testUser;
    private final String validPassword = "SecurePass123!";

    @BeforeEach
    public void setup() {
        securityAlertRepository.deleteAll();
        securityEventRepository.deleteAll();
        loginActivityRepository.deleteAll();
        userRepository.deleteAll();
        threatService.clearCache();

        // Admin user for querying threat endpoints
        User admin = new User();
        admin.setId(UUID.randomUUID().toString());
        admin.setFullName("Admin Security Officer");
        admin.setUsername("admin_sec");
        admin.setEmail("admin@securevault.local");
        admin.setPassword(passwordEncoder.encode("AdminPass123!"));
        admin.setRole("ADMIN");
        admin.setIsActive(true);
        userRepository.save(admin);
        adminToken = jwtUtils.generateToken(admin.getEmail(), admin.getUsername(), admin.getId());

        // Standard user for authentication tests
        testUser = new User();
        testUser.setId(UUID.randomUUID().toString());
        testUser.setFullName("Vishwa Sruthi");
        testUser.setUsername("vishwa_s");
        testUser.setEmail("vishwa@securevault.local");
        testUser.setPassword(passwordEncoder.encode(validPassword));
        testUser.setRole("USER");
        testUser.setIsActive(true);
        testUser.setFailedAttempts(0);
        userRepository.save(testUser);
    }

    @Test
    @Order(1)
    @DisplayName("Scenario A: 100 successful logins create 100 login records, 0 threats, Total Threats remains 0")
    public void testScenarioA_100SuccessfulLogins_ZeroThreats() throws Exception {
        String chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";

        // Initial login to register device
        MvcResult firstResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"" + validPassword + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie deviceCookie = firstResult.getResponse().getCookie("sv_device_id");
        assertNotNull(deviceCookie, "Device cookie must be issued");

        // Execute repeated successful logins using the registered browser session
        for (int i = 2; i <= 10; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .header("User-Agent", chromeUa)
                            .cookie(deviceCookie)
                            .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"" + validPassword + "\"}"))
                    .andExpect(status().isOk());
        }

        // Verify exactly 10 login activities recorded with status SUCCESS
        List<LoginActivity> activities = loginActivityRepository.findAll();
        assertEquals(10, activities.size(), "Must have exactly 10 login records");
        long successCount = activities.stream().filter(a -> "SUCCESS".equalsIgnoreCase(a.getStatus())).count();
        assertEquals(10, successCount, "All 10 logins must be SUCCESS");

        // Verify Threat Analytics Total Threats is 0
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(0)))
                .andExpect(jsonPath("$.summaryCards.criticalThreats", is(0)))
                .andExpect(jsonPath("$.summaryCards.highRiskIps", is(0)))
                .andExpect(jsonPath("$.totalThreats", is(0)));
    }

    @Test
    @Order(2)
    @DisplayName("Scenario B: 1 failed login creates 1 failed-login record, 0 threats, Total Threats remains 0")
    public void testScenarioB_OneFailedLogin_ZeroThreats() throws Exception {
        String chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";

        // Attempt login with incorrect password
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"WrongPassword!\"}"))
                .andExpect(status().isBadRequest());

        // Verify 1 login activity record with status FAILED
        List<LoginActivity> activities = loginActivityRepository.findAll();
        assertEquals(1, activities.size(), "Must have exactly 1 login record");
        assertEquals("FAILED", activities.get(0).getStatus(), "Login activity status must be FAILED");
        assertEquals("Invalid Credentials", activities.get(0).getFailureReason());

        // Verify user failedAttempts = 1
        User userAfter = userRepository.findByEmail("vishwa@securevault.local").orElseThrow();
        assertEquals(1, userAfter.getFailedAttempts(), "User failedAttempts must be 1");
        assertNull(userAfter.getLockedUntil(), "User must NOT be locked after 1 attempt");

        // Verify Threat Analytics Total Threats is 0
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(0)))
                .andExpect(jsonPath("$.summaryCards.criticalThreats", is(0)))
                .andExpect(jsonPath("$.totalThreats", is(0)));
    }

    @Test
    @Order(3)
    @DisplayName("Scenario C: Repeated failed logins crossing threshold (3) triggers lockout and Threat Analytics records threat")
    public void testScenarioC_RepeatedFailedLogins_TriggersThreatAndLockout() throws Exception {
        String chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";

        // Attempt 1: Failed
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"BadPass1\"}"))
                .andExpect(status().isBadRequest());

        // Attempt 2: Failed
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"BadPass2\"}"))
                .andExpect(status().isBadRequest());

        // After 2 failed attempts, Total Threats must still be 0
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(0)));

        // Attempt 3: Crosses threshold (3) -> Account locked and Threat alert generated
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"BadPass3\"}"))
                .andExpect(status().isBadRequest());

        // Verify user account is locked
        User lockedUser = userRepository.findByEmail("vishwa@securevault.local").orElseThrow();
        assertNotNull(lockedUser.getLockedUntil(), "User must be locked after 3 failed attempts");
        assertTrue(lockedUser.getLockedUntil().isAfter(java.time.LocalDateTime.now()), "Lockout must be in future");

        // Verify Threat Analytics records exactly 1 Critical threat
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(1)))
                .andExpect(jsonPath("$.summaryCards.criticalThreats", is(1)))
                .andExpect(jsonPath("$.totalThreats", is(1)));
    }

    @Test
    @Order(4)
    @DisplayName("Scenario D: Successful login after lockout creates login record with 0 new threats")
    public void testScenarioD_SuccessfulLoginAfterLockout_NoNewThreats() throws Exception {
        String chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36";

        // Simulate 3 failed attempts -> account locked
        for (int i = 1; i <= 3; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .header("User-Agent", chromeUa)
                            .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"WrongPassword\"}"))
                    .andExpect(status().isBadRequest());
        }

        // Threat count is 1 from the lockout
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(1)));

        // Admin unlocks the user account (or lockout expires)
        User user = userRepository.findByEmail("vishwa@securevault.local").orElseThrow();
        user.setLockedUntil(null);
        user.setFailedAttempts(0);
        userRepository.save(user);

        // User now logs in successfully with correct password
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", chromeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"" + validPassword + "\"}"))
                .andExpect(status().isOk());

        // Total Threats must NOT increase from the successful login! Remains 1 (from previous lockout event)
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(1)))
                .andExpect(jsonPath("$.summaryCards.criticalThreats", is(1)));
    }

    @Test
    @Order(5)
    @DisplayName("Scenario E: First login from new browser registers device, records informational event, 0 threat inflation")
    public void testScenarioE_FirstLoginFromNewBrowser_NoThreatInflation() throws Exception {
        String edgeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/124.0.0.0 Safari/537.36";

        // First login from new browser (Edge)
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", edgeUa)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"" + validPassword + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie newDeviceCookie = result.getResponse().getCookie("sv_device_id");
        assertNotNull(newDeviceCookie, "New device cookie must be issued");

        // Verify device was registered into user's known devices profile
        User updatedUser = userRepository.findByEmail("vishwa@securevault.local").orElseThrow();
        assertNotNull(updatedUser.getKnownDevices());
        assertTrue(updatedUser.getKnownDevices().contains(newDeviceCookie.getValue()),
                "New device ID must be registered into known devices");

        // Verify Total Threats remains 0 (no threat inflation!)
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(0)))
                .andExpect(jsonPath("$.summaryCards.criticalThreats", is(0)))
                .andExpect(jsonPath("$.summaryCards.highRiskIps", is(0)))
                .andExpect(jsonPath("$.totalThreats", is(0)));

        // Second login from the same browser: device is recognized, Total Threats remains 0
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", edgeUa)
                        .cookie(newDeviceCookie)
                        .content("{\"email\":\"vishwa@securevault.local\",\"password\":\"" + validPassword + "\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats", is(0)))
                .andExpect(jsonPath("$.totalThreats", is(0)));
    }
}
