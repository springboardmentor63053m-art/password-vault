package com.securevault.controller;

import com.securevault.model.BlockedIp;
import com.securevault.model.SecurityAlert;
import com.securevault.model.SecurityEvent;
import com.securevault.model.User;
import com.securevault.repository.BlockedIpRepository;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;
import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:ip_risk_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
public class IpRiskAnalysisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SecurityAlertRepository securityAlertRepository;

    @Autowired
    private SecurityEventRepository securityEventRepository;

    @Autowired
    private BlockedIpRepository blockedIpRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private com.securevault.repository.LoginActivityRepository loginActivityRepository;

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private String adminJwt;

    @BeforeEach
    void setup() {
        securityAlertRepository.deleteAll();
        securityEventRepository.deleteAll();
        blockedIpRepository.deleteAll();
        userRepository.deleteAll();
        loginActivityRepository.deleteAll();

        User adminUser = new User("Admin", "admin_tester", "admin@securevault.local", passwordEncoder.encode("SecretPass@123"));
        adminUser.setRole("ADMIN");
        adminUser.setIsActive(true);
        userRepository.save(adminUser);

        adminJwt = jwtUtils.generateToken(adminUser.getEmail(), adminUser.getUsername(), adminUser.getId());
    }

    private SecurityAlert createAlert(String alertId, String threatType, String severity, String originIp, String targetUser, Integer riskRate, String location, LocalDateTime createdAt) {
        SecurityAlert alert = new SecurityAlert();
        alert.setId(UUID.randomUUID().toString());
        alert.setAlertId(alertId);
        alert.setRuleCode("RULE-" + threatType);
        alert.setThreatType(threatType);
        alert.setAlertTitle("Threat Alert " + alertId);
        alert.setDescription("Suspicious activity recorded from " + originIp);
        alert.setSeverity(severity);
        alert.setOriginIp(originIp);
        alert.setTargetUser(targetUser);
        alert.setRiskRate(riskRate);
        alert.setLocation(location);
        alert.setInvestigationStatus("OPEN");
        alert.setCreatedAt(createdAt);
        return securityAlertRepository.save(alert);
    }

    @Test
    @DisplayName("Zero-data scenario returns empty array for IP Risk Analysis")
    void testEmptyIpRiskAnalysis() throws Exception {
        mockMvc.perform(get("/api/system/threats/ips?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    @DisplayName("Aggregates IP threats, distinct targeted accounts, and applies backend risk classification")
    void testIpAggregationAndRiskClassification() throws Exception {
        LocalDateTime now = LocalDateTime.now();

        // IP 1: Two alerts, two distinct accounts, Critical risk
        createAlert("ALT-01", "MULTIPLE_ATTEMPTS", "CRITICAL", "198.51.100.1", "alice", 95, "Frankfurt, Germany 🇩🇪", now.minusHours(2));
        createAlert("ALT-02", "ACCESS_DENIED", "HIGH", "198.51.100.1", "bob", 85, "Frankfurt, Germany 🇩🇪", now.minusHours(1));

        // IP 2: One alert, Low risk, Location unavailable
        createAlert("ALT-03", "NEW_DEVICE", "LOW", "198.51.100.2", "carol", 25, null, now.minusHours(3));

        mockMvc.perform(get("/api/system/threats/ips?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                // IP 1 should be ranked first (totalThreats = 2)
                .andExpect(jsonPath("$[0].ipAddress").value("198.51.100.1"))
                .andExpect(jsonPath("$[0].totalThreats").value(2))
                .andExpect(jsonPath("$[0].accountsTargeted").value(2))
                .andExpect(jsonPath("$[0].riskLevel").value("CRITICAL"))
                .andExpect(jsonPath("$[0].status").value("ACTIVE"))
                .andExpect(jsonPath("$[0].isBlocked").value(false))
                .andExpect(jsonPath("$[0].location").value("Frankfurt, Germany 🇩🇪"))
                .andExpect(jsonPath("$[0].threatCategories", hasItems("Multiple Failed Login Attempts", "Unauthorized Access Attempts")))
                // IP 2
                .andExpect(jsonPath("$[1].ipAddress").value("198.51.100.2"))
                .andExpect(jsonPath("$[1].totalThreats").value(1))
                .andExpect(jsonPath("$[1].accountsTargeted").value(1))
                .andExpect(jsonPath("$[1].riskLevel").value("LOW"))
                .andExpect(jsonPath("$[1].location").value("Location unavailable"));
    }

    @Test
    @DisplayName("Enforces genuine IP blocking and unblocking with HTTP 403 Forbidden perimeter rejection")
    void testBlockAndUnblockIpFunctionality() throws Exception {
        String targetIp = "203.0.113.50";
        LocalDateTime now = LocalDateTime.now();
        createAlert("ALT-BLK-1", "MULTIPLE_ATTEMPTS", "HIGH", targetIp, "victim_user", 85, "Chennai, India 🇮🇳", now.minusMinutes(30));

        // 1. Block the IP address
        mockMvc.perform(post("/api/system/threats/ips/block")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ipAddress\": \"" + targetIp + "\", \"reason\": \"Repeated brute-force password spraying\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.status").value("BLOCKED"))
                .andExpect(jsonPath("$.ipAddress").value(targetIp));

        // 2. Verify IP record now reports BLOCKED status
        mockMvc.perform(get("/api/system/threats/ips?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].ipAddress").value(targetIp))
                .andExpect(jsonPath("$[0].status").value("BLOCKED"))
                .andExpect(jsonPath("$[0].isBlocked").value(true))
                .andExpect(jsonPath("$[0].blockReason").value("Repeated brute-force password spraying"));

        // 3. Genuine enforcement test: request from targetIp must receive 403 Forbidden
        mockMvc.perform(get("/api/users")
                        .header("Authorization", "Bearer " + adminJwt)
                        .header("X-Forwarded-For", targetIp))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("IP_BLOCKED"));

        // 4. Unblock the IP address
        mockMvc.perform(post("/api/system/threats/ips/unblock")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ipAddress\": \"" + targetIp + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.status").value("ACTIVE"));

        // 5. Verification after unblock: request from targetIp is no longer forbidden
        mockMvc.perform(get("/api/users")
                        .header("Authorization", "Bearer " + adminJwt)
                        .header("X-Forwarded-For", targetIp))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Loopback and localhost IP addresses are safeguarded from accidental blocking")
    void testDisallowBlockingLoopback() throws Exception {
        mockMvc.perform(post("/api/system/threats/ips/block")
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ipAddress\": \"127.0.0.1\", \"reason\": \"Test self lockout\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message", containsString("cannot be blocked to prevent administrator self-lockout")));
    }

    @Test
    @DisplayName("Fetches detailed drawer telemetry for a specific IP address")
    void testIpDetailsEndpoint() throws Exception {
        String testIp = "192.0.2.15";
        LocalDateTime now = LocalDateTime.now();
        createAlert("ALT-DTL-1", "LOCATION", "MEDIUM", testIp, "david", 65, "Tokyo, Japan 🇯🇵", now.minusHours(5));

        mockMvc.perform(get("/api/system/threats/ips/" + testIp + "/details?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ipAddress").value(testIp))
                .andExpect(jsonPath("$.location").value("Tokyo, Japan 🇯🇵"))
                .andExpect(jsonPath("$.riskLevel").value("MEDIUM"))
                .andExpect(jsonPath("$.timeline", hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$.threatCategories", hasItem("Unusual Location Login")));
    }

    @Test
    @DisplayName("Localhost IPv6 0:0:0:0:0:0:0:1 is identified as Development Traffic with Low risk and loopback protection")
    void testLocalhostIdentificationRiskAndDrawer() throws Exception {
        String localhostIp = "0:0:0:0:0:0:0:1";
        LocalDateTime now = LocalDateTime.now();

        // 1. Record 3 authentic failed logins from localhost in LoginActivity
        for (int i = 1; i <= 3; i++) {
            com.securevault.model.LoginActivity la = new com.securevault.model.LoginActivity();
            la.setUsername("testuser");
            la.setOperatingSystem("Windows");
            la.setBrowser("Google Chrome");
            la.setIpAddress(localhostIp);
            la.setLocation("0:0:0:0:0:0:0:1 / Localhost");
            la.setStatus("FAILED");
            la.setLoginTime(now.minusMinutes(10 - i));
            loginActivityRepository.save(la);
        }

        // 2. Alert A: Multiple Failed Logins for testuser
        SecurityAlert alertA = new SecurityAlert();
        alertA.setId(UUID.randomUUID().toString());
        alertA.setAlertId("ALT-LOC-1");
        alertA.setRuleCode("RULE_FAILED_LOGINS");
        alertA.setThreatType("MULTIPLE_ATTEMPTS");
        alertA.setAlertTitle("Multiple Failed Login Attempts");
        alertA.setDescription("3 consecutive failed logins from localhost");
        alertA.setSeverity("HIGH");
        alertA.setOriginIp(localhostIp);
        alertA.setTargetUser("testuser");
        alertA.setRiskRate(85);
        alertA.setLocation("0:0:0:0:0:0:0:1 / Localhost");
        alertA.setInvestigationStatus("OPEN");
        alertA.setCreatedAt(now.minusMinutes(5));
        securityAlertRepository.save(alertA);

        // 3. Alert B: Alert with missing location (must NOT show Unusual Location Login in categories)
        SecurityAlert alertB = new SecurityAlert();
        alertB.setId(UUID.randomUUID().toString());
        alertB.setAlertId("ALT-LOC-2");
        alertB.setRuleCode("RULE_UNUSUAL_LOCATION");
        alertB.setThreatType("LOCATION");
        alertB.setAlertTitle("Login from Unusual Location");
        alertB.setDescription("Anomaly with unverified location");
        alertB.setSeverity("MEDIUM");
        alertB.setOriginIp(localhostIp);
        alertB.setTargetUser("testuser");
        alertB.setRiskRate(60);
        alertB.setLocation(null); // Location unavailable
        alertB.setInvestigationStatus("OPEN");
        alertB.setCreatedAt(now.minusMinutes(4));
        securityAlertRepository.save(alertB);

        // Test IP Risk Analysis list endpoint
        mockMvc.perform(get("/api/system/threats/ips?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].ipAddress").value(localhostIp))
                .andExpect(jsonPath("$[0].ipType").value("Localhost"))
                .andExpect(jsonPath("$[0].ipTypeLabel").value("Localhost / Development Traffic"))
                .andExpect(jsonPath("$[0].isLocalhost").value(true))
                .andExpect(jsonPath("$[0].location").value("Location unavailable"))
                .andExpect(jsonPath("$[0].isLocationAvailable").value(false))
                .andExpect(jsonPath("$[0].riskLevel").value("LOW"))
                .andExpect(jsonPath("$[0].riskExplanation", containsString("Localhost / Development Traffic")))
                .andExpect(jsonPath("$[0].riskFactors", hasItem(containsString("loopback interface"))))
                .andExpect(jsonPath("$[0].enforcementStatus").value("Loopback Protected (Blocking Disabled)"))
                .andExpect(jsonPath("$[0].statusLabel").value("Not Blocked"))
                .andExpect(jsonPath("$[0].isBlocked").value(false))
                .andExpect(jsonPath("$[0].failedLogins").value(3))
                .andExpect(jsonPath("$[0].accountsTargeted").value(1))
                .andExpect(jsonPath("$[0].threatCategories", hasItem("Multiple Failed Login Attempts")))
                .andExpect(jsonPath("$[0].threatCategories", not(hasItem("Unusual Location Login"))));

        // Test IP Details Drawer endpoint
        mockMvc.perform(get("/api/system/threats/ips/" + localhostIp + "/details?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ipAddress").value(localhostIp))
                .andExpect(jsonPath("$.ipType").value("Localhost"))
                .andExpect(jsonPath("$.isLocalhost").value(true))
                .andExpect(jsonPath("$.riskLevel").value("LOW"))
                .andExpect(jsonPath("$.riskExplanation", containsString("Localhost / Development Traffic")))
                .andExpect(jsonPath("$.enforcementStatus").value("Loopback Protected (Blocking Disabled)"))
                .andExpect(jsonPath("$.failedLogins").value(3))
                .andExpect(jsonPath("$.timeline", hasSize(2)));
    }
}
