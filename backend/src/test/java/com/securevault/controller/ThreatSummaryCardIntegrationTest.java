package com.securevault.controller;

import com.securevault.model.SecurityAlert;
import com.securevault.model.User;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;
import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:threat_cards_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
public class ThreatSummaryCardIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SecurityAlertRepository securityAlertRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private String adminJwt;

    @BeforeEach
    void setup() {
        securityAlertRepository.deleteAll();
        userRepository.deleteAll();

        User adminUser = new User("Admin", "admin_tester", "admin@securevault.local", passwordEncoder.encode("SecretPass@123"));
        adminUser.setRole("ADMIN");
        adminUser.setIsActive(true);
        userRepository.save(adminUser);

        adminJwt = jwtUtils.generateToken(adminUser.getEmail(), adminUser.getUsername(), adminUser.getId());
    }

    private SecurityAlert createAlert(String alertId, String severity, String originIp, Integer riskRate, LocalDateTime createdAt) {
        SecurityAlert alert = new SecurityAlert();
        alert.setId(UUID.randomUUID().toString());
        alert.setAlertId(alertId);
        alert.setRuleCode("RULE-TEST");
        alert.setThreatType("TEST_THREAT");
        alert.setAlertTitle("Threat " + alertId);
        alert.setDescription("Test Threat Description");
        alert.setSeverity(severity);
        alert.setOriginIp(originIp);
        alert.setRiskRate(riskRate);
        alert.setInvestigationStatus("OPEN");
        alert.setCreatedAt(createdAt);
        return securityAlertRepository.save(alert);
    }

    @Test
    @DisplayName("Zero-data scenario returns 0s and 'No previous data' for all 4 cards")
    void testZeroDataScenario() throws Exception {
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats").value(0))
                .andExpect(jsonPath("$.summaryCards.criticalThreats").value(0))
                .andExpect(jsonPath("$.summaryCards.highRiskIps").value(0))
                .andExpect(jsonPath("$.summaryCards.threatTrend.percentage").value(0.0))
                .andExpect(jsonPath("$.summaryCards.threatTrend.direction").value("NEUTRAL"))
                .andExpect(jsonPath("$.summaryCards.threatTrend.label").value("No previous data"))
                .andExpect(jsonPath("$.summaryCards.threatTrend.hasPreviousData").value(false));

        mockMvc.perform(get("/api/system/threats/summary?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats").value(0))
                .andExpect(jsonPath("$.criticalThreats").value(0))
                .andExpect(jsonPath("$.highRiskIps").value(0))
                .andExpect(jsonPath("$.threatTrend.label").value("No previous data"));
    }

    @Test
    @DisplayName("Calculates Total Threats, Critical Threats, distinct High-Risk IPs, and upward Trend correctly")
    void testThreatMetricsCalculationAndDistinctHighRiskIps() throws Exception {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime todayMorning = now.withHour(1).withMinute(0).withSecond(0);

        // Current period threats (today):
        // Alert 1: CRITICAL, IP A
        createAlert("ALT-001", "CRITICAL", "198.51.100.1", 95, todayMorning);
        // Alert 2: CRITICAL, IP A (Duplicate IP -> should only count once for High-Risk IPs)
        createAlert("ALT-002", "CRITICAL", "198.51.100.1", 90, todayMorning.plusMinutes(5));
        // Alert 3: HIGH, IP B (Distinct IP #2)
        createAlert("ALT-003", "HIGH", "198.51.100.2", 75, todayMorning.plusMinutes(10));
        // Alert 4: MEDIUM, IP C, riskRate 40 (Not high risk -> should NOT count as High-Risk IP)
        createAlert("ALT-004", "MEDIUM", "198.51.100.3", 40, todayMorning.plusMinutes(15));

        // Previous period threats (yesterday before equivalent time):
        // 2 threats yesterday morning
        LocalDateTime yesterdayMorning = todayMorning.minusDays(1);
        createAlert("ALT-PREV-1", "HIGH", "198.51.100.4", 80, yesterdayMorning);
        createAlert("ALT-PREV-2", "LOW", "198.51.100.5", 20, yesterdayMorning.plusMinutes(5));

        // Test Today filter:
        // Current threats = 4
        // Critical threats = 2
        // Distinct high-risk IPs = 2 (IP A and IP B)
        // Previous threats = 2
        // Trend = ((4 - 2) / 2) * 100 = +100.0% -> direction UP
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats").value(4))
                .andExpect(jsonPath("$.summaryCards.criticalThreats").value(2))
                .andExpect(jsonPath("$.summaryCards.highRiskIps").value(2))
                .andExpect(jsonPath("$.summaryCards.threatTrend.percentage").value(100.0))
                .andExpect(jsonPath("$.summaryCards.threatTrend.direction").value("UP"))
                .andExpect(jsonPath("$.summaryCards.threatTrend.hasPreviousData").value(true));
    }

    @Test
    @DisplayName("Downwards trend calculation works properly when current period threats decrease")
    void testDownwardsTrend() throws Exception {
        LocalDateTime now = LocalDateTime.now();

        // Current 7d period: 1 alert 2 days ago
        createAlert("ALT-CUR-1", "HIGH", "203.0.113.1", 85, now.minusDays(2));

        // Previous 7d period (between 7 and 14 days ago): 4 alerts
        createAlert("ALT-OLD-1", "CRITICAL", "203.0.113.2", 90, now.minusDays(8));
        createAlert("ALT-OLD-2", "HIGH", "203.0.113.3", 75, now.minusDays(9));
        createAlert("ALT-OLD-3", "MEDIUM", "203.0.113.4", 50, now.minusDays(10));
        createAlert("ALT-OLD-4", "LOW", "203.0.113.5", 30, now.minusDays(11));

        // ((1 - 4) / 4) * 100 = -75.0% -> direction DOWN
        mockMvc.perform(get("/api/system/threats?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.summaryCards.totalThreats").value(1))
                .andExpect(jsonPath("$.summaryCards.criticalThreats").value(0))
                .andExpect(jsonPath("$.summaryCards.highRiskIps").value(1))
                .andExpect(jsonPath("$.summaryCards.threatTrend.percentage").value(-75.0))
                .andExpect(jsonPath("$.summaryCards.threatTrend.direction").value("DOWN"));
    }

    @Test
    @DisplayName("Supports all 4 date range parameters (today, 7d, 30d, 90d)")
    void testAllDateRanges() throws Exception {
        String[] ranges = new String[]{"today", "7d", "30d", "90d"};
        for (String range : ranges) {
            mockMvc.perform(get("/api/system/threats?dateRange=" + range)
                            .header("Authorization", "Bearer " + adminJwt))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.summaryCards").exists())
                    .andExpect(jsonPath("$.summaryCards.totalThreats").exists())
                    .andExpect(jsonPath("$.summaryCards.criticalThreats").exists())
                    .andExpect(jsonPath("$.summaryCards.highRiskIps").exists())
                    .andExpect(jsonPath("$.summaryCards.threatTrend").exists());
        }
    }

    @Test
    @DisplayName("Threat Trends Over Time generates zero-filled series for Low, Medium, High, and Critical")
    void testThreatTrendsOverTimeGroupingAndZeroFill() throws Exception {
        // Zero-data check for 7d (must return 7 zero-filled days)
        mockMvc.perform(get("/api/system/threats?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTrends", hasSize(7)))
                .andExpect(jsonPath("$.threatTrends[0].low").value(0))
                .andExpect(jsonPath("$.threatTrends[0].medium").value(0))
                .andExpect(jsonPath("$.threatTrends[0].high").value(0))
                .andExpect(jsonPath("$.threatTrends[0].critical").value(0))
                .andExpect(jsonPath("$.threatTrends[0].total").value(0));

        // Dedicated trends endpoint check
        mockMvc.perform(get("/api/system/threats/trends?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(7)));

        // Create threats with different severities today
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime todayMorning = now.withHour(1).withMinute(0).withSecond(0);
        createAlert("ALT-T1", "CRITICAL", "192.168.1.1", 90, todayMorning);
        createAlert("ALT-T2", "CRITICAL", "192.168.1.2", 95, todayMorning.plusMinutes(2));
        createAlert("ALT-T3", "HIGH", "192.168.1.3", 75, todayMorning.plusMinutes(4));
        createAlert("ALT-T4", "MEDIUM", "192.168.1.4", 50, todayMorning.plusMinutes(6));
        createAlert("ALT-T5", "LOW", "192.168.1.5", 25, todayMorning.plusMinutes(8));

        // Test Today trends (8 buckets of 3 hours)
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTrends", hasSize(8)))
                // Bucket 0 (00:00 to 03:00) contains the 1:00 AM alerts
                .andExpect(jsonPath("$.threatTrends[0].critical").value(2))
                .andExpect(jsonPath("$.threatTrends[0].high").value(1))
                .andExpect(jsonPath("$.threatTrends[0].medium").value(1))
                .andExpect(jsonPath("$.threatTrends[0].low").value(1))
                .andExpect(jsonPath("$.threatTrends[0].total").value(5));

        // Test 30d and 90d sizes
        mockMvc.perform(get("/api/system/threats?dateRange=30d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTrends", hasSize(30)));

        mockMvc.perform(get("/api/system/threats?dateRange=90d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTrends", hasSize(90)));
    }

    private SecurityAlert createAlertWithType(String alertId, String threatType, String severity, String originIp, Integer riskRate, LocalDateTime createdAt) {
        SecurityAlert alert = new SecurityAlert();
        alert.setId(UUID.randomUUID().toString());
        alert.setAlertId(alertId);
        alert.setRuleCode("RULE-" + threatType);
        alert.setThreatType(threatType);
        alert.setAlertTitle("Threat " + alertId);
        alert.setDescription("Test Threat Description");
        alert.setSeverity(severity);
        alert.setOriginIp(originIp);
        alert.setRiskRate(riskRate);
        alert.setInvestigationStatus("OPEN");
        alert.setCreatedAt(createdAt);
        return securityAlertRepository.save(alert);
    }

    @Test
    @DisplayName("Threat Type Distribution returns sorted categories with percentages and handles zero-data")
    void testThreatTypeDistribution() throws Exception {
        // Zero-data check
        mockMvc.perform(get("/api/system/threats?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTypeDistribution", hasSize(0)));

        mockMvc.perform(get("/api/system/threats/distribution?dateRange=7d")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        // Create 3 Failed Logins, 1 New Device
        LocalDateTime now = LocalDateTime.now();
        createAlertWithType("ALT-D1", "MULTIPLE_ATTEMPTS", "CRITICAL", "192.168.1.10", 90, now.minusHours(1));
        createAlertWithType("ALT-D2", "MULTIPLE_ATTEMPTS", "CRITICAL", "192.168.1.11", 90, now.minusHours(2));
        createAlertWithType("ALT-D3", "MULTIPLE_ATTEMPTS", "HIGH", "192.168.1.12", 80, now.minusHours(3));
        createAlertWithType("ALT-D4", "NEW_DEVICE", "MEDIUM", "192.168.1.13", 50, now.minusHours(4));

        // Test distribution endpoint: total = 4
        // Item 0: MULTIPLE_ATTEMPTS (count = 3, 75.0%, isTop = true)
        // Item 1: NEW_DEVICE (count = 1, 25.0%)
        mockMvc.perform(get("/api/system/threats?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.threatTypeDistribution", hasSize(2)))
                .andExpect(jsonPath("$.threatTypeDistribution[0].type").value("MULTIPLE_ATTEMPTS"))
                .andExpect(jsonPath("$.threatTypeDistribution[0].label").value("Multiple Failed Login Attempts"))
                .andExpect(jsonPath("$.threatTypeDistribution[0].count").value(3))
                .andExpect(jsonPath("$.threatTypeDistribution[0].percentage").value(75.0))
                .andExpect(jsonPath("$.threatTypeDistribution[0].isTop").value(true))
                .andExpect(jsonPath("$.threatTypeDistribution[1].type").value("NEW_DEVICE"))
                .andExpect(jsonPath("$.threatTypeDistribution[1].label").value("Unfamiliar Device Login"))
                .andExpect(jsonPath("$.threatTypeDistribution[1].count").value(1))
                .andExpect(jsonPath("$.threatTypeDistribution[1].percentage").value(25.0));

        // Dedicated distribution endpoint
        mockMvc.perform(get("/api/system/threats/distribution?dateRange=today")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].type").value("MULTIPLE_ATTEMPTS"))
                .andExpect(jsonPath("$[0].count").value(3));
    }
}
