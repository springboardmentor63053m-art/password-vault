package com.securevault.controller;

import com.securevault.model.LoginActivity;
import com.securevault.model.SecurityAlert;
import com.securevault.model.User;
import com.securevault.repository.LoginActivityRepository;
import com.securevault.repository.SecurityAlertRepository;
import com.securevault.repository.SecurityEventRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.LocalDateTime;
import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:dev_loc_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
public class DeviceLocationAnalysisIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SecurityAlertRepository securityAlertRepository;

    @Autowired
    private SecurityEventRepository securityEventRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private LoginActivityRepository loginActivityRepository;

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private String adminToken;

    @BeforeEach
    public void setup() {
        securityAlertRepository.deleteAll();
        securityEventRepository.deleteAll();
        loginActivityRepository.deleteAll();
        userRepository.deleteAll();

        // Create admin user for auth
        User admin = new User();
        admin.setId(UUID.randomUUID().toString());
        admin.setFullName("Admin Tester");
        admin.setUsername("admin_tester");
        admin.setEmail("admin@securevault.local");
        admin.setPassword(passwordEncoder.encode("SecretPass123!"));
        admin.setRole("ADMIN");
        admin.setIsActive(true);
        userRepository.save(admin);

        adminToken = jwtUtils.generateToken(admin.getEmail(), admin.getUsername(), admin.getId());
    }

    @Test
    @DisplayName("Verify OS, Browser, Location, and Device Familiarity analysis calculations")
    public void testDeviceAndLocationCalculations() throws Exception {
        // Create user with known device profile
        User user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setFullName("Alice User");
        user.setUsername("alice");
        user.setEmail("alice@test.local");
        user.setPassword(passwordEncoder.encode("pass123"));
        user.setRole("USER");
        user.setIsActive(true);
        user.setKnownDevices("FP-ALICE-KNOWN");
        userRepository.save(user);

        LocalDateTime now = LocalDateTime.now();

        // Alert 1: Windows / Chrome / Chennai / Known Device
        SecurityAlert a1 = new SecurityAlert();
        a1.setAlertId("ALT-TEST-001");
        a1.setRuleCode("RULE-FAILED-LOGINS");
        a1.setThreatType("MULTIPLE_ATTEMPTS");
        a1.setAlertTitle("Multiple Failed Attempts");
        a1.setSeverity("HIGH");
        a1.setOriginIp("198.51.100.10");
        a1.setLocation("Chennai, India");
        a1.setDevice("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36");
        a1.setDeviceFingerprint("FP-ALICE-KNOWN");
        a1.setTargetUser("alice");
        a1.setCreatedAt(now.minusHours(2));
        securityAlertRepository.save(a1);

        // Alert 2: macOS / Safari / San Francisco / New Device (RULE-NEW-DEVICE)
        SecurityAlert a2 = new SecurityAlert();
        a2.setAlertId("ALT-TEST-002");
        a2.setRuleCode("RULE-NEW-DEVICE");
        a2.setThreatType("NEW_DEVICE");
        a2.setAlertTitle("New Unrecognized Device");
        a2.setSeverity("MEDIUM");
        a2.setOriginIp("198.51.100.20");
        a2.setLocation("San Francisco, US");
        a2.setDevice("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15");
        a2.setDeviceFingerprint("FP-BOB-NEW");
        a2.setTargetUser("bob");
        a2.setCreatedAt(now.minusHours(3));
        securityAlertRepository.save(a2);

        // Alert 3: Linux / Firefox / Frankfurt / Known Device
        SecurityAlert a3 = new SecurityAlert();
        a3.setAlertId("ALT-TEST-003");
        a3.setRuleCode("RULE-UNUSUAL-SESSION");
        a3.setThreatType("UNUSUAL_SESSION");
        a3.setAlertTitle("Unusual Session Activity");
        a3.setSeverity("LOW");
        a3.setOriginIp("198.51.100.30");
        a3.setLocation("Frankfurt, Germany");
        a3.setDevice("Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0");
        a3.setDeviceFingerprint("FP-ALICE-KNOWN");
        a3.setTargetUser("alice");
        a3.setCreatedAt(now.minusHours(4));
        securityAlertRepository.save(a3);

        // Alert 4: Unknown OS / Other Browser / Localhost location (fallbacks to Unknown) / Unknown Device
        SecurityAlert a4 = new SecurityAlert();
        a4.setAlertId("ALT-TEST-004");
        a4.setRuleCode("RULE-UNAUTHORIZED-ACCESS");
        a4.setThreatType("ACCESS_DENIED");
        a4.setAlertTitle("Unauthorized Access");
        a4.setSeverity("CRITICAL");
        a4.setOriginIp("127.0.0.1");
        a4.setLocation("127.0.0.1 / Localhost");
        a4.setDevice(null);
        a4.setDeviceFingerprint(null);
        a4.setTargetUser(null);
        a4.setCreatedAt(now.minusHours(5));
        securityAlertRepository.save(a4);

        // Test Standalone Endpoint
        mockMvc.perform(get("/api/system/threats/devices?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats", is(4)))
                .andExpect(jsonPath("$.uniqueDevicesCount", is(3)))
                // Operating Systems (Windows, macOS, Linux, Unknown each 1 threat = 25.0%)
                .andExpect(jsonPath("$.operatingSystems", hasSize(4)))
                .andExpect(jsonPath("$.operatingSystems[*].name", containsInAnyOrder("Windows", "macOS", "Linux", "Unknown")))
                .andExpect(jsonPath("$.operatingSystems[0].count", is(1)))
                .andExpect(jsonPath("$.operatingSystems[0].percentage", is(25.0)))
                // Browsers (Google Chrome, Safari, Mozilla Firefox, Other / Unknown each 1 threat = 25.0%)
                .andExpect(jsonPath("$.browsers", hasSize(4)))
                .andExpect(jsonPath("$.browsers[*].name", containsInAnyOrder("Google Chrome", "Safari", "Mozilla Firefox", "Other / Unknown")))
                // Locations (Chennai, San Francisco, Frankfurt, Unknown each 1 threat = 25.0%)
                .andExpect(jsonPath("$.locations", hasSize(4)))
                .andExpect(jsonPath("$.locations[*].name", containsInAnyOrder("Chennai, India", "San Francisco, US", "Frankfurt, Germany", "Unknown")))
                // Device Familiarity (2 Known, 1 New / Unrecognized, 1 Unknown)
                .andExpect(jsonPath("$.deviceFamiliarity", hasSize(3)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Known Devices')].count", contains(2)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Known Devices')].percentage", contains(50.0)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'New / Unrecognized Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'New / Unrecognized Devices')].percentage", contains(25.0)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Unknown Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Unknown Devices')].percentage", contains(25.0)));
    }

    @Test
    @DisplayName("Verify empty database returns totalThreats = 0 and empty collections")
    public void testDeviceAndLocationZeroData() throws Exception {
        mockMvc.perform(get("/api/system/threats/devices?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats", is(0)))
                .andExpect(jsonPath("$.operatingSystems", hasSize(0)))
                .andExpect(jsonPath("$.browsers", hasSize(0)))
                .andExpect(jsonPath("$.locations", hasSize(0)))
                .andExpect(jsonPath("$.deviceFamiliarity", hasSize(0)));
    }

    @Test
    @DisplayName("Verify main threat dashboard response includes deviceAndLocationAnalysis payload")
    public void testMainThreatDashboardIntegration() throws Exception {
        mockMvc.perform(get("/api/system/threats?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deviceAndLocationAnalysis").exists())
                .andExpect(jsonPath("$.deviceAndLocationAnalysis.operatingSystems").isArray())
                .andExpect(jsonPath("$.deviceAndLocationAnalysis.browsers").isArray())
                .andExpect(jsonPath("$.deviceAndLocationAnalysis.locations").isArray())
                .andExpect(jsonPath("$.deviceAndLocationAnalysis.deviceFamiliarity").isArray());
    }

    @Test
    @DisplayName("Verify persistent sv_device_id cookie generation, re-use, and LoginActivity OS/browser storage")
    public void testLoginWithDeviceCookiePersistence() throws Exception {
        // Create user
        User user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setFullName("Cookie Test User");
        user.setUsername("cookie_user");
        user.setEmail("cookie@test.local");
        user.setPassword(passwordEncoder.encode("CookiePass123!"));
        user.setRole("USER");
        user.setIsActive(true);
        userRepository.save(user);

        String winChromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

        // 1. First login without cookie: should receive sv_device_id cookie and store Windows + Google Chrome
        MvcResult firstResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winChromeUa)
                        .content("{\"email\":\"cookie@test.local\",\"password\":\"CookiePass123!\",\"userAgent\":\"" + winChromeUa + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie deviceCookie = firstResult.getResponse().getCookie("sv_device_id");
        assertNotNull(deviceCookie, "sv_device_id cookie must be set on login");
        assertTrue(deviceCookie.isHttpOnly(), "sv_device_id cookie must be HttpOnly");
        assertEquals("/", deviceCookie.getPath(), "sv_device_id cookie path must be /");
        assertTrue(deviceCookie.getMaxAge() > 0, "sv_device_id cookie must have positive lifetime");

        String deviceId = deviceCookie.getValue();
        assertNotNull(deviceId);
        assertTrue(deviceId.startsWith("DEV-"), "Device ID should start with DEV- prefix");

        // Verify LoginActivity recorded
        java.util.List<LoginActivity> activities = loginActivityRepository.findAll();
        assertFalse(activities.isEmpty(), "Login activity should be saved");
        LoginActivity la = activities.get(activities.size() - 1);
        assertEquals("Windows", la.getOperatingSystem(), "Operating system must be recorded as Windows");
        assertEquals("Google Chrome", la.getBrowser(), "Browser must be recorded as Google Chrome");
        assertEquals(deviceId, la.getDeviceFingerprint(), "Device fingerprint must match the persistent device ID");

        // Verify device was added to user's known devices
        User updatedUser = userRepository.findByEmail("cookie@test.local").orElseThrow();
        assertNotNull(updatedUser.getKnownDevices());
        assertTrue(updatedUser.getKnownDevices().contains(deviceId), "Device ID must be registered as known device");

        // 2. Second login passing existing cookie: same device ID must be preserved
        MvcResult secondResult = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winChromeUa)
                        .cookie(deviceCookie)
                        .content("{\"email\":\"cookie@test.local\",\"password\":\"CookiePass123!\",\"userAgent\":\"" + winChromeUa + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie secondCookie = secondResult.getResponse().getCookie("sv_device_id");
        if (secondCookie != null) {
            assertEquals(deviceId, secondCookie.getValue(), "Second login should retain the same device ID");
        }
    }

    @Test
    @DisplayName("Verify alerts with missing device fingerprint are categorized as Unknown Devices, NOT New / Unrecognized")
    public void testDeviceFamiliarityMissingIdentifierVsUnrecognized() throws Exception {
        User user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setFullName("Device Tester");
        user.setUsername("dev_tester");
        user.setEmail("dev_tester@test.local");
        user.setPassword(passwordEncoder.encode("SecretPass123!"));
        user.setRole("USER");
        user.setIsActive(true);
        user.setKnownDevices("DEV-REGISTERED-TRUSTED");
        userRepository.save(user);

        LocalDateTime now = LocalDateTime.now();

        // 1. Alert with missing device fingerprint -> Must be classified as "Unknown Devices"
        SecurityAlert aMissing = new SecurityAlert();
        aMissing.setAlertId("ALT-MISSING-FP");
        aMissing.setRuleCode("RULE-FAILED-LOGINS");
        aMissing.setThreatType("MULTIPLE_ATTEMPTS");
        aMissing.setAlertTitle("Alert with Missing FP");
        aMissing.setSeverity("HIGH");
        aMissing.setOriginIp("198.51.100.10");
        aMissing.setLocation("Unknown");
        aMissing.setDevice(null);
        aMissing.setDeviceFingerprint(null);
        aMissing.setTargetUser("dev_tester");
        aMissing.setCreatedAt(now.minusHours(1));
        securityAlertRepository.save(aMissing);

        // 2. Alert with unrecognized device fingerprint -> Must be classified as "New / Unrecognized Devices"
        SecurityAlert aNew = new SecurityAlert();
        aNew.setAlertId("ALT-NEW-FP");
        aNew.setRuleCode("RULE-NEW-DEVICE");
        aNew.setThreatType("NEW_DEVICE");
        aNew.setAlertTitle("Alert with Unregistered FP");
        aNew.setSeverity("MEDIUM");
        aNew.setOriginIp("198.51.100.20");
        aNew.setLocation("Unknown");
        aNew.setDevice("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0");
        aNew.setDeviceFingerprint("DEV-UNREGISTERED-FOREIGN");
        aNew.setTargetUser("dev_tester");
        aNew.setCreatedAt(now.minusHours(2));
        securityAlertRepository.save(aNew);

        // 3. Alert with known registered device -> Must be classified as "Known Devices"
        SecurityAlert aKnown = new SecurityAlert();
        aKnown.setAlertId("ALT-KNOWN-FP");
        aKnown.setRuleCode("RULE-UNUSUAL-SESSION");
        aKnown.setThreatType("UNUSUAL_SESSION");
        aKnown.setAlertTitle("Alert with Known FP");
        aKnown.setSeverity("LOW");
        aKnown.setOriginIp("198.51.100.30");
        aKnown.setLocation("Unknown");
        aKnown.setDevice("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0");
        aKnown.setDeviceFingerprint("DEV-REGISTERED-TRUSTED");
        aKnown.setTargetUser("dev_tester");
        aKnown.setCreatedAt(now.minusHours(3));
        securityAlertRepository.save(aKnown);

        mockMvc.perform(get("/api/system/threats/devices?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats", is(3)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Known Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'New / Unrecognized Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Unknown Devices')].count", contains(1)));
    }

    @Test
    @DisplayName("Verify alert with missing device info resolves metadata from linked LoginActivity")
    public void testAlertLinkedToLoginActivityMetadataFallback() throws Exception {
        LocalDateTime now = LocalDateTime.now();

        // Create a LoginActivity for a Windows + Chrome login
        LoginActivity la = new LoginActivity();
        la.setUsername("admin_tester");
        la.setOperatingSystem("Windows");
        la.setBrowser("Google Chrome");
        la.setUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36");
        la.setDeviceFingerprint("DEV-LINKED-123");
        la.setIpAddress("127.0.0.1");
        la.setLocation("Localhost");
        la.setStatus("FAILED");
        la.setLoginTime(now.minusMinutes(5));
        la = loginActivityRepository.save(la);

        // Security alert referencing this login activity via relatedEventIds = LOG-{id}
        SecurityAlert alert = new SecurityAlert();
        alert.setAlertId("ALT-LINKED-TEST");
        alert.setRuleCode("RULE-FAILED-LOGINS");
        alert.setThreatType("MULTIPLE_ATTEMPTS");
        alert.setAlertTitle("Multiple Failed Attempts");
        alert.setSeverity("HIGH");
        alert.setOriginIp("127.0.0.1");
        alert.setLocation(null); // Localhost -> should sanitize to Unknown
        alert.setDevice(null); // Missing device -> should resolve from linked login activity
        alert.setDeviceFingerprint(null); // Missing fp -> should resolve from linked login activity
        alert.setTargetUser("admin_tester");
        alert.setRelatedEventIds("LOG-" + la.getId());
        alert.setCreatedAt(now.minusMinutes(5));
        securityAlertRepository.save(alert);

        mockMvc.perform(get("/api/system/threats/devices?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats", is(1)))
                .andExpect(jsonPath("$.operatingSystems[0].name", is("Windows")))
                .andExpect(jsonPath("$.browsers[0].name", is("Google Chrome")))
                .andExpect(jsonPath("$.locations[0].name", is("Unknown")));
    }

    @Test
    @DisplayName("Verify Chrome & Edge repeated login/logout, failed & successful logins, and strict user account device isolation")
    public void testChromeAndEdgeLoginLogoutAndUserDeviceIsolation() throws Exception {
        // 1. Create User A (Alice) and User B (Bob)
        User alice = new User();
        alice.setId(UUID.randomUUID().toString());
        alice.setFullName("Alice Smith");
        alice.setUsername("alice");
        alice.setEmail("alice@test.local");
        alice.setPassword(passwordEncoder.encode("AlicePass123!"));
        alice.setRole("USER");
        alice.setIsActive(true);
        userRepository.save(alice);

        User bob = new User();
        bob.setId(UUID.randomUUID().toString());
        bob.setFullName("Bob Jones");
        bob.setUsername("bob");
        bob.setEmail("bob@test.local");
        bob.setPassword(passwordEncoder.encode("BobPass123!"));
        bob.setRole("USER");
        bob.setIsActive(true);
        userRepository.save(bob);

        String winChromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
        String winEdgeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.2478.80";

        // 2. Alice logs in via Chrome (SUCCESS)
        MvcResult aliceLogin1 = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winChromeUa)
                        .content("{\"email\":\"alice@test.local\",\"password\":\"AlicePass123!\",\"userAgent\":\"" + winChromeUa + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie aliceCookie = aliceLogin1.getResponse().getCookie("sv_device_id");
        assertNotNull(aliceCookie, "sv_device_id cookie must be set on Alice's login");
        String aliceDeviceId = aliceCookie.getValue();
        assertTrue(aliceDeviceId.startsWith("DEV-"));

        // Verify LoginActivity for Alice Chrome SUCCESS
        java.util.List<LoginActivity> aliceActivities = loginActivityRepository.findTop10ByUsernameOrderByLoginTimeDesc("alice");
        assertFalse(aliceActivities.isEmpty());
        LoginActivity laAliceSuccess = aliceActivities.get(0);
        assertEquals("SUCCESS", laAliceSuccess.getStatus());
        assertEquals("Windows", laAliceSuccess.getOperatingSystem());
        assertEquals("Google Chrome", laAliceSuccess.getBrowser());
        assertEquals(aliceDeviceId, laAliceSuccess.getDeviceFingerprint());

        // Verify Alice has device registered, Bob does NOT
        User updatedAlice = userRepository.findByEmail("alice@test.local").orElseThrow();
        User freshBob = userRepository.findByEmail("bob@test.local").orElseThrow();
        assertTrue(updatedAlice.getKnownDevices().contains(aliceDeviceId), "Alice must have her Chrome device registered");
        assertTrue(freshBob.getKnownDevices() == null || !freshBob.getKnownDevices().contains(aliceDeviceId), "Bob must NOT have Alice's device registered");

        // 3. Repeated login for Alice with same cookie preserves cookie
        MvcResult aliceLogin2 = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winChromeUa)
                        .cookie(aliceCookie)
                        .content("{\"email\":\"alice@test.local\",\"password\":\"AlicePass123!\",\"userAgent\":\"" + winChromeUa + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie aliceCookie2 = aliceLogin2.getResponse().getCookie("sv_device_id");
        if (aliceCookie2 != null) {
            assertEquals(aliceDeviceId, aliceCookie2.getValue(), "Alice must retain the same device ID across repeated logins");
        }

        // 4. Alice failed login attempt with Chrome
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winChromeUa)
                        .cookie(aliceCookie)
                        .content("{\"email\":\"alice@test.local\",\"password\":\"WrongPassword!\",\"userAgent\":\"" + winChromeUa + "\"}"))
                .andExpect(status().isBadRequest());

        aliceActivities = loginActivityRepository.findTop10ByUsernameOrderByLoginTimeDesc("alice");
        LoginActivity laAliceFailed = aliceActivities.get(0);
        assertEquals("FAILED", laAliceFailed.getStatus());
        assertEquals("Windows", laAliceFailed.getOperatingSystem());
        assertEquals("Google Chrome", laAliceFailed.getBrowser());
        assertEquals(aliceDeviceId, laAliceFailed.getDeviceFingerprint());

        // 5. Bob logs in via Edge (SUCCESS)
        MvcResult bobLogin1 = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winEdgeUa)
                        .content("{\"email\":\"bob@test.local\",\"password\":\"BobPass123!\",\"userAgent\":\"" + winEdgeUa + "\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie bobCookie = bobLogin1.getResponse().getCookie("sv_device_id");
        assertNotNull(bobCookie, "sv_device_id cookie must be set on Bob's login");
        String bobDeviceId = bobCookie.getValue();
        assertTrue(bobDeviceId.startsWith("DEV-"));
        assertNotEquals(aliceDeviceId, bobDeviceId, "Alice and Bob on distinct sessions must have distinct device IDs");

        // Verify LoginActivity for Bob Edge SUCCESS
        java.util.List<LoginActivity> bobActivities = loginActivityRepository.findTop10ByUsernameOrderByLoginTimeDesc("bob");
        assertFalse(bobActivities.isEmpty());
        LoginActivity laBobSuccess = bobActivities.get(0);
        assertEquals("SUCCESS", laBobSuccess.getStatus());
        assertEquals("Windows", laBobSuccess.getOperatingSystem());
        assertEquals("Microsoft Edge", laBobSuccess.getBrowser());
        assertEquals(bobDeviceId, laBobSuccess.getDeviceFingerprint());

        // Verify Bob has Edge device registered, Alice does NOT
        User updatedBob = userRepository.findByEmail("bob@test.local").orElseThrow();
        updatedAlice = userRepository.findByEmail("alice@test.local").orElseThrow();
        assertTrue(updatedBob.getKnownDevices().contains(bobDeviceId), "Bob must have his Edge device registered");
        assertFalse(updatedAlice.getKnownDevices().contains(bobDeviceId), "Alice must NOT have Bob's Edge device registered");

        // 6. Bob failed login attempt with Edge
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header("User-Agent", winEdgeUa)
                        .cookie(bobCookie)
                        .content("{\"email\":\"bob@test.local\",\"password\":\"WrongPassword!\",\"userAgent\":\"" + winEdgeUa + "\"}"))
                .andExpect(status().isBadRequest());

        bobActivities = loginActivityRepository.findTop10ByUsernameOrderByLoginTimeDesc("bob");
        LoginActivity laBobFailed = bobActivities.get(0);
        assertEquals("FAILED", laBobFailed.getStatus());
        assertEquals("Windows", laBobFailed.getOperatingSystem());
        assertEquals("Microsoft Edge", laBobFailed.getBrowser());
        assertEquals(bobDeviceId, laBobFailed.getDeviceFingerprint());

        // 7. Security Alert Device Familiarity Isolation Verification
        LocalDateTime now = LocalDateTime.now();

        // Alert A: Alice targeted using Alice's device -> KNOWN
        SecurityAlert alertA = new SecurityAlert();
        alertA.setAlertId("ALT-ALICE-KNOWN");
        alertA.setRuleCode("RULE-UNUSUAL-SESSION");
        alertA.setThreatType("UNUSUAL_SESSION");
        alertA.setAlertTitle("Alice Session Alert");
        alertA.setSeverity("LOW");
        alertA.setOriginIp("198.51.100.11");
        alertA.setLocation("Unknown");
        alertA.setDevice(winChromeUa);
        alertA.setDeviceFingerprint(aliceDeviceId);
        alertA.setTargetUser("alice");
        alertA.setCreatedAt(now.minusMinutes(10));
        securityAlertRepository.save(alertA);

        // Alert B: Bob targeted using Alice's device -> NEW / UNRECOGNIZED (Bob doesn't trust Alice's device!)
        SecurityAlert alertB = new SecurityAlert();
        alertB.setAlertId("ALT-BOB-UNRECOGNIZED");
        alertB.setRuleCode("RULE-NEW-DEVICE");
        alertB.setThreatType("NEW_DEVICE");
        alertB.setAlertTitle("Bob Foreign Device Alert");
        alertB.setSeverity("MEDIUM");
        alertB.setOriginIp("198.51.100.12");
        alertB.setLocation("Unknown");
        alertB.setDevice(winChromeUa);
        alertB.setDeviceFingerprint(aliceDeviceId); // Alice's device ID, NOT known to Bob!
        alertB.setTargetUser("bob");
        alertB.setCreatedAt(now.minusMinutes(8));
        securityAlertRepository.save(alertB);

        // Alert C: Bob targeted with missing device fingerprint -> UNKNOWN
        SecurityAlert alertC = new SecurityAlert();
        alertC.setAlertId("ALT-BOB-UNKNOWN");
        alertC.setRuleCode("RULE-FAILED-LOGINS");
        alertC.setThreatType("MULTIPLE_ATTEMPTS");
        alertC.setAlertTitle("Bob Missing Device Alert");
        alertC.setSeverity("HIGH");
        alertC.setOriginIp("198.51.100.13");
        alertC.setLocation("Unknown");
        alertC.setDevice(null);
        alertC.setDeviceFingerprint(null);
        alertC.setTargetUser("bob");
        alertC.setCreatedAt(now.minusMinutes(5));
        securityAlertRepository.save(alertC);

        // Test Standalone Endpoint
        mockMvc.perform(get("/api/system/threats/devices?dateRange=7d")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalThreats", is(3)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Known Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'New / Unrecognized Devices')].count", contains(1)))
                .andExpect(jsonPath("$.deviceFamiliarity[?(@.name == 'Unknown Devices')].count", contains(1)));
    }
}

