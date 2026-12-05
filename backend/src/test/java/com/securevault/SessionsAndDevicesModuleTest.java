package com.securevault;

import com.securevault.dto.AuthResponse;
import com.securevault.dto.LoginRequest;
import com.securevault.dto.RegisterRequest;
import com.securevault.model.Device;
import com.securevault.model.User;
import com.securevault.model.UserSession;
import com.securevault.repository.DeviceRepository;
import com.securevault.repository.SessionRepository;
import com.securevault.repository.UserRepository;
import com.securevault.service.AuthService;
import com.securevault.service.DeviceService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
public class SessionsAndDevicesModuleTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthService authService;

    @Autowired
    private DeviceService deviceService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private SessionRepository sessionRepository;

    @Autowired
    private DeviceRepository deviceRepository;

    @Test
    @DisplayName("Complete Sessions and Devices Lifecycle, Multi-Browser Sync, and Revocation Verification")
    public void testCompleteSessionsAndDevicesModule() throws Exception {
        String testEmail = "test_sess_dev_" + UUID.randomUUID().toString().substring(0, 8) + "@securevault.local";
        String testPassword = "SuperSecurePassword123!#";

        // 1. Register test user
        RegisterRequest regReq = new RegisterRequest();
        regReq.setFullName("Session Device Tester");
        regReq.setEmail(testEmail);
        regReq.setPassword(testPassword);
        AuthResponse regResp = authService.register(regReq);
        assertNotNull(regResp);
        assertTrue(regResp.isSuccess());

        User testUser = userRepository.findByEmail(testEmail).orElseThrow();
        String userId = testUser.getId();

        // 2. Log in using Chrome
        String chromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        String chromeDeviceId = UUID.randomUUID().toString();

        LoginRequest chromeLogin = new LoginRequest();
        chromeLogin.setEmail(testEmail);
        chromeLogin.setPassword(testPassword);
        chromeLogin.setUserAgent(chromeUserAgent);
        chromeLogin.setClientIp("192.168.1.101");
        chromeLogin.setDeviceFingerprint(chromeDeviceId);

        AuthResponse chromeAuth = authService.login(chromeLogin);
        assertNotNull(chromeAuth);
        assertTrue(chromeAuth.isSuccess());
        assertNotNull(chromeAuth.getToken());
        assertNotNull(chromeAuth.getRefreshToken(), "Refresh token must be returned upon successful login");

        // Verify Chrome device registered in database
        List<Device> userDevicesAfterChrome = deviceRepository.findByUserId(userId);
        assertFalse(userDevicesAfterChrome.isEmpty(), "Device record must be registered for Chrome login");
        Device chromeDevice = userDevicesAfterChrome.stream()
                .filter(d -> d.getDeviceName().contains("Chrome"))
                .findFirst()
                .orElse(null);
        assertNotNull(chromeDevice, "Chrome device record must exist");
        assertEquals("Windows", chromeDevice.getDeviceOs());
        assertEquals("Desktop", chromeDevice.getDeviceType());
        assertNotNull(chromeDevice.getFirstSeen());
        assertNotNull(chromeDevice.getLastSeen());
        assertFalse(chromeDevice.getIsTrusted());
        assertTrue(chromeDevice.getIsRecognized());

        // Verify Chrome session created and associated with device
        List<UserSession> activeSessions1 = sessionRepository.findByUserIdAndRevokedAtIsNullAndExpiresAtAfter(userId, LocalDateTime.now());
        assertEquals(1, activeSessions1.size(), "One active session must exist after first login");
        UserSession chromeSession = activeSessions1.get(0);
        assertEquals(chromeDevice.getDeviceId(), chromeSession.getDeviceId(), "Session must be associated with the registered device");
        assertEquals("Google Chrome", chromeSession.getBrowser());
        assertEquals("192.168.1.101", chromeSession.getIpAddress());
        assertNotNull(chromeSession.getRefreshTokenHash());
        // Verify refresh token hash is SHA-256 (64 hex characters)
        assertEquals(64, chromeSession.getRefreshTokenHash().length(), "Refresh token must be securely hashed as SHA-256");
        assertNotEquals(chromeAuth.getRefreshToken(), chromeSession.getRefreshTokenHash(), "Raw refresh token must never be stored");

        // 3. Log in using Edge with the same account
        String edgeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";
        String edgeDeviceId = UUID.randomUUID().toString();

        LoginRequest edgeLogin = new LoginRequest();
        edgeLogin.setEmail(testEmail);
        edgeLogin.setPassword(testPassword);
        edgeLogin.setUserAgent(edgeUserAgent);
        edgeLogin.setClientIp("192.168.1.102");
        edgeLogin.setDeviceFingerprint(edgeDeviceId);

        AuthResponse edgeAuth = authService.login(edgeLogin);
        assertNotNull(edgeAuth);
        assertTrue(edgeAuth.isSuccess());

        // 4. Verify two separate sessions are recorded
        List<UserSession> activeSessions2 = sessionRepository.findByUserIdAndRevokedAtIsNullAndExpiresAtAfter(userId, LocalDateTime.now());
        assertEquals(2, activeSessions2.size(), "Two separate sessions must exist (one Chrome, one Edge)");

        // 5. Verify Edge device registered and distinct
        List<Device> userDevicesAfterEdge = deviceRepository.findByUserId(userId);
        assertEquals(2, userDevicesAfterEdge.size(), "Two distinct devices must be registered");
        Device edgeDevice = userDevicesAfterEdge.stream()
                .filter(d -> d.getDeviceName().contains("Edge"))
                .findFirst()
                .orElse(null);
        assertNotNull(edgeDevice, "Edge device record must exist");
        assertNotEquals(chromeDevice.getDeviceId(), edgeDevice.getDeviceId());

        // 6. Test GET /api/user/sessions returns both sessions
        mockMvc.perform(get("/api/user/sessions")
                        .header("Authorization", "Bearer " + edgeAuth.getToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[?(@.isCurrent == true)]").exists());

        // 7. Test GET /api/user/devices returns both devices
        mockMvc.perform(get("/api/user/devices")
                        .header("Authorization", "Bearer " + edgeAuth.getToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        // 8. Test device trust update via API
        mockMvc.perform(post("/api/user/devices/" + edgeDevice.getDeviceId() + "/trust")
                        .header("Authorization", "Bearer " + edgeAuth.getToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isTrusted\": true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        Device reloadedEdgeDevice = deviceRepository.findById(edgeDevice.getDeviceId()).orElseThrow();
        assertTrue(reloadedEdgeDevice.getIsTrusted(), "Device must be marked trusted in database");

        // 9. Revoke the Chrome session from Edge
        mockMvc.perform(delete("/api/user/sessions/" + chromeSession.getSessionId())
                        .header("Authorization", "Bearer " + edgeAuth.getToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        // Verify Chrome session is revoked in database
        UserSession reloadedChromeSession = sessionRepository.findById(chromeSession.getSessionId()).orElseThrow();
        assertNotNull(reloadedChromeSession.getRevokedAt(), "Chrome session must be marked revoked in database");

        // 10. Verify Chrome token is immediately rejected on protected endpoint
        mockMvc.perform(get("/api/user/profile")
                        .header("Authorization", "Bearer " + chromeAuth.getToken()))
                .andExpect(status().isUnauthorized());

        // 11. Verify Edge token remains active and can access protected endpoint
        mockMvc.perform(get("/api/user/profile")
                        .header("Authorization", "Bearer " + edgeAuth.getToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(testEmail));

        // 12. Verify revoked Chrome refresh token is rejected
        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + chromeAuth.getRefreshToken() + "\"}"))
                .andExpect(status().isUnauthorized());

        // 13. Verify Edge refresh token works
        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + edgeAuth.getRefreshToken() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").exists());

        // 14. Verify removing a device respects ON DELETE SET NULL on sessions
        mockMvc.perform(delete("/api/user/devices/" + chromeDevice.getDeviceId())
                        .header("Authorization", "Bearer " + edgeAuth.getToken()))
                .andExpect(status().isOk());

        // Chrome device is deleted from devices table
        assertTrue(deviceRepository.findById(chromeDevice.getDeviceId()).isEmpty());
        // Chrome session row still exists in sessions table without breaking
        assertTrue(sessionRepository.findById(chromeSession.getSessionId()).isPresent());

        // Clean up test data
        sessionRepository.deleteAll(sessionRepository.findByUserId(userId));
        deviceRepository.deleteAll(deviceRepository.findByUserId(userId));
        userRepository.deleteById(userId);
    }
}
