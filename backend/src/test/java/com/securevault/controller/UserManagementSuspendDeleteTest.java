package com.securevault.controller;

import com.securevault.model.AuditLog;
import com.securevault.model.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:mgmt_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
public class UserManagementSuspendDeleteTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private JwtUtils jwtUtils;

    private User adminUser;
    private String adminToken;
    private User normalUser;

    @BeforeEach
    void setUp() {
        auditLogRepository.deleteAll();
        userRepository.deleteAll();

        adminUser = new User();
        adminUser.setId(UUID.randomUUID().toString());
        adminUser.setUsername("nksruthi06");
        adminUser.setEmail("nksruthi06@gmail.com");
        adminUser.setFullName("Admin Sruthi");
        adminUser.setPassword("Password123!");
        adminUser.setRole("ADMIN");
        adminUser.setIsActive(true);
        adminUser.setCreatedAt(LocalDateTime.now());
        adminUser = userRepository.save(adminUser);

        adminToken = jwtUtils.generateToken(adminUser.getEmail(), adminUser.getUsername(), adminUser.getId());

        normalUser = new User();
        normalUser.setId(UUID.randomUUID().toString());
        normalUser.setUsername("johndoe");
        normalUser.setEmail("johndoe@example.com");
        normalUser.setFullName("John Doe");
        normalUser.setPassword("Password123!");
        normalUser.setRole("USER");
        normalUser.setIsActive(true);
        normalUser.setCreatedAt(LocalDateTime.now());
        normalUser = userRepository.save(normalUser);
    }

    @Test
    @DisplayName("Toggle user status: Active -> Suspended -> Active with audit logging")
    void testToggleUserStatus() throws Exception {
        mockMvc.perform(patch("/api/users/" + normalUser.getId() + "/status")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isActive").value(false));

        User refreshed = userRepository.findById(normalUser.getId()).orElseThrow();
        assertFalse(refreshed.getIsActive());

        // Verify audit log created with Admin as actor and target user as resource
        List<AuditLog> logs = auditLogRepository.findAll();
        assertFalse(logs.isEmpty());
        AuditLog toggleLog = logs.stream()
                .filter(l -> "USER_STATUS_TOGGLED".equals(l.getAction()))
                .findFirst().orElseThrow();
        assertEquals(adminUser.getId(), toggleLog.getUserId(), "Actor user_id must be the Admin");
        assertEquals(adminUser.getUsername(), toggleLog.getUsername());
        assertEquals(normalUser.getId(), toggleLog.getResourceId(), "Resource ID must be target user");
        assertEquals("USER", toggleLog.getResourceType());

        // Toggle back to Active
        mockMvc.perform(patch("/api/users/" + normalUser.getId() + "/status")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isActive").value(true));

        refreshed = userRepository.findById(normalUser.getId()).orElseThrow();
        assertTrue(refreshed.getIsActive());
    }

    @Test
    @DisplayName("Admin cannot suspend their own account")
    void testAdminCannotSuspendSelf() throws Exception {
        mockMvc.perform(patch("/api/users/" + adminUser.getId() + "/status")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());

        User refreshed = userRepository.findById(adminUser.getId()).orElseThrow();
        assertTrue(refreshed.getIsActive());
    }

    @Test
    @DisplayName("Delete user permanently and preserve audit history")
    void testDeleteUserAndPreserveAuditHistory() throws Exception {
        // Create an initial audit log performed by normalUser
        AuditLog priorUserLog = new AuditLog(
                normalUser.getId(),
                normalUser.getUsername(),
                "CREDENTIAL_CREATED",
                "cred-1",
                "CREDENTIAL",
                "GitHub",
                "Chrome Desktop",
                "Created GitHub credential",
                "User created credential",
                "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(priorUserLog);

        // Delete normalUser
        mockMvc.perform(delete("/api/users/" + normalUser.getId())
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));

        // Normal user must be permanently removed from users table
        assertTrue(userRepository.findById(normalUser.getId()).isEmpty());

        // Verify audit records: both prior log and deletion log MUST be preserved
        List<AuditLog> logs = auditLogRepository.findAll();
        assertTrue(logs.size() >= 2, "Audit records must be preserved after user deletion");

        // Verify prior log has user_id set to NULL but username and details preserved
        AuditLog preservedPriorLog = logs.stream()
                .filter(l -> "CREDENTIAL_CREATED".equals(l.getAction()))
                .findFirst().orElseThrow();
        assertNull(preservedPriorLog.getUserId(), "Prior user audit log user_id must become NULL");
        assertEquals("johndoe", preservedPriorLog.getUsername(), "Username must be preserved in audit log");

        // Verify USER_DELETED log
        AuditLog deleteLog = logs.stream()
                .filter(l -> "USER_DELETED".equals(l.getAction()))
                .findFirst().orElseThrow();
        assertEquals(adminUser.getId(), deleteLog.getUserId(), "Admin who deleted the user must be the actor");
        assertEquals("John Doe", deleteLog.getResourceName(), "Deleted user's name must be preserved in resource name");
    }

    @Test
    @DisplayName("Admin cannot delete their own account")
    void testAdminCannotDeleteSelf() throws Exception {
        mockMvc.perform(delete("/api/users/" + adminUser.getId())
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());

        assertTrue(userRepository.findById(adminUser.getId()).isPresent());
    }

    @Test
    @DisplayName("Suspended user login displays 'Account is suspended.' message alone")
    void testSuspendedUserLoginMessage() throws Exception {
        // Suspend user
        normalUser.setIsActive(false);
        userRepository.save(normalUser);

        // Attempt login
        mockMvc.perform(post("/api/auth/login")
                        .contentType("application/json")
                        .content("{\"email\":\"johndoe@example.com\",\"password\":\"Password123!\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Account is suspended."));
    }
}
