package com.securevault.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securevault.dto.ChangePasswordRequest;
import com.securevault.dto.LoginRequest;
import com.securevault.dto.UpdateProfileRequest;
import com.securevault.model.User;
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

import java.util.UUID;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:profile_pwd_test_db;MODE=MySQL;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
        "spring.jpa.show-sql=false",
        "hibp.scheduler.enabled=false"
})
@AutoConfigureMockMvc
public class UserProfileAndChangePasswordIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private ObjectMapper objectMapper;

    private User testUser;
    private String userToken;
    private static final String INITIAL_PASSWORD = "StrongPassword@123";

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();

        testUser = new User();
        testUser.setId(UUID.randomUUID().toString());
        testUser.setUsername("alice_wonder");
        testUser.setEmail("alice@securevault.io");
        testUser.setFullName("Alice Wonderland");
        testUser.setPassword(passwordEncoder.encode(INITIAL_PASSWORD));
        testUser.setRole("USER");
        testUser.setIsActive(true);
        testUser = userRepository.save(testUser);

        userToken = jwtUtils.generateToken(testUser.getEmail(), testUser.getUsername(), testUser.getId());
    }

    @Test
    @DisplayName("1. Load authenticated user details from database")
    void testGetProfileLoadsRealDbData() throws Exception {
        mockMvc.perform(get("/api/user/profile")
                        .header("Authorization", "Bearer " + userToken)
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fullName", is("Alice Wonderland")))
                .andExpect(jsonPath("$.email", is("alice@securevault.io")))
                .andExpect(jsonPath("$.username", is("alice_wonder")));
    }

    @Test
    @DisplayName("2. Update full name persists in database")
    void testUpdateFullNameSuccess() throws Exception {
        UpdateProfileRequest request = new UpdateProfileRequest("Alice Cooper", "alice@securevault.io", null);

        mockMvc.perform(put("/api/user/profile")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success", is(true)))
                .andExpect(jsonPath("$.user.fullName", is("Alice Cooper")));

        // Verify direct DB persistence
        User refreshed = userRepository.findById(testUser.getId()).orElseThrow();
        assertEquals("Alice Cooper", refreshed.getFullName());
        assertEquals("alice@securevault.io", refreshed.getEmail());
    }

    @Test
    @DisplayName("3. Changing email without current password is rejected")
    void testChangeEmailWithoutPasswordRejected() throws Exception {
        UpdateProfileRequest request = new UpdateProfileRequest("Alice Wonderland", "alice.new@securevault.io", "");

        mockMvc.perform(put("/api/user/profile")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Current password is required")));

        // Verify email remained unchanged in DB
        User refreshed = userRepository.findById(testUser.getId()).orElseThrow();
        assertEquals("alice@securevault.io", refreshed.getEmail());
    }

    @Test
    @DisplayName("4. Changing email with wrong password is rejected")
    void testChangeEmailWithWrongPasswordRejected() throws Exception {
        UpdateProfileRequest request = new UpdateProfileRequest("Alice Wonderland", "alice.new@securevault.io", "WrongPassword!999");

        mockMvc.perform(put("/api/user/profile")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Incorrect current password")));

        // Verify email remained unchanged in DB
        User refreshed = userRepository.findById(testUser.getId()).orElseThrow();
        assertEquals("alice@securevault.io", refreshed.getEmail());
    }

    @Test
    @DisplayName("5. Changing email with valid current password succeeds and returns new JWT token")
    void testChangeEmailWithCorrectPasswordSuccess() throws Exception {
        UpdateProfileRequest request = new UpdateProfileRequest("Alice Wonderland", "alice.new@securevault.io", INITIAL_PASSWORD);

        mockMvc.perform(put("/api/user/profile")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success", is(true)))
                .andExpect(jsonPath("$.user.email", is("alice.new@securevault.io")))
                .andExpect(jsonPath("$.token", notNullValue()));

        // Verify email persisted in DB
        User refreshed = userRepository.findById(testUser.getId()).orElseThrow();
        assertEquals("alice.new@securevault.io", refreshed.getEmail());
    }

    @Test
    @DisplayName("6. Change password rejects mismatched new and confirm passwords")
    void testChangePasswordMismatchedPasswordsRejected() throws Exception {
        ChangePasswordRequest request = new ChangePasswordRequest(
                INITIAL_PASSWORD,
                "BrandNewPass#2026",
                "DifferentPass#2026"
        );

        mockMvc.perform(post("/api/user/change-password")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("do not match")));
    }

    @Test
    @DisplayName("7. Change password rejects incorrect current password")
    void testChangePasswordIncorrectCurrentPasswordRejected() throws Exception {
        ChangePasswordRequest request = new ChangePasswordRequest(
                "WrongCurrentPass#999",
                "BrandNewPass#2026",
                "BrandNewPass#2026"
        );

        mockMvc.perform(post("/api/user/change-password")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("Current password is incorrect")));
    }

    @Test
    @DisplayName("8. Change password rejects new password identical to current password")
    void testChangePasswordIdenticalPasswordRejected() throws Exception {
        ChangePasswordRequest request = new ChangePasswordRequest(
                INITIAL_PASSWORD,
                INITIAL_PASSWORD,
                INITIAL_PASSWORD
        );

        mockMvc.perform(post("/api/user/change-password")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", containsString("identical to your current password")));
    }

    @Test
    @DisplayName("9. Change password succeeds with valid details and user can login with new password")
    void testChangePasswordSuccessAndLoginWithNewPassword() throws Exception {
        String newPassword = "UltraSecure#Password987!";

        ChangePasswordRequest request = new ChangePasswordRequest(
                INITIAL_PASSWORD,
                newPassword,
                newPassword
        );

        mockMvc.perform(post("/api/user/change-password")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success", is(true)))
                .andExpect(jsonPath("$.message", containsString("Master password changed successfully")));

        // Verify login with old password fails
        LoginRequest oldLogin = new LoginRequest(testUser.getEmail(), INITIAL_PASSWORD);
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(oldLogin)))
                .andExpect(status().is4xxClientError());

        // Verify login with new password succeeds
        LoginRequest newLogin = new LoginRequest(testUser.getEmail(), newPassword);
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(newLogin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token", notNullValue()))
                .andExpect(jsonPath("$.user.email", is(testUser.getEmail())));
    }
}
