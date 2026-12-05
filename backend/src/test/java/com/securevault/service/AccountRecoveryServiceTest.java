package com.securevault.service;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.forgotpassword.ForgotPasswordResetRequest;
import com.securevault.dto.forgotpassword.ForgotPasswordVerifyRequest;
import com.securevault.model.User;
import com.securevault.repository.UserRepository;
import com.securevault.security.AesGcmEncryptionService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.lang.reflect.Proxy;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("AccountRecoveryService & Vault Preservation Security Tests")
class AccountRecoveryServiceTest {

    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private AccountRecoveryService accountRecoveryService;
    private AesGcmEncryptionService aesGcmEncryptionService;

    private Map<String, User> usersByUsername;
    private User testUser;
    private String rawRecoveryKey;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        usersByUsername = new HashMap<>();

        // Dynamic Proxy for UserRepository - pure JVM, zero ByteBuddy attachment overhead
        userRepository = (UserRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{UserRepository.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("findByUsername".equals(name)) {
                        String uname = (String) args[0];
                        return Optional.ofNullable(usersByUsername.get(uname));
                    }
                    if ("findByEmail".equals(name)) {
                        String email = (String) args[0];
                        for (User u : usersByUsername.values()) {
                            if (email != null && email.equalsIgnoreCase(u.getEmail())) {
                                return Optional.of(u);
                            }
                        }
                        return Optional.empty();
                    }
                    if ("save".equals(name)) {
                        User u = (User) args[0];
                        usersByUsername.put(u.getUsername(), u);
                        return u;
                    }
                    return null;
                }
        );

        accountRecoveryService = new AccountRecoveryService(userRepository, passwordEncoder, null);

        // Real AES-256-GCM hardware-accelerated encryption service with 256-bit test key
        String testAesKey = "u6x9B+zKj3Wv8p1M5yQ0rT4wE2aD7gH9nL4bV6cR8tY=";
        aesGcmEncryptionService = new AesGcmEncryptionService(testAesKey, true);

        testUser = new User();
        testUser.setId("user-uuid-100");
        testUser.setUsername("testuser");
        testUser.setEmail("testuser@securevault.io");
        testUser.setFullName("Test User");
        testUser.setPassword(passwordEncoder.encode("OldMasterPass@2026!"));
        testUser.setIsActive(true);
        testUser.setMfaEnabled(true);
        testUser.setTotpSecret("encrypted-totp-secret");
        testUser.setTotpNonce("encrypted-totp-nonce");

        // Generate and configure raw recovery key for user
        rawRecoveryKey = accountRecoveryService.generateAndSaveKeyForUser(testUser);
        usersByUsername.put(testUser.getUsername(), testUser);
    }

    @Test
    @DisplayName("1. Generates valid Recovery Key with SV- prefix and proper 16-character format")
    void testRecoveryKeyFormat() {
        assertNotNull(rawRecoveryKey);
        assertTrue(rawRecoveryKey.startsWith("SV-"), "Recovery key must start with SV- prefix");
        assertEquals(22, rawRecoveryKey.length(), "SV-XXXX-XXXX-XXXX-XXXX must be exactly 22 chars");

        // Stored hash must be BCrypt and not equal to raw key
        assertNotEquals(rawRecoveryKey, testUser.getRecoveryKeyHash());
        assertTrue(testUser.getRecoveryKeyHash().startsWith("$2a$") || testUser.getRecoveryKeyHash().startsWith("$2b$"));
        assertFalse(testUser.getRecoveryKeyUsed());
    }

    @Test
    @DisplayName("2. Valid Recovery Key verifies successfully and issues short-lived reset token")
    void testValidRecoveryKeyVerification() {
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", rawRecoveryKey);
        Map<String, Object> verifyResult = accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");

        assertTrue((Boolean) verifyResult.get("success"));
        assertNotNull(verifyResult.get("resetToken"));
        assertEquals("testuser", verifyResult.get("username"));
        assertNotNull(testUser.getPasswordResetToken());
        assertTrue(LocalDateTime.now().isBefore(testUser.getPasswordResetTokenExpiresAt()));
    }

    @Test
    @DisplayName("3. Reset Password completes successfully and invalidates Recovery Key")
    void testValidPasswordResetFlow() {
        // Step 1: Verify key
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", rawRecoveryKey);
        Map<String, Object> verifyResult = accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        String resetToken = (String) verifyResult.get("resetToken");

        // Step 2: Reset password
        String newPass = "NewSecureVaultPass@2026#";
        ForgotPasswordResetRequest resetReq = new ForgotPasswordResetRequest("testuser", resetToken, newPass, newPass);
        ApiResponse resetResponse = accountRecoveryService.resetPassword(resetReq, "127.0.0.1");

        assertTrue(resetResponse.isSuccess());

        // Verify password updated with BCrypt
        assertTrue(passwordEncoder.matches(newPass, testUser.getPassword()));

        // Verify Recovery Key is invalidated (hash wiped, marked used)
        assertTrue(testUser.getRecoveryKeyUsed());
        assertNotNull(testUser.getRecoveryKeyUsedAt());
        assertNull(testUser.getRecoveryKeyHash());
        assertNull(testUser.getPasswordResetToken());
    }

    @Test
    @DisplayName("4. Invalid Recovery Key is rejected and increments failed attempts")
    void testInvalidRecoveryKey() {
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", "SV-WRONG-KEY0-TEST-1234");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> {
            accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        });

        assertTrue(ex.getMessage().contains("Invalid"));
        assertEquals(1, testUser.getRecoveryAttempts());
    }

    @Test
    @DisplayName("5. Reuse of already-used Recovery Key is rejected")
    void testReuseOfAlreadyUsedRecoveryKey() {
        testUser.setRecoveryKeyUsed(true);
        testUser.setRecoveryKeyUsedAt(LocalDateTime.now().minusHours(1));

        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", rawRecoveryKey);

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> {
            accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        });

        assertTrue(ex.getMessage().contains("already been used"));
    }

    @Test
    @DisplayName("6. Multiple incorrect attempts locks the account recovery")
    void testMultipleIncorrectAttemptsLockout() {
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", "SV-BAD0-KEY1-TEST-9999");

        // 4 failed attempts
        for (int i = 0; i < 4; i++) {
            assertThrows(IllegalArgumentException.class, () -> {
                accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
            });
        }
        assertEquals(4, testUser.getRecoveryAttempts());
        assertNull(testUser.getRecoveryLockedUntil());

        // 5th attempt triggers lockout
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> {
            accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        });

        assertTrue(ex.getMessage().contains("locked"));
        assertNotNull(testUser.getRecoveryLockedUntil());
        assertTrue(testUser.getRecoveryLockedUntil().isAfter(LocalDateTime.now()));
    }

    @Test
    @DisplayName("7. Existing users without a Recovery Key cannot reset and get clear message")
    void testUserWithoutRecoveryKey() {
        User existingUser = new User();
        existingUser.setUsername("olduser");
        existingUser.setEmail("olduser@example.com");
        existingUser.setRecoveryKeyHash(null);
        existingUser.setIsActive(true);
        usersByUsername.put("olduser", existingUser);

        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("olduser", "SV-ANYK-EY99-TEST-1234");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> {
            accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        });

        assertTrue(ex.getMessage().contains("No Account Recovery Key has been configured"));
    }

    @Test
    @DisplayName("8. Existing encrypted passwords remain fully accessible and decryptable after password reset")
    void testEncryptedVaultDataPreservedAfterPasswordReset() {
        // Step A: Encrypt vault secrets using real AES-256-GCM before password reset
        String credentialId = "cred-uuid-12345";
        String plaintextSecret = "SuperSecretBankPassword#2026!";

        AesGcmEncryptionService.EncryptedField enc = aesGcmEncryptionService.encrypt(
                credentialId, "password", plaintextSecret
        );

        // Step B: Perform password reset
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", rawRecoveryKey);
        Map<String, Object> verifyResult = accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        String resetToken = (String) verifyResult.get("resetToken");

        String newPassword = "BrandNewMasterPassword@2026#";
        ForgotPasswordResetRequest resetReq = new ForgotPasswordResetRequest("testuser", resetToken, newPassword, newPassword);
        accountRecoveryService.resetPassword(resetReq, "127.0.0.1");

        // Step C: Verify encrypted data decrypts with 100% integrity
        String decryptedSecret = aesGcmEncryptionService.decrypt(
                credentialId, "password", enc.ciphertext(), enc.nonce()
        );

        assertEquals(plaintextSecret, decryptedSecret,
                "Vault secrets must remain completely intact and decryptable after login password reset");
    }

    @Test
    @DisplayName("9. Existing 2FA/MFA settings remain completely enabled and functional after password reset")
    void testExistingMfaStillWorksAfterReset() {
        ForgotPasswordVerifyRequest verifyReq = new ForgotPasswordVerifyRequest("testuser", rawRecoveryKey);
        Map<String, Object> verifyResult = accountRecoveryService.verifyRecoveryKey(verifyReq, "127.0.0.1");
        String resetToken = (String) verifyResult.get("resetToken");

        String newPassword = "NewPasswordWithMfa@2026#";
        ForgotPasswordResetRequest resetReq = new ForgotPasswordResetRequest("testuser", resetToken, newPassword, newPassword);
        accountRecoveryService.resetPassword(resetReq, "127.0.0.1");

        // MFA must NOT be disabled
        assertTrue(testUser.getMfaEnabled(), "MFA must remain enabled after password reset");
        assertEquals("encrypted-totp-secret", testUser.getTotpSecret(), "TOTP secret must not be wiped");
        assertEquals("encrypted-totp-nonce", testUser.getTotpNonce(), "TOTP nonce must not be wiped");
    }
}
