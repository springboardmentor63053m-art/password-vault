package com.securevault.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class PasswordValidatorTest {

    @Test
    @DisplayName("Should reject password shorter than 8 characters")
    void testShortPassword() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("Aa1!xyz", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertEquals("Very Weak", result.strengthLabel());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("at least 8 characters")));
    }

    @Test
    @DisplayName("Should reject password missing uppercase letter")
    void testMissingUppercase() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("mypassword123!", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("uppercase letter")));
    }

    @Test
    @DisplayName("Should reject password missing lowercase letter")
    void testMissingLowercase() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("MYPASSWORD123!", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("lowercase letter")));
    }

    @Test
    @DisplayName("Should reject password missing number")
    void testMissingNumber() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("MySecretPassword!", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("number")));
    }

    @Test
    @DisplayName("Should reject password missing special character")
    void testMissingSpecialChar() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("MySecretPass99", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("special character")));
    }

    @Test
    @DisplayName("Should reject common passwords like password123")
    void testCommonPassword() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("password123", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("too common")));
    }

    @Test
    @DisplayName("Should reject repeating characters like aaaa")
    void testRepeatingCharacters() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("Aaaaa123!Safe", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("repeating characters")));
    }

    @Test
    @DisplayName("Should reject keyboard sequences like qwerty or 1234")
    void testKeyboardSequences() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("Qwerty!2026Secure", "Jane Doe", "jane@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("predictable pattern")));
    }

    @Test
    @DisplayName("Should allow passwords containing parts of user's name")
    void testPasswordContainingNameAllowed() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("SecureJane99#Val", "Jane Doe", "other@example.com");
        assertTrue(result.valid());
        assertTrue(result.errors().isEmpty());
    }

    @Test
    @DisplayName("Should reject passwords containing email prefix")
    void testEmailInformation() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("SecureUser99#Val", "Jane Doe", "user@example.com");
        assertFalse(result.valid());
        assertTrue(result.errors().stream().anyMatch(e -> e.contains("email address")));
    }

    @Test
    @DisplayName("Should accept compliant strong password")
    void testValidStrongPassword() {
        PasswordValidator.ValidationResult result = PasswordValidator.validate("K9#mX2$pL9@vR8*w", "John Connor", "jconnor@skynet.org");
        assertTrue(result.valid());
        assertTrue(result.errors().isEmpty());
        assertTrue(result.score() >= 3);
        assertTrue(result.strengthLabel().equals("Strong") || result.strengthLabel().equals("Very Strong"));
    }
}
