package com.securevault.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("AES-256-GCM Server-Side Cryptographic Service Tests")
class AesGcmEncryptionServiceTest {

    private AesGcmEncryptionService encryptionService;
    // Exactly 32 bytes (256 bits) after Base64 decode
    private static final String VALID_32BYTE_KEY = "zVRdq/pbdkVkUd/q6CQJ0cJBCmfIr+lxUlEcQKWkgyM=";

    @BeforeEach
    void setUp() {
        encryptionService = new AesGcmEncryptionService(VALID_32BYTE_KEY, true);
    }

    @Test
    @DisplayName("Startup fails when AES encryption key is null or empty")
    void testMissingOrEmptyKeyFailsStartup() {
        IllegalStateException ex1 = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService(null, true)
        );
        assertTrue(ex1.getMessage().contains("missing or empty"), "Must explain missing or empty key");

        IllegalStateException ex2 = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService("", true)
        );
        assertTrue(ex2.getMessage().contains("missing or empty"), "Must explain missing or empty key");

        IllegalStateException ex3 = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService("   ", true)
        );
        assertTrue(ex3.getMessage().contains("missing or empty"), "Must explain whitespace-only key");
    }

    @Test
    @DisplayName("Startup fails when AES encryption key is not valid Base64")
    void testInvalidBase64KeyFailsStartup() {
        IllegalStateException ex = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService("not-a-valid-base64-string-!@#$%^&*", true)
        );
        assertTrue(ex.getMessage().contains("not a valid Base64"), "Must indicate Base64 decode failure");
    }

    @Test
    @DisplayName("Startup fails when AES encryption key is not exactly 32 bytes (e.g. 16 bytes or 42 bytes)")
    void testWrongLengthKeyFailsStartup() {
        // 16 bytes (128 bits) Base64 encoded
        String key16Bytes = Base64.getEncoder().encodeToString(new byte[16]);
        IllegalStateException ex16 = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService(key16Bytes, true)
        );
        assertTrue(ex16.getMessage().contains("must be exactly 32 bytes"), "Must reject 16-byte key");
        assertTrue(ex16.getMessage().contains("16 bytes"), "Must state current length");

        // 42 bytes Base64 encoded
        String key42Bytes = Base64.getEncoder().encodeToString(new byte[42]);
        IllegalStateException ex42 = assertThrows(IllegalStateException.class, () ->
            new AesGcmEncryptionService(key42Bytes, true)
        );
        assertTrue(ex42.getMessage().contains("must be exactly 32 bytes"), "Must reject 42-byte key");
        assertTrue(ex42.getMessage().contains("42 bytes"), "Must state current length");
    }

    @Test
    @DisplayName("Successfully encrypts and decrypts sensitive credential values")
    void testEncryptAndDecryptSuccess() {
        String credentialId = "cred-uuid-101";
        String fieldName = "password";
        String secret = "EnterpriseSuperSecretPassword2026!#";

        AesGcmEncryptionService.EncryptedField encrypted = encryptionService.encrypt(credentialId, fieldName, secret);

        assertNotNull(encrypted.ciphertext());
        assertNotNull(encrypted.nonce());
        assertNotEquals(secret, encrypted.ciphertext());

        // Verify nonce is 12 bytes (Base64 decode length = 12)
        byte[] nonceBytes = Base64.getDecoder().decode(encrypted.nonce());
        assertEquals(12, nonceBytes.length, "AES-GCM nonce must be 12 bytes (96 bits)");

        String decrypted = encryptionService.decrypt(credentialId, fieldName, encrypted.ciphertext(), encrypted.nonce());
        assertEquals(secret, decrypted, "Decrypted text must match original plaintext secret");
    }

    @Test
    @DisplayName("Generates unique 12-byte nonces for every encryption operation (Never reuses nonces)")
    void testNonceUniqueness() {
        String credentialId = "cred-uuid-102";
        String fieldName = "password";
        String secret = "SamePasswordForBothEncryptions";

        AesGcmEncryptionService.EncryptedField enc1 = encryptionService.encrypt(credentialId, fieldName, secret);
        AesGcmEncryptionService.EncryptedField enc2 = encryptionService.encrypt(credentialId, fieldName, secret);

        assertNotEquals(enc1.nonce(), enc2.nonce(), "Nonces must be distinct for every single encryption");
        assertNotEquals(enc1.ciphertext(), enc2.ciphertext(), "Ciphertexts must differ due to unique nonces");
    }

    @Test
    @DisplayName("Decryption fails when ciphertext is modified (AEAD integrity verification)")
    void testTamperedCiphertextFails() {
        String credentialId = "cred-uuid-103";
        String fieldName = "password";
        String secret = "SensitiveBankingPin9876";

        AesGcmEncryptionService.EncryptedField encrypted = encryptionService.encrypt(credentialId, fieldName, secret);

        // Tamper with the ciphertext bytes
        byte[] cipherBytes = Base64.getDecoder().decode(encrypted.ciphertext());
        cipherBytes[0] ^= 0x55; // Flip bits
        String tamperedCiphertext = Base64.getEncoder().encodeToString(cipherBytes);

        assertThrows(SecurityException.class, () ->
            encryptionService.decrypt(credentialId, fieldName, tamperedCiphertext, encrypted.nonce()),
            "Tampered ciphertext must cause AEAD authentication tag failure and throw SecurityException"
        );
    }

    @Test
    @DisplayName("Decryption fails when AAD is modified (credentialId or fieldName changed)")
    void testTamperedAadFails() {
        String credentialId = "cred-uuid-104";
        String fieldName = "password";
        String secret = "AwsSecretKey998877";

        AesGcmEncryptionService.EncryptedField encrypted = encryptionService.encrypt(credentialId, fieldName, secret);

        // Attempt decrypt with altered credentialId
        assertThrows(SecurityException.class, () ->
            encryptionService.decrypt("cred-uuid-attacker-substituted", fieldName, encrypted.ciphertext(), encrypted.nonce()),
            "Altered credentialId in AAD must fail cryptographic integrity check"
        );

        // Attempt decrypt with altered fieldName
        assertThrows(SecurityException.class, () ->
            encryptionService.decrypt(credentialId, "username", encrypted.ciphertext(), encrypted.nonce()),
            "Altered fieldName in AAD must fail cryptographic integrity check"
        );
    }

    @Test
    @DisplayName("Null handling produces null ciphertext and safe null return on decrypt")
    void testNullHandling() {
        AesGcmEncryptionService.EncryptedField enc = encryptionService.encrypt("id-1", "field", null);
        assertNull(enc.ciphertext());
        assertNull(enc.nonce());

        assertNull(encryptionService.decrypt("id-1", "field", null, null));
    }
}
