package com.securevault.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Server-Side Cryptographic Service using AES-256-GCM (Galois/Counter Mode).
 * 
 * Security Controls:
 * - 256-bit AES master key loaded from environment / configuration.
 * - 12-byte (96-bit) cryptographically secure random nonces generated per encryption.
 * - 128-bit GCM authentication tag providing AEAD (Authenticated Encryption with Associated Data).
 * - AAD binding each ciphertext to its credential ID and field name to prevent ciphertext splicing/substitution.
 * - Nonce uniqueness strictly maintained (never reuses a nonce).
 * - Plaintext secrets are never logged.
 */
@Service
public class AesGcmEncryptionService {

    private static final Logger log = LoggerFactory.getLogger(AesGcmEncryptionService.class);

    public static final String ALGORITHM = "AES/GCM/NoPadding";
    public static final int GCM_TAG_LENGTH_BITS = 128;
    public static final int GCM_NONCE_LENGTH_BYTES = 12;

    private final SecretKey secretKey;
    private final SecureRandom secureRandom;

    public record EncryptedField(String ciphertext, String nonce) {}

    @org.springframework.beans.factory.annotation.Autowired
    public AesGcmEncryptionService(@Value("${app.encryption.key:#{null}}") String configuredKey) {
        this.secureRandom = new SecureRandom();
        String effectiveKey;
        if (configuredKey != null) {
            effectiveKey = configuredKey;
        } else {
            effectiveKey = System.getenv("AES_ENCRYPTION_KEY");
        }
        this.secretKey = validateAndLoadKey(effectiveKey);
    }

    /**
     * Programmatic / Testing constructor allowing explicit key injection.
     */
    public AesGcmEncryptionService(String explicitKey, boolean isExplicit) {
        this.secureRandom = new SecureRandom();
        this.secretKey = validateAndLoadKey(explicitKey);
    }

    /**
     * Strictly validates and loads the AES-256 key from Base64 string.
     * Fails startup immediately if missing, empty, invalid Base64, or not exactly 32 bytes (256 bits).
     * Never generates a fallback key or pads/truncates invalid keys.
     */
    private SecretKey validateAndLoadKey(String keyString) {
        if (keyString == null || keyString.trim().isEmpty()) {
            throw new IllegalStateException(
                "CRITICAL CONFIGURATION ERROR: Environment variable 'AES_ENCRYPTION_KEY' is missing or empty. " +
                "SecureVault requires a 32-byte (256-bit) Base64-encoded AES key configured in the environment to start. " +
                "Please configure 'AES_ENCRYPTION_KEY' in your system environment."
            );
        }

        String cleaned = keyString.trim();
        if (cleaned.startsWith("<") && cleaned.endsWith(">") && cleaned.length() > 2) {
            cleaned = cleaned.substring(1, cleaned.length() - 1).trim();
        }
        if (cleaned.startsWith("\"") && cleaned.endsWith("\"") && cleaned.length() > 2) {
            cleaned = cleaned.substring(1, cleaned.length() - 1).trim();
        }
        if (cleaned.startsWith("'") && cleaned.endsWith("'") && cleaned.length() > 2) {
            cleaned = cleaned.substring(1, cleaned.length() - 1).trim();
        }

        byte[] decodedKey;
        try {
            decodedKey = Base64.getDecoder().decode(cleaned);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                "CRITICAL CONFIGURATION ERROR: Environment variable 'AES_ENCRYPTION_KEY' is not a valid Base64-encoded string.", e
            );
        }

        if (decodedKey.length != 32) {
            throw new IllegalStateException(
                "CRITICAL CONFIGURATION ERROR: Decoded 'AES_ENCRYPTION_KEY' must be exactly 32 bytes (256 bits) for AES-256-GCM. " +
                "Current decoded length: " + decodedKey.length + " bytes."
            );
        }

        return new SecretKeySpec(decodedKey, "AES");
    }

    /**
     * Encrypts plaintext using AES-256-GCM with a fresh 12-byte random nonce and AAD binding.
     *
     * @param credentialId The unique credential UUID (bound into AAD)
     * @param fieldName The name of the field (e.g. "password", "username", "notes", "keyValue")
     * @param plaintext The plaintext secret to encrypt
     * @return EncryptedField containing Base64 ciphertext and Base64 nonce
     */
    public EncryptedField encrypt(String credentialId, String fieldName, String plaintext) {
        if (plaintext == null) {
            return new EncryptedField(null, null);
        }

        try {
            // Generate cryptographically secure fresh 12-byte nonce
            byte[] nonce = new byte[GCM_NONCE_LENGTH_BYTES];
            secureRandom.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);

            // Bind Additional Authenticated Data (AAD): credentialId:fieldName
            String aad = buildAad(credentialId, fieldName);
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));

            byte[] cipherBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            String ciphertextBase64 = Base64.getEncoder().encodeToString(cipherBytes);
            String nonceBase64 = Base64.getEncoder().encodeToString(nonce);

            return new EncryptedField(ciphertextBase64, nonceBase64);
        } catch (Exception e) {
            log.error("Encryption failure for field: {}", fieldName);
            throw new RuntimeException("Cryptographic encryption failure", e);
        }
    }

    /**
     * Decrypts ciphertext using AES-256-GCM, verifying authentication tag and AAD binding.
     *
     * @param credentialId The unique credential UUID (must match AAD)
     * @param fieldName The name of the field (must match AAD)
     * @param ciphertextBase64 Base64 ciphertext
     * @param nonceBase64 Base64 nonce
     * @return Decrypted plaintext
     * @throws SecurityException if ciphertext, nonce, or AAD has been tampered with
     */
    public String decrypt(String credentialId, String fieldName, String ciphertextBase64, String nonceBase64) {
        if (ciphertextBase64 == null || nonceBase64 == null) {
            return null;
        }

        try {
            byte[] nonce = Base64.getDecoder().decode(nonceBase64);
            byte[] cipherBytes = Base64.getDecoder().decode(ciphertextBase64);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);

            // Re-apply identical AAD
            String aad = buildAad(credentialId, fieldName);
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));

            byte[] plainBytes = cipher.doFinal(cipherBytes);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (AEADBadTagException e) {
            log.warn("AEAD integrity check failed for credential {} field {}: unauthorized tampering or incorrect key/AAD detected", credentialId, fieldName);
            throw new SecurityException("Cryptographic integrity verification failed: ciphertext or AAD has been modified.", e);
        } catch (Exception e) {
            log.error("Decryption failure for field: {}", fieldName);
            throw new SecurityException("Unable to decrypt credential data.", e);
        }
    }

    /**
     * Key rotation helper: re-encrypts ciphertext with a new key and new nonce.
     */
    public EncryptedField rotateKey(String credentialId, String fieldName, String ciphertextBase64, String nonceBase64, SecretKey newKey) {
        String plaintext = decrypt(credentialId, fieldName, ciphertextBase64, nonceBase64);
        if (plaintext == null) {
            return new EncryptedField(null, null);
        }
        try {
            byte[] newNonce = new byte[GCM_NONCE_LENGTH_BYTES];
            secureRandom.nextBytes(newNonce);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, newNonce);
            cipher.init(Cipher.ENCRYPT_MODE, newKey, parameterSpec);

            String aad = buildAad(credentialId, fieldName);
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));

            byte[] cipherBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return new EncryptedField(
                Base64.getEncoder().encodeToString(cipherBytes),
                Base64.getEncoder().encodeToString(newNonce)
            );
        } catch (Exception e) {
            throw new RuntimeException("Key rotation failed", e);
        }
    }

    public static String buildAad(String credentialId, String fieldName) {
        return credentialId + ":" + fieldName;
    }

    /**
     * Generates a cryptographically secure 256-bit AES key (Base64-encoded).
     */
    public static String generateKeyBase64() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256, new SecureRandom());
            SecretKey key = keyGen.generateKey();
            return Base64.getEncoder().encodeToString(key.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("AES key generation not supported", e);
        }
    }
}
