package com.securevault.service.breach;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * Cryptographic and host-normalization helpers for HIBP breach checking.
 * All hash-bearing types override toString() to redact sensitive data.
 */
public final class HibpCryptoUtils {

    private HibpCryptoUtils() {
    }

    public static final class SplitHash {
        private final String prefix;
        private final String suffix;

        public SplitHash(String prefix, String suffix) {
            this.prefix = prefix;
            this.suffix = suffix;
        }

        public String getPrefix() {
            return prefix;
        }

        public String getSuffix() {
            return suffix;
        }

        @Override
        public String toString() {
            return "SplitHash{prefix='[REDACTED]', suffix='[REDACTED]'}";
        }
    }

    public static final class PrefixTarget {
        private final String credentialId;
        private final String suffix;

        public PrefixTarget(String credentialId, String suffix) {
            this.credentialId = credentialId;
            this.suffix = suffix;
        }

        public String getCredentialId() {
            return credentialId;
        }

        public String getSuffix() {
            return suffix;
        }

        @Override
        public String toString() {
            return "PrefixTarget{credentialId='" + credentialId + "', suffix='[REDACTED]'}";
        }
    }

    /**
     * Computes uppercase 40-character SHA-1 hex digest of plaintext input (UTF-8).
     */
    public static String sha1UppercaseHex(String plaintext) {
        if (plaintext == null) {
            throw new IllegalArgumentException("Input must not be null");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] digest = md.digest(plaintext.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format(Locale.ROOT, "%02X", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 MessageDigest algorithm unavailable", e);
        }
    }

    /**
     * Computes SHA-1 locally and splits into the 5-char prefix and 35-char suffix.
     */
    public static SplitHash hashAndSplit(String plaintextPassword) {
        String fullHash = sha1UppercaseHex(plaintextPassword);
        return new SplitHash(fullHash.substring(0, 5), fullHash.substring(5));
    }

    /**
     * Extracts normalized lowercase hostname (without leading www., port, path, or query)
     * from a saved website URL. Returns null if blank or unparseable.
     */
    public static String extractNormalizedHost(String websiteUrl) {
        if (websiteUrl == null || websiteUrl.trim().isEmpty()) {
            return null;
        }
        String candidate = websiteUrl.trim();
        if (!candidate.contains("://")) {
            candidate = "https://" + candidate;
        }
        try {
            URI uri = URI.create(candidate);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return null;
            }
            host = host.toLowerCase(Locale.ROOT).trim();
            if (host.startsWith("www.") && host.length() > 4) {
                host = host.substring(4);
            }
            if (host.endsWith(".")) {
                host = host.substring(0, host.length() - 1);
            }
            return host.isEmpty() ? null : host;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
