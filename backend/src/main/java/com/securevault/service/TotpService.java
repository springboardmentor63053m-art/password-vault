package com.securevault.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

/**
 * Standard RFC 6238 TOTP & RFC 4226 HOTP Cryptographic Service.
 * Generates RFC 4648 Base32 secrets, generates real QR codes via ZXing,
 * validates 6-digit TOTP codes with small clock drift tolerance,
 * and securely creates and verifies one-time emergency recovery codes.
 */
@Service
public class TotpService {

    private static final String HMAC_ALGORITHM = "HmacSHA1";
    private static final int TIME_STEP_SECONDS = 30;
    private static final int DIGITS = 6;
    private static final int MOD_DIVISOR = 1_000_000;
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String RECOVERY_CODE_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // exclude ambiguous 0, O, 1, I

    private final SecureRandom secureRandom = new SecureRandom();
    private final PasswordEncoder passwordEncoder;

    public TotpService(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Generates a unique cryptographically secure 160-bit (20-byte) Base32 secret.
     */
    public String generateSecret() {
        byte[] bytes = new byte[20];
        secureRandom.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    /**
     * Builds standard RFC-compliant otpauth provisioning URI.
     */
    public String buildProvisioningUri(String email, String secret) {
        String label = "SecureVault:" + email;
        String issuer = "SecureVault";
        try {
            return String.format(
                    "otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
                    URLEncoder.encode(label, StandardCharsets.UTF_8).replace("+", "%20"),
                    secret,
                    URLEncoder.encode(issuer, StandardCharsets.UTF_8).replace("+", "%20"),
                    DIGITS,
                    TIME_STEP_SECONDS
            );
        } catch (Exception e) {
            return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + issuer;
        }
    }

    /**
     * Generates a real QR code image as Base64 SVG data URL with PNG fallback.
     * Pure vector SVG guarantees 100% headless server compatibility and crisp rendering.
     */
    public String generateQrCodeDataUrl(String otpauthUri) {
        try {
            QRCodeWriter qrCodeWriter = new QRCodeWriter();
            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
            hints.put(EncodeHintType.MARGIN, 1);

            BitMatrix bitMatrix = qrCodeWriter.encode(otpauthUri, BarcodeFormat.QR_CODE, 200, 200, hints);
            int width = bitMatrix.getWidth();
            int height = bitMatrix.getHeight();

            StringBuilder svg = new StringBuilder(4096);
            svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ")
               .append(width).append(" ").append(height).append("\" shape-rendering=\"crispEdges\">");
            svg.append("<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>");
            svg.append("<path fill=\"#000000\" d=\"");
            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {
                    if (bitMatrix.get(x, y)) {
                        svg.append("M").append(x).append(",").append(y).append("h1v1h-1z ");
                    }
                }
            }
            svg.append("\"/></svg>");

            String encoded = Base64.getEncoder().encodeToString(svg.toString().getBytes(StandardCharsets.UTF_8));
            return "data:image/svg+xml;base64," + encoded;
        } catch (Exception e) {
            try {
                QRCodeWriter qrCodeWriter = new QRCodeWriter();
                BitMatrix bitMatrix = qrCodeWriter.encode(otpauthUri, BarcodeFormat.QR_CODE, 240, 240);
                ByteArrayOutputStream pngOutputStream = new ByteArrayOutputStream();
                MatrixToImageWriter.writeToStream(bitMatrix, "PNG", pngOutputStream);
                return "data:image/png;base64," + Base64.getEncoder().encodeToString(pngOutputStream.toByteArray());
            } catch (Exception ex) {
                throw new RuntimeException("Failed to generate QR code", ex);
            }
        }
    }

    /**
     * Validates a 6-digit TOTP code against a Base32 secret with +/- 1 time step drift tolerance.
     */
    public boolean verifyTotp(String base32Secret, String inputCode) {
        if (base32Secret == null || inputCode == null) return false;
        String sanitizedCode = inputCode.trim().replaceAll("\\s+", "");
        if (!sanitizedCode.matches("^\\d{6}$")) return false;

        byte[] keyBytes = decodeBase32(base32Secret);
        if (keyBytes == null || keyBytes.length == 0) return false;

        long currentUnixTime = System.currentTimeMillis() / 1000L;
        long currentInterval = currentUnixTime / TIME_STEP_SECONDS;

        // Support small clock-drift tolerance: check T-1, T, T+1 (30 seconds drift tolerance)
        for (long window = -1; window <= 1; window++) {
            long checkInterval = currentInterval + window;
            String calculatedCode = calculateTotp(keyBytes, checkInterval);
            if (sanitizedCode.equals(calculatedCode)) {
                return true;
            }
        }

        return false;
    }

    private String calculateTotp(byte[] keyBytes, long timeInterval) {
        try {
            byte[] timeBytes = ByteBuffer.allocate(8).putLong(timeInterval).array();
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(keyBytes, HMAC_ALGORITHM));
            byte[] hash = mac.doFinal(timeBytes);

            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);

            int otp = binary % MOD_DIVISOR;
            return String.format("%06d", otp);
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Generates a set of 8 cryptographically secure one-time recovery codes in format XXXX-XXXX.
     */
    public List<String> generateRecoveryCodes() {
        List<String> codes = new ArrayList<>(8);
        for (int i = 0; i < 8; i++) {
            StringBuilder sb = new StringBuilder(9);
            for (int j = 0; j < 8; j++) {
                if (j == 4) sb.append("-");
                int idx = secureRandom.nextInt(RECOVERY_CODE_CHARS.length());
                sb.append(RECOVERY_CODE_CHARS.charAt(idx));
            }
            codes.add(sb.toString());
        }
        return codes;
    }

    /**
     * Hashes a recovery code for secure database storage.
     */
    public String hashRecoveryCode(String plaintextCode) {
        String normalized = normalizeRecoveryCode(plaintextCode);
        return passwordEncoder.encode(normalized);
    }

    /**
     * Checks if a user-supplied recovery code matches a stored hash.
     */
    public boolean verifyRecoveryCode(String plaintextCode, String storedHash) {
        if (plaintextCode == null || storedHash == null) return false;
        String normalized = normalizeRecoveryCode(plaintextCode);
        return passwordEncoder.matches(normalized, storedHash);
    }

    public String normalizeRecoveryCode(String code) {
        if (code == null) return "";
        return code.trim().toUpperCase().replaceAll("[^A-Z0-9]", "");
    }

    // -------------------------------------------------------------------------
    // RFC 4648 Base32 Encoding / Decoding
    // -------------------------------------------------------------------------

    private String encodeBase32(byte[] data) {
        StringBuilder sb = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;

        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                int index = (buffer >> bitsLeft) & 0x1F;
                sb.append(BASE32_ALPHABET.charAt(index));
            }
        }

        if (bitsLeft > 0) {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            sb.append(BASE32_ALPHABET.charAt(index));
        }

        return sb.toString();
    }

    private byte[] decodeBase32(String base32) {
        String clean = base32.trim().toUpperCase().replaceAll("[^A-Z2-7]", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bitsLeft = 0;

        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            int val = BASE32_ALPHABET.indexOf(c);
            if (val < 0) continue;

            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                out.write((buffer >> bitsLeft) & 0xFF);
            }
        }

        return out.toByteArray();
    }
}
