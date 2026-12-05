package com.securevault.service;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.UUID;

/**
 * Service for managing persistent, secure client device identifiers across login/logout.
 *
 * Requirements:
 * 1. Persistent, securely generated device identifier recognizing the browser/device across login and logout.
 * 2. Stored and validated securely using an HttpOnly cookie (sv_device_id).
 * 3. Configured with SameSite=Lax, Path=/, and 1-year persistence.
 * 4. Re‑uses existing device ID across logins; does not generate a new device ID on every login.
 * 5. Does not clear or invalidate the device cookie on logout, keeping device known.
 */
@Service
public class DeviceIdentifierService {

    public static final String DEVICE_COOKIE_NAME = "sv_device_id";
    private static final Duration COOKIE_MAX_AGE = Duration.ofDays(365);

    /**
     * Extracts existing valid device identifier or generates a new one,
     * attaching the persistent HttpOnly cookie to the response.
     */
    public String resolveOrGenerateDeviceId(HttpServletRequest request, HttpServletResponse response) {
        String existingId = extractDeviceId(request);
        String deviceId;
        if (isValidDeviceId(existingId)) {
            deviceId = existingId.trim();
        } else {
            // Prefix new UUID with DEV- to satisfy client expectations
            deviceId = "DEV-" + UUID.randomUUID().toString();
        }
        if (response != null) {
            setDeviceCookie(response, request, deviceId);
        }
        return deviceId;
    }

    /**
     * Extracts device identifier from HTTP request cookies.
     * Returns null if missing or invalid.
     */
    public String extractDeviceId(HttpServletRequest request) {
        if (request == null || request.getCookies() == null) {
            return null;
        }
        for (Cookie cookie : request.getCookies()) {
            if (DEVICE_COOKIE_NAME.equalsIgnoreCase(cookie.getName())) {
                String val = cookie.getValue();
                if (isValidDeviceId(val)) {
                    return val.trim();
                }
            }
        }
        return null;
    }

    /**
     * Attaches the persistent HttpOnly device cookie to the response.
     */
    public void setDeviceCookie(HttpServletResponse response, HttpServletRequest request, String deviceId) {
        boolean isSecure = isSecureRequest(request);
        ResponseCookie cookie = ResponseCookie.from(DEVICE_COOKIE_NAME, deviceId)
                .httpOnly(true)
                .secure(isSecure)
                .path("/")
                .maxAge(COOKIE_MAX_AGE)
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    /**
     * Normalizes a device identifier to ensure it fits within CHAR(36).
     * Strips legacy "DEV-" prefix if present.
     */
    public String normalizeDeviceId(String rawId) {
        if (rawId == null) return null;
        String s = rawId.trim();
        if (s.startsWith("DEV-")) {
            s = s.substring(4);
        }
        if (s.length() > 36) {
            return s.substring(0, 36);
        }
        return s;
    }

    /**
     * Validates whether a device identifier string is structurally sound.
     */
    public boolean isValidDeviceId(String deviceId) {
        if (deviceId == null || deviceId.isBlank()) {
            return false;
        }
        String s = deviceId.trim();
        if (s.startsWith("DEV-")) {
            s = s.substring(4);
        }
        return s.length() >= 8 && s.length() <= 64
                && !s.equalsIgnoreCase("null")
                && !s.equalsIgnoreCase("unknown")
                && !s.equalsIgnoreCase("unavailable")
                && !s.equalsIgnoreCase("undefined");
    }

    private boolean isSecureRequest(HttpServletRequest request) {
        if (request == null) return false;
        if (request.isSecure()) return true;
        String proto = request.getHeader("X-Forwarded-Proto");
        return "https".equalsIgnoreCase(proto);
    }
}
