package com.securevault.util;

import java.util.Locale;

/**
 * Utility for parsing operating systems, browsers, and location reliability
 * from User-Agent or formatted device telemetry strings.
 *
 * Strict constraint: IP addresses alone must never be used to guess an OS,
 * browser, physical device, or approximate location.
 */
public final class DeviceAndLocationDetector {

    private DeviceAndLocationDetector() {
        // Utility class
    }

    /**
     * Extracts operating system name:
     * Windows, Android, macOS, iOS, Linux, or Unknown.
     */
    public static String detectOperatingSystem(String userAgentOrDevice) {
        if (userAgentOrDevice == null || userAgentOrDevice.isBlank()) {
            return "Unknown";
        }

        String s = userAgentOrDevice.toLowerCase(Locale.ROOT).trim();

        // Android check must precede generic Linux
        if (s.contains("android")) {
            return "Android";
        }

        // iOS check must precede generic macOS
        if (s.contains("iphone") || s.contains("ipad") || s.contains("ipod") || s.contains("ios")) {
            return "iOS";
        }

        // Windows
        if (s.contains("windows") || s.contains("win32") || s.contains("win64") || s.contains("wow64") || s.contains("winnt")) {
            return "Windows";
        }

        // macOS
        if (s.contains("macintosh") || s.contains("mac os") || s.contains("macos") || s.contains("darwin") || s.contains("os x") || s.contains(" / mac")) {
            return "macOS";
        }

        // Linux
        if (s.contains("linux") || s.contains("x11") || s.contains("ubuntu") || s.contains("debian") || s.contains("fedora") || s.contains("centos") || s.contains("redhat")) {
            return "Linux";
        }

        return "Unknown";
    }

    /**
     * Extracts browser name:
     * Google Chrome, Microsoft Edge, Mozilla Firefox, Safari, or Other / Unknown.
     */
    public static String detectBrowser(String userAgentOrDevice) {
        if (userAgentOrDevice == null || userAgentOrDevice.isBlank()) {
            return "Other / Unknown";
        }

        String s = userAgentOrDevice.toLowerCase(Locale.ROOT).trim();

        // Edge must precede Chrome because Edge user agents often mention Chrome
        if (s.contains("edg/") || s.contains("edge/") || s.contains("edge")) {
            return "Microsoft Edge";
        }

        // Explicit third-party browsers that fall under Other / Unknown
        if (s.contains("opr/") || s.contains("opera") || s.contains("brave") || s.contains("samsungbrowser") || s.contains("msie") || s.contains("trident/")) {
            return "Other / Unknown";
        }

        // Chrome
        if (s.contains("chrome") || s.contains("crios") || s.contains("chromium")) {
            return "Google Chrome";
        }

        // Firefox
        if (s.contains("firefox") || s.contains("fxios")) {
            return "Mozilla Firefox";
        }

        // Safari (must not contain chrome or android)
        if (s.contains("safari") && !s.contains("chrome") && !s.contains("android")) {
            return "Safari";
        }

        return "Other / Unknown";
    }

    /**
     * Validates whether a location string is genuinely reliable.
     * Excludes loopback, private IP strings, missing placeholders, and dashes.
     */
    public static boolean isReliableLocation(String location) {
        if (location == null || location.isBlank()) {
            return false;
        }

        String s = location.trim().toLowerCase(Locale.ROOT);
        return !s.equals("unavailable") &&
               !s.equals("not available") &&
               !s.equals("unknown") &&
               !s.equals("—") &&
               !s.equals("-") &&
               !s.equals("null") &&
               !s.contains("127.0.0.1") &&
               !s.contains("localhost") &&
               !s.contains("::1") &&
               !s.contains("0:0:0:0") &&
               !s.contains("0:0:0:0:0:0:0:1") &&
               !IpAddressUtils.isLoopbackIp(s);
    }

    /**
     * Cleans and formats location name, falling back strictly to "Unknown".
     */
    public static String sanitizeLocation(String location) {
        if (!isReliableLocation(location)) {
            return "Unknown";
        }
        return location.trim();
    }
}
