package com.securevault.util;

public class BrowserDetector {

    public static String detectBrowser(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "Unknown";
        }

        String ua = userAgent.toLowerCase();

        // Edge must precede Chrome because Edge user agent contains Chrome
        if (ua.contains("edg/") || ua.contains("edge/") || ua.contains("edge")) {
            return "Microsoft Edge";
        }
        // Opera must precede Chrome
        if (ua.contains("opr/") || ua.contains("opera")) {
            return "Opera";
        }
        // Brave
        if (ua.contains("brave")) {
            return "Brave";
        }
        // Samsung Internet
        if (ua.contains("samsungbrowser")) {
            return "Samsung Internet";
        }
        // Chrome
        if (ua.contains("chrome") || ua.contains("crios")) {
            return "Google Chrome";
        }
        // Firefox
        if (ua.contains("firefox") || ua.contains("fxios")) {
            return "Firefox";
        }
        // Safari (must not contain chrome)
        if (ua.contains("safari") && !ua.contains("chrome")) {
            return "Safari";
        }
        // Internet Explorer
        if (ua.contains("msie") || ua.contains("trident/")) {
            return "Internet Explorer";
        }

        return "Other";
    }
}
