package com.securevault.util;

import jakarta.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.stream.Collectors;

public class IpAddressUtils {

    private IpAddressUtils() {}

    /**
     * Extracts client IP securely.
     * Only trusts forwarded headers (X-Forwarded-For / X-Real-IP) if the direct
     * connection originates from an explicitly configured trusted proxy.
     */
    public static String getClientIp(HttpServletRequest request, String trustedProxiesConfig) {
        String remoteAddr = request.getRemoteAddr();
        if (remoteAddr == null || remoteAddr.isBlank()) {
            return "127.0.0.1";
        }

        Set<String> trusted = (trustedProxiesConfig != null && !trustedProxiesConfig.isBlank())
                ? Arrays.stream(trustedProxiesConfig.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .collect(Collectors.toSet())
                : Collections.emptySet();

        boolean isProxyTrusted = !trusted.isEmpty() && trusted.contains(remoteAddr);

        if (isProxyTrusted) {
            String forwarded = request.getHeader("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                String[] parts = forwarded.split(",");
                for (String part : parts) {
                    String candidate = part.trim();
                    if (!candidate.isBlank() && isValidIp(candidate)) {
                        return candidate;
                    }
                }
            }
            String realIp = request.getHeader("X-Real-IP");
            if (realIp != null && !realIp.isBlank() && isValidIp(realIp.trim())) {
                return realIp.trim();
            }
        }

        return remoteAddr;
    }

    private static boolean isValidIp(String ip) {
        if (ip == null || ip.isBlank() || ip.length() > 45) return false;
        try {
            InetAddress.getByName(ip);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Identifies whether an IP is loopback / localhost.
     * Covers IPv4 loopback (127.0.0.1, 127.0.0.0/8), IPv6 loopback (::1, 0:0:0:0:0:0:0:1),
     * and unspecified local addresses (0.0.0.0, ::).
     */
    public static boolean isLoopbackIp(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String cleanIp = ip.trim().toLowerCase(java.util.Locale.ROOT);
        if ("localhost".equals(cleanIp) ||
            "127.0.0.1".equals(cleanIp) ||
            "::1".equals(cleanIp) ||
            "0:0:0:0:0:0:0:1".equals(cleanIp) ||
            "0.0.0.0".equals(cleanIp) ||
            "::".equals(cleanIp)) {
            return true;
        }
        if (cleanIp.startsWith("127.")) {
            return true;
        }
        try {
            InetAddress addr = InetAddress.getByName(cleanIp);
            return addr.isLoopbackAddress() || addr.isAnyLocalAddress();
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Determines whether an IP belongs to private intranet ranges (RFC 1918, RFC 4193),
     * excluding loopback.
     */
    public static boolean isPrivateIp(String ip) {
        if (ip == null || ip.isBlank()) return false;
        if (isLoopbackIp(ip)) return false;
        String cleanIp = ip.trim();

        try {
            InetAddress addr = InetAddress.getByName(cleanIp);
            return addr.isSiteLocalAddress() || addr.isLinkLocalAddress();
        } catch (Exception e) {
            if (cleanIp.startsWith("10.") || cleanIp.startsWith("192.168.")) {
                return true;
            }
            if (cleanIp.startsWith("172.")) {
                String[] parts = cleanIp.split("\\.");
                if (parts.length >= 2) {
                    try {
                        int secondOctet = Integer.parseInt(parts[1]);
                        if (secondOctet >= 16 && secondOctet <= 31) return true;
                    } catch (NumberFormatException ignored) {}
                }
            }
            if (cleanIp.startsWith("169.254.")) {
                return true;
            }
            return false;
        }
    }

    /**
     * Determines whether an IP is loopback / localhost or private intranet IP.
     */
    public static boolean isLocalOrPrivateIp(String ip) {
        return isLoopbackIp(ip) || isPrivateIp(ip);
    }

    /**
     * Classifies the IP into one of: "Localhost", "Private", or "Public".
     */
    public static String getIpType(String ip) {
        if (isLoopbackIp(ip)) return "Localhost";
        if (isPrivateIp(ip)) return "Private";
        return "Public";
    }

    /**
     * User-facing descriptive traffic label.
     */
    public static String getIpTypeLabel(String ip) {
        if (isLoopbackIp(ip)) return "Localhost / Development Traffic";
        if (isPrivateIp(ip)) return "Private Network Traffic";
        return "External Public Traffic";
    }
}
