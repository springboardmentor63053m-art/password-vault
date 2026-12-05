package com.securevault.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securevault.util.IpAddressUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class GeoLocationService {

    private static final Logger log = LoggerFactory.getLogger(GeoLocationService.class);

    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Map<String, String> locationCache = new ConcurrentHashMap<>();

    @Value("${app.geolocation.service-url:http://ip-api.com/json/{ip}?fields=status,country,regionName,city}")
    private String serviceUrlTemplate;

    @Value("${app.geolocation.timeout-ms:1500}")
    private int timeoutMs;

    public GeoLocationService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(1200))
                .build();
    }

    /**
     * Resolves approximate geographical location for an IP address.
     * 1. Returns "Localhost / Unavailable" for localhost (::1, 127.0.0.1, 0:0:0:0:0:0:0:1) and private IPs.
     * 2. Checks local in-memory cache for fast, non-blocking response.
     * 3. Queries geolocation service with strict timeout without blocking authentication.
     * 4. Returns "Unavailable" if lookup fails.
     */
    public String resolveLocation(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return "Unavailable";
        }

        String cleanIp = ipAddress.trim();

        // 1. Check for localhost / private IP
        if (IpAddressUtils.isLocalOrPrivateIp(cleanIp)) {
            return "Localhost / Unavailable";
        }

        // 2. Check cache
        if (locationCache.containsKey(cleanIp)) {
            return locationCache.get(cleanIp);
        }

        // 3. Query geolocation endpoint
        try {
            String url = serviceUrlTemplate.replace("{ip}", cleanIp);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofMillis(Math.max(500, timeoutMs)))
                    .header("User-Agent", "SecureVault-GeoLocation/1.0")
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 200 && response.body() != null) {
                JsonNode root = objectMapper.readTree(response.body());
                String status = root.path("status").asText("");
                if ("success".equalsIgnoreCase(status)) {
                    String city = root.path("city").asText("").trim();
                    String region = root.path("regionName").asText("").trim();
                    String country = root.path("country").asText("").trim();

                    StringBuilder sb = new StringBuilder();
                    if (!city.isEmpty()) sb.append(city);
                    if (!region.isEmpty()) {
                        if (sb.length() > 0) sb.append(", ");
                        sb.append(region);
                    }
                    if (!country.isEmpty()) {
                        if (sb.length() > 0) sb.append(", ");
                        sb.append(country);
                    }

                    String formatted = sb.toString();
                    if (!formatted.isEmpty()) {
                        locationCache.put(cleanIp, formatted);
                        return formatted;
                    }
                }
            }
        } catch (Exception e) {
            log.warn("GeoLocation lookup failed for IP {}: {}", cleanIp, e.getMessage());
        }

        // 4. Default when lookup is unavailable
        locationCache.put(cleanIp, "Unavailable");
        return "Unavailable";
    }
}
