package com.securevault.service.breach;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securevault.config.HibpProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/**
 * HTTP client for Have I Been Pwned (HIBP) APIs:
 * - Pwned Passwords Range API (k-anonymity, 5-char prefix only, Add-Padding: true)
 * - Breaches v3 catalog (/breaches)
 * - Optional Breached Account v3 endpoint (/breachedaccount/{email}, requires hibp.api-key)
 *
 * Uses Spring RestTemplate with configured connect/read timeouts, pacing delays,
 * exponential backoff retries, and zero logging of secrets, hashes, or API keys.
 */
@Component
public class HibpClient {

    private static final Logger log = LoggerFactory.getLogger(HibpClient.class);
    private static final Pattern PREFIX_PATTERN = Pattern.compile("^[0-9A-F]{5}$");

    private final HibpProperties properties;
    private final ObjectMapper objectMapper;
    private final RestTemplate restTemplate;

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class HibpBreachRecord {
        @JsonProperty("Name")
        private String name;

        @JsonProperty("Domain")
        private String domain;

        @JsonProperty("BreachDate")
        private String breachDate;

        @JsonProperty("PwnCount")
        private Long pwnCount;

        @JsonProperty("AddedDate")
        private String addedDate;

        public String getName() { return name; }
        public void setName(String name) { this.name = name; }

        public String getDomain() { return domain; }
        public void setDomain(String domain) { this.domain = domain; }

        public String getBreachDate() { return breachDate; }
        public void setBreachDate(String breachDate) { this.breachDate = breachDate; }

        public Long getPwnCount() { return pwnCount; }
        public void setPwnCount(Long pwnCount) { this.pwnCount = pwnCount; }

        public String getAddedDate() { return addedDate; }
        public void setAddedDate(String addedDate) { this.addedDate = addedDate; }
    }

    public static class HibpApiException extends RuntimeException {
        private final int statusCode;

        public HibpApiException(String message, int statusCode) {
            super(message);
            this.statusCode = statusCode;
        }

        public HibpApiException(String message, Throwable cause) {
            super(message, cause);
            this.statusCode = 0;
        }

        public int getStatusCode() {
            return statusCode;
        }
    }

    @Autowired
    public HibpClient(HibpProperties properties, ObjectMapper objectMapper) {
        this(properties, objectMapper, buildDefaultRestTemplate(properties));
    }

    public HibpClient(HibpProperties properties, ObjectMapper objectMapper, RestTemplate restTemplate) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.restTemplate = restTemplate;
    }

    private static RestTemplate buildDefaultRestTemplate(HibpProperties properties) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) Math.max(500L, properties.getConnectTimeoutMs()));
        factory.setReadTimeout((int) Math.max(500L, properties.getReadTimeoutMs()));
        return new RestTemplate(factory);
    }

    public RestTemplate getRestTemplate() {
        return restTemplate;
    }

    /**
     * Queries GET /range/{prefix} with Add-Padding: true and User-Agent.
     * Parses SUFFIX:COUNT lines and discards padding lines where COUNT <= 0.
     *
     * @param prefix Strictly 5 uppercase hex chars.
     * @return Map of uppercase 35-char suffix -> breach count (> 0).
     */
    public Map<String, Long> fetchPwnedPasswordRange(String prefix) {
        if (prefix == null || !PREFIX_PATTERN.matcher(prefix).matches()) {
            throw new IllegalArgumentException("Invalid k-anonymity prefix: must be exactly 5 hex characters.");
        }

        String baseUrl = stripTrailingSlash(properties.getPwnedPasswordsBaseUrl());
        URI uri = URI.create(baseUrl + "/range/" + prefix);

        HttpHeaders headers = new HttpHeaders();
        headers.set("Add-Padding", "true");
        headers.set("User-Agent", properties.getUserAgent());

        ResponseEntity<String> response = executeWithRetry(uri, headers, "PwnedPasswords /range", false);
        if (response.getStatusCode().value() != 200) {
            throw new HibpApiException("HIBP range API returned HTTP " + response.getStatusCode().value(),
                    response.getStatusCode().value());
        }

        return parseRangeResponse(response.getBody());
    }

    /**
     * Parses HIBP range response body lines (`SUFFIX:COUNT`).
     * Ignores malformed lines and padding lines with count <= 0.
     */
    public static Map<String, Long> parseRangeResponse(String body) {
        if (body == null || body.isBlank()) {
            return Collections.emptyMap();
        }
        Map<String, Long> results = new HashMap<>();
        String[] lines = body.split("\\r?\\n");
        for (String line : lines) {
            if (line == null || line.isBlank()) {
                continue;
            }
            int colonIdx = line.indexOf(':');
            if (colonIdx <= 0 || colonIdx == line.length() - 1) {
                continue;
            }
            String suffix = line.substring(0, colonIdx).trim().toUpperCase(Locale.ROOT);
            String countStr = line.substring(colonIdx + 1).trim();
            try {
                long count = Long.parseLong(countStr);
                if (count > 0) {
                    results.put(suffix, count);
                }
            } catch (NumberFormatException ignored) {
                // Skip invalid line safely
            }
        }
        return results;
    }

    /**
     * Fetches the public list of breaches from GET /api/v3/breaches.
     */
    public List<HibpBreachRecord> fetchAllBreaches() {
        String baseUrl = stripTrailingSlash(properties.getApiBaseUrl());
        URI uri = URI.create(baseUrl + "/breaches");

        HttpHeaders headers = new HttpHeaders();
        headers.set("User-Agent", properties.getUserAgent());
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));

        ResponseEntity<String> response = executeWithRetry(uri, headers, "HIBP /breaches", false);
        if (response.getStatusCode().value() != 200) {
            throw new HibpApiException("HIBP breaches catalog returned HTTP " + response.getStatusCode().value(),
                    response.getStatusCode().value());
        }

        try {
            String body = response.getBody();
            return body != null ? objectMapper.readValue(body, new TypeReference<>() {}) : Collections.emptyList();
        } catch (IOException e) {
            throw new HibpApiException("Failed to parse HIBP breaches JSON", e);
        }
    }

    /**
     * Checks breaches for a login email if and only if hibp.api-key is configured.
     * Skips silently if API key is absent. Never logs the API key.
     */
    public List<HibpBreachRecord> fetchBreachesForEmail(String email) {
        if (!properties.hasApiKey() || email == null || email.trim().isEmpty()) {
            return Collections.emptyList();
        }

        String baseUrl = stripTrailingSlash(properties.getApiBaseUrl());
        String encodedAccount = URLEncoder.encode(email.trim(), StandardCharsets.UTF_8).replace("+", "%20");
        URI uri = URI.create(baseUrl + "/breachedaccount/" + encodedAccount + "?truncateResponse=false");

        HttpHeaders headers = new HttpHeaders();
        headers.set("hibp-api-key", properties.getApiKey());
        headers.set("User-Agent", properties.getUserAgent());
        headers.setAccept(List.of(MediaType.APPLICATION_JSON));

        ResponseEntity<String> response = executeWithRetry(uri, headers, "HIBP /breachedaccount", true);
        if (response.getStatusCode().value() == 404) {
            return Collections.emptyList();
        }
        if (response.getStatusCode().value() != 200) {
            throw new HibpApiException("HIBP breachedaccount API returned HTTP " + response.getStatusCode().value(),
                    response.getStatusCode().value());
        }

        try {
            String body = response.getBody();
            return body != null ? objectMapper.readValue(body, new TypeReference<>() {}) : Collections.emptyList();
        } catch (IOException e) {
            throw new HibpApiException("Failed to parse HIBP breachedaccount JSON", e);
        }
    }

    public void paceDelay() {
        long delayMs = properties.getRequestDelayMs();
        if (delayMs > 0) {
            sleepQuietly(delayMs);
        }
    }

    private ResponseEntity<String> executeWithRetry(URI uri, HttpHeaders headers, String operationName, boolean allow404) {
        int maxAttempts = Math.max(1, properties.getMaxRetries());
        long backoff = Math.max(0L, properties.getRetryBackoffMs());
        Exception lastEx = null;
        HttpEntity<Void> entity = new HttpEntity<>(headers);

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                ResponseEntity<String> response = restTemplate.exchange(uri, HttpMethod.GET, entity, String.class);
                int status = response.getStatusCode().value();
                if (status == 200 || (allow404 && status == 404)) {
                    return response;
                }
                return response;
            } catch (HttpStatusCodeException httpEx) {
                int status = httpEx.getStatusCode().value();
                if (allow404 && status == 404) {
                    return ResponseEntity.status(404).body("");
                }
                if (status == 429 || status >= 500) {
                    long retryDelay = backoff * attempt;
                    if (httpEx.getResponseHeaders() != null) {
                        String ra = httpEx.getResponseHeaders().getFirst("Retry-After");
                        if (ra != null) {
                            try {
                                retryDelay = Math.max(retryDelay, Long.parseLong(ra.trim()) * 1000L);
                            } catch (NumberFormatException ignored) {}
                        }
                    }
                    log.warn("{} attempt {}/{} returned HTTP {}", operationName, attempt, maxAttempts, status);
                    if (attempt < maxAttempts && retryDelay > 0) {
                        sleepQuietly(Math.min(retryDelay, 10_000L));
                        continue;
                    }
                    if (attempt == maxAttempts) {
                        throw new HibpApiException(operationName + " failed with HTTP " + status, status);
                    }
                } else {
                    throw new HibpApiException(operationName + " failed with HTTP " + status, status);
                }
            } catch (RestClientException ex) {
                lastEx = ex;
                log.warn("{} attempt {}/{} failed due to transport error: {}", operationName, attempt, maxAttempts, ex.getMessage());
                if (attempt < maxAttempts && backoff > 0) {
                    sleepQuietly(Math.min(backoff * attempt, 10_000L));
                }
            }
        }

        throw new HibpApiException(operationName + " unreachable after " + maxAttempts + " attempts", lastEx);
    }

    private void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private String stripTrailingSlash(String url) {
        if (url == null) return "";
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
