package com.securevault.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Configuration holder for Have I Been Pwned (HIBP) integration and scheduling.
 * API key and schedule are loaded strictly from external configuration / environment variables.
 */
@Component
public class HibpProperties {

    @Value("${hibp.api-key:}")
    private String apiKey = "";

    @Value("${hibp.scan.cron:0 0 2 * * *}")
    private String scanCron = "0 0 2 * * *";

    @Value("${hibp.pwnedpasswords.base-url:https://api.pwnedpasswords.com}")
    private String pwnedPasswordsBaseUrl = "https://api.pwnedpasswords.com";

    @Value("${hibp.api.base-url:https://haveibeenpwned.com/api/v3}")
    private String apiBaseUrl = "https://haveibeenpwned.com/api/v3";

    @Value("${hibp.user-agent:SecureVault-BreachMonitor/1.0}")
    private String userAgent = "SecureVault-BreachMonitor/1.0";

    @Value("${hibp.request-delay-ms:150}")
    private long requestDelayMs = 150L;

    @Value("${hibp.connect-timeout-ms:5000}")
    private long connectTimeoutMs = 5000L;

    @Value("${hibp.read-timeout-ms:10000}")
    private long readTimeoutMs = 10000L;

    @Value("${hibp.max-retries:3}")
    private int maxRetries = 3;

    @Value("${hibp.retry-backoff-ms:500}")
    private long retryBackoffMs = 500L;

    @Value("${hibp.user-scan-cooldown-seconds:60}")
    private long userScanCooldownSeconds = 60L;

    public HibpProperties() {
    }

    public boolean hasApiKey() {
        return apiKey != null && !apiKey.trim().isEmpty();
    }

    public String getApiKey() {
        return apiKey != null ? apiKey.trim() : "";
    }

    public void setApiKey(String apiKey) {
        this.apiKey = apiKey;
    }

    public String getScanCron() {
        return scanCron;
    }

    public void setScanCron(String scanCron) {
        this.scanCron = scanCron;
    }

    public String getPwnedPasswordsBaseUrl() {
        return pwnedPasswordsBaseUrl;
    }

    public void setPwnedPasswordsBaseUrl(String pwnedPasswordsBaseUrl) {
        this.pwnedPasswordsBaseUrl = pwnedPasswordsBaseUrl;
    }

    public String getApiBaseUrl() {
        return apiBaseUrl;
    }

    public void setApiBaseUrl(String apiBaseUrl) {
        this.apiBaseUrl = apiBaseUrl;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public void setUserAgent(String userAgent) {
        this.userAgent = userAgent;
    }

    public long getRequestDelayMs() {
        return requestDelayMs;
    }

    public void setRequestDelayMs(long requestDelayMs) {
        this.requestDelayMs = requestDelayMs;
    }

    public long getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(long connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public long getReadTimeoutMs() {
        return readTimeoutMs;
    }

    public void setReadTimeoutMs(long readTimeoutMs) {
        this.readTimeoutMs = readTimeoutMs;
    }

    public int getMaxRetries() {
        return maxRetries;
    }

    public void setMaxRetries(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    public long getRetryBackoffMs() {
        return retryBackoffMs;
    }

    public void setRetryBackoffMs(long retryBackoffMs) {
        this.retryBackoffMs = retryBackoffMs;
    }

    public long getUserScanCooldownSeconds() {
        return userScanCooldownSeconds;
    }

    public void setUserScanCooldownSeconds(long userScanCooldownSeconds) {
        this.userScanCooldownSeconds = userScanCooldownSeconds;
    }

    /**
     * Redacts sensitive API key so it can never leak into logs or stack traces.
     */
    @Override
    public String toString() {
        return "HibpProperties{" +
                "apiKey=" + (hasApiKey() ? "[REDACTED]" : "[NOT_SET]") +
                ", scanCron='" + scanCron + '\'' +
                ", pwnedPasswordsBaseUrl='" + pwnedPasswordsBaseUrl + '\'' +
                ", apiBaseUrl='" + apiBaseUrl + '\'' +
                ", userAgent='" + userAgent + '\'' +
                ", requestDelayMs=" + requestDelayMs +
                ", connectTimeoutMs=" + connectTimeoutMs +
                ", readTimeoutMs=" + readTimeoutMs +
                ", maxRetries=" + maxRetries +
                ", retryBackoffMs=" + retryBackoffMs +
                ", userScanCooldownSeconds=" + userScanCooldownSeconds +
                '}';
    }
}
