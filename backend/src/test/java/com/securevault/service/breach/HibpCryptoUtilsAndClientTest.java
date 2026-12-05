package com.securevault.service.breach;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securevault.config.HibpProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

@DisplayName("HIBP Crypto & Client Unit Tests (Mocked HIBP Server)")
class HibpCryptoUtilsAndClientTest {

    private HibpProperties properties;
    private HibpClient hibpClient;
    private MockRestServiceServer mockServer;

    @BeforeEach
    void setUp() {
        properties = new HibpProperties();
        properties.setPwnedPasswordsBaseUrl("https://api.pwnedpasswords.com");
        properties.setApiBaseUrl("https://haveibeenpwned.com/api/v3");
        properties.setUserAgent("SecureVault-Test/1.0");
        properties.setRequestDelayMs(0L);
        properties.setRetryBackoffMs(5L);
        properties.setMaxRetries(2);
        properties.setConnectTimeoutMs(2000L);
        properties.setReadTimeoutMs(2000L);

        hibpClient = new HibpClient(properties, new ObjectMapper());
        mockServer = MockRestServiceServer.bindTo(hibpClient.getRestTemplate())
                .ignoreExpectOrder(true)
                .build();
    }

    @Test
    @DisplayName("SHA-1 of 'password' splits into prefix 5BAA6 and suffix 1E4C9B93F3F0682250B6CF8331B7EE68FD8")
    void testSha1OfPasswordSplitsCorrectly() {
        String full = HibpCryptoUtils.sha1UppercaseHex("password");
        assertEquals("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", full);

        HibpCryptoUtils.SplitHash split = HibpCryptoUtils.hashAndSplit("password");
        assertEquals("5BAA6", split.getPrefix());
        assertEquals("1E4C9B93F3F0682250B6CF8331B7EE68FD8", split.getSuffix());
    }

    @Test
    @DisplayName("toString() redacts API keys and hash prefixes/suffixes")
    void testToStringRedactsSensitiveMaterial() {
        properties.setApiKey("super-secret-hibp-key-999");
        String propsStr = properties.toString();
        assertFalse(propsStr.contains("super-secret-hibp-key-999"));
        assertTrue(propsStr.contains("[REDACTED]"));

        HibpCryptoUtils.SplitHash split = HibpCryptoUtils.hashAndSplit("password");
        assertFalse(split.toString().contains("5BAA6"));
        assertFalse(split.toString().contains("1E4C9B93F3F0682250B6CF8331B7EE68FD8"));

        HibpCryptoUtils.PrefixTarget target = new HibpCryptoUtils.PrefixTarget("cred-1", "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assertFalse(target.toString().contains("1E4C9B93F3F0682250B6CF8331B7EE68FD8"));
    }

    @Test
    @DisplayName("Pwned passwords client sends k-anonymity prefix with Add-Padding and ignores count-0 padding lines")
    void testPwnedRangeIgnoresPaddingLinesAndChecksHeaders() {
        String body = "00000000000000000000000000000000001:0\r\n" +
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n" +
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";

        mockServer.expect(ExpectedCount.once(), requestTo("https://api.pwnedpasswords.com/range/5BAA6"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("Add-Padding", "true"))
                .andExpect(header("User-Agent", "SecureVault-Test/1.0"))
                .andRespond(withSuccess(body, MediaType.TEXT_PLAIN));

        Map<String, Long> result = hibpClient.fetchPwnedPasswordRange("5BAA6");
        mockServer.verify();

        assertEquals(3861493L, result.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8"));
        assertFalse(result.containsKey("00000000000000000000000000000000001"), "Count 0 padding lines must be ignored");
        assertFalse(result.containsKey("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), "Count 0 padding lines must be ignored");
        assertEquals(1, result.size());
    }

    @Test
    @DisplayName("Email check is silently skipped when hibp.api-key is empty, and calls endpoint when key is configured")
    void testEmailCheckBehavior() {
        // When unset -> zero HTTP calls
        properties.setApiKey("");
        List<HibpClient.HibpBreachRecord> skipped = hibpClient.fetchBreachesForEmail("alice@example.com");
        assertTrue(skipped.isEmpty());
        mockServer.verify();

        // When configured -> sends hibp-api-key header and handles 404 / 200
        mockServer.reset();
        properties.setApiKey("test-key-123");
        mockServer.expect(ExpectedCount.once(), requestTo("https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com?truncateResponse=false"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("hibp-api-key", "test-key-123"))
                .andRespond(withStatus(HttpStatus.NOT_FOUND));

        List<HibpClient.HibpBreachRecord> clean = hibpClient.fetchBreachesForEmail("alice@example.com");
        assertTrue(clean.isEmpty());
        mockServer.verify();
    }

    @Test
    @DisplayName("Host normalization strips scheme, www prefix, port, and path cleanly")
    void testHostExtraction() {
        assertEquals("adobe.com", HibpCryptoUtils.extractNormalizedHost("https://www.Adobe.com/sign-in?x=1"));
        assertEquals("mail.google.com", HibpCryptoUtils.extractNormalizedHost("mail.google.com:443/mail"));
        assertNull(HibpCryptoUtils.extractNormalizedHost("   "));
    }

    @Test
    @DisplayName("Password Assessment Score properly weighs strong, medium, weak, reused, and breached passwords")
    void testPasswordAssessmentScoreCalculation() {
        assertEquals(100, BreachMonitoringService.calculatePasswordHealthScore(2, 0, 0, 0, 0));
        assertEquals(85, BreachMonitoringService.calculatePasswordHealthScore(2, 0, 0, 1, 0));
        assertEquals(68, BreachMonitoringService.calculatePasswordHealthScore(2, 0, 1, 0, 0));
        assertEquals(35, BreachMonitoringService.calculatePasswordHealthScore(1, 0, 1, 0, 0));
        assertTrue(BreachMonitoringService.calculatePasswordHealthScore(3, 3, 2, 0, 0) < 70);
    }
}
