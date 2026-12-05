package com.securevault.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Application Startup Verification: Rejection of Missing, Invalid, or Wrong-Sized AES Key")
class AesKeyStartupFailureTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(AesGcmEncryptionService.class);

    @Test
    @DisplayName("Application startup FAILS when AES_ENCRYPTION_KEY is missing/empty")
    void startupFailsWhenKeyIsMissing() {
        contextRunner
                .withPropertyValues("app.encryption.key=")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("CRITICAL CONFIGURATION ERROR: Environment variable 'AES_ENCRYPTION_KEY' is missing or empty");
                });
    }

    @Test
    @DisplayName("Application startup FAILS when AES_ENCRYPTION_KEY is not valid Base64")
    void startupFailsWhenKeyIsNotValidBase64() {
        contextRunner
                .withPropertyValues("app.encryption.key=invalid_base64_symbols_$%^&*")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("is not a valid Base64-encoded string");
                });
    }

    @Test
    @DisplayName("Application startup FAILS when AES_ENCRYPTION_KEY is not exactly 32 bytes (e.g. 16 bytes)")
    void startupFailsWhenKeyIsNot32Bytes() {
        // 16 bytes (128-bit key)
        String key16Bytes = Base64.getEncoder().encodeToString(new byte[16]);

        contextRunner
                .withPropertyValues("app.encryption.key=" + key16Bytes)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasStackTraceContaining("must be exactly 32 bytes (256 bits)");
                });
    }

    @Test
    @DisplayName("Application startup SUCCEEDS when valid 32-byte Base64 AES_ENCRYPTION_KEY is provided")
    void startupSucceedsWithValid32ByteKey() {
        // Valid 32-byte (256-bit) Base64 key
        String validKey = "zVRdq/pbdkVkUd/q6CQJ0cJBCmfIr+lxUlEcQKWkgyM=";

        contextRunner
                .withPropertyValues("app.encryption.key=" + validKey)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(AesGcmEncryptionService.class);
                });
    }
}
