package com.securevault.dto.forgotpassword;

import jakarta.validation.constraints.NotBlank;

public class ForgotPasswordVerifyRequest {

    @NotBlank(message = "Username or email is required")
    private String username;

    @NotBlank(message = "Account Recovery Key is required")
    private String recoveryKey;

    public ForgotPasswordVerifyRequest() {}

    public ForgotPasswordVerifyRequest(String username, String recoveryKey) {
        this.username = username;
        this.recoveryKey = recoveryKey;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getRecoveryKey() {
        return recoveryKey;
    }

    public void setRecoveryKey(String recoveryKey) {
        this.recoveryKey = recoveryKey;
    }
}
