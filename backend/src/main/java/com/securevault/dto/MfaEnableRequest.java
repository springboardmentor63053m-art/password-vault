package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;

public class MfaEnableRequest {

    @NotBlank(message = "Current login password is required")
    private String currentPassword;

    @NotBlank(message = "TOTP secret is required")
    private String secret;

    @NotBlank(message = "6-digit verification code is required")
    private String code;

    public MfaEnableRequest() {
    }

    public String getCurrentPassword() {
        return currentPassword;
    }

    public void setCurrentPassword(String currentPassword) {
        this.currentPassword = currentPassword;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }
}
