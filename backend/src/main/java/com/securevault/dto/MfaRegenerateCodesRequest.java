package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;

public class MfaRegenerateCodesRequest {

    @NotBlank(message = "Current login password is required")
    private String currentPassword;

    @NotBlank(message = "Authenticator 6-digit code is required")
    private String code;

    public MfaRegenerateCodesRequest() {
    }

    public String getCurrentPassword() {
        return currentPassword;
    }

    public void setCurrentPassword(String currentPassword) {
        this.currentPassword = currentPassword;
    }

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }
}
