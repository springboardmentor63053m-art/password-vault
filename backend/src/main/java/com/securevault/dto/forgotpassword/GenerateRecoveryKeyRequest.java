package com.securevault.dto.forgotpassword;

import jakarta.validation.constraints.NotBlank;

public class GenerateRecoveryKeyRequest {

    @NotBlank(message = "Current password is required")
    private String currentPassword;

    public GenerateRecoveryKeyRequest() {}

    public GenerateRecoveryKeyRequest(String currentPassword) {
        this.currentPassword = currentPassword;
    }

    public String getCurrentPassword() {
        return currentPassword;
    }

    public void setCurrentPassword(String currentPassword) {
        this.currentPassword = currentPassword;
    }
}
