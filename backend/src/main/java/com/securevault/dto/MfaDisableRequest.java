package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;

public class MfaDisableRequest {

    @NotBlank(message = "Current login password is required")
    private String currentPassword;

    @NotBlank(message = "Verification code or recovery code is required")
    private String code;

    private Boolean isRecoveryCode = false;

    public MfaDisableRequest() {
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

    public Boolean getIsRecoveryCode() {
        return isRecoveryCode != null && isRecoveryCode;
    }

    public void setIsRecoveryCode(Boolean recoveryCode) {
        isRecoveryCode = recoveryCode;
    }
}
