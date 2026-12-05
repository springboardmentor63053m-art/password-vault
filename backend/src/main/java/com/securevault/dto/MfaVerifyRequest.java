package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;

public class MfaVerifyRequest {

    @NotBlank(message = "MFA challenge token is required")
    private String mfaToken;

    @NotBlank(message = "Verification code is required")
    private String code;

    private Boolean isRecoveryCode = false;

    public MfaVerifyRequest() {
    }

    public MfaVerifyRequest(String mfaToken, String code, Boolean isRecoveryCode) {
        this.mfaToken = mfaToken;
        this.code = code;
        this.isRecoveryCode = isRecoveryCode;
    }

    public String getMfaToken() {
        return mfaToken;
    }

    public void setMfaToken(String mfaToken) {
        this.mfaToken = mfaToken;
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
