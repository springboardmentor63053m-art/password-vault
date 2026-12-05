package com.securevault.dto;

import java.util.List;

public class MfaRecoveryCodesResponse {

    private boolean success;
    private List<String> recoveryCodes;
    private String message;

    public MfaRecoveryCodesResponse() {
    }

    public MfaRecoveryCodesResponse(boolean success, List<String> recoveryCodes, String message) {
        this.success = success;
        this.recoveryCodes = recoveryCodes;
        this.message = message;
    }

    public boolean isSuccess() {
        return success;
    }

    public void setSuccess(boolean success) {
        this.success = success;
    }

    public List<String> getRecoveryCodes() {
        return recoveryCodes;
    }

    public void setRecoveryCodes(List<String> recoveryCodes) {
        this.recoveryCodes = recoveryCodes;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}
