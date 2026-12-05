package com.securevault.dto.forgotpassword;

public class GenerateRecoveryKeyResponse {

    private boolean success;
    private String recoveryKey;
    private String message;

    public GenerateRecoveryKeyResponse() {}

    public GenerateRecoveryKeyResponse(boolean success, String recoveryKey, String message) {
        this.success = success;
        this.recoveryKey = recoveryKey;
        this.message = message;
    }

    public boolean isSuccess() {
        return success;
    }

    public void setSuccess(boolean success) {
        this.success = success;
    }

    public String getRecoveryKey() {
        return recoveryKey;
    }

    public void setRecoveryKey(String recoveryKey) {
        this.recoveryKey = recoveryKey;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}
