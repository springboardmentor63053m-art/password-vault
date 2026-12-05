package com.securevault.dto.forgotpassword;

public class RecoveryKeyStatusResponse {

    private boolean hasRecoveryKey;
    private boolean isUsed;
    private String createdAt;

    public RecoveryKeyStatusResponse() {}

    public RecoveryKeyStatusResponse(boolean hasRecoveryKey, boolean isUsed, String createdAt) {
        this.hasRecoveryKey = hasRecoveryKey;
        this.isUsed = isUsed;
        this.createdAt = createdAt;
    }

    public boolean isHasRecoveryKey() {
        return hasRecoveryKey;
    }

    public void setHasRecoveryKey(boolean hasRecoveryKey) {
        this.hasRecoveryKey = hasRecoveryKey;
    }

    public boolean isUsed() {
        return isUsed;
    }

    public void setUsed(boolean used) {
        isUsed = used;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(String createdAt) {
        this.createdAt = createdAt;
    }
}
