package com.securevault.dto;

public class MfaStatusResponse {

    private boolean mfaEnabled;
    private long remainingRecoveryCodes;

    public MfaStatusResponse() {
    }

    public MfaStatusResponse(boolean mfaEnabled, long remainingRecoveryCodes) {
        this.mfaEnabled = mfaEnabled;
        this.remainingRecoveryCodes = remainingRecoveryCodes;
    }

    public boolean isMfaEnabled() {
        return mfaEnabled;
    }

    public void setMfaEnabled(boolean mfaEnabled) {
        this.mfaEnabled = mfaEnabled;
    }

    public long getRemainingRecoveryCodes() {
        return remainingRecoveryCodes;
    }

    public void setRemainingRecoveryCodes(long remainingRecoveryCodes) {
        this.remainingRecoveryCodes = remainingRecoveryCodes;
    }
}
