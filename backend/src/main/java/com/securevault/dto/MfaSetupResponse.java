package com.securevault.dto;

public class MfaSetupResponse {

    private boolean success;
    private String secret;
    private String qrCode;
    private String otpauthUrl;
    private String message;

    public MfaSetupResponse() {
    }

    public MfaSetupResponse(boolean success, String secret, String qrCode, String otpauthUrl, String message) {
        this.success = success;
        this.secret = secret;
        this.qrCode = qrCode;
        this.otpauthUrl = otpauthUrl;
        this.message = message;
    }

    public boolean isSuccess() {
        return success;
    }

    public void setSuccess(boolean success) {
        this.success = success;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public String getQrCode() {
        return qrCode;
    }

    public void setQrCode(String qrCode) {
        this.qrCode = qrCode;
    }

    public String getOtpauthUrl() {
        return otpauthUrl;
    }

    public void setOtpauthUrl(String otpauthUrl) {
        this.otpauthUrl = otpauthUrl;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}
