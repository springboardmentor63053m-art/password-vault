package com.securevault.dto;

public class AuthResponse {
    private boolean success;
    private String message;
    private String token;
    private UserDto user;
    private boolean mfaRequired;
    private String mfaToken;
    private String recoveryKey;
    private String refreshToken;

    public AuthResponse() {
    }

    public AuthResponse(boolean success, String message, String token, UserDto user) {
        this.success = success;
        this.message = message;
        this.token = token;
        this.user = user;
        this.mfaRequired = false;
        this.mfaToken = null;
    }

    public static AuthResponse success(String message, String token, UserDto user) {
        return new AuthResponse(true, message, token, user);
    }

    public static AuthResponse failure(String message) {
        return new AuthResponse(false, message, null, null);
    }

    public static AuthResponse mfaRequired(String mfaToken, String message) {
        AuthResponse response = new AuthResponse(true, message, null, null);
        response.setMfaRequired(true);
        response.setMfaToken(mfaToken);
        return response;
    }

    public boolean isMfaRequired() {
        return mfaRequired;
    }

    public void setMfaRequired(boolean mfaRequired) {
        this.mfaRequired = mfaRequired;
    }

    public String getMfaToken() {
        return mfaToken;
    }

    public void setMfaToken(String mfaToken) {
        this.mfaToken = mfaToken;
    }

    public boolean isSuccess() {
        return success;
    }

    public void setSuccess(boolean success) {
        this.success = success;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getToken() {
        return token;
    }

    public void setToken(String token) {
        this.token = token;
    }

    public UserDto getUser() {
        return user;
    }

    public void setUser(UserDto user) {
        this.user = user;
    }

    public String getRecoveryKey() {
        return recoveryKey;
    }

    public void setRecoveryKey(String recoveryKey) {
        this.recoveryKey = recoveryKey;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }
}
