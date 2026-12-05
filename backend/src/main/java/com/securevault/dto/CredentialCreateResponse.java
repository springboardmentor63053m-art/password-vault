package com.securevault.dto;

public class CredentialCreateResponse {

    private String credentialId;
    private String title;
    private String category;
    private String message;

    public CredentialCreateResponse() {
    }

    public CredentialCreateResponse(String credentialId, String title, String category, String message) {
        this.credentialId = credentialId;
        this.title = title;
        this.category = category;
        this.message = message;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public void setCredentialId(String credentialId) {
        this.credentialId = credentialId;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }
}
