package com.securevault.dto;

public class ShareCreateRequest {

    private String recipient;
    private String recipientUsername;
    private String email;

    // Independent granular permissions (defaults enforced in service: View=true, Copy=true, Edit=false)
    private Boolean canView;
    private Boolean canCopy;
    private Boolean canEdit;

    // Legacy compatibility field ("READ" or "READ_WRITE")
    private String permission;

    // Access duration: 1_HOUR, 24_HOURS, 7_DAYS, 30_DAYS, UNTIL_REVOKED
    private String durationType;

    // Optional personal message
    private String personalMessage;

    public String resolveRecipient() {
        if (recipient != null && !recipient.isBlank()) return recipient.trim();
        if (recipientUsername != null && !recipientUsername.isBlank()) return recipientUsername.trim();
        if (email != null && !email.isBlank()) return email.trim();
        return "";
    }

    public String getRecipient() {
        return recipient;
    }

    public void setRecipient(String recipient) {
        this.recipient = recipient;
    }

    public String getRecipientUsername() {
        return recipientUsername;
    }

    public void setRecipientUsername(String recipientUsername) {
        this.recipientUsername = recipientUsername;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public Boolean getCanView() {
        return canView;
    }

    public void setCanView(Boolean canView) {
        this.canView = canView;
    }

    public Boolean getCanCopy() {
        return canCopy;
    }

    public void setCanCopy(Boolean canCopy) {
        this.canCopy = canCopy;
    }

    public Boolean getCanEdit() {
        return canEdit;
    }

    public void setCanEdit(Boolean canEdit) {
        this.canEdit = canEdit;
    }

    public String getPermission() {
        return permission;
    }

    public void setPermission(String permission) {
        this.permission = permission;
    }

    public String getDurationType() {
        return durationType;
    }

    public void setDurationType(String durationType) {
        this.durationType = durationType;
    }

    public String getPersonalMessage() {
        return personalMessage;
    }

    public void setPersonalMessage(String personalMessage) {
        this.personalMessage = personalMessage;
    }
}
