package com.securevault.dto;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Data Transfer Object for Credential Sharing Activity audit records in Security Monitoring.
 * Strictly exposes sharing metadata only. Never exposes passwords, decryption keys, or payload data.
 */
public class CredentialSharingActivityDto {

    private static final DateTimeFormatter DISPLAY_FORMATTER = DateTimeFormatter.ofPattern("dd/MM/yy HH:mm:ss");

    private String id;
    private String sharedBy;
    private String sharedByUsername;
    private String sharedWith;
    private String sharedWithUsername;
    private String credentialName;
    private String category;
    private String permission; // "View" or "Edit"
    private LocalDateTime sharedAt;
    private String sharedAtFormatted;
    private String status; // "Active", "Revoked", "Expired"
    private LocalDateTime expiresAt;
    private LocalDateTime revokedAt;

    public CredentialSharingActivityDto() {
    }

    public CredentialSharingActivityDto(String id,
                                        String sharedBy,
                                        String sharedByUsername,
                                        String sharedWith,
                                        String sharedWithUsername,
                                        String credentialName,
                                        String category,
                                        String permission,
                                        LocalDateTime sharedAt,
                                        String status,
                                        LocalDateTime expiresAt,
                                        LocalDateTime revokedAt) {
        this.id = id;
        this.sharedBy = sharedBy;
        this.sharedByUsername = sharedByUsername;
        this.sharedWith = sharedWith;
        this.sharedWithUsername = sharedWithUsername;
        this.credentialName = credentialName;
        this.category = (category != null && !category.trim().isEmpty()) ? category : "General";
        this.permission = permission;
        this.sharedAt = sharedAt;
        this.sharedAtFormatted = sharedAt != null ? sharedAt.format(DISPLAY_FORMATTER) : "—";
        this.status = status;
        this.expiresAt = expiresAt;
        this.revokedAt = revokedAt;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getSharedBy() {
        return sharedBy;
    }

    public void setSharedBy(String sharedBy) {
        this.sharedBy = sharedBy;
    }

    public String getSharedByUsername() {
        return sharedByUsername;
    }

    public void setSharedByUsername(String sharedByUsername) {
        this.sharedByUsername = sharedByUsername;
    }

    public String getSharedWith() {
        return sharedWith;
    }

    public void setSharedWith(String sharedWith) {
        this.sharedWith = sharedWith;
    }

    public String getSharedWithUsername() {
        return sharedWithUsername;
    }

    public void setSharedWithUsername(String sharedWithUsername) {
        this.sharedWithUsername = sharedWithUsername;
    }

    public String getCredentialName() {
        return credentialName;
    }

    public void setCredentialName(String credentialName) {
        this.credentialName = credentialName;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getPermission() {
        return permission;
    }

    public void setPermission(String permission) {
        this.permission = permission;
    }

    public LocalDateTime getSharedAt() {
        return sharedAt;
    }

    public void setSharedAt(LocalDateTime sharedAt) {
        this.sharedAt = sharedAt;
        this.sharedAtFormatted = sharedAt != null ? sharedAt.format(DISPLAY_FORMATTER) : "—";
    }

    public String getSharedAtFormatted() {
        return sharedAtFormatted;
    }

    public void setSharedAtFormatted(String sharedAtFormatted) {
        this.sharedAtFormatted = sharedAtFormatted;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public LocalDateTime getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(LocalDateTime expiresAt) {
        this.expiresAt = expiresAt;
    }

    public LocalDateTime getRevokedAt() {
        return revokedAt;
    }

    public void setRevokedAt(LocalDateTime revokedAt) {
        this.revokedAt = revokedAt;
    }
}
