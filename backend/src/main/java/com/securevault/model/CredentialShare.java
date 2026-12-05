package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "credential_shares", indexes = {
        @Index(name = "idx_cs_owner", columnList = "owner_user_id"),
        @Index(name = "idx_cs_recipient", columnList = "recipient_user_id"),
        @Index(name = "idx_cs_cred_recip", columnList = "credential_id,recipient_user_id"),
        @Index(name = "idx_cs_status_exp", columnList = "status,expires_at")
})
public class CredentialShare {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_EXPIRED = "EXPIRED";
    public static final String STATUS_REVOKED = "REVOKED";

    public static final String DURATION_1_HOUR = "1_HOUR";
    public static final String DURATION_24_HOURS = "24_HOURS";
    public static final String DURATION_7_DAYS = "7_DAYS";
    public static final String DURATION_30_DAYS = "30_DAYS";
    public static final String DURATION_UNTIL_REVOKED = "UNTIL_REVOKED";

    @Id
    @Column(name = "share_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "credential_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String credentialId;

    @Column(name = "credential_title", nullable = false, length = 150)
    private String credentialTitle;

    @Column(name = "category_name", length = 100)
    private String categoryName;

    @Column(name = "owner_user_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String ownerUserId;

    /**
     * Legacy schema compatibility: aligns with legacy table column owner_id.
     */
    @Column(name = "owner_id", columnDefinition = "CHAR(36)", length = 36)
    private String ownerId;

    @Column(name = "owner_username", nullable = false, length = 100)
    private String ownerUsername;

    @Column(name = "owner_full_name", length = 100)
    private String ownerFullName;

    @Column(name = "recipient_user_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String recipientUserId;

    /**
     * Legacy schema compatibility: aligns with legacy table column shared_with_user_id.
     */
    @Column(name = "shared_with_user_id", columnDefinition = "CHAR(36)", length = 36)
    private String sharedWithUserId;

    @Column(name = "recipient_username", nullable = false, length = 100)
    private String recipientUsername;

    @Column(name = "recipient_full_name", length = 100)
    private String recipientFullName;

    @Column(name = "recipient_email", length = 150)
    private String recipientEmail;

    @Column(name = "permission", nullable = false, length = 20)
    private String permission = "READ"; // Legacy sync: READ or READ_WRITE

    @Column(name = "can_view", nullable = false)
    private Boolean canView = true;

    @Column(name = "can_copy", nullable = false)
    private Boolean canCopy = true;

    @Column(name = "can_edit", nullable = false)
    private Boolean canEdit = false;

    @Column(name = "personal_message", length = 500)
    private String personalMessage;

    @Column(name = "duration_type", nullable = false, length = 30)
    private String durationType = DURATION_UNTIL_REVOKED;

    @Column(name = "expires_at")
    private LocalDateTime expiresAt;

    @Column(name = "status", nullable = false, length = 20)
    private String status = STATUS_ACTIVE;

    @Column(name = "shared_at", nullable = false)
    private LocalDateTime sharedAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    @Column(name = "expired_recorded_at")
    private LocalDateTime expiredRecordedAt;

    @Version
    @Column(name = "version")
    private Long version = 0L;

    public CredentialShare() {
    }

    public CredentialShare(String credentialId, String credentialTitle, String ownerUserId, String ownerUsername,
                           String recipientUserId, String recipientUsername, String recipientEmail, String permission) {
        this.id = UUID.randomUUID().toString();
        this.credentialId = credentialId;
        this.credentialTitle = credentialTitle;
        this.ownerUserId = ownerUserId;
        this.ownerId = ownerUserId;
        this.ownerUsername = ownerUsername;
        this.recipientUserId = recipientUserId;
        this.sharedWithUserId = recipientUserId;
        this.recipientUsername = recipientUsername;
        this.recipientEmail = recipientEmail;
        boolean edit = "READ_WRITE".equalsIgnoreCase(permission);
        this.canView = true;
        this.canCopy = true;
        this.canEdit = edit;
        this.permission = edit ? "READ_WRITE" : "READ";
        this.durationType = DURATION_UNTIL_REVOKED;
        this.status = STATUS_ACTIVE;
        this.sharedAt = LocalDateTime.now();
        this.updatedAt = this.sharedAt;
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.ownerId == null) {
            this.ownerId = this.ownerUserId;
        }
        if (this.ownerUserId == null) {
            this.ownerUserId = this.ownerId;
        }
        if (this.sharedWithUserId == null) {
            this.sharedWithUserId = this.recipientUserId;
        }
        if (this.recipientUserId == null) {
            this.recipientUserId = this.sharedWithUserId;
        }
        if (this.sharedAt == null) {
            this.sharedAt = LocalDateTime.now();
        }
        if (this.updatedAt == null) {
            this.updatedAt = this.sharedAt;
        }
        if (this.canView == null) {
            this.canView = true;
        }
        if (this.canCopy == null) {
            this.canCopy = true;
        }
        if (this.canEdit == null) {
            this.canEdit = "READ_WRITE".equalsIgnoreCase(this.permission);
        }
        if (this.durationType == null || this.durationType.isBlank()) {
            this.durationType = DURATION_UNTIL_REVOKED;
        }
        if (this.status == null || this.status.isBlank()) {
            this.status = STATUS_ACTIVE;
        }
        if (this.version == null) {
            this.version = 0L;
        }
        syncLegacyPermission();
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now();
        if (this.ownerId == null) {
            this.ownerId = this.ownerUserId;
        }
        if (this.ownerUserId == null) {
            this.ownerUserId = this.ownerId;
        }
        if (this.sharedWithUserId == null) {
            this.sharedWithUserId = this.recipientUserId;
        }
        if (this.recipientUserId == null) {
            this.recipientUserId = this.sharedWithUserId;
        }
        syncLegacyPermission();
    }

    public void syncLegacyPermission() {
        this.permission = Boolean.TRUE.equals(this.canEdit) ? "READ_WRITE" : "READ";
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public void setCredentialId(String credentialId) {
        this.credentialId = credentialId;
    }

    public String getCredentialTitle() {
        return credentialTitle;
    }

    public void setCredentialTitle(String credentialTitle) {
        this.credentialTitle = credentialTitle;
    }

    public String getCategoryName() {
        return categoryName;
    }

    public void setCategoryName(String categoryName) {
        this.categoryName = categoryName;
    }

    public String getOwnerUserId() {
        return ownerUserId != null ? ownerUserId : ownerId;
    }

    public void setOwnerUserId(String ownerUserId) {
        this.ownerUserId = ownerUserId;
        if (this.ownerId == null) {
            this.ownerId = ownerUserId;
        }
    }

    public String getOwnerId() {
        return ownerId != null ? ownerId : ownerUserId;
    }

    public void setOwnerId(String ownerId) {
        this.ownerId = ownerId;
        if (this.ownerUserId == null) {
            this.ownerUserId = ownerId;
        }
    }

    public String getOwnerUsername() {
        return ownerUsername;
    }

    public void setOwnerUsername(String ownerUsername) {
        this.ownerUsername = ownerUsername;
    }

    public String getOwnerFullName() {
        return ownerFullName != null ? ownerFullName : ownerUsername;
    }

    public void setOwnerFullName(String ownerFullName) {
        this.ownerFullName = ownerFullName;
    }

    public String getRecipientUserId() {
        return recipientUserId != null ? recipientUserId : sharedWithUserId;
    }

    public void setRecipientUserId(String recipientUserId) {
        this.recipientUserId = recipientUserId;
        if (this.sharedWithUserId == null) {
            this.sharedWithUserId = recipientUserId;
        }
    }

    public String getSharedWithUserId() {
        return sharedWithUserId != null ? sharedWithUserId : recipientUserId;
    }

    public void setSharedWithUserId(String sharedWithUserId) {
        this.sharedWithUserId = sharedWithUserId;
        if (this.recipientUserId == null) {
            this.recipientUserId = sharedWithUserId;
        }
    }

    public String getRecipientUsername() {
        return recipientUsername;
    }

    public void setRecipientUsername(String recipientUsername) {
        this.recipientUsername = recipientUsername;
    }

    public String getRecipientFullName() {
        return recipientFullName != null ? recipientFullName : recipientUsername;
    }

    public void setRecipientFullName(String recipientFullName) {
        this.recipientFullName = recipientFullName;
    }

    public String getRecipientEmail() {
        return recipientEmail;
    }

    public void setRecipientEmail(String recipientEmail) {
        this.recipientEmail = recipientEmail;
    }

    public String getPermission() {
        return permission;
    }

    public void setPermission(String permission) {
        this.permission = permission;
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
        syncLegacyPermission();
    }

    public String getPersonalMessage() {
        return personalMessage;
    }

    public void setPersonalMessage(String personalMessage) {
        this.personalMessage = personalMessage;
    }

    public String getDurationType() {
        return durationType;
    }

    public void setDurationType(String durationType) {
        this.durationType = durationType;
    }

    public LocalDateTime getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(LocalDateTime expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public LocalDateTime getSharedAt() {
        return sharedAt;
    }

    public void setSharedAt(LocalDateTime sharedAt) {
        this.sharedAt = sharedAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }

    public LocalDateTime getRevokedAt() {
        return revokedAt;
    }

    public void setRevokedAt(LocalDateTime revokedAt) {
        this.revokedAt = revokedAt;
    }

    public LocalDateTime getExpiredRecordedAt() {
        return expiredRecordedAt;
    }

    public void setExpiredRecordedAt(LocalDateTime expiredRecordedAt) {
        this.expiredRecordedAt = expiredRecordedAt;
    }

    public Long getVersion() {
        return version;
    }

    public void setVersion(Long version) {
        this.version = version;
    }
}
