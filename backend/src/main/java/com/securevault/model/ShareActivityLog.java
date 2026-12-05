package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "share_activity_logs", indexes = {
        @Index(name = "idx_sal_actor", columnList = "actor_user_id,created_at"),
        @Index(name = "idx_sal_recipient", columnList = "recipient_user_id,created_at"),
        @Index(name = "idx_sal_credential", columnList = "credential_id,created_at"),
        @Index(name = "idx_sal_share", columnList = "share_id")
})
public class ShareActivityLog {

    @Id
    @Column(name = "activity_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "share_id", columnDefinition = "CHAR(36)", length = 36)
    private String shareId;

    @Column(name = "credential_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String credentialId;

    @Column(name = "actor_user_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String actorUserId;

    @Column(name = "recipient_user_id", columnDefinition = "CHAR(36)", length = 36)
    private String recipientUserId;

    @Column(name = "action_type", nullable = false, length = 50)
    private String actionType;

    @Column(name = "details", length = 500)
    private String details;

    @Column(name = "ip_address", length = 100)
    private String ipAddress;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    public ShareActivityLog() {
    }

    public ShareActivityLog(String shareId,
                            String credentialId,
                            String actorUserId,
                            String recipientUserId,
                            String actionType,
                            String details,
                            String ipAddress) {
        this.id = UUID.randomUUID().toString();
        this.shareId = shareId;
        this.credentialId = credentialId;
        this.actorUserId = actorUserId;
        this.recipientUserId = recipientUserId;
        this.actionType = actionType;
        this.details = details;
        this.ipAddress = ipAddress != null ? ipAddress : "127.0.0.1";
        this.createdAt = LocalDateTime.now();
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.createdAt == null) {
            this.createdAt = LocalDateTime.now();
        }
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getShareId() {
        return shareId;
    }

    public void setShareId(String shareId) {
        this.shareId = shareId;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public void setCredentialId(String credentialId) {
        this.credentialId = credentialId;
    }

    public String getActorUserId() {
        return actorUserId;
    }

    public void setActorUserId(String actorUserId) {
        this.actorUserId = actorUserId;
    }

    public String getRecipientUserId() {
        return recipientUserId;
    }

    public void setRecipientUserId(String recipientUserId) {
        this.recipientUserId = recipientUserId;
    }

    public String getActionType() {
        return actionType;
    }

    public void setActionType(String actionType) {
        this.actionType = actionType;
    }

    public String getDetails() {
        return details;
    }

    public void setDetails(String details) {
        this.details = details;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
