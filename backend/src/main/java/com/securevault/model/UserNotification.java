package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "user_notifications", indexes = {
        @Index(name = "idx_un_user_created", columnList = "user_id,created_at"),
        @Index(name = "idx_un_user_read", columnList = "user_id,is_read"),
        @Index(name = "idx_un_credential", columnList = "credential_id")
})
public class UserNotification {

    public static final String TYPE_CREDENTIAL_SHARED = "CREDENTIAL_SHARED";
    public static final String TYPE_ACCESS_REVOKED = "ACCESS_REVOKED";
    public static final String TYPE_SHARE_EXPIRED = "SHARE_EXPIRED";
    public static final String TYPE_PERMISSION_CHANGED = "PERMISSION_CHANGED";
    public static final String TYPE_SHARED_CREDENTIAL_EDITED = "SHARED_CREDENTIAL_EDITED";
    public static final String TYPE_SHARED_PASSWORD_CHANGED = "SHARED_PASSWORD_CHANGED";

    @Id
    @Column(name = "notification_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "user_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String userId;

    @Column(name = "share_id", columnDefinition = "CHAR(36)", length = 36)
    private String shareId;

    @Column(name = "credential_id", columnDefinition = "CHAR(36)", length = 36)
    private String credentialId;

    @Column(name = "notification_type", nullable = false, length = 50)
    private String notificationType;

    @Column(name = "title", nullable = false, length = 180)
    private String title;

    @Column(name = "message", nullable = false, length = 600)
    private String message;

    @Column(name = "severity", nullable = false, length = 20)
    private String severity = "INFO";

    @Column(name = "is_read", nullable = false)
    private Boolean isRead = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    public UserNotification() {
    }

    public UserNotification(String userId,
                            String shareId,
                            String credentialId,
                            String notificationType,
                            String title,
                            String message,
                            String severity) {
        this.id = UUID.randomUUID().toString();
        this.userId = userId;
        this.shareId = shareId;
        this.credentialId = credentialId;
        this.notificationType = notificationType;
        this.title = title;
        this.message = message;
        this.severity = severity != null ? severity : "INFO";
        this.isRead = false;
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
        if (this.isRead == null) {
            this.isRead = false;
        }
        if (this.severity == null) {
            this.severity = "INFO";
        }
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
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

    public String getNotificationType() {
        return notificationType;
    }

    public void setNotificationType(String notificationType) {
        this.notificationType = notificationType;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public Boolean getIsRead() {
        return isRead;
    }

    public void setIsRead(Boolean isRead) {
        this.isRead = isRead;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
