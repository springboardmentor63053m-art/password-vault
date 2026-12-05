package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "audit_logs")
public class AuditLog {

    @Id
    @Column(name = "audit_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "log_id", columnDefinition = "CHAR(36)", length = 36)
    private String logId;

    @Column(name = "user_id", nullable = true, columnDefinition = "CHAR(36)", length = 36)
    private String userId;

    @Column(name = "username", length = 100)
    private String username;

    @Column(name = "action", nullable = false, length = 100)
    private String action; // e.g. "CREDENTIAL_CREATED", "CREDENTIAL_VIEWED", "CREDENTIAL_UPDATED", "CREDENTIAL_DELETED"

    @Column(name = "resource_id", length = 100)
    private String resourceId;

    @Column(name = "resource_type", length = 50)
    private String resourceType; // "CREDENTIAL", "VAULT", "FOLDER", "CATEGORY", "SESSION"

    @Column(name = "resource_name", length = 150)
    private String resourceName; // e.g. "GitHub", "Gmail", "Social Media", "User Session"

    @Column(name = "performed_from", length = 255)
    private String performedFrom; // e.g. "Google Chrome on Windows"

    @Column(name = "details", length = 500)
    private String details;

    @Column(name = "reason", length = 500)
    private String reason; // e.g. "User explicitly revealed the saved password."

    @Column(name = "ip_address", length = 100)
    private String ipAddress;

    @Column(name = "status", nullable = false, length = 30)
    private String status = "SUCCESS";

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    public AuditLog() {
    }

    public AuditLog(String userId, String action, String resourceId, String resourceType, String details, String ipAddress, String status) {
        this.userId = userId;
        this.action = action;
        this.resourceId = resourceId;
        this.resourceType = resourceType;
        this.details = details;
        this.ipAddress = ipAddress;
        this.status = status != null ? status : "SUCCESS";
    }

    public AuditLog(String userId, String username, String action, String resourceId, String resourceType, String resourceName, String performedFrom, String details, String reason, String ipAddress, String status) {
        this.userId = userId;
        this.username = username;
        this.action = action;
        this.resourceId = resourceId;
        this.resourceType = resourceType;
        this.resourceName = resourceName;
        this.performedFrom = performedFrom;
        this.details = details;
        this.reason = reason;
        this.ipAddress = ipAddress;
        this.status = status != null ? status : "SUCCESS";
    }

    @PrePersist
    @PreUpdate
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.logId == null) {
            this.logId = this.id;
        }
        if (this.createdAt == null) {
            this.createdAt = LocalDateTime.now();
        }
        if (this.status == null) {
            this.status = "SUCCESS";
        }
        // Requirement 2 & 4: Never allow invalid or non-UUID dummy user_id strings (e.g. 'system', 'admin', '@TEST', email)
        // Sanitizes to NULL so foreign key constraint fk_audit_logs_user is never violated
        if (this.userId != null) {
            String u = this.userId.trim();
            if (u.isEmpty() || "system".equalsIgnoreCase(u) || "admin".equalsIgnoreCase(u)
                    || u.startsWith("@") || u.contains("@") || u.length() != 36) {
                this.userId = null;
            }
        }
    }

    public String getLogId() {
        return logId;
    }

    public void setLogId(String logId) {
        this.logId = logId;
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

    public String getAction() {
        return action;
    }

    public void setAction(String action) {
        this.action = action;
    }

    public String getResourceId() {
        return resourceId;
    }

    public void setResourceId(String resourceId) {
        this.resourceId = resourceId;
    }

    public String getResourceType() {
        return resourceType;
    }

    public void setResourceType(String resourceType) {
        this.resourceType = resourceType;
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

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getResourceName() {
        return resourceName;
    }

    public void setResourceName(String resourceName) {
        this.resourceName = resourceName;
    }

    public String getPerformedFrom() {
        return performedFrom;
    }

    public void setPerformedFrom(String performedFrom) {
        this.performedFrom = performedFrom;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
