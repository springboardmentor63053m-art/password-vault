package com.securevault.dto.breach;

import java.time.LocalDateTime;

/**
 * Privacy-safe admin recent breach event DTO (one row per breached credential or email breach case).
 * Exposes user display name/email, category, service name, website URL, type, dates, count, and case status.
 * Never includes passwords, login usernames, notes, or hashes.
 */
public class AdminRecentBreachEventDto {
    private String caseId;
    private String caseKey;
    private String userId;
    private String user;
    private String userName;
    private String userEmail;
    private String category;
    private String serviceName;
    private String websiteUrl;
    private String breachType;
    private String typeLabel;
    private long count = 1L;
    private LocalDateTime detectedAt;
    private String status;
    private String statusLabel;
    private LocalDateTime notifiedAt;
    private String notifiedBy;
    private boolean canNotify;
    private LocalDateTime cooldownEndsAt;
    private boolean admin;
    private String userRole;

    public AdminRecentBreachEventDto() {
    }

    public String getCaseId() { return caseId; }
    public void setCaseId(String caseId) { this.caseId = caseId; }

    public String getCaseKey() { return caseKey; }
    public void setCaseKey(String caseKey) { this.caseKey = caseKey; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getUser() { return user; }
    public void setUser(String user) { this.user = user; }

    public String getUserName() { return userName; }
    public void setUserName(String userName) { this.userName = userName; }

    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public String getServiceName() { return serviceName; }
    public void setServiceName(String serviceName) { this.serviceName = serviceName; }

    public String getWebsiteUrl() { return websiteUrl; }
    public void setWebsiteUrl(String websiteUrl) { this.websiteUrl = websiteUrl; }

    public String getBreachType() { return breachType; }
    public void setBreachType(String breachType) { this.breachType = breachType; }

    public String getTypeLabel() { return typeLabel; }
    public void setTypeLabel(String typeLabel) { this.typeLabel = typeLabel; }

    public long getCount() { return count; }
    public void setCount(long count) { this.count = count; }

    public LocalDateTime getDetectedAt() { return detectedAt; }
    public void setDetectedAt(LocalDateTime detectedAt) { this.detectedAt = detectedAt; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getStatusLabel() { return statusLabel; }
    public void setStatusLabel(String statusLabel) { this.statusLabel = statusLabel; }

    public LocalDateTime getNotifiedAt() { return notifiedAt; }
    public void setNotifiedAt(LocalDateTime notifiedAt) { this.notifiedAt = notifiedAt; }

    public String getNotifiedBy() { return notifiedBy; }
    public void setNotifiedBy(String notifiedBy) { this.notifiedBy = notifiedBy; }

    public boolean isCanNotify() { return canNotify; }
    public void setCanNotify(boolean canNotify) { this.canNotify = canNotify; }

    public LocalDateTime getCooldownEndsAt() { return cooldownEndsAt; }
    public void setCooldownEndsAt(LocalDateTime cooldownEndsAt) { this.cooldownEndsAt = cooldownEndsAt; }

    public boolean isAdmin() { return admin; }
    public void setAdmin(boolean admin) { this.admin = admin; }

    public String getUserRole() { return userRole; }
    public void setUserRole(String userRole) { this.userRole = userRole; }
}
