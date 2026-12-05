package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/**
 * Stores breach check status for a credential without ever persisting passwords or hashes.
 */
@Entity
@Table(name = "credential_breach_status")
public class CredentialBreachStatus {

    @Id
    @Column(name = "credential_id", columnDefinition = "CHAR(36)", length = 36, nullable = false)
    private String credentialId;

    @Column(name = "is_compromised", nullable = false)
    private boolean compromised = false;

    @Column(name = "times_seen", nullable = false)
    private long timesSeen = 0L;

    @Column(name = "site_breach_name", length = 255)
    private String siteBreachName;

    @Column(name = "checked_at")
    private LocalDateTime checkedAt;

    @Column(name = "last_error", length = 500)
    private String lastError;

    @Column(name = "case_status", length = 20)
    private String caseStatus = "SAFE";

    @Column(name = "detected_at")
    private LocalDateTime detectedAt;

    @Column(name = "notified_at")
    private LocalDateTime notifiedAt;

    @Column(name = "notified_by", columnDefinition = "CHAR(36)", length = 36)
    private String notifiedBy;

    @Column(name = "resolved_at")
    private LocalDateTime resolvedAt;

    public CredentialBreachStatus() {
    }

    public CredentialBreachStatus(String credentialId) {
        this.credentialId = credentialId;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public void setCredentialId(String credentialId) {
        this.credentialId = credentialId;
    }

    public boolean isCompromised() {
        return compromised;
    }

    public void setCompromised(boolean compromised) {
        this.compromised = compromised;
    }

    public long getTimesSeen() {
        return timesSeen;
    }

    public void setTimesSeen(long timesSeen) {
        this.timesSeen = timesSeen;
    }

    public String getSiteBreachName() {
        return siteBreachName;
    }

    public void setSiteBreachName(String siteBreachName) {
        this.siteBreachName = siteBreachName;
    }

    public LocalDateTime getCheckedAt() {
        return checkedAt;
    }

    public void setCheckedAt(LocalDateTime checkedAt) {
        this.checkedAt = checkedAt;
    }

    public String getLastError() {
        return lastError;
    }

    public void setLastError(String lastError) {
        this.lastError = lastError;
    }

    public String getCaseStatus() {
        if (caseStatus != null && !caseStatus.isBlank()) {
            return caseStatus;
        }
        return compromised ? (notifiedAt != null ? "NOTIFIED" : "NEW") : "SAFE";
    }

    public void setCaseStatus(String caseStatus) {
        this.caseStatus = caseStatus;
    }

    public LocalDateTime getDetectedAt() {
        return detectedAt;
    }

    public void setDetectedAt(LocalDateTime detectedAt) {
        this.detectedAt = detectedAt;
    }

    public LocalDateTime getNotifiedAt() {
        return notifiedAt;
    }

    public void setNotifiedAt(LocalDateTime notifiedAt) {
        this.notifiedAt = notifiedAt;
    }

    public String getNotifiedBy() {
        return notifiedBy;
    }

    public void setNotifiedBy(String notifiedBy) {
        this.notifiedBy = notifiedBy;
    }

    public LocalDateTime getResolvedAt() {
        return resolvedAt;
    }

    public void setResolvedAt(LocalDateTime resolvedAt) {
        this.resolvedAt = resolvedAt;
    }

    @Override
    public String toString() {
        return "CredentialBreachStatus{" +
                "credentialId='" + credentialId + '\'' +
                ", compromised=" + compromised +
                ", timesSeen=" + timesSeen +
                ", siteBreachName='" + siteBreachName + '\'' +
                ", checkedAt=" + checkedAt +
                ", lastError='" + lastError + '\'' +
                '}';
    }
}
