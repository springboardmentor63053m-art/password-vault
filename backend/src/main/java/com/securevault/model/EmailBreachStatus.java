package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Tracks email breach cases for optional HIBP account breach checks without emitting user notifications automatically.
 */
@Entity
@Table(name = "email_breach_status", uniqueConstraints = {
        @UniqueConstraint(name = "uk_ebs_user_breach", columnNames = {"user_id", "breach_name"})
})
public class EmailBreachStatus {

    @Id
    @Column(name = "id", columnDefinition = "CHAR(36)", length = 36, nullable = false)
    private String id;

    @Column(name = "user_id", columnDefinition = "CHAR(36)", length = 36, nullable = false)
    private String userId;

    @Column(name = "breach_name", nullable = false, length = 150)
    private String breachName;

    @Column(name = "case_status", nullable = false, length = 20)
    private String caseStatus = "NEW";

    @Column(name = "detected_at", nullable = false)
    private LocalDateTime detectedAt;

    @Column(name = "notified_at")
    private LocalDateTime notifiedAt;

    @Column(name = "notified_by", columnDefinition = "CHAR(36)", length = 36)
    private String notifiedBy;

    @Column(name = "resolved_at")
    private LocalDateTime resolvedAt;

    public EmailBreachStatus() {
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.detectedAt == null) {
            this.detectedAt = LocalDateTime.now();
        }
        if (this.caseStatus == null) {
            this.caseStatus = "NEW";
        }
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getBreachName() { return breachName; }
    public void setBreachName(String breachName) { this.breachName = breachName; }

    public String getCaseStatus() { return caseStatus; }
    public void setCaseStatus(String caseStatus) { this.caseStatus = caseStatus; }

    public LocalDateTime getDetectedAt() { return detectedAt; }
    public void setDetectedAt(LocalDateTime detectedAt) { this.detectedAt = detectedAt; }

    public LocalDateTime getNotifiedAt() { return notifiedAt; }
    public void setNotifiedAt(LocalDateTime notifiedAt) { this.notifiedAt = notifiedAt; }

    public String getNotifiedBy() { return notifiedBy; }
    public void setNotifiedBy(String notifiedBy) { this.notifiedBy = notifiedBy; }

    public LocalDateTime getResolvedAt() { return resolvedAt; }
    public void setResolvedAt(LocalDateTime resolvedAt) { this.resolvedAt = resolvedAt; }
}
