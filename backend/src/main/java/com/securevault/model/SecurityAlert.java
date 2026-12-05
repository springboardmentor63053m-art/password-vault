package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "security_alerts")
public class SecurityAlert {

    @Id
    @Column(name = "id", length = 36)
    private String id;

    @Column(name = "alert_id", length = 50, nullable = false, unique = true)
    private String alertId;

    @Column(name = "rule_code", length = 80, nullable = false)
    private String ruleCode; // e.g., "RULE-FAILED-LOGINS", "RULE-UNAUTHORIZED-ACCESS", "RULE-NEW-DEVICE", "RULE-UNUSUAL-LOCATION", "RULE-SUSPICIOUS-SHARING"

    @Column(name = "threat_type", length = 80, nullable = false)
    private String threatType; // "MULTIPLE_ATTEMPTS", "ACCESS_DENIED", "NEW_DEVICE", "LOCATION", "CREDENTIAL_SHARING", "INVISIBLE_LOGIN"

    @Column(name = "alert_title", length = 200, nullable = false)
    private String alertTitle;

    @Column(name = "description", length = 1500)
    private String description;

    @Column(name = "severity", length = 20, nullable = false)
    private String severity; // "CRITICAL", "HIGH", "MEDIUM", "LOW"

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "target_user", length = 100)
    private String targetUser;

    @Column(name = "origin_ip", length = 100)
    private String originIp;

    @Column(name = "location", length = 200)
    private String location;

    @Column(name = "coordinates", length = 100)
    private String coordinates;

    @Column(name = "device", length = 255)
    private String device;

    @Column(name = "device_fingerprint", length = 100)
    private String deviceFingerprint;

    @Column(name = "detection_reason", length = 1000)
    private String detectionReason;

    @Column(name = "related_event_ids", columnDefinition = "TEXT")
    private String relatedEventIds; // comma-separated event IDs

    @Column(name = "investigation_status", length = 30, nullable = false)
    private String investigationStatus = "OPEN"; // "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"

    @Column(name = "reviewer_notes", length = 1500)
    private String reviewerNotes;

    @Column(name = "assigned_reviewer", length = 100)
    private String assignedReviewer;

    @Column(name = "action_taken", length = 500)
    private String actionTaken;

    @Column(name = "risk_rate")
    private Integer riskRate = 75;

    public SecurityAlert() {
        this.id = UUID.randomUUID().toString();
        this.createdAt = LocalDateTime.now();
        this.alertId = "ALT-" + (9000 + (int)(Math.random() * 900));
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getAlertId() {
        return alertId;
    }

    public void setAlertId(String alertId) {
        this.alertId = alertId;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public void setRuleCode(String ruleCode) {
        this.ruleCode = ruleCode;
    }

    public String getThreatType() {
        return threatType;
    }

    public void setThreatType(String threatType) {
        this.threatType = threatType;
    }

    public String getAlertTitle() {
        return alertTitle;
    }

    public void setAlertTitle(String alertTitle) {
        this.alertTitle = alertTitle;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public String getTargetUser() {
        return targetUser;
    }

    public void setTargetUser(String targetUser) {
        this.targetUser = targetUser;
    }

    public String getOriginIp() {
        return originIp;
    }

    public void setOriginIp(String originIp) {
        this.originIp = originIp;
    }

    public String getLocation() {
        return location;
    }

    public void setLocation(String location) {
        this.location = location;
    }

    public String getCoordinates() {
        return coordinates;
    }

    public void setCoordinates(String coordinates) {
        this.coordinates = coordinates;
    }

    public String getDevice() {
        return device;
    }

    public void setDevice(String device) {
        this.device = device;
    }

    public String getDeviceFingerprint() {
        return deviceFingerprint;
    }

    public void setDeviceFingerprint(String deviceFingerprint) {
        this.deviceFingerprint = deviceFingerprint;
    }

    public String getDetectionReason() {
        return detectionReason;
    }

    public void setDetectionReason(String detectionReason) {
        this.detectionReason = detectionReason;
    }

    public String getRelatedEventIds() {
        return relatedEventIds;
    }

    public void setRelatedEventIds(String relatedEventIds) {
        this.relatedEventIds = relatedEventIds;
    }

    public String getInvestigationStatus() {
        return investigationStatus;
    }

    public void setInvestigationStatus(String investigationStatus) {
        this.investigationStatus = investigationStatus;
    }

    public String getReviewerNotes() {
        return reviewerNotes;
    }

    public void setReviewerNotes(String reviewerNotes) {
        this.reviewerNotes = reviewerNotes;
    }

    public String getAssignedReviewer() {
        return assignedReviewer;
    }

    public void setAssignedReviewer(String assignedReviewer) {
        this.assignedReviewer = assignedReviewer;
    }

    public String getActionTaken() {
        return actionTaken;
    }

    public void setActionTaken(String actionTaken) {
        this.actionTaken = actionTaken;
    }

    public Integer getRiskRate() {
        return riskRate;
    }

    public void setRiskRate(Integer riskRate) {
        this.riskRate = riskRate;
    }

    public String getFormattedCreatedAt() {
        return createdAt != null ? createdAt.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) : "";
    }
}
