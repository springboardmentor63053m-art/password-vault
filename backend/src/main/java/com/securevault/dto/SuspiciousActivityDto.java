package com.securevault.dto;

import java.util.List;
import java.util.Map;

/**
 * Data Transfer Object for Operational Suspicious Activity Alerts
 * displayed in Admin -> Security Monitoring.
 */
public class SuspiciousActivityDto {

    private String id;
    private String alertId;
    private String user;              // Full name
    private String username;          // @username
    private String userEmail;
    private String activityType;      // e.g., "Multiple Failed Logins", "Unfamiliar Device", etc.
    private String ruleCode;          // e.g., "RULE_FAILED_LOGINS"
    private String ipAddress;
    private String browser;           // Browser Name (Chrome, Edge, Firefox, Safari)
    private String operatingSystem;   // Operating System (Windows, macOS, Linux, Android, iOS)
    private String device;            // Formatted Browser on OS
    private String deviceFingerprint;
    private String location;          // Only reliable location, or "Localhost" / "Location Unavailable"
    private String detectedAt;        // Exact formatted date & time: yyyy-MM-dd HH:mm:ss
    private String severity;          // "High", "Medium", "Low"
    private String status;            // "New", "Investigating", "Resolved", "Dismissed"
    private String rawStatus;         // "NEW", "INVESTIGATING", "RESOLVED", "DISMISSED"
    private String description;
    private String detectionReason;
    private String reviewerNotes;
    private String assignedReviewer;
    private String actionTaken;
    private List<Map<String, Object>> relatedEvents;

    public SuspiciousActivityDto() {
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

    public String getUser() {
        return user;
    }

    public void setUser(String user) {
        this.user = user;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getUserEmail() {
        return userEmail;
    }

    public void setUserEmail(String userEmail) {
        this.userEmail = userEmail;
    }

    public String getActivityType() {
        return activityType;
    }

    public void setActivityType(String activityType) {
        this.activityType = activityType;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public void setRuleCode(String ruleCode) {
        this.ruleCode = ruleCode;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public String getBrowser() {
        return browser;
    }

    public void setBrowser(String browser) {
        this.browser = browser;
    }

    public String getOperatingSystem() {
        return operatingSystem;
    }

    public void setOperatingSystem(String operatingSystem) {
        this.operatingSystem = operatingSystem;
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

    public String getLocation() {
        return location;
    }

    public void setLocation(String location) {
        this.location = location;
    }

    public String getDetectedAt() {
        return detectedAt;
    }

    public void setDetectedAt(String detectedAt) {
        this.detectedAt = detectedAt;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getRawStatus() {
        return rawStatus;
    }

    public void setRawStatus(String rawStatus) {
        this.rawStatus = rawStatus;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getDetectionReason() {
        return detectionReason;
    }

    public void setDetectionReason(String detectionReason) {
        this.detectionReason = detectionReason;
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

    public List<Map<String, Object>> getRelatedEvents() {
        return relatedEvents;
    }

    public void setRelatedEvents(List<Map<String, Object>> relatedEvents) {
        this.relatedEvents = relatedEvents;
    }
}
