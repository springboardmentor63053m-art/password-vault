package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

@Entity
@Table(name = "security_events")
public class SecurityEvent {

    @Id
    @Column(name = "id", length = 36)
    private String id;

    @Column(name = "event_id", length = 50, nullable = false)
    private String eventId;

    @Column(name = "user_id", length = 100)
    private String userId;

    @Column(name = "event_type", length = 80, nullable = false)
    private String eventType;

    @Column(name = "risk_level", length = 20)
    private String riskLevel;

    @Column(name = "event_timestamp", nullable = false)
    private LocalDateTime eventTimestamp;

    @Column(name = "source_ip", length = 100)
    private String sourceIp;

    @Column(name = "device_identifier", length = 255)
    private String deviceIdentifier;

    @Column(name = "result", length = 30, nullable = false)
    private String result; // "SUCCESS", "FAILURE", "BLOCKED"

    @Column(name = "details", length = 1000)
    private String details;

    public SecurityEvent() {
        this.id = UUID.randomUUID().toString();
        this.eventTimestamp = LocalDateTime.now();
        this.eventId = "EVT-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
    }

    public SecurityEvent(String userId, String eventType, String sourceIp, String deviceIdentifier, String result, String details) {
        this();
        this.userId = userId;
        this.eventType = eventType;
        this.sourceIp = sourceIp;
        this.deviceIdentifier = deviceIdentifier;
        this.result = result;
        this.details = details;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getEventId() {
        return eventId;
    }

    public void setEventId(String eventId) {
        this.eventId = eventId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public LocalDateTime getEventTimestamp() {
        return eventTimestamp;
    }

    public void setEventTimestamp(LocalDateTime eventTimestamp) {
        this.eventTimestamp = eventTimestamp;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getDeviceIdentifier() {
        return deviceIdentifier;
    }

    public void setDeviceIdentifier(String deviceIdentifier) {
        this.deviceIdentifier = deviceIdentifier;
    }

    public String getResult() {
        return result;
    }

    public void setResult(String result) {
        this.result = result;
    }

    public String getDetails() {
        return details;
    }

    public void setDetails(String details) {
        this.details = details;
    }

    public String getFormattedTimestamp() {
        return eventTimestamp != null ? eventTimestamp.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) : "";
    }
}
