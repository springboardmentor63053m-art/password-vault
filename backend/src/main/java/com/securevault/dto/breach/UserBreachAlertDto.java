package com.securevault.dto.breach;

import java.time.LocalDateTime;

public class UserBreachAlertDto {
    private String eventId;
    private String eventType;
    private String riskLevel;
    private LocalDateTime timestamp;
    private String message;

    public UserBreachAlertDto() {
    }

    public UserBreachAlertDto(String eventId, String eventType, String riskLevel, LocalDateTime timestamp, String message) {
        this.eventId = eventId;
        this.eventType = eventType;
        this.riskLevel = riskLevel;
        this.timestamp = timestamp;
        this.message = message;
    }

    public String getEventId() { return eventId; }
    public void setEventId(String eventId) { this.eventId = eventId; }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String riskLevel) { this.riskLevel = riskLevel; }

    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
}
