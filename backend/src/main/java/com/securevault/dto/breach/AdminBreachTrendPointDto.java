package com.securevault.dto.breach;

import java.time.LocalDateTime;

public class AdminBreachTrendPointDto {
    private String scanId;
    private LocalDateTime timestamp;
    private int scannedCount;
    private int compromisedCount;
    private String status;
    private String triggeredBy;

    public String getScanId() { return scanId; }
    public void setScanId(String scanId) { this.scanId = scanId; }

    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }

    public int getScannedCount() { return scannedCount; }
    public void setScannedCount(int scannedCount) { this.scannedCount = scannedCount; }

    public int getCompromisedCount() { return compromisedCount; }
    public void setCompromisedCount(int compromisedCount) { this.compromisedCount = compromisedCount; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getTriggeredBy() { return triggeredBy; }
    public void setTriggeredBy(String triggeredBy) { this.triggeredBy = triggeredBy; }
}
