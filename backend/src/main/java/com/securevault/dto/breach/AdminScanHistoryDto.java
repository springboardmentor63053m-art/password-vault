package com.securevault.dto.breach;

import java.time.LocalDateTime;

public class AdminScanHistoryDto {
    private String scanId;
    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private long durationMs;
    private int scannedCount;
    private int compromisedCount;
    private int failedChecksCount;
    private String status;
    private String triggeredBy;

    public String getScanId() { return scanId; }
    public void setScanId(String scanId) { this.scanId = scanId; }

    public LocalDateTime getStartedAt() { return startedAt; }
    public void setStartedAt(LocalDateTime startedAt) { this.startedAt = startedAt; }

    public LocalDateTime getFinishedAt() { return finishedAt; }
    public void setFinishedAt(LocalDateTime finishedAt) { this.finishedAt = finishedAt; }

    public long getDurationMs() { return durationMs; }
    public void setDurationMs(long durationMs) { this.durationMs = durationMs; }

    public int getScannedCount() { return scannedCount; }
    public void setScannedCount(int scannedCount) { this.scannedCount = scannedCount; }

    public int getCompromisedCount() { return compromisedCount; }
    public void setCompromisedCount(int compromisedCount) { this.compromisedCount = compromisedCount; }

    public int getFailedChecksCount() { return failedChecksCount; }
    public void setFailedChecksCount(int failedChecksCount) { this.failedChecksCount = failedChecksCount; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getTriggeredBy() { return triggeredBy; }
    public void setTriggeredBy(String triggeredBy) { this.triggeredBy = triggeredBy; }
}
