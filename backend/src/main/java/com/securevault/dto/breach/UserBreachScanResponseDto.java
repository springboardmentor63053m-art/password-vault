package com.securevault.dto.breach;

import java.time.LocalDateTime;

public class UserBreachScanResponseDto {
    private String scanId;
    private String status;
    private int scannedCount;
    private int compromisedCount;
    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private UserBreachSummaryDto summary;

    public String getScanId() { return scanId; }
    public void setScanId(String scanId) { this.scanId = scanId; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public int getScannedCount() { return scannedCount; }
    public void setScannedCount(int scannedCount) { this.scannedCount = scannedCount; }

    public int getCompromisedCount() { return compromisedCount; }
    public void setCompromisedCount(int compromisedCount) { this.compromisedCount = compromisedCount; }

    public LocalDateTime getStartedAt() { return startedAt; }
    public void setStartedAt(LocalDateTime startedAt) { this.startedAt = startedAt; }

    public LocalDateTime getFinishedAt() { return finishedAt; }
    public void setFinishedAt(LocalDateTime finishedAt) { this.finishedAt = finishedAt; }

    public UserBreachSummaryDto getSummary() { return summary; }
    public void setSummary(UserBreachSummaryDto summary) { this.summary = summary; }
}
