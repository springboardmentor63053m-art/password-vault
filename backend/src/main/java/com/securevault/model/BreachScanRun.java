package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Tracks each scheduled or manual breach scan execution.
 */
@Entity
@Table(name = "breach_scan_runs")
public class BreachScanRun {

    @Id
    @Column(name = "scan_id", columnDefinition = "CHAR(36)", length = 36, nullable = false)
    private String scanId;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    @Column(name = "finished_at")
    private LocalDateTime finishedAt;

    @Column(name = "duration_ms")
    private Long durationMs = 0L;

    @Column(name = "scanned_count", nullable = false)
    private int scannedCount = 0;

    @Column(name = "compromised_count", nullable = false)
    private int compromisedCount = 0;

    @Column(name = "failed_checks_count")
    private Integer failedChecksCount = 0;

    @Column(name = "status", nullable = false, length = 30)
    private String status;

    @Column(name = "triggered_by", nullable = false, length = 100)
    private String triggeredBy;

    public BreachScanRun() {
    }

    @PrePersist
    protected void onCreate() {
        if (this.scanId == null) {
            this.scanId = UUID.randomUUID().toString();
        }
        if (this.startedAt == null) {
            this.startedAt = LocalDateTime.now();
        }
        if (this.status == null) {
            this.status = "RUNNING";
        }
    }

    public String getScanId() {
        return scanId;
    }

    public void setScanId(String scanId) {
        this.scanId = scanId;
    }

    public LocalDateTime getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(LocalDateTime startedAt) {
        this.startedAt = startedAt;
    }

    public LocalDateTime getFinishedAt() {
        return finishedAt;
    }

    public void setFinishedAt(LocalDateTime finishedAt) {
        this.finishedAt = finishedAt;
    }

    public long getDurationMs() {
        return durationMs != null ? durationMs : 0L;
    }

    public void setDurationMs(Long durationMs) {
        this.durationMs = durationMs;
    }

    public int getScannedCount() {
        return scannedCount;
    }

    public void setScannedCount(int scannedCount) {
        this.scannedCount = scannedCount;
    }

    public int getCompromisedCount() {
        return compromisedCount;
    }

    public void setCompromisedCount(int compromisedCount) {
        this.compromisedCount = compromisedCount;
    }

    public int getFailedChecksCount() {
        return failedChecksCount != null ? failedChecksCount : 0;
    }

    public void setFailedChecksCount(Integer failedChecksCount) {
        this.failedChecksCount = failedChecksCount;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getTriggeredBy() {
        return triggeredBy;
    }

    public void setTriggeredBy(String triggeredBy) {
        this.triggeredBy = triggeredBy;
    }
}
