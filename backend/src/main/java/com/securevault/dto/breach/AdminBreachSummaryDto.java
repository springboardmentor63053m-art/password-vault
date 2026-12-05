package com.securevault.dto.breach;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Privacy-safe admin summary DTO containing aggregate totals, case lifecycle counts,
 * unread alert count, scan progress, and scan history metadata only.
 */
public class AdminBreachSummaryDto {
    private long totalCredentials;
    private long compromisedCredentials;
    private long affectedUsersCount;
    private long newCount;
    private long notifiedCount;
    private long fixedCount;
    private long couldNotCheckCount;
    private long unreadAdminAlertsCount;
    private LocalDateTime lastScanAt;
    private String lastScanStatus;
    private boolean lastScanHadErrors;
    private LocalDateTime nextScanAt;
    private AdminScanProgressDto scanProgress;
    private List<AdminScanHistoryDto> scanHistory;

    public long getTotalCredentials() { return totalCredentials; }
    public void setTotalCredentials(long totalCredentials) { this.totalCredentials = totalCredentials; }

    public long getCompromisedCredentials() { return compromisedCredentials; }
    public void setCompromisedCredentials(long compromisedCredentials) { this.compromisedCredentials = compromisedCredentials; }

    public long getAffectedUsersCount() { return affectedUsersCount; }
    public void setAffectedUsersCount(long affectedUsersCount) { this.affectedUsersCount = affectedUsersCount; }

    public long getNewCount() { return newCount; }
    public void setNewCount(long newCount) { this.newCount = newCount; }

    public long getNotifiedCount() { return notifiedCount; }
    public void setNotifiedCount(long notifiedCount) { this.notifiedCount = notifiedCount; }

    public long getFixedCount() { return fixedCount; }
    public void setFixedCount(long fixedCount) { this.fixedCount = fixedCount; }

    public long getCouldNotCheckCount() { return couldNotCheckCount; }
    public void setCouldNotCheckCount(long couldNotCheckCount) { this.couldNotCheckCount = couldNotCheckCount; }

    public long getUnreadAdminAlertsCount() { return unreadAdminAlertsCount; }
    public void setUnreadAdminAlertsCount(long unreadAdminAlertsCount) { this.unreadAdminAlertsCount = unreadAdminAlertsCount; }

    public LocalDateTime getLastScanAt() { return lastScanAt; }
    public void setLastScanAt(LocalDateTime lastScanAt) { this.lastScanAt = lastScanAt; }

    public String getLastScanStatus() { return lastScanStatus; }
    public void setLastScanStatus(String lastScanStatus) { this.lastScanStatus = lastScanStatus; }

    public boolean isLastScanHadErrors() { return lastScanHadErrors; }
    public void setLastScanHadErrors(boolean lastScanHadErrors) { this.lastScanHadErrors = lastScanHadErrors; }

    public LocalDateTime getNextScanAt() { return nextScanAt; }
    public void setNextScanAt(LocalDateTime nextScanAt) { this.nextScanAt = nextScanAt; }

    public AdminScanProgressDto getScanProgress() { return scanProgress; }
    public void setScanProgress(AdminScanProgressDto scanProgress) { this.scanProgress = scanProgress; }

    public List<AdminScanHistoryDto> getScanHistory() { return scanHistory; }
    public void setScanHistory(List<AdminScanHistoryDto> scanHistory) { this.scanHistory = scanHistory; }
}
