package com.securevault.dto.breach;

import java.time.LocalDateTime;
import java.util.List;

public class UserBreachSummaryDto {
    private int totalCredentials;
    private int breachedCount;
    private int passwordBreachedCount;
    private int siteBreachedCount;
    private int failedChecksCount;
    private int weakCount;
    private int mediumCount;
    private int reusedCount;
    private int strongCount;
    private int passwordHealthScore;
    private LocalDateTime lastCheckedAt;
    private boolean emailCheckEnabled;
    private int emailBreachedCount;
    private List<String> emailBreaches;
    private List<UserBreachAlertDto> alerts;

    public int getTotalCredentials() { return totalCredentials; }
    public void setTotalCredentials(int totalCredentials) { this.totalCredentials = totalCredentials; }

    public int getBreachedCount() { return breachedCount; }
    public void setBreachedCount(int breachedCount) { this.breachedCount = breachedCount; }

    public int getPasswordBreachedCount() { return passwordBreachedCount; }
    public void setPasswordBreachedCount(int passwordBreachedCount) { this.passwordBreachedCount = passwordBreachedCount; }

    public int getSiteBreachedCount() { return siteBreachedCount; }
    public void setSiteBreachedCount(int siteBreachedCount) { this.siteBreachedCount = siteBreachedCount; }

    public int getFailedChecksCount() { return failedChecksCount; }
    public void setFailedChecksCount(int failedChecksCount) { this.failedChecksCount = failedChecksCount; }

    public int getWeakCount() { return weakCount; }
    public void setWeakCount(int weakCount) { this.weakCount = weakCount; }

    public int getMediumCount() { return mediumCount; }
    public void setMediumCount(int mediumCount) { this.mediumCount = mediumCount; }

    public int getReusedCount() { return reusedCount; }
    public void setReusedCount(int reusedCount) { this.reusedCount = reusedCount; }

    public int getStrongCount() { return strongCount; }
    public void setStrongCount(int strongCount) { this.strongCount = strongCount; }

    public int getPasswordHealthScore() { return passwordHealthScore; }
    public void setPasswordHealthScore(int passwordHealthScore) { this.passwordHealthScore = passwordHealthScore; }

    public LocalDateTime getLastCheckedAt() { return lastCheckedAt; }
    public void setLastCheckedAt(LocalDateTime lastCheckedAt) { this.lastCheckedAt = lastCheckedAt; }

    public boolean isEmailCheckEnabled() { return emailCheckEnabled; }
    public void setEmailCheckEnabled(boolean emailCheckEnabled) { this.emailCheckEnabled = emailCheckEnabled; }

    public int getEmailBreachedCount() { return emailBreachedCount; }
    public void setEmailBreachedCount(int emailBreachedCount) { this.emailBreachedCount = emailBreachedCount; }

    public List<String> getEmailBreaches() { return emailBreaches; }
    public void setEmailBreaches(List<String> emailBreaches) { this.emailBreaches = emailBreaches; }

    public List<UserBreachAlertDto> getAlerts() { return alerts; }
    public void setAlerts(List<UserBreachAlertDto> alerts) { this.alerts = alerts; }
}
