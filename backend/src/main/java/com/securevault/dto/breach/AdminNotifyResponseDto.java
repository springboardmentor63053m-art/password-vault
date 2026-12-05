package com.securevault.dto.breach;

import java.util.List;

public class AdminNotifyResponseDto {
    private int notifiedCount;
    private int skippedCooldownCount;
    private List<String> notifiedUserIds;
    private List<String> skippedUserIds;
    private String message;
    private String notificationMessage;
    private AdminBreachSummaryDto summary;

    public int getNotifiedCount() { return notifiedCount; }
    public void setNotifiedCount(int notifiedCount) { this.notifiedCount = notifiedCount; }

    public int getSkippedCooldownCount() { return skippedCooldownCount; }
    public void setSkippedCooldownCount(int skippedCooldownCount) { this.skippedCooldownCount = skippedCooldownCount; }

    public List<String> getNotifiedUserIds() { return notifiedUserIds; }
    public void setNotifiedUserIds(List<String> notifiedUserIds) { this.notifiedUserIds = notifiedUserIds; }

    public List<String> getSkippedUserIds() { return skippedUserIds; }
    public void setSkippedUserIds(List<String> skippedUserIds) { this.skippedUserIds = skippedUserIds; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }

    public String getNotificationMessage() { return notificationMessage; }
    public void setNotificationMessage(String notificationMessage) { this.notificationMessage = notificationMessage; }

    public AdminBreachSummaryDto getSummary() { return summary; }
    public void setSummary(AdminBreachSummaryDto summary) { this.summary = summary; }
}
