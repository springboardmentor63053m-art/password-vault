package com.securevault.dto;

public class ShareExtendRequest {
    // 1_HOUR, 24_HOURS, 7_DAYS, 30_DAYS, UNTIL_REVOKED
    private String durationType;

    public String getDurationType() {
        return durationType;
    }

    public void setDurationType(String durationType) {
        this.durationType = durationType;
    }
}
