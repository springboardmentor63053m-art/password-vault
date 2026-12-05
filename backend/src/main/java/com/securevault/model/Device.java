package com.securevault.model;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.LocalDateTime;

@Entity
@Table(name = "devices")
public class Device {

    @Id
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "device_id", length = 36, columnDefinition = "CHAR(36)", nullable = false)
    private String deviceId;

    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "user_id", length = 36, columnDefinition = "CHAR(36)", nullable = false)
    private String userId;

    @Column(name = "device_name", length = 100)
    private String deviceName;

    @Column(name = "device_type", length = 50)
    private String deviceType;

    @Column(name = "device_os", length = 100)
    private String deviceOs;

    @Column(name = "browser_info", columnDefinition = "TEXT")
    private String browserInfo;

    @Column(name = "ip_address", length = 45)
    private String ipAddress;

    @Column(name = "first_seen", nullable = false)
    private LocalDateTime firstSeen;

    @Column(name = "last_seen")
    private LocalDateTime lastSeen;

    @Column(name = "is_trusted", nullable = false)
    private Boolean isTrusted = false;

    @Column(name = "is_recognized", nullable = false)
    private Boolean isRecognized = false;

    public Device() {
        this.firstSeen = LocalDateTime.now();
        this.lastSeen = LocalDateTime.now();
        this.isTrusted = false;
        this.isRecognized = false;
    }

    public Device(String deviceId, String userId, String deviceName, String deviceType,
                  String deviceOs, String browserInfo, String ipAddress) {
        this();
        this.deviceId = deviceId;
        this.userId = userId;
        this.deviceName = deviceName;
        this.deviceType = deviceType;
        this.deviceOs = deviceOs;
        this.browserInfo = browserInfo;
        this.ipAddress = ipAddress;
        this.isRecognized = true;
    }

    public String getDeviceId() {
        return deviceId;
    }

    public void setDeviceId(String deviceId) {
        this.deviceId = deviceId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getDeviceName() {
        return deviceName;
    }

    public void setDeviceName(String deviceName) {
        this.deviceName = deviceName;
    }

    public String getDeviceType() {
        return deviceType;
    }

    public void setDeviceType(String deviceType) {
        this.deviceType = deviceType;
    }

    public String getDeviceOs() {
        return deviceOs;
    }

    public void setDeviceOs(String deviceOs) {
        this.deviceOs = deviceOs;
    }

    public String getBrowserInfo() {
        return browserInfo;
    }

    public void setBrowserInfo(String browserInfo) {
        this.browserInfo = browserInfo;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public LocalDateTime getFirstSeen() {
        return firstSeen;
    }

    public void setFirstSeen(LocalDateTime firstSeen) {
        this.firstSeen = firstSeen;
    }

    public LocalDateTime getLastSeen() {
        return lastSeen;
    }

    public void setLastSeen(LocalDateTime lastSeen) {
        this.lastSeen = lastSeen;
    }

    public Boolean getIsTrusted() {
        return isTrusted != null ? isTrusted : false;
    }

    public void setIsTrusted(Boolean trusted) {
        isTrusted = trusted;
    }

    public Boolean getIsRecognized() {
        return isRecognized != null ? isRecognized : false;
    }

    public void setIsRecognized(Boolean recognized) {
        isRecognized = recognized;
    }
}
