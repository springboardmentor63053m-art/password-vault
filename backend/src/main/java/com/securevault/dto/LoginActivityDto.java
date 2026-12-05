package com.securevault.dto;

import com.securevault.model.LoginActivity;
import java.time.format.DateTimeFormatter;

public class LoginActivityDto {

    private static final DateTimeFormatter DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private Long id;
    private String username;
    private String fullName;
    private String email;
    private String loginTime;
    private String loginDate;
    private String loginTimeOnly;
    private String logoutTime;
    private String logoutTimeOnly;
    private boolean active;
    private String displayStatus;
    private String ipAddress;
    private String browser;
    private String location;
    private String status;
    private String failureReason;

    public LoginActivityDto() {
    }

    public LoginActivityDto(LoginActivity entity) {
        if (entity != null) {
            this.id = entity.getId();
            this.username = entity.getUsername();
            this.fullName = entity.getFullName() != null && !entity.getFullName().isBlank()
                    ? entity.getFullName()
                    : entity.getUsername();
            this.email = entity.getEmail();
            this.loginTime = entity.getLoginTime() != null ? entity.getLoginTime().format(DTF) : null;
            this.loginDate = entity.getLoginTime() != null ? entity.getLoginTime().format(DATE_FMT) : null;
            this.loginTimeOnly = entity.getLoginTime() != null ? entity.getLoginTime().format(TIME_FMT) : null;
            this.logoutTime = entity.getLogoutTime() != null ? entity.getLogoutTime().format(DTF) : null;
            this.logoutTimeOnly = entity.getLogoutTime() != null ? entity.getLogoutTime().format(TIME_FMT) : null;
            this.ipAddress = entity.getIpAddress();
            this.browser = entity.getBrowser() != null ? entity.getBrowser() : "Unknown";
            this.location = (entity.getLocation() != null && !entity.getLocation().isBlank())
                    ? entity.getLocation()
                    : "Unavailable";
            this.status = entity.getStatus();
            this.failureReason = entity.getFailureReason();
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getFullName() {
        return fullName;
    }

    public void setFullName(String fullName) {
        this.fullName = fullName;
    }

    public String getLoginDate() {
        return loginDate;
    }

    public void setLoginDate(String loginDate) {
        this.loginDate = loginDate;
    }

    public String getLoginTimeOnly() {
        return loginTimeOnly;
    }

    public void setLoginTimeOnly(String loginTimeOnly) {
        this.loginTimeOnly = loginTimeOnly;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getLoginTime() {
        return loginTime;
    }

    public void setLoginTime(String loginTime) {
        this.loginTime = loginTime;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public String getBrowser() {
        return browser;
    }

    public void setBrowser(String browser) {
        this.browser = browser;
    }

    public String getLocation() {
        return location;
    }

    public void setLocation(String location) {
        this.location = location;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getFailureReason() {
        return failureReason;
    }

    public void setFailureReason(String failureReason) {
        this.failureReason = failureReason;
    }

    public String getLogoutTime() {
        return logoutTime;
    }

    public void setLogoutTime(String logoutTime) {
        this.logoutTime = logoutTime;
    }

    public String getLogoutTimeOnly() {
        return logoutTimeOnly;
    }

    public void setLogoutTimeOnly(String logoutTimeOnly) {
        this.logoutTimeOnly = logoutTimeOnly;
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    public String getDisplayStatus() {
        return displayStatus;
    }

    public void setDisplayStatus(String displayStatus) {
        this.displayStatus = displayStatus;
    }
}
