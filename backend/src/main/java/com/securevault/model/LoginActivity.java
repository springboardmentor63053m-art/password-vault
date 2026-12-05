package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "login_activities")
public class LoginActivity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id")
    private Long id;

    @Column(name = "username", length = 100)
    private String username;

    @Column(name = "full_name", length = 150)
    private String fullName;

    @Column(name = "email", length = 255)
    private String email;

    @Column(name = "login_time", nullable = false)
    private LocalDateTime loginTime;

    @Column(name = "logout_time")
    private LocalDateTime logoutTime;

    @Column(name = "ip_address", length = 100)
    private String ipAddress;

    @Column(name = "browser", length = 100)
    private String browser;

    @Column(name = "location", length = 200)
    private String location;

    @Column(name = "status", nullable = false, length = 20)
    private String status; // "SUCCESS" or "FAILED"

    @Column(name = "failure_reason", length = 255)
    private String failureReason; // e.g. "Invalid Credentials", "Account Suspended", etc.

    @Column(name = "operating_system", length = 50)
    private String operatingSystem;

    @Column(name = "device_fingerprint", length = 100)
    private String deviceFingerprint;

    @Column(name = "user_agent", length = 500)
    private String userAgent;

    public LoginActivity() {
        this.loginTime = LocalDateTime.now();
    }

    public LoginActivity(String username, String fullName, String email, LocalDateTime loginTime, LocalDateTime logoutTime,
                         String ipAddress, String browser, String location, String status, String failureReason) {
        this.username = username;
        this.fullName = fullName;
        this.email = email;
        this.loginTime = loginTime != null ? loginTime : LocalDateTime.now();
        this.logoutTime = logoutTime;
        this.ipAddress = ipAddress;
        this.browser = browser;
        this.location = location;
        this.status = status;
        this.failureReason = failureReason;
    }

    public LoginActivity(String username, String fullName, String email, LocalDateTime loginTime, LocalDateTime logoutTime,
                         String ipAddress, String browser, String operatingSystem, String location, String status, String failureReason,
                         String deviceFingerprint, String userAgent) {
        this.username = username;
        this.fullName = fullName;
        this.email = email;
        this.loginTime = loginTime != null ? loginTime : LocalDateTime.now();
        this.logoutTime = logoutTime;
        this.ipAddress = ipAddress;
        this.browser = browser;
        this.operatingSystem = operatingSystem;
        this.location = location;
        this.status = status;
        this.failureReason = failureReason;
        this.deviceFingerprint = deviceFingerprint;
        this.userAgent = userAgent;
    }

    public LoginActivity(String username, String fullName, String email, LocalDateTime loginTime, String ipAddress,
                         String browser, String location, String status, String failureReason) {
        this(username, fullName, email, loginTime, null, ipAddress, browser, location, status, failureReason);
    }

    public LoginActivity(String username, String email, LocalDateTime loginTime, String ipAddress,
                         String browser, String location, String status, String failureReason) {
        this(username, null, email, loginTime, null, ipAddress, browser, location, status, failureReason);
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

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public LocalDateTime getLoginTime() {
        return loginTime;
    }

    public void setLoginTime(LocalDateTime loginTime) {
        this.loginTime = loginTime;
    }

    public LocalDateTime getLogoutTime() {
        return logoutTime;
    }

    public void setLogoutTime(LocalDateTime logoutTime) {
        this.logoutTime = logoutTime;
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

    public String getOperatingSystem() {
        return operatingSystem;
    }

    public void setOperatingSystem(String operatingSystem) {
        this.operatingSystem = operatingSystem;
    }

    public String getDeviceFingerprint() {
        return deviceFingerprint;
    }

    public void setDeviceFingerprint(String deviceFingerprint) {
        this.deviceFingerprint = deviceFingerprint;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public void setUserAgent(String userAgent) {
        this.userAgent = userAgent;
    }
}
