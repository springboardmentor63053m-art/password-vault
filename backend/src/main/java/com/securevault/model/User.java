package com.securevault.model;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {

    @Id
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "user_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "full_name", nullable = false, length = 100)
    private String fullName;

    @Column(name = "username", nullable = false, unique = true, length = 100)
    private String username;

    @Column(name = "email", nullable = false, unique = true, length = 255)
    private String email;

    @Column(name = "password_hash", nullable = false, length = 255)
    private String password;

    @Column(name = "role", length = 20)
    private String role = "user";

    @Column(name = "is_active")
    private Boolean isActive = true;

    @Column(name = "mfa_enabled")
    private Boolean mfaEnabled = false;

    @Column(name = "totp_secret", length = 512)
    private String totpSecret;

    @Column(name = "totp_nonce", length = 100)
    private String totpNonce;

    @Column(name = "failed_attempts")
    private Integer failedAttempts = 0;

    @Column(name = "locked_until")
    private LocalDateTime lockedUntil;

    @Column(name = "last_login_ip", length = 100)
    private String lastLoginIp;

    @Column(name = "last_login_location", length = 200)
    private String lastLoginLocation;

    @Column(name = "last_login_device", length = 255)
    private String lastLoginDevice;

    @Column(name = "known_devices", columnDefinition = "TEXT")
    private String knownDevices;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "last_active_at")
    private LocalDateTime lastActiveAt;

    @Column(name = "auto_lock_minutes")
    private Integer autoLockMinutes = 15;

    @Column(name = "vault_locked")
    private Boolean vaultLocked = false;

    @Column(name = "recovery_key_hash", length = 255)
    private String recoveryKeyHash;

    @Column(name = "recovery_key_created_at")
    private LocalDateTime recoveryKeyCreatedAt;

    @Column(name = "recovery_key_used")
    private Boolean recoveryKeyUsed = false;

    @Column(name = "recovery_key_used_at")
    private LocalDateTime recoveryKeyUsedAt;

    @Column(name = "recovery_attempts")
    private Integer recoveryAttempts = 0;

    @Column(name = "recovery_locked_until")
    private LocalDateTime recoveryLockedUntil;

    @Column(name = "password_reset_token", length = 255)
    private String passwordResetToken;

    @Column(name = "password_reset_token_expires_at")
    private LocalDateTime passwordResetTokenExpiresAt;

    public User() {
    }

    public User(String fullName, String username, String email, String password) {
        this.fullName = fullName;
        this.username = username;
        this.email = email;
        this.password = password;
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.createdAt == null) {
            this.createdAt = LocalDateTime.now();
        }
        if (this.role == null) {
            this.role = "user";
        }
        if (this.isActive == null) {
            this.isActive = true;
        }
        if (this.mfaEnabled == null) {
            this.mfaEnabled = false;
        }
        if (this.failedAttempts == null) {
            this.failedAttempts = 0;
        }
        if (this.autoLockMinutes == null) {
            this.autoLockMinutes = 15;
        }
        if (this.recoveryKeyUsed == null) {
            this.recoveryKeyUsed = false;
        }
        if (this.recoveryAttempts == null) {
            this.recoveryAttempts = 0;
        }
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getFullName() {
        return fullName;
    }

    public void setFullName(String fullName) {
        this.fullName = fullName;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }

    public Boolean getIsActive() {
        return isActive;
    }

    public void setIsActive(Boolean active) {
        isActive = active;
    }

    public Boolean getMfaEnabled() {
        return mfaEnabled;
    }

    public void setMfaEnabled(Boolean mfaEnabled) {
        this.mfaEnabled = mfaEnabled;
    }

    public String getTotpSecret() {
        return totpSecret;
    }

    public void setTotpSecret(String totpSecret) {
        this.totpSecret = totpSecret;
    }

    public String getTotpNonce() {
        return totpNonce;
    }

    public void setTotpNonce(String totpNonce) {
        this.totpNonce = totpNonce;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public Integer getFailedAttempts() {
        return failedAttempts == null ? 0 : failedAttempts;
    }

    public void setFailedAttempts(Integer failedAttempts) {
        this.failedAttempts = failedAttempts;
    }

    public LocalDateTime getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(LocalDateTime lockedUntil) {
        this.lockedUntil = lockedUntil;
    }

    public String getLastLoginIp() {
        return lastLoginIp;
    }

    public void setLastLoginIp(String lastLoginIp) {
        this.lastLoginIp = lastLoginIp;
    }

    public String getLastLoginLocation() {
        return lastLoginLocation;
    }

    public void setLastLoginLocation(String lastLoginLocation) {
        this.lastLoginLocation = lastLoginLocation;
    }

    public String getLastLoginDevice() {
        return lastLoginDevice;
    }

    public void setLastLoginDevice(String lastLoginDevice) {
        this.lastLoginDevice = lastLoginDevice;
    }

    public String getKnownDevices() {
        return knownDevices;
    }

    public void setKnownDevices(String knownDevices) {
        this.knownDevices = knownDevices;
    }

    public LocalDateTime getLastActiveAt() {
        return lastActiveAt;
    }

    public void setLastActiveAt(LocalDateTime lastActiveAt) {
        this.lastActiveAt = lastActiveAt;
    }

    public Integer getAutoLockMinutes() {
        return autoLockMinutes != null ? autoLockMinutes : 15;
    }

    public void setAutoLockMinutes(Integer autoLockMinutes) {
        this.autoLockMinutes = autoLockMinutes != null ? autoLockMinutes : 15;
    }

    public Boolean getVaultLocked() {
        return vaultLocked != null && vaultLocked;
    }

    public void setVaultLocked(Boolean vaultLocked) {
        this.vaultLocked = vaultLocked != null ? vaultLocked : false;
    }

    public String getRecoveryKeyHash() {
        return recoveryKeyHash;
    }

    public void setRecoveryKeyHash(String recoveryKeyHash) {
        this.recoveryKeyHash = recoveryKeyHash;
    }

    public LocalDateTime getRecoveryKeyCreatedAt() {
        return recoveryKeyCreatedAt;
    }

    public void setRecoveryKeyCreatedAt(LocalDateTime recoveryKeyCreatedAt) {
        this.recoveryKeyCreatedAt = recoveryKeyCreatedAt;
    }

    public Boolean getRecoveryKeyUsed() {
        return recoveryKeyUsed != null && recoveryKeyUsed;
    }

    public void setRecoveryKeyUsed(Boolean recoveryKeyUsed) {
        this.recoveryKeyUsed = recoveryKeyUsed != null ? recoveryKeyUsed : false;
    }

    public LocalDateTime getRecoveryKeyUsedAt() {
        return recoveryKeyUsedAt;
    }

    public void setRecoveryKeyUsedAt(LocalDateTime recoveryKeyUsedAt) {
        this.recoveryKeyUsedAt = recoveryKeyUsedAt;
    }

    public Integer getRecoveryAttempts() {
        return recoveryAttempts != null ? recoveryAttempts : 0;
    }

    public void setRecoveryAttempts(Integer recoveryAttempts) {
        this.recoveryAttempts = recoveryAttempts != null ? recoveryAttempts : 0;
    }

    public LocalDateTime getRecoveryLockedUntil() {
        return recoveryLockedUntil;
    }

    public void setRecoveryLockedUntil(LocalDateTime recoveryLockedUntil) {
        this.recoveryLockedUntil = recoveryLockedUntil;
    }

    public String getPasswordResetToken() {
        return passwordResetToken;
    }

    public void setPasswordResetToken(String passwordResetToken) {
        this.passwordResetToken = passwordResetToken;
    }

    public LocalDateTime getPasswordResetTokenExpiresAt() {
        return passwordResetTokenExpiresAt;
    }

    public void setPasswordResetTokenExpiresAt(LocalDateTime passwordResetTokenExpiresAt) {
        this.passwordResetTokenExpiresAt = passwordResetTokenExpiresAt;
    }
}
