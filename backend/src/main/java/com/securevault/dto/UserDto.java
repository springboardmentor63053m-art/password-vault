package com.securevault.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.LocalDateTime;

public class UserDto {
    private String id;
    private String fullName;
    private String username;
    private String email;
    private String role;

    @JsonProperty("isActive")
    private Boolean isActive;

    private LocalDateTime createdAt;
    private LocalDateTime lastActiveAt;

    public UserDto() {
    }

    public UserDto(String id, String fullName, String username, String email, String role, Boolean isActive, LocalDateTime createdAt) {
        this.id = id;
        this.fullName = fullName;
        this.username = username;
        this.email = email;
        this.role = role != null ? role.toUpperCase() : "USER";
        this.isActive = isActive != null ? isActive : true;
        this.createdAt = createdAt;
    }

    public UserDto(String id, String fullName, String username, String email, String role, Boolean isActive, LocalDateTime createdAt, LocalDateTime lastActiveAt) {
        this.id = id;
        this.fullName = fullName;
        this.username = username;
        this.email = email;
        this.role = role != null ? role.toUpperCase() : "USER";
        this.isActive = isActive != null ? isActive : true;
        this.createdAt = createdAt;
        this.lastActiveAt = lastActiveAt;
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

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role != null ? role.toUpperCase() : "USER";
    }

    @JsonProperty("isActive")
    public Boolean getIsActive() {
        return isActive;
    }

    @JsonProperty("isActive")
    public void setIsActive(Boolean active) {
        this.isActive = active;
    }

    @JsonProperty("active")
    public Boolean getActive() {
        return isActive;
    }

    @JsonProperty("active")
    public void setActive(Boolean active) {
        this.isActive = active;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getLastActiveAt() {
        return lastActiveAt;
    }

    public void setLastActiveAt(LocalDateTime lastActiveAt) {
        this.lastActiveAt = lastActiveAt;
    }
}
