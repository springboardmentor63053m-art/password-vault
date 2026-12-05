package com.securevault.dto;

import java.time.LocalDateTime;

public class VaultDto {
    private String id;
    private String name;
    private String description;
    private Boolean isDefault;
    private LocalDateTime createdAt;

    public VaultDto() {
    }

    public VaultDto(String id, String name, String description, Boolean isDefault, LocalDateTime createdAt) {
        this.id = id;
        this.name = name;
        this.description = description;
        this.isDefault = isDefault;
        this.createdAt = createdAt;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public Boolean getIsDefault() {
        return isDefault;
    }

    public void setIsDefault(Boolean isDefault) {
        this.isDefault = isDefault;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
