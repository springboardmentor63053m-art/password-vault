package com.securevault.dto;

import java.time.LocalDateTime;

public class FolderDto {
    private String id;
    private String vaultId;
    private String name;
    private LocalDateTime createdAt;

    public FolderDto() {
    }

    public FolderDto(String id, String vaultId, String name, LocalDateTime createdAt) {
        this.id = id;
        this.vaultId = vaultId;
        this.name = name;
        this.createdAt = createdAt;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getVaultId() {
        return vaultId;
    }

    public void setVaultId(String vaultId) {
        this.vaultId = vaultId;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
