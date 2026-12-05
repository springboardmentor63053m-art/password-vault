package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "vault_items")
public class VaultItem {

    @Id
    @Column(name = "item_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "user_id", length = 100)
    private String userId;

    @Column(name = "title", nullable = false, length = 150)
    private String title;

    @Column(name = "category", nullable = false, length = 50)
    private String category; // EMAIL, SOCIAL_MEDIA, STREAMING, BANKING, DEVELOPER, SHOPPING, SECURE_NOTE, OTHER

    @Column(name = "service_type", length = 50)
    private String serviceType; // gmail, outlook, instagram, facebook, twitter, linkedin, netflix, spotify, github, etc.

    @Column(name = "username", length = 255)
    private String username;

    @Column(name = "encrypted_password", length = 1000)
    private String encryptedPassword;

    @Column(name = "website_url", length = 500)
    private String websiteUrl;

    @Column(name = "notes", columnDefinition = "TEXT")
    private String notes;

    @Column(name = "is_favorite")
    private Boolean isFavorite = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    public VaultItem() {
    }

    public VaultItem(String userId, String title, String category, String serviceType, String username, String encryptedPassword, String websiteUrl, String notes) {
        this.userId = userId;
        this.title = title;
        this.category = category;
        this.serviceType = serviceType;
        this.username = username;
        this.encryptedPassword = encryptedPassword;
        this.websiteUrl = websiteUrl;
        this.notes = notes;
        this.isFavorite = false;
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.userId == null || this.userId.trim().isEmpty()) {
            this.userId = "default-user";
        }
        if (this.createdAt == null) {
            this.createdAt = LocalDateTime.now();
        }
        if (this.updatedAt == null) {
            this.updatedAt = LocalDateTime.now();
        }
        if (this.isFavorite == null) {
            this.isFavorite = false;
        }
        if (this.category == null) {
            this.category = "OTHER";
        }
    }

    @PreUpdate
    protected void onUpdate() {
        if (this.updatedAt == null) {
            this.updatedAt = LocalDateTime.now();
        }
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getServiceType() {
        return serviceType;
    }

    public void setServiceType(String serviceType) {
        this.serviceType = serviceType;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEncryptedPassword() {
        return encryptedPassword;
    }

    public void setEncryptedPassword(String encryptedPassword) {
        this.encryptedPassword = encryptedPassword;
    }

    public String getWebsiteUrl() {
        return websiteUrl;
    }

    public void setWebsiteUrl(String websiteUrl) {
        this.websiteUrl = websiteUrl;
    }

    public String getNotes() {
        return notes;
    }

    public void setNotes(String notes) {
        this.notes = notes;
    }

    public Boolean getIsFavorite() {
        return isFavorite;
    }

    public void setIsFavorite(Boolean favorite) {
        isFavorite = favorite;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }
}
