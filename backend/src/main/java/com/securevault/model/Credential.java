package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "vault_credentials")
public class Credential {

    @Id
    @Column(name = "credential_id", columnDefinition = "CHAR(36)", length = 36)
    private String id;

    @Column(name = "user_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String userId;

    @Column(name = "vault_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String vaultId;

    @Column(name = "folder_id", columnDefinition = "CHAR(36)", length = 36)
    private String folderId;

    @Column(name = "category_id", nullable = false, columnDefinition = "CHAR(36)", length = 36)
    private String categoryId;

    @Column(name = "category_name", nullable = false, length = 50)
    private String categoryName;

    @Column(name = "title", nullable = false, length = 150)
    private String title;

    @Column(name = "website_url", length = 255)
    private String websiteUrl;

    // Normal credential fields (AES-256-GCM encrypted with separate nonces)
    @Column(name = "username_ciphertext", columnDefinition = "TEXT")
    private String usernameCiphertext;

    @Column(name = "username_nonce", length = 64)
    private String usernameNonce;

    @Column(name = "password_ciphertext", columnDefinition = "TEXT")
    private String passwordCiphertext;

    @Column(name = "password_nonce", length = 64)
    private String passwordNonce;

    // Optional notes field (AES-256-GCM encrypted with separate nonce)
    @Column(name = "notes_ciphertext", columnDefinition = "TEXT")
    private String notesCiphertext;

    @Column(name = "notes_nonce", length = 64)
    private String notesNonce;

    // Optional legacy column for backward compatibility with older database schemas
    @Column(name = "encryption_nonce", length = 64)
    private String encryptionNonce;

    @Column(name = "is_favorite")
    private Boolean isFavorite = false;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
        name = "credential_tags",
        joinColumns = @JoinColumn(name = "credential_id"),
        inverseJoinColumns = @JoinColumn(name = "tag_id")
    )
    private Set<Tag> tags = new HashSet<>();

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    public Credential() {
    }

    @PrePersist
    protected void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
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
    }

    @PreUpdate
    protected void onUpdate() {
        if (this.updatedAt == null) {
            this.updatedAt = LocalDateTime.now();
        }
    }

    // Getters and Setters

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

    public String getVaultId() {
        return vaultId;
    }

    public void setVaultId(String vaultId) {
        this.vaultId = vaultId;
    }

    public String getFolderId() {
        return folderId;
    }

    public void setFolderId(String folderId) {
        this.folderId = folderId;
    }

    public String getCategoryId() {
        return categoryId;
    }

    public void setCategoryId(String categoryId) {
        this.categoryId = categoryId;
    }

    public String getCategoryName() {
        return categoryName;
    }

    public void setCategoryName(String categoryName) {
        this.categoryName = categoryName;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getWebsiteUrl() {
        return websiteUrl;
    }

    public void setWebsiteUrl(String websiteUrl) {
        this.websiteUrl = websiteUrl;
    }

    public String getUsernameCiphertext() {
        return usernameCiphertext;
    }

    public void setUsernameCiphertext(String usernameCiphertext) {
        this.usernameCiphertext = usernameCiphertext;
    }

    public String getUsernameNonce() {
        return usernameNonce;
    }

    public void setUsernameNonce(String usernameNonce) {
        this.usernameNonce = usernameNonce;
    }

    public String getPasswordCiphertext() {
        return passwordCiphertext;
    }

    public void setPasswordCiphertext(String passwordCiphertext) {
        this.passwordCiphertext = passwordCiphertext;
    }

    public String getPasswordNonce() {
        return passwordNonce;
    }

    public void setPasswordNonce(String passwordNonce) {
        this.passwordNonce = passwordNonce;
    }

    public String getNotesCiphertext() {
        return notesCiphertext;
    }

    public void setNotesCiphertext(String notesCiphertext) {
        this.notesCiphertext = notesCiphertext;
    }

    public String getNotesNonce() {
        return notesNonce;
    }

    public void setNotesNonce(String notesNonce) {
        this.notesNonce = notesNonce;
    }

    public String getEncryptionNonce() {
        return encryptionNonce;
    }

    public void setEncryptionNonce(String encryptionNonce) {
        this.encryptionNonce = encryptionNonce;
    }

    public Boolean getIsFavorite() {
        return isFavorite;
    }

    public void setIsFavorite(Boolean isFavorite) {
        this.isFavorite = isFavorite;
    }

    public Set<Tag> getTags() {
        return tags;
    }

    public void setTags(Set<Tag> tags) {
        this.tags = tags;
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
