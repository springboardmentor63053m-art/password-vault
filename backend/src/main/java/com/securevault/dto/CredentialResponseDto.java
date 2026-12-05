package com.securevault.dto;

import java.time.LocalDateTime;
import java.util.List;

/**
 * DTO for returning decrypted password credentials to authorized owners.
 * Exclusively focused on website and application credentials.
 */
public class CredentialResponseDto {

    private String id;
    private String title;
    private String categoryId;
    private String category;
    private String categoryName;
    private String vaultId;
    private String vaultName;
    private String folderId;
    private String folderName;
    private String websiteUrl;

    // Decrypted password fields (provided only when authorized)
    private String username;
    private String password;
    private String notes;
    private String personalMessage;

    private Boolean isFavorite;
    private List<String> tags;
    private boolean breached;
    private long breachTimesSeen;
    private String siteBreachName;
    private LocalDateTime breachCheckedAt;
    private String breachLastError;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public CredentialResponseDto() {
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getCategoryId() {
        return categoryId;
    }

    public void setCategoryId(String categoryId) {
        this.categoryId = categoryId;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getCategoryName() {
        return categoryName;
    }

    public void setCategoryName(String categoryName) {
        this.categoryName = categoryName;
    }

    public String getVaultId() {
        return vaultId;
    }

    public void setVaultId(String vaultId) {
        this.vaultId = vaultId;
    }

    public String getVaultName() {
        return vaultName;
    }

    public void setVaultName(String vaultName) {
        this.vaultName = vaultName;
    }

    public String getFolderId() {
        return folderId;
    }

    public void setFolderId(String folderId) {
        this.folderId = folderId;
    }

    public String getFolderName() {
        return folderName;
    }

    public void setFolderName(String folderName) {
        this.folderName = folderName;
    }

    public String getWebsiteUrl() {
        return websiteUrl;
    }

    public void setWebsiteUrl(String websiteUrl) {
        this.websiteUrl = websiteUrl;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public String getNotes() {
        return notes;
    }

    public void setNotes(String notes) {
        this.notes = notes;
    }

    public String getPersonalMessage() {
        return personalMessage;
    }

    public void setPersonalMessage(String personalMessage) {
        this.personalMessage = personalMessage;
    }

    public Boolean getIsFavorite() {
        return isFavorite;
    }

    public void setIsFavorite(Boolean isFavorite) {
        this.isFavorite = isFavorite;
    }

    public List<String> getTags() {
        return tags;
    }

    public void setTags(List<String> tags) {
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

    public boolean isBreached() {
        return breached;
    }

    public void setBreached(boolean breached) {
        this.breached = breached;
    }

    public long getBreachTimesSeen() {
        return breachTimesSeen;
    }

    public void setBreachTimesSeen(long breachTimesSeen) {
        this.breachTimesSeen = breachTimesSeen;
    }

    public String getSiteBreachName() {
        return siteBreachName;
    }

    public void setSiteBreachName(String siteBreachName) {
        this.siteBreachName = siteBreachName;
    }

    public LocalDateTime getBreachCheckedAt() {
        return breachCheckedAt;
    }

    public void setBreachCheckedAt(LocalDateTime breachCheckedAt) {
        this.breachCheckedAt = breachCheckedAt;
    }

    public String getBreachLastError() {
        return breachLastError;
    }

    public void setBreachLastError(String breachLastError) {
        this.breachLastError = breachLastError;
    }
}
