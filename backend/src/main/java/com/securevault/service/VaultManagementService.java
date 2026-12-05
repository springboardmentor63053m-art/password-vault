package com.securevault.service;

import com.securevault.dto.FolderDto;
import com.securevault.dto.TagDto;
import com.securevault.dto.VaultDto;
import com.securevault.model.Folder;
import com.securevault.model.Tag;
import com.securevault.model.Vault;
import com.securevault.repository.FolderRepository;
import com.securevault.repository.TagRepository;
import com.securevault.repository.VaultRepository;
import com.securevault.security.SecurityUtils;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class VaultManagementService {

    private final VaultRepository vaultRepository;
    private final FolderRepository folderRepository;
    private final TagRepository tagRepository;

    public VaultManagementService(VaultRepository vaultRepository,
                                  FolderRepository folderRepository,
                                  TagRepository tagRepository) {
        this.vaultRepository = vaultRepository;
        this.folderRepository = folderRepository;
        this.tagRepository = tagRepository;
    }

    // ==========================================
    // Vaults
    // ==========================================

    @Transactional
    public List<VaultDto> getVaultsForCurrentUser() {
        String userId = SecurityUtils.getCurrentUserId();
        List<Vault> vaults = vaultRepository.findByUserIdOrderByCreatedAtAsc(userId);

        // Auto-provision default Personal Vault if none exists
        if (vaults.isEmpty()) {
            Vault defaultVault = new Vault(userId, "Personal Vault", "Default encrypted personal vault", true);
            vaults = List.of(vaultRepository.save(defaultVault));
        }

        return vaults.stream()
                .map(v -> new VaultDto(v.getId(), v.getName(), v.getDescription(), v.getIsDefault(), v.getCreatedAt()))
                .collect(Collectors.toList());
    }

    @Transactional
    public VaultDto createVault(String name, String description) {
        String userId = SecurityUtils.getCurrentUserId();
        if (name == null || name.trim().isEmpty()) {
            throw new IllegalArgumentException("Vault name is required");
        }

        boolean hasExisting = !vaultRepository.findByUserIdOrderByCreatedAtAsc(userId).isEmpty();
        Vault vault = new Vault(userId, name.trim(), description != null ? description.trim() : "", !hasExisting);
        Vault saved = vaultRepository.save(vault);
        return new VaultDto(saved.getId(), saved.getName(), saved.getDescription(), saved.getIsDefault(), saved.getCreatedAt());
    }

    // ==========================================
    // Folders
    // ==========================================

    @Transactional(readOnly = true)
    public List<FolderDto> getFoldersForCurrentUser(String vaultId) {
        String userId = SecurityUtils.getCurrentUserId();
        List<Folder> folders;
        if (vaultId != null && !vaultId.trim().isEmpty()) {
            folders = folderRepository.findByVaultIdAndUserIdOrderByNameAsc(vaultId, userId);
        } else {
            folders = folderRepository.findByUserIdOrderByNameAsc(userId);
        }
        return folders.stream()
                .map(f -> new FolderDto(f.getId(), f.getVaultId(), f.getName(), f.getCreatedAt()))
                .collect(Collectors.toList());
    }

    @Transactional
    public FolderDto createFolder(String vaultId, String name) {
        String userId = SecurityUtils.getCurrentUserId();
        if (name == null || name.trim().isEmpty()) {
            throw new IllegalArgumentException("Folder name is required");
        }

        // Auto-provision or resolve default Personal Vault if vaultId is not provided
        if (vaultId == null || vaultId.trim().isEmpty()) {
            Vault vault = vaultRepository.findByUserIdAndIsDefaultTrue(userId)
                    .orElseGet(() -> vaultRepository.findByUserIdOrderByCreatedAtAsc(userId).stream().findFirst()
                            .orElseGet(() -> vaultRepository.save(new Vault(userId, "Personal Vault", "Default encrypted personal vault", true))));
            vaultId = vault.getId();
        } else {
            // Verify vault ownership
            if (!vaultRepository.existsByIdAndUserId(vaultId, userId)) {
                throw new SecurityException("Unauthorized: Selected vault does not belong to the authenticated user");
            }
        }

        Folder folder = new Folder(vaultId, userId, name.trim());
        Folder saved = folderRepository.save(folder);
        return new FolderDto(saved.getId(), saved.getVaultId(), saved.getName(), saved.getCreatedAt());
    }

    // ==========================================
    // Tags
    // ==========================================

    @Transactional(readOnly = true)
    public List<TagDto> getTagsForCurrentUser() {
        String userId = SecurityUtils.getCurrentUserId();
        return tagRepository.findByUserIdOrderByNameAsc(userId).stream()
                .map(t -> new TagDto(t.getId(), t.getName()))
                .collect(Collectors.toList());
    }

    @Transactional
    public Tag findOrCreateTag(String userId, String tagName) {
        String cleanName = normalizeTagName(tagName);
        Optional<Tag> existing = tagRepository.findByUserIdAndNameIgnoreCase(userId, cleanName);
        if (existing.isPresent()) {
            return existing.get();
        }
        Tag newTag = new Tag(userId, cleanName);
        return tagRepository.save(newTag);
    }

    @Transactional
    public void deleteTagForCurrentUser(String tagId) {
        if (tagId == null || tagId.trim().isEmpty()) {
            throw new IllegalArgumentException("Tag ID is required");
        }
        String userId = SecurityUtils.getCurrentUserId();
        Tag tag = tagRepository.findByIdAndUserId(tagId, userId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent tag"));
        tagRepository.deleteCredentialTagLinksByTagId(tag.getId());
        tagRepository.delete(tag);
    }

    public String normalizeTagName(String tagName) {
        String cleanName = tagName == null ? "" : tagName.trim().replaceAll("\\s+", " ");
        if (cleanName.isEmpty()) {
            throw new IllegalArgumentException("Tag name is required");
        }
        if (cleanName.length() > 50) {
            throw new IllegalArgumentException("Tag name cannot exceed 50 characters");
        }
        return cleanName;
    }
}
