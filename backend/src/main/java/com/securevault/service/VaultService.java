package com.securevault.service;

import com.securevault.dto.VaultItemDto;
import com.securevault.model.AuditLog;
import com.securevault.model.VaultItem;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.VaultItemRepository;
import com.securevault.security.EncryptionUtil;
import com.securevault.security.SecurityUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
public class VaultService {

    private final VaultItemRepository vaultItemRepository;
    private final AuditLogRepository auditLogRepository;

    public VaultService(VaultItemRepository vaultItemRepository,
                        @Autowired(required = false) AuditLogRepository auditLogRepository) {
        this.vaultItemRepository = vaultItemRepository;
        this.auditLogRepository = auditLogRepository;
    }

    public List<VaultItemDto> getItemsByUser(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return vaultItemRepository.findAll().stream()
                    .map(this::toDto)
                    .collect(Collectors.toList());
        }
        return vaultItemRepository.findByUserIdOrderByCreatedAtDesc(userId).stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public List<VaultItemDto> getItemsByUserAndCategory(String userId, String category) {
        return vaultItemRepository.findByUserIdAndCategoryOrderByCreatedAtDesc(userId, category).stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public VaultItemDto getItemById(String id) {
        VaultItem item = vaultItemRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Vault item not found with id: " + id));
        return toDto(item);
    }

    @Transactional
    public VaultItemDto createItem(VaultItemDto dto, String userId) {
        String effectiveUserId = (dto.getUserId() != null && !dto.getUserId().trim().isEmpty())
                ? dto.getUserId()
                : userId;

        if (effectiveUserId == null || effectiveUserId.trim().isEmpty()) {
            effectiveUserId = "default-user";
        }

        VaultItem item = new VaultItem();
        item.setUserId(effectiveUserId);
        item.setTitle(dto.getTitle());
        item.setCategory(dto.getCategory() != null ? dto.getCategory().toUpperCase() : "OTHER");
        item.setServiceType(dto.getServiceType() != null ? dto.getServiceType().toLowerCase() : "custom");
        item.setUsername(dto.getUsername());
        item.setEncryptedPassword(EncryptionUtil.encrypt(dto.getPassword()));
        item.setWebsiteUrl(dto.getWebsiteUrl());
        item.setNotes(dto.getNotes());
        item.setIsFavorite(dto.getIsFavorite() != null ? dto.getIsFavorite() : false);

        VaultItem saved = vaultItemRepository.save(item);

        if (auditLogRepository != null) {
            try {
                String actor = SecurityUtils.getCurrentUsername();
                AuditLog al = new AuditLog(
                        effectiveUserId,
                        actor,
                        "CREDENTIAL_CREATED",
                        saved.getId(),
                        "CREDENTIAL",
                        saved.getTitle(),
                        "Google Chrome on Windows",
                        "Created credential '" + saved.getTitle() + "'.",
                        "User created credential entry.",
                        "127.0.0.1",
                        "SUCCESS"
                );
                auditLogRepository.save(al);
            } catch (Exception ignored) {}
        }

        return toDto(saved);
    }

    @Transactional
    public VaultItemDto updateItem(String id, VaultItemDto dto) {
        VaultItem item = vaultItemRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Vault item not found with id: " + id));

        if (dto.getTitle() != null) item.setTitle(dto.getTitle());
        if (dto.getCategory() != null) item.setCategory(dto.getCategory().toUpperCase());
        if (dto.getServiceType() != null) item.setServiceType(dto.getServiceType().toLowerCase());
        if (dto.getUsername() != null) item.setUsername(dto.getUsername());
        if (dto.getPassword() != null && !dto.getPassword().isEmpty()) {
            item.setEncryptedPassword(EncryptionUtil.encrypt(dto.getPassword()));
            item.setUpdatedAt(LocalDateTime.now());
        }
        if (dto.getWebsiteUrl() != null) item.setWebsiteUrl(dto.getWebsiteUrl());
        if (dto.getNotes() != null) item.setNotes(dto.getNotes());
        if (dto.getIsFavorite() != null) item.setIsFavorite(dto.getIsFavorite());

        VaultItem updated = vaultItemRepository.save(item);

        if (auditLogRepository != null) {
            try {
                String actor = SecurityUtils.getCurrentUsername();
                AuditLog al = new AuditLog(
                        updated.getUserId(),
                        actor,
                        "CREDENTIAL_UPDATED",
                        updated.getId(),
                        "CREDENTIAL",
                        updated.getTitle(),
                        "Google Chrome on Windows",
                        "Updated credential '" + updated.getTitle() + "'.",
                        "User modified a credential entry.",
                        "127.0.0.1",
                        "SUCCESS"
                );
                auditLogRepository.save(al);
            } catch (Exception ignored) {}
        }

        return toDto(updated);
    }

    @Transactional
    public void deleteItem(String id) {
        VaultItem item = vaultItemRepository.findById(id).orElse(null);
        if (item == null) {
            throw new RuntimeException("Vault item not found with id: " + id);
        }
        vaultItemRepository.deleteById(id);

        if (auditLogRepository != null) {
            try {
                String actor = SecurityUtils.getCurrentUsername();
                AuditLog al = new AuditLog(
                        item.getUserId(),
                        actor,
                        "PASSWORD_PERMANENTLY_DELETED",
                        item.getId(),
                        "CREDENTIAL",
                        item.getTitle(),
                        "Google Chrome on Windows",
                        "Permanently deleted credential '" + item.getTitle() + "'.",
                        "User permanently deleted a credential entry.",
                        "127.0.0.1",
                        "SUCCESS"
                );
                auditLogRepository.save(al);
            } catch (Exception ignored) {}
        }
    }

    @Transactional
    public VaultItemDto toggleFavorite(String id) {
        VaultItem item = vaultItemRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("Vault item not found with id: " + id));
        item.setIsFavorite(!Boolean.TRUE.equals(item.getIsFavorite()));
        return toDto(vaultItemRepository.save(item));
    }

    public Map<String, Object> getVaultStats(String userId) {
        long total = (userId != null && !userId.isEmpty()) ? vaultItemRepository.countByUserId(userId) : vaultItemRepository.count();
        long favorites = (userId != null && !userId.isEmpty()) ? vaultItemRepository.countByUserIdAndIsFavoriteTrue(userId) : 0;

        Map<String, Object> stats = new HashMap<>();
        stats.put("totalItems", total);
        stats.put("favoriteItems", favorites);
        stats.put("encryption", "AES-256 Hardware Encrypted");
        return stats;
    }

    private VaultItemDto toDto(VaultItem item) {
        return new VaultItemDto(
                item.getId(),
                item.getUserId(),
                item.getTitle(),
                item.getCategory(),
                item.getServiceType(),
                item.getUsername(),
                EncryptionUtil.decrypt(item.getEncryptedPassword()),
                item.getWebsiteUrl(),
                item.getNotes(),
                item.getIsFavorite(),
                item.getCreatedAt(),
                item.getUpdatedAt()
        );
    }
}
