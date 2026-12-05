package com.securevault.service;

import com.securevault.dto.CredentialCreateRequest;
import com.securevault.dto.CredentialCreateResponse;
import com.securevault.dto.CredentialResponseDto;
import com.securevault.model.*;
import com.securevault.repository.*;
import com.securevault.security.AesGcmEncryptionService;
import com.securevault.security.SecurityUtils;
import com.securevault.service.breach.CredentialChangedForBreachCheckEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class CredentialService {

    private static final Logger log = LoggerFactory.getLogger(CredentialService.class);

    private final CredentialRepository credentialRepository;
    private final VaultRepository vaultRepository;
    private final FolderRepository folderRepository;
    private final CategoryRepository categoryRepository;
    private final CategoryService categoryService;
    private final TagRepository tagRepository;
    private final AuditLogRepository auditLogRepository;
    private final AesGcmEncryptionService aesGcmEncryptionService;
    private final VaultManagementService vaultManagementService;
    private final VaultLockService vaultLockService;
    private final UserRepository userRepository;
    private final CredentialShareRepository credentialShareRepository;
    private CredentialBreachStatusRepository breachStatusRepository;
    private ApplicationEventPublisher eventPublisher;

    @Autowired(required = false)
    private UserNotificationRepository userNotificationRepository;

    @Autowired
    public CredentialService(CredentialRepository credentialRepository,
                             VaultRepository vaultRepository,
                             FolderRepository folderRepository,
                             CategoryRepository categoryRepository,
                             CategoryService categoryService,
                             TagRepository tagRepository,
                             AuditLogRepository auditLogRepository,
                             AesGcmEncryptionService aesGcmEncryptionService,
                             VaultManagementService vaultManagementService,
                             VaultLockService vaultLockService,
                             UserRepository userRepository,
                             CredentialShareRepository credentialShareRepository,
                             @Autowired(required = false) CredentialBreachStatusRepository breachStatusRepository,
                             @Autowired(required = false) ApplicationEventPublisher eventPublisher) {
        this.credentialRepository = credentialRepository;
        this.vaultRepository = vaultRepository;
        this.folderRepository = folderRepository;
        this.categoryRepository = categoryRepository;
        this.categoryService = categoryService;
        this.tagRepository = tagRepository;
        this.auditLogRepository = auditLogRepository;
        this.aesGcmEncryptionService = aesGcmEncryptionService;
        this.vaultManagementService = vaultManagementService;
        this.vaultLockService = vaultLockService;
        this.userRepository = userRepository;
        this.credentialShareRepository = credentialShareRepository;
        this.breachStatusRepository = breachStatusRepository;
        this.eventPublisher = eventPublisher;
    }

    public CredentialService(CredentialRepository credentialRepository,
                             VaultRepository vaultRepository,
                             FolderRepository folderRepository,
                             CategoryRepository categoryRepository,
                             CategoryService categoryService,
                             TagRepository tagRepository,
                             AuditLogRepository auditLogRepository,
                             AesGcmEncryptionService aesGcmEncryptionService,
                             VaultManagementService vaultManagementService,
                             VaultLockService vaultLockService,
                             UserRepository userRepository,
                             CredentialShareRepository credentialShareRepository) {
        this(credentialRepository, vaultRepository, folderRepository, categoryRepository, categoryService,
                tagRepository, auditLogRepository, aesGcmEncryptionService, vaultManagementService,
                vaultLockService, userRepository, credentialShareRepository, null, null);
    }

    /**
     * Creates and stores a new credential with AES-256-GCM encryption.
     * Enforces strict user isolation, vault/folder ownership, and type-specific field validation.
     */
    @Transactional
    public CredentialCreateResponse createCredential(CredentialCreateRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        // 1. Validate Title
        if (request.getTitle() == null || request.getTitle().trim().isEmpty()) {
            throw new IllegalArgumentException("Title is mandatory");
        }
        if (request.getTitle().trim().length() > 150) {
            throw new IllegalArgumentException("Title cannot exceed 150 characters");
        }

        // 2. Resolve Vault (Optional - Intended flow is Login -> Categories -> Saved Passwords)
        String vaultId = request.getVaultId();
        Vault vault = null;
        if (vaultId != null && !vaultId.trim().isEmpty()) {
            vault = vaultRepository.findByIdAndUserId(vaultId, currentUserId)
                    .orElseThrow(() -> new SecurityException("Unauthorized or non-existent vault"));
        }
        if (vault == null) {
            vault = vaultRepository.findByUserIdAndIsDefaultTrue(currentUserId)
                    .orElseGet(() -> vaultRepository.findByUserIdOrderByCreatedAtAsc(currentUserId).stream().findFirst()
                            .orElseGet(() -> vaultRepository.save(new Vault(currentUserId, "Personal Vault", "Default personal vault", true))));
        }
        vaultId = vault.getId();

        // 3. Validate Folder (if supplied)
        String folderId = null;
        if (request.getFolderId() != null && !request.getFolderId().trim().isEmpty()) {
            Folder folder = folderRepository.findByIdAndVaultIdAndUserId(request.getFolderId(), vaultId, currentUserId).orElse(null);
            if (folder != null) {
                folderId = folder.getId();
            }
        }

        // 4. Validate Category (Strictly Scoped to Current Authenticated User)
        if (request.getCategory() == null || request.getCategory().trim().isEmpty()) {
            throw new IllegalArgumentException("Category selection is required");
        }
        String categoryInput = request.getCategory().trim();
        Category category = categoryRepository.findByUserIdAndNameIgnoreCase(currentUserId, categoryInput)
                .orElseGet(() -> categoryRepository.findById(categoryInput)
                        .filter(c -> currentUserId.equals(c.getUserId()))
                        .orElseGet(() -> categoryService.findOrCreateCategoryForUser(currentUserId, categoryInput, "globe")));

        String categoryId = category.getId();
        String categoryName = category.getName();

        // 5. Password Credential Mandatory Fields Validation
        if (request.getUsername() == null || request.getUsername().trim().isEmpty()) {
            throw new IllegalArgumentException("Username / Email is required");
        }
        if (request.getPassword() == null || request.getPassword().isEmpty()) {
            throw new IllegalArgumentException("Password is required");
        }

        // 6. Generate unique ID for this credential
        String credentialId = UUID.randomUUID().toString();

        Credential credential = new Credential();
        credential.setId(credentialId);
        credential.setUserId(currentUserId);
        credential.setVaultId(vaultId);
        credential.setFolderId(folderId);
        credential.setCategoryId(category.getId());
        credential.setCategoryName(categoryName);
        credential.setTitle(request.getTitle().trim());
        credential.setWebsiteUrl(request.getWebsiteUrl() != null ? request.getWebsiteUrl().trim() : null);
        credential.setIsFavorite(request.getIsFavorite() != null ? request.getIsFavorite() : false);

        // 7. AES-256-GCM Encryption with separate nonces and AAD binding (credentialId:fieldName)
        // Username encryption
        AesGcmEncryptionService.EncryptedField encUser = aesGcmEncryptionService.encrypt(
                credentialId, "username", request.getUsername().trim());
        credential.setUsernameCiphertext(encUser.ciphertext());
        credential.setUsernameNonce(encUser.nonce());

        // Password encryption
        AesGcmEncryptionService.EncryptedField encPass = aesGcmEncryptionService.encrypt(
                credentialId, "password", request.getPassword());
        credential.setPasswordCiphertext(encPass.ciphertext());
        credential.setPasswordNonce(encPass.nonce());

        // Optional Notes encryption
        if (request.getNotes() != null && !request.getNotes().trim().isEmpty()) {
            AesGcmEncryptionService.EncryptedField encNotes = aesGcmEncryptionService.encrypt(
                    credentialId, "notes", request.getNotes());
            credential.setNotesCiphertext(encNotes.ciphertext());
            credential.setNotesNonce(encNotes.nonce());
        }

        // 8. Tag Associations
        if (request.getTags() != null && !request.getTags().isEmpty()) {
            credential.setTags(resolveTagEntities(currentUserId, request.getTags()));
        }

        // 9. Persist credential
        credentialRepository.save(credential);

        // 10. Immutable Audit Logging (zero plaintext secrets)
        String currentUsername = SecurityUtils.getCurrentUsername();
        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                "CREDENTIAL_CREATED",
                credentialId,
                "CREDENTIAL",
                credential.getTitle(),
                "Google Chrome on Windows",
                "Created credential '" + credential.getTitle() + "' (" + categoryName + ").",
                "User created credential entry.",
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);

        if (eventPublisher != null) {
            eventPublisher.publishEvent(new CredentialChangedForBreachCheckEvent(
                    this, credentialId, currentUserId, "CREDENTIAL_CREATE"));
        }

        log.info("Credential created successfully: id={}, user={}, category={}", credentialId, currentUserId, categoryName);

        // Return HTTP 201 response with ZERO secrets
        return new CredentialCreateResponse(
                credentialId,
                credential.getTitle(),
                categoryName,
                "Credential saved successfully"
        );
    }

    /**
     * Lists all credentials belonging to the authenticated user.
     */
    @Transactional(readOnly = true)
    public List<CredentialResponseDto> getCredentialsForCurrentUser(String vaultId, String folderId, String category) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        List<Credential> list;

        if (vaultId != null && !vaultId.trim().isEmpty()) {
            list = credentialRepository.findByUserIdAndVaultIdOrderByCreatedAtDesc(currentUserId, vaultId);
        } else if (folderId != null && !folderId.trim().isEmpty()) {
            list = credentialRepository.findByUserIdAndFolderIdOrderByCreatedAtDesc(currentUserId, folderId);
        } else if (category != null && !category.trim().isEmpty() && !"ALL".equalsIgnoreCase(category)) {
            list = credentialRepository.findByUserIdAndCategoryNameIgnoreCaseOrderByCreatedAtDesc(currentUserId, category);
        } else {
            list = credentialRepository.findByUserIdOrderByCreatedAtDesc(currentUserId);
        }

        vaultLockService.touchActivity(currentUserId);

        Map<String, CredentialBreachStatus> breachStatusMap = Collections.emptyMap();
        if (breachStatusRepository != null && !list.isEmpty()) {
            List<String> ids = list.stream().map(Credential::getId).collect(Collectors.toList());
            breachStatusMap = breachStatusRepository.findByCredentialIdIn(ids).stream()
                    .collect(Collectors.toMap(CredentialBreachStatus::getCredentialId, s -> s, (a, b) -> a));
        }
        final Map<String, CredentialBreachStatus> finalBreachMap = breachStatusMap;
        return list.stream().map(c -> toDto(c, false, finalBreachMap.get(c.getId()))).collect(Collectors.toList());
    }

    /**
     * Retrieves decrypted details for a specific credential with authenticated ownership check.
     * Enforces vault-lock check and records PASSWORD_VIEWED in audit log.
     */
    @Transactional
    public CredentialResponseDto getCredentialById(String id) {
        return getCredentialById(id, "127.0.0.1");
    }

    @Transactional
    public CredentialResponseDto getCredentialById(String id, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        AuditLog auditLog = new AuditLog(
                currentUserId,
                "PASSWORD_VIEWED",
                id,
                "CREDENTIAL",
                "User viewed credential details for '" + credential.getTitle() + "' (" + credential.getCategoryName() + ").",
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);

        CredentialBreachStatus breachStatus = (breachStatusRepository != null)
                ? breachStatusRepository.findById(id).orElse(null)
                : null;
        return toDto(credential, true, breachStatus);
    }

    /**
     * On-demand retrieval and decryption of credential password.
     * Enforces vault-lock check on backend and records PASSWORD_VIEWED or PASSWORD_COPIED in audit logs.
     */
    @Transactional
    public Map<String, String> retrievePassword(String id, String action, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        String decryptedPassword = "";
        if (credential.getPasswordCiphertext() != null && credential.getPasswordNonce() != null) {
            try {
                decryptedPassword = aesGcmEncryptionService.decrypt(
                        credential.getId(), "password", credential.getPasswordCiphertext(), credential.getPasswordNonce());
            } catch (Exception e) {
                log.error("Failed to decrypt password for credential {}: {}", id, e.getMessage());
                decryptedPassword = "";
            }
        }

        String actionType = "COPY".equalsIgnoreCase(action) ? "PASSWORD_COPIED" : "PASSWORD_VIEWED";
        String actionVerb = "COPY".equalsIgnoreCase(action) ? "copied" : "viewed";
        String currentUsername = SecurityUtils.getCurrentUsername();
        String safeIp = clientIp != null ? clientIp : "127.0.0.1";

        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                actionType,
                id,
                "CREDENTIAL",
                credential.getTitle(),
                "Google Chrome on Windows",
                "User " + actionVerb + " password for '" + credential.getTitle() + "' (" + credential.getCategoryName() + ").",
                "COPY".equalsIgnoreCase(action) ? "User copied the saved password." : "User explicitly revealed the saved password.",
                safeIp,
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);

        // Also record corresponding PASSWORD_ACCESSED entry matching audit trial specifications
        AuditLog accessLog = new AuditLog(
                currentUserId,
                currentUsername,
                "PASSWORD_ACCESSED",
                id,
                "CREDENTIAL",
                credential.getTitle(),
                "Google Chrome on Windows",
                "User accessed credential '" + credential.getTitle() + "'.",
                "User accessed credential entry.",
                safeIp,
                "SUCCESS"
        );
        accessLog.setCreatedAt(auditLog.getCreatedAt() != null ? auditLog.getCreatedAt().plusSeconds(1) : LocalDateTime.now());
        auditLogRepository.save(accessLog);

        log.info("Recorded audit log {} & PASSWORD_ACCESSED: credential={}, user={}", actionType, id, currentUserId);

        Map<String, String> result = new HashMap<>();
        result.put("id", id);
        result.put("password", decryptedPassword);
        result.put("action", actionType);
        return result;
    }

    /**
     * Deletes a credential belonging to the authenticated user.
     */
    @Transactional
    public void deleteCredential(String id, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        String currentUsername = SecurityUtils.getCurrentUsername();
        vaultLockService.checkUnlocked(currentUserId);

        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        if (breachStatusRepository != null) {
            breachStatusRepository.deleteById(id);
        }
        credentialShareRepository.deleteByCredentialId(id);
        credentialRepository.delete(credential);

        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                "PASSWORD_PERMANENTLY_DELETED",
                id,
                "CREDENTIAL",
                credential.getTitle(),
                "Google Chrome on Windows",
                "Permanently deleted credential '" + credential.getTitle() + "'.",
                "User permanently deleted a credential entry.",
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);
    }

    /**
     * Records moving a credential to Trash or restoring it from Trash.
     */
    @Transactional
    public void recordTrashAction(String id, String action, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        String currentUsername = SecurityUtils.getCurrentUsername();

        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId).orElse(null);
        if (credential == null) {
            throw new SecurityException("Unauthorized or non-existent credential");
        }
        String title = credential.getTitle() != null ? credential.getTitle() : "Credential";

        boolean isRestore = "RESTORE".equalsIgnoreCase(action);
        String actionType = isRestore ? "PASSWORD_RESTORED" : "PASSWORD_DELETED";
        String verb = isRestore ? "restored from Trash" : "moved to Trash";
        String reason = isRestore ? "User restored credential from Trash." : "User moved credential to Trash.";

        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                actionType,
                id,
                "CREDENTIAL",
                title,
                "Google Chrome on Windows",
                "User " + verb + " credential '" + title + "'.",
                reason,
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);
    }

    /**
     * Records a generic client audit action.
     */
    @Transactional
    public void recordAuditAction(String id, String action, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        String currentUsername = SecurityUtils.getCurrentUsername();

        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId).orElse(null);
        if (credential == null) {
            throw new SecurityException("Unauthorized or non-existent credential");
        }
        String title = credential.getTitle() != null ? credential.getTitle() : "Credential";

        String normalizedAction = (action != null && !action.isBlank()) ? action.toUpperCase() : "PASSWORD_ACCESSED";
        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                normalizedAction,
                id,
                "CREDENTIAL",
                title,
                "Google Chrome on Windows",
                "Action " + action + " executed on '" + title + "'.",
                "User performed " + action + " on credential entry.",
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);
    }

    /**
     * Toggles favorite status for a credential.
     */
    @Transactional
    public CredentialResponseDto toggleFavorite(String id) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        credential.setIsFavorite(!Boolean.TRUE.equals(credential.getIsFavorite()));
        Credential saved = credentialRepository.save(credential);
        CredentialBreachStatus breachStatus = (breachStatusRepository != null)
                ? breachStatusRepository.findById(id).orElse(null)
                : null;
        return toDto(saved, false, breachStatus);
    }

    /**
     * Updates an existing credential with AES-256-GCM encryption.
     */
    @Transactional
    public CredentialResponseDto updateCredential(String id, CredentialCreateRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);
        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        boolean breachRecheckNeeded = applyCredentialUpdates(credential, currentUserId, request, true);

        if (request.getPassword() != null && !request.getPassword().isEmpty()) {
            credential.setUpdatedAt(LocalDateTime.now());
        }
        Credential saved = credentialRepository.save(credential);

        String currentUsername = SecurityUtils.getCurrentUsername();
        AuditLog auditLog = new AuditLog(
                currentUserId,
                currentUsername,
                "CREDENTIAL_UPDATED",
                id,
                "CREDENTIAL",
                saved.getTitle(),
                "Google Chrome on Windows",
                "Updated credential '" + saved.getTitle() + "'.",
                "User modified a credential entry.",
                clientIp != null ? clientIp : "127.0.0.1",
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);

        if (breachRecheckNeeded && eventPublisher != null) {
            eventPublisher.publishEvent(new CredentialChangedForBreachCheckEvent(
                    this, id, currentUserId, "CREDENTIAL_UPDATE"));
        }

        CredentialBreachStatus breachStatus = (breachStatusRepository != null)
                ? breachStatusRepository.findById(id).orElse(null)
                : null;
        return toDto(saved, false, breachStatus);
    }

    /**
     * Shared field-update helper preserving AES-256-GCM encryption bound to the original credential ID.
     * Returns true when password or website URL changed so breach monitoring can re-evaluate.
     */
    boolean applyCredentialUpdates(Credential credential,
                                   String ownerUserId,
                                   CredentialCreateRequest request,
                                   boolean allowOwnerVaultFields) {
        String id = credential.getId();

        if (request.getTitle() != null && !request.getTitle().trim().isEmpty()) {
            if (request.getTitle().trim().length() > 150) {
                throw new IllegalArgumentException("Title cannot exceed 150 characters");
            }
            credential.setTitle(request.getTitle().trim());
        }

        boolean urlChanged = false;
        if (request.getWebsiteUrl() != null) {
            String trimmedUrl = request.getWebsiteUrl().trim();
            if (!Objects.equals(credential.getWebsiteUrl(), trimmedUrl)) {
                credential.setWebsiteUrl(trimmedUrl);
                urlChanged = true;
            }
        }

        if (request.getCategory() != null && !request.getCategory().trim().isEmpty()) {
            String categoryInput = request.getCategory().trim();
            Category category = categoryRepository.findByUserIdAndNameIgnoreCase(ownerUserId, categoryInput)
                    .orElseGet(() -> categoryRepository.findById(categoryInput)
                            .filter(c -> ownerUserId.equals(c.getUserId()))
                            .orElseGet(() -> categoryService.findOrCreateCategoryForUser(ownerUserId, categoryInput, "globe")));
            credential.setCategoryId(category.getId());
            credential.setCategoryName(category.getName());
        }

        if (allowOwnerVaultFields) {
            if (request.getFolderId() != null) {
                credential.setFolderId(request.getFolderId().trim().isEmpty() ? null : request.getFolderId().trim());
            }
            if (request.getIsFavorite() != null) {
                credential.setIsFavorite(request.getIsFavorite());
            }
        }

        if (request.getUsername() != null && !request.getUsername().trim().isEmpty()) {
            AesGcmEncryptionService.EncryptedField encUser = aesGcmEncryptionService.encrypt(
                    id, "username", request.getUsername().trim());
            credential.setUsernameCiphertext(encUser.ciphertext());
            credential.setUsernameNonce(encUser.nonce());
        }

        boolean passwordChanged = request.getPassword() != null && !request.getPassword().isEmpty();
        if (passwordChanged) {
            AesGcmEncryptionService.EncryptedField encPass = aesGcmEncryptionService.encrypt(
                    id, "password", request.getPassword());
            credential.setPasswordCiphertext(encPass.ciphertext());
            credential.setPasswordNonce(encPass.nonce());
        }

        if (request.getNotes() != null) {
            AesGcmEncryptionService.EncryptedField encNotes = aesGcmEncryptionService.encrypt(
                    id, "notes", request.getNotes());
            credential.setNotesCiphertext(encNotes.ciphertext());
            credential.setNotesNonce(encNotes.nonce());
        }

        if (request.getTags() != null) {
            credential.setTags(resolveTagEntities(ownerUserId, request.getTags()));
        }

        return passwordChanged || urlChanged;
    }

    /**
     * Removes a single tag from an individual credential belonging to the authenticated user
     * without deleting the credential or affecting other credentials.
     */
    @Transactional
    public CredentialResponseDto removeTagFromCredential(String id, String tagName, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        String cleanName = vaultManagementService.normalizeTagName(tagName);
        Credential credential = credentialRepository.findByIdAndUserId(id, currentUserId)
                .orElseThrow(() -> new SecurityException("Unauthorized or non-existent credential"));

        boolean removed = credential.getTags().removeIf(
                t -> t.getName() != null && t.getName().equalsIgnoreCase(cleanName));

        Credential saved = credential;
        if (removed) {
            credential.setUpdatedAt(LocalDateTime.now());
            saved = credentialRepository.save(credential);

            AuditLog auditLog = new AuditLog(
                    currentUserId,
                    "CREDENTIAL_TAG_REMOVED",
                    id,
                    "CREDENTIAL",
                    "Removed tag '" + cleanName + "' from credential '" + saved.getTitle() + "'.",
                    clientIp != null ? clientIp : "127.0.0.1",
                    "SUCCESS"
            );
            auditLogRepository.save(auditLog);
        }

        CredentialBreachStatus breachStatus = (breachStatusRepository != null)
                ? breachStatusRepository.findById(id).orElse(null)
                : null;
        return toDto(saved, true, breachStatus);
    }

    private Set<Tag> resolveTagEntities(String userId, List<String> rawTags) {
        Set<Tag> tagEntities = new LinkedHashSet<>();
        Set<String> seenLower = new HashSet<>();
        for (String tagStr : rawTags) {
            if (tagStr == null) continue;
            String normalized = tagStr.trim().replaceAll("\\s+", " ");
            if (normalized.isEmpty()) continue;
            String key = normalized.toLowerCase(Locale.ROOT);
            if (!seenLower.add(key)) continue;
            tagEntities.add(vaultManagementService.findOrCreateTag(userId, normalized));
        }
        return tagEntities;
    }

    private CredentialResponseDto toDto(Credential c, boolean decryptSecrets) {
        return toDto(c, decryptSecrets, null);
    }

    CredentialResponseDto toDto(Credential c, boolean decryptSecrets, CredentialBreachStatus breachStatus) {
        CredentialResponseDto dto = new CredentialResponseDto();
        dto.setId(c.getId());
        dto.setTitle(c.getTitle());
        dto.setCategoryId(c.getCategoryId());
        dto.setCategory(c.getCategoryName());
        dto.setVaultId(c.getVaultId());
        dto.setFolderId(c.getFolderId());
        dto.setWebsiteUrl(c.getWebsiteUrl());
        dto.setIsFavorite(c.getIsFavorite());
        dto.setCreatedAt(c.getCreatedAt());
        dto.setUpdatedAt(c.getUpdatedAt());

        // Decrypt username for display
        if (c.getUsernameCiphertext() != null && c.getUsernameNonce() != null) {
            try {
                dto.setUsername(aesGcmEncryptionService.decrypt(c.getId(), "username", c.getUsernameCiphertext(), c.getUsernameNonce()));
            } catch (Exception e) {
                dto.setUsername("[Decryption Error]");
            }
        }

        // Decrypt secrets only if requested (view/details)
        if (decryptSecrets) {
            if (c.getPasswordCiphertext() != null && c.getPasswordNonce() != null) {
                try {
                    dto.setPassword(aesGcmEncryptionService.decrypt(c.getId(), "password", c.getPasswordCiphertext(), c.getPasswordNonce()));
                } catch (Exception e) {
                    dto.setPassword("[Decryption Error]");
                }
            }
            if (c.getNotesCiphertext() != null && c.getNotesNonce() != null) {
                try {
                    dto.setNotes(aesGcmEncryptionService.decrypt(c.getId(), "notes", c.getNotesCiphertext(), c.getNotesNonce()));
                } catch (Exception e) {
                    dto.setNotes("[Decryption Error]");
                }
            }
        }

        // Vault name
        if (c.getVaultId() != null) {
            vaultRepository.findById(c.getVaultId()).ifPresent(v -> dto.setVaultName(v.getName()));
        }

        // Folder name
        if (c.getFolderId() != null) {
            folderRepository.findById(c.getFolderId()).ifPresent(f -> dto.setFolderName(f.getName()));
        }

        // Tags
        if (c.getTags() != null) {
            dto.setTags(c.getTags().stream()
                    .map(Tag::getName)
                    .filter(Objects::nonNull)
                    .sorted(String.CASE_INSENSITIVE_ORDER)
                    .collect(Collectors.toList()));
        }

        boolean userVisibleBreach = breachStatus != null
                && breachStatus.isCompromised()
                && "NOTIFIED".equalsIgnoreCase(breachStatus.getCaseStatus());
        if (breachStatus != null) {
            dto.setBreached(userVisibleBreach);
            dto.setBreachTimesSeen(userVisibleBreach ? breachStatus.getTimesSeen() : 0L);
            dto.setSiteBreachName(userVisibleBreach ? breachStatus.getSiteBreachName() : null);
            dto.setBreachCheckedAt(breachStatus.getCheckedAt());
            dto.setBreachLastError(breachStatus.getLastError());
        }

        return dto;
    }
}
