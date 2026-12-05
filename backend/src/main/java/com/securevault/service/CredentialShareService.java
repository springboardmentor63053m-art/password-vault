package com.securevault.service;

import com.securevault.dto.*;
import com.securevault.model.*;
import com.securevault.repository.*;
import com.securevault.security.AesGcmEncryptionService;
import com.securevault.security.SecurityUtils;
import com.securevault.service.breach.CredentialChangedForBreachCheckEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

@Service
public class CredentialShareService {

    private static final Logger log = LoggerFactory.getLogger(CredentialShareService.class);
    private static final DateTimeFormatter DISPLAY_DTF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    public static final String ACTION_SHARED = "CREDENTIAL_SHARED";
    public static final String ACTION_VIEWED = "CREDENTIAL_VIEWED";
    public static final String ACTION_COPIED = "PASSWORD_COPIED";
    public static final String ACTION_EDITED = "CREDENTIAL_EDITED";
    public static final String ACTION_PERMISSION_CHANGED = "PERMISSION_CHANGED";
    public static final String ACTION_REVOKED = "ACCESS_REVOKED";
    public static final String ACTION_EXPIRED = "ACCESS_EXPIRED";

    private final CredentialShareRepository credentialShareRepository;
    private final ShareActivityLogRepository shareActivityLogRepository;
    private final UserNotificationRepository userNotificationRepository;
    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final AesGcmEncryptionService aesGcmEncryptionService;
    private final VaultLockService vaultLockService;
    private final CredentialService credentialService;
    private final ApplicationEventPublisher eventPublisher;

    @Autowired
    public CredentialShareService(CredentialShareRepository credentialShareRepository,
                                  ShareActivityLogRepository shareActivityLogRepository,
                                  UserNotificationRepository userNotificationRepository,
                                  CredentialRepository credentialRepository,
                                  UserRepository userRepository,
                                  AuditLogRepository auditLogRepository,
                                  AesGcmEncryptionService aesGcmEncryptionService,
                                  VaultLockService vaultLockService,
                                  CredentialService credentialService,
                                  @Autowired(required = false) ApplicationEventPublisher eventPublisher) {
        this.credentialShareRepository = credentialShareRepository;
        this.shareActivityLogRepository = shareActivityLogRepository;
        this.userNotificationRepository = userNotificationRepository;
        this.credentialRepository = credentialRepository;
        this.userRepository = userRepository;
        this.auditLogRepository = auditLogRepository;
        this.aesGcmEncryptionService = aesGcmEncryptionService;
        this.vaultLockService = vaultLockService;
        this.credentialService = credentialService;
        this.eventPublisher = eventPublisher;
    }

    /**
     * Shares a credential owned by the authenticated user with another active registered user.
     * Prevents self-sharing, unregistered/inactive recipients, recipient re-sharing, and duplicate active shares.
     */
    @Transactional
    public CredentialShareDto shareCredential(String credentialId, ShareCreateRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        Credential credential = credentialRepository.findById(credentialId)
                .orElseThrow(() -> new SecurityException("Credential not found or unauthorized to share."));
        if (!credential.getUserId().equals(currentUserId)) {
            throw new SecurityException("Only the credential owner can share this credential.");
        }

        User owner = userRepository.findById(currentUserId)
                .orElseThrow(() -> new SecurityException("Authenticated user not found."));

        String recipientIdentifier = request != null ? request.resolveRecipient() : "";
        if (recipientIdentifier.isBlank()) {
            throw new IllegalArgumentException("Recipient email or username is required.");
        }

        User recipient = userRepository.findByEmail(recipientIdentifier).orElse(null);
        if (recipient != null) {
            // Strict case-sensitive email match (e.g., test01@gmail.com and TEST01@GMAIL.COM are not the same)
            if (recipient.getEmail() == null || !recipient.getEmail().equals(recipientIdentifier)) {
                recipient = null;
            }
        } else {
            User byUsername = userRepository.findByUsername(recipientIdentifier).orElse(null);
            if (byUsername != null && byUsername.getUsername() != null && byUsername.getUsername().equals(recipientIdentifier)) {
                recipient = byUsername;
            }
        }

        if (recipient == null || !Boolean.TRUE.equals(recipient.getIsActive())) {
            throw new IllegalArgumentException("User account not found");
        }

        if (recipient.getId().equals(currentUserId)) {
            throw new IllegalArgumentException("You cannot share a credential with yourself.");
        }

        // Synchronize and expire any prior active share between this credential and recipient so re-sharing after expiry is always permitted
        LocalDateTime now = LocalDateTime.now();
        List<CredentialShare> existingShares = credentialShareRepository
                .findByCredentialIdOrderBySharedAtDesc(credentialId);
        for (CredentialShare prior : existingShares) {
            if (prior.getRecipientUserId().equals(recipient.getId())) {
                if (CredentialShare.STATUS_ACTIVE.equalsIgnoreCase(prior.getStatus())) {
                    prior.setStatus(CredentialShare.STATUS_EXPIRED);
                    prior.setExpiredRecordedAt(now);
                    prior.setUpdatedAt(now);
                    credentialShareRepository.saveAndFlush(prior);
                }
            }
        }

        boolean canView = request.getCanView() != null ? request.getCanView() : true;
        boolean canCopy = request.getCanCopy() != null ? request.getCanCopy() : true;
        boolean canEdit;
        if (request.getCanEdit() != null) {
            canEdit = request.getCanEdit();
        } else {
            canEdit = "READ_WRITE".equalsIgnoreCase(request.getPermission());
        }

        if (!canView && !canCopy && !canEdit) {
            throw new IllegalArgumentException("Enable at least one permission (View, Copy Password, or Edit).");
        }

        String durationType = normalizeDurationType(request.getDurationType());
        LocalDateTime expiresAt = calculateExpiry(now, durationType);

        String message = request.getPersonalMessage() != null ? request.getPersonalMessage().trim() : null;
        if (message != null && message.isEmpty()) {
            message = null;
        }
        if (message != null && message.length() > 500) {
            throw new IllegalArgumentException("Personal message cannot exceed 500 characters.");
        }

        CredentialShare share = new CredentialShare();
        share.setId(UUID.randomUUID().toString());
        share.setCredentialId(credentialId);
        share.setCredentialTitle(credential.getTitle());
        share.setCategoryName(credential.getCategoryName());
        share.setOwnerUserId(currentUserId);
        share.setOwnerUsername(owner.getUsername());
        share.setOwnerFullName(owner.getFullName());
        share.setRecipientUserId(recipient.getId());
        share.setRecipientUsername(recipient.getUsername());
        share.setRecipientFullName(recipient.getFullName());
        share.setRecipientEmail(recipient.getEmail());
        share.setCanView(canView);
        share.setCanCopy(canCopy);
        share.setCanEdit(canEdit);
        share.syncLegacyPermission();
        share.setPersonalMessage(message);
        share.setDurationType(durationType);
        share.setExpiresAt(expiresAt);
        share.setStatus(CredentialShare.STATUS_ACTIVE);
        share.setSharedAt(now);
        share.setUpdatedAt(now);

        CredentialShare saved = credentialShareRepository.save(share);

        String permSummary = formatPermissionSummary(canView, canCopy, canEdit);
        String permBadge = canEdit ? "Edit" : "View";
        String expirySummary = expiresAt != null ? "Expires " + expiresAt.format(DISPLAY_DTF) : "Until manually revoked";
        String detailMsg = "Shared credential '" + credential.getTitle() + "' with @" + recipient.getUsername()
                + " [" + permSummary + "; " + expirySummary + "].";

        recordActivity(saved.getId(), credentialId, currentUserId, recipient.getId(), ACTION_SHARED, detailMsg, clientIp);

        String ownerDisplayName = (owner.getFullName() != null && !owner.getFullName().isBlank()) ? owner.getFullName() : owner.getUsername();
        String recipientDisplayName = (recipient.getFullName() != null && !recipient.getFullName().isBlank()) ? recipient.getFullName() : recipient.getUsername();
        String category = (credential.getCategoryName() != null && !credential.getCategoryName().isBlank()) ? credential.getCategoryName() : "General";

        // 1. Recipient notification with all details
        createNotification(
                recipient.getId(),
                saved.getId(),
                credentialId,
                UserNotification.TYPE_CREDENTIAL_SHARED,
                "Credential shared with you: " + credential.getTitle(),
                ownerDisplayName + " shared \"" + credential.getTitle() + "\" with you • Category: " + category
                        + " • Permission: " + permBadge + " • Status: Active • Access: " + expirySummary + ".",
                "INFO"
        );

        // 2. Admin notification for organization visibility (if admin is neither owner nor recipient)
        try {
            List<User> admins = userRepository.findByRoleIgnoreCase("admin");
            if (admins == null || admins.isEmpty()) {
                admins = userRepository.findByRoleIgnoreCase("ROLE_ADMIN");
            }
            if (admins != null) {
                for (User adm : admins) {
                    if (adm != null && !adm.getId().equals(currentUserId) && !adm.getId().equals(recipient.getId())) {
                        createNotification(
                                adm.getId(),
                                saved.getId(),
                                credentialId,
                                UserNotification.TYPE_CREDENTIAL_SHARED,
                                "Credential Sharing Activity: " + credential.getTitle(),
                                ownerDisplayName + " shared \"" + credential.getTitle() + "\" with " + recipientDisplayName
                                        + " • Category: " + category + " • Permission: " + permBadge + " • Status: Active • Access: " + expirySummary + ".",
                                "INFO"
                        );
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to deliver admin share notification: {}", e.getMessage());
        }

        return toDto(saved, credential);
    }

    /**
     * Validates that a recipient identifier belongs to an active registered SecureVault user.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> validateRecipient(String query) {
        String currentUserId;
        try {
            currentUserId = SecurityUtils.getCurrentUserId();
        } catch (Exception e) {
            currentUserId = "";
        }
        String recipientIdentifier = query != null ? query.trim() : "";
        if (recipientIdentifier.isBlank()) {
            return Map.of("valid", false, "message", "Recipient email or username is required.");
        }

        User recipient = userRepository.findByEmail(recipientIdentifier).orElse(null);
        if (recipient != null) {
            // Strict case-sensitive email match (e.g., test01@gmail.com and TEST01@GMAIL.COM are not the same)
            if (recipient.getEmail() == null || !recipient.getEmail().equals(recipientIdentifier)) {
                recipient = null;
            }
        } else {
            User byUsername = userRepository.findByUsername(recipientIdentifier).orElse(null);
            if (byUsername != null && byUsername.getUsername() != null && byUsername.getUsername().equals(recipientIdentifier)) {
                recipient = byUsername;
            }
        }

        if (recipient == null || !Boolean.TRUE.equals(recipient.getIsActive())) {
            return Map.of("valid", false, "message", "User account not found");
        }

        if (recipient.getId().equals(currentUserId)) {
            return Map.of("valid", false, "message", "You cannot share a credential with yourself.");
        }

        Map<String, Object> res = new HashMap<>();
        res.put("valid", true);
        res.put("username", recipient.getUsername());
        res.put("fullName", recipient.getFullName() != null && !recipient.getFullName().isBlank() ? recipient.getFullName() : recipient.getUsername());
        res.put("email", recipient.getEmail() != null ? recipient.getEmail() : "");
        return res;
    }

    /**
     * Lists credentials shared with the authenticated recipient (never includes secrets).
     */
    @Transactional
    public List<CredentialShareDto> getSharesWithMe() {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.touchActivity(currentUserId);
        List<CredentialShare> shares = credentialShareRepository.findByRecipientUserIdOrderBySharedAtDesc(currentUserId);
        List<CredentialShareDto> dtos = synchronizeAndMap(shares, currentUserId);
        for (CredentialShareDto dto : dtos) {
            dto.setCategoryName(null);
        }
        return dtos;
    }

    /**
     * Lists credentials shared by the authenticated owner (never includes secrets).
     */
    @Transactional
    public List<CredentialShareDto> getSharesByMe() {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.touchActivity(currentUserId);
        List<CredentialShare> shares = credentialShareRepository.findByOwnerUserIdOrderBySharedAtDesc(currentUserId);
        return synchronizeAndMap(shares, currentUserId);
    }

    /**
     * Retrieves shared credential details for an authorized recipient.
     * Never includes plaintext password unless explicitly requested via password endpoint.
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public CredentialResponseDto getSharedCredentialDetails(String shareId, boolean forEdit, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new SecurityException("Shared credential not found."));

        if (!share.getRecipientUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized access to shared credential.");
        }

        enforceActiveShare(share, currentUserId, clientIp);

        boolean canView = Boolean.TRUE.equals(share.getCanView());
        boolean canEdit = Boolean.TRUE.equals(share.getCanEdit());
        if (forEdit) {
            if (!canEdit) {
                throw new SecurityException("Edit permission is disabled for this shared credential.");
            }
        } else if (!canView) {
            throw new SecurityException("View permission is disabled for this shared credential.");
        }

        Credential credential = credentialRepository.findById(share.getCredentialId())
                .orElseThrow(() -> new IllegalArgumentException("Shared credential no longer exists."));

        CredentialResponseDto dto = credentialService.toDto(credential, false, null);
        // Never leak username/notes if caller only has Edit-without-View
        if (!canView) {
            dto.setUsername(null);
            dto.setNotes(null);
        } else if (forEdit) {
            // Decrypt notes only when View permission is active and editing is requested
            if (credential.getNotesCiphertext() != null && credential.getNotesNonce() != null) {
                try {
                    dto.setNotes(aesGcmEncryptionService.decrypt(
                            credential.getId(), "notes", credential.getNotesCiphertext(), credential.getNotesNonce()));
                } catch (Exception e) {
                    dto.setNotes("[Decryption Error]");
                }
            }
        }
        dto.setPassword(null);
        dto.setPersonalMessage(share.getPersonalMessage());

        if (!forEdit) {
            // A recipient viewing a shared credential must ONLY see username, password, and personal message.
            // Explicitly strip owner's vault structure: no folder, category, tags, notes, websiteUrl, or breach status.
            dto.setCategoryId(null);
            dto.setCategory(null);
            dto.setCategoryName(null);
            dto.setVaultId(null);
            dto.setVaultName(null);
            dto.setFolderId(null);
            dto.setFolderName(null);
            dto.setTags(Collections.emptyList());
            dto.setNotes(null);
            dto.setWebsiteUrl(null);
            dto.setBreached(false);
            dto.setBreachTimesSeen(0);
            dto.setSiteBreachName(null);
            dto.setBreachLastError(null);
        }

        if (!forEdit && canView) {
            recordActivity(
                    share.getId(),
                    credential.getId(),
                    currentUserId,
                    currentUserId,
                    ACTION_VIEWED,
                    "Recipient @" + share.getRecipientUsername() + " viewed shared credential '" + credential.getTitle() + "'.",
                    clientIp
            );
        }
        return dto;
    }

    /**
     * On-demand password retrieval for VIEW or COPY on an active share, strictly checking permission & expiry.
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public Map<String, String> getSharedCredentialPassword(String shareId, String action, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new SecurityException("Shared credential not found."));

        if (!share.getRecipientUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized access to shared credential.");
        }

        enforceActiveShare(share, currentUserId, clientIp);

        boolean isCopy = "COPY".equalsIgnoreCase(action);
        if (isCopy) {
            if (!Boolean.TRUE.equals(share.getCanCopy())) {
                throw new SecurityException("Copy Password permission is disabled for this shared credential.");
            }
        } else {
            if (!Boolean.TRUE.equals(share.getCanView())) {
                throw new SecurityException("View permission is disabled for this shared credential.");
            }
        }

        Credential credential = credentialRepository.findById(share.getCredentialId())
                .orElseThrow(() -> new IllegalArgumentException("Shared credential no longer exists."));

        String decryptedPassword = "";
        if (credential.getPasswordCiphertext() != null && credential.getPasswordNonce() != null) {
            try {
                decryptedPassword = aesGcmEncryptionService.decrypt(
                        credential.getId(), "password", credential.getPasswordCiphertext(), credential.getPasswordNonce());
            } catch (Exception e) {
                log.error("Failed to decrypt shared credential password {}: {}", credential.getId(), e.getMessage());
                decryptedPassword = "";
            }
        }

        String actionType = isCopy ? ACTION_COPIED : ACTION_VIEWED;
        String verb = isCopy ? "copied password for" : "viewed password for";
        recordActivity(
                share.getId(),
                credential.getId(),
                currentUserId,
                currentUserId,
                actionType,
                "Recipient @" + share.getRecipientUsername() + " " + verb + " shared credential '" + credential.getTitle() + "'.",
                clientIp
        );

        Map<String, String> result = new LinkedHashMap<>();
        result.put("shareId", share.getId());
        result.put("id", credential.getId());
        result.put("password", decryptedPassword);
        result.put("action", actionType);
        return result;
    }

    /**
     * Allows an authorized recipient with Edit permission to modify the original credential record.
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public CredentialResponseDto updateSharedCredential(String shareId, CredentialCreateRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new SecurityException("Shared credential not found."));

        if (!share.getRecipientUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized access to shared credential.");
        }

        enforceActiveShare(share, currentUserId, clientIp);

        if (!Boolean.TRUE.equals(share.getCanEdit())) {
            throw new SecurityException("Edit permission is disabled for this shared credential.");
        }

        Credential credential = credentialRepository.findById(share.getCredentialId())
                .orElseThrow(() -> new IllegalArgumentException("Shared credential no longer exists."));

        boolean passwordActuallyChanged = false;
        if (request.getPassword() != null && !request.getPassword().isEmpty()) {
            if (credential.getPasswordCiphertext() == null) {
                passwordActuallyChanged = true;
            } else {
                try {
                    String oldPassword = aesGcmEncryptionService.decrypt(
                            credential.getId(), "password",
                            credential.getPasswordCiphertext(),
                            credential.getPasswordNonce());
                    passwordActuallyChanged = !request.getPassword().equals(oldPassword);
                } catch (Exception e) {
                    passwordActuallyChanged = true;
                }
            }
        }

        boolean passwordOrUrlChanged = credentialService.applyCredentialUpdates(
                credential, credential.getUserId(), request, false);

        credential.setUpdatedAt(LocalDateTime.now());
        Credential saved = credentialRepository.save(credential);

        // Keep share metadata title/category synchronized with the original credential
        List<CredentialShare> credentialShares = credentialShareRepository.findByCredentialIdOrderBySharedAtDesc(saved.getId());
        for (CredentialShare cs : credentialShares) {
            cs.setCredentialTitle(saved.getTitle());
            cs.setCategoryName(saved.getCategoryName());
        }
        if (!credentialShares.isEmpty()) {
            credentialShareRepository.saveAll(credentialShares);
        }

        if (passwordOrUrlChanged && eventPublisher != null) {
            eventPublisher.publishEvent(new CredentialChangedForBreachCheckEvent(
                    this, saved.getId(), saved.getUserId(), "SHARED_CREDENTIAL_UPDATE"));
        }

        recordActivity(
                share.getId(),
                saved.getId(),
                currentUserId,
                currentUserId,
                ACTION_EDITED,
                "Recipient @" + share.getRecipientUsername() + " edited shared credential '" + saved.getTitle() + "'.",
                clientIp
        );

        // Notify the owner (User A) that recipient (User B) changed the password or updated details
        try {
            String recipientDisplayName = share.getRecipientFullName();
            if (recipientDisplayName == null || recipientDisplayName.isBlank() || recipientDisplayName.equals(share.getRecipientUsername())) {
                recipientDisplayName = userRepository.findById(share.getRecipientUserId())
                        .map(User::getFullName)
                        .filter(fn -> fn != null && !fn.isBlank())
                        .orElse(share.getRecipientUsername());
            }

            String notifTitle;
            String notifMessage;
            String notifType;

            if (passwordActuallyChanged) {
                notifTitle = "Password changed: " + saved.getTitle();
                notifMessage = recipientDisplayName + " (@" + share.getRecipientUsername()
                        + ") changed the password for your shared credential \""
                        + saved.getTitle() + "\".";
                notifType = UserNotification.TYPE_SHARED_PASSWORD_CHANGED;
            } else {
                notifTitle = "Shared credential updated: " + saved.getTitle();
                notifMessage = recipientDisplayName + " (@" + share.getRecipientUsername()
                        + ") updated details for your shared credential \""
                        + saved.getTitle() + "\".";
                notifType = UserNotification.TYPE_SHARED_CREDENTIAL_EDITED;
            }

            UserNotification ownerNotif = new UserNotification(
                    share.getOwnerUserId(),
                    share.getId(),
                    saved.getId(),
                    notifType,
                    notifTitle,
                    notifMessage,
                    passwordActuallyChanged ? "WARNING" : "INFO"
            );
            userNotificationRepository.save(ownerNotif);
        } catch (Exception e) {
            log.warn("Failed to send edit notification to owner: {}", e.getMessage());
        }

        CredentialResponseDto dto = credentialService.toDto(saved, false, null);
        dto.setPassword(null);
        return dto;
    }

    /**
     * Updates independent permissions on an active share (owner only).
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public CredentialShareDto updateSharePermissions(String shareId, SharePermissionsUpdateRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new IllegalArgumentException("Share record not found."));

        if (!share.getOwnerUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized: Only the credential owner can manage sharing permissions.");
        }

        enforceActiveForOwnerModification(share, currentUserId, clientIp);

        boolean canView = request != null && request.getCanView() != null ? request.getCanView() : Boolean.TRUE.equals(share.getCanView());
        boolean canCopy = request != null && request.getCanCopy() != null ? request.getCanCopy() : Boolean.TRUE.equals(share.getCanCopy());
        boolean canEdit = request != null && request.getCanEdit() != null ? request.getCanEdit() : Boolean.TRUE.equals(share.getCanEdit());

        if (!canView && !canCopy && !canEdit) {
            throw new IllegalArgumentException("At least one permission (View, Copy Password, or Edit) must remain enabled.");
        }

        share.setCanView(canView);
        share.setCanCopy(canCopy);
        share.setCanEdit(canEdit);
        share.syncLegacyPermission();
        share.setUpdatedAt(LocalDateTime.now());
        CredentialShare saved = credentialShareRepository.save(share);

        String permSummary = formatPermissionSummary(canView, canCopy, canEdit);
        recordActivity(
                saved.getId(),
                saved.getCredentialId(),
                currentUserId,
                saved.getRecipientUserId(),
                ACTION_PERMISSION_CHANGED,
                "Updated sharing permissions for '" + saved.getCredentialTitle() + "' shared with @"
                        + saved.getRecipientUsername() + " to [" + permSummary + "].",
                clientIp
        );

        String ownerFullName = (saved.getOwnerFullName() != null && !saved.getOwnerFullName().isBlank()) ? saved.getOwnerFullName() : saved.getOwnerUsername();
        String recipientFullName = (saved.getRecipientFullName() != null && !saved.getRecipientFullName().isBlank()) ? saved.getRecipientFullName() : saved.getRecipientUsername();
        String category = (saved.getCategoryName() != null && !saved.getCategoryName().isBlank()) ? saved.getCategoryName() : "General";
        String permBadge = Boolean.TRUE.equals(saved.getCanEdit()) ? "Edit" : "View";

        createNotification(
                saved.getRecipientUserId(),
                saved.getId(),
                saved.getCredentialId(),
                UserNotification.TYPE_PERMISSION_CHANGED,
                "Sharing permissions changed: " + saved.getCredentialTitle(),
                ownerFullName + " updated your permissions for \"" + saved.getCredentialTitle()
                        + "\" • Category: " + category + " • Permission: " + permBadge + " • Status: Active.",
                "INFO"
        );

        createNotification(
                currentUserId,
                saved.getId(),
                saved.getCredentialId(),
                UserNotification.TYPE_PERMISSION_CHANGED,
                "Sharing permissions updated: " + saved.getCredentialTitle(),
                "You updated permissions for \"" + saved.getCredentialTitle() + "\" shared with " + recipientFullName
                        + " • Category: " + category + " • Permission: " + permBadge + " • Status: Active.",
                "INFO"
        );

        Credential credential = credentialRepository.findById(saved.getCredentialId()).orElse(null);
        return toDto(saved, credential);
    }

    /**
     * Extends the expiry duration of an active share (owner only).
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public CredentialShareDto extendShareExpiry(String shareId, ShareExtendRequest request, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new IllegalArgumentException("Share record not found."));

        if (!share.getOwnerUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized: Only the credential owner can extend share expiry.");
        }

        enforceActiveForOwnerModification(share, currentUserId, clientIp);

        String durationType = normalizeDurationType(request != null ? request.getDurationType() : null);
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime newExpiry;
        if (CredentialShare.DURATION_UNTIL_REVOKED.equals(durationType)) {
            newExpiry = null;
        } else {
            LocalDateTime base = (share.getExpiresAt() != null && share.getExpiresAt().isAfter(now))
                    ? share.getExpiresAt()
                    : now;
            newExpiry = calculateExpiry(base, durationType);
        }

        share.setDurationType(durationType);
        share.setExpiresAt(newExpiry);
        share.setUpdatedAt(now);
        CredentialShare saved = credentialShareRepository.save(share);

        String expiryText = newExpiry != null ? "Extended until " + newExpiry.format(DISPLAY_DTF) : "Updated to Until Manually Revoked";
        recordActivity(
                saved.getId(),
                saved.getCredentialId(),
                currentUserId,
                saved.getRecipientUserId(),
                ACTION_PERMISSION_CHANGED,
                expiryText + " for '" + saved.getCredentialTitle() + "' shared with @" + saved.getRecipientUsername() + ".",
                clientIp
        );

        String ownerFullName = (saved.getOwnerFullName() != null && !saved.getOwnerFullName().isBlank()) ? saved.getOwnerFullName() : saved.getOwnerUsername();
        String recipientFullName = (saved.getRecipientFullName() != null && !saved.getRecipientFullName().isBlank()) ? saved.getRecipientFullName() : saved.getRecipientUsername();
        String category = (saved.getCategoryName() != null && !saved.getCategoryName().isBlank()) ? saved.getCategoryName() : "General";
        String permBadge = Boolean.TRUE.equals(saved.getCanEdit()) ? "Edit" : "View";

        createNotification(
                saved.getRecipientUserId(),
                saved.getId(),
                saved.getCredentialId(),
                UserNotification.TYPE_PERMISSION_CHANGED,
                "Share access extended: " + saved.getCredentialTitle(),
                ownerFullName + " extended access for \"" + saved.getCredentialTitle() + "\" • Category: " + category
                        + " • Permission: " + permBadge + " • Status: Active • Access: " + expiryText + ".",
                "INFO"
        );

        createNotification(
                currentUserId,
                saved.getId(),
                saved.getCredentialId(),
                UserNotification.TYPE_PERMISSION_CHANGED,
                "Share access extended: " + saved.getCredentialTitle(),
                "You extended access for \"" + saved.getCredentialTitle() + "\" shared with " + recipientFullName
                        + " • Category: " + category + " • Permission: " + permBadge + " • Status: Active • Access: " + expiryText + ".",
                "INFO"
        );

        Credential credential = credentialRepository.findById(saved.getCredentialId()).orElse(null);
        return toDto(saved, credential);
    }

    /**
     * Immediately revokes an active share (owner only) and records revocation instead of deleting history.
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public CredentialShareDto revokeShare(String shareId, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .orElseThrow(() -> new IllegalArgumentException("Share record not found."));

        if (!share.getOwnerUserId().equals(currentUserId)) {
            throw new SecurityException("Unauthorized: Only the credential owner can revoke sharing.");
        }

        LocalDateTime now = LocalDateTime.now();
        expireIfPastDue(share, now, currentUserId, clientIp);

        if (CredentialShare.STATUS_EXPIRED.equalsIgnoreCase(share.getStatus())) {
            throw new IllegalArgumentException("This share has already expired.");
        }
        if (CredentialShare.STATUS_REVOKED.equalsIgnoreCase(share.getStatus())) {
            Credential credential = credentialRepository.findById(share.getCredentialId()).orElse(null);
            return toDto(share, credential);
        }

        share.setStatus(CredentialShare.STATUS_REVOKED);
        share.setRevokedAt(now);
        share.setUpdatedAt(now);
        CredentialShare saved = credentialShareRepository.save(share);

        recordActivity(
                saved.getId(),
                saved.getCredentialId(),
                currentUserId,
                saved.getRecipientUserId(),
                ACTION_REVOKED,
                "Revoked share of '" + saved.getCredentialTitle() + "' from @" + saved.getRecipientUsername() + ".",
                clientIp
        );

        String ownerFullName = (saved.getOwnerFullName() != null && !saved.getOwnerFullName().isBlank()) ? saved.getOwnerFullName() : saved.getOwnerUsername();
        String recipientFullName = (saved.getRecipientFullName() != null && !saved.getRecipientFullName().isBlank()) ? saved.getRecipientFullName() : saved.getRecipientUsername();
        String category = (saved.getCategoryName() != null && !saved.getCategoryName().isBlank()) ? saved.getCategoryName() : "General";

        createNotification(
                saved.getRecipientUserId(),
                saved.getId(),
                saved.getCredentialId(),
                UserNotification.TYPE_ACCESS_REVOKED,
                "Shared access revoked: " + saved.getCredentialTitle(),
                ownerFullName + " revoked your access to \"" + saved.getCredentialTitle()
                        + "\" • Category: " + category + " • Status: Revoked.",
                "HIGH"
        );

        Credential credential = credentialRepository.findById(saved.getCredentialId()).orElse(null);
        return toDto(saved, credential);
    }

    /**
     * Deletes and permanently removes a share record (owner only).
     */
    @Transactional(noRollbackFor = SecurityException.class)
    public void deleteShare(String shareId, String clientIp) {
        String currentUserId = SecurityUtils.getCurrentUserId();
        vaultLockService.checkUnlocked(currentUserId);

        CredentialShare share = credentialShareRepository.findByIdForUpdate(shareId)
                .or(() -> credentialShareRepository.findById(shareId))
                .orElseThrow(() -> new IllegalArgumentException("Share record not found."));

        String ownerId = share.getOwnerUserId();
        if (ownerId == null || !ownerId.equalsIgnoreCase(currentUserId)) {
            throw new SecurityException("Unauthorized: Only the credential owner can delete sharing.");
        }

        if (CredentialShare.STATUS_ACTIVE.equalsIgnoreCase(share.getStatus())) {
            recordActivity(
                    share.getId(),
                    share.getCredentialId(),
                    currentUserId,
                    share.getRecipientUserId(),
                    ACTION_REVOKED,
                    "Deleted share of '" + share.getCredentialTitle() + "' with @" + share.getRecipientUsername() + ".",
                    clientIp
            );
            String ownerFullName = (share.getOwnerFullName() != null && !share.getOwnerFullName().isBlank()) ? share.getOwnerFullName() : share.getOwnerUsername();
            String category = (share.getCategoryName() != null && !share.getCategoryName().isBlank()) ? share.getCategoryName() : "General";
            createNotification(
                    share.getRecipientUserId(),
                    share.getId(),
                    share.getCredentialId(),
                    UserNotification.TYPE_ACCESS_REVOKED,
                    "Shared access deleted: " + share.getCredentialTitle(),
                    ownerFullName + " deleted shared access to \"" + share.getCredentialTitle()
                            + "\" • Category: " + category + " • Status: Revoked.",
                    "HIGH"
            );
        }

        credentialShareRepository.delete(share);
        credentialShareRepository.flush();
    }

    /**
     * Returns sharing activity history scoped to the authenticated user (actor or recipient).
     */
    @Transactional(readOnly = true)
    public List<Map<String, Object>> getMyShareActivity() {
        String currentUserId = SecurityUtils.getCurrentUserId();
        List<ShareActivityLog> logs = shareActivityLogRepository
                .findTop100ByActorUserIdOrRecipientUserIdOrderByCreatedAtDesc(currentUserId, currentUserId);
        List<Map<String, Object>> result = new ArrayList<>();
        DateTimeFormatter dtf = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        for (ShareActivityLog entry : logs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", entry.getId());
            row.put("shareId", entry.getShareId());
            row.put("credentialId", entry.getCredentialId());
            row.put("actorUserId", entry.getActorUserId());
            row.put("actor", userRepository.findById(entry.getActorUserId()).map(User::getUsername).orElse(entry.getActorUserId()));
            row.put("recipientUserId", entry.getRecipientUserId());
            if (entry.getRecipientUserId() != null) {
                row.put("recipient", userRepository.findById(entry.getRecipientUserId()).map(User::getUsername).orElse(entry.getRecipientUserId()));
            }
            row.put("action", entry.getActionType());
            row.put("details", entry.getDetails());
            row.put("ipAddress", entry.getIpAddress());
            row.put("timestamp", entry.getCreatedAt() != null ? entry.getCreatedAt().format(dtf) : "");
            result.add(row);
        }
        return result;
    }

    /**
     * Periodically marks due shares as EXPIRED and notifies participants.
     */
    @Scheduled(fixedDelay = 60000)
    @Transactional
    public void expireDueSharesScheduled() {
        try {
            LocalDateTime now = LocalDateTime.now();
            List<CredentialShare> due = credentialShareRepository
                    .findByStatusAndExpiresAtBefore(CredentialShare.STATUS_ACTIVE, now);
            for (CredentialShare share : due) {
                expireIfPastDue(share, now, share.getOwnerUserId(), "127.0.0.1");
            }
        } catch (Exception e) {
            log.debug("Scheduled share expiry sweep skipped: {}", e.getMessage());
        }
    }

    private List<CredentialShareDto> synchronizeAndMap(List<CredentialShare> shares, String actorUserId) {
        LocalDateTime now = LocalDateTime.now();
        List<CredentialShareDto> result = new ArrayList<>(shares.size());
        for (CredentialShare share : shares) {
            expireIfPastDue(share, now, actorUserId, "127.0.0.1");
            Credential credential = credentialRepository.findById(share.getCredentialId()).orElse(null);
            result.add(toDto(share, credential));
        }
        return result;
    }

    private void enforceActiveShare(CredentialShare share, String actorUserId, String clientIp) {
        LocalDateTime now = LocalDateTime.now();
        expireIfPastDue(share, now, actorUserId, clientIp);

        if (CredentialShare.STATUS_REVOKED.equalsIgnoreCase(share.getStatus())) {
            throw new SecurityException("Access to this shared credential has been revoked.");
        }
        if (CredentialShare.STATUS_EXPIRED.equalsIgnoreCase(share.getStatus())) {
            throw new SecurityException("This shared credential has expired.");
        }
    }

    private void enforceActiveForOwnerModification(CredentialShare share, String actorUserId, String clientIp) {
        LocalDateTime now = LocalDateTime.now();
        expireIfPastDue(share, now, actorUserId, clientIp);

        if (CredentialShare.STATUS_REVOKED.equalsIgnoreCase(share.getStatus())) {
            throw new IllegalArgumentException("Cannot modify a revoked share.");
        }
        if (CredentialShare.STATUS_EXPIRED.equalsIgnoreCase(share.getStatus())) {
            throw new IllegalArgumentException("Cannot modify an expired share.");
        }
    }

    private boolean expireIfPastDue(CredentialShare share, LocalDateTime now, String actorUserId, String clientIp) {
        if (!CredentialShare.STATUS_ACTIVE.equalsIgnoreCase(share.getStatus())) {
            return CredentialShare.STATUS_EXPIRED.equalsIgnoreCase(share.getStatus());
        }
        if (share.getExpiresAt() != null && !now.isBefore(share.getExpiresAt())) {
            share.setStatus(CredentialShare.STATUS_EXPIRED);
            share.setExpiredRecordedAt(now);
            share.setUpdatedAt(now);
            credentialShareRepository.saveAndFlush(share);

            String effectiveActor = actorUserId != null ? actorUserId : share.getOwnerUserId();
            recordActivity(
                    share.getId(),
                    share.getCredentialId(),
                    effectiveActor,
                    share.getRecipientUserId(),
                    ACTION_EXPIRED,
                    "Share of '" + share.getCredentialTitle() + "' for @" + share.getRecipientUsername() + " expired.",
                    clientIp
            );

            String ownerFullName = (share.getOwnerFullName() != null && !share.getOwnerFullName().isBlank()) ? share.getOwnerFullName() : share.getOwnerUsername();
            String recipientFullName = (share.getRecipientFullName() != null && !share.getRecipientFullName().isBlank()) ? share.getRecipientFullName() : share.getRecipientUsername();
            String category = (share.getCategoryName() != null && !share.getCategoryName().isBlank()) ? share.getCategoryName() : "General";

            createNotification(
                    share.getRecipientUserId(),
                    share.getId(),
                    share.getCredentialId(),
                    UserNotification.TYPE_SHARE_EXPIRED,
                    "Shared credential expired: " + share.getCredentialTitle(),
                    "Your access to \"" + share.getCredentialTitle() + "\" shared by " + ownerFullName
                            + " has expired • Category: " + category + " • Status: Expired.",
                    "HIGH"
            );
            createNotification(
                    share.getOwnerUserId(),
                    share.getId(),
                    share.getCredentialId(),
                    UserNotification.TYPE_SHARE_EXPIRED,
                    "Credential share expired: " + share.getCredentialTitle(),
                    "Your share of \"" + share.getCredentialTitle() + "\" with " + recipientFullName
                            + " has expired • Category: " + category + " • Status: Expired.",
                    "INFO"
            );
            return true;
        }
        return false;
    }

    private void recordActivity(String shareId,
                                String credentialId,
                                String actorUserId,
                                String recipientUserId,
                                String actionType,
                                String details,
                                String clientIp) {
        String safeIp = (clientIp != null && !clientIp.isBlank()) ? clientIp : "127.0.0.1";
        ShareActivityLog activity = new ShareActivityLog(
                shareId, credentialId, actorUserId, recipientUserId, actionType, details, safeIp);
        shareActivityLogRepository.save(activity);

        AuditLog auditLog = new AuditLog(
                actorUserId,
                actionType,
                credentialId,
                "CREDENTIAL_SHARE",
                details,
                safeIp,
                "SUCCESS"
        );
        auditLogRepository.save(auditLog);
    }

    private void createNotification(String userId,
                                    String shareId,
                                    String credentialId,
                                    String type,
                                    String title,
                                    String message,
                                    String severity) {
        if (userId == null || userId.isBlank()) return;
        UserNotification notif = new UserNotification(userId, shareId, credentialId, type, title, message, severity);
        userNotificationRepository.save(notif);
    }

    private String normalizeDurationType(String raw) {
        if (raw == null || raw.isBlank()) {
            return CredentialShare.DURATION_UNTIL_REVOKED;
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        switch (norm) {
            case "1_HOUR":
            case "1H":
                return CredentialShare.DURATION_1_HOUR;
            case "24_HOURS":
            case "24H":
            case "1_DAY":
                return CredentialShare.DURATION_24_HOURS;
            case "7_DAYS":
            case "7D":
                return CredentialShare.DURATION_7_DAYS;
            case "30_DAYS":
            case "30D":
                return CredentialShare.DURATION_30_DAYS;
            case "UNTIL_REVOKED":
            case "UNTIL_MANUALLY_REVOKED":
            case "NEVER":
                return CredentialShare.DURATION_UNTIL_REVOKED;
            default:
                throw new IllegalArgumentException("Unsupported access duration: " + raw);
        }
    }

    private LocalDateTime calculateExpiry(LocalDateTime base, String durationType) {
        switch (durationType) {
            case CredentialShare.DURATION_1_HOUR:
                return base.plusHours(1);
            case CredentialShare.DURATION_24_HOURS:
                return base.plusHours(24);
            case CredentialShare.DURATION_7_DAYS:
                return base.plusDays(7);
            case CredentialShare.DURATION_30_DAYS:
                return base.plusDays(30);
            case CredentialShare.DURATION_UNTIL_REVOKED:
            default:
                return null;
        }
    }

    private String formatPermissionSummary(boolean canView, boolean canCopy, boolean canEdit) {
        List<String> parts = new ArrayList<>();
        if (canView) parts.add("View");
        if (canCopy) parts.add("Copy Password");
        if (canEdit) parts.add("Edit");
        return String.join(", ", parts);
    }

    private CredentialShareDto toDto(CredentialShare s, Credential credential) {
        CredentialShareDto dto = new CredentialShareDto();
        dto.setId(s.getId());
        dto.setCredentialId(s.getCredentialId());
        dto.setCredentialTitle(credential != null ? credential.getTitle() : s.getCredentialTitle());
        dto.setCategoryName(credential != null ? credential.getCategoryName() : s.getCategoryName());
        dto.setOwnerUserId(s.getOwnerUserId());
        dto.setOwnerUsername(s.getOwnerUsername());
        String ownerFullName = s.getOwnerFullName();
        if (ownerFullName == null || ownerFullName.isBlank() || ownerFullName.equals(s.getOwnerUsername())) {
            ownerFullName = userRepository.findById(s.getOwnerUserId())
                    .map(User::getFullName)
                    .filter(fn -> !fn.isBlank())
                    .orElse(s.getOwnerUsername());
        }
        dto.setOwnerFullName(ownerFullName);

        dto.setRecipientUserId(s.getRecipientUserId());
        dto.setRecipientUsername(s.getRecipientUsername());
        String recipientFullName = s.getRecipientFullName();
        if (recipientFullName == null || recipientFullName.isBlank() || recipientFullName.equals(s.getRecipientUsername())) {
            recipientFullName = userRepository.findById(s.getRecipientUserId())
                    .map(User::getFullName)
                    .filter(fn -> !fn.isBlank())
                    .orElse(s.getRecipientUsername());
        }
        dto.setRecipientFullName(recipientFullName);
        dto.setRecipientEmail(s.getRecipientEmail());
        dto.setPermission(s.getPermission());
        dto.setCanView(Boolean.TRUE.equals(s.getCanView()));
        dto.setCanCopy(Boolean.TRUE.equals(s.getCanCopy()));
        dto.setCanEdit(Boolean.TRUE.equals(s.getCanEdit()));
        dto.setPersonalMessage(s.getPersonalMessage());
        dto.setDurationType(s.getDurationType() != null ? s.getDurationType() : CredentialShare.DURATION_UNTIL_REVOKED);
        dto.setStatus(s.getStatus() != null ? s.getStatus() : CredentialShare.STATUS_ACTIVE);
        dto.setSharedAt(s.getSharedAt());
        dto.setExpiresAt(s.getExpiresAt());
        dto.setUpdatedAt(s.getUpdatedAt());
        dto.setRevokedAt(s.getRevokedAt());
        return dto;
    }
}
