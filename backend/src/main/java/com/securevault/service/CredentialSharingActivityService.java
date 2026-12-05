package com.securevault.service;

import com.securevault.dto.CredentialSharingActivityDto;
import com.securevault.model.CredentialShare;
import com.securevault.model.User;
import com.securevault.repository.CredentialShareRepository;
import com.securevault.repository.UserRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Service for querying and managing credential sharing activity telemetry in Security Monitoring.
 * Supports paginated queries, search across users and credential titles, status filtering, and permission filtering.
 */
@Service
public class CredentialSharingActivityService {

    private final CredentialShareRepository credentialShareRepository;
    private final UserRepository userRepository;

    public CredentialSharingActivityService(CredentialShareRepository credentialShareRepository,
                                            UserRepository userRepository) {
        this.credentialShareRepository = credentialShareRepository;
        this.userRepository = userRepository;
    }

    /**
     * Paginated search, filter, and sorting for credential sharing activities.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> getSharingActivityPage(String search,
                                                      String status,
                                                      String permission,
                                                      String sortOrder,
                                                      int page,
                                                      int size) {
        int safePage = Math.max(0, page);
        int safeSize = (size == 5 || size == 10 || size == 25 || size == 50) ? size : 10;

        Sort sort = "oldest".equalsIgnoreCase(sortOrder)
                ? Sort.by("sharedAt").ascending()
                : Sort.by("sharedAt").descending();

        Pageable pageable = PageRequest.of(safePage, safeSize, sort);
        LocalDateTime now = LocalDateTime.now();

        Specification<CredentialShare> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();

            // 1. Search by Shared By, Shared With, Credential Name, or Category
            if (search != null && !search.trim().isEmpty()) {
                String term = "%" + search.trim().toLowerCase() + "%";
                Predicate ownerFull = cb.like(cb.lower(cb.coalesce(root.get("ownerFullName"), "")), term);
                Predicate ownerUser = cb.like(cb.lower(cb.coalesce(root.get("ownerUsername"), "")), term);
                Predicate recipientFull = cb.like(cb.lower(cb.coalesce(root.get("recipientFullName"), "")), term);
                Predicate recipientUser = cb.like(cb.lower(cb.coalesce(root.get("recipientUsername"), "")), term);
                Predicate credTitle = cb.like(cb.lower(cb.coalesce(root.get("credentialTitle"), "")), term);
                Predicate category = cb.like(cb.lower(cb.coalesce(root.get("categoryName"), "")), term);

                predicates.add(cb.or(ownerFull, ownerUser, recipientFull, recipientUser, credTitle, category));
            }

            // 2. Filter by Share Status: ALL, ACTIVE, REVOKED, EXPIRED
            if (status != null && !status.trim().equalsIgnoreCase("ALL") && !status.trim().isEmpty()) {
                String st = status.trim().toUpperCase();
                if ("ACTIVE".equals(st)) {
                    Predicate activeStatus = cb.equal(cb.upper(root.get("status")), "ACTIVE");
                    Predicate notRevoked = cb.isNull(root.get("revokedAt"));
                    Predicate notExpired = cb.or(cb.isNull(root.get("expiresAt")), cb.greaterThan(root.get("expiresAt"), now));
                    predicates.add(cb.and(activeStatus, notRevoked, notExpired));
                } else if ("REVOKED".equals(st)) {
                    Predicate revokedStatus = cb.equal(cb.upper(root.get("status")), "REVOKED");
                    Predicate revokedAtNotNull = cb.isNotNull(root.get("revokedAt"));
                    predicates.add(cb.or(revokedStatus, revokedAtNotNull));
                } else if ("EXPIRED".equals(st)) {
                    Predicate expiredStatus = cb.equal(cb.upper(root.get("status")), "EXPIRED");
                    Predicate pastExpiry = cb.and(
                            cb.isNotNull(root.get("expiresAt")),
                            cb.lessThanOrEqualTo(root.get("expiresAt"), now),
                            cb.isNull(root.get("revokedAt"))
                    );
                    predicates.add(cb.or(expiredStatus, pastExpiry));
                }
            }

            // 3. Filter by Permission: ALL, VIEW, EDIT
            if (permission != null && !permission.trim().equalsIgnoreCase("ALL") && !permission.trim().isEmpty()) {
                String perm = permission.trim().toUpperCase();
                if ("EDIT".equals(perm)) {
                    Predicate canEditTrue = cb.isTrue(root.get("canEdit"));
                    Predicate permRw = cb.equal(cb.upper(root.get("permission")), "READ_WRITE");
                    predicates.add(cb.or(canEditTrue, permRw));
                } else if ("VIEW".equals(perm)) {
                    Predicate canEditFalse = cb.or(cb.isNull(root.get("canEdit")), cb.isFalse(root.get("canEdit")));
                    Predicate permRead = cb.notEqual(cb.upper(root.get("permission")), "READ_WRITE");
                    predicates.add(cb.and(canEditFalse, permRead));
                }
            }

            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<CredentialShare> pageResult = credentialShareRepository.findAll(spec, pageable);

        // Pre-fetch user map for fallbacks if full name was not populated on legacy shares
        Map<String, String> userFullNameMap = new HashMap<>();
        List<CredentialSharingActivityDto> dtoList = pageResult.getContent().stream()
                .map(share -> toDto(share, now, userFullNameMap))
                .collect(Collectors.toList());

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("content", dtoList);
        response.put("page", pageResult.getNumber());
        response.put("size", pageResult.getSize());
        response.put("totalElements", pageResult.getTotalElements());
        response.put("totalPages", pageResult.getTotalPages());
        response.put("first", pageResult.isFirst());
        response.put("last", pageResult.isLast());

        return response;
    }

    private CredentialSharingActivityDto toDto(CredentialShare share, LocalDateTime now, Map<String, String> userFullNameMap) {
        // Resolve Shared By name
        String sharedBy = share.getOwnerFullName();
        if (sharedBy == null || sharedBy.trim().isEmpty()) {
            sharedBy = resolveFullName(share.getOwnerUserId(), share.getOwnerUsername(), userFullNameMap);
        }

        // Resolve Shared With name
        String sharedWith = share.getRecipientFullName();
        if (sharedWith == null || sharedWith.trim().isEmpty()) {
            sharedWith = resolveFullName(share.getRecipientUserId(), share.getRecipientUsername(), userFullNameMap);
        }

        // Calculate dynamic real-time status
        String calculatedStatus;
        if ("REVOKED".equalsIgnoreCase(share.getStatus()) || share.getRevokedAt() != null) {
            calculatedStatus = "Revoked";
        } else if ("EXPIRED".equalsIgnoreCase(share.getStatus()) ||
                (share.getExpiresAt() != null && share.getExpiresAt().isBefore(now))) {
            calculatedStatus = "Expired";
        } else {
            calculatedStatus = "Active";
        }

        // Permission: "Edit" or "View"
        boolean isEdit = Boolean.TRUE.equals(share.getCanEdit()) || "READ_WRITE".equalsIgnoreCase(share.getPermission());
        String permission = isEdit ? "Edit" : "View";

        return new CredentialSharingActivityDto(
                share.getId(),
                sharedBy,
                share.getOwnerUsername(),
                sharedWith,
                share.getRecipientUsername(),
                share.getCredentialTitle(),
                share.getCategoryName(),
                permission,
                share.getSharedAt(),
                calculatedStatus,
                share.getExpiresAt(),
                share.getRevokedAt()
        );
    }

    private String resolveFullName(String userId, String fallbackUsername, Map<String, String> cache) {
        if (userId != null) {
            if (cache.containsKey(userId)) {
                return cache.get(userId);
            }
            Optional<User> uOpt = userRepository.findById(userId);
            if (uOpt.isPresent() && uOpt.get().getFullName() != null && !uOpt.get().getFullName().isBlank()) {
                String name = uOpt.get().getFullName();
                cache.put(userId, name);
                return name;
            }
        }
        return (fallbackUsername != null && !fallbackUsername.isBlank()) ? fallbackUsername : "—";
    }
}
