package com.securevault.controller;

import com.securevault.dto.*;
import com.securevault.service.CredentialService;
import com.securevault.service.CredentialShareService;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping({"/api/credentials", "/api/credentials/"})
public class CredentialController {

    private final CredentialService credentialService;
    private final CredentialShareService credentialShareService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public CredentialController(CredentialService credentialService,
                                CredentialShareService credentialShareService) {
        this.credentialService = credentialService;
        this.credentialShareService = credentialShareService;
    }

    /**
     * POST /api/credentials
     * Encrypts and saves a new credential using AES-256-GCM server-side encryption.
     * Authenticated user ID is obtained solely from the JWT security principal.
     */
    @PostMapping
    public ResponseEntity<CredentialCreateResponse> createCredential(
            @Valid @RequestBody CredentialCreateRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        CredentialCreateResponse response = credentialService.createCredential(request, clientIp);
        return new ResponseEntity<>(response, HttpStatus.CREATED);
    }

    /**
     * GET /api/credentials
     * Lists all credentials belonging to the authenticated user.
     */
    @GetMapping
    public ResponseEntity<List<CredentialResponseDto>> getCredentials(
            @RequestParam(required = false) String vaultId,
            @RequestParam(required = false) String folderId,
            @RequestParam(required = false) String category) {
        List<CredentialResponseDto> list = credentialService.getCredentialsForCurrentUser(vaultId, folderId, category);
        return ResponseEntity.ok(list);
    }

    /**
     * GET /api/credentials/{id}
     * Retrieves decrypted credential details for the authenticated owner with vault-lock check.
     */
    @GetMapping("/{id}")
    public ResponseEntity<CredentialResponseDto> getCredentialById(
            @PathVariable String id,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        CredentialResponseDto credential = credentialService.getCredentialById(id, clientIp);
        return ResponseEntity.ok(credential);
    }

    /**
     * POST /api/credentials/{id}/password?action=VIEW|COPY
     * On-demand password decryption with audit logging (PASSWORD_VIEWED / PASSWORD_COPIED) and vault-lock check.
     */
    @PostMapping("/{id}/password")
    public ResponseEntity<java.util.Map<String, String>> retrievePassword(
            @PathVariable String id,
            @RequestParam(required = false, defaultValue = "VIEW") String action,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        java.util.Map<String, String> result = credentialService.retrievePassword(id, action, clientIp);
        return ResponseEntity.ok(result);
    }

    /**
     * GET /api/credentials/{id}/password?action=VIEW|COPY
     * Alternative GET method for on-demand password retrieval.
     */
    @GetMapping("/{id}/password")
    public ResponseEntity<java.util.Map<String, String>> retrievePasswordGet(
            @PathVariable String id,
            @RequestParam(required = false, defaultValue = "VIEW") String action,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        java.util.Map<String, String> result = credentialService.retrievePassword(id, action, clientIp);
        return ResponseEntity.ok(result);
    }

    /**
     * PUT /api/credentials/{id}
     * Updates an existing credential with AES-256-GCM encryption.
     */
    @PutMapping("/{id}")
    public ResponseEntity<CredentialResponseDto> updateCredential(
            @PathVariable String id,
            @Valid @RequestBody CredentialCreateRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        CredentialResponseDto response = credentialService.updateCredential(id, request, clientIp);
        return ResponseEntity.ok(response);
    }

    /**
     * DELETE /api/credentials/{id}
     * Permanently deletes a credential belonging to the authenticated user.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<ApiResponse> deleteCredential(
            @PathVariable String id,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialService.deleteCredential(id, clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Credential successfully removed from vault."));
    }

    /**
     * POST /api/credentials/{id}/trash
     * Records moving a credential to Trash in forensic audit logs.
     */
    @PostMapping("/{id}/trash")
    public ResponseEntity<ApiResponse> moveToTrash(
            @PathVariable String id,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialService.recordTrashAction(id, "TRASH", clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Credential moved to trash."));
    }

    /**
     * POST /api/credentials/{id}/restore
     * Records restoring a credential from Trash in forensic audit logs.
     */
    @PostMapping("/{id}/restore")
    public ResponseEntity<ApiResponse> restoreFromTrash(
            @PathVariable String id,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialService.recordTrashAction(id, "RESTORE", clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Credential restored from trash."));
    }

    /**
     * POST /api/credentials/{id}/audit
     * Explicit audit logging for client actions.
     */
    @PostMapping("/{id}/audit")
    public ResponseEntity<ApiResponse> recordAudit(
            @PathVariable String id,
            @RequestParam String action,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialService.recordAuditAction(id, action, clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Audit action recorded."));
    }

    /**
     * DELETE /api/credentials/{id}/tags?name=...
     * Removes a single tag association from a credential without deleting the credential.
     */
    @DeleteMapping("/{id}/tags")
    public ResponseEntity<CredentialResponseDto> removeTagFromCredential(
            @PathVariable String id,
            @RequestParam("name") String name,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        CredentialResponseDto updated = credentialService.removeTagFromCredential(id, name, clientIp);
        return ResponseEntity.ok(updated);
    }

    /**
     * PATCH /api/credentials/{id}/favorite
     * Toggles favorite status.
     */
    @PatchMapping("/{id}/favorite")
    public ResponseEntity<CredentialResponseDto> toggleFavorite(@PathVariable String id) {
        CredentialResponseDto updated = credentialService.toggleFavorite(id);
        return ResponseEntity.ok(updated);
    }

    /**
     * POST /api/credentials/{id}/share
     * Shares a credential owned by the authenticated user with another active registered user.
     */
    @PostMapping("/{id}/share")
    public ResponseEntity<CredentialShareDto> shareCredential(
            @PathVariable String id,
            @RequestBody ShareCreateRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        CredentialShareDto share = credentialShareService.shareCredential(id, request, clientIp);
        return new ResponseEntity<>(share, HttpStatus.CREATED);
    }

    /**
     * GET or POST /api/credentials/shares/validate-recipient
     * Validates that a recipient email belongs to an active registered SecureVault user.
     */
    @RequestMapping(value = "/shares/validate-recipient", method = {RequestMethod.GET, RequestMethod.POST})
    public ResponseEntity<Map<String, Object>> validateRecipient(
            @RequestParam(required = false) String query,
            @RequestBody(required = false) Map<String, String> body) {
        String q = (query != null && !query.isBlank())
                ? query
                : (body != null && body.get("query") != null ? body.get("query") : (body != null && body.get("recipient") != null ? body.get("recipient") : ""));
        return ResponseEntity.ok(credentialShareService.validateRecipient(q));
    }

    /**
     * GET /api/credentials/shares/with-me
     * Returns credentials shared with the authenticated user (metadata only, no secrets).
     */
    @GetMapping("/shares/with-me")
    public ResponseEntity<List<CredentialShareDto>> getSharesWithMe() {
        return ResponseEntity.ok(credentialShareService.getSharesWithMe());
    }

    /**
     * GET /api/credentials/shares/by-me
     * Returns credentials shared by the authenticated user to others (metadata only).
     */
    @GetMapping("/shares/by-me")
    public ResponseEntity<List<CredentialShareDto>> getSharesByMe() {
        return ResponseEntity.ok(credentialShareService.getSharesByMe());
    }

    /**
     * GET /api/credentials/shares/activity
     * Returns sharing activity history scoped to the authenticated user.
     */
    @GetMapping("/shares/activity")
    public ResponseEntity<List<Map<String, Object>>> getShareActivity() {
        return ResponseEntity.ok(credentialShareService.getMyShareActivity());
    }

    /**
     * GET /api/credentials/shares/{shareId}/credential
     * Retrieves decrypted details (excluding password) for an active share when permitted.
     */
    @GetMapping("/shares/{shareId}/credential")
    public ResponseEntity<CredentialResponseDto> getSharedCredentialDetails(
            @PathVariable String shareId,
            @RequestParam(defaultValue = "false") boolean forEdit,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.getSharedCredentialDetails(shareId, forEdit, clientIp));
    }

    /**
     * POST /api/credentials/shares/{shareId}/password
     * Retrieves and decrypts the shared password on-demand when permitted (VIEW or COPY) and active.
     */
    @PostMapping("/shares/{shareId}/password")
    public ResponseEntity<Map<String, String>> getSharedCredentialPassword(
            @PathVariable String shareId,
            @RequestParam(defaultValue = "VIEW") String action,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.getSharedCredentialPassword(shareId, action, clientIp));
    }

    /**
     * PUT /api/credentials/shares/{shareId}/credential
     * Edits the original credential record when Edit permission is granted and the share is active.
     */
    @PutMapping("/shares/{shareId}/credential")
    public ResponseEntity<CredentialResponseDto> updateSharedCredential(
            @PathVariable String shareId,
            @Valid @RequestBody CredentialCreateRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.updateSharedCredential(shareId, request, clientIp));
    }

    /**
     * PATCH /api/credentials/shares/{shareId}/permissions
     * Updates View / Copy / Edit permissions on an active share (owner only).
     */
    @PatchMapping("/shares/{shareId}/permissions")
    public ResponseEntity<CredentialShareDto> updateSharePermissions(
            @PathVariable String shareId,
            @RequestBody SharePermissionsUpdateRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.updateSharePermissions(shareId, request, clientIp));
    }

    /**
     * PATCH /api/credentials/shares/{shareId}/extend
     * Extends the expiry duration of an active share (owner only).
     */
    @PatchMapping("/shares/{shareId}/extend")
    public ResponseEntity<CredentialShareDto> extendShareExpiry(
            @PathVariable String shareId,
            @RequestBody ShareExtendRequest request,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.extendShareExpiry(shareId, request, clientIp));
    }

    /**
     * POST /api/credentials/shares/{shareId}/revoke
     * Immediately revokes a share (owner only) and records revocation state.
     */
    @PostMapping("/shares/{shareId}/revoke")
    public ResponseEntity<CredentialShareDto> revokeSharePost(
            @PathVariable String shareId,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        return ResponseEntity.ok(credentialShareService.revokeShare(shareId, clientIp));
    }

    /**
     * DELETE /api/credentials/shares/{shareId}
     * Deletes and permanently removes a credential share (owner only).
     */
    @DeleteMapping("/shares/{shareId}")
    public ResponseEntity<ApiResponse> deleteShare(
            @PathVariable String shareId,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialShareService.deleteShare(shareId, clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Credential share deleted successfully."));
    }

    /**
     * POST /api/credentials/shares/{shareId}/delete
     * Fallback alias for clients/environments that filter DELETE methods.
     */
    @PostMapping("/shares/{shareId}/delete")
    public ResponseEntity<ApiResponse> deleteSharePost(
            @PathVariable String shareId,
            HttpServletRequest httpServletRequest) {
        String clientIp = getClientIp(httpServletRequest);
        credentialShareService.deleteShare(shareId, clientIp);
        return ResponseEntity.ok(new ApiResponse(true, "Credential share deleted successfully."));
    }

    private String getClientIp(HttpServletRequest request) {
        return IpAddressUtils.getClientIp(request, trustedProxies);
    }
}
