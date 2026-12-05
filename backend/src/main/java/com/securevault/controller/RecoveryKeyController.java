package com.securevault.controller;

import com.securevault.dto.forgotpassword.GenerateRecoveryKeyRequest;
import com.securevault.dto.forgotpassword.GenerateRecoveryKeyResponse;
import com.securevault.dto.forgotpassword.RecoveryKeyStatusResponse;
import com.securevault.security.SecurityUtils;
import com.securevault.service.AccountRecoveryService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Authenticated endpoints for viewing Account Recovery Key status
 * and generating/regenerating Account Recovery Keys from Settings.
 */
@RestController
@RequestMapping("/api/user/recovery-key")
public class RecoveryKeyController {

    private final AccountRecoveryService accountRecoveryService;

    public RecoveryKeyController(AccountRecoveryService accountRecoveryService) {
        this.accountRecoveryService = accountRecoveryService;
    }

    /**
     * Retrieves the current user's Account Recovery Key status.
     */
    @GetMapping("/status")
    public ResponseEntity<RecoveryKeyStatusResponse> getStatus() {
        String userId = SecurityUtils.getCurrentUserId();
        RecoveryKeyStatusResponse status = accountRecoveryService.getStatus(userId);
        return ResponseEntity.ok(status);
    }

    /**
     * Generates a new Account Recovery Key for the authenticated user,
     * requiring current password verification.
     */
    @PostMapping("/generate")
    public ResponseEntity<GenerateRecoveryKeyResponse> generateKey(
            @Valid @RequestBody GenerateRecoveryKeyRequest request) {
        String userId = SecurityUtils.getCurrentUserId();
        GenerateRecoveryKeyResponse response = accountRecoveryService.regenerateKey(userId, request.getCurrentPassword());
        return ResponseEntity.ok(response);
    }
}
