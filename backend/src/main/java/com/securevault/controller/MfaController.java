package com.securevault.controller;

import com.securevault.dto.*;
import com.securevault.service.AuthService;
import com.securevault.service.MfaService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping
public class MfaController {

    private final MfaService mfaService;
    private final AuthService authService;

    public MfaController(MfaService mfaService, AuthService authService) {
        this.mfaService = mfaService;
        this.authService = authService;
    }

    private String resolveUserId(String authHeader) {
        try {
            String userId = com.securevault.security.SecurityUtils.getCurrentUserId();
            if (userId != null && !userId.isBlank()) {
                return userId;
            }
        } catch (Exception ignored) {}

        if (authHeader != null && !authHeader.isBlank()) {
            try {
                UserDto user = authService.getUserByToken(authHeader);
                if (user != null) {
                    return user.getId();
                }
            } catch (Exception ignored) {}
        }
        return null;
    }

    /**
     * Public Step 2 Login Verification: verifies 6-digit TOTP or one-time recovery code using the temporary challenge token.
     */
    @PostMapping("/api/auth/mfa/verify")
    public ResponseEntity<AuthResponse> verifyMfaLogin(@Valid @RequestBody MfaVerifyRequest request) {
        AuthResponse response = mfaService.verifyLoginMfa(request);
        return ResponseEntity.ok(response);
    }

    /**
     * Authenticated endpoint: check user 2FA status and count of unused recovery codes.
     */
    @GetMapping("/api/user/mfa/status")
    public ResponseEntity<MfaStatusResponse> getMfaStatus(@RequestHeader(value = "Authorization", required = false) String token) {
        String userId = resolveUserId(token);
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        MfaStatusResponse response = mfaService.getStatus(userId);
        return ResponseEntity.ok(response);
    }

    /**
     * Authenticated Step 1 Enrollment: verify password and generate secret, provisioning URI, and QR code.
     */
    @PostMapping("/api/user/mfa/setup")
    public ResponseEntity<MfaSetupResponse> setupMfa(
            @RequestHeader(value = "Authorization", required = false) String token,
            @RequestBody Map<String, String> request) {
        String userId = resolveUserId(token);
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        String currentPassword = request.get("currentPassword");
        if (currentPassword == null || currentPassword.isBlank()) {
            throw new IllegalArgumentException("Current password is required to set up 2FA.");
        }
        MfaSetupResponse response = mfaService.setupMfa(userId, currentPassword);
        return ResponseEntity.ok(response);
    }

    /**
     * Authenticated Step 2 Enrollment: verify password & 6-digit TOTP code, enable 2FA, generate initial recovery codes.
     */
    @PostMapping("/api/user/mfa/enable")
    public ResponseEntity<MfaRecoveryCodesResponse> enableMfa(
            @RequestHeader(value = "Authorization", required = false) String token,
            @Valid @RequestBody MfaEnableRequest request) {
        String userId = resolveUserId(token);
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        MfaRecoveryCodesResponse response = mfaService.enableMfa(userId, request);
        return ResponseEntity.ok(response);
    }

    /**
     * Authenticated Disable 2FA: requires current password + 6-digit TOTP or unused recovery code.
     */
    @PostMapping("/api/user/mfa/disable")
    public ResponseEntity<ApiResponse> disableMfa(
            @RequestHeader(value = "Authorization", required = false) String token,
            @Valid @RequestBody MfaDisableRequest request) {
        String userId = resolveUserId(token);
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        ApiResponse response = mfaService.disableMfa(userId, request);
        return ResponseEntity.ok(response);
    }

    /**
     * Authenticated Regenerate Recovery Codes: requires password + valid TOTP code. Invalidates old codes.
     */
    @PostMapping("/api/user/mfa/recovery-codes/regenerate")
    public ResponseEntity<MfaRecoveryCodesResponse> regenerateRecoveryCodes(
            @RequestHeader(value = "Authorization", required = false) String token,
            @Valid @RequestBody MfaRegenerateCodesRequest request) {
        String userId = resolveUserId(token);
        if (userId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        MfaRecoveryCodesResponse response = mfaService.regenerateRecoveryCodes(userId, request);
        return ResponseEntity.ok(response);
    }
}
