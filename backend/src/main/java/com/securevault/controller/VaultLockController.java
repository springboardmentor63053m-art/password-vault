package com.securevault.controller;

import com.securevault.security.SecurityUtils;
import com.securevault.service.VaultLockService;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/vault")
public class VaultLockController {

    private final VaultLockService vaultLockService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public VaultLockController(VaultLockService vaultLockService) {
        this.vaultLockService = vaultLockService;
    }

    /**
     * POST /api/vault/lock
     * Manually locks the vault for the authenticated user.
     */
    @PostMapping("/lock")
    public ResponseEntity<Map<String, Object>> lockVault(HttpServletRequest request) {
        String userId = SecurityUtils.getCurrentUserId();
        String clientIp = getClientIp(request);
        vaultLockService.lockVault(userId, clientIp);
        return ResponseEntity.ok(Map.of(
                "locked", true,
                "message", "Vault has been successfully locked."
        ));
    }

    /**
     * POST /api/vault/unlock
     * Re-authenticates the user with their master account password to unlock the vault.
     */
    @PostMapping("/unlock")
    public ResponseEntity<Map<String, Object>> unlockVault(
            @RequestBody Map<String, String> body,
            HttpServletRequest request) {
        String userId = SecurityUtils.getCurrentUserId();
        String password = body.get("password");
        if (password == null || password.trim().isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "unlocked", false,
                    "message", "Password is required to unlock the vault."
            ));
        }

        String clientIp = getClientIp(request);
        boolean success = vaultLockService.unlockVault(userId, password.trim(), clientIp);
        if (!success) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of(
                    "unlocked", false,
                    "message", "Incorrect password. Re-authentication required to unlock."
            ));
        }

        return ResponseEntity.ok(Map.of(
                "unlocked", true,
                "message", "Vault unlocked successfully."
        ));
    }

    /**
     * GET /api/vault/lock-status
     * Returns current lock state and remaining inactivity seconds.
     */
    @GetMapping({"/lock-status", "/status"})
    public ResponseEntity<Map<String, Object>> getLockStatus() {
        String userId = SecurityUtils.getCurrentUserId();
        boolean locked = vaultLockService.isLocked(userId);
        long remaining = vaultLockService.getRemainingSeconds(userId);
        return ResponseEntity.ok(Map.of(
                "isLocked", locked,
                "remainingSeconds", remaining
        ));
    }

    /**
     * GET /api/vault/settings
     * Returns current vault protection settings: autoLockMinutes, isLocked, remainingSeconds.
     */
    @GetMapping("/settings")
    public ResponseEntity<Map<String, Object>> getVaultSettings() {
        String userId = SecurityUtils.getCurrentUserId();
        boolean locked = vaultLockService.isLocked(userId);
        long remaining = vaultLockService.getRemainingSeconds(userId);
        int autoLockMinutes = vaultLockService.getAutoLockMinutes(userId);
        return ResponseEntity.ok(Map.of(
                "autoLockMinutes", autoLockMinutes,
                "isLocked", locked,
                "remainingSeconds", remaining
        ));
    }

    /**
     * PUT /api/vault/settings
     * Updates user's auto-lock timeout preference (5, 10, 15, or 30 minutes).
     */
    @PutMapping("/settings")
    public ResponseEntity<Map<String, Object>> updateVaultSettings(@RequestBody Map<String, Object> body) {
        String userId = SecurityUtils.getCurrentUserId();
        Object minsObj = body.get("autoLockMinutes");
        if (minsObj == null) {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "message", "autoLockMinutes is required."
            ));
        }
        int minutes = minsObj instanceof Number ? ((Number) minsObj).intValue() : Integer.parseInt(minsObj.toString());
        vaultLockService.setAutoLockMinutes(userId, minutes);
        return ResponseEntity.ok(Map.of(
                "success", true,
                "autoLockMinutes", minutes,
                "message", "Vault auto-lock preference updated to " + minutes + " minutes."
        ));
    }

    /**
     * POST /api/vault/touch
     * Updates activity timestamp while vault is unlocked.
     */
    @PostMapping("/touch")
    public ResponseEntity<Map<String, Object>> touchActivity() {
        String userId = SecurityUtils.getCurrentUserId();
        boolean locked = vaultLockService.isLocked(userId);
        if (!locked) {
            vaultLockService.touchActivity(userId);
        }
        return ResponseEntity.ok(Map.of(
                "touched", !locked,
                "isLocked", locked
        ));
    }

    private String getClientIp(HttpServletRequest request) {
        return IpAddressUtils.getClientIp(request, trustedProxies);
    }
}
