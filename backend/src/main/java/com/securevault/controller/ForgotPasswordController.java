package com.securevault.controller;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.forgotpassword.ForgotPasswordResetRequest;
import com.securevault.dto.forgotpassword.ForgotPasswordVerifyRequest;
import com.securevault.service.AccountRecoveryService;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Public endpoints for Account Recovery & Password Reset using Account Recovery Key.
 * Permitted without authentication under /api/auth/**.
 */
@RestController
@RequestMapping("/api/auth/forgot-password")
public class ForgotPasswordController {

    private final AccountRecoveryService accountRecoveryService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public ForgotPasswordController(AccountRecoveryService accountRecoveryService) {
        this.accountRecoveryService = accountRecoveryService;
    }

    /**
     * Step 1 & 2: Verify username/email and Account Recovery Key.
     * Issues a single-use reset token if verification succeeds.
     */
    @PostMapping("/verify")
    public ResponseEntity<Map<String, Object>> verifyRecoveryKey(
            @Valid @RequestBody ForgotPasswordVerifyRequest request,
            HttpServletRequest httpRequest) {
        String clientIp = IpAddressUtils.getClientIp(httpRequest, trustedProxies);
        Map<String, Object> result = accountRecoveryService.verifyRecoveryKey(request, clientIp);
        return ResponseEntity.ok(result);
    }

    /**
     * Step 3: Reset password with verified reset token.
     */
    @PostMapping("/reset")
    public ResponseEntity<ApiResponse> resetPassword(
            @Valid @RequestBody ForgotPasswordResetRequest request,
            HttpServletRequest httpRequest) {
        String clientIp = IpAddressUtils.getClientIp(httpRequest, trustedProxies);
        ApiResponse response = accountRecoveryService.resetPassword(request, clientIp);
        return ResponseEntity.ok(response);
    }
}
