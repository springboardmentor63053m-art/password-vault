package com.securevault.controller;

import com.securevault.dto.*;
import com.securevault.service.AuthService;
import com.securevault.util.IpAddressUtils;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final com.securevault.service.DeviceIdentifierService deviceIdentifierService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public AuthController(AuthService authService, com.securevault.service.DeviceIdentifierService deviceIdentifierService) {
        this.authService = authService;
        this.deviceIdentifierService = deviceIdentifierService;
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest request,
            jakarta.servlet.http.HttpServletRequest httpRequest,
            jakarta.servlet.http.HttpServletResponse httpResponse) {
        String clientIp = IpAddressUtils.getClientIp(httpRequest, trustedProxies);
        request.setClientIp(clientIp);

        // Resolve or generate persistent HttpOnly device cookie (re-uses existing cookie across logins)
        String deviceId = deviceIdentifierService.resolveOrGenerateDeviceId(httpRequest, httpResponse);
        if (request.getDeviceFingerprint() == null || request.getDeviceFingerprint().isBlank()) {
            request.setDeviceFingerprint(deviceId);
        }

        if (request.getUserAgent() == null || request.getUserAgent().isBlank()) {
            request.setUserAgent(httpRequest.getHeader("User-Agent"));
        }
        AuthResponse response = authService.login(request);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/me")
    public ResponseEntity<UserDto> getCurrentUser(@RequestHeader(value = "Authorization", required = false) String token) {
        UserDto user = authService.getUserByToken(token);
        return ResponseEntity.ok(user);
    }

    @PostMapping({"/refresh", "/refresh-token"})
    public ResponseEntity<AuthResponse> refreshToken(@RequestBody Map<String, String> body) {
        String refreshToken = body != null ? body.get("refreshToken") : null;
        AuthResponse response = authService.refreshToken(refreshToken);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse> logout(@RequestHeader(value = "Authorization", required = false) String token) {
        authService.logout(token);
        return ResponseEntity.ok(new ApiResponse(true, "Logged out successfully."));
    }

    @PostMapping("/change-password")
    public ResponseEntity<ApiResponse> changePassword(
            @RequestHeader(value = "Authorization", required = false) String token,
            @Valid @RequestBody ChangePasswordRequest request) {
        UserDto user = authService.getUserByToken(token);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new ApiResponse(false, "Authentication required to change password."));
        }
        ApiResponse response = authService.changePassword(user.getEmail(), request);
        return ResponseEntity.ok(response);
    }

    @PutMapping("/profile")
    public ResponseEntity<Map<String, Object>> updateProfile(
            @RequestHeader(value = "Authorization", required = false) String token,
            @Valid @RequestBody UpdateProfileRequest request) {
        UserDto user = authService.getUserByToken(token);
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("success", false, "message", "Authentication required to update profile."));
        }
        Map<String, Object> result = authService.updateCurrentUserProfile(
                user.getId(),
                request.getFullName(),
                request.getEmail(),
                request.getCurrentPassword()
        );
        return ResponseEntity.ok(result);
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> healthCheck() {
        return ResponseEntity.ok(Map.of(
                "status", "UP",
                "service", "SecureVault Backend",
                "version", "1.0.0"
        ));
    }
}
