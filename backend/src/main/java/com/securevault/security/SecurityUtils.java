package com.securevault.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

public final class SecurityUtils {

    private SecurityUtils() {
    }

    public static String getCurrentUserId() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new SecurityException("Unauthorized: Authentication is required to access credential resources.");
        }

        Object principal = auth.getPrincipal();
        if (principal instanceof UserPrincipal userPrincipal) {
            return userPrincipal.getId();
        }

        if (principal instanceof String principalStr && !"anonymousUser".equalsIgnoreCase(principalStr)) {
            return principalStr;
        }

        throw new SecurityException("Unauthorized: Valid JWT authentication principal not found.");
    }

    public static String getCurrentUsername() {
        UserPrincipal principal = getCurrentUserPrincipal();
        if (principal != null && principal.getUsername() != null) {
            return principal.getUsername();
        }
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getName() != null && !"anonymousUser".equalsIgnoreCase(auth.getName())) {
            return auth.getName();
        }
        return "admin";
    }

    public static String getCurrentFullName() {
        UserPrincipal principal = getCurrentUserPrincipal();
        if (principal != null && principal.getFullName() != null && !principal.getFullName().isBlank()) {
            return principal.getFullName();
        }
        return getCurrentUsername();
    }

    public static UserPrincipal getCurrentUserPrincipal() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof UserPrincipal userPrincipal) {
            return userPrincipal;
        }
        return null;
    }

    public static boolean isAdmin() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return false;
        }
        boolean hasAdminAuthority = auth.getAuthorities() != null && auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_ADMIN".equalsIgnoreCase(a.getAuthority()));
        if (hasAdminAuthority) {
            return true;
        }
        UserPrincipal principal = getCurrentUserPrincipal();
        return principal != null && "ADMIN".equalsIgnoreCase(principal.getRole());
    }

    public static void requireAdmin() {
        getCurrentUserId(); // ensures authenticated first
        if (!isAdmin()) {
            throw new SecurityException("Access Denied: Administrator role is required.");
        }
    }
}
