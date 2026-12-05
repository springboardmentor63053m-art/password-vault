package com.securevault.security;

import com.securevault.model.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.Collections;

public class UserPrincipal implements UserDetails {

    private final String id;
    private final String email;
    private final String username;
    private final String fullName;
    private final String password;
    private final String role;
    private final boolean isActive;
    private final Collection<? extends GrantedAuthority> authorities;

    public UserPrincipal(String id, String email, String username, String password, String role, boolean isActive) {
        this(id, email, username, username, password, role, isActive);
    }

    public UserPrincipal(String id, String email, String username, String fullName, String password, String role, boolean isActive) {
        this.id = id;
        this.email = email;
        this.username = username;
        this.fullName = fullName;
        this.password = password;
        this.role = role != null ? role.toUpperCase() : "USER";
        this.isActive = isActive;
        if ("ADMIN".equalsIgnoreCase(this.role)) {
            this.authorities = java.util.Arrays.asList(
                    new SimpleGrantedAuthority("ROLE_ADMIN"),
                    new SimpleGrantedAuthority("ROLE_USER")
            );
        } else {
            this.authorities = java.util.Collections.singletonList(new SimpleGrantedAuthority("ROLE_USER"));
        }
    }

    public static UserPrincipal create(User user) {
        String role = user.getRole();
        if (role != null && "ADMIN".equalsIgnoreCase(role)) {
            role = "ADMIN";
        } else {
            role = "USER";
        }
        return new UserPrincipal(
                user.getId(),
                user.getEmail(),
                user.getUsername(),
                user.getFullName(),
                user.getPassword(),
                role,
                user.getIsActive() != null ? user.getIsActive() : true
        );
    }

    public String getId() {
        return id;
    }

    public String getFullName() {
        return fullName;
    }

    public String getEmail() {
        return email;
    }

    public String getRole() {
        return role;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return isActive;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return isActive;
    }
}
