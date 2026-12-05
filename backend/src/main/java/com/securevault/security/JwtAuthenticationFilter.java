package com.securevault.security;

import com.securevault.model.User;
import com.securevault.model.UserSession;
import com.securevault.repository.SessionRepository;
import com.securevault.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Optional;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtUtils jwtUtils;
    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;

    public JwtAuthenticationFilter(JwtUtils jwtUtils, UserRepository userRepository, SessionRepository sessionRepository) {
        this.jwtUtils = jwtUtils;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            String jwt = parseJwt(request);
            if (jwt != null && !jwt.startsWith("mfa_") && jwtUtils.validateToken(jwt)) {
                Long sessionId = jwtUtils.getSessionIdFromToken(jwt);
                if (sessionId != null) {
                    Optional<UserSession> sessionOpt = sessionRepository.findById(sessionId);
                    if (sessionOpt.isEmpty() || sessionOpt.get().getRevokedAt() != null ||
                            (sessionOpt.get().getExpiresAt() != null && sessionOpt.get().getExpiresAt().isBefore(LocalDateTime.now()))) {
                        // Session revoked, deleted, or expired on server
                        SecurityContextHolder.clearContext();
                        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                        response.setContentType("application/json");
                        response.getWriter().write("{\"error\": \"Session has been revoked or expired. Please sign in again.\"}");
                        return;
                    }

                    // Touch session last active time
                    UserSession sess = sessionOpt.get();
                    LocalDateTime last = sess.getLastActiveAt();
                    if (last == null || last.isBefore(LocalDateTime.now().minusSeconds(30))) {
                        sess.setLastActiveAt(LocalDateTime.now());
                        sessionRepository.save(sess);
                    }
                }

                String email = jwtUtils.getEmailFromToken(jwt);
                String tokenUserId = jwtUtils.getUserIdFromToken(jwt);

                User user = null;
                if (tokenUserId != null) {
                    user = userRepository.findById(tokenUserId).orElse(null);
                }
                if (user == null && email != null) {
                    user = userRepository.findByEmail(email)
                            .or(() -> userRepository.findByUsername(email))
                            .orElse(null);
                }
                if (user == null) {
                    String username = jwtUtils.getUsernameFromToken(jwt);
                    if (username != null) {
                        user = userRepository.findByUsername(username)
                                .or(() -> userRepository.findByEmail(username))
                                .orElse(null);
                    }
                }

                if (user != null && Boolean.TRUE.equals(user.getIsActive())) {
                    UserPrincipal principal = UserPrincipal.create(user);
                    UsernamePasswordAuthenticationToken authentication =
                            new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
                    authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            }
        } catch (Exception ex) {
            logger.error("Could not set user authentication in security context", ex);
        }

        filterChain.doFilter(request, response);
    }

    private String parseJwt(HttpServletRequest request) {
        String headerAuth = request.getHeader("Authorization");
        if (StringUtils.hasText(headerAuth) && headerAuth.startsWith("Bearer ")) {
            return headerAuth.substring(7);
        }
        return null;
    }
}
