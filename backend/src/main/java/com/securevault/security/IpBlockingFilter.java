package com.securevault.security;

import com.securevault.service.IpBlockingService;
import com.securevault.util.IpAddressUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class IpBlockingFilter extends OncePerRequestFilter {

    private final IpBlockingService ipBlockingService;

    @Value("${app.security.trusted-proxies:127.0.0.1,::1,0:0:0:0:0:0:0:1}")
    private String trustedProxies;

    public IpBlockingFilter(IpBlockingService ipBlockingService) {
        this.ipBlockingService = ipBlockingService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String clientIp = IpAddressUtils.getClientIp(request, trustedProxies);

        if (clientIp != null && ipBlockingService.isIpBlocked(clientIp)) {
            String safeIp = clientIp.replaceAll("[^0-9a-fA-F:.]", "");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json");
            response.getWriter().write(
                    "{\"success\":false,\"error\":\"IP_BLOCKED\",\"message\":\"Access Denied: Your IP address (" + safeIp + ") has been blocked by administrator due to suspicious security activities.\"}"
            );
            return;
        }

        filterChain.doFilter(request, response);
    }
}
