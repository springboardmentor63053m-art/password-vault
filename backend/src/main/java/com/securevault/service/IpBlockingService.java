package com.securevault.service;

import com.securevault.model.AuditLog;
import com.securevault.model.BlockedIp;
import com.securevault.model.SecurityAlert;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.BlockedIpRepository;
import com.securevault.repository.SecurityAlertRepository;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class IpBlockingService {

    private static final Logger logger = LoggerFactory.getLogger(IpBlockingService.class);

    private final BlockedIpRepository blockedIpRepository;
    private final AuditLogRepository auditLogRepository;
    private final SecurityAlertRepository securityAlertRepository;

    // High-performance in-memory cache for O(1) filter checks on every HTTP request
    private final Set<String> blockedIpsCache = ConcurrentHashMap.newKeySet();

    public IpBlockingService(BlockedIpRepository blockedIpRepository,
                             AuditLogRepository auditLogRepository,
                             SecurityAlertRepository securityAlertRepository) {
        this.blockedIpRepository = blockedIpRepository;
        this.auditLogRepository = auditLogRepository;
        this.securityAlertRepository = securityAlertRepository;
    }

    @PostConstruct
    public void init() {
        try {
            List<BlockedIp> activeBlocks = blockedIpRepository.findByIsActiveTrue();
            for (BlockedIp b : activeBlocks) {
                if (b.getIpAddress() != null && !b.getIpAddress().isBlank()) {
                    blockedIpsCache.add(b.getIpAddress().trim());
                }
            }
            logger.info("IpBlockingService initialized with {} active blocked IPs", blockedIpsCache.size());
        } catch (Exception e) {
            logger.warn("Could not pre-load blocked IPs on startup: {}", e.getMessage());
        }
    }

    /**
     * Ultra-fast sub-millisecond check used by IpBlockingFilter.
     */
    public boolean isIpBlocked(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String cleanIp = ip.trim();
        // Disallow blocking localhost / loopback to prevent admin lockout
        if (isLoopback(cleanIp)) return false;
        return blockedIpsCache.contains(cleanIp);
    }

    public boolean isLoopback(String ip) {
        return com.securevault.util.IpAddressUtils.isLoopbackIp(ip);
    }

    @Transactional
    public synchronized BlockedIp blockIp(String ipAddress, String reason, String adminUsername) {
        if (ipAddress == null || ipAddress.isBlank()) {
            throw new IllegalArgumentException("IP address cannot be blank.");
        }
        String cleanIp = ipAddress.trim();

        if (isLoopback(cleanIp)) {
            throw new IllegalArgumentException("Loopback and localhost IP addresses (" + cleanIp + ") cannot be blocked to prevent administrator self-lockout.");
        }

        String actualAdmin = (adminUsername != null && !adminUsername.isBlank()) ? adminUsername : "admin";
        String actualReason = (reason != null && !reason.isBlank()) ? reason.trim() : "Flagged for anomalous security threats";

        BlockedIp blockedIp = blockedIpRepository.findByIpAddress(cleanIp).orElse(null);
        if (blockedIp == null) {
            blockedIp = new BlockedIp(cleanIp, actualReason, actualAdmin);
        } else {
            blockedIp.setIsActive(true);
            blockedIp.setReason(actualReason);
            blockedIp.setBlockedBy(actualAdmin);
            blockedIp.setBlockedAt(LocalDateTime.now());
            blockedIp.setUnblockedAt(null);
            blockedIp.setUnblockedBy(null);
        }

        BlockedIp saved = blockedIpRepository.save(blockedIp);
        blockedIpsCache.add(cleanIp);

        // Record audit history
        try {
            AuditLog auditLog = new AuditLog();
            auditLog.setUserId(null);
            auditLog.setUsername(actualAdmin);
            auditLog.setAction("IP_BLOCKED");
            auditLog.setResourceType("SECURITY_PERIMETER");
            auditLog.setResourceId(cleanIp);
            auditLog.setIpAddress(cleanIp);
            auditLog.setStatus("SUCCESS");
            auditLog.setDetails("IP address " + cleanIp + " permanently blocked by @" + actualAdmin + ". Reason: " + actualReason);
            auditLogRepository.save(auditLog);
        } catch (Exception e) {
            logger.warn("Could not save audit log for IP_BLOCKED: {}", e.getMessage());
        }

        // Update any existing active alerts for this IP
        try {
            List<SecurityAlert> alerts = securityAlertRepository.findAll();
            for (SecurityAlert a : alerts) {
                if (cleanIp.equalsIgnoreCase(a.getOriginIp())) {
                    a.setActionTaken("IP (" + cleanIp + ") Blocked at Perimeter");
                    securityAlertRepository.save(a);
                }
            }
        } catch (Exception ignored) {}

        logger.info("IP address {} successfully blocked by {}", cleanIp, actualAdmin);
        return saved;
    }

    @Transactional
    public synchronized boolean unblockIp(String ipAddress, String adminUsername) {
        if (ipAddress == null || ipAddress.isBlank()) {
            throw new IllegalArgumentException("IP address cannot be blank.");
        }
        String cleanIp = ipAddress.trim();
        String actualAdmin = (adminUsername != null && !adminUsername.isBlank()) ? adminUsername : "admin";

        BlockedIp blockedIp = blockedIpRepository.findByIpAddress(cleanIp).orElse(null);
        if (blockedIp == null || !Boolean.TRUE.equals(blockedIp.getIsActive())) {
            blockedIpsCache.remove(cleanIp);
            return false;
        }

        blockedIp.setIsActive(false);
        blockedIp.setUnblockedAt(LocalDateTime.now());
        blockedIp.setUnblockedBy(actualAdmin);
        blockedIpRepository.save(blockedIp);
        blockedIpsCache.remove(cleanIp);

        // Record audit history
        try {
            AuditLog auditLog = new AuditLog();
            auditLog.setUserId(null);
            auditLog.setUsername(actualAdmin);
            auditLog.setAction("IP_UNBLOCKED");
            auditLog.setResourceType("SECURITY_PERIMETER");
            auditLog.setResourceId(cleanIp);
            auditLog.setIpAddress(cleanIp);
            auditLog.setStatus("SUCCESS");
            auditLog.setDetails("IP address " + cleanIp + " unblocked by @" + actualAdmin + ". Perimeter access restored.");
            auditLogRepository.save(auditLog);
        } catch (Exception e) {
            logger.warn("Could not save audit log for IP_UNBLOCKED: {}", e.getMessage());
        }

        logger.info("IP address {} successfully unblocked by {}", cleanIp, actualAdmin);
        return true;
    }

    public Map<String, BlockedIp> getActiveBlockedIpsMap() {
        Map<String, BlockedIp> map = new HashMap<>();
        try {
            List<BlockedIp> list = blockedIpRepository.findByIsActiveTrue();
            for (BlockedIp b : list) {
                if (b.getIpAddress() != null) {
                    map.put(b.getIpAddress().trim(), b);
                }
            }
        } catch (Exception ignored) {}
        return map;
    }

    public BlockedIp getBlockedIpInfo(String ip) {
        if (ip == null || ip.isBlank()) return null;
        return blockedIpRepository.findByIpAddress(ip.trim()).orElse(null);
    }
}
