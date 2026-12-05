package com.securevault.service.breach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Nightly cron scheduler for full breach monitoring scans across all stored credentials.
 * Schedule is read from hibp.scan.cron configuration / environment variable.
 */
@Component
@ConditionalOnProperty(name = "hibp.scheduler.enabled", havingValue = "true", matchIfMissing = true)
public class BreachScanScheduler {

    private static final Logger log = LoggerFactory.getLogger(BreachScanScheduler.class);

    private final BreachMonitoringService breachMonitoringService;

    public BreachScanScheduler(BreachMonitoringService breachMonitoringService) {
        this.breachMonitoringService = breachMonitoringService;
    }

    @Scheduled(cron = "${hibp.scan.cron:0 0 2 * * *}")
    public void runNightlyBreachScan() {
        log.info("Starting scheduled nightly breach monitoring scan...");
        try {
            breachMonitoringService.runFullScan("SCHEDULED_NIGHTLY", "SYSTEM");
        } catch (Exception ex) {
            log.warn("Scheduled nightly breach scan encountered an error: {}", ex.getMessage());
        }
    }
}
