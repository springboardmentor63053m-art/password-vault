package com.securevault.service.breach;

import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Listens for credential save/password-change events AFTER transaction commit
 * and triggers breach verification asynchronously so HIBP latency or outage never
 * fails credential persistence.
 */
@Component
public class BreachEventListener {

    private final BreachMonitoringService breachMonitoringService;

    public BreachEventListener(BreachMonitoringService breachMonitoringService) {
        this.breachMonitoringService = breachMonitoringService;
    }

    @Async("breachMonitorExecutor")
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onCredentialChanged(CredentialChangedForBreachCheckEvent event) {
        breachMonitoringService.checkSingleCredentialSafe(
                event.getCredentialId(),
                event.getTriggerType(),
                event.getUserId()
        );
    }
}
