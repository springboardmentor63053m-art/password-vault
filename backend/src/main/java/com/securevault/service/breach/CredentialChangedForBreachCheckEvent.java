package com.securevault.service.breach;

import org.springframework.context.ApplicationEvent;

/**
 * Domain event emitted when a credential is created or its password/URL is modified.
 * Consumed asynchronously after transaction commit so HIBP latency or outage never blocks saving.
 */
public class CredentialChangedForBreachCheckEvent extends ApplicationEvent {

    private final String credentialId;
    private final String userId;
    private final String triggerType;

    public CredentialChangedForBreachCheckEvent(Object source, String credentialId, String userId, String triggerType) {
        super(source);
        this.credentialId = credentialId;
        this.userId = userId;
        this.triggerType = triggerType;
    }

    public String getCredentialId() {
        return credentialId;
    }

    public String getUserId() {
        return userId;
    }

    public String getTriggerType() {
        return triggerType;
    }
}
