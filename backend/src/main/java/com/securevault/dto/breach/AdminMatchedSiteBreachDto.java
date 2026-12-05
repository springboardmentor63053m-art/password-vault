package com.securevault.dto.breach;

import java.time.LocalDate;
import java.time.LocalDateTime;

/**
 * Privacy-safe admin DTO listing breaches matching stored credential sites (aggregates only).
 * Never exposes credential URLs, titles, usernames, passwords, or hashes.
 */
public class AdminMatchedSiteBreachDto {
    private String breachName;
    private LocalDate breachDate;
    private Long pwnCount;
    private LocalDateTime addedDate;
    private long matchedCredentialsCount;

    public String getBreachName() { return breachName; }
    public void setBreachName(String breachName) { this.breachName = breachName; }

    public LocalDate getBreachDate() { return breachDate; }
    public void setBreachDate(LocalDate breachDate) { this.breachDate = breachDate; }

    public Long getPwnCount() { return pwnCount; }
    public void setPwnCount(Long pwnCount) { this.pwnCount = pwnCount; }

    public LocalDateTime getAddedDate() { return addedDate; }
    public void setAddedDate(LocalDateTime addedDate) { this.addedDate = addedDate; }

    public long getMatchedCredentialsCount() { return matchedCredentialsCount; }
    public void setMatchedCredentialsCount(long matchedCredentialsCount) { this.matchedCredentialsCount = matchedCredentialsCount; }
}
