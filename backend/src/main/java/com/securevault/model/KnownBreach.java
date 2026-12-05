package com.securevault.model;

import jakarta.persistence.*;
import java.time.LocalDate;
import java.time.LocalDateTime;

/**
 * Daily-cached record from HIBP /api/v3/breaches used for domain matching.
 */
@Entity
@Table(name = "known_breaches")
public class KnownBreach {

    @Id
    @Column(name = "breach_name", length = 150, nullable = false)
    private String breachName;

    @Column(name = "domain", length = 255)
    private String domain;

    @Column(name = "breach_date")
    private LocalDate breachDate;

    @Column(name = "pwn_count")
    private Long pwnCount = 0L;

    @Column(name = "added_date")
    private LocalDateTime addedDate;

    @Column(name = "synced_at", nullable = false)
    private LocalDateTime syncedAt;

    public KnownBreach() {
    }

    @PrePersist
    @PreUpdate
    protected void onSave() {
        if (this.syncedAt == null) {
            this.syncedAt = LocalDateTime.now();
        }
        if (this.pwnCount == null) {
            this.pwnCount = 0L;
        }
    }

    public String getBreachName() {
        return breachName;
    }

    public void setBreachName(String breachName) {
        this.breachName = breachName;
    }

    public String getDomain() {
        return domain;
    }

    public void setDomain(String domain) {
        this.domain = domain;
    }

    public LocalDate getBreachDate() {
        return breachDate;
    }

    public void setBreachDate(LocalDate breachDate) {
        this.breachDate = breachDate;
    }

    public Long getPwnCount() {
        return pwnCount;
    }

    public void setPwnCount(Long pwnCount) {
        this.pwnCount = pwnCount;
    }

    public LocalDateTime getAddedDate() {
        return addedDate;
    }

    public void setAddedDate(LocalDateTime addedDate) {
        this.addedDate = addedDate;
    }

    public LocalDateTime getSyncedAt() {
        return syncedAt;
    }

    public void setSyncedAt(LocalDateTime syncedAt) {
        this.syncedAt = syncedAt;
    }
}
