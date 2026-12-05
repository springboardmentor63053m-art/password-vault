package com.securevault.repository;

import com.securevault.model.CredentialBreachStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;

@Repository
public interface CredentialBreachStatusRepository extends JpaRepository<CredentialBreachStatus, String> {

    List<CredentialBreachStatus> findByCredentialIdIn(Collection<String> credentialIds);

    long countByCompromisedTrue();

    List<CredentialBreachStatus> findByCompromisedTrue();

    List<CredentialBreachStatus> findByCaseStatusIn(Collection<String> statuses);

    List<CredentialBreachStatus> findByLastErrorIsNotNull();

    long countByLastErrorIsNotNull();

    long countByCaseStatus(String caseStatus);

    long countByCompromisedTrueAndNotifiedAtIsNull();

    long countByCompromisedTrueAndNotifiedAtIsNotNull();

    @Query("SELECT COUNT(DISTINCT c.userId) FROM CredentialBreachStatus s, Credential c " +
           "WHERE s.credentialId = c.id AND s.compromised = true")
    long countDistinctAffectedUsers();

    @Query("SELECT s.siteBreachName, COUNT(s) FROM CredentialBreachStatus s " +
           "WHERE s.compromised = true AND s.siteBreachName IS NOT NULL " +
           "GROUP BY s.siteBreachName ORDER BY COUNT(s) DESC")
    List<Object[]> countMatchedCredentialsBySiteBreach();
}
