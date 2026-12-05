package com.securevault.repository;

import com.securevault.model.SecurityAlert;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, String>, JpaSpecificationExecutor<SecurityAlert> {
    Optional<SecurityAlert> findByAlertId(String alertId);
    boolean existsByAlertId(String alertId);
    List<SecurityAlert> findByInvestigationStatus(String status);
    List<SecurityAlert> findBySeverity(String severity);
    List<SecurityAlert> findByCreatedAtBetweenOrderByCreatedAtDesc(LocalDateTime start, LocalDateTime end);
    List<SecurityAlert> findAllByOrderByCreatedAtDesc();
    long countByInvestigationStatus(String status);
    long countByInvestigationStatusIn(Collection<String> statuses);
    long countBySeverity(String severity);

    boolean existsByRuleCodeAndTargetUserAndInvestigationStatusIn(String ruleCode, String targetUser, Collection<String> statuses);
    boolean existsByRuleCodeAndOriginIpAndInvestigationStatusIn(String ruleCode, String originIp, Collection<String> statuses);
    boolean existsByRuleCodeAndTargetUserAndCreatedAtAfter(String ruleCode, String targetUser, LocalDateTime after);
    Optional<SecurityAlert> findTopByRuleCodeAndTargetUserOrderByCreatedAtDesc(String ruleCode, String targetUser);
}
