package com.securevault.repository;

import com.securevault.model.EmailBreachStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface EmailBreachStatusRepository extends JpaRepository<EmailBreachStatus, String> {
    List<EmailBreachStatus> findByUserId(String userId);
    List<EmailBreachStatus> findByCaseStatus(String caseStatus);
    List<EmailBreachStatus> findByCaseStatusIn(List<String> statuses);
    long countByCaseStatus(String caseStatus);
}
