package com.securevault.repository;

import com.securevault.model.AuditLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, String>, JpaSpecificationExecutor<AuditLog> {
    List<AuditLog> findByUserIdOrderByCreatedAtDesc(String userId);
    List<AuditLog> findByUserId(String userId);
    List<AuditLog> findByUsername(String username);
    List<AuditLog> findTop50ByUserIdOrderByCreatedAtDesc(String userId);
    List<AuditLog> findTop100ByOrderByCreatedAtDesc();
}
