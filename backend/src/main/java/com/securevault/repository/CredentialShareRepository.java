package com.securevault.repository;

import com.securevault.model.CredentialShare;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialShareRepository extends JpaRepository<CredentialShare, String>, JpaSpecificationExecutor<CredentialShare> {

    List<CredentialShare> findByRecipientUserIdOrderBySharedAtDesc(String recipientUserId);

    List<CredentialShare> findByOwnerUserIdOrderBySharedAtDesc(String ownerUserId);

    List<CredentialShare> findByCredentialIdOrderBySharedAtDesc(String credentialId);

    Optional<CredentialShare> findByCredentialIdAndRecipientUserId(String credentialId, String recipientUserId);

    Optional<CredentialShare> findFirstByCredentialIdAndRecipientUserIdAndStatusOrderBySharedAtDesc(
            String credentialId, String recipientUserId, String status);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT s FROM CredentialShare s WHERE s.id = :id")
    Optional<CredentialShare> findByIdForUpdate(@Param("id") String id);

    List<CredentialShare> findByStatusAndExpiresAtBefore(String status, LocalDateTime now);

    void deleteByCredentialId(String credentialId);
}
