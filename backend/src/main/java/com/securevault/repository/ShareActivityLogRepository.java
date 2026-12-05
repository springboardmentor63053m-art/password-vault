package com.securevault.repository;

import com.securevault.model.ShareActivityLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ShareActivityLogRepository extends JpaRepository<ShareActivityLog, String> {

    List<ShareActivityLog> findTop100ByActorUserIdOrRecipientUserIdOrderByCreatedAtDesc(
            String actorUserId, String recipientUserId);

    List<ShareActivityLog> findTop100ByCredentialIdOrderByCreatedAtDesc(String credentialId);

    List<ShareActivityLog> findTop100ByOrderByCreatedAtDesc();
}
