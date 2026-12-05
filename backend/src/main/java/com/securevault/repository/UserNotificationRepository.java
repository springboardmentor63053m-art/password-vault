package com.securevault.repository;

import com.securevault.model.UserNotification;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface UserNotificationRepository extends JpaRepository<UserNotification, String> {

    List<UserNotification> findByUserIdOrderByCreatedAtDesc(String userId);

    Optional<UserNotification> findByIdAndUserId(String id, String userId);

    boolean existsByUserIdAndShareId(String userId, String shareId);

    List<UserNotification> findByUserIdAndShareId(String userId, String shareId);

    void deleteByUserId(String userId);

    void deleteByCredentialId(String credentialId);
}
