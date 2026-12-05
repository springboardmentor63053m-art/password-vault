package com.securevault.repository;

import com.securevault.model.UserSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface SessionRepository extends JpaRepository<UserSession, Long> {

    long countByRevokedAtIsNullAndExpiresAtAfter(LocalDateTime now);

    long countByRevokedAtIsNullAndExpiresAtAfterAndCreatedAtAfter(LocalDateTime now, LocalDateTime startOfDay);

    List<UserSession> findByRevokedAtIsNullAndExpiresAtAfter(LocalDateTime now);

    List<UserSession> findByUserIdAndRevokedAtIsNullAndExpiresAtAfter(String userId, LocalDateTime now);

    Optional<UserSession> findByRefreshTokenHash(String refreshTokenHash);

    Optional<UserSession> findTopByUserIdAndRevokedAtIsNullAndExpiresAtAfterOrderByCreatedAtDesc(String userId, LocalDateTime now);

    List<UserSession> findByUserIdAndRevokedAtIsNullAndExpiresAtAfterOrderByCreatedAtDesc(String userId, LocalDateTime now);

    Optional<UserSession> findBySessionIdAndUserId(Long sessionId, String userId);

    List<UserSession> findByUserIdAndSessionIdNotAndRevokedAtIsNull(String userId, Long sessionId);

    List<UserSession> findByUserIdAndRevokedAtIsNull(String userId);

    List<UserSession> findByDeviceId(String deviceId);

    List<UserSession> findByUserIdAndDeviceId(String userId, String deviceId);

    Optional<UserSession> findFirstByUserIdAndDeviceIdAndRevokedAtIsNullAndExpiresAtAfterOrderByCreatedAtDesc(String userId, String deviceId, LocalDateTime now);
    List<UserSession> findByUserId(String userId);
}
