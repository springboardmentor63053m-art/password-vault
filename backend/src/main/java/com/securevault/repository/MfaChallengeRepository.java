package com.securevault.repository;

import com.securevault.model.MfaChallengeEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface MfaChallengeRepository extends JpaRepository<MfaChallengeEntity, String> {

    List<MfaChallengeEntity> findByUserId(String userId);

    @Modifying
    @Query("DELETE FROM MfaChallengeEntity c WHERE c.userId = :userId")
    void deleteByUserId(@Param("userId") String userId);

    @Modifying
    @Query("DELETE FROM MfaChallengeEntity c WHERE c.expiresAt < :now")
    void deleteExpiredChallenges(@Param("now") LocalDateTime now);
}
