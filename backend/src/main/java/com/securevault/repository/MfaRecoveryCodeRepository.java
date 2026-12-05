package com.securevault.repository;

import com.securevault.model.MfaRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface MfaRecoveryCodeRepository extends JpaRepository<MfaRecoveryCode, String> {

    List<MfaRecoveryCode> findByUserIdAndUsedFalse(String userId);

    long countByUserIdAndUsedFalse(String userId);

    @Modifying
    @Query("DELETE FROM MfaRecoveryCode r WHERE r.userId = :userId")
    void deleteByUserId(@Param("userId") String userId);
}
