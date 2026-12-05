package com.securevault.repository;

import com.securevault.model.LoginActivity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface LoginActivityRepository extends JpaRepository<LoginActivity, Long>, JpaSpecificationExecutor<LoginActivity> {

    @Query("SELECT DISTINCT l.browser FROM LoginActivity l WHERE l.browser IS NOT NULL AND l.browser != '' ORDER BY l.browser ASC")
    List<String> findDistinctBrowsers();

    long countByStatusAndLoginTimeAfter(String status, LocalDateTime time);

    long countByLoginTimeAfter(LocalDateTime time);

    List<LoginActivity> findByUsernameAndStatusAndLogoutTimeIsNull(String username, String status);

    List<LoginActivity> findByEmailAndStatusAndLogoutTimeIsNull(String email, String status);

    List<LoginActivity> findByStatusAndLogoutTimeIsNull(String status);

    java.util.Optional<LoginActivity> findTopByUsernameAndStatusOrderByLoginTimeDesc(String username, String status);

    List<LoginActivity> findByLoginTimeAfterOrderByLoginTimeDesc(LocalDateTime time);

    List<LoginActivity> findTop10ByUsernameOrderByLoginTimeDesc(String username);
}
