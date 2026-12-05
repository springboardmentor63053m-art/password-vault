package com.securevault.repository;

import com.securevault.model.KnownBreach;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface KnownBreachRepository extends JpaRepository<KnownBreach, String> {

    @Query("SELECT MAX(k.syncedAt) FROM KnownBreach k")
    Optional<LocalDateTime> findLatestSyncedAt();

    List<KnownBreach> findAllByOrderByAddedDateDesc();
}
