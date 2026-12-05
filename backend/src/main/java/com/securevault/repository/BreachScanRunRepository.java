package com.securevault.repository;

import com.securevault.model.BreachScanRun;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface BreachScanRunRepository extends JpaRepository<BreachScanRun, String> {

    Optional<BreachScanRun> findTopByOrderByStartedAtDesc();

    List<BreachScanRun> findTop30ByOrderByStartedAtDesc();

    List<BreachScanRun> findTop50ByOrderByStartedAtDesc();
}
