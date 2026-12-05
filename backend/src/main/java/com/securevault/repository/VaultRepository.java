package com.securevault.repository;

import com.securevault.model.Vault;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface VaultRepository extends JpaRepository<Vault, String> {
    List<Vault> findByUserIdOrderByCreatedAtAsc(String userId);
    Optional<Vault> findByUserIdAndIsDefaultTrue(String userId);
    Optional<Vault> findByIdAndUserId(String id, String userId);
    boolean existsByIdAndUserId(String id, String userId);
}
