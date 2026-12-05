package com.securevault.repository;

import com.securevault.model.Folder;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface FolderRepository extends JpaRepository<Folder, String> {
    List<Folder> findByVaultIdAndUserIdOrderByNameAsc(String vaultId, String userId);
    List<Folder> findByUserIdOrderByNameAsc(String userId);
    Optional<Folder> findByIdAndUserId(String id, String userId);
    Optional<Folder> findByIdAndVaultIdAndUserId(String id, String vaultId, String userId);
    boolean existsByIdAndVaultIdAndUserId(String id, String vaultId, String userId);
}
