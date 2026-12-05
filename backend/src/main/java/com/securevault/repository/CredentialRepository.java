package com.securevault.repository;

import com.securevault.model.Credential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends JpaRepository<Credential, String> {
    List<Credential> findByUserId(String userId);
    List<Credential> findByUserIdOrderByCreatedAtDesc(String userId);
    List<Credential> findByUserIdAndVaultIdOrderByCreatedAtDesc(String userId, String vaultId);
    List<Credential> findByUserIdAndFolderIdOrderByCreatedAtDesc(String userId, String folderId);
    List<Credential> findByUserIdAndCategoryNameIgnoreCaseOrderByCreatedAtDesc(String userId, String categoryName);
    List<Credential> findByUserIdAndIsFavoriteTrueOrderByCreatedAtDesc(String userId);
    Optional<Credential> findByIdAndUserId(String id, String userId);
    boolean existsByIdAndUserId(String id, String userId);
    long countByUserId(String userId);
}
