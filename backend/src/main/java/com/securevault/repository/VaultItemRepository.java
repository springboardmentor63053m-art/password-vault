package com.securevault.repository;

import com.securevault.model.VaultItem;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface VaultItemRepository extends JpaRepository<VaultItem, String> {
    List<VaultItem> findByUserIdOrderByCreatedAtDesc(String userId);
    List<VaultItem> findByUserIdAndCategoryOrderByCreatedAtDesc(String userId, String category);
    long countByUserId(String userId);
    long countByUserIdAndIsFavoriteTrue(String userId);
}
