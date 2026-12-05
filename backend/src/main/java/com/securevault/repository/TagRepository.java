package com.securevault.repository;

import com.securevault.model.Tag;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface TagRepository extends JpaRepository<Tag, String> {
    List<Tag> findByUserIdOrderByNameAsc(String userId);
    Optional<Tag> findByUserIdAndNameIgnoreCase(String userId, String name);
    Optional<Tag> findByIdAndUserId(String id, String userId);
    boolean existsByUserIdAndNameIgnoreCase(String userId, String name);

    @Modifying
    @Query(value = "DELETE FROM credential_tags WHERE tag_id = :tagId", nativeQuery = true)
    void deleteCredentialTagLinksByTagId(@Param("tagId") String tagId);
}
