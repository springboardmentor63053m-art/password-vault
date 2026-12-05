package com.securevault.repository;

import com.securevault.model.Category;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CategoryRepository extends JpaRepository<Category, String> {
    List<Category> findByUserIdOrderByNameAsc(String userId);

    @Query("SELECT c FROM Category c WHERE c.userId = :userId AND LOWER(c.name) = LOWER(:name)")
    Optional<Category> findByUserIdAndNameIgnoreCase(@Param("userId") String userId, @Param("name") String name);

    boolean existsByUserIdAndNameIgnoreCase(String userId, String name);

    default Optional<Category> findByNameAvailableForUser(String name, String userId) {
        return findByUserIdAndNameIgnoreCase(userId, name);
    }

    default List<Category> findAvailableForUser(String userId) {
        return findByUserIdOrderByNameAsc(userId);
    }

    Optional<Category> findById(String id);
}
