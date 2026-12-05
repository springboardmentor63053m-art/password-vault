package com.securevault.service;

import com.securevault.dto.CategoryDto;
import com.securevault.model.Category;
import com.securevault.repository.CategoryRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class CategoryService {

    private static final Logger log = LoggerFactory.getLogger(CategoryService.class);

    public static final List<String[]> DEFAULT_CATEGORIES = List.of(
            new String[]{"Social Media", "share-2"},
            new String[]{"Email", "mail"},
            new String[]{"Banking & Finance", "credit-card"},
            new String[]{"Shopping & E-commerce", "shopping-bag"},
            new String[]{"Entertainment", "film"},
            new String[]{"Other Websites", "globe"}
    );

    public static final List<String> OBSOLETE_CATEGORIES = List.of(
            "Education",
            "Developer Tools",
            "Work & Productivity",
            "Cloud & Storage",
            "Work and Productivity",
            "Cloud and Storage"
    );

    private final CategoryRepository categoryRepository;

    public CategoryService(CategoryRepository categoryRepository) {
        this.categoryRepository = categoryRepository;
    }

    /**
     * Seeds default password categories strictly for the authenticated user.
     * Guarantees:
     * 1. userId is valid and NOT NULL.
     * 2. category_id is a valid CHAR(36) UUID string.
     * 3. Idempotent: checks for existence before inserting, prevents duplicates.
     * 4. Does not assign categories across unrelated users.
     */
    @Transactional
    public void seedDefaultCategoriesForUser(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return;
        }

        // Purge discontinued/obsolete categories from the database
        for (String obsolete : OBSOLETE_CATEGORIES) {
            categoryRepository.findByUserIdAndNameIgnoreCase(userId, obsolete)
                    .ifPresent(categoryRepository::delete);
        }

        for (String[] def : DEFAULT_CATEGORIES) {
            String name = def[0];
            String icon = def[1];
            if (!categoryRepository.existsByUserIdAndNameIgnoreCase(userId, name)) {
                Category cat = new Category(UUID.randomUUID().toString(), userId, name, icon);
                categoryRepository.save(cat);
            }
        }
    }

    @Transactional
    public List<CategoryDto> getCategoriesForUser(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return Collections.emptyList();
        }
        seedDefaultCategoriesForUser(userId);
        return categoryRepository.findByUserIdOrderByNameAsc(userId).stream()
                .map(c -> new CategoryDto(c.getId(), c.getName(), c.getIcon()))
                .collect(Collectors.toList());
    }

    @Transactional
    public Category findOrCreateCategoryForUser(String userId, String categoryName, String icon) {
        if (userId == null || userId.trim().isEmpty()) {
            throw new IllegalArgumentException("User ID is required for category association");
        }
        String cleanName = categoryName.trim();
        return categoryRepository.findByUserIdAndNameIgnoreCase(userId, cleanName)
                .orElseGet(() -> {
                    Category cat = new Category(UUID.randomUUID().toString(), userId, cleanName, icon != null ? icon : "globe");
                    return categoryRepository.save(cat);
                });
    }
}
