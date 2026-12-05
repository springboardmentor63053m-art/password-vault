package com.securevault.config;

import com.securevault.model.User;
import com.securevault.repository.UserRepository;
import com.securevault.service.CategoryService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Idempotent Startup Seeder.
 * Ensures that every existing registered user in the MySQL database has the default
 * categories provisioned with valid CHAR(36) UUIDs and their non-null user_id.
 */
@Component
public class CategoryDataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CategoryDataInitializer.class);

    private final UserRepository userRepository;
    private final CategoryService categoryService;

    public CategoryDataInitializer(UserRepository userRepository, CategoryService categoryService) {
        this.userRepository = userRepository;
        this.categoryService = categoryService;
    }

    @Override
    public void run(ApplicationArguments args) {
        List<User> existingUsers = userRepository.findAll();
        log.info("CategoryDataInitializer: Checking default categories for {} registered user(s)", existingUsers.size());
        for (User user : existingUsers) {
            categoryService.seedDefaultCategoriesForUser(user.getId());
        }
        log.info("CategoryDataInitializer: Finished verifying default categories.");
    }
}
