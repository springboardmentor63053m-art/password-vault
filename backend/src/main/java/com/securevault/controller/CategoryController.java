package com.securevault.controller;

import com.securevault.dto.CategoryDto;
import com.securevault.security.SecurityUtils;
import com.securevault.service.CategoryService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/categories")
public class CategoryController {

    private final CategoryService categoryService;

    public CategoryController(CategoryService categoryService) {
        this.categoryService = categoryService;
    }

    /**
     * GET /api/categories
     * Returns the 10 password-management categories for the currently authenticated user.
     * Idempotently auto-seeds them for this user if they are not yet created.
     */
    @GetMapping
    public ResponseEntity<List<CategoryDto>> getCategories() {
        String userId = SecurityUtils.getCurrentUserId();
        return ResponseEntity.ok(categoryService.getCategoriesForUser(userId));
    }
}
