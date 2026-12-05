package com.securevault.controller;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.VaultItemDto;
import com.securevault.service.VaultService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/vault")
public class VaultController {

    private final VaultService vaultService;

    public VaultController(VaultService vaultService) {
        this.vaultService = vaultService;
    }

    @GetMapping
    public ResponseEntity<List<VaultItemDto>> getAllItems(
            @RequestParam(required = false) String userId,
            @RequestParam(required = false) String category) {
        if (category != null && !category.trim().isEmpty() && !"ALL".equalsIgnoreCase(category)) {
            return ResponseEntity.ok(vaultService.getItemsByUserAndCategory(userId, category.toUpperCase()));
        }
        return ResponseEntity.ok(vaultService.getItemsByUser(userId));
    }

    @GetMapping("/{id}")
    public ResponseEntity<VaultItemDto> getItemById(@PathVariable String id) {
        return ResponseEntity.ok(vaultService.getItemById(id));
    }

    @PostMapping
    public ResponseEntity<VaultItemDto> createItem(
            @RequestBody VaultItemDto dto,
            @RequestParam(required = false) String userId) {
        VaultItemDto created = vaultService.createItem(dto, userId);
        return new ResponseEntity<>(created, HttpStatus.CREATED);
    }

    @PutMapping("/{id}")
    public ResponseEntity<VaultItemDto> updateItem(
            @PathVariable String id,
            @RequestBody VaultItemDto dto) {
        return ResponseEntity.ok(vaultService.updateItem(id, dto));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<ApiResponse> deleteItem(@PathVariable String id) {
        vaultService.deleteItem(id);
        return ResponseEntity.ok(new ApiResponse(true, "Vault item successfully removed."));
    }

    @PatchMapping("/{id}/favorite")
    public ResponseEntity<VaultItemDto> toggleFavorite(@PathVariable String id) {
        return ResponseEntity.ok(vaultService.toggleFavorite(id));
    }

    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats(@RequestParam(required = false) String userId) {
        return ResponseEntity.ok(vaultService.getVaultStats(userId));
    }
}
