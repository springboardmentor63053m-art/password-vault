package com.securevault.controller;

import com.securevault.dto.ApiResponse;
import com.securevault.dto.CategoryDto;
import com.securevault.dto.FolderDto;
import com.securevault.dto.TagDto;
import com.securevault.dto.VaultDto;
import com.securevault.model.Tag;
import com.securevault.security.SecurityUtils;
import com.securevault.service.VaultManagementService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class VaultManagementController {

    private final VaultManagementService vaultManagementService;

    public VaultManagementController(VaultManagementService vaultManagementService) {
        this.vaultManagementService = vaultManagementService;
    }

    // ==========================================
    // Vaults
    // ==========================================

    @GetMapping("/vaults")
    public ResponseEntity<List<VaultDto>> getVaults() {
        return ResponseEntity.ok(vaultManagementService.getVaultsForCurrentUser());
    }

    @PostMapping("/vaults")
    public ResponseEntity<VaultDto> createVault(@RequestBody Map<String, String> body) {
        String name = body.get("name");
        String description = body.get("description");
        VaultDto vault = vaultManagementService.createVault(name, description);
        return new ResponseEntity<>(vault, HttpStatus.CREATED);
    }

    // ==========================================
    // Folders
    // ==========================================

    @GetMapping("/folders")
    public ResponseEntity<List<FolderDto>> getFolders(@RequestParam(required = false) String vaultId) {
        return ResponseEntity.ok(vaultManagementService.getFoldersForCurrentUser(vaultId));
    }

    @PostMapping("/folders")
    public ResponseEntity<FolderDto> createFolder(@RequestBody Map<String, String> body) {
        String vaultId = body != null ? (body.get("vaultId") != null ? body.get("vaultId") : body.get("vault_id")) : null;
        String name = body != null ? (body.get("name") != null ? body.get("name") : (body.get("folderName") != null ? body.get("folderName") : body.get("folder_name"))) : null;
        FolderDto folder = vaultManagementService.createFolder(vaultId, name);
        return new ResponseEntity<>(folder, HttpStatus.CREATED);
    }

    // ==========================================
    // Tags
    // ==========================================

    @GetMapping("/tags")
    public ResponseEntity<List<TagDto>> getTags() {
        return ResponseEntity.ok(vaultManagementService.getTagsForCurrentUser());
    }

    @PostMapping("/tags")
    public ResponseEntity<TagDto> createTag(@RequestBody Map<String, String> body) {
        String name = body != null ? body.get("name") : null;
        String userId = SecurityUtils.getCurrentUserId();
        Tag tag = vaultManagementService.findOrCreateTag(userId, name);
        return new ResponseEntity<>(new TagDto(tag.getId(), tag.getName()), HttpStatus.CREATED);
    }

    @DeleteMapping("/tags/{tagId}")
    public ResponseEntity<ApiResponse> deleteTag(@PathVariable String tagId) {
        vaultManagementService.deleteTagForCurrentUser(tagId);
        return ResponseEntity.ok(new ApiResponse(true, "Tag deleted successfully."));
    }
}
