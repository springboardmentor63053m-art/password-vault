package com.securevault.service;

import com.securevault.dto.CredentialCreateRequest;
import com.securevault.dto.CredentialCreateResponse;
import com.securevault.model.*;
import com.securevault.repository.*;
import com.securevault.security.AesGcmEncryptionService;
import com.securevault.security.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.lang.reflect.Proxy;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("CredentialService Business Logic & Security Authorization Tests")
class CredentialServiceTest {

    private final String TEST_USER_ID = "usr-uuid-42";
    private final String TEST_VAULT_ID = "vlt-uuid-1";

    private Vault savedVault;
    private Folder savedFolder;
    private Category savedCategory;
    private Credential savedCredential;
    private AuditLog savedAuditLog;
    private CredentialService credentialService;
    private AesGcmEncryptionService realEncryptionService;

    @BeforeEach
    void setUp() {
        savedVault = new Vault(TEST_USER_ID, "Personal Vault", "Default", true);
        savedVault.setId(TEST_VAULT_ID);

        savedFolder = new Folder(TEST_VAULT_ID, TEST_USER_ID, "Finance");
        savedFolder.setId("fld-1");

        savedCategory = new Category("cat-web-login", TEST_USER_ID, "Website Login", "globe");

        VaultRepository vaultRepo = (VaultRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{VaultRepository.class},
                (proxy, method, args) -> {
                    if ("findByIdAndUserId".equals(method.getName())) {
                        String id = (String) args[0];
                        String uId = (String) args[1];
                        if (TEST_VAULT_ID.equals(id) && TEST_USER_ID.equals(uId)) {
                            return Optional.of(savedVault);
                        }
                        return Optional.empty();
                    }
                    if ("existsByIdAndUserId".equals(method.getName())) {
                        return TEST_VAULT_ID.equals(args[0]) && TEST_USER_ID.equals(args[1]);
                    }
                    if ("findByUserIdAndIsDefaultTrue".equals(method.getName())) {
                        return Optional.of(savedVault);
                    }
                    if ("findById".equals(method.getName())) {
                        return TEST_VAULT_ID.equals(args[0]) ? Optional.of(savedVault) : Optional.empty();
                    }
                    if ("findByUserIdOrderByCreatedAtAsc".equals(method.getName())) {
                        return List.of(savedVault);
                    }
                    return null;
                }
        );

        FolderRepository folderRepo = (FolderRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{FolderRepository.class},
                (proxy, method, args) -> {
                    if ("findByIdAndVaultIdAndUserId".equals(method.getName())) {
                        String fId = (String) args[0];
                        String vId = (String) args[1];
                        String uId = (String) args[2];
                        if ("fld-1".equals(fId) && TEST_VAULT_ID.equals(vId) && TEST_USER_ID.equals(uId)) {
                            return Optional.of(savedFolder);
                        }
                        return Optional.empty();
                    }
                    if ("findById".equals(method.getName())) {
                        return Optional.empty();
                    }
                    return null;
                }
        );

        CategoryRepository categoryRepo = (CategoryRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{CategoryRepository.class},
                (proxy, method, args) -> {
                    if ("findByUserIdAndNameIgnoreCase".equals(method.getName()) || "findByNameAvailableForUser".equals(method.getName())) {
                        String name = (String) ("findByUserIdAndNameIgnoreCase".equals(method.getName()) ? args[1] : args[0]);
                        return Optional.of(new Category(UUID.randomUUID().toString(), TEST_USER_ID, name, "icon"));
                    }
                    if ("findById".equals(method.getName())) {
                        return Optional.of(savedCategory);
                    }
                    if ("save".equals(method.getName())) {
                        return args[0];
                    }
                    if ("existsByUserIdAndNameIgnoreCase".equals(method.getName())) {
                        return false;
                    }
                    return null;
                }
        );

        TagRepository tagRepo = (TagRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{TagRepository.class},
                (proxy, method, args) -> {
                    if ("findByUserIdAndNameIgnoreCase".equals(method.getName())) {
                        return Optional.empty();
                    }
                    if ("save".equals(method.getName())) {
                        return args[0];
                    }
                    return null;
                }
        );

        CredentialRepository credRepo = (CredentialRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{CredentialRepository.class},
                (proxy, method, args) -> {
                    if ("save".equals(method.getName())) {
                        savedCredential = (Credential) args[0];
                        return savedCredential;
                    }
                    if ("findByIdAndUserId".equals(method.getName())) {
                        String id = (String) args[0];
                        String uId = (String) args[1];
                        if (savedCredential != null && id.equals(savedCredential.getId()) && TEST_USER_ID.equals(uId)) {
                            return Optional.of(savedCredential);
                        }
                        return Optional.empty();
                    }
                    return null;
                }
        );

        AuditLogRepository auditRepo = (AuditLogRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{AuditLogRepository.class},
                (proxy, method, args) -> {
                    if ("save".equals(method.getName())) {
                        savedAuditLog = (AuditLog) args[0];
                        return savedAuditLog;
                    }
                    return null;
                }
        );

        realEncryptionService = new AesGcmEncryptionService("zVRdq/pbdkVkUd/q6CQJ0cJBCmfIr+lxUlEcQKWkgyM=", true);
        VaultManagementService vmService = new VaultManagementService(vaultRepo, folderRepo, tagRepo);
        CategoryService catService = new CategoryService(categoryRepo);

        UserRepository userRepo = (UserRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{UserRepository.class},
                (proxy, method, args) -> Optional.empty()
        );
        CredentialShareRepository shareRepo = (CredentialShareRepository) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{CredentialShareRepository.class},
                (proxy, method, args) -> Collections.emptyList()
        );
        VaultLockService vaultLockService = new VaultLockService(userRepo, new BCryptPasswordEncoder(), auditRepo);

        credentialService = new CredentialService(
                credRepo,
                vaultRepo,
                folderRepo,
                categoryRepo,
                catService,
                tagRepo,
                auditRepo,
                realEncryptionService,
                vmService,
                vaultLockService,
                userRepo,
                shareRepo
        );

        UserPrincipal principal = new UserPrincipal(TEST_USER_ID, "testuser@securevault.com", "testuser", "hashed", "USER", true);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities())
        );
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Successfully creates normal credential (Website Login) with AES-256-GCM encryption and audit log")
    void testCreateNormalCredentialSuccess() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("GitHub Account");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Website Login");
        req.setUsername("developer@securevault.com");
        req.setPassword("MySuperSecretPass123!");
        req.setWebsiteUrl("https://github.com");
        req.setTags(List.of("Dev", "Code"));

        CredentialCreateResponse response = credentialService.createCredential(req, "127.0.0.1");

        assertNotNull(response);
        assertNotNull(response.getCredentialId());
        assertEquals("GitHub Account", response.getTitle());
        assertEquals("Website Login", response.getCategory());
        assertEquals("Credential saved successfully", response.getMessage());

        // Verify entity persisted with AES-256-GCM ciphertext and separate nonces
        assertNotNull(savedCredential);
        assertNotNull(savedCredential.getPasswordCiphertext());
        assertNotNull(savedCredential.getPasswordNonce());
        assertNotNull(savedCredential.getUsernameCiphertext());
        assertNotNull(savedCredential.getUsernameNonce());
        assertNotEquals("MySuperSecretPass123!", savedCredential.getPasswordCiphertext());

        // Verify password decrypts correctly with authentic AAD
        String decryptedPass = realEncryptionService.decrypt(
                savedCredential.getId(),
                "password",
                savedCredential.getPasswordCiphertext(),
                savedCredential.getPasswordNonce()
        );
        assertEquals("MySuperSecretPass123!", decryptedPass);

        // Verify audit log created with CREDENTIAL_CREATED and zero secrets
        assertNotNull(savedAuditLog);
        assertEquals("CREDENTIAL_CREATED", savedAuditLog.getAction());
        assertEquals(TEST_USER_ID, savedAuditLog.getUserId());
        assertFalse(savedAuditLog.getDetails().contains("MySuperSecretPass123!"), "Audit log must never contain plaintext secrets");
    }

    @Test
    @DisplayName("Successfully creates password credential with optional encrypted notes and tags")
    void testCreateCredentialWithOptionalNotesSuccess() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("AWS Management Console");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Application");
        req.setUsername("root-admin");
        req.setPassword("P@ssw0rd9988!!");
        req.setWebsiteUrl("https://console.aws.amazon.com");
        req.setNotes("2FA recovery backup codes: 9812-4321, 5543-1122");
        req.setTags(List.of("Cloud", "Production"));

        CredentialCreateResponse response = credentialService.createCredential(req, "127.0.0.1");

        assertNotNull(response);
        assertEquals("AWS Management Console", response.getTitle());
        assertEquals("Application", response.getCategory());

        // Verify password and notes encrypted with AES-256-GCM and individual nonces
        assertNotNull(savedCredential.getPasswordCiphertext());
        assertNotNull(savedCredential.getPasswordNonce());
        assertNotNull(savedCredential.getNotesCiphertext());
        assertNotNull(savedCredential.getNotesNonce());

        // Verify notes decrypts correctly
        String decryptedNotes = realEncryptionService.decrypt(
                savedCredential.getId(),
                "notes",
                savedCredential.getNotesCiphertext(),
                savedCredential.getNotesNonce()
        );
        assertEquals("2FA recovery backup codes: 9812-4321, 5543-1122", decryptedNotes);
    }

    @Test
    @DisplayName("Rejects creation when username is missing")
    void testMissingUsernameFails() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("GitHub Account");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Website Login");
        req.setUsername("   ");
        req.setPassword("Password123!");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () ->
                credentialService.createCredential(req, "127.0.0.1")
        );
        assertTrue(ex.getMessage().contains("Username / Email is required"));
    }

    @Test
    @DisplayName("Rejects creation when password is missing")
    void testMissingPasswordFails() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("GitHub Account");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Website Login");
        req.setUsername("user@example.com");
        req.setPassword("");

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () ->
                credentialService.createCredential(req, "127.0.0.1")
        );
        assertTrue(ex.getMessage().contains("Password is required"));
    }

    @Test
    @DisplayName("Rejects creation when title is missing")
    void testMissingTitleFails() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("   ");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Website Login");

        assertThrows(IllegalArgumentException.class, () -> credentialService.createCredential(req, "127.0.0.1"));
    }

    @Test
    @DisplayName("Rejects creation when vault belongs to another user (Unauthorized Vault Access)")
    void testUnauthorizedVaultOwnershipFails() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("Suspicious Entry");
        req.setVaultId("other-user-vault");
        req.setCategory("Website Login");

        assertThrows(SecurityException.class, () -> credentialService.createCredential(req, "127.0.0.1"));
    }

    @Test
    @DisplayName("Rejects creation when folder does not belong to the selected vault")
    void testFolderVaultMismatchFails() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("Mismatched Folder Credential");
        req.setVaultId(TEST_VAULT_ID);
        req.setFolderId("non-existent-folder");
        req.setCategory("Website Login");

        assertThrows(IllegalArgumentException.class, () -> credentialService.createCredential(req, "127.0.0.1"));
    }

    @Test
    @DisplayName("Deduplicates case-insensitive tags, trims whitespace, and removes a single tag without deleting credential")
    void testTagNormalizationDeduplicationAndRemoval() {
        CredentialCreateRequest req = new CredentialCreateRequest();
        req.setTitle("Netflix");
        req.setVaultId(TEST_VAULT_ID);
        req.setCategory("Entertainment");
        req.setUsername("viewer@example.com");
        req.setPassword("StreamPass123!");
        req.setTags(Arrays.asList("  Personal ", "entertainment", "PERSONAL", "   ", "Social   Media"));

        CredentialCreateResponse created = credentialService.createCredential(req, "127.0.0.1");
        assertNotNull(savedCredential);
        assertEquals(3, savedCredential.getTags().size());
        Set<String> persistedNames = new HashSet<>();
        savedCredential.getTags().forEach(t -> persistedNames.add(t.getName()));
        assertTrue(persistedNames.contains("Personal"));
        assertTrue(persistedNames.contains("entertainment"));
        assertTrue(persistedNames.contains("Social Media"));

        var afterRemoval = credentialService.removeTagFromCredential(
                created.getCredentialId(), "  personal ", "127.0.0.1");
        assertNotNull(afterRemoval);
        assertEquals(List.of("entertainment", "Social Media"), afterRemoval.getTags());
        assertEquals("Netflix", afterRemoval.getTitle());
    }

    @Test
    @DisplayName("Rejects removing tag on credential owned by another user")
    void testRemoveTagUnauthorizedCredentialFails() {
        assertThrows(SecurityException.class, () ->
                credentialService.removeTagFromCredential("other-cred-id", "Work", "127.0.0.1")
        );
    }
}
