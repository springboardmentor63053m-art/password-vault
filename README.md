# SecureVault

**SecureVault** is a full-stack, security-first password vault, encrypted credential sharing, and threat-monitoring platform built for **Infosys Springboard (Team 3)**. It combines a hardened **Spring Boot 4 / Java 17** REST API, a **PostgreSQL 16** database with least-privilege role isolation and append-only audit trails, and a unified **React 18 + Vite + Tailwind CSS** frontend featuring both a full user workspace (including the **Encrypted Graphite** 3-pane vault UI) and an **Administrator Security Console**.

---

## Table of Contents

1. [Core Capabilities](#core-capabilities)
2. [System Architecture](#system-architecture)
3. [Authentication & Decryption Flow](#authentication--decryption-flow)
4. [Database Schema & ER Diagram](#database-schema--er-diagram)
5. [API Reference](#api-reference)
6. [Project Structure](#project-structure)
7. [Prerequisites & Environment Configuration](#prerequisites--environment-configuration)
8. [Running the Application](#running-the-application)
9. [Bootstrapping the First Administrator](#bootstrapping-the-first-administrator)
10. [Testing & Production Builds](#testing--production-builds)
11. [Security Architecture & Hardening](#security-architecture--hardening)

---

## Core Capabilities

### User Vault & Encrypted Graphite UI
- **AES-GCM Encrypted Credential Storage:** Credentials are encrypted at rest (`VaultCrypto`) with dedicated key versioning and per-record IVs. List endpoints return metadata only; plaintext secrets are decrypted on demand via `/api/account/vault/credentials/{id}`.
- **Two Integrated User Interfaces:**
  - **My Vault Workspace** ([UserDashboard.jsx](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/frontend/src/components/UserDashboard.jsx)): Overview metrics, credential CRUD, custom categories, password generator, Secure Share, Notifications, and Account Security.
  - **Encrypted Graphite 3-Pane UI** ([EncryptedGraphiteVault.jsx](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/frontend/src/components/graphite-vault/EncryptedGraphiteVault.jsx)): Minimalist dark-mode 3-pane layout (`240px` sidebar, `340px` scannable list, fluid inspector) with `⌘K` / `Ctrl+K` quick search, live `4:59` inactivity auto-lock, 30-second clipboard auto-clear countdown, frosted-glass (`backdrop-blur-md`) lock screen modal, and breach exposure checks.
- **Password Health & Breach Detection:** Server-side strength evaluation, reuse detection (`/api/account/vault/password-health`), and breach exposure checks (`/api/account/vault/check-breach`).

### Authentication & Multi-Factor Security
- **Hardened Auth:** Username/email login with BCrypt password hashing (`BcryptPasswordLength` validation), account lockout, IP-based rate limiting (`AuthRateLimitFilter`), bounded request bodies, and opaque registration responses.
- **TOTP Authenticator & Risk-Based Email MFA:**
  - Opt-in TOTP enrollment with password confirmation, locally rendered QR codes (`qrcode.react`), encrypted TOTP seeds (`MFA_ENCRYPTION_KEY_BASE64`), and step-replay protection (`mfa_last_totp_step`).
  - Automatic 6-digit SMTP email challenges when signing in from an unfamiliar device, new IP, or unusual hour without TOTP enabled.
- **Session & Device Management:** Track active browser sessions and device fingerprints; revoke individual sessions or devices from **Account Security** ([AccountSecurityController.java](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/backend/src/main/java/com/securevault/vault/AccountSecurityController.java)).

### Secure Credential Sharing & Notifications
- **Granular Expiring Shares:** Share credentials with registered users (`SharingController`), manage expiration timestamps, revoke access immediately, and review sent/received/history views.
- **Database-Driven Notifications:** PostgreSQL triggers on `audit_logs` and `security_events` automatically populate user notifications without exposing credential secrets.

### Threat Telemetry & Administrator Console
- **Threat Analytics & Rule Engine:** Detects repeated failed logins, denied API bursts, unfamiliar devices/IPs, unusual-hour sign-ins, and PostgreSQL trigger-detected vault-access bursts.
- **Admin Oversight:** User/role management (requiring admin password re-confirmation), device/session revocation, sharing oversight (`/api/admin/shares`), threat alert triage (`OPEN`, `INVESTIGATING`, `RESOLVED`), and client-side **CSV** (formula-injection guarded) and **Excel `.xlsx`** audit exports (up to 50,000 rows).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Client["Unified Frontend (Vite + React 18 + Tailwind CSS, :3000)"]
        UI_Auth["Login / Register / MFA"]
        UI_Vault["User Workspace & Encrypted Graphite 3-Pane UI"]
        UI_Admin["Admin Security Console & Audit Export"]
    end

    subgraph Backend["Spring Boot 4 API (:8080, Read-Only Container)"]
        Filters["AuthRateLimitFilter & Trusted Proxy IP Resolver"]
        Interceptors["AccountAuthenticationInterceptor & AdminSecurityConfiguration"]
        AuthMod["Auth & MFA Module (Registration, Login, TOTP, SMTP)"]
        VaultMod["Vault, Sharing, Security & Notifications Module"]
        ThreatMod["Threat Telemetry & RiskPolicy"]
        AdminMod["Admin & Sharing Oversight Module"]
    end

    subgraph Data["Data & Infra Layer"]
        PG["PostgreSQL 16 (:5432)\nLeast-Privilege Role: securevault_app"]
        Redis["Redis 7 (:6379)\nOptional tools profile"]
        SMTP["SMTP Server (e.g. Gmail TLS :587)"]
    end

    UI_Auth -->|"/api/registration, /api/login*"| Filters
    UI_Vault -->|"/api/account/*"| Filters
    UI_Admin -->|"/api/admin/*"| Filters

    Filters --> Interceptors
    Interceptors --> AuthMod
    Interceptors --> VaultMod
    Interceptors --> AdminMod

    AuthMod --> ThreatMod
    VaultMod --> ThreatMod
    AuthMod -->|"Email Challenges"| SMTP

    AuthMod --> PG
    VaultMod --> PG
    ThreatMod --> PG
    AdminMod --> PG
```

---

## Authentication & Decryption Flow

```mermaid
sequenceDiagram
    actor User
    participant FE as React Frontend (:3000)
    participant API as Spring Boot API (:8080)
    participant DB as PostgreSQL 16

    User->>FE: Submit username/email + password
    FE->>API: POST /api/login (X-SecureVault-Device)
    API->>DB: Verify BCrypt hash, lockout, device & risk policy
    alt TOTP enabled OR Risk Anomaly detected
        API-->>FE: 200 { mfaRequired: true, challengeId, method }
        User->>FE: Enter 6-digit TOTP / Email code
        FE->>API: POST /api/login/mfa
        API->>DB: Verify challenge & record session/device
    end
    API-->>FE: 200 { accessToken (JWT), user }

    Note over FE,API: Vault list returns metadata only (no plaintext passwords)
    FE->>API: GET /api/account/vault/credentials (Bearer JWT)
    API->>DB: Query credentials metadata
    API-->>FE: 200 [{ id, title, username, category, strength, updatedAt }]

    User->>FE: Click Reveal / Copy Secret
    FE->>API: GET /api/account/vault/credentials/{id}
    API->>DB: Fetch encrypted_data + encryption_iv
    API->>API: Decrypt via VaultCrypto (AES-GCM)
    API-->>FE: 200 { ..., password, notes }
    FE->>FE: Auto-clear clipboard after 30s & auto-lock on 5m idle
```

---

## Database Schema & ER Diagram

The PostgreSQL schema is defined in [database/schema.sql](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/database/schema.sql) with incremental migrations in `database/migrations/` and least-privilege role provisioning in [database/bootstrap-app-user.sql](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/database/bootstrap-app-user.sql).

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : has
    ROLES ||--o{ USER_ROLES : assigned_to
    USERS ||--o{ SESSIONS : owns
    DEVICES ||--o{ SESSIONS : links_to
    USERS ||--o{ DEVICES : registers
    USERS ||--o{ LOGIN_MFA_CHALLENGES : verifies
    USERS ||--o{ NOTIFICATIONS : receives

    USERS {
        UUID id PK
        string username "UNIQUE"
        string email "UNIQUE"
        string password_hash
        string vault_key_salt
        boolean mfa_enabled
        string mfa_secret "ENCRYPTED"
        string mfa_pending_secret "ENCRYPTED"
        bigint mfa_last_totp_step
        int failed_login_attempts
        timestamp locked_until
        boolean is_active
    }

    ROLES {
        int id PK
        string role_name "UNIQUE"
    }

    SESSIONS {
        UUID id PK
        UUID user_id FK
        UUID device_id FK
        string session_token "UNIQUE"
        string ip_address
        boolean is_revoked
        timestamp expires_at
    }

    DEVICES {
        UUID id PK
        UUID user_id FK
        string device_name
        string device_fingerprint
        boolean is_trusted
        timestamp last_active
    }

    LOGIN_MFA_CHALLENGES {
        UUID id PK
        UUID user_id FK
        string method "EMAIL | TOTP"
        string code_hash
        smallint attempt_count
        timestamp expires_at
        timestamp completed_at
    }

    USERS ||--o{ VAULTS : owns
    VAULTS ||--o{ VAULT_MEMBERS : has
    VAULTS ||--o{ FOLDERS : contains
    VAULTS ||--o{ CREDENTIALS : stores
    CATEGORIES ||--o{ CREDENTIALS : classifies
    USER_VAULT_CATEGORIES ||--o{ CREDENTIALS : custom_classifies
    CREDENTIALS ||--o{ TAG_MAPPINGS : tagged
    TAGS ||--o{ TAG_MAPPINGS : labels
    CREDENTIALS ||--o{ ATTACHMENTS : attaches
    CREDENTIALS ||--o{ SHARING : shared_via

    VAULTS {
        UUID id PK
        UUID owner_id FK
        string vault_name
        string vault_type "PERSONAL | TEAM"
    }

    CREDENTIALS {
        UUID id PK
        UUID vault_id FK
        UUID folder_id FK
        int category_id FK
        UUID custom_category_id FK
        string title
        text website_url
        text encrypted_data
        string encryption_iv
        int key_version
        int strength_score
        boolean is_favorite
        timestamp deleted_at
    }

    SHARING {
        UUID id PK
        UUID credential_id FK
        UUID shared_by_user_id FK
        UUID shared_with_user_id FK
        string permission_level "VIEW | EDIT | FULL_MANAGEMENT"
        string status "ACTIVE | REVOKED | EXPIRED"
        timestamp expires_at
    }

    USERS ||--o{ AUDIT_LOGS : triggers
    USERS ||--o{ SECURITY_EVENTS : flagged_in
    SECURITY_EVENTS ||--o{ SECURITY_EVENT_HISTORY : audited_by
    USERS ||--|| PASSWORD_HEALTH : summarized_in

    AUDIT_LOGS {
        UUID id PK
        UUID user_id FK
        string action_type
        string status "SUCCESS | FAILURE"
        string ip_address
        jsonb context
        timestamp timestamp
    }

    SECURITY_EVENTS {
        UUID id PK
        UUID user_id FK
        string event_type
        string severity "LOW | MEDIUM | HIGH | CRITICAL"
        int risk_score
        string status "OPEN | INVESTIGATING | RESOLVED"
        string alert_title
        text resolution_notes
    }

    SECURITY_EVENT_HISTORY {
        UUID id PK
        UUID event_id FK
        UUID reviewer_id FK
        string previous_status
        string new_status
        text notes
    }

    NOTIFICATIONS {
        UUID id PK
        UUID user_id FK
        string title
        text message
        string notification_type
        UUID event_ref
        boolean is_read
    }

    PASSWORD_HEALTH {
        UUID user_id PK, FK
        int overall_health_score
        int weak_passwords_count
        int reused_passwords_count
        int compromised_count
    }
```

### Schema Highlights & Migrations
- **Append-Only Audit & History:** `REVOKE UPDATE, DELETE` is enforced on `security_event_history` (and audit tables) for the `securevault_app` runtime role.
- **Database Triggers:**
  - `securevault_detect_vault_access_burst()` monitors `audit_logs` for bursty `VAULT_*` / `CREDENTIAL_*` actions and raises actionable `security_events`.
  - [20261103_user_notifications.sql](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/database/migrations/20261103_user_notifications.sql) installs triggers to generate user notifications on credential, sharing, password, MFA, and security events without leaking secret values.
- **Additive Migrations:** Located in `database/migrations/` (`20261103_account_security.sql`, `20261103_user_notifications.sql`, `20261103_user_vault.sql`).

---

## API Reference

| Area | Endpoint Prefix | Key Operations |
| --- | --- | --- |
| **Health** | `GET /api/health` | Backend and PostgreSQL connectivity check |
| **Registration** | `POST /api/registration/register` | Register regular user (`ROLE_USER` enforced server-side) |
| **Authentication** | `POST /api/login`, `POST /api/login/mfa`, `POST /api/logout` | Password login, TOTP/email MFA challenge completion, session revocation |
| **Account Identity & MFA** | `/api/account/me`, `/api/account/mfa/*` | Current identity, MFA status, TOTP setup, confirmation, and disable |
| **Encrypted Vault** | `/api/account/vault/*` | Overview, credential CRUD (`/credentials`), on-demand decrypt (`GET /credentials/{id}`), favorites, custom categories, password health & breach check |
| **Secure Sharing** | `/api/account/shares/*` | Recipient search, create share with expiry, sent/received/history lists, read shared credential, update expiry, revoke |
| **Account Security** | `/api/account/security/*` | Security overview, password change (with MFA check), session & device revocation |
| **Notifications** | `/api/account/notifications/*` | Paginated notifications, unread count, mark read / mark all read |
| **Admin Console** | `/api/admin/*`, `/api/admin/shares` | Dashboard metrics, user search & role updates (password-confirmed), device revocation, threat analytics & alert triage, audit logs, sharing oversight |

---

## Project Structure

```text
.
├── backend/
│   ├── Dockerfile                          # Multi-stage Maven + JRE 17 image
│   ├── pom.xml                             # Spring Boot 4.0.9, Java 17, jjwt 0.12.7, PostgreSQL
│   └── src/
│       ├── main/java/com/securevault/
│       │   ├── admin/                      # AdminController, AdminService, AdminSharingController, SecurityConfig
│       │   ├── auth/                       # AuthController, LoginService, RegistrationService, MFA & SMTP
│       │   ├── common/                     # JWT interceptor, AuthRateLimitFilter, ClientIpResolver, ExceptionHandler
│       │   ├── threat/                     # ThreatTelemetry, RiskPolicy, DeviceMetadata, LocationProvider
│       │   └── vault/                      # VaultController, VaultService, VaultCrypto, Sharing, Breach, Notifications
│       └── test/java/com/securevault/      # Unit & PostgreSQL integration tests
├── database/
│   ├── schema.sql                          # Core PostgreSQL 16 schema + triggers
│   ├── bootstrap-app-user.sql              # Least-privilege securevault_app DB role
│   └── migrations/                         # Additive SQL migrations
├── frontend/
│   ├── package.json                        # React 18, Vite 8, Tailwind CSS v4, Lucide Icons, Vitest
│   ├── vite.config.js                      # Dev server (:3000) + /api proxy to :8080 + Tailwind plugin
│   └── src/
│       ├── App.jsx                         # Authenticated routing (Login, Register, UserDashboard, Graphite UI, Admin)
│       ├── admin/                          # AdminDashboard, adminApi, CSV/XLSX auditExport
│       ├── components/
│       │   ├── graphite-vault/             # Encrypted Graphite 3-pane UI (Sidebar, List, Inspector, Modals)
│       │   ├── UserDashboard.jsx           # User workspace (Overview, My Vault, Shares, Notifications, Security)
│       │   ├── VaultPanel.jsx              # Credential grid & modal workflow
│       │   └── ...                         # Login, Register, SecureShare, MfaSettingsPanel, AccountSecurityPanel
│       ├── services/                       # api.js, vaultApi.js, passwords.js
│       └── *.test.jsx                      # Vitest + Testing Library test suites
├── docs/                                   # Schema ERD, work tracker, implementation summary
├── docker-compose.yml                      # Postgres 16, db-bootstrap, hardened backend, optional tools (Redis/pgAdmin)
├── .env.example                            # Environment configuration template
└── package.json                            # Root convenience scripts delegating to frontend/
```

---

## Prerequisites & Environment Configuration

### Requirements
- **Docker Desktop** with Docker Compose (for PostgreSQL + containerized Spring Boot API)
- **Node.js 20+** and **npm** (for the unified React/Vite frontend)
- **Java 17** and **Maven** (optional, for running backend tests outside Docker)

### Configure Local Secrets
Copy [`.env.example`](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/.env.example) to `.env` (git-ignored) and populate unique random values:

```powershell
Copy-Item .env.example .env
```

Generate cryptographically random secrets in PowerShell:

```powershell
function New-RandomB64($len = 48) {
  $b = New-Object byte[] $len
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($b)
  [Convert]::ToBase64String($b)
}

$envContent = Get-Content .env -Raw
$envContent = $envContent -replace '(?m)^POSTGRES_PASSWORD=.*$', ("POSTGRES_PASSWORD=" + (New-RandomB64 24))
$envContent = $envContent -replace '(?m)^SECUREVAULT_DB_APP_PASSWORD=.*$', ("SECUREVAULT_DB_APP_PASSWORD=" + (New-RandomB64 24))
$envContent = $envContent -replace '(?m)^JWT_SECRET_BASE64=.*$', ("JWT_SECRET_BASE64=" + (New-RandomB64 48))
$envContent = $envContent -replace '(?m)^MFA_ENCRYPTION_KEY_BASE64=.*$', ("MFA_ENCRYPTION_KEY_BASE64=" + (New-RandomB64 48))
$envContent = $envContent -replace '(?m)^VAULT_ENCRYPTION_KEY_BASE64=.*$', ("VAULT_ENCRYPTION_KEY_BASE64=" + (New-RandomB64 48))
Set-Content .env $envContent
```

| Variable | Required | Purpose |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | Yes | PostgreSQL superuser password |
| `SECUREVAULT_DB_APP_PASSWORD` | Yes | Password for restricted `securevault_app` DB role |
| `JWT_SECRET_BASE64` | Yes | Signing key for JWT authentication tokens |
| `MFA_ENCRYPTION_KEY_BASE64` | Recommended | Dedicated key for encrypting stored TOTP seeds |
| `VAULT_ENCRYPTION_KEY_BASE64` | Recommended | Dedicated key for encrypting stored vault credentials |
| `JWT_EXPIRATION_SECONDS` | Optional | Token TTL in seconds (default `900`) |
| `SECUREVAULT_FAILED_LOGIN_THRESHOLD` | Optional | Failed-login alert threshold (default `4`) |
| `SECUREVAULT_FAILED_LOGIN_WINDOW_MINUTES` | Optional | Failed-login detection window (default `5`) |
| `SECUREVAULT_TRUSTED_PROXY_CIDRS` | Optional | Comma-separated trusted reverse proxy CIDRs |
| `SPRING_MAIL_*`, `SECUREVAULT_MAIL_FROM` | Optional | Gmail/SMTP settings for risk-based email MFA codes |

> **Important:** Keep `JWT_SECRET_BASE64`, `MFA_ENCRYPTION_KEY_BASE64`, and `VAULT_ENCRYPTION_KEY_BASE64` stable after users enroll or store credentials. Rotating them without migration invalidates active tokens or prevents decrypting existing secrets.

---

## Running the Application

### 1. Start PostgreSQL & Spring Boot Backend
Ensure **Docker Desktop** is running, then launch the stack from the repository root:

```powershell
docker compose up --build -d
docker compose ps
```

Verify the backend health endpoint:

```powershell
Invoke-RestMethod http://localhost:8080/api/health
```

*(Optional tools profile for Redis & pgAdmin: `docker compose --profile tools up -d`)*

### 2. Start the Unified Frontend

```powershell
npm --prefix frontend ci
npm run dev
```

Open **`http://127.0.0.1:3000`** in your browser. Vite proxies all `/api` requests to `http://127.0.0.1:8080`.

---

## Bootstrapping the First Administrator

Public registration always assigns `ROLE_USER`. To promote the initial administrator account:

1. Register an account through the UI at `http://127.0.0.1:3000`.
2. Connect to PostgreSQL and grant `ROLE_ADMIN`:

```powershell
docker compose exec postgres psql -U postgres -d securevault_db
```

```sql
INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id
FROM users u CROSS JOIN roles r
WHERE lower(u.email) = lower('admin@example.com')
  AND r.role_name = 'ROLE_ADMIN'
ON CONFLICT DO NOTHING;
```

After bootstrapping, existing administrators can promote or demote other users directly from the **Admin Console** (`Users & roles`) with password confirmation.

---

## Testing & Production Builds

### Frontend Tests & Build
```powershell
npm --prefix frontend test
npm --prefix frontend run build
```

### Backend Tests
```powershell
cd backend
mvn test
```

---

## Security Architecture & Hardening

- **Container Hardening:** The backend container in [docker-compose.yml](file:///c:/Users/hiima/Desktop/Infosys%20Springboard%20Project/docker-compose.yml) runs with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, a bounded `/tmp` tmpfs, and loopback-only port bindings (`127.0.0.1:8080`, `127.0.0.1:5432`).
- **Least-Privilege Database Access:** The application connects as `securevault_app`, not `postgres`. Audit and security event history tables restrict `UPDATE` and `DELETE`.
- **Zero-Leakage List Endpoints:** Vault listing APIs never return decrypted passwords or notes; decryption occurs only on authorized single-item read requests.
- **Client-Side Hygiene:** The Encrypted Graphite UI clears decrypted secrets from React state on vault lock/idle timeout and wipes copied secrets from the clipboard after 30 seconds.
- **Safe Exports:** Admin CSV exports escape cells and neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`); `.xlsx` workbooks are built locally in-browser via `fflate`.
