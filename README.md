# SecureVault -- Password Manager

SecureVault is a password management application with a Spring Boot
backend, PostgreSQL database, and React + Vite frontend. It provides
user authentication, multi-factor authentication, encrypted credential
storage, secure sharing, and administrative monitoring.

## Features

### User features

-   User registration and BCrypt-based login.
-   Session and device management, logout, account lockout, and request
    throttling.
-   Authenticator-based multi-factor authentication (MFA), with locally
    generated QR enrollment and encrypted authenticator seeds.
-   Risk-based email login challenges for accounts that do not use TOTP.
-   Encrypted vault operations, including create, read, update, and
    delete.
-   Credential categories, favorites, password generation, and password
    health checks.
-   Notifications and account security settings.
-   Internal credential sharing with expiry, revocation, and sharing
    history.
-   External email invitations with recipient OTP verification, optional
    one-time retrieval, and owner-controlled revocation.

### Administrative features

-   Admin overview dashboard.
-   User and role management.
-   Threat analysis and audit trail.
-   Audit exports and read-only sharing activity.
-   Vault metadata, account security, and system health views.

### Email delivery

-   HTML email invitations with plain-text fallback.
-   Mailpit for local email testing or Gmail SMTP for email delivery.

## Security considerations and current limitations

-   Encryption is performed on the server. An operator who has access to
    both the database and the encryption keys may be able to decrypt
    stored credentials.
-   Monitoring APIs return metadata rather than decrypted vault
    contents.
-   There is currently no recovery-code workflow for a lost
    authenticator.
-   External shares enforce expiry when accessed, but a separate
    external-expiry audit event is not currently generated.

## Technology stack

  Layer            Technology
  ---------------- -----------------------------
  Backend          Java, Spring Boot
  Database         PostgreSQL
  Frontend         React, Vite
  Authentication   BCrypt, JWT, TOTP-based MFA
  Email            Mailpit / Gmail SMTP
  Local services   Docker Compose

## Prerequisites

Install the following tools before running the application:

-   Docker Desktop with Linux containers.
-   Docker Compose 2.24.4 or later (required for the local Compose
    override's `!override` tag).
-   Java 17 or later.
-   Maven 3.9 or later.
-   Node.js 22.12 or later, or Node.js 24 LTS.
-   npm.

The local configuration uses a separate Compose project and database
volume. Its default published ports are:

  Service                      Port
  ----------------------- ---------
  PostgreSQL                `25432`
  Backend                   `28080`
  Frontend                   `4300`
  Mailpit web interface     `28025`

Published services bind to loopback for local development.

## Local setup

The commands in this section use PowerShell.

### 1. Clone the repository

``` powershell
git clone <YOUR_REPOSITORY_URL>
cd <YOUR_REPOSITORY_FOLDER>
```

### 2. Configure local environment variables

Copy the example environment file:

``` powershell
Copy-Item .env.example .env
notepad .env
```

Set the following values in `.env`:

-   `POSTGRES_PASSWORD`
-   `SECUREVAULT_DB_APP_PASSWORD`
-   `JWT_SECRET_BASE64`
-   `MFA_ENCRYPTION_KEY_BASE64`
-   `VAULT_ENCRYPTION_KEY_BASE64`

Use different random passwords for the two database password fields.
Generate three distinct Base64 values, each encoding 48 random bytes,
for the JWT, MFA, and vault keys.

The following PowerShell snippet generates one value and copies it to
the clipboard without printing it in the terminal. Run it separately for
each key:

``` powershell
$bytes = New-Object byte[] 48
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
Set-Clipboard ([Convert]::ToBase64String($bytes))
$rng.Dispose()
```

Paste each generated value into the appropriate `.env` field. Clear the
clipboard after use:

``` powershell
Set-Clipboard ''
```

**Important:** Keep encryption and signing keys private and stable once
data exists. Changing the JWT signing key invalidates existing tokens.
Changing the MFA encryption key makes enrolled authenticator seeds
unreadable. Changing the vault encryption key can make stored
credentials unreadable unless a deliberate decrypt-and-re-encrypt
migration is performed.

Do not commit `.env`, real credentials, private keys, database exports,
or account data to Git.

Set `SECUREVAULT_EXTERNAL_BASE_URL` to the frontend origin. The default
local value is `http://127.0.0.1:4300`. Leave trusted proxy CIDRs empty
for direct local use. Only configure proxies that you control.

### 3. Start the backend and Mailpit

Open a fresh PowerShell terminal from the repository root:

``` powershell
$base = @('-p', 'securevaultpersonal', '-f', 'docker-compose.yml', '-f', 'compose.local.yml')

docker compose --env-file .env @base -f compose.mailpit.yml config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Complete the local configuration.' }

docker compose --env-file .env @base -f compose.mailpit.yml up -d --build
docker compose --env-file .env @base -f compose.mailpit.yml ps

Invoke-RestMethod http://127.0.0.1:28080/api/health
```

Mailpit is available at:

-   Web interface: `http://127.0.0.1:28025`
-   SMTP host from inside Docker: `mail-test:1025`

Mailpit is intended for local testing and does not deliver messages to
public email addresses. Use fictional `@example.test` recipients during
local demos.

On a fresh installation, the bootstrap process provisions the restricted
database role, applies `database/schema.sql`, and reapplies privileges.
The schema includes the additive migrations. No user accounts or vault
contents are seeded.

### 4. Start the frontend

Open another terminal:

``` powershell
Set-Location frontend
npm.cmd ci

$env:VITE_API_TARGET = 'http://127.0.0.1:28080'
npm.cmd run dev -- --port 4300
```

Open `http://127.0.0.1:4300` in your browser.

The frontend contains both User Login and Admin Login. Registration
creates a regular user account with `ROLE_USER`. Accounts with both user
and admin roles can enter the selected workspace.

The development server proxies `/api` requests to the configured
backend. A localhost invitation can only be opened on the same machine.
Remote sharing requires a reachable HTTPS origin and a same-origin
`/api` proxy.

The external recipient entry point (`external.html`) does not load
third-party fonts, icons, or analytics. Passwords remain masked until
explicitly revealed or copied.

## Configure Gmail SMTP (optional)

To use Gmail instead of Mailpit:

1.  Enable Google 2-Step Verification.
2.  Generate a Google App Password.
3.  Copy `gmail.env.example` to a private directory outside the
    repository and any cloud-synced folders.
4.  Set `SPRING_MAIL_USERNAME` and `SPRING_MAIL_PASSWORD` in that
    private file. Remove spaces from the App Password.

For example, use:

``` text
%LOCALAPPDATA%/SecureVault-Personal-SMTP/gmail.env
```

Restrict access to the file and its directory to your Windows user.

In a fresh PowerShell terminal where SMTP environment variables are not
already set:

``` powershell
$gmail = Join-Path $env:LOCALAPPDATA 'SecureVault-Personal-SMTP/gmail.env'
$base = @('-p', 'securevaultpersonal', '-f', 'docker-compose.yml', '-f', 'compose.local.yml')

docker compose --env-file .env --env-file $gmail @base -f compose.gmail.yml config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Complete the private Gmail configuration.' }

docker compose --env-file .env --env-file $gmail @base -f compose.gmail.yml up -d --build --no-deps backend
```

Start the database and bootstrap in Mailpit mode first on a fresh
installation. Use exactly one SMTP override at a time. Gmail uses
`smtp.gmail.com:587` with authentication, STARTTLS, and
certificate/hostname validation.

All email flows use the configured transport, including login codes,
failure alerts, invitations, and recipient codes. SMTP success indicates
that the server accepted the message; it does not confirm inbox
delivery. Automated tests mock SMTP. Obtain recipient approval before
manually testing real email delivery.

To switch back to Mailpit:

``` powershell
docker compose --env-file .env @base -f compose.mailpit.yml up -d --no-deps mail-test
docker compose --env-file .env @base -f compose.mailpit.yml up -d --no-deps backend
```

## Create the first local administrator

1.  Register a separate demo account through the application.
2.  Confirm the exact username and that the account is active.
3.  Open a PostgreSQL shell:

``` powershell
docker compose --env-file .env @base -f compose.mailpit.yml exec postgres psql -U postgres -d securevault_db
```

At the `psql` prompt, replace `demo-admin` with the confirmed username:

``` sql
BEGIN;

SELECT username, is_active
FROM users
WHERE username = 'demo-admin';

INSERT INTO user_roles(user_id, role_id)
SELECT u.id, r.id
FROM users u
CROSS JOIN roles r
WHERE u.username = 'demo-admin'
  AND u.is_active
  AND r.role_name = 'ROLE_ADMIN'
ON CONFLICT DO NOTHING;

COMMIT;
```

This adds `ROLE_ADMIN` while retaining `ROLE_USER`. Sign in again
through Admin Login and complete MFA. Existing administrators can manage
roles through the Users & roles section after password confirmation.

## Database schema and migrations

For a fresh installation, use the bootstrap process described above.

For an existing database:

1.  Take a secure backup outside the repository.
2.  Review the required incremental migration.
3.  Apply the migration with `ON_ERROR_STOP`.

Example:

``` powershell
Get-Content -Raw database/migrations/20261116_external_shares.sql |
  docker compose --env-file .env @base -f compose.mailpit.yml exec -T postgres psql -X -1 -U postgres -d securevault_db -v ON_ERROR_STOP=1
```

Do not import another installation's data unless you have its original
encryption keys and have reviewed the migration procedure.

## Run tests

### Backend tests

From the repository root:

``` powershell
mvn.cmd -f backend/pom.xml test
```

### Frontend tests and production build

``` powershell
Set-Location frontend
npm.cmd ci
npm.cmd test -- --maxWorkers=2 --testTimeout=20000
npm.cmd run build
```

The frontend build produces both `index.html` and `external.html`.

Unit tests mock email delivery and use synthetic fixtures. PostgreSQL
integration tests are opt-in and reject databases that do not use the
designated disposable test database name and marker. See
`tests/README.md` for instructions to start a separate throwaway
PostgreSQL test container.

**Never run tests against your application database.**

## External-sharing demo

Use synthetic credentials and test email addresses for this walkthrough.

1.  Sign in with a test User account and add a synthetic credential in
    My Vault.
2.  Open Secure Share and choose External Recipient.
3.  Enter `recipient@example.test`, select an expiry, and optionally
    enable one-time retrieval.
4.  Find the invitation in Mailpit and open it in a private browser
    window.
5.  Request the verification code, retrieve it from Mailpit, verify it,
    and explicitly retrieve the credential.
6.  Check masking, reveal, copy, and close behavior.
7.  Review Shared by Me, Sharing History, and Admin Sharing Activity.
8.  Create another share, revoke it, and verify that future access is
    blocked.

## Stop the application

Stop the Vite development server with `Ctrl+C` in its terminal. Then
stop the Docker services:

``` powershell
docker compose --env-file .env @base -f compose.mailpit.yml stop
```

If Gmail SMTP is active, use the Gmail Compose override instead.
Stopping the services preserves the database volume.

## Project structure

The main source directories are:

  -----------------------------------------------------------------------
  Directory                           Purpose
  ----------------------------------- -----------------------------------
  `backend/src`                       Backend API, authentication, MFA,
                                      vault operations, threat
                                      monitoring, and backend tests

  `frontend/src`                      React User and Admin screens,
                                      shared layout, services, and
                                      frontend tests

  `database`                          Database schema, role bootstrap,
                                      and migrations

  `docs`                              Design notes and project
                                      documentation

  `testing/postman`                   Postman collection, local
                                      environment, and API testing guide
  -----------------------------------------------------------------------

The executable source code and current setup instructions define the
application's behavior. Some older documents in `docs` may describe
earlier development milestones.

## Postman API testing

Import the following files into Postman:

-   `testing/postman/SecureVault.postman_collection.json`
-   The matching local Postman environment.
-   `testing/postman/POSTMAN_TEST_GUIDE.md` for setup and execution
    instructions.

Individual request folders are also available under
`testing/postman/split-collections`.

The supplied Postman pack targets backend port `18080`, frontend port
`3300`, and Mailpit port `18025`. These differ from the default isolated
local setup described above.

To use the Postman pack with a fresh installation, use those ports only
if they are available. Set the following values in your private
configuration:

``` text
SECUREVAULT_API_PORT=18080
SECUREVAULT_MAILPIT_PORT=18025
SECUREVAULT_EXTERNAL_BASE_URL=http://127.0.0.1:3300
```

Start Vite with:

``` powershell
$env:VITE_API_TARGET = 'http://127.0.0.1:18080'
npm.cmd run dev -- --port 3300
```

Do not start a second stack on ports already in use. The Postman
collection includes target-origin guards. MFA and OTP entry are manual,
and synthetic-only write operations require explicit per-request arming.

Never export Postman environments after entering secrets, and do not
include credentials in screenshots.

The Postman pack has not necessarily been executed in your local
environment. See `docs/TEAM3_INTEGRATION_VERIFICATION.md` for the
integration verification notes and remaining limitations.

## Repository hygiene

Before pushing this project to a public or personal Git repository,
verify that the following are excluded:

-   `.env` and all files containing real secrets.
-   Gmail SMTP configuration and App Passwords.
-   Private keys and encryption keys.
-   Database dumps, exports, and real user data.
-   Local dependency folders and generated build artifacts, where
    applicable.

Keep `.env.example` populated only with safe placeholder values. Review
the staged files before every push:

``` bash
git status
git diff --cached
```

Never commit production credentials or real vault data.
