# Design: SecretVault + DeployBoard (Google & Keycloak OIDC SSO)

## 1. Intent & Why
Replace the previous PQC document-signing demo (`QuantumVault / QuantumVerify`) with two genuinely distinct, purpose-separated web services connected via **Keycloak 26 OIDC SSO + Google Identity Provider**:
- **Service A (`SecretVault`, `http://localhost:3001`)**: An encrypted secrets & API key vault that stores, rotates, and signs sensitive credentials using Envelope Encryption (`AES-256-GCM` + DEK/KEK wrapping) and `Ed25519` digital signatures.
- **Service B (`DeployBoard`, `http://localhost:3002`)**: An independent release & deployment dashboard that tracks project versions (`dev` / `staging` / `prod`), rollbacks, and cryptographically verified secret snapshots fetched from `SecretVault` using the logged-in user's Keycloak `Bearer` access token.

The primary assignment goal is demonstrating **end-to-end SSO & Single Logout (SLO)** across two independent web apps with **Google Login brokered through Keycloak**, plus **OIDC Access Token propagation** over REST API endpoints and **zero-plaintext encrypted secret storage**.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Google + Keycloak SSO**: Single sign-on across `SecretVault` and `DeployBoard` via Keycloak 26 Identity Brokering (`Sign in with Google`) alongside local test accounts (`alice`, `bob`) so 2-user isolation and offline/grader testing always work.
- **RP-Initiated Single Logout (SLO) & Logout Return Endpoints**: Logging out from either service (`GET /logout`) destroys the local Express session and redirects to Keycloak's `end_session_endpoint` with an explicit `post_logout_redirect_uri` (`http://localhost:3001/logged-out` or `http://localhost:3002/logged-out`, whitelisted in each Keycloak client's `post.logout.redirect.uris`). Both `/logged-out` endpoints are public (preventing redirect loops), display a clear logout confirmation with re-login / cross-service links, and Keycloak session termination immediately invalidates access on the other service via token introspection.
- **Zero-DB Lightweight Persistence**: Plain local JSON files (`data/vault.json` for Service A, `data/deployments.json` for Service B) — no external database servers.
- **Envelope Encryption + Integrity**: Every secret is encrypted with a unique random 256-bit DEK (`AES-256-GCM`), wrapped by a versioned KEK (`AES-256-GCM`), and signed with `Ed25519`. Plaintext is never persisted to disk.
- **Cross-Service REST Endpoints**: `DeployBoard` consumes `SecretVault` endpoints (`GET /api/secrets`, `POST /api/bundles/sign`, `GET /api/keys/public`) by forwarding the user's Keycloak `Authorization: Bearer <access_token>`.
- **Clean GitHub Transition**: Archive the existing PQC codebase to `archive/pqc-v1`, then replace `main` with the new `SecretVault + DeployBoard` codebase, updated README, and Google+Keycloak setup guide.

### Non-Goals
- No external database (PostgreSQL/MySQL/SQLite/Redis).
- No production HA, TLS termination, or role-based access control (RBAC) — authorization is strictly per-user ownership (`ownerSub`) so Google SSO users work immediately without manual role assignment. *(Builder call)*
- No frontend build pipeline (React/Vite/Webpack) — keep zero-build Vanilla HTML/CSS/JS served by Express.

### Anti-Goals
- **Single-app feel**: Service B must have its own domain, UI identity, and standalone release/rollback workflow — not just be a secondary tab of Service A.
- **Credential leakage**: Google OAuth `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` must NEVER be committed to Git; `.env` must remain gitignored and `.env.example` used as template.
- **Native binary failures on Windows**: Use only Node.js built-in `crypto` (no `bcrypt`, `sodium-native`, or native addons blocked by Windows App Control).
- **Destroying workspace PDFs**: Never modify or delete the 8 lecture `.pdf` files in the repository root.

## 3. Constraints
- **Runtime**: Node.js (ESM, `"type": "module"`), Express 4, `express-session`, Node.js built-in `crypto` and `fetch`.
- **IdP**: Keycloak 26 via Docker Compose (`http://localhost:8080`), auto-importing `keycloak/realm-export.json` (`secret-sso` realm).
- **Localhost Cookie Isolation**: Service A MUST use cookie `sid.vault` and Service B MUST use `sid.deploy` so Express sessions on `localhost` never collide.
- **Google OAuth Redirect URI**: Must point to Keycloak's broker endpoint:
  `http://localhost:8080/realms/secret-sso/broker/google/endpoint`

## 4. Approaches Considered

### Approach A (Selected): Separated REST API Architecture with Bearer Token Propagation
- Service A owns `data/vault.json` and exposes authenticated REST endpoints accepting either its local session cookie (`sid.vault`) OR a Keycloak `Authorization: Bearer <access_token>` (validated via Keycloak `/protocol/openid-connect/token/introspect`).
- Service B owns `data/deployments.json`, manages releases/rollbacks independently, and calls Service A's REST API using the current user's Keycloak Access Token when listing bindable secrets or signing a release manifest.
- **Tradeoff**: Both servers should run together (`npm start`) for cross-service secret binding, but the architecture cleanly demonstrates both browser SSO (OIDC) and service-to-service API authorization (OAuth2 Bearer + Introspection).

### Approach B (Rejected): Shared Local JSON Store
- Both services read/write a single `data/store.json` directly via a shared JS module.
- **Why rejected**: Eliminates cross-service REST API calls and Bearer token propagation, weakening the two-independent-services SSO story.

## 5. Decided Architecture & Component Design

### 5.1 Keycloak Realm (`secret-sso`) & Google IdP
- **`keycloak/realm-export.json`**:
  - Realm: `secret-sso`
  - Clients:
    - `secret-vault` (`http://localhost:3001/*`, PKCE S256, `secret-vault-client-secret`, confidential client for token exchange + introspection)
    - `deploy-board` (`http://localhost:3002/*`, PKCE S256, `deploy-board-client-secret`, confidential client for token exchange + introspection)
  - Local test users: `alice` (`alice1234`, `alice@example.com`), `bob` (`bob1234`, `bob@example.com`)
- **Google IdP Setup**:
  - `.env.example` documents `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `VAULT_MASTER_KEY`, and Keycloak admin credentials.
  - `scripts/setup-google-idp.js` (`npm run setup:google`) reads `.env`, authenticates against Keycloak Admin REST API, and creates/updates the `google` Identity Provider in realm `secret-sso` (idempotent, with `prompt: "select_account"` so re-login after SLO always shows the Google account chooser).
  - README + docs include step-by-step Google Cloud Console instructions (OAuth consent screen → External + Test users → Web App OAuth Client → Redirect URI `http://localhost:8080/realms/secret-sso/broker/google/endpoint`).

### 5.2 Shared Modules (`shared/`)
- `shared/config.js`: Reads `.env` (via lightweight zero-dep `.env` loader or `process.loadEnvFile` fallback), exports URLs, realm name, client configs, and master key material.
- `shared/oidc.js`:
  - Auth Code + PKCE (`S256`) login (`/login`, `/callback`), RP-Initiated Logout (`/logout` → `/logged-out`).
  - Session middleware `requireAuth` (checks local session + Keycloak `/token/introspect` so SLO immediately invalidates the other service).
  - Dual auth middleware `requireAuthOrBearer` for Service A API endpoints (accepts either valid Express session OR `Authorization: Bearer <token>` verified via Keycloak `/token/introspect`, attaching `req.authUser = { sub, email, preferred_username, name }`).
- `shared/crypto.js`:
  - Envelope Encryption using Node.js built-in `crypto`:
    - Per-user versioned KEKs derived via HKDF-SHA256 from `VAULT_MASTER_KEY` + `ownerSub` + `kekVersion` (`v1`, `v2`, ...). *(Builder call: per-user KEK versioning ensures one user's rotation never affects another user.)*
    - Per-secret random 32-byte DEK; plaintext encrypted with `aes-256-gcm` (12-byte random IV + 16-byte authTag); DEK wrapped with current KEK using `aes-256-gcm`.
    - KEK rotation (`rotateWrappedDek`) unwraps DEK with old KEK and re-wraps with new KEK without touching secret ciphertext.
  - `Ed25519` keypair (auto-generated on first boot and persisted in `data/vault-keys.json` or derived/stored cleanly) for signing secret entries and release manifests, plus public-key verification helper.

### 5.3 Service A — `SecretVault` (`http://localhost:3001`, cookie `sid.vault`)
- **Store**: `data/vault.json` (gitignored). Structure:
  - `kekVersions`: map of `{ [ownerSub]: integer }` (defaults to `1` per user) *(Builder call)*
  - `secrets`: array of `{ id, ownerSub, ownerEmail, name, project, env, description, version, expiresAt, createdAt, updatedAt, crypto: { alg: 'AES-256-GCM', iv, ciphertext, authTag, wrappedDek, dekIv, dekAuthTag, kekVersion }, signature, keyFingerprint }`
- **Routes**:
  - `GET /` (protected UI), `GET /login`, `GET /callback`, `GET /logout`, `GET /logged-out` (public)
  - `GET /api/me` — OIDC user profile + token claims + Google/Keycloak IdP indicator
  - `GET /api/keys/public` — Public `Ed25519` verification key (PEM) + key fingerprint (allows Service B to verify signatures independently)
  - `GET /api/secrets` (`requireAuthOrBearer`) — Lists caller's secrets (metadata only, never plaintext) + caller's current `kekVersion`
  - `POST /api/secrets` (`requireAuth`) — Encrypts and stores a new secret, signs metadata+ciphertext hash with `Ed25519`
  - `PUT /api/secrets/:id` (`requireAuth`, owner-only) — Increments `version`, re-encrypts with fresh DEK, re-signs
  - `POST /api/secrets/:id/decrypt` (`requireAuth`, owner-only, else `403`) — Unwraps DEK, decrypts plaintext on demand (owners may still decrypt their own expired secrets to inspect/rotate them)
  - `DELETE /api/secrets/:id` (`requireAuth`, owner-only) — Deletes secret
  - `POST /api/keys/rotate` (`requireAuth`) — Increments caller's `kekVersions[ownerSub]` and re-wraps all DEKs of the caller's secrets
  - `POST /api/bundles/sign` (`requireAuthOrBearer`) — Accepts `{ project, env, secretIds }`, verifies ownership of every requested secret, rejects expired secrets (`expiresAt < now`) with `400 Bad Request` *(Builder call)*, builds a canonical manifest (`bundleId`, `ownerSub`, `project`, `env`, `issuedAt`, `secrets: [{ id, name, version, ciphertextSha256 }]`), signs it with `Ed25519`, and returns `{ manifest, signature, keyFingerprint }`

### 5.4 Service B — `DeployBoard` (`http://localhost:3002`, cookie `sid.deploy`)
- **Store**: `data/deployments.json` (gitignored). Structure:
  - `releases`: array of `{ id, ownerSub, ownerEmail, project, version, env, notes, status: 'deployed' | 'rolled-back', deployedAt, rolledBackAt, secretBundle: { manifest, signature, keyFingerprint } | null }`
- **Routes**:
  - `GET /` (protected UI), `GET /login`, `GET /callback`, `GET /logout`, `GET /logged-out` (public)
  - `GET /api/me` — OIDC user profile + token claims
  - `GET /api/vault-secrets` (`requireAuth`) — Proxies `GET http://localhost:3001/api/secrets` with `Authorization: Bearer <req.session.tokens.access_token>`
  - `GET /api/releases` (`requireAuth`) — Lists caller's releases (filterable by `project` / `env`)
  - `POST /api/releases` (`requireAuth`) — Creates a release; if `secretIds` provided, calls `POST http://localhost:3001/api/bundles/sign` with caller's `Bearer` token and attaches the signed `secretBundle`
  - `POST /api/releases/:id/verify` (`requireAuth`, owner-only, else `403`) — Fetches `SecretVault`'s public key (`GET /api/keys/public`) and cryptographically verifies the release's `Ed25519` `secretBundle` signature (supports optional `tamperTest: true` to demonstrate signature failure on 1-byte modification) *(Builder call: consistent per-user isolation across DeployBoard)*
  - `POST /api/releases/:id/rollback` (`requireAuth`, owner-only) — Marks release as `rolled-back` and records timestamp

### 5.5 Git & Repository Plan
1. Create and push branch `archive/pqc-v1` from current `main` (preserving the previous PQC project cleanly).
2. Implement `SecretVault + DeployBoard` on `main`, removing obsolete PQC files and `@noble/post-quantum` dependency.
3. Verify with automated tests (`node --test tests/*.test.js`), live server smoke tests, and Keycloak Docker Compose validation.
4. Update `AGENTS.md`, `README.md`, and `docs/GOOGLE_SSO_SETUP.md`, then push `main` to `origin`.

## 6. Left to the Builder
- Visual styling and layout of Service A (`SecretVault`, dark emerald/slate vault aesthetic) and Service B (`DeployBoard`, crisp slate/indigo ops-board aesthetic) so the two apps look unmistakably distinct at a glance.
- Exact unit/integration test cases covering Envelope Encryption, KEK rotation, Ed25519 verification + tamper detection, owner-only `403` enforcement, and Bearer token middleware.
- Exact error message wording and empty-state UX.
