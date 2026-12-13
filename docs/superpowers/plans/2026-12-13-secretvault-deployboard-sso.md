# SecretVault + DeployBoard (Google & Keycloak OIDC SSO) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Archive the existing PQC codebase to `archive/pqc-v1`, then replace `main` with two independent Node.js/Express web services — `SecretVault` (`:3001`) and `DeployBoard` (`:3002`) — connected via Keycloak 26 OIDC SSO + Google Identity Broker, RP-Initiated Single Logout (`/logged-out` return endpoints), Envelope Encryption (`AES-256-GCM` + per-user KEK/DEK wrapping), `Ed25519` manifest signing, and Bearer token REST API propagation.

**Architecture:** `SecretVault` owns `data/vault.json` and exposes REST endpoints accepting either its session cookie (`sid.vault`) or a Keycloak `Authorization: Bearer <access_token>` validated via `/token/introspect`. `DeployBoard` owns `data/deployments.json` (`sid.deploy`) and calls `SecretVault` over HTTP with the logged-in user's Bearer token to list bindable secrets, obtain `Ed25519`-signed release manifests, and verify them independently using `SecretVault`'s public key.

**Tech Stack:** Node.js (ESM, built-in `crypto`, `fetch`, `node:test`), Express 4, `express-session`, `concurrently`, Keycloak 26 (Docker Compose), Vanilla HTML/CSS/JS.

**Spec:** `docs/superpowers/specs/2026-12-13-secretvault-deployboard-sso-design.md`

## Global Constraints
- Pure Node.js built-in `crypto` only — no native C++ addons (Windows App Control).
- Zero external DB servers — lightweight local JSON files (`data/vault.json`, `data/deployments.json`, `data/vault-keys.json`), all gitignored.
- Distinct `localhost` session cookies: `sid.vault` (Service A, `:3001`) and `sid.deploy` (Service B, `:3002`).
- Public `/logged-out` return endpoint on both services whitelisted in Keycloak client `post.logout.redirect.uris` to prevent logout redirect loops.
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` MUST only live in gitignored `.env`; never commit real credentials.
- Never modify or delete the 8 lecture `.pdf` files in the workspace root.

## Review Focus
1. **Tampered or malformed `Authorization: Bearer` header on Service A**: Missing/non-Bearer header or inactive token from `/token/introspect` must return `401 Unauthorized` without crashing.
2. **Cross-user access on `SecretVault` & `DeployBoard`**: User B attempting `PUT`/`DELETE`/`decrypt` on User A's secret, or binding User A's secret ID in `POST /api/bundles/sign`, or calling `verify`/`rollback` on User A's release must receive `403 Forbidden`.
3. **Expired secret binding vs. owner decryption**: A secret with `expiresAt` in the past must be rejected (`400 Bad Request`) by `POST /api/bundles/sign`, while still allowing the owner to `decrypt` and `PUT` (update) it in `SecretVault`.
4. **Corrupted ciphertext / authTag / signature**: Flipping 1 byte in `ciphertext`, `wrappedDek`, or `manifest` must fail decryption (`AES-256-GCM` auth failure) or signature verification (`valid: false`).
5. **Service A unreachable when Service B calls `/api/vault-secrets` or `/api/releases` with `secretIds`**: Service B must return a clean `502 Bad Gateway` JSON error rather than an unhandled promise rejection.

---

### Task 1: Archive PQC v1, Clean Workspace, and Configure Keycloak + Google IdP

**Files:**
- Modify: `package.json`, `.gitignore`, `docker-compose.yml`, `keycloak/realm-export.json`
- Create: `.env.example`, `scripts/setup-google-idp.js`
- Delete (after branching `archive/pqc-v1`): obsolete PQC files in `service-a/`, `service-b/`, `shared/`, `tests/`, `docs/SERVICE_REPORT.md`, `AGENT_HANDOFF.md`

**Interfaces:**
- Produces:
  - Git branch `archive/pqc-v1` pushed to `origin`
  - Keycloak realm `secret-sso` with clients `secret-vault` (`secret-vault-client-secret`, `post.logout.redirect.uris: http://localhost:3001/logged-out`) and `deploy-board` (`deploy-board-client-secret`, `post.logout.redirect.uris: http://localhost:3002/logged-out`), plus local users `alice` / `bob`
  - CLI script `scripts/setup-google-idp.js` (`npm run setup:google`) that idempotently configures Keycloak's `google` IdP with `prompt: "select_account"` from `.env`

- [ ] **Step 1: Archive current `main` to `archive/pqc-v1` and push**
  Run: `git checkout -b archive/pqc-v1; git push -u origin archive/pqc-v1; git checkout main`
  Expected: `archive/pqc-v1` exists on `origin`; working tree is back on `main`.

- [ ] **Step 2: Update `.gitignore`, `package.json`, `.env.example`, and `docker-compose.yml`**
  - `.gitignore`: ignore `data/*.json`, `data/*.tmp`, `.env`, `node_modules/`, `*.pdf`.
  - `package.json`: name `secret-vault-deploy-board-sso`, remove `@noble/post-quantum`, keep `express`, `express-session`, `concurrently`; scripts: `start`, `start:a`, `start:b`, `setup:google`, `test`.
  - `.env.example`: `KEYCLOAK_URL=http://localhost:8080`, `KEYCLOAK_REALM=secret-sso`, `KEYCLOAK_ADMIN=admin`, `KEYCLOAK_ADMIN_PASSWORD=admin`, `GOOGLE_CLIENT_ID=`, `GOOGLE_CLIENT_SECRET=`, `VAULT_MASTER_KEY=change-me-32-byte-secret-for-dev`, `SESSION_SECRET_VAULT=vault-session-secret`, `SESSION_SECRET_DEPLOY=deploy-session-secret`.
  - `docker-compose.yml`: container name `secret-sso-keycloak`, `quay.io/keycloak/keycloak:26.0`, `start-dev --import-realm`, port `8080:8080`.

- [ ] **Step 3: Replace `keycloak/realm-export.json` with `secret-sso` realm**
  - Define realm `secret-sso`, `loginWithEmailAllowed: true`, `registrationAllowed: false`.
  - Clients `secret-vault` (`http://localhost:3001/*`, `attributes["post.logout.redirect.uris"] = "http://localhost:3001/logged-out"`, `attributes["pkce.code.challenge.method"] = "S256"`) and `deploy-board` (`http://localhost:3002/*`, `attributes["post.logout.redirect.uris"] = "http://localhost:3002/logged-out"`, `attributes["pkce.code.challenge.method"] = "S256"`).
  - Local test users `alice` (`alice1234`, `alice@example.com`) and `bob` (`bob1234`, `bob@example.com`).

- [ ] **Step 4: Write `scripts/setup-google-idp.js`**
  - Reads `.env` (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_ADMIN`, `KEYCLOAK_ADMIN_PASSWORD`).
  - Obtains admin token from `/realms/master/protocol/openid-connect/token`, checks `GET /admin/realms/{realm}/identity-provider/instances/google`, and `POST`s or `PUT`s provider config `{ alias: 'google', providerId: 'google', enabled: true, trustEmail: true, config: { clientId, clientSecret, defaultScope: 'openid profile email', prompt: 'select_account' } }`.
  - Exits with a clear message if `GOOGLE_CLIENT_ID` or `GOOGLE_CLIENT_SECRET` is empty.

- [ ] **Step 5: Validate JSON and remove obsolete PQC source files**
  Run: `node -e "JSON.parse(require('fs').readFileSync('keycloak/realm-export.json','utf8')); console.log('realm OK')"` and `npm install`
  Expected: `realm OK` and clean `node_modules` without `@noble/post-quantum`.

- [ ] **Step 6: Commit Task 1**
  Commit message: `chore: archive pqc-v1 and scaffold secret-sso keycloak + google setup`

---

### Task 2: Shared Config & Envelope Encryption + Ed25519 Crypto (`shared/config.js`, `shared/crypto.js`)

**Files:**
- Create: `shared/config.js`, `shared/crypto.js`
- Test: `tests/crypto.test.js`

**Interfaces:**
- Produces in `shared/config.js`:
  - `loadEnv()` (reads `.env` if present without overriding existing `process.env`)
  - `config` object: `{ keycloakUrl, realm, serviceAUrl, serviceBUrl, vaultMasterKey, sessionSecretVault, sessionSecretDeploy, clients: { vault: { clientId, clientSecret, redirectUri, postLogoutRedirectUri, cookieName: 'sid.vault' }, deploy: { clientId, clientSecret, redirectUri, postLogoutRedirectUri, cookieName: 'sid.deploy' } } }`
- Produces in `shared/crypto.js`:
  - `deriveKek(masterKey: string, ownerSub: string, kekVersion: number) -> Buffer` (32 bytes via `crypto.hkdfSync('sha256', ...)`)
  - `encryptSecret(plaintext: string, masterKey: string, ownerSub: string, kekVersion: number) -> { alg: 'AES-256-GCM', iv, ciphertext, authTag, wrappedDek, dekIv, dekAuthTag, kekVersion }` (all binary fields base64)
  - `decryptSecret(cryptoBlob, masterKey: string, ownerSub: string) -> string`
  - `rotateWrappedDek(cryptoBlob, masterKey: string, ownerSub: string, newKekVersion: number) -> cryptoBlob` (unwraps DEK with old `kekVersion`, re-wraps with `newKekVersion`, preserves `ciphertext`/`iv`/`authTag`)
  - `loadOrCreateSigningKeypair(keyFilePath: string) -> { privateKeyPem, publicKeyPem, keyFingerprint }` (`Ed25519`)
  - `canonicalJson(obj) -> string` (deterministic sorted-key JSON)
  - `signPayload(obj, privateKeyPem: string) -> string` (base64 `Ed25519` signature over `canonicalJson(obj)`)
  - `verifyPayload(obj, signatureBase64: string, publicKeyPem: string) -> boolean`
  - `sha256Hex(str: string) -> string`

- [ ] **Step 1: Write failing tests in `tests/crypto.test.js`**
  - Round-trip `encryptSecret` → `decryptSecret` returns exact plaintext; ciphertext does not contain plaintext.
  - Wrong `ownerSub` or wrong `masterKey` fails decryption.
  - 1-byte tamper in `ciphertext` or `wrappedDek` throws auth-tag error.
  - `rotateWrappedDek` bumps `kekVersion` from `1` to `2`, preserves `ciphertext`, and still decrypts to original plaintext.
  - `signPayload` / `verifyPayload` returns `true` for original object (even with reordered keys) and `false` for 1-byte tampered payload or signature.

- [ ] **Step 2: Run test to verify it fails**
  Run: `node --test tests/crypto.test.js`
  Expected: FAIL (`ERR_MODULE_NOT_FOUND`).

- [ ] **Step 3: Implement `shared/config.js` and `shared/crypto.js`**
  - Use only Node.js built-in `crypto`, `fs`, `path`.
  - `canonicalJson` recursively sorts object keys so signing/verification is deterministic.

- [ ] **Step 4: Run test to verify it passes**
  Run: `node --test tests/crypto.test.js`
  Expected: All tests PASS.

- [ ] **Step 5: Commit Task 2**
  Commit message: `feat: add envelope encryption (AES-256-GCM + HKDF KEK/DEK) and Ed25519 signing`

---

### Task 3: Shared OIDC Auth Code + PKCE, SLO `/logged-out`, & Bearer Introspection (`shared/oidc.js`)

**Files:**
- Create: `shared/oidc.js`
- Test: `tests/oidc.test.js`

**Interfaces:**
- Consumes: `shared/config.js`
- Produces in `shared/oidc.js`:
  - `createOidcClient(clientConfig, { fetchImpl = fetch } = {})` returning:
    - `generatePkcePair() -> { verifier, challenge }` (`S256`)
    - `decodeJwtPayload(jwt: string) -> object | null`
    - `introspectToken(accessToken: string) -> Promise<{ active: boolean, sub?: string, email?: string, preferred_username?: string, name?: string, identity_provider?: string }>`
    - `mountAuthRoutes(app, { serviceName, peerServiceName, peerServiceUrl })`: mounts `GET /login`, `GET /callback`, `GET /logout`, `GET /logged-out` (public HTML logout confirmation page with re-login & peer service links)
    - `requireAuth(req, res, next)`: verifies `req.session.user` + `req.session.tokens.access_token` via `introspectToken`; redirects HTML requests to `/login` or returns `401` JSON for `/api/*`
    - `requireAuthOrBearer(req, res, next)`: checks `Authorization: Bearer <token>` first (validates via `introspectToken`, sets `req.authUser`), otherwise falls back to `requireAuth` (sets `req.authUser = req.session.user`); returns `401` JSON on invalid/missing/malformed Bearer token

- [ ] **Step 1: Write failing tests in `tests/oidc.test.js`**
  - `generatePkcePair` produces valid RFC 7636 `S256` challenge matching `verifier`.
  - `requireAuthOrBearer` rejects malformed `Authorization: Basic ...` or inactive Bearer token with `401`.
  - `requireAuthOrBearer` accepts valid Bearer token when mocked `introspectToken` returns `{ active: true, sub: 'u1', preferred_username: 'alice', email: 'alice@example.com' }` and populates `req.authUser`.
  - `requireAuth` clears session and returns `401` on `/api/*` (or `302 /login` on `/`) when `introspectToken` returns `{ active: false }` (simulating SLO from the peer service).
  - `GET /logout` destroys session and redirects to Keycloak `end_session_endpoint` with `post_logout_redirect_uri` and `id_token_hint`.
  - `GET /logged-out` returns `200` without authentication.

- [ ] **Step 2: Run test to verify it fails**
  Run: `node --test tests/oidc.test.js`
  Expected: FAIL.

- [ ] **Step 3: Implement `shared/oidc.js`**
  - Support dependency injection of `fetchImpl` for deterministic unit tests without requiring a live Keycloak container.
  - Detect Google vs Keycloak local login from JWT/introspection claims (`identity_provider` or `idp` claim if present, fallback `'keycloak'`).

- [ ] **Step 4: Run test to verify it passes**
  Run: `node --test tests/oidc.test.js`
  Expected: All tests PASS.

- [ ] **Step 5: Commit Task 3**
  Commit message: `feat: add OIDC PKCE, SLO /logged-out return endpoint, and Bearer introspection middleware`

---

### Task 4: Service A — `SecretVault` (`:3001`)

**Files:**
- Create: `service-a/store.js`, `service-a/app.js`, `service-a/server.js`, `service-a/public/index.html`, `service-a/public/style.css`, `service-a/public/app.js`
- Test: `tests/secret-vault.test.js`

**Interfaces:**
- Consumes: `shared/config.js`, `shared/crypto.js`, `shared/oidc.js`
- Produces:
  - `createVaultStore(filePath)` in `service-a/store.js` (`read`, `write`, `getKekVersion(ownerSub)`, `bumpKekVersion(ownerSub)`)
  - `createServiceAApp({ storePath, keyFilePath, masterKey, oidcClient }) -> Express app` in `service-a/app.js`
  - REST API:
    - `GET /api/me`
    - `GET /api/keys/public` → `{ publicKeyPem, keyFingerprint }`
    - `GET /api/secrets` (`requireAuthOrBearer`) → `{ kekVersion, secrets: [...] }` (no plaintext)
    - `POST /api/secrets` → `201` encrypted secret metadata
    - `PUT /api/secrets/:id` (owner-only) → version + 1, fresh DEK
    - `POST /api/secrets/:id/decrypt` (owner-only, else `403`) → `{ id, name, plaintext, kekVersion }`
    - `DELETE /api/secrets/:id` (owner-only) → `{ deleted: true }`
    - `POST /api/keys/rotate` → bumps caller's `kekVersion`, re-wraps caller's secrets only
    - `POST /api/bundles/sign` (`requireAuthOrBearer`) → verifies ownership, rejects expired secrets (`400`), returns `{ manifest, signature, keyFingerprint }`

- [ ] **Step 1: Write failing tests in `tests/secret-vault.test.js`**
  - Full CRUD lifecycle (`POST` → `GET` has no plaintext → `decrypt` returns plaintext → `PUT` increments version → `DELETE` removes).
  - Non-owner (`bob`) gets `403 Forbidden` on `decrypt`, `PUT`, `DELETE`, and `POST /api/bundles/sign` with `alice`'s secret ID.
  - `POST /api/keys/rotate` by `alice` increments only `alice`'s `kekVersion` (`1` → `2`), leaves `bob`'s secrets at `kekVersion: 1`, and `alice`'s secret still decrypts cleanly.
  - Expired secret (`expiresAt` in the past): `POST /api/bundles/sign` returns `400`, while `POST /api/secrets/:id/decrypt` still succeeds for the owner.
  - Valid `POST /api/bundles/sign` via `Authorization: Bearer <token>` returns a manifest verifiable with `GET /api/keys/public`.

- [ ] **Step 2: Run test to verify it fails**
  Run: `node --test tests/secret-vault.test.js`
  Expected: FAIL.

- [ ] **Step 3: Implement `service-a/store.js`, `service-a/app.js`, `service-a/server.js`**
  - Atomic JSON write (write `.tmp` then rename) to prevent file corruption.
  - Ensure `data/vault.json` never contains plaintext.

- [ ] **Step 4: Build `SecretVault` UI (`service-a/public/index.html`, `style.css`, `app.js`)**
  - Clean emerald/slate vault aesthetic: top bar with user badge (Google/Keycloak), `DeployBoard (:3002)` SSO jump link, Logout button; OIDC token inspector toggle; secret creation form (name, project, env, value, optional expiresAt); encrypted secrets list with Decrypt, Edit, Delete, and per-user KEK Rotate button.

- [ ] **Step 5: Run tests to verify they pass**
  Run: `node --test tests/secret-vault.test.js`
  Expected: All tests PASS.

- [ ] **Step 6: Commit Task 4**
  Commit message: `feat: implement Service A (SecretVault) with envelope encryption and Bearer API`

---

### Task 5: Service B — `DeployBoard` (`:3002`)

**Files:**
- Create: `service-b/store.js`, `service-b/app.js`, `service-b/server.js`, `service-b/public/index.html`, `service-b/public/style.css`, `service-b/public/app.js`
- Test: `tests/deploy-board.test.js`

**Interfaces:**
- Consumes: `shared/config.js`, `shared/crypto.js`, `shared/oidc.js`, Service A HTTP API (`GET /api/secrets`, `POST /api/bundles/sign`, `GET /api/keys/public`)
- Produces:
  - `createDeployStore(filePath)` in `service-b/store.js`
  - `createServiceBApp({ storePath, serviceAUrl, oidcClient, fetchImpl }) -> Express app` in `service-b/app.js`
  - REST API:
    - `GET /api/me`
    - `GET /api/vault-secrets` → proxies `SecretVault GET /api/secrets` with `Authorization: Bearer` (returns `502` JSON if Service A is unreachable)
    - `GET /api/releases` → caller's releases (optional `?project=&env=` filters)
    - `POST /api/releases` → creates release; if `secretIds?.length`, calls `SecretVault POST /api/bundles/sign` with Bearer token and attaches `secretBundle`
    - `POST /api/releases/:id/verify` (owner-only, else `403`) → fetches `SecretVault GET /api/keys/public`, verifies `Ed25519` signature; supports `{ tamperTest: true }` to flip 1 byte in a copy of manifest and prove verification fails (`valid: false`)
    - `POST /api/releases/:id/rollback` (owner-only, else `403`) → marks `status: 'rolled-back'` with `rolledBackAt`

- [ ] **Step 1: Write failing integration tests in `tests/deploy-board.test.js`**
  - Spin up both `SecretVault` and `DeployBoard` on ephemeral ports (`0`) with mocked OIDC introspection.
  - `alice` creates a secret in `SecretVault`, lists it via `DeployBoard GET /api/vault-secrets`, creates a release binding that secret (`POST /api/releases`), verifies its `Ed25519` signature (`valid: true`), runs `tamperTest: true` (`valid: false`), and rolls back (`status: 'rolled-back'`).
  - `bob` receives `403 Forbidden` on `alice`'s `verify` and `rollback`.
  - When `serviceAUrl` points to an unreachable port, `GET /api/vault-secrets` returns `502 Bad Gateway` cleanly.

- [ ] **Step 2: Run test to verify it fails**
  Run: `node --test tests/deploy-board.test.js`
  Expected: FAIL.

- [ ] **Step 3: Implement `service-b/store.js`, `service-b/app.js`, `service-b/server.js`**

- [ ] **Step 4: Build `DeployBoard` UI (`service-b/public/index.html`, `style.css`, `app.js`)**
  - Distinct slate/indigo ops-board aesthetic: top bar with user badge, `SecretVault (:3001)` SSO jump link, Logout button; OIDC token inspector toggle; "New Release" form with live checkbox list loaded from `SecretVault` via `/api/vault-secrets`; release history table with Verify Signature, 1-Byte Tamper Test, and Rollback actions.

- [ ] **Step 5: Run all tests to verify they pass**
  Run: `node --test tests/*.test.js`
  Expected: All test suites PASS.

- [ ] **Step 6: Commit Task 5**
  Commit message: `feat: implement Service B (DeployBoard) with cross-service Bearer integration`

---

### Task 6: Documentation, Google SSO Guide, Full Verification, and GitHub Push

**Files:**
- Modify: `README.md`, `AGENTS.md`
- Create: `docs/GOOGLE_SSO_SETUP.md`

- [ ] **Step 1: Write `docs/GOOGLE_SSO_SETUP.md` and update `README.md` & `AGENTS.md`**
  - `docs/GOOGLE_SSO_SETUP.md`: exact Google Cloud Console click-by-click steps (OAuth Consent Screen → External + Test users → Web App OAuth Client → Redirect URI `http://localhost:8080/realms/secret-sso/broker/google/endpoint` → `.env` + `npm run setup:google` OR Keycloak Admin UI manual paste + `prompt=select_account`).
  - `README.md`: architecture diagram, quickstart (`docker compose up -d`, `npm run setup:google`, `npm start`), API endpoint tables, SLO `/logged-out` return endpoint explanation, and test instructions.
  - `AGENTS.md`: update project overview, architecture, cookies (`sid.vault`/`sid.deploy`), realm (`secret-sso`), and crypto rules to match the new system.

- [ ] **Step 2: Run full automated test suite and live server smoke check**
  Run: `npm test`
  Expected: 100% pass, 0 failures.
  Also verify `service-a/server.js` and `service-b/server.js` start cleanly and serve `GET /logged-out` (`200`) and `GET /api/keys/public` (`200`).

- [ ] **Step 3: Verify workspace hygiene (8 PDFs intact, no `.env` or `data/*.json` staged)**
  Run: `git status -sb`
  Expected: No `.env`, no `data/*.json`, all 8 `.pdf` files untouched.

- [ ] **Step 4: Commit and push `main` to GitHub**
  Run: `git add -A; git commit -m "docs: update README, AGENTS.md, and Google SSO setup guide"; git push origin main`
  Expected: `origin/main` updated with `SecretVault + DeployBoard` and `origin/archive/pqc-v1` preserves the previous PQC project.
