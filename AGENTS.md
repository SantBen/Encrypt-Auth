# AGENTS.md — SecretVault + SecretDrop SSO Project Context

## Overview
This project implements a **Keycloak 26 OIDC SSO + Google Identity Broker + Single Logout (SLO)** system across two independent Node.js/Express web services for **encrypted data storage & one-time key sharing**:
- **Service A (`SecretVault`, `http://localhost:3001`, cookie `sid.vault`)**: Personal encrypted vault for messages, memos, credentials, and documents using Envelope Encryption (`AES-256-GCM` + per-user HKDF-SHA256 KEK/DEK wrapping), per-user KEK rotation, `Ed25519` delivery receipt signing, **one-time share key issuance (`SV-XXXX-XXXX-XXXX-XXXX`)**, and **recipient audit tracking** (who claimed what & when). Owns `data/vault.json` and `data/vault-keys.json`. Accepts both Express session cookies and Keycloak `Authorization: Bearer <access_token>` via `/token/introspect`.
- **Service B (`SecretDrop`, `http://localhost:3002`, cookie `sid.deploy`)**: Recipient one-time key claim & personal inbox service. Owns `data/inbox.json`. Calls Service A `POST /api/shares/claim` over HTTP using the logged-in recipient's Keycloak `Bearer` access token to decrypt & burn a one-time share key, stores received messages in the recipient's personal inbox, and independently verifies `Ed25519` sender receipts (including 1-byte tamper simulation).
- **IdP (`Keycloak 26`, `http://localhost:8080`)**: Docker Compose (`secret-sso-keycloak`) auto-importing `keycloak/realm-export.json` (`secret-sso` realm, clients `secret-vault` & `deploy-board`, local test users `alice`/`bob`), plus `scripts/setup-google-idp.js` (`npm run setup:google`) for Google OAuth brokering (`prompt: select_account`).
- **Archive**: Previous PQC codebase (`QuantumVault / QuantumVerify`) is preserved on git branch `archive/pqc-v1`.

## Architecture & Domain Rules
1. **Pure Node.js Built-in Crypto Only**: Windows App Control blocks unsigned native C++ addons; use only Node.js built-in `crypto` (`AES-256-GCM`, `HKDF-SHA256`, `Ed25519`). No external DB servers (local JSON files only, all gitignored).
2. **Distinct Session Cookies on `localhost`**: Service A MUST use `sid.vault` and Service B MUST use `sid.deploy`.
3. **Auth & Single Logout Flow**:
   - Unauthenticated `GET /` redirects to `/login` (Keycloak Auth Code + PKCE `S256`).
   - `GET /logout` destroys the local Express session and redirects to Keycloak RP-Initiated Logout (`post_logout_redirect_uri=http://localhost:<port>/logged-out`).
   - `GET /logged-out` is public to prevent redirect loops.
   - Protected routes validate local session tokens (or `Authorization: Bearer`) via Keycloak `/protocol/openid-connect/token/introspect`.
4. **Access Control, One-Time Share Lifecycle & Audit**:
   - Plaintext and raw `shareKey` are never persisted in `data/vault.json` (share keys are stored as SHA-256 hashes; share ciphertexts are encrypted via HKDF-derived keys from `shareKey`).
   - Owner-only (`ownerSub === req.authUser.sub`, else `403 Forbidden`) for `PUT`/`DELETE`/`decrypt`/share-issuance/share-revocation in `SecretVault`, and recipient-only (`recipientSub === req.authUser.sub`, else `403`) for `verify`/`DELETE` in `SecretDrop`.
   - **Burn-after-read**: `POST /api/shares/claim` decrypts the share once, immediately wipes `share.crypto = null`, sets `status = 'claimed'`, and records `claimedBy` (`sub`, `username`, `email`) + `claimedAt`. Any subsequent claim returns `410 Gone`. Original vault item remains preserved for its owner.
   - Expired items (`expiresAt < now`) are rejected (`400 Bad Request`) by `POST /api/items/:id/share` but remain decryptable/editable by their owner in `SecretVault`.
   - When Service A is unreachable, Service B returns a clean `502 Bad Gateway` JSON error.
5. **UI Style System (Minimalist Productivity)**:
   - Desktop-first `100vh` split workspace (`330px` fixed sidebar + `1fr` fluid canvas), `13.5px` Pretendard/system sans-serif, `6px` custom scrollbar, `user-select: none` on shell.
   - Luminance depth + `1px solid` / `1px dashed` borders (no drop shadows or glassmorphism). Distinct palettes: Service A dark emerald-slate, Service B light slate-indigo.
   - Folder-style connected tabs (`Vault / 전달 / OIDC` and `Drop / OIDC`), `+` button rotating `45deg` → `✕`, zero-modal inline forms, calm default cards with `0.6s` hover progressive disclosure (`0.28s cubic-bezier(0.22, 1, 0.36, 1)`), and bottom-center mini toasts.
6. **Secrets & Workspace Hygiene**:
   - Never commit `.env` (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`) or `data/*.json`.
   - Never modify or delete the 8 lecture `.pdf` files in the workspace root (`*.pdf` is in `.gitignore`).
