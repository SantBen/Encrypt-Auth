# AGENTS.md — PQC-SSO Project Context

## Overview
This project implements a Keycloak 26 OIDC SSO + Single Logout system across two independent Node.js/Express web services:
- **Service A (`QuantumVault`, `http://localhost:3001`)**: OIDC Auth Code + PKCE login, ML-KEM-768 + AES-256-GCM document encryption, ML-DSA-65 digital signature issuance, OIDC token inspector.
- **Service B (`QuantumVerify`, `http://localhost:3002`)**: OIDC Auth Code + PKCE login (automatic SSO via Keycloak), ML-DSA-65 signature verification, 1-byte tampering simulation, owner-only ML-KEM-768 + AES-256-GCM decryption, real-time RSA-2048 / ECDSA P-256 vs ML-KEM-768 / ML-DSA-65 benchmark, OIDC token inspector.
- **IdP (`Keycloak 26`, `http://localhost:8080`)**: Docker Compose with auto-imported `keycloak/realm-export.json` (`pqc-sso` realm).

## Offline Handoff & Progress Tracking
- **See [`AGENT_HANDOFF.md`](AGENT_HANDOFF.md)** for live implementation progress (Implemented vs. Not Implemented), exact installed package versions, API signatures, verification results, and the exact next step to resume from if a session is interrupted.
- **See [`docs/SERVICE_REPORT.md`](docs/SERVICE_REPORT.md)** for the Korean assignment submission report covering OIDC SSO/SLO flow, ML-KEM-768/ML-DSA-65 cryptography, Service A/B APIs & schema, `npm test` results, and real-time PQC benchmark measurements.

## Architecture & Domain Rules
1. **Pure JS Cryptography Only**: Windows App Control blocks unsigned native binaries; use only `@noble/post-quantum` and Node.js built-in `crypto`.
2. **Distinct Session Cookies on `localhost`**: Service A MUST use `sid.service_a` and Service B MUST use `sid.service_b` so cookies do not overwrite each other on `localhost`.
3. **Auth & Logout Flow**:
   - Unauthenticated `GET /` redirects to `/login` (Keycloak Auth Code + PKCE).
   - `GET /logout` destroys the local Express session and redirects to Keycloak RP-Initiated Logout (`post_logout_redirect_uri=http://localhost:<port>/logged-out`).
   - `GET /logged-out` is public to prevent redirect loops.
   - Protected routes validate both local session and Keycloak `/protocol/openid-connect/token/introspect`.
4. **PQC Key Lifecycle & Access Control**:
   - User key bundles are versioned (`users[sub].keys[keyId]` + `activeKeyId`) and each document stores `keyId` and `dsaPublicKey` so key rotation preserves verification/decryption of older documents.
   - Plaintext is never persisted in `data/store.json`.
   - Any authenticated user may verify signatures (`POST /api/verify`), but only `doc.authorSub === req.session.user.sub` may decrypt (`POST /api/decrypt`, else `403 Forbidden`).
5. **Workspace Preservation**: Never modify or delete the 8 lecture `.pdf` files in the workspace root (`*.pdf` is in `.gitignore`).
