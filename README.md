# SecretVault + SecretDrop (Keycloak 26 & Google OIDC SSO)

Keycloak 26 OIDC **통합 인증(SSO)**, **단일 로그아웃(SLO)**, **OAuth2 Bearer 토큰 전파**, **Envelope Encryption(`AES-256-GCM` + HKDF KEK/DEK)**, **일회성 공유 키(Burn-after-read)**, **`Ed25519` 발신자 서명 영수증**을 구현한 두 개의 독립 Node.js/Express 웹 서비스입니다.

> 이전 Post-Quantum Cryptography 데모(`QuantumVault / QuantumVerify`)는 [`archive/pqc-v1`](../../tree/archive/pqc-v1) 브랜치에 보존되어 있습니다.

---

## 아키텍처

```
                     ┌──────────────────────────────────────┐
                     │     Keycloak 26 (:8080, secret-sso)  │
                     │  • Auth Code + PKCE (S256)           │
                     │  • Google Identity Broker            │
                     │  • RFC 7662 Token Introspection      │
                     │  • RP-Initiated Single Logout (SLO)  │
                     └──────────┬────────────────┬──────────┘
                                │ OIDC SSO/SLO   │ OIDC SSO/SLO
                                ▼                ▼
      ┌──────────────────────────────────┐   ┌──────────────────────────────────┐
      │   Service A: SecretVault (:3001) │   │   Service B: SecretDrop (:3002)  │
      │   Cookie: sid.vault              │◄──┤   Cookie: sid.deploy             │
      │   Store : data/vault.json        │   │   Store : data/inbox.json        │
      │   • AES-256-GCM + HKDF KEK/DEK   │   │   • 일회성 공유 키 입력·수령     │
      │   • Per-user KEK Rotation        │   │   • 1회 열람 즉시 소진 (410)     │
      │   • 일회성 키(SV-…) 발급·폐기    │   │   • 개인 수신함 보관             │
      │   • 수령자·시각 전달 이력 추적   │   │   • Ed25519 서명 검증 / 1B 변조  │
      └──────────────────────────────────┘   └──────────────────────────────────┘
            Authorization: Bearer <access_token> (열람자 신원 자동 기록)
```

---

## 빠른 시작 (Quickstart)

```powershell
# 1. 의존성 설치 & Keycloak 기동
npm install
docker compose up -d

# 2. (선택) Google IdP 연동
Copy-Item .env.example .env
# .env에 GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET 입력
npm run setup:google

# 3. 두 서비스 동시 실행
npm start
```
- **SecretVault (Service A)**: `http://localhost:3001` (쿠키 `sid.vault`)
- **SecretDrop (Service B)**: `http://localhost:3002` (쿠키 `sid.deploy`)
- **Keycloak Admin Console**: `http://localhost:8080` (`admin` / `admin`)
- 기본 로컬 테스트 계정: `alice` / `alice1234`, `bob` / `bob1234`

---

## REST API 요약

### Service A — `SecretVault` (`:3001`)
| Method | Endpoint | Auth | 설명 |
|---|---|---|---|
| `GET` | `/api/me` | Session / Bearer | 로그인 사용자, IdP, KEK 버전, OIDC 토큰 클레임 |
| `GET` | `/api/keys/public` | Public | `Ed25519` 공개키(PEM) 및 핑거프린트 |
| `GET` | `/api/items` | Session / Bearer | 소유자 암호화 항목 목록 및 공유 요약 (평문 미포함) |
| `POST` | `/api/items` | Session / Bearer | 메시지/메모/계정·키/문서 `AES-256-GCM` 암호화 저장 |
| `PUT` | `/api/items/:id` | Owner-only | 항목 수정 및 재암호화 (타인 `403`) |
| `POST` | `/api/items/:id/decrypt` | Owner-only | DEK 언래핑 및 온디맨드 복호화 (타인 `403`) |
| `DELETE` | `/api/items/:id` | Owner-only | 항목 삭제 및 대기중 공유 키 자동 폐기 (타인 `403`) |
| `POST` | `/api/keys/rotate` | Session / Bearer | 호출자 전용 KEK 버전 증가 및 DEK 재래핑 |
| `GET` | `/api/shares` | Session / Bearer | 발급한 일회성 공유 키 목록 및 수령자 감사 이력 |
| `POST` | `/api/items/:id/share` | Owner-only | 일회성 공유 키(`SV-…`) 발급 (만료 항목 `400`, 원문 키는 1회만 반환) |
| `POST` | `/api/shares/:shareId/revoke` | Owner-only | 미사용 공유 키 즉시 폐기 (타인 `403`, 이미 소진 시 `409`) |
| `POST` | `/api/shares/claim` | Session / Bearer | 일회성 공유 키 복호화 수령 + 즉시 소진(`410 Gone`) + 수령자 기록 + `Ed25519` 서명 영수증 발급 |

### Service B — `SecretDrop` (`:3002`)
| Method | Endpoint | Auth | 설명 |
|---|---|---|---|
| `GET` | `/api/me` | Session | 로그인 사용자 및 OIDC 토큰 클레임 |
| `GET` | `/api/vault-status` | Session | `SecretVault` 연결 및 공개키 핑거프린트 확인 (연결 불가 시 `502`) |
| `GET` | `/api/inbox` | Session | 로그인 사용자의 개인 수신함 목록 |
| `POST` | `/api/claim` | Session | 사용자 Bearer 토큰 + `shareKey`로 `SecretVault /api/shares/claim` 호출 및 수신함 저장 |
| `POST` | `/api/inbox/:id/verify` | Recipient-only | `SecretVault` 공개키로 `Ed25519` 서명·SHA-256 검증 (`{ tamperTest: true }` 1-byte 변조 테스트 지원) |
| `DELETE` | `/api/inbox/:id` | Recipient-only | 수신함 항목 삭제 (타인 `403`) |

---

## 테스트 실행

```powershell
npm test
```
상세 수동 테스트 및 ego-lite 녹화 절차는 [`docs/TEST_PROCEDURE.md`](docs/TEST_PROCEDURE.md)를 참고하세요.
