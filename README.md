# SecretVault + DeployBoard (Keycloak 26 & Google OIDC SSO)

Keycloak 26 OIDC **통합 인증(SSO)**, **단일 로그아웃(SLO)**, **OAuth2 Bearer 토큰 전파**, **Envelope Encryption(`AES-256-GCM` + HKDF KEK/DEK)**, **`Ed25519` 매니페스트 서명**을 구현한 두 개의 독립 Node.js/Express 웹 서비스입니다.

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
      │   Service A: SecretVault (:3001) │   │   Service B: DeployBoard (:3002) │
      │   Cookie: sid.vault              │◄──┤   Cookie: sid.deploy             │
      │   Store : data/vault.json        │   │   Store : data/deployments.json  │
      │   • AES-256-GCM + HKDF KEK/DEK   │   │   • Bearer 토큰으로 Vault 호출    │
      │   • Per-user KEK Rotation        │   │   • 릴리스 생성 & 롤백            │
      │   • Ed25519 Manifest Signing     │   │   • Ed25519 공개키 독립 검증/변조 │
      └──────────────────────────────────┘   └──────────────────────────────────┘
            Authorization: Bearer <access_token> (REST API 전파)
```

### UI 디자인 (Minimalist Productivity Style)
- **Service A (`SecretVault`)**: 다크 에메랄드-슬레이트 볼트 테마
- **Service B (`DeployBoard`)**: 라이트 슬레이트-인디고 옵스 보드 테마
- 두 서비스 모두 `100vh` 분할 워크스페이스(`330px` 고정 사이드바 + 유동 캔버스), 폴더형 연결 탭(`Vault/Ops` · `OIDC`), 모달 없는 2줄 인라인 폼(`+` → `45°` 회전 `✕`), 평소 제목 중앙 정렬 후 `0.6s` 호버 시 펼쳐지는 프로그레시브 디스클로저 카드로 구성되어 있습니다.

---

## 빠른 시작 (Quickstart)

### 1. 의존성 설치 및 Keycloak 실행
```powershell
npm install
docker compose up -d
```
- Keycloak Admin Console: `http://localhost:8080` (`admin` / `admin`)
- 자동 임포트 Realm: `secret-sso`
- 기본 로컬 테스트 계정: `alice` / `alice1234`, `bob` / `bob1234`

### 2. Google 로그인(IdP) 연동 (선택)
상세 절차는 [`docs/GOOGLE_SSO_SETUP.md`](docs/GOOGLE_SSO_SETUP.md)를 참고하세요.
```powershell
Copy-Item .env.example .env
# .env에 GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET 입력
npm run setup:google
```

### 3. 두 서비스 동시 실행
```powershell
npm start
```
- **SecretVault (Service A)**: `http://localhost:3001`
- **DeployBoard (Service B)**: `http://localhost:3002`

---

## Single Logout (SLO) & `/logged-out` 반환 엔드포인트

1. 사용자가 어느 한쪽 서비스에서 `/logout` 호출
2. 로컬 Express 세션(`sid.vault` 또는 `sid.deploy`) 즉시 파기
3. Keycloak `end_session_endpoint`로 리디렉션 (`id_token_hint` + `post_logout_redirect_uri=http://localhost:<port>/logged-out`)
4. Keycloak이 통합 SSO 세션 종료 후 화이트리스트된 공개 엔드포인트 `/logged-out`으로 복귀 (리디렉션 루프 방지)
5. 다른 서비스의 보호된 라우트는 매 요청마다 Keycloak `/token/introspect`로 토큰 활성 여부를 검증하므로, 즉시 `401` / `/login` 리디렉션으로 로그아웃이 반영됩니다.

---

## REST API 요약

### Service A — `SecretVault` (`:3001`)
| Method | Endpoint | Auth | 설명 |
|---|---|---|---|
| `GET` | `/api/me` | Session / Bearer | 로그인 사용자, IdP, KEK 버전, OIDC 토큰 클레임 |
| `GET` | `/api/keys/public` | Public | `Ed25519` 공개키(PEM) 및 핑거프린트 |
| `GET` | `/api/secrets` | Session / Bearer | 소유자 시크릿 메타데이터 목록 (평문 미포함) |
| `POST` | `/api/secrets` | Session / Bearer | Envelope 암호화(`AES-256-GCM`) 및 `Ed25519` 서명 저장 |
| `PUT` | `/api/secrets/:id` | Owner-only | 버전 증가 및 새 DEK로 재암호화 (타인 `403`) |
| `POST` | `/api/secrets/:id/decrypt` | Owner-only | DEK 언래핑 및 온디맨드 복호화 (만료 시크릿도 소유자는 허용, 타인 `403`) |
| `DELETE` | `/api/secrets/:id` | Owner-only | 시크릿 삭제 (타인 `403`) |
| `POST` | `/api/keys/rotate` | Session / Bearer | 호출자 전용 KEK 버전 증가 및 DEK 재래핑 |
| `POST` | `/api/bundles/sign` | Session / Bearer | 릴리스용 시크릿 매니페스트 `Ed25519` 서명 (만료 시크릿 `400`, 타인 시크릿 `403`) |

### Service B — `DeployBoard` (`:3002`)
| Method | Endpoint | Auth | 설명 |
|---|---|---|---|
| `GET` | `/api/me` | Session | 로그인 사용자 및 OIDC 토큰 클레임 |
| `GET` | `/api/vault-secrets` | Session | 사용자 Bearer 토큰으로 `SecretVault GET /api/secrets` 프록시 (연결 불가 시 `502`) |
| `GET` | `/api/releases` | Session | 소유자 릴리스 이력 (`?project=&env=` 필터) |
| `POST` | `/api/releases` | Session | 릴리스 생성 + `secretIds` 지정 시 `SecretVault POST /api/bundles/sign` 호출 |
| `POST` | `/api/releases/:id/verify` | Owner-only | `SecretVault` 공개키로 `Ed25519` 서명 검증 (`{ tamperTest: true }` 1-byte 변조 테스트 지원) |
| `POST` | `/api/releases/:id/rollback` | Owner-only | 릴리스 상태를 `rolled-back`으로 전환 |

---

## 테스트 실행

```powershell
npm test
```
- `tests/crypto.test.js`: AES-256-GCM Envelope Encryption, HKDF KEK/DEK 로테이션, 1-byte 변조 실패, Ed25519 정규화 JSON 서명/검증
- `tests/oidc.test.js`: PKCE S256, JWT 디코딩, Bearer 토큰 검증(`401`), SLO 세션 무효화, `/logout` & `/logged-out`
- `tests/secret-vault.test.js`: CRUD, 평문 미저장 검증, 타인 `403`, 사용자별 KEK 로테이션 격리, 만료 시크릿 바인딩 거부(`400`) vs 소유자 복호화 허용
- `tests/deploy-board.test.js`: Service A ↔ B Bearer 연동, 서명 검증 & 1-byte 변조 탐지, 롤백, 타인 `403`, Service A 미응답 시 `502`
