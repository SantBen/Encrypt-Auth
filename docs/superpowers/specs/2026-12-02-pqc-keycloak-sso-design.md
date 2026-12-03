# PQC-SSO: Lattice 기반 양자내성암호 웹 서비스 A·B & Keycloak SSO 설계 문서

- **작성일**: 2026-12-02
- **대상 과제**: 인천대학교 컴퓨터공학부 암호와인증 — Keycloak 기반 웹 서비스 A·B SSO 연동 및 암호학 적용(가점 #2)

---

## 1. 의도 및 배경 (Intent & Why)

Keycloak을 IdP(Identity Provider)로 사용하여 두 개의 독립된 웹 서비스(A, B)에 OIDC 기반 SSO(Single Sign-On) 및 Single Logout을 적용하고, 시험 범위(격자 암호·RSA·ECDSA·해시)와 맞물리는 최신 NIST 표준 양자내성암호(**ML-KEM-768 / Module-LWE**, **ML-DSA-65 / Module-SIS**)를 핵심 기능으로 구현한다.

사용자가 내일부터 시험 일정이 있어 **코드 구조가 단순하고 5분 내에 동작 원리를 설명할 수 있어야 하며**, 1인 계정으로 SSO 로그인·이동·로그아웃·암호화·서명 검증·위변조 탐지·벤치마크까지 한 번에 시연 및 화면 캡처가 가능해야 한다.

---

## 2. 목표, 비목표, 안티목표 (Goals / Non-Goals / Anti-Goals)

### Goals
- **Keycloak SSO 완전 동작**:
  - 서비스 A(`localhost:3001`) 로그인 → 서비스 B(`localhost:3002`) 접속 시 추가 로그인 없이 즉시 인증 완료
  - Single Logout(RP-Initiated Logout) 후 양쪽 서비스 모두 재인증 요구
  - 새 시크릿 브라우저 세션에서 접근 시 Keycloak 로그인 화면으로 리다이렉트
- **실제 동작하는 격자 기반 양자내성암호(PQC)**:
  - **ML-KEM-768 (NIST FIPS 203, Module-LWE)** 키 캡슐화 + **AES-256-GCM** 문서 암호화/복호화
  - **ML-DSA-65 (NIST FIPS 204, Module-SIS)** 전자서명 생성, 공개키 검증, 1글자 위변조 시뮬레이션 및 즉시 탐지
  - 기존 **RSA-2048 / ECDSA P-256 vs ML-KEM-768 / ML-DSA-65** 실시간 키 크기·서명 길이·연산 속도 벤치마크 비교
- **투명한 OIDC/세션 가시성**: 양쪽 서비스 UI에 OIDC ID Token/Access Token 디코딩(Header·Payload·`iss`/`sub`/`azp`/`exp`/`sid`) 인스펙터를 제공해 PPT 캡처 및 원리 설명 지원
- **원클릭 재현성**: Docker Compose + `realm-export.json` 자동 임포트 및 `README.md` 실행 가이드 제공

### Non-Goals
- 프로덕션 수준 HTTPS/TLS 인증서, 외부 RDBMS(PostgreSQL 등), Kubernetes 배포
- PPT 슬라이드 파일 또는 발표 대본 자동 생성 (사용자 요청에 따라 코드 + Docker 설정 + README까지만 구현)
- 다중 사용자 간 복잡한 실시간 채팅/에스크로 프로토콜

### Anti-Goals
- 가짜(모의) 암호화 또는 해시만 흉내 내는 코드 — 반드시 실제 NIST 표준 `@noble/post-quantum` 연산 수행
- React/Next.js 등 과도한 프론트엔드 빌드 파이프라인으로 코드 파악 난이도 상승
- Keycloak 수동 클릭 설정에만 의존하여 재실행 시 설정이 유실되는 구조

---

## 3. 제약사항 (Constraints)

- **실행 환경**: Windows, Node.js v26.13.0 설치 완료. Keycloak은 Docker Desktop 설치 후 `docker compose up`으로 실행.
- **Windows App Control**: 비서명 네이티브 바이너리(예: 일부 Python `.pyd`) 차단 이력이 있으므로, 모든 암호학 연산은 순수 JavaScript(`@noble/post-quantum`)와 Node 내장 `crypto`만 사용한다.
- **워크스페이스 보존**: 루트 폴더(`04_AuthAssignment`)에 있는 8개의 수업 자료 PDF 파일은 건드리지 않으며, `.gitignore`에 `*.pdf`를 추가해 GitHub 업로드 시 실수로 커밋되지 않도록 방지한다.

---

## 4. 검토한 구현 방식 (Approaches)

| 방식 | 구성 | 장점 | 트레이드오프 |
|---|---|---|---|
| **방식 1 (선택)** | **Express(Node.js) + 순수 HTML/CSS/JS** (서비스 A `3001`, 서비스 B `3002`) | 빌드 단계 없음, OIDC Authorization Code Flow(+PKCE)가 코드에 투명하게 드러나 이해·설명 최적, 프로세스 2개로 단순 | SPA 대비 페이지 전환이 전통적(단, 본 과제 시연에는 오히려 URL·리다이렉트 추적이 명확해 유리) |
| 방식 2 | React(Vite) SPA 2개 + `keycloak-js` + 공용 API 서버 | 현대적 SPA + Bearer JWT 구조 | 프로세스 3개 + CORS/번들러 설정 증가로 시험 기간 코드 파악 부담 큼 |

**결정**: 사용자가 **방식 1**을 선택.

---

## 5. 시스템 아키텍처 및 상세 설계

### 5.1 전체 구성도

```text
[Browser]
   ├──(1) http://localhost:3001  ──► Service A: QuantumVault (Express)
   │                                    ├── OIDC Code Flow + PKCE (Client: service-a-vault)
   │                                    ├── ML-KEM-768 + AES-256-GCM 암호화
   │                                    └── ML-DSA-65 전자서명 발급
   │
   ├──(2) http://localhost:3002  ──► Service B: QuantumVerify (Express)
   │                                    ├── OIDC Code Flow + PKCE (Client: service-b-verify)
   │                                    ├── ML-DSA-65 서명 검증 & 1글자 위변조 탐지
   │                                    ├── ML-KEM-768 + AES-256-GCM 복호화
   │                                    └── RSA-2048 / ECDSA P-256 vs PQC 벤치마크
   │
   ├──(3) http://localhost:8080  ──► Keycloak 26 (Docker, Realm: pqc-sso)
   │                                    └── KEYCLOAK_SESSION 쿠키 기반 중앙 SSO 관리
   │
   └── Shared Local Storage (data/store.json)
        └── Service A가 발급한 암호화·서명 문서 패키지 & 키 번들 공유
```

### 5.2 프로젝트 디렉터리 구조

```text
04_AuthAssignment/
├── .gitignore                      # node_modules, *.pdf, data/store.json 등 제외
├── README.md                       # 시스템 개요, 설치/실행, SSO 검증 체크리스트, 암호학 설명
├── docker-compose.yml              # Keycloak 26 (start-dev --import-realm, port 8080)
├── keycloak/
│   └── realm-export.json           # Realm 'pqc-sso', Clients A/B, 테스트 사용자 2명
├── shared/
│   ├── oidc.js                     # 공용 OIDC Auth Code + PKCE, Token 교환, JWT 디코드, RP-Initiated Logout 헬퍼
│   ├── pqc.js                      # @noble/post-quantum (ml_kem768, ml_dsa65) + AES-256-GCM + RSA/ECDSA 벤치마크
│   └── store.js                    # data/store.json 원자적 읽기/쓰기 (문서 목록, 사용자별 PQC 키쌍)
├── service-a/
│   ├── server.js                   # Express 서버 (PORT 3001, QuantumVault)
│   └── public/
│       ├── index.html              # 문서 작성·암호화·서명 UI + OIDC 인스펙터 + Service B 이동 버튼
│       ├── styles.css
│       └── app.js
├── service-b/
│   ├── server.js                   # Express 서버 (PORT 3002, QuantumVerify)
│   └── public/
│       ├── index.html              # 서명 검증·위변조 테스트·복호화·벤치마크 UI + OIDC 인스펙터
│       ├── styles.css
│       └── app.js
├── package.json                    # 루트 의존성 및 동시 실행 스크립트 (npm start 등)
└── tests/
    ├── pqc.test.js                 # Node built-in test runner: ML-KEM 암복호화, ML-DSA 서명/위변조 탐지, 벤치마크 검증
    └── oidc.test.js                # PKCE 생성, JWT 디코드, Auth/Logout URL 생성 단위 테스트
```

### 5.3 Keycloak 설정 (`keycloak/realm-export.json`)
- **Realm**: `pqc-sso`
- **Clients**:
  1. `service-a-vault` (Confidential, Client Secret: `service-a-secret-2026`, Redirect URI: `http://localhost:3001/callback`, Post Logout Redirect URI: `http://localhost:3001/*`, PKCE S256 활성화)
  2. `service-b-verify` (Confidential, Client Secret: `service-b-secret-2026`, Redirect URI: `http://localhost:3002/callback`, Post Logout Redirect URI: `http://localhost:3002/*`, PKCE S256 활성화)
- **Test Users**:
  - `student1` / `pass1234` (이름: `김인천`, 이메일: `student1@inu.ac.kr`, Role: `user`)
  - `student2` / `pass1234` (이름: `박보안`, 이메일: `student2@inu.ac.kr`, Role: `user`)

### 5.4 OIDC SSO & Single Logout 흐름 (`shared/oidc.js`)
1. **로그인 (`/login`)**: 랜덤 `state`, `code_verifier`, `code_challenge = BASE64URL(SHA256(code_verifier))` 생성 후 세션에 저장 → Keycloak `/protocol/openid-connect/auth`로 리다이렉트.
2. **콜백 (`/callback`)**: `state` 검증 후 Keycloak `/protocol/openid-connect/token`에 `authorization_code` + `code_verifier` + `client_secret` 전송 → `access_token`, `id_token`, `refresh_token` 수신 후 서버 세션에 저장 → `/`로 리다이렉트.
3. **SSO 동작 (A → B)**: 서비스 A 로그인 시 브라우저에 `localhost:8080` 도메인의 `KEYCLOAK_SESSION` 쿠키가 생성됨. 서비스 B의 `/login` (또는 "서비스 B로 이동" 링크) 접속 시 Keycloak이 기존 세션을 인식해 로그인 폼 없이 즉시 Authorization Code를 발급하여 자동 로그인 완료.
4. **로그아웃 (`/logout`)**: 로컬 Express 세션 파기 후 Keycloak `/protocol/openid-connect/logout?id_token_hint=...&post_logout_redirect_uri=...`로 리다이렉트하여 중앙 SSO 세션까지 종료(RP-Initiated Logout). 이후 서비스 A·B 어느 쪽을 새로고침하거나 접속해도 다시 로그인 필요. (또한 각 서비스의 보호 API 및 메인 진입 시 Keycloak `userinfo` 또는 `introspect`로 중앙 세션 유효성을 확인해, 다른 서비스에서 로그아웃했을 때 즉시 만료를 반영하도록 처리.)

### 5.5 격자 기반 양자내성암호 흐름 (`shared/pqc.js`)
1. **키 생성 (최초 로그인 시 자동 또는 버튼으로 재생성)**:
   - ML-KEM-768 키쌍(`ek`, `dk`) — Module-LWE 기반, 공개키 1,184 bytes
   - ML-DSA-65 키쌍(`pk`, `sk`) — Module-SIS 기반, 공개키 1,952 bytes, 서명 3,309 bytes
2. **서비스 A — 암호화 및 서명 (`POST /api/documents`)**:
   - *(설계 결정)* 1인 계정 시연 단순화를 위해 **자기 암호화(Self-encryption)** 모델 사용: 작성자 본인(`authorSub`)의 ML-KEM 공개키(`ek`)로 캡슐화하고 본인의 ML-DSA 비밀키(`sk`)로 서명한다.
   - `ml_kem768.encapsulate(ek)` → `(cipherText, sharedSecret[32B])`
   - `AES-256-GCM(key=sharedSecret, iv=12B random)`으로 평문 문서 암호화 → `(encryptedContent, iv, authTag)`
   - 서명 대상 메시지 = `SHA-256(title + encryptedContent + authorSub + createdAt)`
   - `ml_dsa65.sign(sk, digest)` → `signature`
   - 결과 패키지를 `data/store.json`에 저장 (원문 평문은 절대 저장하지 않음!)
3. **서비스 B — 검증, 위변조 탐지, 복호화**:
   - *(설계 결정)* 문서 목록은 전체 서명 문서를 표시한다. 누구나 작성자의 공개키(`pk`)로 **서명 검증·위변조 테스트**를 수행할 수 있으며, **복호화(`POST /api/decrypt`)는 소유자(`authorSub === session.user.sub`)만 허용**(타 계정은 `403 Forbidden` 반환)하여 기밀성과 공개 검증 가능성을 동시에 시연한다.
   - **서명 검증 (`POST /api/verify`)**: `ml_dsa65.verify(pk, digest, signature)` → `valid: true/false` 반환
   - **1글자 위변조 테스트 (UI 원클릭)**: 암호문 또는 제목의 1바이트를 의도적으로 변경해 검증 요청 → 즉시 `INVALID (위변조 탐지됨)` 시각적 경고 표시
   - **복호화 (`POST /api/decrypt`)**: 소유자 확인 후 `ml_kem768.decapsulate(cipherText, dk)` → `sharedSecret` 복원 → `AES-256-GCM` 복호화로 원본 평문 확인
   - **벤치마크 (`POST /api/benchmark`)**: 동일 환경에서 `RSA-2048` / `ECDSA P-256` / `ML-KEM-768` / `ML-DSA-65`의 키 생성·서명/암호화·검증/복호화 소요 시간(ms)과 키·서명 크기(bytes)를 실시간 측정해 표와 막대 그래프로 표시

### 5.6 검증 계획
- **자동 테스트 (`npm test`)**: Node 내장 테스트 러너(`node --test`)로 `pqc.js`(ML-KEM 암복호화, ML-DSA 정상 검증 및 1비트 변조 실패, 벤치마크)와 `oidc.js`(PKCE S256, JWT 디코드, Auth/Logout URL) 및 Express 보호 라우트 흐름(테스트 전용 로컬 Mock OIDC 서버 사용)을 Docker 없이도 즉시 검증한다.
- **실제 Keycloak 통합 동작 확인**: 사용자가 Docker Desktop을 설치한 뒤 `docker compose up -d`로 Keycloak 26을 기동하고 서비스 A(`3001`)·B(`3002`)를 실행해, 실제 브라우저에서 A 로그인 → B SSO 자동 로그인 → 문서 암호화/서명 → B 검증/위변조/복호화 → 로그아웃 후 재인증까지 검증한다.

---

## 6. 구현자에게 맡기는 사항 (Left to Builder)
- 시각적 디자인 세부 사항(다크/라이트 톤, 배지 색상, 반응형 레이아웃) — 단, PPT 스크린샷 가독성을 위해 **깔끔한 밝은 톤 + 높은 대비 + 서비스 A(파랑/인디고)와 서비스 B(에메랄드/청록)의 명확한 색상 구분**을 적용하여 두 서비스가 한눈에 구별되도록 한다.
- Express 세션 미들웨어 설정 및 에러 핸들링 세부 메시지(한국어 UI).
