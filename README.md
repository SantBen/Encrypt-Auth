# PQC-SSO: Lattice 기반 양자내성암호 웹 서비스 A·B & Keycloak SSO

인천대학교 컴퓨터공학부 **암호와인증** 과제(Keycloak 기반 웹 서비스 A·B SSO 연동 및 암호학 적용) 구현체입니다.  
Keycloak 26(IdP)을 중심으로 두 개의 독립된 웹 서비스 **QuantumVault (Service A, `3001`)** 와 **QuantumVerify (Service B, `3002`)** 를 **OIDC Authorization Code Flow + PKCE (S256)** 로 연동하고, **NIST 표준 격자 기반 양자내성암호(ML-KEM-768, ML-DSA-65)** 및 **AES-256-GCM** 을 실제 연산으로 구현했습니다.

---

## 1. 시스템 아키텍처

```text
[Browser]
   ├── http://localhost:3001  ──► Service A: QuantumVault (Express, cookie: sid.service_a)
   │                                ├── Keycloak OIDC Auth Code + PKCE S256 (client: service-a-vault)
   │                                ├── ML-KEM-768 (FIPS 203) 키 캡슐화 + AES-256-GCM 문서 암호화
   │                                └── ML-DSA-65 (FIPS 204) 전자서명 발급
   │
   ├── http://localhost:3002  ──► Service B: QuantumVerify (Express, cookie: sid.service_b)
   │                                ├── Keycloak OIDC Auth Code + PKCE S256 (client: service-b-verify)
   │                                ├── ML-DSA-65 서명 검증 & 1글자/1바이트 위변조 탐지
   │                                ├── 소유자 검증(403 제어) 후 ML-KEM-768 + AES-256-GCM 복호화
   │                                └── RSA-2048 / ECDSA P-256 vs ML-KEM-768 / ML-DSA-65 실시간 벤치마크
   │
   ├── http://localhost:8080  ──► Keycloak 26 (Docker, Realm: pqc-sso)
   │                                └── 중앙 SSO 세션(KEYCLOAK_SESSION) & Token Introspection & Single Logout
   │
   └── Shared Local Storage (data/store.json)
        └── 사용자별 버전 관리된 PQC 키 번들 & 암호화·서명 문서 패키지 (원문 평문은 절대 저장 안 함)
```

---

## 2. 디렉터리 구조

```text
04_AuthAssignment/
├── docker-compose.yml              # Keycloak 26 (start-dev --import-realm, port 8080)
├── keycloak/
│   └── realm-export.json           # Realm 'pqc-sso', Clients A/B, 테스트 계정(student1, student2)
├── shared/
│   ├── oidc.js                     # PKCE S256, Token 교환, Introspect, JWT 디코드, RP-Initiated Logout
│   ├── pqc.js                      # @noble/post-quantum(ml_kem768, ml_dsa65) + AES-256-GCM + 벤치마크
│   └── store.js                    # data/store.json 원자적 읽기/쓰기 및 버전별 키 관리
├── service-a/                      # Service A: QuantumVault (PORT 3001, 파랑/인디고 테마)
├── service-b/                      # Service B: QuantumVerify (PORT 3002, 에메랄드/청록 테마)
├── tests/
│   ├── pqc.test.js                 # ML-KEM/ML-DSA/키 회전/위변조/벤치마크 단위 테스트
│   └── oidc.test.js                # PKCE, JWT, Mock OIDC 서버 기반 A↔B SSO & Single Logout 통합 테스트
├── AGENT_HANDOFF.md                # 오프라인/중단 대비 에이전트 인계 상태 문서
└── AGENTS.md                       # 프로젝트 아키텍처 및 규칙 컨텍스트
```

---

## 3. 설치 및 실행 방법

### 사전 요구사항
- **Node.js** `v20.19+` (현재 `v26.13.0` 검증 완료)
- **Docker Desktop** (Keycloak 26 실행용)

### 1단계: 의존성 설치 (오프라인 환경이라면 이미 `node_modules/` 포함 시 생략 가능)
```bash
npm install
```

### 2단계: Docker 없이 자동화 테스트 실행 (암호학 + Mock OIDC SSO 전체 검증)
```bash
npm test
```

### 3단계: Keycloak 26 실행 (Docker Desktop 설치 후)
```bash
docker compose up -d
```
- Keycloak 기동까지 약 15~30초 대기 후 `http://localhost:8080` 접속 가능 여부 확인
- Realm `pqc-sso`, 클라이언트 `service-a-vault` / `service-b-verify`, 테스트 계정이 자동 임포트됩니다.
  - **테스트 계정 1**: `student1` / `pass1234` (김인천)
  - **테스트 계정 2**: `student2` / `pass1234` (박보안)
  - **Keycloak 관리자 콘솔**: `admin` / `admin` (`http://localhost:8080/admin`)

### 4단계: Service A & Service B 동시 실행
```bash
npm start
```
- **Service A (QuantumVault)**: http://localhost:3001
- **Service B (QuantumVerify)**: http://localhost:3002

---

## 4. SSO 및 암호학 시연 체크리스트

1. **미인증 리다이렉트 확인**: 새 시크릿 창에서 `http://localhost:3001` 접속 → 즉시 Keycloak 로그인 화면(`localhost:8080`)으로 리다이렉트.
2. **Service A 로그인 및 문서 암호화·서명**: `student1` / `pass1234` 로그인 → PQC 키 자동 생성 확인 → `샘플 문서 채우기` → `암호화 및 전자서명 저장`.
3. **A → B 무로그인 SSO 이동**: 상단 `Service B (검증·복호화)로 SSO 이동 →` 버튼 클릭 → 별도 로그인 입력 없이 `student1`으로 즉시 인증 완료.
4. **ML-DSA-65 검증 및 1글자 위변조 탐지**:
   - `ML-DSA-65 서명 검증` 클릭 → **VALID** 확인
   - `1글자 위변조 (제목)` 또는 `1바이트 위변조 (암호문)` 클릭 → SHA-256 다이제스트 불일치로 즉시 **INVALID (위변조 탐지됨)** 확인
5. **ML-KEM-768 복호화 & 소유권 격리(403)**:
   - `student1` 세션에서 `ML-KEM-768 복호화` 클릭 → 원문 평문 복원 확인
   - 다른 브라우저(또는 시크릿 창)에서 `student2`로 로그인 시, 서명 검증은 성공하지만 복호화 요청은 **403 Forbidden** 반환 확인
6. **실시간 벤치마크 & OIDC 토큰 인스펙터**:
   - `실시간 벤치마크 실행` 클릭 → `RSA-2048` / `ECDSA P-256` vs `ML-KEM-768` / `ML-DSA-65` 속도·크기 비교
   - 하단 인스펙터에서 `iss`, `sub`, `azp`, `sid`, `exp` 및 디코딩된 JWT 페이로드 확인
7. **Single Logout (RP-Initiated Logout)**:
   - Service A 또는 B에서 `로그아웃 (Single Logout)` 클릭 → `/logged-out` 이동 확인 → 다른 서비스 탭 새로고침 시 Keycloak `introspect`가 비활성 세션을 탐지해 즉시 재로그인 요구.

---

## 5. 적용된 암호학 원리 요약

- **ML-KEM-768 (NIST FIPS 203, Module-LWE)**: 격자 위의 Learning With Errors 문제(모듈 랭크 $k=3$, $q=3329$)에 기반해 양자컴퓨터(Shor 알고리즘)에 내성을 갖는 키 캡슐화 메커니즘. 공개키(1,184 B)로 32바이트 공유 비밀키를 캡슐화(암호문 1,088 B)하여 대칭키 **AES-256-GCM** 세션 키로 사용합니다.
- **ML-DSA-65 (NIST FIPS 204, Module-SIS)**: 격자 위의 Short Integer Solution 문제에 기반한 전자서명 알고리즘. 문서 메타데이터와 암호문의 SHA-256 해시 다이제스트에 1,952 B 공개키 / 3,309 B 서명을 생성해 1비트 변조도 즉시 탐지합니다.
- **OIDC + PKCE (S256)**: `code_verifier`의 SHA-256 해시(`code_challenge`)를 인가 요청에 포함해 Authorization Code 가로채기 공격을 방지하며, 서버 측 `client_secret`과 함께 토큰을 교환합니다.
