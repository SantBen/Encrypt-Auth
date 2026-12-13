# PQC-SSO: Keycloak 기반 웹 서비스 A·B SSO 연동 및 양자내성암호(ML-KEM-768·ML-DSA-65) 적용 보고서

## 1. 프로젝트 개요 및 설계 배경

본 프로젝트는 인천대학교 컴퓨터공학부 암호와인증 과제의 결과물로, 중앙 인증 서버(IdP)인 Keycloak 26을 중심으로 독립된 두 웹 서비스 QuantumVault(Service A)와 QuantumVerify(Service B)를 단일 로그인(Single Sign-On, SSO) 및 단일 로그아웃(Single Logout, SLO)으로 연동하고 NIST 표준 격자 기반 양자내성암호(Post-Quantum Cryptography, PQC)를 실제 서비스 기능에 적용한 웹 애플리케이션이다.

현재 대부분의 웹 인증과 암호화 체계는 RSA나 타원곡선 암호(ECC)에 의존한다. 하지만 대규모 양자컴퓨터에서 쇼어(Shor) 알고리즘이 현실화되면 소인수분해와 이산로그 기반 암호는 다항 시간 안에 해독될 위험에 놓인다. 특히 지금 탈취한 암호문을 저장해 두었다가 추후 양자컴퓨터로 복호화하는 선획득-후복호화(Harvest Now, Decrypt Later) 공격에 대비하려면 키 교환과 전자서명 계층을 양자내성 알고리즘으로 미리 전환해야 한다.

이 시스템은 인증 계층과 문서 암호화·서명 계층의 역할을 나누되 하나의 사용자 세션 안에서 매끄럽게 이어지도록 구성했다. 먼저 Keycloak 26의 `pqc-sso` Realm을 두어 두 서비스가 OIDC(OpenID Connect) Authorization Code Flow와 PKCE(S256)로 사용자를 인증한다. 한 서비스에 로그인하면 다른 서비스로 넘어갈 때 별도 비밀번호 입력 없이 세션이 이어진다. 문서 보안 계층에서는 모의 구현 대신 순수 JavaScript 라이브러리 `@noble/post-quantum`(v0.5.4)과 Node.js 내장 `crypto` 모듈로 ML-KEM-768(NIST FIPS 203) 키 캡슐화, AES-256-GCM 인증 암호화, ML-DSA-65(NIST FIPS 204) 전자서명을 직접 연산한다. 두 서비스가 로컬 저장소(`data/store.json`)를 공유하지만 원문 평문은 일절 기록하지 않으며, 서명 검증은 로그인한 모든 사용자에게 열어 두되 문서 복호화는 작성자 본인에게만 허용하는 소유권 격리 정책을 둔다.

---

## 2. 전체 시스템 아키텍처

시스템은 웹 브라우저, 중앙 IdP(Keycloak 26), 독립된 두 Express 웹 서버(Service A·B), 그리고 원자적 파일 쓰기를 지원하는 공유 저장소(`data/store.json`)로 이루어진다. Windows 앱 제어 정책이 서명되지 않은 네이티브 바이너리 실행을 막는 환경을 감안해 네이티브 애드온 없이 순수 JavaScript 암호 구현만 채택했다.

```mermaid
flowchart TB
    Browser["웹 브라우저"]
    KC["Keycloak 26 IdP\n(localhost:8080 / Realm: pqc-sso)"]
    SA["Service A: QuantumVault\n(localhost:3001 / cookie: sid.service_a)"]
    SB["Service B: QuantumVerify\n(localhost:3002 / cookie: sid.service_b)"]
    STORE[("공유 저장소\ndata/store.json\n(버전별 PQC 키 번들 · 암호문 · 서명)")]

    Browser -- "1. OIDC Auth Code + PKCE" --> SA
    Browser -- "2. SSO 자동 인증" --> SB
    SA <-- "토큰 교환 / Introspect / SLO" --> KC
    SB <-- "토큰 교환 / Introspect / SLO" --> KC
    SA -- "키 생성·회전 / 암호문·서명 저장" --> STORE
    SB -- "문서 조회 / 서명 검증 / 소유자 복호화" --> STORE
```

### 2.1 구성 요소별 역할

| 구성 요소 | 실행 위치 / 포트 | 주요 책임 | 구현 파일 |
|---|---|---|---|
| Keycloak 26 (IdP) | `http://localhost:8080` | `pqc-sso` Realm 관리, 중앙 SSO 세션(`KEYCLOAK_SESSION`) 발급, OIDC 토큰 발급·검증(Introspect)·단일 로그아웃 | `docker-compose.yml`, `keycloak/realm-export.json` |
| Service A (QuantumVault) | `http://localhost:3001` | 사용자별 PQC 키 번들 자동 생성·회전, ML-KEM-768 + AES-256-GCM 문서 암호화, ML-DSA-65 서명 발급, OIDC 토큰 인스펙터 | `service-a/server.js`, `service-a/public/*` |
| Service B (QuantumVerify) | `http://localhost:3002` | ML-DSA-65 서명 검증, 1글자·1바이트 위변조 시뮬레이션, 작성자 본인 검증(403) 후 복호화, 고전 암호 vs PQC 실시간 벤치마크 | `service-b/server.js`, `service-b/public/*` |
| 공통 모듈 (`shared/`) | 양 서비스 공유 | OIDC 프로토콜 처리(`oidc.js`), PQC 암호화·서명·벤치마크(`pqc.js`), 원자적 JSON 저장소 및 버전별 키 관리(`store.js`) | `shared/oidc.js`, `shared/pqc.js`, `shared/store.js` |

### 2.2 로컬호스트 환경에서의 세션 쿠키 격리

같은 호스트(`localhost`)의 서로 다른 포트(`3001`, `3002`)에서 두 서비스를 띄우면 브라우저는 포트 구분 없이 쿠키를 함께 보낸다. 양 서비스가 Express 기본 쿠키 이름(`connect.sid`)을 그대로 쓰면 Service B에 접속하는 순간 Service A 세션 쿠키가 덮어씌워지는 충돌이 일어난다. 이를 피하려 Service A는 `sid.service_a`, Service B는 `sid.service_b`로 쿠키 이름을 갈라 두고 `httpOnly: true`, `sameSite: 'lax'` 옵션을 지정했다.

---

## 3. 인증 및 SSO·Single Logout 동작 흐름

Keycloak 26은 기동 시 `keycloak/realm-export.json`을 읽어 `pqc-sso` Realm을 자동 구성한다. 등록된 두 클라이언트 `service-a-vault`와 `service-b-verify`는 모두 `publicClient: false`(Confidential Client), `standardFlowEnabled: true`, `implicitFlowEnabled: false`, `directAccessGrantsEnabled: false`로 설정했다. 구식 Implicit Flow나 패스워드 직접 전달 경로를 닫아 두고 `pkce.code.challenge.method: S256`을 강제하는 구성이다.

```mermaid
sequenceDiagram
    actor User as 사용자 (Browser)
    participant SA as Service A (3001)
    participant KC as Keycloak 26 (8080)
    participant SB as Service B (3002)

    User->>SA: GET / (미인증 상태)
    SA-->>User: 302 Redirect /login
    User->>SA: GET /login (state, code_verifier 세션 저장)
    SA-->>User: 302 Redirect Keycloak /auth (code_challenge=S256)
    User->>KC: 로그인 (student1 / pass1234)
    KC-->>User: 302 Redirect /callback?code=...&state=...
    User->>SA: GET /callback
    SA->>KC: POST /token (code + client_secret + code_verifier)
    KC-->>SA: access_token, id_token, refresh_token
    SA-->>User: sid.service_a 발급 및 / 리다이렉트

    Note over User,SB: A -> B SSO 자동 인증 이동
    User->>SB: GET / (sid.service_b 없음)
    SB-->>User: 302 Redirect /login -> Keycloak /auth
    User->>KC: 기존 KEYCLOAK_SESSION 쿠키 전송
    KC-->>User: 로그인 화면 생략, 즉시 /callback?code=... 발급
    SB->>KC: POST /token (PKCE 검증 + 토큰 교환)
    SB-->>User: sid.service_b 발급 및 서비스 화면 표시

    Note over User,KC: Single Logout (RP-Initiated Logout)
    User->>SA: GET /logout
    SA->>SA: sid.service_a 파기
    SA-->>User: 302 Redirect Keycloak /logout (id_token_hint)
    KC->>KC: 중앙 SSO 세션 종료
    KC-->>User: 302 Redirect http://localhost:3001/logged-out
    User->>SB: GET /api/documents (새로고침)
    SB->>KC: POST /token/introspect (access_token)
    KC-->>SB: { active: false }
    SB->>SB: sid.service_b 파기
    SB-->>User: 401 또는 /login 재인증 유도
```

### 3.1 핵심 인증 보안 메커니즘

1. **Authorization Code Flow + PKCE (S256)**: `/login` 요청이 들어오면 32바이트 난수 `code_verifier`와 24바이트 `state`를 세션에 보관하고 `SHA-256(code_verifier)`를 Base64URL 인코딩한 `code_challenge`만 인가 URL에 싣는다. 콜백(`/callback`)에서는 `state` 일치 여부로 CSRF를 걸러 내고, 서버 간 백채널 요청으로 `code`, `client_secret`, `code_verifier`를 함께 넘겨 인가 코드 가로채기 공격을 막는다.
2. **RFC 7662 Token Introspection 이중 검증**: 보호 미들웨어(`requireAuth`)는 로컬 Express 세션만 믿지 않는다. 요청마다 Keycloak의 `/protocol/openid-connect/token/introspect` 엔드포인트에 `access_token` 활성 상태를 물어 `active: true`일 때만 통과시킨다. 다른 서비스에서 로그아웃해 중앙 세션이 끊겼다면 남아 있던 로컬 쿠키를 즉시 지우고 API 요청에는 `401 Unauthorized`, 페이지 요청에는 `/login` 리다이렉트를 돌려준다.
3. **RP-Initiated Single Logout과 리다이렉트 루프 방지**: `/logout`은 로컬 세션을 없앤 뒤 `id_token_hint`와 `post_logout_redirect_uri`를 달아 Keycloak 로그아웃 주소로 보낸다. 로그아웃을 마치고 돌아오는 `/logged-out` 경로는 인증 미들웨어 밖의 공개 페이지로 열어 두어 로그아웃 직후 다시 로그인 화면으로 튕기는 무한 루프를 막았다.

---

## 4. 양자내성암호(PQC) 적용 원리 및 문서 보안 설계

본 서비스는 NIST가 2024년 표준화한 격자 기반 알고리즘 두 종과 대칭키 인증 암호화(AEAD)를 묶어 하이브리드 암호화·전자서명 파이프라인을 구성한다.

### 4.1 ML-KEM-768 (NIST FIPS 203) + AES-256-GCM 하이브리드 암호화

ML-KEM-768은 모듈 격자 위의 오차 학습 문제(Module-LWE)에 안전성을 두는 키 캡슐화 메커니즘(Key Encapsulation Mechanism, KEM)이다. 공개키 알고리즘으로 긴 문서를 직접 암호화하면 연산량이 커지고 길이 제약이 따르기 때문에 키 캡슐화와 대칭키 암호화를 나누어 처리한다.

1. **키 캡슐화(Encapsulation)**: Service A가 작성자의 ML-KEM-768 공개키(1,184 B)로 `ml_kem768.encapsulate(publicKey)`를 실행하면 1,088 B 크기의 KEM 암호문(`kemCipherText`)과 32바이트(256비트) 공유 비밀키(`sharedSecret`)가 나온다.
2. **대칭키 인증 암호화**: 여기서 얻은 32바이트 `sharedSecret`을 AES-256-GCM 세션 키로 삼고 매 문서마다 새로 뽑은 12바이트 무작위 초기화 벡터(`iv`)와 함께 평문을 암호화해 암호문(`encryptedContent`)과 16바이트 인증 태그(`authTag`)를 만든다.
3. **복호화(Decapsulation + Decryption)**: Service B에서 소유자 확인을 거친 요청에 한해 작성자의 ML-KEM-768 비밀키(2,400 B)로 `ml_kem768.decapsulate(kemCipherText, secretKey)`를 호출해 같은 32바이트 `sharedSecret`을 되살리고 `iv`와 `authTag`를 검증하며 AES-256-GCM 복호화를 끝낸다.

### 4.2 ML-DSA-65 (NIST FIPS 204) 전자서명 및 1바이트 위변조 탐지

ML-DSA-65는 격자 위의 짧은 정수 해 문제(Module-SIS)에 기반한 전자서명 알고리즘이다. Service A는 암호화가 끝나면 문서 제목, 암호문 본문, 작성자 식별자(`authorSub`), 생성 시각(`createdAt`)을 배열로 직렬화(`JSON.stringify([title, encryptedContent, authorSub, createdAt])`)해 SHA-256 해시 다이제스트(32 B)를 구한다. 그 뒤 작성자의 ML-DSA-65 비밀키(4,032 B)로 `ml_dsa65.sign(digest, secretKey)`를 호출해 3,309 B 서명을 만든다.

Service B는 저장된 문서 메타데이터와 암호문으로 SHA-256 다이제스트를 다시 뽑은 뒤 문서 패키지에 담긴 `dsaPublicKey`(1,952 B)로 `ml_dsa65.verify(signature, digest, publicKey)`를 검증한다. 무결성 검증 동작을 직접 시험해 볼 수 있게 두 가지 위변조 시뮬레이션 모드도 넣었다. `title` 모드는 문서 제목의 마지막 글자를 `!`나 `?`로 1글자만 바꾸어 다이제스트를 다시 계산한다. `ciphertext` 모드는 Base64 디코딩한 AES-GCM 암호문의 첫 바이트에 `0x01` XOR 연산을 가해 1비트만 뒤집는다. 어느 쪽이든 SHA-256의 눈사태 효과로 다이제스트 전체가 바뀌며 ML-DSA-65 검증이 곧바로 `valid: false`를 돌려준다.

### 4.3 버전별 키 관리 및 소유권 기반 접근 제어

사용자가 Service A에서 키 회전(`POST /api/keys/rotate`)을 요청하면 새 `keyId`를 단 ML-KEM-768·ML-DSA-65 키 쌍이 발급되고 `activeKeyId`가 바뀐다. 이때 이전 키 버전을 지우지 않고 `users[sub].keys[keyId]` 맵에 함께 남겨 두며 각 문서 패키지에도 생성 시점의 `keyId`와 `dsaPublicKey`를 함께 적는다. 그래서 키를 회전한 뒤에도 예전에 저장한 문서의 서명 검증과 복호화가 그대로 작동한다.

권한 경계는 서명 검증과 복호화 사이에서 엄격히 갈린다. 서명 검증(`POST /api/verify`)은 인증된 모든 사용자(`student1`, `student2` 등)가 공개키만으로 문서 진위와 무결성을 확인할 수 있다. 반면 문서 복호화(`POST /api/decrypt`)는 서버가 `doc.authorSub === req.session.user.sub`를 대조해 작성자 본인이 아니면 `403 Forbidden`을 반환한다. 비밀키는 클라이언트로 일절 전송하지 않으며 `/api/me` 응답에도 공개키 앞부분 미리보기와 바이트 길이만 싣는다.

```mermaid
sequenceDiagram
    participant SA as Service A (QuantumVault)
    participant PQC as shared/pqc.js
    participant DB as data/store.json
    participant SB as Service B (QuantumVerify)

    SA->>PQC: encryptAndSignDocument(title, plaintext, keyBundle)
    PQC->>PQC: 1) ml_kem768.encapsulate(kemPub) -> kemCipherText, sharedSecret
    PQC->>PQC: 2) AES-256-GCM(sharedSecret, iv=12B) -> encryptedContent, authTag
    PQC->>PQC: 3) SHA-256([title, encryptedContent, authorSub, createdAt])
    PQC->>PQC: 4) ml_dsa65.sign(digest, dsaSec) -> signature (3,309 B)
    SA->>DB: 암호문·서명·keyId 저장 (평문 미저장)

    SB->>DB: 문서 패키지 조회
    SB->>PQC: verifyDocumentSignature(doc, tamperMode)
    PQC-->>SB: valid (true/false), digestHex, originalDigestHex

    SB->>SB: 소유자 검사 (doc.authorSub === session.user.sub)
    alt 작성자 불일치
        SB-->>SB: 403 Forbidden 반환
    else 작성자 일치
        SB->>DB: getUserKeyById(authorSub, doc.keyId)
        SB->>PQC: decryptDocument(doc, keyBundle)
        PQC-->>SB: 원문 평문 복원
    end
```

---

## 5. 서비스별 상세 기능 및 API·데이터 구조

### 5.1 Service A (`QuantumVault`, `http://localhost:3001`)

파랑·인디고 계열 화면으로 구성되며 문서 작성, 암호화·서명 발급, 개인 PQC 키 관리를 맡는다.

| 기능 | 엔드포인트 | 동작 설명 |
|---|---|---|
| 사용자·키·토큰 조회 | `GET /api/me` | 로그인 사용자 정보, 활성 PQC 키 번들 요약(비밀키 제외), 디코딩된 ID/Access Token 페이로드 반환 |
| PQC 키 회전 | `POST /api/keys/rotate` | 새 `keyId`의 ML-KEM-768 및 ML-DSA-65 키 쌍 생성·활성화 (이전 키 버전은 복호화 호환을 위해 유지) |
| 암호화·서명 저장 | `POST /api/documents` | 입력받은 `title`, `plaintext`를 ML-KEM-768 + AES-256-GCM 암호화 및 ML-DSA-65 서명 후 저장 (`201 Created`) |
| 문서 목록 조회 | `GET /api/documents` | 저장된 암호화 문서 메타데이터, 암호문·서명 미리보기, 바이트 크기, 본인 소유 여부(`isOwner`) 반환 |
| OIDC 인증·SLO | `GET /login`, `/callback`, `/logout`, `/logged-out` | PKCE(S256) 인가 요청, 토큰 교환, RP-Initiated Single Logout 처리 |

### 5.2 Service B (`QuantumVerify`, `http://localhost:3002`)

에메랄드·청록 계열 화면으로 Service A와 한눈에 구분되며 문서 검증, 위변조 탐지, 복호화, 암호 성능 비교를 담당한다.

| 기능 | 엔드포인트 | 동작 설명 |
|---|---|---|
| 사용자·토큰 조회 | `GET /api/me` | Service B 클라이언트로 발급된 SSO 세션 사용자 정보 및 디코딩된 OIDC 토큰 반환 |
| 문서 목록 조회 | `GET /api/documents` | Service A에서 생성된 공유 문서 목록과 작성자·알고리즘·소유 여부 조회 |
| 서명 검증·위변조 테스트 | `POST /api/verify` | `tamperMode`(`none` \| `title` \| `ciphertext`)에 따라 ML-DSA-65 검증 수행 및 원본·테스트 다이제스트 비교 반환 |
| 소유자 전용 복호화 | `POST /api/decrypt` | `doc.authorSub === req.session.user.sub` 검증 후 해당 `keyId`의 비밀키로 역캡슐화 및 AES-256-GCM 복호화 (`403` 제어) |
| 실시간 암호 벤치마크 | `POST /api/benchmark` | 현재 Node 런타임에서 RSA-2048, ML-KEM-768, ECDSA P-256, ML-DSA-65의 연산 시간 및 키·출력 크기 실측 |

### 5.3 공유 저장소(`data/store.json`) 스키마

`shared/store.js`는 임시 파일(`store.json.<random>.tmp`)에 먼저 쓴 뒤 `fs.renameSync`로 덮어쓰는 원자적 교체 방식을 써서 동시 요청 시 파일이 깨지는 문제를 막는다. 저장 구조는 아래 예시와 같고 문서 객체 안에 원문 평문(`plaintext`) 필드는 두지 않는다.

```json
{
  "users": {
    "<keycloak-sub>": {
      "activeKeyId": "key-a1b2c3d4",
      "keys": {
        "key-a1b2c3d4": {
          "keyId": "key-a1b2c3d4",
          "createdAt": "2026-12-12T15:25:00.000Z",
          "kem": { "algorithm": "ML-KEM-768", "publicKey": "<base64>", "secretKey": "<base64>", "publicKeyBytes": 1184, "secretKeyBytes": 2400 },
          "dsa": { "algorithm": "ML-DSA-65", "publicKey": "<base64>", "secretKey": "<base64>", "publicKeyBytes": 1952, "secretKeyBytes": 4032 }
        }
      }
    }
  },
  "documents": [
    {
      "id": "<uuid>",
      "title": "문서 제목",
      "authorSub": "<keycloak-sub>",
      "authorName": "김인천",
      "keyId": "key-a1b2c3d4",
      "createdAt": "2026-12-12T15:25:10.000Z",
      "algorithm": "ML-KEM-768 + AES-256-GCM + ML-DSA-65",
      "kemCipherText": "<base64>",
      "kemCipherTextBytes": 1088,
      "encryptedContent": "<base64>",
      "encryptedContentBytes": 128,
      "iv": "<base64-12B>",
      "authTag": "<base64-16B>",
      "digestHex": "<sha256-hex>",
      "signature": "<base64>",
      "signatureBytes": 3309,
      "dsaPublicKey": "<base64>",
      "dsaPublicKeyBytes": 1952
    }
  ]
}
```

---

## 6. 구현 검증 및 성능 벤치마크 실측 결과

### 6.1 자동화 테스트 결과 (`npm test`)

Docker를 띄우지 않은 상태에서도 암호 연산과 OIDC 흐름 전체를 검증할 수 있도록 `node --test` 기반 테스트 스위트(`tests/pqc.test.js`, `tests/oidc.test.js`)를 작성했다. 특히 `tests/oidc.test.js`는 로컬 Mock OIDC 서버를 띄워 실제 HTTP 쿠키와 리다이렉트 경로를 따라가며 Service A·B 간 SSO, 403 권한 격리, Single Logout을 끝까지 점검한다.

| 테스트 스위트 | 테스트 항목 | 결과 | 소요 시간 |
|---|---|---|---|
| OIDC Helpers & Service A/B Integration Flow | PKCE S256 쌍 생성, JWT 디코드, Auth·Logout URL 생성 검증 | PASS | 11.09 ms |
| OIDC Helpers & Service A/B Integration Flow | Service A→B 무로그인 SSO, PQC 암호화·검증·위변조 탐지·복호화, 타 사용자 403 차단, Single Logout 이후 세션 만료 확인 | PASS | 511.63 ms |
| PQC Cryptography | NIST FIPS 203(ML-KEM-768) 및 FIPS 204(ML-DSA-65) 표준 키 크기 일치 검증 | PASS | 61.21 ms |
| PQC Cryptography | 하이브리드 암호화, 전자서명, 정상 검증, 1글자·1바이트 위변조 탐지, 복호화 일치 검증 | PASS | 93.32 ms |
| PQC Cryptography | 키 회전(`rotateUserKeys`) 이후에도 이전 키로 생성된 문서의 서명 검증 및 복호화 유지 확인 | PASS | 121.28 ms |
| PQC Cryptography | 고전 암호 2종 및 PQC 2종 벤치마크 실행 결과 무결성 확인 | PASS | 552.43 ms |

실행 결과 2개 스위트, 6개 테스트 모두 실패 없이 통과했다(총 소요 시간 1,499.89 ms).

### 6.2 고전 암호 vs 양자내성암호(PQC) 벤치마크 실측

Node.js `v26.13.0` 환경에서 `shared/pqc.js`의 `runCryptoBenchmark()`를 돌려 얻은 실측 수치다. 고전 암호(RSA-2048, ECDSA P-256)는 OpenSSL 네이티브 C 구현(`node:crypto`)으로 동작하고 PQC(ML-KEM-768, ML-DSA-65)는 순수 JavaScript 구현(`@noble/post-quantum` v0.5.4)으로 실행되었다.

| 알고리즘 | 기반 문제 (분류) | 양자 내성 | 키 생성 (ms) | 연산 1 (ms) | 연산 2 (ms) | 공개키 (B) | 비밀키 (B) | 출력물 (B) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| RSA-2048 (OAEP) | 소인수분해 (KEM/키 전달) | 없음 | 92.839 | 암호화 0.210 | 복호화 1.384 | 294 | 1,216 | 암호문 256 |
| ML-KEM-768 | Module-LWE 격자 (KEM/키 전달) | 있음 | 4.331 | 캡슐화 3.047 | 역캡슐화 2.023 | 1,184 | 2,400 | 암호문 1,088 |
| ECDSA P-256 | 타원곡선 이산로그 (전자서명) | 없음 | 0.334 | 서명 0.143 | 검증 0.165 | 91 | 138 | 서명 70 |
| ML-DSA-65 | Module-SIS 격자 (전자서명) | 있음 | 9.326 | 서명 20.168 | 검증 7.674 | 1,952 | 4,032 | 서명 3,309 |

수치를 비교해 보면 격자 기반 PQC의 공학적 득실이 뚜렷하게 드러난다. 먼저 속도 면에서 ML-KEM-768은 순수 JS 구현인데도 키 생성 시간(4.331 ms)이 네이티브 OpenSSL 기반 RSA-2048(92.839 ms)보다 약 21배 빠르다. 큰 소수 두 개를 찾아야 하는 RSA와 달리 격자 다항식 연산과 NTT(Number Theoretic Transform) 연산이 훨씬 가볍기 때문이다. ML-DSA-65는 ECDSA P-256보다 서명·검증 시간이 더 걸리지만 단일 요청 기준 20 ms 안팎이라 일반 웹 서비스 응답성에 부담을 주지 않는다.

반면 키와 출력물 크기는 확실히 커진다. ML-KEM-768의 공개키(1,184 B)와 암호문(1,088 B)은 RSA-2048의 약 4배이고, ML-DSA-65 서명(3,309 B)은 ECDSA P-256(70 B)보다 약 47배 크다. 양자 내성을 얻는 대가로 전송량과 저장 공간이 늘어나는 셈이다. 그래서 실무에서는 문서 본문 전체에 공개키 연산을 쓰지 않고 ML-KEM-768로 대칭키만 감싼 뒤 본문은 AES-256-GCM으로 처리하는 하이브리드 구조를 택한다.

---

## 7. 시연 시나리오 및 실행 방법

Keycloak 26 컨테이너까지 포함한 브라우저 시연은 Docker Desktop 설치 후 아래 순서로 진행한다.

1. **Keycloak 26 기동**: 프로젝트 루트에서 `docker compose up -d`를 실행하고 `http://localhost:8080`에서 `pqc-sso` Realm 임포트가 끝날 때까지 약 15~30초 기다린다. 테스트 계정은 `student1 / pass1234`(김인천), `student2 / pass1234`(박보안)다.
2. **서비스 동시 실행**: `npm start`로 Service A(`http://localhost:3001`)와 Service B(`http://localhost:3002`)를 함께 띄운다.
3. **미인증 접근 차단 확인**: 새 시크릿 창에서 `http://localhost:3001`을 열면 곧바로 Keycloak 로그인 화면으로 넘어가는지 확인한다.
4. **암호화·서명 및 SSO 이동**: `student1` 로그인 후 자동 생성된 PQC 키 번들을 확인하고 샘플 문서를 암호화·서명 저장한다. 이어 상단의 `Service B (검증·복호화)로 SSO 이동` 버튼을 눌러 별도 로그인 없이 `student1` 세션이 유지되는지 확인한다.
5. **서명 검증·위변조 탐지·복호화 격리**: Service B에서 정상 서명 검증(`VALID`)과 1글자·1바이트 위변조 테스트(`INVALID`)를 비교한다. 같은 `student1` 세션의 복호화 성공과 별도 시크릿 창 `student2` 계정의 복호화 차단(`403 Forbidden`)도 함께 점검한다.
6. **벤치마크·토큰 인스펙터·Single Logout**: 실시간 벤치마크 버튼으로 4종 알고리즘 수치를 확인하고 OIDC 토큰 인스펙터에서 `iss`, `sub`, `azp`, `sid`, `exp` 클레임을 살핀다. 마지막으로 한쪽 서비스에서 `로그아웃 (Single Logout)`을 누른 뒤 다른 서비스 탭을 새로고침해 중앙 세션 종료와 재로그인 요구를 확인한다.
