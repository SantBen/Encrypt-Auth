# SecretVault + SecretDrop SSO 테스트 명세서 및 ego-lite 녹화 가이드

본 문서는 **SecretVault (Service A, `:3001`)** 와 **SecretDrop (Service B, `:3002`)** 간 **Keycloak 26 OIDC SSO · Google Identity Broker · Single Logout (SLO) · Envelope Encryption (`AES-256-GCM` + HKDF KEK/DEK) · 일회성 공유 키(Burn-after-read) · 수령자 감사 이력 · `Ed25519` 서명 검증** 기능을 검증하는 과제 제출용 테스트 명세서이자, **ego-lite** 화면 녹화용 실행 시나리오입니다.

---

## 1. 테스트 환경 및 계정 정보

| 항목 | 값 |
|---|---|
| IdP (Keycloak 26) | `http://localhost:8080` (Realm: `secret-sso`, Admin: `admin` / `admin`) |
| Service A (`SecretVault`) | `http://localhost:3001` (세션 쿠키: `sid.vault`, 저장소: `data/vault.json`, `data/vault-keys.json`) |
| Service B (`SecretDrop`) | `http://localhost:3002` (세션 쿠키: `sid.deploy`, 저장소: `data/inbox.json`) |
| 로컬 테스트 계정 A (작성자) | `alice` / `alice1234` |
| 로컬 테스트 계정 B (열람자) | `bob` / `bob1234` |
| 외부 IdP 계정 | Google OAuth 테스트 계정 (`.env` 설정 및 `npm run setup:google` 완료 필요) |

---

## 2. 사전 준비 및 환경 초기화 (녹화 전 필수)

```powershell
# 1) Keycloak 26 컨테이너 기동 (secret-sso 렐름 자동 임포트)
docker compose up -d

# 2) (선택) Google IdP 연동
npm run setup:google

# 3) 기존 로컬 데이터 초기화 (깨끗한 데모 화면 확보)
Remove-Item -Path data\vault.json, data\vault-keys.json, data\inbox.json -ErrorAction SilentlyContinue

# 4) 자동화 단위·통합 테스트 사전 확인 (14/14 Pass)
npm test

# 5) Service A(:3001) + Service B(:3002) 동시 기동
npm start
```

> **ego-lite 녹화 팁**
> - 데스크톱 `1440×900` 이상 해상도를 권장합니다 (`100vh` 분할 레이아웃).
> - 카드는 평소 제목 중앙 정렬 상태이며 **마우스를 `0.6s` 이상 호버**하면 상세 정보와 액션 버튼이 펼쳐집니다.

---

## 3. ego-lite 녹화 씬(Scene) 구성표

| Scene | 포함 TC | 핵심 시연 내용 | 수동 개입 / 주의 포인트 |
|---|---|---|---|
| **Scene 1** | `TC-01` ~ `TC-02` | `SecretVault` 미인증 접속 → Keycloak 로그인(`alice`) → OIDC 탭 및 `sid.vault` 쿠키 확인 | 자동 진행 가능 |
| **Scene 2** | `TC-03` ~ `TC-05` | 암호화 메시지 저장(`AES-256-GCM`) → 평문 미저장(`data/vault.json`) 확인 → 복호화 & KEK 로테이션(`v1 → v2`) → **일회성 공유 키(`SV-…`) 발급** | 발급된 `SV-…` 키를 복사해 둠 |
| **Scene 3** | `TC-06` | `alice` 통합 로그아웃(SLO) → `/logged-out` 복귀 및 타 서비스 즉시 세션 무효화 확인 | `SecretDrop(:3002)` 탭과 전환해 SLO 강조 |
| **Scene 4** | `TC-07` ~ `TC-09` | 열람자 `bob`으로 `SecretDrop(:3002)` 로그인 → `alice`의 **일회성 공유 키 입력·열람** → **동일 키 재입력 시 `410 Gone` 차단** → `Ed25519` 서명 검증 & **1-byte 변조 탐지** | 일회성 소진(`410`) 토스트 강조 |
| **Scene 5** | `TC-10` ~ `TC-11` | `bob` → `SecretVault(:3001)` SSO 무인증 이동(`alice` 항목 비노출 + `403` 확인) → `alice` 재로그인 후 **전달 탭에서 `bob` 수령자·시각 감사 이력 확인** | 원본 데이터 유지 + `수령완료 · bob` 표시 강조 |
| **Scene 6** | `TC-12` | 로그아웃 후 Keycloak 화면에서 **Google** 버튼 클릭 → Google 로그인 → 양 서비스 SSO 이동 → SLO 종료 | **[수동 개입 / 마스킹]** Google 이메일·비밀번호·2FA 입력 구간 일시정지/모자이크 |

---

## 4. 상세 테스트 케이스 명세서

### 4.1. Scene 1 — Keycloak OIDC SSO 로그인 및 세션 확인

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-01** | 인증 / OIDC | 모든 서비스 로그아웃 상태 | 1. 브라우저에서 `http://localhost:3001` 접속<br>2. Keycloak 로그인 화면(`:8080/realms/secret-sso/...`) 자동 리디렉션 확인<br>3. `alice` / `alice1234` 입력 후 로그인 | - Auth Code + PKCE(`S256`)로 `/callback` 처리 후 `SecretVault` 대시보드 진입<br>- 좌측 상단에 `alice` 계정 정보 표시 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-02** | 세션 / 토큰 | `TC-01` 완료 | 1. 좌측 사이드바 폴더 탭에서 **OIDC** 탭 클릭<br>2. `Provider`, `Subject`, `Session Cookie`, `ID / Access Token Claims` 확인 | - `Session Cookie`: `sid.vault` 표시<br>- JWT 클레임(`sub`, `preferred_username: alice`) 정상 출력 | `[ ] Pass`<br>`[ ] Fail` |

---

### 4.2. Scene 2 — SecretVault 암호화 보관, KEK 로테이션, 일회성 공유 키 발급

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-03** | 암호화 저장 | `alice`로 `SecretVault` 로그인 | 1. 우측 상단 `+` 버튼 클릭 (`45°` 회전 → `✕`, 2줄 인라인 폼 표시)<br>2. 제목: `프로젝트 회의실 안내`, 내용: `회의실 302호 / 출입코드 4920#`, 카테고리: `메시지` 선택 후 `Enter` 저장<br>3. `data/vault.json` 파일 내용 확인 | - 캔버스에 `프로젝트 회의실 안내` 카드 생성 (`암호화 보관: 1`)<br>- `data/vault.json`에 평문 `4920#`이 존재하지 않고 `ciphertext`, `iv`, `authTag`, `wrappedDek`만 저장됨 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-04** | 복호화 & KEK 로테이션 | `TC-03` 완료 | 1. 카드 호버(`0.6s`) 후 **복호화 열람**(눈 아이콘) 클릭해 원문 확인<br>2. 좌측 **Vault** 탭에서 **내 KEK 로테이션 (DEK 재래핑)** 클릭<br>3. 로테이션 후 카드 재복호화 확인 | - `KEK Envelope` 배지가 `v1` → `v2`로 즉시 갱신<br>- 재복호화 시 원문 `회의실 302호 / 출입코드 4920#` 정상 복원 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-05** | 일회성 공유 키 발급 | `TC-04` 완료 | 1. 카드 호버 후 **일회성 공유 키 발급**(종이비행기 아이콘) 클릭<br>2. 생성된 `SV-XXXX-XXXX-XXXX-XXXX` 키 복사<br>3. `data/vault.json`에서 해당 키 문자열 검색 | - 카드 내부에 일회성 공유 키 1회 표시 및 복사 가능<br>- `data/vault.json`에 원문 `SV-…` 키가 저장되지 않음(`keyHash`만 저장)<br>- 좌측 **전달** 탭에 `대기중` 상태 표시 | `[ ] Pass`<br>`[ ] Fail` |

---

### 4.3. Scene 3 — Single Logout (SLO)

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-06** | 통합 로그아웃 (SLO) | `alice`가 `:3001` 로그인 상태 (상단 링크로 `:3002`도 SSO 진입해 둔 상태) | 1. `SecretVault(:3001)` 상단 **통합 로그아웃 (Keycloak SLO)** 클릭<br>2. `http://localhost:3001/logged-out` 복귀 확인<br>3. 열려 있던 `SecretDrop(:3002)` 탭 새로고침(`F5`) | - 리디렉션 루프 없이 `/logged-out` 도달<br>- `SecretDrop(:3002)`도 `/token/introspect` 실패로 즉시 로그인 화면으로 리디렉션 | `[ ] Pass`<br>`[ ] Fail` |

---

### 4.4. Scene 4 — 열람자(`bob`)의 일회성 키 수령, 1회 소진(`410`), Ed25519 서명 검증/변조 탐지

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-07** | 일회성 키 수령 | `TC-06` 완료 (로그아웃 상태) | 1. `http://localhost:3002` 접속 후 `bob` / `bob1234`로 로그인<br>2. 상단 입력창에 `TC-05`에서 복사한 `SV-…` 키 붙여넣기 후 **키로 열람 (1회 소진)** 클릭 | - `SecretDrop`이 `bob`의 `Bearer` 토큰 + 키를 `SecretVault`로 전송해 복호화 성공<br>- `One-Time Inbox`에 `프로젝트 회의실 안내` (`from alice`) 카드와 원문 `회의실 302호 / 출입코드 4920#` 표시 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-08** | 1회성 소진 (`410 Gone`) | `TC-07` 완료 | 1. 동일한 `SV-…` 키를 입력창에 다시 붙여넣고 **키로 열람 (1회 소진)** 재시도 | - HTTP **`410 Gone`** 반환<br>- 하단 토스트에 `열람 불가: 이미 1회 열람되어 소진된 공유 키입니다.` 표시 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-09** | Ed25519 서명 검증 & 1-byte 변조 | `TC-07` 완료 | 1. 수령한 카드에서 **서명 검증** 버튼 클릭<br>2. 이어서 **1-byte 변조** 버튼 클릭 | - 정상 검증: `✓ Ed25519 발신자 서명 및 SHA-256 원문 무결성 유효` 배너 표시<br>- 변조 테스트: `✕ 1-byte 변조 탐지 — Ed25519 서명 검증 실패` 경고 표시 | `[ ] Pass`<br>`[ ] Fail` |

---

### 4.5. Scene 5 — 타 계정 접근 제어(`403`) 및 작성자 전달 이력 확인

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-10** | SSO 이동 & `403` 격리 | `bob`으로 `:3002` 로그인 상태 | 1. `SecretDrop` 상단 아이콘으로 `SecretVault(:3001)` 이동 (무인증 SSO)<br>2. `alice`의 항목이 보이지 않는지 확인<br>3. 콘솔에서 `alice` 항목 ID로 복호화 시도:<br>`fetch('/api/items/<ALICE_ITEM_ID>/decrypt', { method: 'POST' }).then(r => console.log(r.status))` | - 비밀번호 재입력 없이 `bob`으로 `SecretVault` 진입 (`sid.vault`)<br>- `alice`의 항목 비노출 (`0`건), 강제 호출 시 HTTP **`403`** 반환 | `[ ] Pass`<br>`[ ] Fail` |
| **TC-11** | 수령자 감사 이력 확인 | `TC-10` 완료 | 1. `bob` 통합 로그아웃(SLO) 후 `alice`로 `SecretVault(:3001)` 재로그인<br>2. 카드 상단 배지 및 좌측 **전달** 탭 확인 | - 원본 항목은 `alice` 보관함에 그대로 유지됨<br>- 카드 및 **전달** 탭에 **`수령완료 · bob (bob@example.com)`** 과 정확한 수령 시각이 기록되어 표시됨 | `[ ] Pass`<br>`[ ] Fail` |

---

### 4.6. Scene 6 — Google IdP 로그인 · SSO · SLO

| TC ID | 분류 | 사전 조건 | 수행 절차 | 기대 결과 | 판정 |
|---|---|---|---|---|---|
| **TC-12** | Google Identity Broker | `npm run setup:google` 완료, 로그아웃 상태 | 1. `http://localhost:3001` 접속 → Keycloak 화면 하단 **Google** 버튼 클릭<br>2. **[수동 개입/마스킹]** Google 계정 선택 및 로그인 완료<br>3. `OIDC` 탭에서 `Provider: Google` 확인<br>4. 상단 링크로 `SecretDrop(:3002)` 무인증 SSO 진입 확인<br>5. 통합 로그아웃(SLO) 클릭 후 `/logged-out` 복귀 확인 | - Google OAuth 브로커를 통해 `SecretVault` 로그인 성공<br>- `SecretDrop` 무인증 SSO 이동 성공<br>- SLO 시 양 서비스 세션 동시 종료 | `[ ] Pass`<br>`[ ] Fail` |

---

## 5. 자동화 테스트 증빙

```powershell
npm test
```
- `tests/crypto.test.js`: Envelope Encryption, KEK 로테이션, Ed25519 서명/변조, 일회성 공유 키 암복호화
- `tests/oidc.test.js`: PKCE S256, Bearer 검증, SLO 세션 무효화, `/logout` & `/logged-out`
- `tests/secret-vault.test.js`: 항목 CRUD, 평문·키 미저장, `403`, KEK 격리, 일회성 키 수령/소진(`410`)/폐기, 수령자 감사 이력, 만료 항목 공유 거부(`400`)
- `tests/deploy-board.test.js`: `SecretVault ↔ SecretDrop` 일회성 키 수령, `410 Gone`, `Ed25519` 서명 검증 & 1-byte 변조 탐지, `403`, Service A 미응답 시 `502`
