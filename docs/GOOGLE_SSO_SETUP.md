# Google OAuth + Keycloak 26 Identity Broker 설정 가이드

`SecretVault (:3001)`와 `DeployBoard (:3002)`에서 **Google 계정 로그인(SSO)**과 **단일 로그아웃(SLO)**을 활성화하기 위한 단계별 안내입니다.

---

## 1. Google Cloud Console에서 OAuth 클라이언트 생성

1. [Google Cloud Console](https://console.cloud.google.com/) 접속 후 프로젝트 선택(또는 새 프로젝트 생성).
2. 좌측 메뉴 **API 및 서비스 → OAuth 동의 화면(Google Auth Platform → 대상/브랜딩)** 이동:
   - **사용자 유형(Audience)**: `외부(External)` 선택.
   - **앱 이름**: `SecretVault SSO` (자유 입력), 지원 이메일·개발자 연락처 입력 후 저장.
   - **테스트 사용자(Test users)**: 로그인에 사용할 본인 Google 계정 이메일 추가.
3. 좌측 메뉴 **API 및 서비스 → 사용자 인증 정보(Credentials)** 이동:
   - 상단 **+ 사용자 인증 정보 만들기 → OAuth 클라이언트 ID** 클릭.
   - **애플리케이션 유형**: `웹 애플리케이션(Web application)`.
   - **승인된 리디렉션 URI(Authorized redirect URIs)**에 아래 주소를 정확히 추가:
     ```
     http://localhost:8080/realms/secret-sso/broker/google/endpoint
     ```
   - **만들기** 클릭 후 발급된 **클라이언트 ID**와 **클라이언트 보안 비밀번호** 복사.

---

## 2. `.env` 설정 및 자동 등록 (`npm run setup:google`)

1. Keycloak 실행:
   ```powershell
   docker compose up -d
   ```
   (`http://localhost:8080`이 준비될 때까지 약 15~30초 대기)

2. `.env.example`을 복사해 `.env` 생성 (`.env`는 `.gitignore`에 포함되어 Git에 커밋되지 않습니다):
   ```powershell
   Copy-Item .env.example .env
   ```

3. `.env` 파일에 복사한 Google OAuth 자격증명 입력:
   ```env
   GOOGLE_CLIENT_ID=여기에_클라이언트_ID
   GOOGLE_CLIENT_SECRET=여기에_클라이언트_시크릿
   ```

4. Keycloak `secret-sso` Realm에 Google IdP 자동 등록(멱등):
   ```powershell
   npm run setup:google
   ```
   - 이 스크립트는 `prompt=select_account` 옵션을 자동으로 적용하여, 로그아웃 후 재로그인 시 항상 Google 계정 선택 화면이 표시되도록 구성합니다.

---

## 3. (대안) Keycloak Admin Console 수동 설정

스크립트 대신 UI로 직접 설정하려면:
1. `http://localhost:8080` 접속 (`admin` / `admin`).
2. 좌측 상단 Realm 드롭다운에서 **`secret-sso`** 선택.
3. 좌측 메뉴 **Identity providers → Google** 선택.
4. **Client ID**, **Client Secret** 입력 후 **Add**.
5. 생성된 Google IdP 설정 하단의 **Advanced settings**에서:
   - **Trust Email**: `On`
   - **Prompt**: `select_account`
   저장.

---

## 4. 동작 확인 (SSO & SLO)

1. `npm start` 실행.
2. `http://localhost:3001` (`SecretVault`) 접속 → Keycloak 로그인 화면에서 **Google** 버튼 클릭하여 로그인.
3. 좌측 상단의 **DeployBoard (:3002) 이동** 아이콘 클릭 → 별도 로그인 없이 자동 SSO 진입 확인.
4. 어느 한쪽 서비스에서 **로그아웃** 아이콘 클릭 → Keycloak 통합 세션 종료 후 `/logged-out` 페이지로 복귀 → 다른 서비스 새로고침 시 즉시 로그인 화면으로 전환됨을 확인.
