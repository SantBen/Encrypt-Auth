import crypto from 'node:crypto';

export function generateRandomString(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generatePkcePair() {
  const codeVerifier = generateRandomString(32);
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier, 'ascii')
    .digest('base64url');
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
  };
}

export function decodeJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return { header, payload, raw: token };
  } catch {
    return null;
  }
}

export function buildAuthorizationUrl({
  issuerUrl,
  browserIssuerUrl,
  clientId,
  redirectUri,
  state,
  codeChallenge,
  scope = 'openid profile email',
}) {
  const base = (browserIssuerUrl || issuerUrl).replace(/\/+$/, '');
  const url = new URL(`${base}/protocol/openid-connect/auth`);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', scope);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('state', state);
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

export function buildLogoutUrl({
  issuerUrl,
  browserIssuerUrl,
  idTokenHint,
  postLogoutRedirectUri,
  clientId,
}) {
  const base = (browserIssuerUrl || issuerUrl).replace(/\/+$/, '');
  const url = new URL(`${base}/protocol/openid-connect/logout`);
  if (idTokenHint) {
    url.searchParams.set('id_token_hint', idTokenHint);
  }
  if (clientId) {
    url.searchParams.set('client_id', clientId);
  }
  if (postLogoutRedirectUri) {
    url.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
  }
  return url.toString();
}

export async function exchangeCodeForTokens({
  issuerUrl,
  clientId,
  clientSecret,
  code,
  redirectUri,
  codeVerifier,
}) {
  const base = issuerUrl.replace(/\/+$/, '');
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    client_secret: clientSecret,
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });

  const resp = await fetch(`${base}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Token exchange failed (${resp.status}): ${text}`);
  }
  return resp.json();
}

export async function introspectToken({ issuerUrl, clientId, clientSecret, token }) {
  const base = issuerUrl.replace(/\/+$/, '');
  const body = new URLSearchParams({
    token,
    client_id: clientId,
    client_secret: clientSecret,
  });

  const resp = await fetch(`${base}/protocol/openid-connect/token/introspect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  if (!resp.ok) {
    return { active: false, status: resp.status };
  }
  return resp.json();
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderLoggedOutPage({ serviceName, peerName, peerUrl, accentColor }) {
  return `<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(serviceName)} — 로그아웃 완료</title>
  <style>
    body {
      margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f8fafc; color: #0f172a; display: grid; place-items: center; min-height: 100vh;
    }
    .card {
      background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px;
      padding: 36px 40px; max-width: 480px; width: 90%; box-shadow: 0 10px 30px rgba(15, 23, 42, 0.08);
      text-align: center;
    }
    .badge {
      display: inline-block; padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
      background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; margin-bottom: 16px;
    }
    h1 { margin: 0 0 10px; font-size: 22px; }
    p { margin: 0 0 24px; color: #475569; line-height: 1.6; font-size: 14px; }
    .actions { display: flex; gap: 12px; justify-content: center; flex-wrap: wrap; }
    a.btn {
      display: inline-block; padding: 10px 18px; border-radius: 10px; text-decoration: none;
      font-weight: 600; font-size: 14px;
    }
    a.primary { background: ${escapeHtml(accentColor)}; color: #ffffff; }
    a.secondary { background: #f1f5f9; color: #1e293b; border: 1px solid #cbd5e1; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Single Logout 완료</div>
    <h1>${escapeHtml(serviceName)}에서 로그아웃되었습니다</h1>
    <p>로컬 세션과 Keycloak 중앙 SSO 세션이 모두 종료되었습니다.<br/>서비스에 다시 접근하려면 Keycloak 재인증이 필요합니다.</p>
    <div class="actions">
      <a class="btn primary" href="/login">Keycloak으로 다시 로그인</a>
      ${peerUrl ? `<a class="btn secondary" href="${escapeHtml(peerUrl)}">${escapeHtml(peerName)} 접속 테스트</a>` : ''}
    </div>
  </div>
</body>
</html>`;
}

function clearLocalSession(req, res, cookieName) {
  return new Promise((resolve) => {
    if (!req.session) {
      res.clearCookie(cookieName);
      resolve();
      return;
    }
    req.session.destroy(() => {
      res.clearCookie(cookieName);
      resolve();
    });
  });
}

/**
 * Registers /login, /callback, /logout, and /logged-out routes on an Express app.
 */
export function attachOidcRoutes(app, config) {
  const {
    issuerUrl,
    browserIssuerUrl,
    clientId,
    clientSecret,
    appBaseUrl,
    cookieName,
    serviceName,
    peerName,
    peerUrl,
    accentColor = '#2563eb',
  } = config;

  const redirectUri = `${appBaseUrl}/callback`;
  const postLogoutRedirectUri = `${appBaseUrl}/logged-out`;

  app.get('/login', (req, res) => {
    const state = generateRandomString(24);
    const { codeVerifier, codeChallenge } = generatePkcePair();
    req.session.oidcAuth = { state, codeVerifier };
    req.session.save((err) => {
      if (err) {
        res.status(500).send('세션 저장 중 오류가 발생했습니다.');
        return;
      }
      const authUrl = buildAuthorizationUrl({
        issuerUrl,
        browserIssuerUrl,
        clientId,
        redirectUri,
        state,
        codeChallenge,
      });
      res.redirect(authUrl);
    });
  });

  app.get('/callback', async (req, res) => {
    const { code, state, error, error_description: errorDesc } = req.query;
    if (error) {
      res.status(400).send(`OIDC 인증 오류: ${escapeHtml(error)} (${escapeHtml(errorDesc || '')})`);
      return;
    }
    const saved = req.session?.oidcAuth;
    if (!saved || !code || !state || state !== saved.state) {
      res.status(400).send('유효하지 않은 OIDC state 또는 authorization code입니다.');
      return;
    }

    try {
      const tokens = await exchangeCodeForTokens({
        issuerUrl,
        clientId,
        clientSecret,
        code: String(code),
        redirectUri,
        codeVerifier: saved.codeVerifier,
      });

      const idDecoded = decodeJwt(tokens.id_token);
      const accessDecoded = decodeJwt(tokens.access_token);
      const claims = idDecoded?.payload || accessDecoded?.payload || {};

      delete req.session.oidcAuth;
      req.session.tokens = {
        access_token: tokens.access_token,
        id_token: tokens.id_token,
        refresh_token: tokens.refresh_token,
        expires_in: tokens.expires_in,
      };
      req.session.user = {
        sub: claims.sub,
        username: claims.preferred_username || claims.name || claims.sub,
        name: claims.name || claims.preferred_username || claims.sub,
        email: claims.email || '',
        roles: claims.realm_access?.roles || accessDecoded?.payload?.realm_access?.roles || [],
        sid: claims.sid || accessDecoded?.payload?.sid || '',
      };

      req.session.save((saveErr) => {
        if (saveErr) {
          res.status(500).send('로그인 세션 저장에 실패했습니다.');
          return;
        }
        res.redirect('/');
      });
    } catch (err) {
      res.status(502).send(`토큰 교환 실패: ${escapeHtml(err.message)}`);
    }
  });

  app.get('/logout', async (req, res) => {
    const idTokenHint = req.session?.tokens?.id_token;
    await clearLocalSession(req, res, cookieName);
    const logoutUrl = buildLogoutUrl({
      issuerUrl,
      browserIssuerUrl,
      idTokenHint,
      postLogoutRedirectUri,
      clientId,
    });
    res.redirect(logoutUrl);
  });

  app.get('/logged-out', (_req, res) => {
    res.type('html').send(
      renderLoggedOutPage({
        serviceName,
        peerName,
        peerUrl,
        accentColor,
      }),
    );
  });
}

/**
 * Middleware enforcing both local Express session presence and active Keycloak
 * central SSO session via RFC 7662 token introspection.
 */
export function requireAuth(config) {
  const { issuerUrl, clientId, clientSecret, cookieName } = config;

  return async (req, res, next) => {
    const isApi = req.path.startsWith('/api/') || req.originalUrl.startsWith('/api/');

    if (!req.session?.user || !req.session?.tokens?.access_token) {
      if (isApi) {
        res.status(401).json({ error: '인증이 필요합니다. 다시 로그인해 주세요.' });
      } else {
        res.redirect('/login');
      }
      return;
    }

    try {
      const introspection = await introspectToken({
        issuerUrl,
        clientId,
        clientSecret,
        token: req.session.tokens.access_token,
      });

      if (!introspection?.active) {
        await clearLocalSession(req, res, cookieName);
        if (isApi) {
          res.status(401).json({ error: '중앙 SSO 세션이 만료되었거나 로그아웃되었습니다.' });
        } else {
          res.redirect('/login');
        }
        return;
      }

      next();
    } catch {
      await clearLocalSession(req, res, cookieName);
      if (isApi) {
        res.status(503).json({ error: 'Keycloak 세션 확인에 실패했습니다.' });
      } else {
        res.redirect('/login');
      }
    }
  };
}
