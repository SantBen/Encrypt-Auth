import crypto from 'node:crypto';

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function createOidcClient(clientConfig, { fetchImpl = fetch } = {}) {
  const issuer = `${clientConfig.keycloakUrl.replace(/\/$/, '')}/realms/${encodeURIComponent(clientConfig.realm)}`;
  const authEndpoint = `${issuer}/protocol/openid-connect/auth`;
  const tokenEndpoint = `${issuer}/protocol/openid-connect/token`;
  const introspectEndpoint = `${issuer}/protocol/openid-connect/token/introspect`;
  const endSessionEndpoint = `${issuer}/protocol/openid-connect/logout`;

  function generatePkcePair() {
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    return { verifier, challenge };
  }

  function decodeJwtPayload(jwt) {
    if (typeof jwt !== 'string') return null;
    const parts = jwt.split('.');
    if (parts.length !== 3) return null;
    try {
      const json = Buffer.from(parts[1], 'base64url').toString('utf8');
      return JSON.parse(json);
    } catch {
      return null;
    }
  }

  function extractIdp(claims) {
    if (!claims || typeof claims !== 'object') return 'keycloak';
    return claims.identity_provider || claims.idp || 'keycloak';
  }

  async function introspectToken(accessToken) {
    if (!accessToken || typeof accessToken !== 'string') {
      return { active: false };
    }
    try {
      const body = new URLSearchParams({
        token: accessToken,
        client_id: clientConfig.clientId,
        client_secret: clientConfig.clientSecret,
      });
      const res = await fetchImpl(introspectEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      });
      if (!res.ok) return { active: false };
      const data = await res.json();
      if (!data || data.active !== true) return { active: false };
      return data;
    } catch {
      return { active: false };
    }
  }

  function rejectUnauthenticated(req, res) {
    const isApi = req.path.startsWith('/api/') || req.originalUrl.startsWith('/api/');
    if (isApi) {
      return res.status(401).json({ error: 'Unauthorized', message: 'Authentication required' });
    }
    return res.redirect('/login');
  }

  async function requireAuth(req, res, next) {
    const accessToken = req.session?.tokens?.access_token;
    if (!req.session?.user || !accessToken) {
      return rejectUnauthenticated(req, res);
    }
    const info = await introspectToken(accessToken);
    if (!info.active) {
      req.session.destroy(() => {
        res.clearCookie(clientConfig.cookieName);
        rejectUnauthenticated(req, res);
      });
      return;
    }
    req.authUser = req.session.user;
    return next();
  }

  async function requireAuthOrBearer(req, res, next) {
    const authHeader = req.headers.authorization;
    if (authHeader !== undefined) {
      if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized', message: 'Malformed Authorization header' });
      }
      const token = authHeader.slice(7).trim();
      if (!token) {
        return res.status(401).json({ error: 'Unauthorized', message: 'Empty Bearer token' });
      }
      const info = await introspectToken(token);
      if (!info.active || !info.sub) {
        return res.status(401).json({ error: 'Unauthorized', message: 'Invalid or expired Bearer token' });
      }
      const decoded = decodeJwtPayload(token) || {};
      req.authUser = {
        sub: info.sub,
        preferred_username: info.preferred_username || decoded.preferred_username || info.email || info.sub,
        email: info.email || decoded.email || '',
        name: info.name || decoded.name || info.preferred_username || '',
        idp: extractIdp(info) !== 'keycloak' ? extractIdp(info) : extractIdp(decoded),
      };
      return next();
    }
    return requireAuth(req, res, next);
  }

  function mountAuthRoutes(app, { serviceName, peerServiceName, peerServiceUrl }) {
    app.get('/login', (req, res) => {
      const state = crypto.randomBytes(16).toString('hex');
      const { verifier, challenge } = generatePkcePair();
      req.session.oidcState = state;
      req.session.pkceVerifier = verifier;

      const params = new URLSearchParams({
        client_id: clientConfig.clientId,
        redirect_uri: clientConfig.redirectUri,
        response_type: 'code',
        scope: 'openid profile email',
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      });

      req.session.save(() => {
        res.redirect(`${authEndpoint}?${params.toString()}`);
      });
    });

    app.get('/callback', async (req, res) => {
      try {
        const { code, state, error, error_description: errorDesc } = req.query;
        if (error) {
          return res.status(400).send(`OIDC Error: ${escapeHtml(error)} (${escapeHtml(errorDesc || '')})`);
        }
        if (!code || !state || state !== req.session.oidcState || !req.session.pkceVerifier) {
          return res.status(400).send('Invalid OIDC state or missing PKCE verifier. Please retry /login.');
        }

        const body = new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientConfig.clientId,
          client_secret: clientConfig.clientSecret,
          code: String(code),
          redirect_uri: clientConfig.redirectUri,
          code_verifier: req.session.pkceVerifier,
        });

        const tokenRes = await fetchImpl(tokenEndpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body,
        });

        if (!tokenRes.ok) {
          const text = await tokenRes.text();
          return res.status(502).send(`Token exchange failed (${tokenRes.status}): ${escapeHtml(text)}`);
        }

        const tokens = await tokenRes.json();
        const idClaims = decodeJwtPayload(tokens.id_token) || {};
        const accessClaims = decodeJwtPayload(tokens.access_token) || {};

        req.session.user = {
          sub: idClaims.sub || accessClaims.sub,
          preferred_username: idClaims.preferred_username || accessClaims.preferred_username || idClaims.email || 'user',
          email: idClaims.email || accessClaims.email || '',
          name: idClaims.name || accessClaims.name || idClaims.preferred_username || 'User',
          idp: extractIdp(idClaims) !== 'keycloak' ? extractIdp(idClaims) : extractIdp(accessClaims),
        };
        req.session.tokens = {
          access_token: tokens.access_token,
          id_token: tokens.id_token,
          refresh_token: tokens.refresh_token,
          expires_in: tokens.expires_in,
          issued_at: Math.floor(Date.now() / 1000),
        };
        delete req.session.oidcState;
        delete req.session.pkceVerifier;

        req.session.save(() => res.redirect('/'));
      } catch (err) {
        res.status(500).send(`OIDC Callback Error: ${escapeHtml(err.message)}`);
      }
    });

    app.get('/logout', (req, res) => {
      const idToken = req.session?.tokens?.id_token;
      const params = new URLSearchParams({
        post_logout_redirect_uri: clientConfig.postLogoutRedirectUri,
        client_id: clientConfig.clientId,
      });
      if (idToken) {
        params.set('id_token_hint', idToken);
      }

      req.session.destroy(() => {
        res.clearCookie(clientConfig.cookieName);
        res.redirect(`${endSessionEndpoint}?${params.toString()}`);
      });
    });

    app.get('/logged-out', (_req, res) => {
      res.status(200).type('html').send(`<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Signed Out — ${escapeHtml(serviceName)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Pretendard", "Segoe UI", Roboto, "Noto Sans KR", sans-serif;
      font-size: 13.5px;
      line-height: 1.45;
      background: #0e1116;
      color: #e6edf3;
      height: 100vh;
      display: grid;
      place-items: center;
      user-select: none;
    }
    .card {
      width: 380px;
      background: #151a22;
      border: 1px solid #262e3a;
      border-radius: 8px;
      padding: 24px;
    }
    .icon {
      width: 32px;
      height: 32px;
      border-radius: 6px;
      border: 1px dashed #3a4556;
      display: grid;
      place-items: center;
      margin-bottom: 14px;
      color: #8b949e;
    }
    h1 { font-size: 15px; font-weight: 600; margin-bottom: 6px; }
    p { color: #8b949e; margin-bottom: 18px; }
    .actions { display: flex; gap: 8px; }
    a {
      flex: 1;
      text-align: center;
      text-decoration: none;
      padding: 8px 12px;
      border-radius: 6px;
      font-weight: 500;
      transition: background 0.16s ease, border-color 0.16s ease;
    }
    .primary {
      background: #1f2733;
      border: 1px solid #3a4556;
      color: #e6edf3;
    }
    .primary:hover { background: #283242; border-color: #526075; }
    .secondary {
      background: transparent;
      border: 1px dashed #2e3745;
      color: #9aa4b2;
    }
    .secondary:hover { background: #1a202a; color: #e6edf3; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
        <polyline points="16 17 21 12 16 7"/>
        <line x1="21" y1="12" x2="9" y2="12"/>
      </svg>
    </div>
    <h1>${escapeHtml(serviceName)}에서 로그아웃되었습니다</h1>
    <p>Keycloak 통합 세션(SSO)이 종료되었습니다. ${escapeHtml(peerServiceName)}에서도 즉시 로그아웃 상태가 반영됩니다.</p>
    <div class="actions">
      <a class="primary" href="/login">다시 로그인</a>
      <a class="secondary" href="${escapeHtml(peerServiceUrl)}">${escapeHtml(peerServiceName)} 이동</a>
    </div>
  </div>
</body>
</html>`);
    });
  }

  return {
    issuer,
    generatePkcePair,
    decodeJwtPayload,
    introspectToken,
    mountAuthRoutes,
    requireAuth,
    requireAuthOrBearer,
  };
}
