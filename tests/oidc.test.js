import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';

import { createOidcClient } from '../shared/oidc.js';

const BASE_CLIENT_CONFIG = {
  keycloakUrl: 'http://keycloak.test:8080',
  realm: 'secret-sso',
  clientId: 'secret-vault',
  clientSecret: 'secret-vault-client-secret',
  redirectUri: 'http://localhost:3001/callback',
  postLogoutRedirectUri: 'http://localhost:3001/logged-out',
  cookieName: 'sid.vault',
};

function startServer(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test('generatePkcePair produces valid RFC 7636 S256 challenge matching verifier', () => {
  const oidc = createOidcClient(BASE_CLIENT_CONFIG);
  const { verifier, challenge } = oidc.generatePkcePair();

  assert.ok(verifier.length >= 43);
  const expected = crypto
    .createHash('sha256')
    .update(verifier)
    .digest('base64url');
  assert.equal(challenge, expected);
});

test('decodeJwtPayload decodes valid JWT payload and returns null on malformed input', () => {
  const oidc = createOidcClient(BASE_CLIENT_CONFIG);
  const header = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'u1', email: 'a@b.com' })).toString('base64url');
  const token = `${header}.${payload}.sig`;

  assert.deepEqual(oidc.decodeJwtPayload(token), { sub: 'u1', email: 'a@b.com' });
  assert.equal(oidc.decodeJwtPayload('not-a-jwt'), null);
  assert.equal(oidc.decodeJwtPayload(null), null);
});

test('requireAuthOrBearer rejects malformed or inactive Bearer token and accepts valid Bearer token', async () => {
  const fetchImpl = async (url, opts) => {
    const body = new URLSearchParams(opts.body.toString());
    const token = body.get('token');
    if (token === 'valid-token') {
      return new Response(
        JSON.stringify({
          active: true,
          sub: 'u1',
          preferred_username: 'alice',
          email: 'alice@example.com',
          name: 'Alice Kim',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }
    return new Response(JSON.stringify({ active: false }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const oidc = createOidcClient(BASE_CLIENT_CONFIG, { fetchImpl });
  const app = express();
  app.use(
    session({
      name: 'sid.test',
      secret: 'test-secret',
      resave: false,
      saveUninitialized: false,
    }),
  );
  app.get('/api/protected', oidc.requireAuthOrBearer, (req, res) => {
    res.json({ user: req.authUser });
  });

  const { server, baseUrl } = await startServer(app);
  try {
    // Missing auth
    const r0 = await fetch(`${baseUrl}/api/protected`);
    assert.equal(r0.status, 401);

    // Malformed Basic header
    const r1 = await fetch(`${baseUrl}/api/protected`, {
      headers: { Authorization: 'Basic dXNlcjpwYXNz' },
    });
    assert.equal(r1.status, 401);

    // Inactive Bearer token
    const r2 = await fetch(`${baseUrl}/api/protected`, {
      headers: { Authorization: 'Bearer revoked-token' },
    });
    assert.equal(r2.status, 401);

    // Valid Bearer token
    const r3 = await fetch(`${baseUrl}/api/protected`, {
      headers: { Authorization: 'Bearer valid-token' },
    });
    assert.equal(r3.status, 200);
    const data = await r3.json();
    assert.equal(data.user.sub, 'u1');
    assert.equal(data.user.preferred_username, 'alice');
    assert.equal(data.user.email, 'alice@example.com');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('requireAuth invalidates session on inactive token (SLO), /logout redirects to end_session_endpoint, and /logged-out is public', async () => {
  let active = true;
  const fetchImpl = async () =>
    new Response(
      JSON.stringify(
        active
          ? { active: true, sub: 'u1', preferred_username: 'alice', email: 'alice@example.com' }
          : { active: false },
      ),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );

  const oidc = createOidcClient(BASE_CLIENT_CONFIG, { fetchImpl });
  const app = express();
  app.use(
    session({
      name: 'sid.test2',
      secret: 'test-secret',
      resave: false,
      saveUninitialized: false,
    }),
  );

  // Test helper route to seed session
  app.get('/test-seed', (req, res) => {
    req.session.user = { sub: 'u1', preferred_username: 'alice', email: 'alice@example.com', idp: 'google' };
    req.session.tokens = { access_token: 'tok-123', id_token: 'id-tok-456' };
    res.json({ ok: true });
  });

  oidc.mountAuthRoutes(app, {
    serviceName: 'SecretVault',
    peerServiceName: 'DeployBoard',
    peerServiceUrl: 'http://localhost:3002',
  });

  app.get('/api/data', oidc.requireAuth, (req, res) => res.json({ ok: true }));
  app.get('/page', oidc.requireAuth, (req, res) => res.send('protected'));

  const { server, baseUrl } = await startServer(app);
  try {
    // /logged-out is public
    const loRes = await fetch(`${baseUrl}/logged-out`);
    assert.equal(loRes.status, 200);
    const loHtml = await loRes.text();
    assert.ok(loHtml.includes('SecretVault'));

    // Seed session
    const seedRes = await fetch(`${baseUrl}/test-seed`);
    const cookie = seedRes.headers.get('set-cookie').split(';')[0];

    // Active session passes
    const okRes = await fetch(`${baseUrl}/api/data`, { headers: { Cookie: cookie } });
    assert.equal(okRes.status, 200);

    // Simulate SLO from peer service -> introspect returns active: false
    active = false;
    const apiSloRes = await fetch(`${baseUrl}/api/data`, { headers: { Cookie: cookie } });
    assert.equal(apiSloRes.status, 401);

    // Re-seed and check HTML redirect on SLO
    const seedRes2 = await fetch(`${baseUrl}/test-seed`);
    const cookie2 = seedRes2.headers.get('set-cookie').split(';')[0];
    const pageSloRes = await fetch(`${baseUrl}/page`, {
      headers: { Cookie: cookie2 },
      redirect: 'manual',
    });
    assert.equal(pageSloRes.status, 302);
    assert.equal(pageSloRes.headers.get('location'), '/login');

    // Re-seed and test /logout redirect
    const seedRes3 = await fetch(`${baseUrl}/test-seed`);
    const cookie3 = seedRes3.headers.get('set-cookie').split(';')[0];
    const logoutRes = await fetch(`${baseUrl}/logout`, {
      headers: { Cookie: cookie3 },
      redirect: 'manual',
    });
    assert.equal(logoutRes.status, 302);
    const loc = new URL(logoutRes.headers.get('location'));
    assert.equal(loc.origin, 'http://keycloak.test:8080');
    assert.equal(loc.pathname, '/realms/secret-sso/protocol/openid-connect/logout');
    assert.equal(loc.searchParams.get('post_logout_redirect_uri'), 'http://localhost:3001/logged-out');
    assert.equal(loc.searchParams.get('id_token_hint'), 'id-tok-456');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
