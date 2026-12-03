import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  buildAuthorizationUrl,
  buildLogoutUrl,
  decodeJwt,
  generatePkcePair,
} from '../shared/oidc.js';
import { createApp as createServiceA } from '../service-a/server.js';
import { createApp as createServiceB } from '../service-b/server.js';

function makeFakeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fakesig`;
}

function parseCookies(setCookieHeaders = []) {
  const jar = {};
  for (const raw of setCookieHeaders) {
    const [pair] = raw.split(';');
    const eqIdx = pair.indexOf('=');
    if (eqIdx > 0) {
      const name = pair.slice(0, eqIdx).trim();
      const val = pair.slice(eqIdx + 1).trim();
      jar[name] = val;
    }
  }
  return jar;
}

function formatCookieHeader(jar) {
  return Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

function startMockOidcServer() {
  const activeTokens = new Set();
  const ssoSessions = new Map();
  const authCodes = new Map();
  let currentUserKey = 'student1';

  const users = {
    student1: {
      sub: 'sub-student-1',
      preferred_username: 'student1',
      name: '김인천',
      email: 'student1@inu.ac.kr',
      realm_access: { roles: ['user'] },
    },
    student2: {
      sub: 'sub-student-2',
      preferred_username: 'student2',
      name: '박보안',
      email: 'student2@inu.ac.kr',
      realm_access: { roles: ['user'] },
    },
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && reqUrl.pathname === '/realms/pqc-sso/protocol/openid-connect/auth') {
      const cookies = parseCookies(req.headers.cookie ? [req.headers.cookie] : []);
      const clientId = reqUrl.searchParams.get('client_id');
      const redirectUri = reqUrl.searchParams.get('redirect_uri');
      const state = reqUrl.searchParams.get('state');
      const codeChallenge = reqUrl.searchParams.get('code_challenge');

      let sid = cookies.KEYCLOAK_MOCK_SESSION;
      let userKey = sid ? ssoSessions.get(sid) : null;
      if (!userKey) {
        sid = `kc-sid-${crypto.randomBytes(4).toString('hex')}`;
        userKey = currentUserKey;
        ssoSessions.set(sid, userKey);
      }

      const code = `code-${crypto.randomBytes(6).toString('hex')}`;
      authCodes.set(code, { userKey, sid, clientId, redirectUri, codeChallenge });

      const target = new URL(redirectUri);
      target.searchParams.set('code', code);
      target.searchParams.set('state', state);

      res.writeHead(302, {
        Location: target.toString(),
        'Set-Cookie': `KEYCLOAK_MOCK_SESSION=${sid}; Path=/; HttpOnly`,
      });
      res.end();
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/realms/pqc-sso/protocol/openid-connect/token') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      const code = form.get('code');
      const verifier = form.get('code_verifier');
      const entry = authCodes.get(code);
      if (!entry) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_grant' }));
        return;
      }
      authCodes.delete(code);

      const expectedChallenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
      if (expectedChallenge !== entry.codeChallenge) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_pkce' }));
        return;
      }

      const u = users[entry.userKey];
      const now = Math.floor(Date.now() / 1000);
      const idToken = makeFakeJwt({
        iss: 'http://127.0.0.1/realms/pqc-sso',
        aud: entry.clientId,
        exp: now + 1800,
        sid: entry.sid,
        ...u,
      });
      const accessToken = makeFakeJwt({
        iss: 'http://127.0.0.1/realms/pqc-sso',
        azp: entry.clientId,
        exp: now + 1800,
        sid: entry.sid,
        ...u,
      });
      activeTokens.add(accessToken);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          access_token: accessToken,
          id_token: idToken,
          refresh_token: 'mock-refresh',
          expires_in: 1800,
          token_type: 'Bearer',
        }),
      );
      return;
    }

    if (
      req.method === 'POST' &&
      reqUrl.pathname === '/realms/pqc-sso/protocol/openid-connect/token/introspect'
    ) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      const token = form.get('token');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ active: activeTokens.has(token) }));
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/realms/pqc-sso/protocol/openid-connect/logout') {
      const postLogout = reqUrl.searchParams.get('post_logout_redirect_uri');
      ssoSessions.clear();
      activeTokens.clear();
      res.writeHead(302, {
        Location: postLogout || '/',
        'Set-Cookie': 'KEYCLOAK_MOCK_SESSION=; Path=/; Max-Age=0',
      });
      res.end();
      return;
    }

    res.writeHead(404);
    res.end('Not Found');
  });

  return {
    server,
    setCurrentUser(userKey) {
      currentUserKey = userKey;
    },
    start() {
      return new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => {
          const { port } = server.address();
          resolve(`http://127.0.0.1:${port}/realms/pqc-sso`);
        });
      });
    },
    stop() {
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      });
    },
  };
}

async function performOidcLogin(serviceBaseUrl, cookieJar) {
  const loginResp = await fetch(`${serviceBaseUrl}/login`, {
    redirect: 'manual',
    headers: { Cookie: formatCookieHeader(cookieJar) },
  });
  assert.equal(loginResp.status, 302);
  Object.assign(cookieJar, parseCookies(loginResp.headers.getSetCookie()));

  const kcAuthUrl = loginResp.headers.get('location');
  const kcResp = await fetch(kcAuthUrl, {
    redirect: 'manual',
    headers: { Cookie: formatCookieHeader(cookieJar) },
  });
  assert.equal(kcResp.status, 302);
  Object.assign(cookieJar, parseCookies(kcResp.headers.getSetCookie()));

  const callbackUrl = kcResp.headers.get('location');
  const cbResp = await fetch(callbackUrl, {
    redirect: 'manual',
    headers: { Cookie: formatCookieHeader(cookieJar) },
  });
  assert.equal(cbResp.status, 302);
  Object.assign(cookieJar, parseCookies(cbResp.headers.getSetCookie()));
}

describe('OIDC Helpers & Service A/B Integration Flow', () => {
  it('generates valid PKCE S256 pairs, JWT decode, and Auth/Logout URLs', () => {
    const pkce = generatePkcePair();
    assert.equal(pkce.codeChallengeMethod, 'S256');
    const expected = crypto
      .createHash('sha256')
      .update(pkce.codeVerifier, 'ascii')
      .digest('base64url');
    assert.equal(pkce.codeChallenge, expected);

    const jwt = makeFakeJwt({ sub: '123', azp: 'service-a-vault' });
    const decoded = decodeJwt(jwt);
    assert.equal(decoded.header.alg, 'RS256');
    assert.equal(decoded.payload.sub, '123');
    assert.equal(decodeJwt('invalid.token'), null);

    const authUrl = buildAuthorizationUrl({
      issuerUrl: 'http://localhost:8080/realms/pqc-sso',
      clientId: 'service-a-vault',
      redirectUri: 'http://localhost:3001/callback',
      state: 'xyz',
      codeChallenge: pkce.codeChallenge,
    });
    assert.ok(authUrl.includes('code_challenge_method=S256'));
    assert.ok(authUrl.includes('client_id=service-a-vault'));

    const logoutUrl = buildLogoutUrl({
      issuerUrl: 'http://localhost:8080/realms/pqc-sso',
      idTokenHint: jwt,
      postLogoutRedirectUri: 'http://localhost:3001/logged-out',
      clientId: 'service-a-vault',
    });
    assert.ok(logoutUrl.includes('post_logout_redirect_uri='));
    assert.ok(logoutUrl.includes('id_token_hint='));
  });

  it('completes full SSO A->B, PQC encrypt/verify/tamper/decrypt, 403 isolation, and Single Logout', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-oidc-'));
    const storePath = path.join(tmpDir, 'store.json');
    const mockOidc = startMockOidcServer();
    const issuerUrl = await mockOidc.start();

    let serverA;
    let serverB;

    try {
      const getFreePort = () =>
        new Promise((resolve) => {
          const s = http.createServer();
          s.listen(0, '127.0.0.1', () => {
            const { port } = s.address();
            s.close(() => resolve(port));
          });
        });

      const portA = await getFreePort();
      const portB = await getFreePort();
      const urlA = `http://127.0.0.1:${portA}`;
      const urlB = `http://127.0.0.1:${portB}`;

      const svcA = createServiceA({ port: portA, appBaseUrl: urlA, peerUrl: urlB, issuerUrl, storePath });
      const svcB = createServiceB({ port: portB, appBaseUrl: urlB, peerUrl: urlA, issuerUrl, storePath });

      serverA = svcA.app.listen(portA, '127.0.0.1');
      serverB = svcB.app.listen(portB, '127.0.0.1');
      await Promise.all([
        new Promise((r) => serverA.once('listening', r)),
        new Promise((r) => serverB.once('listening', r)),
      ]);

      // 1. Unauthenticated / redirects to /login
      const unauthA = await fetch(`${urlA}/`, { redirect: 'manual' });
      assert.equal(unauthA.status, 302);
      assert.equal(unauthA.headers.get('location'), '/login');

      // 2. student1 logs into Service A, then SSO hops to Service B
      const jar1 = {};
      mockOidc.setCurrentUser('student1');
      await performOidcLogin(urlA, jar1);
      assert.ok(jar1['sid.service_a']);

      await performOidcLogin(urlB, jar1);
      assert.ok(jar1['sid.service_b']);

      const meB = await fetch(`${urlB}/api/me`, { headers: { Cookie: formatCookieHeader(jar1) } });
      assert.equal(meB.status, 200);
      const meBJson = await meB.json();
      assert.equal(meBJson.user.username, 'student1');

      // 3. student1 creates encrypted + signed document on Service A
      const createRes = await fetch(`${urlA}/api/documents`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: formatCookieHeader(jar1),
        },
        body: JSON.stringify({
          title: 'SSO 통합 테스트 문서',
          plaintext: 'Confidential PQC Payload',
        }),
      });
      assert.equal(createRes.status, 201);
      const { document: createdDoc } = await createRes.json();

      // 4. student1 verifies (none + tamper) and decrypts on Service B
      const verifyOk = await fetch(`${urlB}/api/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: formatCookieHeader(jar1) },
        body: JSON.stringify({ documentId: createdDoc.id, tamperMode: 'none' }),
      });
      assert.equal((await verifyOk.json()).valid, true);

      const verifyTampered = await fetch(`${urlB}/api/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: formatCookieHeader(jar1) },
        body: JSON.stringify({ documentId: createdDoc.id, tamperMode: 'ciphertext' }),
      });
      assert.equal((await verifyTampered.json()).valid, false);

      const decryptOwner = await fetch(`${urlB}/api/decrypt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: formatCookieHeader(jar1) },
        body: JSON.stringify({ documentId: createdDoc.id }),
      });
      assert.equal(decryptOwner.status, 200);
      assert.equal((await decryptOwner.json()).plaintext, 'Confidential PQC Payload');

      // 5. student2 (separate browser jar) can verify student1's doc, but gets 403 on decrypt
      const jar2 = {};
      mockOidc.setCurrentUser('student2');
      await performOidcLogin(urlB, jar2);

      const verifyOther = await fetch(`${urlB}/api/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: formatCookieHeader(jar2) },
        body: JSON.stringify({ documentId: createdDoc.id, tamperMode: 'none' }),
      });
      assert.equal((await verifyOther.json()).valid, true);

      const decryptOther = await fetch(`${urlB}/api/decrypt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: formatCookieHeader(jar2) },
        body: JSON.stringify({ documentId: createdDoc.id }),
      });
      assert.equal(decryptOther.status, 403);

      // 6. Single Logout on Service A invalidates Service B's central session via introspect
      const logoutA = await fetch(`${urlA}/logout`, {
        redirect: 'manual',
        headers: { Cookie: formatCookieHeader(jar1) },
      });
      assert.equal(logoutA.status, 302);
      const kcLogoutResp = await fetch(logoutA.headers.get('location'), {
        redirect: 'manual',
        headers: { Cookie: formatCookieHeader(jar1) },
      });
      assert.equal(kcLogoutResp.status, 302);
      assert.equal(kcLogoutResp.headers.get('location'), `${urlA}/logged-out`);

      // Public /logged-out page loads cleanly without redirect loop
      const loggedOutPage = await fetch(`${urlA}/logged-out`);
      assert.equal(loggedOutPage.status, 200);

      // Service B now rejects jar1's stale sid.service_b because central token is inactive
      const meBAfterLogout = await fetch(`${urlB}/api/me`, {
        headers: { Cookie: formatCookieHeader(jar1) },
      });
      assert.equal(meBAfterLogout.status, 401);

      const rootBAfterLogout = await fetch(`${urlB}/`, {
        redirect: 'manual',
        headers: { Cookie: formatCookieHeader(jar1) },
      });
      assert.equal(rootBAfterLogout.status, 302);
      assert.equal(rootBAfterLogout.headers.get('location'), '/login');

    } finally {
      if (serverA) {
        serverA.closeAllConnections?.();
        await new Promise((r) => serverA.close(r));
      }
      if (serverB) {
        serverB.closeAllConnections?.();
        await new Promise((r) => serverB.close(r));
      }
      await mockOidc.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
