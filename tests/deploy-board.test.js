import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { createServiceAApp } from '../service-a/app.js';
import { createServiceBApp } from '../service-b/app.js';
import { createOidcClient } from '../shared/oidc.js';

const USERS = {
  'tok-alice': {
    active: true,
    sub: 'sub-alice',
    preferred_username: 'alice',
    email: 'alice@example.com',
    name: 'Alice Kim',
    identity_provider: 'google',
  },
  'tok-bob': {
    active: true,
    sub: 'sub-bob',
    preferred_username: 'bob',
    email: 'bob@example.com',
    name: 'Bob Park',
    identity_provider: 'keycloak',
  },
};

function createMockOidc(clientId, cookieName) {
  const fetchImpl = async (_url, opts) => {
    const body = new URLSearchParams(opts.body.toString());
    const token = body.get('token');
    const info = USERS[token] || { active: false };
    return new Response(JSON.stringify(info), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  return createOidcClient(
    {
      keycloakUrl: 'http://keycloak.test:8080',
      realm: 'secret-sso',
      clientId,
      clientSecret: `${clientId}-secret`,
      redirectUri: 'http://localhost:3002/callback',
      postLogoutRedirectUri: 'http://localhost:3002/logged-out',
      cookieName,
    },
    { fetchImpl },
  );
}

function startServer(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

async function seedSession(baseUrl, token) {
  const info = USERS[token];
  const res = await fetch(`${baseUrl}/__test-login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      user: {
        sub: info.sub,
        preferred_username: info.preferred_username,
        email: info.email,
        name: info.name,
        idp: info.identity_provider,
      },
      accessToken: token,
    }),
  });
  return res.headers.get('set-cookie').split(';')[0];
}

test('DeployBoard cross-service Bearer secret listing, signed release binding, Ed25519 verify + 1-byte tamper, rollback, and owner 403', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'db-test-'));
  const vaultStorePath = path.join(tmpDir, 'vault.json');
  const keyFilePath = path.join(tmpDir, 'vault-keys.json');
  const deployStorePath = path.join(tmpDir, 'deployments.json');

  const appA = createServiceAApp({
    storePath: vaultStorePath,
    keyFilePath,
    masterKey: 'integration-master-key-32-bytes-long',
    sessionSecret: 'secret-a',
    oidcClient: createMockOidc('secret-vault', 'sid.vault'),
  });
  const srvA = await startServer(appA);

  const appB = createServiceBApp({
    storePath: deployStorePath,
    serviceAUrl: srvA.baseUrl,
    sessionSecret: 'secret-b',
    oidcClient: createMockOidc('deploy-board', 'sid.deploy'),
  });
  // Test-only session seeder on appB
  appB.post('/__test-login', (req, res) => {
    req.session.user = req.body.user;
    req.session.tokens = { access_token: req.body.accessToken, id_token: 'id-tok' };
    res.json({ ok: true });
  });
  const srvB = await startServer(appB);

  try {
    // 1. Alice creates a secret in SecretVault
    const secRes = await fetch(`${srvA.baseUrl}/api/secrets`, {
      method: 'POST',
      headers: {
        Authorization: 'Bearer tok-alice',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: 'PROD_DB_URL',
        project: 'checkout-svc',
        env: 'prod',
        value: 'postgres://prod:secret@db.internal/checkout',
      }),
    });
    assert.equal(secRes.status, 201);
    const secret = await secRes.json();

    // 2. Alice logs into DeployBoard and lists her Vault secrets via Bearer proxy
    const aliceCookie = await seedSession(srvB.baseUrl, 'tok-alice');
    const bobCookie = await seedSession(srvB.baseUrl, 'tok-bob');

    const vsRes = await fetch(`${srvB.baseUrl}/api/vault-secrets`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(vsRes.status, 200);
    const vsData = await vsRes.json();
    assert.equal(vsData.secrets.length, 1);
    assert.equal(vsData.secrets[0].id, secret.id);

    // 3. Alice creates a release binding that secret
    const relRes = await fetch(`${srvB.baseUrl}/api/releases`, {
      method: 'POST',
      headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        project: 'checkout-svc',
        version: 'v2.4.0',
        env: 'prod',
        notes: 'Initial prod rollout',
        secretIds: [secret.id],
      }),
    });
    assert.equal(relRes.status, 201);
    const release = await relRes.json();
    assert.equal(release.status, 'deployed');
    assert.ok(release.secretBundle?.signature);
    assert.equal(release.secretBundle.manifest.secrets[0].id, secret.id);

    // 4. Alice verifies Ed25519 signature -> valid: true
    const verRes = await fetch(`${srvB.baseUrl}/api/releases/${release.id}/verify`, {
      method: 'POST',
      headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(verRes.status, 200);
    const verData = await verRes.json();
    assert.equal(verData.valid, true);

    // 5. Alice runs 1-byte tamper test -> valid: false
    const tamperRes = await fetch(`${srvB.baseUrl}/api/releases/${release.id}/verify`, {
      method: 'POST',
      headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tamperTest: true }),
    });
    assert.equal(tamperRes.status, 200);
    const tamperData = await tamperRes.json();
    assert.equal(tamperData.valid, false);
    assert.equal(tamperData.tampered, true);

    // 6. Bob gets 403 on Alice's verify and rollback
    const bobVer = await fetch(`${srvB.baseUrl}/api/releases/${release.id}/verify`, {
      method: 'POST',
      headers: { Cookie: bobCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(bobVer.status, 403);

    const bobRb = await fetch(`${srvB.baseUrl}/api/releases/${release.id}/rollback`, {
      method: 'POST',
      headers: { Cookie: bobCookie },
    });
    assert.equal(bobRb.status, 403);

    // 7. Alice rolls back her release
    const rbRes = await fetch(`${srvB.baseUrl}/api/releases/${release.id}/rollback`, {
      method: 'POST',
      headers: { Cookie: aliceCookie },
    });
    assert.equal(rbRes.status, 200);
    const rolledBack = await rbRes.json();
    assert.equal(rolledBack.status, 'rolled-back');
    assert.ok(rolledBack.rolledBackAt);
  } finally {
    srvA.server.closeAllConnections?.();
    srvA.server.close();
    srvB.server.closeAllConnections?.();
    srvB.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('DeployBoard returns 502 Bad Gateway cleanly when Service A is unreachable', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'db-502-'));
  const deployStorePath = path.join(tmpDir, 'deployments.json');

  const failingFetch = async () => {
    throw new Error('ECONNREFUSED');
  };

  const appB = createServiceBApp({
    storePath: deployStorePath,
    serviceAUrl: 'http://127.0.0.1:1',
    sessionSecret: 'secret-b',
    oidcClient: createMockOidc('deploy-board', 'sid.deploy'),
    fetchImpl: failingFetch,
  });
  appB.post('/__test-login', (req, res) => {
    req.session.user = req.body.user;
    req.session.tokens = { access_token: req.body.accessToken, id_token: 'id-tok' };
    res.json({ ok: true });
  });
  const srvB = await startServer(appB);

  try {
    const aliceCookie = await seedSession(srvB.baseUrl, 'tok-alice');
    const res = await fetch(`${srvB.baseUrl}/api/vault-secrets`, {
      headers: { Cookie: aliceCookie },
    });
    assert.equal(res.status, 502);
    const data = await res.json();
    assert.ok(data.error);

    const relRes = await fetch(`${srvB.baseUrl}/api/releases`, {
      method: 'POST',
      headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        project: 'checkout-svc',
        version: 'v1.0.0',
        env: 'prod',
        secretIds: ['sec_123'],
      }),
    });
    assert.equal(relRes.status, 502);
  } finally {
    srvB.server.closeAllConnections?.();
    srvB.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
