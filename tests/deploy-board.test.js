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

test('SecretDrop cross-service one-time key claim, burn-after-read (410), Ed25519 verify + 1-byte tamper, owner 403, and audit trail', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sd-test-'));
  const vaultStorePath = path.join(tmpDir, 'vault.json');
  const keyFilePath = path.join(tmpDir, 'vault-keys.json');
  const inboxStorePath = path.join(tmpDir, 'inbox.json');

  const appA = createServiceAApp({
    storePath: vaultStorePath,
    keyFilePath,
    masterKey: 'integration-master-key-32-bytes-long',
    sessionSecret: 'secret-a',
    oidcClient: createMockOidc('secret-vault', 'sid.vault'),
  });
  const srvA = await startServer(appA);

  const appB = createServiceBApp({
    storePath: inboxStorePath,
    serviceAUrl: srvA.baseUrl,
    sessionSecret: 'secret-b',
    oidcClient: createMockOidc('deploy-board', 'sid.deploy'),
  });
  appB.post('/__test-login', (req, res) => {
    req.session.user = req.body.user;
    req.session.tokens = { access_token: req.body.accessToken, id_token: 'id-tok' };
    res.json({ ok: true });
  });
  const srvB = await startServer(appB);

  try {
    // 1. Alice creates an encrypted message in SecretVault and issues a one-time share key
    const itemRes = await fetch(`${srvA.baseUrl}/api/items`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-alice', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: '신규 서버 접속 안내',
        category: 'message',
        content: 'ssh ops@10.0.0.12 (임시코드: 7741)',
      }),
    });
    assert.equal(itemRes.status, 201);
    const item = await itemRes.json();

    const shareRes = await fetch(`${srvA.baseUrl}/api/items/${item.id}/share`, {
      method: 'POST',
      headers: { Authorization: 'Bearer tok-alice', 'Content-Type': 'application/json' },
      body: JSON.stringify({ expiresInMinutes: 60 }),
    });
    assert.equal(shareRes.status, 201);
    const { shareKey } = await shareRes.json();

    // 2. Bob logs into SecretDrop and claims the one-time share key
    const aliceCookie = await seedSession(srvB.baseUrl, 'tok-alice');
    const bobCookie = await seedSession(srvB.baseUrl, 'tok-bob');

    const statusRes = await fetch(`${srvB.baseUrl}/api/vault-status`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(statusRes.status, 200);
    assert.equal((await statusRes.json()).connected, true);

    const claimRes = await fetch(`${srvB.baseUrl}/api/claim`, {
      method: 'POST',
      headers: { Cookie: bobCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ shareKey }),
    });
    assert.equal(claimRes.status, 201);
    const received = await claimRes.json();
    assert.equal(received.title, '신규 서버 접속 안내');
    assert.equal(received.plaintext, 'ssh ops@10.0.0.12 (임시코드: 7741)');
    assert.equal(received.sender.username, 'alice');

    // 3. Reusing the same shareKey by Alice or Bob fails with 410 Gone
    const reuseRes = await fetch(`${srvB.baseUrl}/api/claim`, {
      method: 'POST',
      headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ shareKey }),
    });
    assert.equal(reuseRes.status, 410);

    // 4. Bob sees the message in his inbox; Alice's inbox does NOT contain Bob's received message
    const bobInbox = await (await fetch(`${srvB.baseUrl}/api/inbox`, { headers: { Cookie: bobCookie } })).json();
    assert.equal(bobInbox.messages.length, 1);

    const aliceInbox = await (await fetch(`${srvB.baseUrl}/api/inbox`, { headers: { Cookie: aliceCookie } })).json();
    assert.equal(aliceInbox.messages.length, 0);

    // 5. Bob verifies Ed25519 signature -> valid: true
    const verRes = await fetch(`${srvB.baseUrl}/api/inbox/${received.id}/verify`, {
      method: 'POST',
      headers: { Cookie: bobCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(verRes.status, 200);
    const verData = await verRes.json();
    assert.equal(verData.valid, true);

    // 6. Bob runs 1-byte tamper test -> valid: false
    const tamperRes = await fetch(`${srvB.baseUrl}/api/inbox/${received.id}/verify`, {
      method: 'POST',
      headers: { Cookie: bobCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tamperTest: true }),
    });
    assert.equal(tamperRes.status, 200);
    const tamperData = await tamperRes.json();
    assert.equal(tamperData.valid, false);
    assert.equal(tamperData.tampered, true);

    // 7. Alice gets 403 on Bob's inbox verify and delete
    assert.equal(
      (
        await fetch(`${srvB.baseUrl}/api/inbox/${received.id}/verify`, {
          method: 'POST',
          headers: { Cookie: aliceCookie, 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        })
      ).status,
      403,
    );
    assert.equal(
      (await fetch(`${srvB.baseUrl}/api/inbox/${received.id}`, { method: 'DELETE', headers: { Cookie: aliceCookie } }))
        .status,
      403,
    );

    // 8. Alice checks SecretVault share audit log and sees Bob claimed it
    const auditRes = await fetch(`${srvA.baseUrl}/api/shares`, {
      headers: { Authorization: 'Bearer tok-alice' },
    });
    const { shares } = await auditRes.json();
    assert.equal(shares[0].status, 'claimed');
    assert.equal(shares[0].claimedBy.username, 'bob');

    // 9. Bob deletes message from his inbox
    const delRes = await fetch(`${srvB.baseUrl}/api/inbox/${received.id}`, {
      method: 'DELETE',
      headers: { Cookie: bobCookie },
    });
    assert.equal(delRes.status, 200);
  } finally {
    srvA.server.closeAllConnections?.();
    srvA.server.close();
    srvB.server.closeAllConnections?.();
    srvB.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('SecretDrop returns 502 Bad Gateway cleanly when Service A is unreachable', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sd-502-'));
  const inboxStorePath = path.join(tmpDir, 'inbox.json');

  const failingFetch = async () => {
    throw new Error('ECONNREFUSED');
  };

  const appB = createServiceBApp({
    storePath: inboxStorePath,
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
    const bobCookie = await seedSession(srvB.baseUrl, 'tok-bob');
    const statusRes = await fetch(`${srvB.baseUrl}/api/vault-status`, {
      headers: { Cookie: bobCookie },
    });
    assert.equal(statusRes.status, 502);

    const claimRes = await fetch(`${srvB.baseUrl}/api/claim`, {
      method: 'POST',
      headers: { Cookie: bobCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ shareKey: 'SV-AAAA-BBBB-CCCC-DDDD' }),
    });
    assert.equal(claimRes.status, 502);
    const data = await claimRes.json();
    assert.ok(data.error);
  } finally {
    srvB.server.closeAllConnections?.();
    srvB.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
