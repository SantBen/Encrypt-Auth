import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { createServiceAApp } from '../service-a/app.js';
import { createOidcClient } from '../shared/oidc.js';
import { verifyPayload } from '../shared/crypto.js';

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

function createMockOidc() {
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
      clientId: 'secret-vault',
      clientSecret: 'secret-vault-client-secret',
      redirectUri: 'http://localhost:3001/callback',
      postLogoutRedirectUri: 'http://localhost:3001/logged-out',
      cookieName: 'sid.vault',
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

test('SecretVault CRUD, owner-only 403, KEK rotation isolation, expired binding rejection, and Ed25519 bundle signing', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-test-'));
  const storePath = path.join(tmpDir, 'vault.json');
  const keyFilePath = path.join(tmpDir, 'vault-keys.json');
  const oidcClient = createMockOidc();

  const app = createServiceAApp({
    storePath,
    keyFilePath,
    masterKey: 'test-vault-master-key-32-bytes-long',
    sessionSecret: 'test-session-secret',
    oidcClient,
    peerServiceUrl: 'http://localhost:3002',
  });

  const { server, baseUrl } = await startServer(app);
  const aliceHeaders = {
    Authorization: 'Bearer tok-alice',
    'Content-Type': 'application/json',
  };
  const bobHeaders = {
    Authorization: 'Bearer tok-bob',
    'Content-Type': 'application/json',
  };

  try {
    // 1. Alice creates a secret
    const createRes = await fetch(`${baseUrl}/api/secrets`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        name: 'STRIPE_API_KEY',
        project: 'payments-api',
        env: 'prod',
        description: 'Live billing key',
        value: 'sk_live_secret_value_001',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.name, 'STRIPE_API_KEY');
    assert.equal(created.version, 1);
    assert.equal(created.crypto.kekVersion, 1);
    assert.equal(JSON.stringify(created).includes('sk_live_secret_value_001'), false);

    // Disk store must never contain plaintext
    const rawDisk = fs.readFileSync(storePath, 'utf8');
    assert.equal(rawDisk.includes('sk_live_secret_value_001'), false);

    // 2. GET /api/secrets lists metadata without plaintext
    const listRes = await fetch(`${baseUrl}/api/secrets`, { headers: aliceHeaders });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.equal(listData.kekVersion, 1);
    assert.equal(listData.secrets.length, 1);
    assert.equal(JSON.stringify(listData).includes('sk_live_secret_value_001'), false);

    // 3. Alice decrypts her secret
    const decRes = await fetch(`${baseUrl}/api/secrets/${created.id}/decrypt`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(decRes.status, 200);
    const decData = await decRes.json();
    assert.equal(decData.plaintext, 'sk_live_secret_value_001');

    // 4. Bob gets 403 on decrypt, PUT, DELETE, and bundle signing of Alice's secret
    const bobDec = await fetch(`${baseUrl}/api/secrets/${created.id}/decrypt`, {
      method: 'POST',
      headers: bobHeaders,
    });
    assert.equal(bobDec.status, 403);

    const bobPut = await fetch(`${baseUrl}/api/secrets/${created.id}`, {
      method: 'PUT',
      headers: bobHeaders,
      body: JSON.stringify({ value: 'hijacked' }),
    });
    assert.equal(bobPut.status, 403);

    const bobDel = await fetch(`${baseUrl}/api/secrets/${created.id}`, {
      method: 'DELETE',
      headers: bobHeaders,
    });
    assert.equal(bobDel.status, 403);

    const bobSign = await fetch(`${baseUrl}/api/bundles/sign`, {
      method: 'POST',
      headers: bobHeaders,
      body: JSON.stringify({ project: 'payments-api', env: 'prod', secretIds: [created.id] }),
    });
    assert.equal(bobSign.status, 403);

    // 5. Bob creates his own secret to test KEK rotation isolation
    const bobCreate = await fetch(`${baseUrl}/api/secrets`, {
      method: 'POST',
      headers: bobHeaders,
      body: JSON.stringify({
        name: 'BOB_DB_PASS',
        project: 'bob-app',
        env: 'dev',
        value: 'bob-secret-pw',
      }),
    });
    assert.equal(bobCreate.status, 201);
    const bobSecret = await bobCreate.json();

    // 6. Alice rotates her KEK (1 -> 2); Bob stays at 1; Alice's secret still decrypts
    const rotRes = await fetch(`${baseUrl}/api/keys/rotate`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(rotRes.status, 200);
    const rotData = await rotRes.json();
    assert.equal(rotData.kekVersion, 2);

    const decAfterRot = await fetch(`${baseUrl}/api/secrets/${created.id}/decrypt`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(decAfterRot.status, 200);
    assert.equal((await decAfterRot.json()).plaintext, 'sk_live_secret_value_001');

    const bobList = await (await fetch(`${baseUrl}/api/secrets`, { headers: bobHeaders })).json();
    assert.equal(bobList.kekVersion, 1);
    assert.equal(bobList.secrets[0].crypto.kekVersion, 1);

    // 7. Alice updates her secret -> version becomes 2
    const putRes = await fetch(`${baseUrl}/api/secrets/${created.id}`, {
      method: 'PUT',
      headers: aliceHeaders,
      body: JSON.stringify({ value: 'sk_live_rotated_002' }),
    });
    assert.equal(putRes.status, 200);
    const updated = await putRes.json();
    assert.equal(updated.version, 2);
    const decUpdated = await (
      await fetch(`${baseUrl}/api/secrets/${created.id}/decrypt`, {
        method: 'POST',
        headers: aliceHeaders,
      })
    ).json();
    assert.equal(decUpdated.plaintext, 'sk_live_rotated_002');

    // 8. Valid bundle signing via Bearer token verifies against GET /api/keys/public
    const signRes = await fetch(`${baseUrl}/api/bundles/sign`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        project: 'payments-api',
        env: 'prod',
        secretIds: [created.id],
      }),
    });
    assert.equal(signRes.status, 200);
    const signed = await signRes.json();
    assert.equal(signed.manifest.secrets.length, 1);
    assert.equal(signed.manifest.secrets[0].id, created.id);

    const pubRes = await fetch(`${baseUrl}/api/keys/public`);
    assert.equal(pubRes.status, 200);
    const { publicKeyPem, keyFingerprint } = await pubRes.json();
    assert.equal(signed.keyFingerprint, keyFingerprint);
    assert.equal(verifyPayload(signed.manifest, signed.signature, publicKeyPem), true);

    // 9. Expired secret: rejected by /api/bundles/sign (400), still decryptable by owner
    const expCreate = await fetch(`${baseUrl}/api/secrets`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        name: 'EXPIRED_TOKEN',
        project: 'payments-api',
        env: 'prod',
        value: 'old-expired-token',
        expiresAt: '2020-01-01T00:00:00.000Z',
      }),
    });
    assert.equal(expCreate.status, 201);
    const expiredSecret = await expCreate.json();

    const expSign = await fetch(`${baseUrl}/api/bundles/sign`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        project: 'payments-api',
        env: 'prod',
        secretIds: [expiredSecret.id],
      }),
    });
    assert.equal(expSign.status, 400);

    const expDec = await fetch(`${baseUrl}/api/secrets/${expiredSecret.id}/decrypt`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(expDec.status, 200);
    assert.equal((await expDec.json()).plaintext, 'old-expired-token');

    // 10. Alice deletes her secret
    const delRes = await fetch(`${baseUrl}/api/secrets/${created.id}`, {
      method: 'DELETE',
      headers: aliceHeaders,
    });
    assert.equal(delRes.status, 200);
    assert.deepEqual(await delRes.json(), { deleted: true });

    // Bob's secret is still intact
    const bobDecOwn = await fetch(`${baseUrl}/api/secrets/${bobSecret.id}/decrypt`, {
      method: 'POST',
      headers: bobHeaders,
    });
    assert.equal(bobDecOwn.status, 200);
    assert.equal((await bobDecOwn.json()).plaintext, 'bob-secret-pw');
  } finally {
    server.closeAllConnections?.();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
