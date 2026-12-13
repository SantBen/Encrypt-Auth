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

test('SecretVault CRUD, owner-only 403, KEK rotation isolation, one-time share key claim/burn (410), and recipient audit trail', async () => {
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
    // 1. Alice creates an encrypted message item
    const createRes = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        title: '프로젝트 와이파이 및 회의실 메모',
        category: 'message',
        note: '팀 온보딩용',
        content: 'WiFi-PW: secure-pass-9911 / 회의실 302호',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.title, '프로젝트 와이파이 및 회의실 메모');
    assert.equal(created.version, 1);
    assert.equal(created.crypto.kekVersion, 1);
    assert.equal(JSON.stringify(created).includes('secure-pass-9911'), false);

    // Disk store must never contain plaintext
    const rawDisk = fs.readFileSync(storePath, 'utf8');
    assert.equal(rawDisk.includes('secure-pass-9911'), false);

    // 2. Alice decrypts her item
    const decRes = await fetch(`${baseUrl}/api/items/${created.id}/decrypt`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(decRes.status, 200);
    assert.equal((await decRes.json()).plaintext, 'WiFi-PW: secure-pass-9911 / 회의실 302호');

    // 3. Bob gets 403 on decrypt, PUT, DELETE, and share issuance of Alice's item
    assert.equal(
      (await fetch(`${baseUrl}/api/items/${created.id}/decrypt`, { method: 'POST', headers: bobHeaders })).status,
      403,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/items/${created.id}`, {
          method: 'PUT',
          headers: bobHeaders,
          body: JSON.stringify({ content: 'hijacked' }),
        })
      ).status,
      403,
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/items/${created.id}`, { method: 'DELETE', headers: bobHeaders })).status,
      403,
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/items/${created.id}/share`, { method: 'POST', headers: bobHeaders })).status,
      403,
    );

    // 4. Bob creates his own item; Alice rotates her KEK (1 -> 2) without affecting Bob
    const bobCreate = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: bobHeaders,
      body: JSON.stringify({ title: 'Bob 개인 메모', category: 'memo', content: 'bob-private-note' }),
    });
    assert.equal(bobCreate.status, 201);

    const rotRes = await fetch(`${baseUrl}/api/keys/rotate`, { method: 'POST', headers: aliceHeaders });
    assert.equal(rotRes.status, 200);
    assert.equal((await rotRes.json()).kekVersion, 2);

    const bobList = await (await fetch(`${baseUrl}/api/items`, { headers: bobHeaders })).json();
    assert.equal(bobList.kekVersion, 1);
    assert.equal(bobList.items[0].crypto.kekVersion, 1);

    // 5. Alice issues a one-time share key; raw shareKey must NOT be stored on disk
    const shareRes = await fetch(`${baseUrl}/api/items/${created.id}/share`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({ expiresInMinutes: 60, memo: 'Bob에게 전달' }),
    });
    assert.equal(shareRes.status, 201);
    const { share, shareKey } = await shareRes.json();
    assert.match(shareKey, /^SV-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
    assert.equal(share.status, 'pending');

    const diskAfterShare = fs.readFileSync(storePath, 'utf8');
    assert.equal(diskAfterShare.includes(shareKey), false);
    assert.equal(diskAfterShare.includes('secure-pass-9911'), false);

    // 6. Bob claims the one-time share key -> gets plaintext + Ed25519 signed receipt
    const claimRes = await fetch(`${baseUrl}/api/shares/claim`, {
      method: 'POST',
      headers: bobHeaders,
      body: JSON.stringify({ shareKey }),
    });
    assert.equal(claimRes.status, 200);
    const claimed = await claimRes.json();
    assert.equal(claimed.plaintext, 'WiFi-PW: secure-pass-9911 / 회의실 302호');
    assert.equal(claimed.sender.username, 'alice');

    const { publicKeyPem } = await (await fetch(`${baseUrl}/api/keys/public`)).json();
    assert.equal(
      verifyPayload(claimed.signedReceipt.payload, claimed.signedReceipt.signature, publicKeyPem),
      true,
    );

    // 7. Second claim attempt with same key -> 410 Gone (burn-after-read)
    const secondClaim = await fetch(`${baseUrl}/api/shares/claim`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({ shareKey }),
    });
    assert.equal(secondClaim.status, 410);

    // 8. Alice checks her share audit log -> sees Bob's identity and claimedAt; original item preserved
    const sharesRes = await fetch(`${baseUrl}/api/shares`, { headers: aliceHeaders });
    assert.equal(sharesRes.status, 200);
    const { shares } = await sharesRes.json();
    assert.equal(shares.length, 1);
    assert.equal(shares[0].status, 'claimed');
    assert.equal(shares[0].claimedBy.username, 'bob');
    assert.equal(shares[0].claimedBy.email, 'bob@example.com');
    assert.ok(shares[0].claimedAt);

    // 9. Expired item: rejected by share issuance (400), still decryptable by owner
    const expCreate = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({
        title: '만료된 메모',
        category: 'memo',
        content: 'old-expired-content',
        expiresAt: '2020-01-01T00:00:00.000Z',
      }),
    });
    assert.equal(expCreate.status, 201);
    const expItem = await expCreate.json();

    const expShare = await fetch(`${baseUrl}/api/items/${expItem.id}/share`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(expShare.status, 400);

    const expDec = await fetch(`${baseUrl}/api/items/${expItem.id}/decrypt`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(expDec.status, 200);
    assert.equal((await expDec.json()).plaintext, 'old-expired-content');

    // 10. Pending share revocation -> claiming revoked key returns 410 Gone
    const shareRes2 = await fetch(`${baseUrl}/api/items/${created.id}/share`, {
      method: 'POST',
      headers: aliceHeaders,
      body: JSON.stringify({}),
    });
    const { share: share2, shareKey: shareKey2 } = await shareRes2.json();
    const revokeRes = await fetch(`${baseUrl}/api/shares/${share2.id}/revoke`, {
      method: 'POST',
      headers: aliceHeaders,
    });
    assert.equal(revokeRes.status, 200);
    assert.equal((await revokeRes.json()).share.status, 'revoked');

    const claimRevoked = await fetch(`${baseUrl}/api/shares/claim`, {
      method: 'POST',
      headers: bobHeaders,
      body: JSON.stringify({ shareKey: shareKey2 }),
    });
    assert.equal(claimRevoked.status, 410);
  } finally {
    server.closeAllConnections?.();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
