import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';

import { verifyPayload, sha256Hex } from '../shared/crypto.js';
import { createInboxStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function createServiceBApp({
  storePath,
  serviceAUrl = 'http://localhost:3001',
  sessionSecret,
  oidcClient,
  cookieName = 'sid.deploy',
  fetchImpl = fetch,
}) {
  const app = express();
  const store = createInboxStore(storePath);
  const vaultBase = serviceAUrl.replace(/\/$/, '');

  app.use(express.json({ limit: '1mb' }));
  app.use(
    session({
      name: cookieName,
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: false,
      },
    }),
  );

  oidcClient.mountAuthRoutes(app, {
    serviceName: 'SecretDrop',
    peerServiceName: 'SecretVault',
    peerServiceUrl: vaultBase,
  });

  app.use('/assets', express.static(path.join(__dirname, 'public')));

  app.get('/', oidcClient.requireAuth, (_req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  });

  app.get('/api/me', oidcClient.requireAuth, (req, res) => {
    const user = req.authUser;
    const tokens = req.session?.tokens || null;
    res.json({
      service: 'SecretDrop',
      peerServiceUrl: vaultBase,
      user,
      claims: tokens
        ? {
            id_token: oidcClient.decodeJwtPayload(tokens.id_token),
            access_token: oidcClient.decodeJwtPayload(tokens.access_token),
            expires_in: tokens.expires_in,
            issued_at: tokens.issued_at,
          }
        : null,
    });
  });

  // Check Service A availability & Ed25519 public key fingerprint
  app.get('/api/vault-status', oidcClient.requireAuth, async (_req, res) => {
    try {
      const upstream = await fetchImpl(`${vaultBase}/api/keys/public`);
      const payload = await upstream.json().catch(() => ({}));
      if (!upstream.ok) {
        return res.status(502).json({ error: 'SecretVault 공개키 조회 실패' });
      }
      return res.json({
        connected: true,
        algorithm: payload.algorithm,
        keyFingerprint: payload.keyFingerprint,
      });
    } catch (err) {
      return res.status(502).json({
        error: 'Bad Gateway: SecretVault is unreachable',
        detail: err.message,
      });
    }
  });

  // List logged-in recipient's claimed messages
  app.get('/api/inbox', oidcClient.requireAuth, (req, res) => {
    const recipientSub = req.authUser.sub;
    const { category } = req.query;
    const data = store.read();
    const messages = data.messages.filter((m) => {
      if (m.recipientSub !== recipientSub) return false;
      if (category && category !== 'all' && m.category !== String(category)) return false;
      return true;
    });
    return res.json({ messages });
  });

  // Claim a one-time share key via Service A using the user's Keycloak Bearer token
  app.post('/api/claim', oidcClient.requireAuth, async (req, res) => {
    const recipient = req.authUser;
    const shareKey = String(req.body?.shareKey || '').trim();
    if (!shareKey) {
      return res.status(400).json({ error: '일회성 공유 키를 입력하세요.' });
    }

    const accessToken = req.session?.tokens?.access_token;
    let claimed;
    try {
      const upstream = await fetchImpl(`${vaultBase}/api/shares/claim`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ shareKey }),
      });
      const payload = await upstream.json().catch(() => ({}));
      if (!upstream.ok) {
        return res.status(upstream.status).json({
          error: payload.error || '공유 키 수령에 실패했습니다.',
          status: payload.status,
        });
      }
      claimed = payload;
    } catch (err) {
      return res.status(502).json({
        error: 'Bad Gateway: SecretVault is unreachable while claiming share key',
        detail: err.message,
      });
    }

    const message = {
      id: `msg_${crypto.randomBytes(6).toString('hex')}`,
      recipientSub: recipient.sub,
      recipientName: recipient.preferred_username || recipient.name || recipient.email || 'user',
      recipientEmail: recipient.email || '',
      shareId: claimed.shareId,
      itemId: claimed.itemId,
      title: claimed.title,
      category: claimed.category || 'message',
      memo: claimed.memo || '',
      plaintext: claimed.plaintext,
      sender: claimed.sender,
      claimedAt: claimed.claimedAt,
      signedReceipt: claimed.signedReceipt,
    };

    const data = store.read();
    data.messages.unshift(message);
    store.write(data);

    return res.status(201).json(message);
  });

  // Verify Ed25519 sender signature & plaintext hash (with optional 1-byte tamper test)
  app.post('/api/inbox/:id/verify', oidcClient.requireAuth, async (req, res) => {
    const recipient = req.authUser;
    const data = store.read();
    const message = data.messages.find((m) => m.id === req.params.id);
    if (!message) {
      return res.status(404).json({ error: '수신 메시지를 찾을 수 없습니다.' });
    }
    if (message.recipientSub !== recipient.sub) {
      return res.status(403).json({ error: 'Forbidden: 수신자 본인만 검증할 수 있습니다.' });
    }
    if (!message.signedReceipt) {
      return res.status(400).json({ error: '서명 영수증이 없는 메시지입니다.' });
    }

    try {
      const keyRes = await fetchImpl(`${vaultBase}/api/keys/public`);
      if (!keyRes.ok) {
        return res.status(502).json({ error: 'Failed to fetch SecretVault public key' });
      }
      const { publicKeyPem, keyFingerprint } = await keyRes.json();

      const tamperTest = Boolean(req.body?.tamperTest);
      let payloadToVerify = message.signedReceipt.payload;
      let plaintextToCheck = message.plaintext;
      if (tamperTest) {
        payloadToVerify = JSON.parse(JSON.stringify(payloadToVerify));
        payloadToVerify.plaintextSha256 = `${payloadToVerify.plaintextSha256.slice(0, -1)}${
          payloadToVerify.plaintextSha256.endsWith('0') ? '1' : '0'
        }`;
        plaintextToCheck = `${plaintextToCheck}!`;
      }

      const sigValid = verifyPayload(payloadToVerify, message.signedReceipt.signature, publicKeyPem);
      const hashValid = sha256Hex(plaintextToCheck) === message.signedReceipt.payload.plaintextSha256;
      const valid = sigValid && hashValid;

      return res.json({
        messageId: message.id,
        valid,
        sigValid,
        hashValid,
        tampered: tamperTest,
        keyFingerprint,
        receiptKeyFingerprint: message.signedReceipt.keyFingerprint,
      });
    } catch (err) {
      return res.status(502).json({
        error: 'Bad Gateway: SecretVault is unreachable during verification',
        detail: err.message,
      });
    }
  });

  // Delete from personal inbox (owner-only)
  app.delete('/api/inbox/:id', oidcClient.requireAuth, (req, res) => {
    const recipient = req.authUser;
    const data = store.read();
    const idx = data.messages.findIndex((m) => m.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: '수신 메시지를 찾을 수 없습니다.' });
    }
    if (data.messages[idx].recipientSub !== recipient.sub) {
      return res.status(403).json({ error: 'Forbidden: 수신자 본인만 삭제할 수 있습니다.' });
    }
    data.messages.splice(idx, 1);
    store.write(data);
    return res.json({ deleted: true });
  });

  return app;
}
