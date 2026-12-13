import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';

import {
  encryptSecret,
  decryptSecret,
  rotateWrappedDek,
  loadOrCreateSigningKeypair,
  signPayload,
  sha256Hex,
  generateShareKey,
  hashShareKey,
  normalizeShareKey,
  encryptWithShareKey,
  decryptWithShareKey,
} from '../shared/crypto.js';
import { createVaultStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_CATEGORIES = new Set(['message', 'memo', 'credential', 'document']);

function buildItemSignaturePayload(item) {
  return {
    id: item.id,
    ownerSub: item.ownerSub,
    title: item.title,
    category: item.category,
    version: item.version,
    expiresAt: item.expiresAt,
    ciphertextSha256: sha256Hex(item.crypto.ciphertext),
    kekVersion: item.crypto.kekVersion,
  };
}

function isExpired(expiresAt) {
  if (!expiresAt) return false;
  const ts = Date.parse(expiresAt);
  return !Number.isNaN(ts) && ts < Date.now();
}

function computeShareStatus(share) {
  if (share.status === 'claimed') return 'claimed';
  if (share.status === 'revoked') return 'revoked';
  if (isExpired(share.expiresAt)) return 'expired';
  return 'pending';
}

function sanitizeShareForOwner(share) {
  const effectiveStatus = computeShareStatus(share);
  return {
    id: share.id,
    itemId: share.itemId,
    itemTitle: share.itemTitle,
    category: share.category,
    keyHint: share.keyHint,
    memo: share.memo || '',
    status: effectiveStatus,
    createdAt: share.createdAt,
    expiresAt: share.expiresAt,
    claimedAt: share.claimedAt || null,
    claimedBy: share.claimedBy || null,
    revokedAt: share.revokedAt || null,
  };
}

export function createServiceAApp({
  storePath,
  keyFilePath,
  masterKey,
  sessionSecret,
  oidcClient,
  cookieName = 'sid.vault',
  peerServiceUrl = 'http://localhost:3002',
}) {
  const app = express();
  const store = createVaultStore(storePath);
  const signingKey = loadOrCreateSigningKeypair(keyFilePath);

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
    serviceName: 'SecretVault',
    peerServiceName: 'SecretDrop',
    peerServiceUrl,
  });

  // Public Ed25519 verification key for cross-service verification
  app.get('/api/keys/public', (_req, res) => {
    res.json({
      algorithm: 'Ed25519',
      publicKeyPem: signingKey.publicKeyPem,
      keyFingerprint: signingKey.keyFingerprint,
    });
  });

  // Protected static assets & UI
  app.use('/assets', express.static(path.join(__dirname, 'public')));

  app.get('/', oidcClient.requireAuth, (_req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  });

  app.get('/api/me', oidcClient.requireAuthOrBearer, (req, res) => {
    const user = req.authUser;
    const tokens = req.session?.tokens || null;
    res.json({
      service: 'SecretVault',
      peerServiceUrl,
      user,
      kekVersion: store.getKekVersion(user.sub),
      keyFingerprint: signingKey.keyFingerprint,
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

  // List owner's encrypted items with attached share summaries
  app.get('/api/items', oidcClient.requireAuthOrBearer, (req, res) => {
    const ownerSub = req.authUser.sub;
    const data = store.read();
    const kekVersion = data.kekVersions[ownerSub] || 1;
    const ownerShares = data.shares
      .filter((sh) => sh.ownerSub === ownerSub)
      .map(sanitizeShareForOwner);

    const items = data.items
      .filter((item) => item.ownerSub === ownerSub)
      .map((item) => ({
        ...item,
        expired: isExpired(item.expiresAt),
        shares: ownerShares.filter((sh) => sh.itemId === item.id),
      }));

    res.json({ kekVersion, items });
  });

  // Create encrypted item (message, memo, credential, document)
  app.post('/api/items', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const {
      title,
      category = 'message',
      content,
      note = '',
      expiresAt = null,
    } = req.body || {};

    if (!title || !String(title).trim()) {
      return res.status(400).json({ error: '제목(title)을 입력하세요.' });
    }
    if (content === undefined || content === null || String(content).length === 0) {
      return res.status(400).json({ error: '암호화할 내용(content)을 입력하세요.' });
    }

    const normalizedCategory = VALID_CATEGORIES.has(category) ? category : 'message';
    const normalizedExpires = expiresAt ? new Date(expiresAt).toISOString() : null;

    const data = store.read();
    const kekVersion = data.kekVersions[owner.sub] || 1;
    const cryptoBlob = encryptSecret(String(content), masterKey, owner.sub, kekVersion);
    const now = new Date().toISOString();

    const item = {
      id: `itm_${crypto.randomBytes(6).toString('hex')}`,
      ownerSub: owner.sub,
      ownerName: owner.preferred_username || owner.name || owner.email || 'user',
      ownerEmail: owner.email || '',
      title: String(title).trim(),
      category: normalizedCategory,
      note: String(note || '').trim(),
      version: 1,
      expiresAt: normalizedExpires,
      createdAt: now,
      updatedAt: now,
      crypto: cryptoBlob,
      keyFingerprint: signingKey.keyFingerprint,
      signature: '',
    };
    item.signature = signPayload(buildItemSignaturePayload(item), signingKey.privateKeyPem);

    data.items.unshift(item);
    store.write(data);
    return res.status(201).json({ ...item, expired: isExpired(item.expiresAt), shares: [] });
  });

  // Update owner's item
  app.put('/api/items/:id', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const idx = data.items.findIndex((i) => i.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: '항목을 찾을 수 없습니다.' });
    }
    const existing = data.items[idx];
    if (existing.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: 소유자만 수정할 수 있습니다.' });
    }

    const { title, category, note, content, expiresAt } = req.body || {};
    const kekVersion = data.kekVersions[owner.sub] || 1;

    if (title !== undefined && String(title).trim()) existing.title = String(title).trim();
    if (category !== undefined && VALID_CATEGORIES.has(category)) existing.category = category;
    if (note !== undefined) existing.note = String(note).trim();
    if (expiresAt !== undefined) {
      existing.expiresAt = expiresAt ? new Date(expiresAt).toISOString() : null;
    }
    if (content !== undefined && String(content).length > 0) {
      existing.crypto = encryptSecret(String(content), masterKey, owner.sub, kekVersion);
    }

    existing.version += 1;
    existing.updatedAt = new Date().toISOString();
    existing.keyFingerprint = signingKey.keyFingerprint;
    existing.signature = signPayload(buildItemSignaturePayload(existing), signingKey.privateKeyPem);

    data.items[idx] = existing;
    store.write(data);
    return res.json({ ...existing, expired: isExpired(existing.expiresAt) });
  });

  // Owner-only decrypt
  app.post('/api/items/:id/decrypt', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const item = data.items.find((i) => i.id === req.params.id);
    if (!item) {
      return res.status(404).json({ error: '항목을 찾을 수 없습니다.' });
    }
    if (item.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: 소유자만 복호화할 수 있습니다.' });
    }
    try {
      const plaintext = decryptSecret(item.crypto, masterKey, owner.sub);
      return res.json({
        id: item.id,
        title: item.title,
        plaintext,
        kekVersion: item.crypto.kekVersion,
        version: item.version,
      });
    } catch {
      return res.status(500).json({ error: '복호화에 실패했습니다 (무결성 또는 키 불일치).' });
    }
  });

  // Owner-only delete (revokes any pending shares for this item)
  app.delete('/api/items/:id', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const idx = data.items.findIndex((i) => i.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: '항목을 찾을 수 없습니다.' });
    }
    if (data.items[idx].ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: 소유자만 삭제할 수 있습니다.' });
    }

    const now = new Date().toISOString();
    for (const sh of data.shares) {
      if (sh.itemId === req.params.id && sh.status === 'pending') {
        sh.status = 'revoked';
        sh.crypto = null;
        sh.revokedAt = now;
      }
    }

    data.items.splice(idx, 1);
    store.write(data);
    return res.json({ deleted: true });
  });

  // Per-user KEK rotation
  app.post('/api/keys/rotate', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const nextVersion = (data.kekVersions[owner.sub] || 1) + 1;
    data.kekVersions[owner.sub] = nextVersion;

    let rotatedCount = 0;
    for (const item of data.items) {
      if (item.ownerSub !== owner.sub) continue;
      item.crypto = rotateWrappedDek(item.crypto, masterKey, owner.sub, nextVersion);
      item.updatedAt = new Date().toISOString();
      item.signature = signPayload(buildItemSignaturePayload(item), signingKey.privateKeyPem);
      rotatedCount += 1;
    }

    store.write(data);
    return res.json({ kekVersion: nextVersion, rotatedCount });
  });

  // List owner's issued shares & delivery audit trail
  app.get('/api/shares', oidcClient.requireAuthOrBearer, (req, res) => {
    const ownerSub = req.authUser.sub;
    const data = store.read();
    const shares = data.shares
      .filter((sh) => sh.ownerSub === ownerSub)
      .map(sanitizeShareForOwner);
    return res.json({ shares });
  });

  // Issue a one-time share key for an item (owner-only)
  app.post('/api/items/:id/share', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const item = data.items.find((i) => i.id === req.params.id);
    if (!item) {
      return res.status(404).json({ error: '항목을 찾을 수 없습니다.' });
    }
    if (item.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: 소유자만 공유 키를 발급할 수 있습니다.' });
    }
    if (isExpired(item.expiresAt)) {
      return res.status(400).json({
        error: '만료된 항목은 공유 키를 발급할 수 없습니다.',
        itemId: item.id,
      });
    }

    const { expiresInMinutes = 60, memo = '' } = req.body || {};
    const minutes = Number(expiresInMinutes);
    const shareExpiresAt =
      Number.isFinite(minutes) && minutes > 0
        ? new Date(Date.now() + minutes * 60_000).toISOString()
        : null;

    let plaintext;
    try {
      plaintext = decryptSecret(item.crypto, masterKey, owner.sub);
    } catch {
      return res.status(500).json({ error: '원본 항목 복호화에 실패했습니다.' });
    }

    const shareId = `shr_${crypto.randomBytes(6).toString('hex')}`;
    const shareKey = generateShareKey();
    const shareCrypto = encryptWithShareKey(plaintext, shareKey, shareId);
    const now = new Date().toISOString();

    const shareRecord = {
      id: shareId,
      itemId: item.id,
      itemTitle: item.title,
      category: item.category,
      ownerSub: owner.sub,
      ownerName: owner.preferred_username || owner.name || owner.email || 'user',
      ownerEmail: owner.email || '',
      memo: String(memo || '').trim(),
      keyHash: hashShareKey(shareKey),
      keyHint: `${shareKey.slice(0, 7)}-••••`,
      crypto: shareCrypto,
      status: 'pending',
      createdAt: now,
      expiresAt: shareExpiresAt,
      claimedAt: null,
      claimedBy: null,
      revokedAt: null,
    };

    data.shares.unshift(shareRecord);
    store.write(data);

    return res.status(201).json({
      share: sanitizeShareForOwner(shareRecord),
      shareKey, // Returned ONCE on issuance; never stored in plaintext
    });
  });

  // Revoke a pending one-time share key (owner-only)
  app.post('/api/shares/:shareId/revoke', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const share = data.shares.find((sh) => sh.id === req.params.shareId);
    if (!share) {
      return res.status(404).json({ error: '공유 키를 찾을 수 없습니다.' });
    }
    if (share.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: 발급자만 공유 키를 폐기할 수 있습니다.' });
    }
    if (share.status === 'claimed') {
      return res.status(409).json({ error: '이미 열람되어 소진된 키는 폐기할 수 없습니다.' });
    }

    share.status = 'revoked';
    share.crypto = null;
    share.revokedAt = new Date().toISOString();
    store.write(data);

    return res.json({ share: sanitizeShareForOwner(share) });
  });

  // One-time claim via shareKey (called by Service B with recipient's Bearer token)
  app.post('/api/shares/claim', oidcClient.requireAuthOrBearer, (req, res) => {
    const claimer = req.authUser;
    const rawKey = req.body?.shareKey;
    const normalized = normalizeShareKey(rawKey);
    if (!normalized) {
      return res.status(400).json({ error: '공유 키(shareKey)를 입력하세요.' });
    }

    const keyHash = hashShareKey(normalized);
    const data = store.read();
    const share = data.shares.find((sh) => sh.keyHash === keyHash);
    if (!share) {
      return res.status(404).json({ error: '유효하지 않은 공유 키입니다.' });
    }

    const effectiveStatus = computeShareStatus(share);
    if (effectiveStatus === 'claimed') {
      return res.status(410).json({
        error: '이미 1회 열람되어 소진된 공유 키입니다.',
        status: 'claimed',
      });
    }
    if (effectiveStatus === 'revoked') {
      return res.status(410).json({
        error: '작성자가 폐기한 공유 키입니다.',
        status: 'revoked',
      });
    }
    if (effectiveStatus === 'expired') {
      return res.status(410).json({
        error: '유효기간이 만료된 공유 키입니다.',
        status: 'expired',
      });
    }

    let plaintext;
    try {
      plaintext = decryptWithShareKey(share.crypto, normalized, share.id);
    } catch {
      return res.status(400).json({ error: '공유 키 복호화에 실패했습니다.' });
    }

    const now = new Date().toISOString();
    const recipientInfo = {
      sub: claimer.sub,
      username: claimer.preferred_username || claimer.name || claimer.email || 'user',
      email: claimer.email || '',
    };

    // Burn-after-read: wipe share ciphertext and record recipient audit info
    share.status = 'claimed';
    share.crypto = null;
    share.claimedAt = now;
    share.claimedBy = recipientInfo;

    const deliveryPayload = {
      shareId: share.id,
      itemId: share.itemId,
      title: share.itemTitle,
      category: share.category,
      senderSub: share.ownerSub,
      senderName: share.ownerName,
      senderEmail: share.ownerEmail,
      recipientSub: recipientInfo.sub,
      recipientName: recipientInfo.username,
      recipientEmail: recipientInfo.email,
      claimedAt: now,
      plaintextSha256: sha256Hex(plaintext),
    };
    const signature = signPayload(deliveryPayload, signingKey.privateKeyPem);

    store.write(data);

    return res.json({
      shareId: share.id,
      itemId: share.itemId,
      title: share.itemTitle,
      category: share.category,
      memo: share.memo || '',
      plaintext,
      sender: {
        sub: share.ownerSub,
        username: share.ownerName,
        email: share.ownerEmail,
      },
      claimedAt: now,
      signedReceipt: {
        payload: deliveryPayload,
        signature,
        keyFingerprint: signingKey.keyFingerprint,
      },
    });
  });

  return app;
}
