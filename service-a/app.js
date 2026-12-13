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
} from '../shared/crypto.js';
import { createVaultStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_ENVS = new Set(['dev', 'staging', 'prod']);

function buildSecretSignaturePayload(secret) {
  return {
    id: secret.id,
    ownerSub: secret.ownerSub,
    name: secret.name,
    project: secret.project,
    env: secret.env,
    version: secret.version,
    expiresAt: secret.expiresAt,
    ciphertextSha256: sha256Hex(secret.crypto.ciphertext),
    kekVersion: secret.crypto.kekVersion,
  };
}

function isExpired(expiresAt) {
  if (!expiresAt) return false;
  const ts = Date.parse(expiresAt);
  return !Number.isNaN(ts) && ts < Date.now();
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
    peerServiceName: 'DeployBoard',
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

  app.get('/api/secrets', oidcClient.requireAuthOrBearer, (req, res) => {
    const ownerSub = req.authUser.sub;
    const data = store.read();
    const kekVersion = data.kekVersions[ownerSub] || 1;
    const secrets = data.secrets
      .filter((s) => s.ownerSub === ownerSub)
      .map((s) => ({
        ...s,
        expired: isExpired(s.expiresAt),
      }));
    res.json({ kekVersion, secrets });
  });

  app.post('/api/secrets', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const { name, project, env = 'dev', description = '', value, expiresAt = null } = req.body || {};
    if (!name || !String(name).trim()) {
      return res.status(400).json({ error: 'Secret name is required' });
    }
    if (!project || !String(project).trim()) {
      return res.status(400).json({ error: 'Project name is required' });
    }
    if (value === undefined || value === null || String(value).length === 0) {
      return res.status(400).json({ error: 'Secret value is required' });
    }
    const normalizedEnv = VALID_ENVS.has(env) ? env : 'dev';
    const normalizedExpires = expiresAt ? new Date(expiresAt).toISOString() : null;

    const data = store.read();
    const kekVersion = data.kekVersions[owner.sub] || 1;
    const cryptoBlob = encryptSecret(String(value), masterKey, owner.sub, kekVersion);
    const now = new Date().toISOString();

    const secret = {
      id: `sec_${crypto.randomBytes(6).toString('hex')}`,
      ownerSub: owner.sub,
      ownerEmail: owner.email || owner.preferred_username || '',
      name: String(name).trim(),
      project: String(project).trim(),
      env: normalizedEnv,
      description: String(description || '').trim(),
      version: 1,
      expiresAt: normalizedExpires,
      createdAt: now,
      updatedAt: now,
      crypto: cryptoBlob,
      keyFingerprint: signingKey.keyFingerprint,
      signature: '',
    };
    secret.signature = signPayload(buildSecretSignaturePayload(secret), signingKey.privateKeyPem);

    data.secrets.unshift(secret);
    store.write(data);
    return res.status(201).json({ ...secret, expired: isExpired(secret.expiresAt) });
  });

  app.put('/api/secrets/:id', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const idx = data.secrets.findIndex((s) => s.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Secret not found' });
    }
    const existing = data.secrets[idx];
    if (existing.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: only the owner can modify this secret' });
    }

    const { name, project, env, description, value, expiresAt } = req.body || {};
    const kekVersion = data.kekVersions[owner.sub] || 1;

    if (name !== undefined && String(name).trim()) existing.name = String(name).trim();
    if (project !== undefined && String(project).trim()) existing.project = String(project).trim();
    if (env !== undefined && VALID_ENVS.has(env)) existing.env = env;
    if (description !== undefined) existing.description = String(description).trim();
    if (expiresAt !== undefined) {
      existing.expiresAt = expiresAt ? new Date(expiresAt).toISOString() : null;
    }

    if (value !== undefined && String(value).length > 0) {
      existing.crypto = encryptSecret(String(value), masterKey, owner.sub, kekVersion);
    }

    existing.version += 1;
    existing.updatedAt = new Date().toISOString();
    existing.keyFingerprint = signingKey.keyFingerprint;
    existing.signature = signPayload(buildSecretSignaturePayload(existing), signingKey.privateKeyPem);

    data.secrets[idx] = existing;
    store.write(data);
    return res.json({ ...existing, expired: isExpired(existing.expiresAt) });
  });

  app.post('/api/secrets/:id/decrypt', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const secret = data.secrets.find((s) => s.id === req.params.id);
    if (!secret) {
      return res.status(404).json({ error: 'Secret not found' });
    }
    if (secret.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: only the owner can decrypt this secret' });
    }
    try {
      const plaintext = decryptSecret(secret.crypto, masterKey, owner.sub);
      return res.json({
        id: secret.id,
        name: secret.name,
        plaintext,
        kekVersion: secret.crypto.kekVersion,
        version: secret.version,
      });
    } catch {
      return res.status(500).json({ error: 'Decryption failed (integrity or key mismatch)' });
    }
  });

  app.delete('/api/secrets/:id', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const idx = data.secrets.findIndex((s) => s.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Secret not found' });
    }
    if (data.secrets[idx].ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: only the owner can delete this secret' });
    }
    data.secrets.splice(idx, 1);
    store.write(data);
    return res.json({ deleted: true });
  });

  app.post('/api/keys/rotate', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const nextVersion = (data.kekVersions[owner.sub] || 1) + 1;
    data.kekVersions[owner.sub] = nextVersion;

    let rotatedCount = 0;
    for (const secret of data.secrets) {
      if (secret.ownerSub !== owner.sub) continue;
      secret.crypto = rotateWrappedDek(secret.crypto, masterKey, owner.sub, nextVersion);
      secret.updatedAt = new Date().toISOString();
      secret.signature = signPayload(buildSecretSignaturePayload(secret), signingKey.privateKeyPem);
      rotatedCount += 1;
    }

    store.write(data);
    return res.json({ kekVersion: nextVersion, rotatedCount });
  });

  app.post('/api/bundles/sign', oidcClient.requireAuthOrBearer, (req, res) => {
    const owner = req.authUser;
    const { project, env, secretIds } = req.body || {};
    if (!Array.isArray(secretIds) || secretIds.length === 0) {
      return res.status(400).json({ error: 'secretIds must be a non-empty array' });
    }

    const data = store.read();
    const selected = [];
    for (const id of secretIds) {
      const secret = data.secrets.find((s) => s.id === id);
      if (!secret) {
        return res.status(404).json({ error: `Secret not found: ${id}` });
      }
      if (secret.ownerSub !== owner.sub) {
        return res.status(403).json({ error: `Forbidden: secret ${id} belongs to another user` });
      }
      if (isExpired(secret.expiresAt)) {
        return res.status(400).json({
          error: `Expired secret cannot be bound to a release: ${secret.name}`,
          secretId: secret.id,
        });
      }
      selected.push(secret);
    }

    const manifest = {
      bundleId: `bnd_${crypto.randomBytes(6).toString('hex')}`,
      ownerSub: owner.sub,
      project: String(project || selected[0].project),
      env: String(env || selected[0].env),
      issuedAt: new Date().toISOString(),
      secrets: selected.map((s) => ({
        id: s.id,
        name: s.name,
        version: s.version,
        ciphertextSha256: sha256Hex(s.crypto.ciphertext),
      })),
    };

    const signature = signPayload(manifest, signingKey.privateKeyPem);
    return res.json({
      manifest,
      signature,
      keyFingerprint: signingKey.keyFingerprint,
    });
  });

  return app;
}
