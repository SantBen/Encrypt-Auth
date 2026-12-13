import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';

import { verifyPayload } from '../shared/crypto.js';
import { createDeployStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_ENVS = new Set(['dev', 'staging', 'prod']);

export function createServiceBApp({
  storePath,
  serviceAUrl = 'http://localhost:3001',
  sessionSecret,
  oidcClient,
  cookieName = 'sid.deploy',
  fetchImpl = fetch,
}) {
  const app = express();
  const store = createDeployStore(storePath);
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
    serviceName: 'DeployBoard',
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
      service: 'DeployBoard',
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

  app.get('/api/vault-secrets', oidcClient.requireAuth, async (req, res) => {
    const accessToken = req.session?.tokens?.access_token;
    try {
      const upstream = await fetchImpl(`${vaultBase}/api/secrets`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      const payload = await upstream.json().catch(() => ({}));
      if (!upstream.ok) {
        return res.status(upstream.status).json(payload);
      }
      return res.json(payload);
    } catch (err) {
      return res.status(502).json({
        error: 'Bad Gateway: SecretVault is unreachable',
        detail: err.message,
      });
    }
  });

  app.get('/api/releases', oidcClient.requireAuth, (req, res) => {
    const ownerSub = req.authUser.sub;
    const { project, env } = req.query;
    const data = store.read();
    const releases = data.releases.filter((r) => {
      if (r.ownerSub !== ownerSub) return false;
      if (project && r.project !== String(project)) return false;
      if (env && r.env !== String(env)) return false;
      return true;
    });
    res.json({ releases });
  });

  app.post('/api/releases', oidcClient.requireAuth, async (req, res) => {
    const owner = req.authUser;
    const { project, version, env = 'dev', notes = '', secretIds = [] } = req.body || {};
    if (!project || !String(project).trim()) {
      return res.status(400).json({ error: 'Project name is required' });
    }
    if (!version || !String(version).trim()) {
      return res.status(400).json({ error: 'Release version is required' });
    }
    const normalizedEnv = VALID_ENVS.has(env) ? env : 'dev';

    let secretBundle = null;
    if (Array.isArray(secretIds) && secretIds.length > 0) {
      const accessToken = req.session?.tokens?.access_token;
      try {
        const signRes = await fetchImpl(`${vaultBase}/api/bundles/sign`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            project: String(project).trim(),
            env: normalizedEnv,
            secretIds,
          }),
        });
        const signData = await signRes.json().catch(() => ({}));
        if (!signRes.ok) {
          return res.status(signRes.status).json({
            error: signData.error || 'Failed to sign secret bundle in SecretVault',
          });
        }
        secretBundle = signData;
      } catch (err) {
        return res.status(502).json({
          error: 'Bad Gateway: SecretVault is unreachable while signing bundle',
          detail: err.message,
        });
      }
    }

    const release = {
      id: `rel_${crypto.randomBytes(6).toString('hex')}`,
      ownerSub: owner.sub,
      ownerEmail: owner.email || owner.preferred_username || '',
      project: String(project).trim(),
      version: String(version).trim(),
      env: normalizedEnv,
      notes: String(notes || '').trim(),
      status: 'deployed',
      deployedAt: new Date().toISOString(),
      rolledBackAt: null,
      secretBundle,
    };

    const data = store.read();
    data.releases.unshift(release);
    store.write(data);
    return res.status(201).json(release);
  });

  app.post('/api/releases/:id/verify', oidcClient.requireAuth, async (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const release = data.releases.find((r) => r.id === req.params.id);
    if (!release) {
      return res.status(404).json({ error: 'Release not found' });
    }
    if (release.ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: only the owner can verify this release' });
    }
    if (!release.secretBundle) {
      return res.status(400).json({ error: 'Release has no bound secret bundle' });
    }

    try {
      const keyRes = await fetchImpl(`${vaultBase}/api/keys/public`);
      if (!keyRes.ok) {
        return res.status(502).json({ error: 'Failed to fetch SecretVault public key' });
      }
      const { publicKeyPem, keyFingerprint } = await keyRes.json();

      const tamperTest = Boolean(req.body?.tamperTest);
      let manifestToVerify = release.secretBundle.manifest;
      if (tamperTest) {
        manifestToVerify = JSON.parse(JSON.stringify(manifestToVerify));
        manifestToVerify.bundleId = `${manifestToVerify.bundleId}_X`;
      }

      const valid = verifyPayload(manifestToVerify, release.secretBundle.signature, publicKeyPem);
      return res.json({
        releaseId: release.id,
        valid,
        tampered: tamperTest,
        keyFingerprint,
        bundleKeyFingerprint: release.secretBundle.keyFingerprint,
      });
    } catch (err) {
      return res.status(502).json({
        error: 'Bad Gateway: SecretVault is unreachable during verification',
        detail: err.message,
      });
    }
  });

  app.post('/api/releases/:id/rollback', oidcClient.requireAuth, (req, res) => {
    const owner = req.authUser;
    const data = store.read();
    const idx = data.releases.findIndex((r) => r.id === req.params.id);
    if (idx === -1) {
      return res.status(404).json({ error: 'Release not found' });
    }
    if (data.releases[idx].ownerSub !== owner.sub) {
      return res.status(403).json({ error: 'Forbidden: only the owner can rollback this release' });
    }
    data.releases[idx].status = 'rolled-back';
    data.releases[idx].rolledBackAt = new Date().toISOString();
    store.write(data);
    return res.json(data.releases[idx]);
  });

  return app;
}
