import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import { attachOidcRoutes, decodeJwt, requireAuth } from '../shared/oidc.js';
import { encryptAndSignDocument } from '../shared/pqc.js';
import {
  addDocument,
  getOrCreateUserKeys,
  listDocuments,
  rotateUserKeys,
} from '../shared/store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');

function sanitizeKeyBundle(bundle) {
  return {
    keyId: bundle.keyId,
    createdAt: bundle.createdAt,
    kem: {
      algorithm: bundle.kem.algorithm,
      standard: bundle.kem.standard,
      publicKeyPreview: `${bundle.kem.publicKey.slice(0, 48)}...`,
      publicKeyBytes: bundle.kem.publicKeyBytes,
      secretKeyBytes: bundle.kem.secretKeyBytes,
    },
    dsa: {
      algorithm: bundle.dsa.algorithm,
      standard: bundle.dsa.standard,
      publicKeyPreview: `${bundle.dsa.publicKey.slice(0, 48)}...`,
      publicKeyBytes: bundle.dsa.publicKeyBytes,
      secretKeyBytes: bundle.dsa.secretKeyBytes,
    },
  };
}

function summarizeDocument(doc, currentSub) {
  return {
    id: doc.id,
    title: doc.title,
    authorSub: doc.authorSub,
    authorName: doc.authorName,
    keyId: doc.keyId,
    createdAt: doc.createdAt,
    algorithm: doc.algorithm,
    kemCipherTextBytes: doc.kemCipherTextBytes,
    encryptedContentBytes: doc.encryptedContentBytes,
    encryptedContentPreview: `${doc.encryptedContent.slice(0, 44)}...`,
    signatureBytes: doc.signatureBytes,
    signaturePreview: `${doc.signature.slice(0, 44)}...`,
    dsaPublicKeyBytes: doc.dsaPublicKeyBytes,
    digestHex: doc.digestHex,
    isOwner: doc.authorSub === currentSub,
  };
}

export function createApp(overrides = {}) {
  const port = Number(overrides.port ?? process.env.PORT ?? 3001);
  const appBaseUrl = overrides.appBaseUrl || process.env.APP_BASE_URL || `http://localhost:${port}`;
  const peerUrl = overrides.peerUrl || process.env.PEER_URL || 'http://localhost:3002';
  const issuerUrl =
    overrides.issuerUrl ||
    process.env.KEYCLOAK_ISSUER_URL ||
    'http://localhost:8080/realms/pqc-sso';
  const browserIssuerUrl =
    overrides.browserIssuerUrl || process.env.KEYCLOAK_BROWSER_ISSUER_URL || issuerUrl;
  const clientId = overrides.clientId || process.env.OIDC_CLIENT_ID || 'service-a-vault';
  const clientSecret =
    overrides.clientSecret || process.env.OIDC_CLIENT_SECRET || 'service-a-secret-2026';
  const sessionSecret =
    overrides.sessionSecret || process.env.SESSION_SECRET || 'pqc-vault-session-secret-2026';
  const storePath = overrides.storePath || process.env.STORE_PATH;
  const cookieName = overrides.cookieName || 'sid.service_a';

  const oidcConfig = {
    issuerUrl,
    browserIssuerUrl,
    clientId,
    clientSecret,
    appBaseUrl,
    cookieName,
    serviceName: 'Service A · QuantumVault',
    peerName: 'Service B · QuantumVerify',
    peerUrl,
    accentColor: '#3730a3',
  };

  const app = express();
  app.use(express.json());
  app.use(
    session({
      name: cookieName,
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
      },
    }),
  );

  attachOidcRoutes(app, oidcConfig);
  const auth = requireAuth(oidcConfig);

  app.get(['/', '/index.html'], auth, (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  app.use(express.static(PUBLIC_DIR, { index: false }));

  app.get('/api/me', auth, (req, res) => {
    const keyBundle = getOrCreateUserKeys(req.session.user.sub, storePath);
    res.json({
      user: req.session.user,
      service: {
        name: 'QuantumVault (Service A)',
        port,
        clientId,
        peerName: 'QuantumVerify (Service B)',
        peerUrl,
      },
      keyBundle: sanitizeKeyBundle(keyBundle),
      tokens: {
        idToken: decodeJwt(req.session.tokens.id_token),
        accessToken: decodeJwt(req.session.tokens.access_token),
      },
    });
  });

  app.post('/api/keys/rotate', auth, (req, res) => {
    const keyBundle = rotateUserKeys(req.session.user.sub, storePath);
    res.json({
      message: '새 PQC 키쌍(ML-KEM-768 + ML-DSA-65)이 발급되었습니다.',
      keyBundle: sanitizeKeyBundle(keyBundle),
    });
  });

  app.get('/api/documents', auth, (req, res) => {
    const docs = listDocuments(storePath).map((doc) =>
      summarizeDocument(doc, req.session.user.sub),
    );
    res.json({ documents: docs });
  });

  app.post('/api/documents', auth, (req, res) => {
    try {
      const { title, plaintext } = req.body || {};
      const keyBundle = getOrCreateUserKeys(req.session.user.sub, storePath);
      const doc = encryptAndSignDocument({
        title,
        plaintext,
        authorSub: req.session.user.sub,
        authorName: req.session.user.name || req.session.user.username,
        keyBundle,
      });
      addDocument(doc, storePath);
      res.status(201).json({
        message: 'ML-KEM-768 암호화 및 ML-DSA-65 전자서명이 완료되었습니다.',
        document: summarizeDocument(doc, req.session.user.sub),
      });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  return { app, port, oidcConfig };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const { app, port } = createApp();
  app.listen(port, () => {
    console.log(`[Service A - QuantumVault] listening on http://localhost:${port}`);
  });
}
