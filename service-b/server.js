import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import session from 'express-session';
import { attachOidcRoutes, decodeJwt, requireAuth } from '../shared/oidc.js';
import {
  decryptDocument,
  runCryptoBenchmark,
  verifyDocumentSignature,
} from '../shared/pqc.js';
import { getDocumentById, getUserKeyById, listDocuments } from '../shared/store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');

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
  const port = Number(overrides.port ?? process.env.PORT ?? 3002);
  const appBaseUrl = overrides.appBaseUrl || process.env.APP_BASE_URL || `http://localhost:${port}`;
  const peerUrl = overrides.peerUrl || process.env.PEER_URL || 'http://localhost:3001';
  const issuerUrl =
    overrides.issuerUrl ||
    process.env.KEYCLOAK_ISSUER_URL ||
    'http://localhost:8080/realms/pqc-sso';
  const browserIssuerUrl =
    overrides.browserIssuerUrl || process.env.KEYCLOAK_BROWSER_ISSUER_URL || issuerUrl;
  const clientId = overrides.clientId || process.env.OIDC_CLIENT_ID || 'service-b-verify';
  const clientSecret =
    overrides.clientSecret || process.env.OIDC_CLIENT_SECRET || 'service-b-secret-2026';
  const sessionSecret =
    overrides.sessionSecret || process.env.SESSION_SECRET || 'pqc-verify-session-secret-2026';
  const storePath = overrides.storePath || process.env.STORE_PATH;
  const cookieName = overrides.cookieName || 'sid.service_b';

  const oidcConfig = {
    issuerUrl,
    browserIssuerUrl,
    clientId,
    clientSecret,
    appBaseUrl,
    cookieName,
    serviceName: 'Service B · QuantumVerify',
    peerName: 'Service A · QuantumVault',
    peerUrl,
    accentColor: '#0f766e',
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
    res.json({
      user: req.session.user,
      service: {
        name: 'QuantumVerify (Service B)',
        port,
        clientId,
        peerName: 'QuantumVault (Service A)',
        peerUrl,
      },
      tokens: {
        idToken: decodeJwt(req.session.tokens.id_token),
        accessToken: decodeJwt(req.session.tokens.access_token),
      },
    });
  });

  app.get('/api/documents', auth, (req, res) => {
    const docs = listDocuments(storePath).map((doc) =>
      summarizeDocument(doc, req.session.user.sub),
    );
    res.json({ documents: docs });
  });

  app.post('/api/verify', auth, (req, res) => {
    const { documentId, tamperMode = 'none' } = req.body || {};
    if (!documentId) {
      res.status(400).json({ error: 'documentId가 필요합니다.' });
      return;
    }
    const doc = getDocumentById(documentId, storePath);
    if (!doc) {
      res.status(404).json({ error: '문서를 찾을 수 없습니다.' });
      return;
    }
    try {
      const result = verifyDocumentSignature(doc, { tamperMode });
      res.json({
        documentId: doc.id,
        title: doc.title,
        authorName: doc.authorName,
        ...result,
      });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/decrypt', auth, (req, res) => {
    const { documentId } = req.body || {};
    if (!documentId) {
      res.status(400).json({ error: 'documentId가 필요합니다.' });
      return;
    }
    const doc = getDocumentById(documentId, storePath);
    if (!doc) {
      res.status(404).json({ error: '문서를 찾을 수 없습니다.' });
      return;
    }
    if (doc.authorSub !== req.session.user.sub) {
      res.status(403).json({
        error: '접근 거부(403 Forbidden): 작성자 본인만 ML-KEM-768 비밀키로 복호화할 수 있습니다.',
      });
      return;
    }
    const keyBundle = getUserKeyById(doc.authorSub, doc.keyId, storePath);
    if (!keyBundle) {
      res.status(404).json({ error: '복호화에 필요한 사용자 PQC 키 버전을 찾을 수 없습니다.' });
      return;
    }
    try {
      const plaintext = decryptDocument(doc, keyBundle);
      res.json({
        documentId: doc.id,
        title: doc.title,
        keyId: doc.keyId,
        plaintext,
      });
    } catch (err) {
      res.status(500).json({ error: `복호화 실패: ${err.message}` });
    }
  });

  app.post('/api/benchmark', auth, (_req, res) => {
    try {
      const report = runCryptoBenchmark();
      res.json(report);
    } catch (err) {
      res.status(500).json({ error: `벤치마크 실행 실패: ${err.message}` });
    }
  });

  return { app, port, oidcConfig };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const { app, port } = createApp();
  app.listen(port, () => {
    console.log(`[Service B - QuantumVerify] listening on http://localhost:${port}`);
  });
}
