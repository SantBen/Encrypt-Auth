import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function deriveKek(masterKey, ownerSub, kekVersion) {
  if (!masterKey || !ownerSub) {
    throw new Error('masterKey and ownerSub are required for KEK derivation');
  }
  const salt = Buffer.from(`secret-vault:kek:${ownerSub}:v${kekVersion}`, 'utf8');
  const info = Buffer.from('AES-256-GCM-DEK-WRAP', 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(masterKey, 'utf8'), salt, info, 32));
}

function wrapDek(dek, kek) {
  const dekIv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, dekIv);
  const wrappedDek = Buffer.concat([cipher.update(dek), cipher.final()]);
  const dekAuthTag = cipher.getAuthTag();
  return {
    wrappedDek: wrappedDek.toString('base64'),
    dekIv: dekIv.toString('base64'),
    dekAuthTag: dekAuthTag.toString('base64'),
  };
}

function unwrapDek(wrappedDekB64, dekIvB64, dekAuthTagB64, kek) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    kek,
    Buffer.from(dekIvB64, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(dekAuthTagB64, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(wrappedDekB64, 'base64')),
    decipher.final(),
  ]);
}

export function encryptSecret(plaintext, masterKey, ownerSub, kekVersion = 1) {
  const dek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(String(plaintext), 'utf8')),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  const kek = deriveKek(masterKey, ownerSub, kekVersion);
  const wrapped = wrapDek(dek, kek);

  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    authTag: authTag.toString('base64'),
    wrappedDek: wrapped.wrappedDek,
    dekIv: wrapped.dekIv,
    dekAuthTag: wrapped.dekAuthTag,
    kekVersion,
  };
}

export function decryptSecret(cryptoBlob, masterKey, ownerSub) {
  const kek = deriveKek(masterKey, ownerSub, cryptoBlob.kekVersion);
  const dek = unwrapDek(
    cryptoBlob.wrappedDek,
    cryptoBlob.dekIv,
    cryptoBlob.dekAuthTag,
    kek,
  );
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    dek,
    Buffer.from(cryptoBlob.iv, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(cryptoBlob.authTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(cryptoBlob.ciphertext, 'base64')),
    decipher.final(),
  ]);
  return plaintext.toString('utf8');
}

export function rotateWrappedDek(cryptoBlob, masterKey, ownerSub, newKekVersion) {
  const oldKek = deriveKek(masterKey, ownerSub, cryptoBlob.kekVersion);
  const dek = unwrapDek(
    cryptoBlob.wrappedDek,
    cryptoBlob.dekIv,
    cryptoBlob.dekAuthTag,
    oldKek,
  );
  const newKek = deriveKek(masterKey, ownerSub, newKekVersion);
  const wrapped = wrapDek(dek, newKek);
  return {
    ...cryptoBlob,
    wrappedDek: wrapped.wrappedDek,
    dekIv: wrapped.dekIv,
    dekAuthTag: wrapped.dekAuthTag,
    kekVersion: newKekVersion,
  };
}

export function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

export function normalizeShareKey(shareKey) {
  return String(shareKey || '').trim().toUpperCase();
}

export function generateShareKey() {
  const hex = crypto.randomBytes(8).toString('hex').toUpperCase();
  return `SV-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

export function hashShareKey(shareKey) {
  return sha256Hex(`share-key:${normalizeShareKey(shareKey)}`);
}

function deriveShareEncryptionKey(shareKey, shareId) {
  const normalized = normalizeShareKey(shareKey);
  const salt = Buffer.from(`secret-vault:share:${shareId}`, 'utf8');
  const info = Buffer.from('AES-256-GCM-ONETIME-SHARE', 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(normalized, 'utf8'), salt, info, 32));
}

export function encryptWithShareKey(plaintext, shareKey, shareId) {
  const key = deriveShareEncryptionKey(shareKey, shareId);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(String(plaintext), 'utf8')),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    authTag: authTag.toString('base64'),
  };
}

export function decryptWithShareKey(shareCrypto, shareKey, shareId) {
  const key = deriveShareEncryptionKey(shareKey, shareId);
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(shareCrypto.iv, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(shareCrypto.authTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(shareCrypto.ciphertext, 'base64')),
    decipher.final(),
  ]);
  return plaintext.toString('utf8');
}

export function loadOrCreateSigningKeypair(keyFilePath) {
  if (fs.existsSync(keyFilePath)) {
    const parsed = JSON.parse(fs.readFileSync(keyFilePath, 'utf8'));
    if (parsed.privateKeyPem && parsed.publicKeyPem && parsed.keyFingerprint) {
      return parsed;
    }
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const keyFingerprint = sha256Hex(publicKeyPem).slice(0, 16);

  const dir = path.dirname(keyFilePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${keyFilePath}.tmp`;
  const payload = { privateKeyPem, publicKeyPem, keyFingerprint };
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), 'utf8');
  fs.renameSync(tmpPath, keyFilePath);

  return payload;
}

function sortDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortDeep);
  }
  if (value !== null && typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = sortDeep(value[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalJson(obj) {
  return JSON.stringify(sortDeep(obj));
}

export function signPayload(obj, privateKeyPem) {
  const data = Buffer.from(canonicalJson(obj), 'utf8');
  const sig = crypto.sign(null, data, privateKeyPem);
  return sig.toString('base64');
}

export function verifyPayload(obj, signatureBase64, publicKeyPem) {
  try {
    const data = Buffer.from(canonicalJson(obj), 'utf8');
    const sig = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, data, publicKeyPem, sig);
  } catch {
    return false;
  }
}
