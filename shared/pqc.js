import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

function u8ToBase64(u8) {
  return Buffer.from(u8).toString('base64');
}

function base64ToU8(b64) {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/**
 * Generates a fresh PQC key bundle containing ML-KEM-768 (Module-LWE)
 * and ML-DSA-65 (Module-SIS) key pairs encoded as base64 strings.
 */
export function generatePqcKeyBundle() {
  const kemKeys = ml_kem768.keygen();
  const dsaKeys = ml_dsa65.keygen();

  return {
    keyId: `key-${crypto.randomBytes(4).toString('hex')}`,
    createdAt: new Date().toISOString(),
    kem: {
      algorithm: 'ML-KEM-768',
      standard: 'NIST FIPS 203 (Module-LWE)',
      publicKey: u8ToBase64(kemKeys.publicKey),
      secretKey: u8ToBase64(kemKeys.secretKey),
      publicKeyBytes: kemKeys.publicKey.length,
      secretKeyBytes: kemKeys.secretKey.length,
    },
    dsa: {
      algorithm: 'ML-DSA-65',
      standard: 'NIST FIPS 204 (Module-SIS)',
      publicKey: u8ToBase64(dsaKeys.publicKey),
      secretKey: u8ToBase64(dsaKeys.secretKey),
      publicKeyBytes: dsaKeys.publicKey.length,
      secretKeyBytes: dsaKeys.secretKey.length,
    },
  };
}

/**
 * Computes a deterministic SHA-256 digest over document metadata and ciphertext.
 */
export function computeDocumentDigest({ title, encryptedContent, authorSub, createdAt }) {
  const canonical = JSON.stringify([title, encryptedContent, authorSub, createdAt]);
  const buf = crypto.createHash('sha256').update(canonical, 'utf8').digest();
  return {
    bytes: new Uint8Array(buf),
    hex: buf.toString('hex'),
  };
}

/**
 * Encrypts plaintext via ML-KEM-768 key encapsulation + AES-256-GCM,
 * then signs the resulting SHA-256 digest with ML-DSA-65.
 * Never persists or returns plaintext in the stored document package.
 */
export function encryptAndSignDocument({ title, plaintext, authorSub, authorName, keyBundle }) {
  if (!title || typeof title !== 'string' || !title.trim()) {
    throw new Error('문서 제목이 필요합니다.');
  }
  if (!plaintext || typeof plaintext !== 'string' || !plaintext.trim()) {
    throw new Error('암호화할 문서 본문이 필요합니다.');
  }
  if (!keyBundle?.kem?.publicKey || !keyBundle?.dsa?.secretKey || !keyBundle?.dsa?.publicKey) {
    throw new Error('유효한 PQC 키 번들이 필요합니다.');
  }

  const normalizedTitle = title.trim();
  const kemPublicKey = base64ToU8(keyBundle.kem.publicKey);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPublicKey);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sharedSecret, iv);
  const encryptedBuf = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const encryptedContent = encryptedBuf.toString('base64');

  const createdAt = new Date().toISOString();
  const digest = computeDocumentDigest({
    title: normalizedTitle,
    encryptedContent,
    authorSub,
    createdAt,
  });

  const dsaSecretKey = base64ToU8(keyBundle.dsa.secretKey);
  const signature = ml_dsa65.sign(digest.bytes, dsaSecretKey);

  return {
    id: crypto.randomUUID(),
    title: normalizedTitle,
    authorSub,
    authorName: authorName || authorSub,
    keyId: keyBundle.keyId,
    createdAt,
    algorithm: 'ML-KEM-768 + AES-256-GCM + ML-DSA-65',
    kemCipherText: u8ToBase64(cipherText),
    kemCipherTextBytes: cipherText.length,
    encryptedContent,
    encryptedContentBytes: encryptedBuf.length,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    digestHex: digest.hex,
    signature: u8ToBase64(signature),
    signatureBytes: signature.length,
    dsaPublicKey: keyBundle.dsa.publicKey,
    dsaPublicKeyBytes: keyBundle.dsa.publicKeyBytes,
  };
}

/**
 * Verifies a document's ML-DSA-65 signature, optionally simulating a 1-byte tamper
 * on the title or ciphertext to demonstrate immediate integrity violation detection.
 */
export function verifyDocumentSignature(doc, { tamperMode = 'none' } = {}) {
  if (!['none', 'title', 'ciphertext'].includes(tamperMode)) {
    throw new Error(`지원하지 않는 위변조 모드입니다: ${tamperMode}`);
  }

  const originalDigest = computeDocumentDigest({
    title: doc.title,
    encryptedContent: doc.encryptedContent,
    authorSub: doc.authorSub,
    createdAt: doc.createdAt,
  });

  let testedTitle = doc.title;
  let testedEncryptedContent = doc.encryptedContent;

  if (tamperMode === 'title') {
    const lastChar = doc.title.slice(-1);
    testedTitle = `${doc.title.slice(0, -1)}${lastChar === '!' ? '?' : '!'}`;
  } else if (tamperMode === 'ciphertext') {
    const buf = Buffer.from(doc.encryptedContent, 'base64');
    if (buf.length === 0) {
      testedEncryptedContent = Buffer.from([0x01]).toString('base64');
    } else {
      buf[0] ^= 0x01;
      testedEncryptedContent = buf.toString('base64');
    }
  }

  const targetDigest = computeDocumentDigest({
    title: testedTitle,
    encryptedContent: testedEncryptedContent,
    authorSub: doc.authorSub,
    createdAt: doc.createdAt,
  });

  const signature = base64ToU8(doc.signature);
  const publicKey = base64ToU8(doc.dsaPublicKey);
  const valid = ml_dsa65.verify(signature, targetDigest.bytes, publicKey);

  return {
    valid,
    tampered: tamperMode !== 'none',
    tamperMode,
    testedTitle,
    digestHex: targetDigest.hex,
    originalDigestHex: originalDigest.hex,
    signatureBytes: signature.length,
    publicKeyBytes: publicKey.length,
  };
}

/**
 * Decapsulates the shared secret via ML-KEM-768 and decrypts AES-256-GCM ciphertext.
 */
export function decryptDocument(doc, keyBundle) {
  if (!keyBundle?.kem?.secretKey) {
    throw new Error('복호화에 필요한 ML-KEM-768 비밀키가 없습니다.');
  }
  const cipherText = base64ToU8(doc.kemCipherText);
  const secretKey = base64ToU8(keyBundle.kem.secretKey);
  const sharedSecret = ml_kem768.decapsulate(cipherText, secretKey);

  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    sharedSecret,
    Buffer.from(doc.iv, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(doc.authTag, 'base64'));
  const plainBuf = Buffer.concat([
    decipher.update(Buffer.from(doc.encryptedContent, 'base64')),
    decipher.final(),
  ]);
  return plainBuf.toString('utf8');
}

function roundMs(val) {
  return Math.round(val * 1000) / 1000;
}

function measureAvgMs(iterations, fn) {
  const start = performance.now();
  let lastResult;
  for (let i = 0; i < iterations; i += 1) {
    lastResult = fn();
  }
  const elapsed = performance.now() - start;
  return { avgMs: roundMs(elapsed / iterations), lastResult };
}

/**
 * Benchmarks RSA-2048, ML-KEM-768, ECDSA P-256, and ML-DSA-65 in the current Node runtime.
 */
export function runCryptoBenchmark() {
  const sampleSecret = crypto.randomBytes(32);
  const sampleDigest = crypto.createHash('sha256').update('PQC-SSO Benchmark Payload').digest();

  // 1. RSA-2048 (OAEP SHA-256)
  const rsaKeygen = measureAvgMs(3, () =>
    crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    }),
  );
  const rsaPubObj = crypto.createPublicKey({
    key: rsaKeygen.lastResult.publicKey,
    format: 'der',
    type: 'spki',
  });
  const rsaPrivObj = crypto.createPrivateKey({
    key: rsaKeygen.lastResult.privateKey,
    format: 'der',
    type: 'pkcs8',
  });
  const rsaEnc = measureAvgMs(5, () =>
    crypto.publicEncrypt(
      { key: rsaPubObj, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      sampleSecret,
    ),
  );
  const rsaDec = measureAvgMs(5, () =>
    crypto.privateDecrypt(
      { key: rsaPrivObj, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      rsaEnc.lastResult,
    ),
  );

  // 2. ML-KEM-768 (FIPS 203)
  const kemKeygen = measureAvgMs(10, () => ml_kem768.keygen());
  const kemEncap = measureAvgMs(10, () =>
    ml_kem768.encapsulate(kemKeygen.lastResult.publicKey),
  );
  const kemDecap = measureAvgMs(10, () =>
    ml_kem768.decapsulate(kemEncap.lastResult.cipherText, kemKeygen.lastResult.secretKey),
  );

  // 3. ECDSA P-256
  const ecdsaKeygen = measureAvgMs(10, () =>
    crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    }),
  );
  const ecPubObj = crypto.createPublicKey({
    key: ecdsaKeygen.lastResult.publicKey,
    format: 'der',
    type: 'spki',
  });
  const ecPrivObj = crypto.createPrivateKey({
    key: ecdsaKeygen.lastResult.privateKey,
    format: 'der',
    type: 'pkcs8',
  });
  const ecdsaSign = measureAvgMs(10, () => crypto.sign('sha256', sampleDigest, ecPrivObj));
  const ecdsaVerify = measureAvgMs(10, () =>
    crypto.verify('sha256', sampleDigest, ecPubObj, ecdsaSign.lastResult),
  );

  // 4. ML-DSA-65 (FIPS 204)
  const dsaKeygen = measureAvgMs(5, () => ml_dsa65.keygen());
  const dsaSign = measureAvgMs(5, () =>
    ml_dsa65.sign(sampleDigest, dsaKeygen.lastResult.secretKey),
  );
  const dsaVerify = measureAvgMs(5, () =>
    ml_dsa65.verify(dsaSign.lastResult, sampleDigest, dsaKeygen.lastResult.publicKey),
  );

  return {
    measuredAt: new Date().toISOString(),
    results: [
      {
        name: 'RSA-2048 (OAEP)',
        family: '소인수분해 기반 (고전)',
        category: 'KEM / 키 전달',
        quantumSafe: false,
        keygenMs: rsaKeygen.avgMs,
        op1Label: '암호화',
        op1Ms: rsaEnc.avgMs,
        op2Label: '복호화',
        op2Ms: rsaDec.avgMs,
        publicKeyBytes: rsaKeygen.lastResult.publicKey.length,
        secretKeyBytes: rsaKeygen.lastResult.privateKey.length,
        outputLabel: '암호문',
        outputBytes: rsaEnc.lastResult.length,
      },
      {
        name: 'ML-KEM-768',
        family: 'Module-LWE 격자 (PQC)',
        category: 'KEM / 키 전달',
        quantumSafe: true,
        keygenMs: kemKeygen.avgMs,
        op1Label: '캡슐화',
        op1Ms: kemEncap.avgMs,
        op2Label: '역캡슐화',
        op2Ms: kemDecap.avgMs,
        publicKeyBytes: kemKeygen.lastResult.publicKey.length,
        secretKeyBytes: kemKeygen.lastResult.secretKey.length,
        outputLabel: '암호문',
        outputBytes: kemEncap.lastResult.cipherText.length,
      },
      {
        name: 'ECDSA P-256',
        family: '타원곡선 이산로그 (고전)',
        category: '전자서명',
        quantumSafe: false,
        keygenMs: ecdsaKeygen.avgMs,
        op1Label: '서명',
        op1Ms: ecdsaSign.avgMs,
        op2Label: '검증',
        op2Ms: ecdsaVerify.avgMs,
        publicKeyBytes: ecdsaKeygen.lastResult.publicKey.length,
        secretKeyBytes: ecdsaKeygen.lastResult.privateKey.length,
        outputLabel: '서명',
        outputBytes: ecdsaSign.lastResult.length,
      },
      {
        name: 'ML-DSA-65',
        family: 'Module-SIS 격자 (PQC)',
        category: '전자서명',
        quantumSafe: true,
        keygenMs: dsaKeygen.avgMs,
        op1Label: '서명',
        op1Ms: dsaSign.avgMs,
        op2Label: '검증',
        op2Ms: dsaVerify.avgMs,
        publicKeyBytes: dsaKeygen.lastResult.publicKey.length,
        secretKeyBytes: dsaKeygen.lastResult.secretKey.length,
        outputLabel: '서명',
        outputBytes: dsaSign.lastResult.length,
      },
    ],
  };
}
