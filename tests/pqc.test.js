import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  decryptDocument,
  encryptAndSignDocument,
  generatePqcKeyBundle,
  runCryptoBenchmark,
  verifyDocumentSignature,
} from '../shared/pqc.js';
import {
  addDocument,
  getDocumentById,
  getOrCreateUserKeys,
  getUserKeyById,
  rotateUserKeys,
} from '../shared/store.js';

describe('PQC Cryptography (ML-KEM-768 + AES-256-GCM + ML-DSA-65)', () => {
  it('generates valid NIST FIPS 203 & 204 key sizes', () => {
    const bundle = generatePqcKeyBundle();
    assert.match(bundle.keyId, /^key-[0-9a-f]{8}$/);
    assert.equal(bundle.kem.publicKeyBytes, 1184);
    assert.equal(bundle.kem.secretKeyBytes, 2400);
    assert.equal(bundle.dsa.publicKeyBytes, 1952);
    assert.equal(bundle.dsa.secretKeyBytes, 4032);
  });

  it('encrypts, signs, verifies, detects 1-byte tampering, and decrypts cleanly', () => {
    const bundle = generatePqcKeyBundle();
    const plaintext = '인천대학교 컴퓨터공학부 양자내성암호(ML-KEM-768 & ML-DSA-65) 기밀 테스트';

    const doc = encryptAndSignDocument({
      title: '기밀 테스트 문서',
      plaintext,
      authorSub: 'user-student1',
      authorName: '김인천',
      keyBundle: bundle,
    });

    assert.equal('plaintext' in doc, false);
    assert.equal(JSON.stringify(doc).includes(plaintext), false);
    assert.equal(doc.kemCipherTextBytes, 1088);
    assert.equal(doc.signatureBytes, 3309);

    const validRes = verifyDocumentSignature(doc, { tamperMode: 'none' });
    assert.equal(validRes.valid, true);
    assert.equal(validRes.tampered, false);

    const titleTamper = verifyDocumentSignature(doc, { tamperMode: 'title' });
    assert.equal(titleTamper.valid, false);
    assert.equal(titleTamper.tampered, true);
    assert.notEqual(titleTamper.digestHex, titleTamper.originalDigestHex);

    const ctTamper = verifyDocumentSignature(doc, { tamperMode: 'ciphertext' });
    assert.equal(ctTamper.valid, false);
    assert.equal(ctTamper.tampered, true);
    assert.notEqual(ctTamper.digestHex, ctTamper.originalDigestHex);

    const recovered = decryptDocument(doc, bundle);
    assert.equal(recovered, plaintext);
  });

  it('preserves verification and decryption across key rotation in store.js', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-store-'));
    const storePath = path.join(tmpDir, 'store.json');

    try {
      const k1 = getOrCreateUserKeys('sub-1', storePath);
      const doc1 = encryptAndSignDocument({
        title: '회전 전 문서',
        plaintext: 'Key v1 secret message',
        authorSub: 'sub-1',
        authorName: '김인천',
        keyBundle: k1,
      });
      addDocument(doc1, storePath);

      const k2 = rotateUserKeys('sub-1', storePath);
      assert.notEqual(k2.keyId, k1.keyId);

      const loadedDoc = getDocumentById(doc1.id, storePath);
      assert.equal(verifyDocumentSignature(loadedDoc).valid, true);

      const historicalKey = getUserKeyById('sub-1', loadedDoc.keyId, storePath);
      assert.equal(decryptDocument(loadedDoc, historicalKey), 'Key v1 secret message');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('runs classical vs PQC benchmark with all 4 algorithms', () => {
    const report = runCryptoBenchmark();
    assert.ok(report.measuredAt);
    assert.equal(report.results.length, 4);
    const names = report.results.map((r) => r.name);
    assert.deepEqual(names, [
      'RSA-2048 (OAEP)',
      'ML-KEM-768',
      'ECDSA P-256',
      'ML-DSA-65',
    ]);
    for (const item of report.results) {
      assert.ok(item.keygenMs >= 0);
      assert.ok(item.publicKeyBytes > 0);
      assert.ok(item.outputBytes > 0);
    }
  });
});
