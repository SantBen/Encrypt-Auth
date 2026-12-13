import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  deriveKek,
  encryptSecret,
  decryptSecret,
  rotateWrappedDek,
  loadOrCreateSigningKeypair,
  canonicalJson,
  signPayload,
  verifyPayload,
  sha256Hex,
  generateShareKey,
  hashShareKey,
  encryptWithShareKey,
  decryptWithShareKey,
} from '../shared/crypto.js';

const MASTER_KEY = 'unit-test-master-key-32-bytes-minimum';

test('encryptSecret and decryptSecret round-trip without leaking plaintext', () => {
  const plaintext = 'sk_live_super_secret_token_987654321';
  const blob = encryptSecret(plaintext, MASTER_KEY, 'user-alice', 1);

  assert.equal(blob.alg, 'AES-256-GCM');
  assert.equal(blob.kekVersion, 1);
  assert.equal(JSON.stringify(blob).includes(plaintext), false);

  const decrypted = decryptSecret(blob, MASTER_KEY, 'user-alice');
  assert.equal(decrypted, plaintext);
});

test('decryptSecret fails with wrong ownerSub or wrong masterKey', () => {
  const blob = encryptSecret('db-password-xyz', MASTER_KEY, 'user-alice', 1);

  assert.throws(() => decryptSecret(blob, MASTER_KEY, 'user-bob'));
  assert.throws(() => decryptSecret(blob, 'wrong-master-key-value', 'user-alice'));
});

test('decryptSecret fails on 1-byte tamper in ciphertext or wrappedDek', () => {
  const blob = encryptSecret('jwt-signing-secret-123', MASTER_KEY, 'user-alice', 1);

  const ctBuf = Buffer.from(blob.ciphertext, 'base64');
  ctBuf[0] ^= 0x01;
  const tamperedCt = { ...blob, ciphertext: ctBuf.toString('base64') };
  assert.throws(() => decryptSecret(tamperedCt, MASTER_KEY, 'user-alice'));

  const dekBuf = Buffer.from(blob.wrappedDek, 'base64');
  dekBuf[0] ^= 0x01;
  const tamperedDek = { ...blob, wrappedDek: dekBuf.toString('base64') };
  assert.throws(() => decryptSecret(tamperedDek, MASTER_KEY, 'user-alice'));
});

test('rotateWrappedDek bumps kekVersion, preserves ciphertext, and still decrypts', () => {
  const plaintext = 'stripe-webhook-secret-42';
  const v1 = encryptSecret(plaintext, MASTER_KEY, 'user-alice', 1);
  const v2 = rotateWrappedDek(v1, MASTER_KEY, 'user-alice', 2);

  assert.equal(v2.kekVersion, 2);
  assert.equal(v2.ciphertext, v1.ciphertext);
  assert.equal(v2.iv, v1.iv);
  assert.equal(v2.authTag, v1.authTag);
  assert.notEqual(v2.wrappedDek, v1.wrappedDek);

  assert.equal(decryptSecret(v2, MASTER_KEY, 'user-alice'), plaintext);
});

test('deriveKek returns 32-byte deterministic buffer per (ownerSub, kekVersion)', () => {
  const k1 = deriveKek(MASTER_KEY, 'user-alice', 1);
  const k1Again = deriveKek(MASTER_KEY, 'user-alice', 1);
  const k2 = deriveKek(MASTER_KEY, 'user-alice', 2);
  const kBob = deriveKek(MASTER_KEY, 'user-bob', 1);

  assert.equal(k1.length, 32);
  assert.deepEqual(k1, k1Again);
  assert.notDeepEqual(k1, k2);
  assert.notDeepEqual(k1, kBob);
});

test('Ed25519 signPayload and verifyPayload handle canonical key ordering and detect 1-byte tamper', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-keys-'));
  const keyFile = path.join(tmpDir, 'vault-keys.json');
  try {
    const kp1 = loadOrCreateSigningKeypair(keyFile);
    const kp2 = loadOrCreateSigningKeypair(keyFile);
    assert.equal(kp1.publicKeyPem, kp2.publicKeyPem);
    assert.equal(kp1.keyFingerprint, kp2.keyFingerprint);

    const payloadA = { z: 1, nested: { b: 'two', a: 'one' }, a: 'hello' };
    const payloadB = { a: 'hello', z: 1, nested: { a: 'one', b: 'two' } };
    assert.equal(canonicalJson(payloadA), canonicalJson(payloadB));

    const sig = signPayload(payloadA, kp1.privateKeyPem);
    assert.equal(verifyPayload(payloadB, sig, kp1.publicKeyPem), true);

    const tamperedPayload = { ...payloadB, z: 2 };
    assert.equal(verifyPayload(tamperedPayload, sig, kp1.publicKeyPem), false);

    const sigBuf = Buffer.from(sig, 'base64');
    sigBuf[0] ^= 0x01;
    assert.equal(verifyPayload(payloadB, sigBuf.toString('base64'), kp1.publicKeyPem), false);

    assert.equal(sha256Hex('abc').length, 64);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


test('One-time share key generation, hashing, AES-256-GCM encryption/decryption, and wrong-key rejection', () => {
  const key = generateShareKey();
  assert.match(key, /^SV-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  assert.equal(hashShareKey(key), hashShareKey(key.toLowerCase()));

  const plaintext = '프로젝트 회의실 비밀번호는 4920# 입니다.';
  const blob = encryptWithShareKey(plaintext, key, 'shr_001');
  assert.equal(JSON.stringify(blob).includes(plaintext), false);
  assert.equal(decryptWithShareKey(blob, key, 'shr_001'), plaintext);
  assert.equal(decryptWithShareKey(blob, key.toLowerCase(), 'shr_001'), plaintext);

  const otherKey = generateShareKey();
  assert.throws(() => decryptWithShareKey(blob, otherKey, 'shr_001'));
  assert.throws(() => decryptWithShareKey(blob, key, 'shr_wrong'));
});
