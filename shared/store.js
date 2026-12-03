import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { generatePqcKeyBundle } from './pqc.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_STORE_PATH = path.resolve(__dirname, '..', 'data', 'store.json');

function resolveStorePath(storePath) {
  return storePath || process.env.STORE_PATH || DEFAULT_STORE_PATH;
}

function emptyStore() {
  return {
    users: {},
    documents: [],
  };
}

export function readStore(storePath) {
  const target = resolveStorePath(storePath);
  if (!fs.existsSync(target)) {
    return emptyStore();
  }
  const raw = fs.readFileSync(target, 'utf8');
  if (!raw.trim()) {
    return emptyStore();
  }
  const parsed = JSON.parse(raw);
  return {
    users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
    documents: Array.isArray(parsed.documents) ? parsed.documents : [],
  };
}

function writeStore(data, storePath) {
  const target = resolveStorePath(storePath);
  const dir = path.dirname(target);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(target)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpPath, target);
}

/**
 * Returns the user's active PQC key bundle, generating and persisting an initial
 * bundle on first access.
 */
export function getOrCreateUserKeys(sub, storePath) {
  const store = readStore(storePath);
  const entry = store.users[sub];
  if (entry?.activeKeyId && entry.keys?.[entry.activeKeyId]) {
    return entry.keys[entry.activeKeyId];
  }
  const bundle = generatePqcKeyBundle();
  store.users[sub] = {
    activeKeyId: bundle.keyId,
    keys: {
      ...(entry?.keys || {}),
      [bundle.keyId]: bundle,
    },
  };
  writeStore(store, storePath);
  return bundle;
}

/**
 * Generates a new versioned PQC key bundle for the user while keeping older key
 * versions so previously encrypted/signed documents remain verifiable & decryptable.
 */
export function rotateUserKeys(sub, storePath) {
  const store = readStore(storePath);
  const existing = store.users[sub] || { activeKeyId: null, keys: {} };
  const bundle = generatePqcKeyBundle();
  store.users[sub] = {
    activeKeyId: bundle.keyId,
    keys: {
      ...existing.keys,
      [bundle.keyId]: bundle,
    },
  };
  writeStore(store, storePath);
  return bundle;
}

export function getUserKeyById(sub, keyId, storePath) {
  const store = readStore(storePath);
  const entry = store.users[sub];
  if (!entry) return null;
  if (keyId && entry.keys?.[keyId]) {
    return entry.keys[keyId];
  }
  if (entry.activeKeyId && entry.keys?.[entry.activeKeyId]) {
    return entry.keys[entry.activeKeyId];
  }
  return null;
}

export function addDocument(doc, storePath) {
  const store = readStore(storePath);
  store.documents.unshift(doc);
  writeStore(store, storePath);
  return doc;
}

export function listDocuments(storePath) {
  return readStore(storePath).documents;
}

export function getDocumentById(id, storePath) {
  const docs = listDocuments(storePath);
  return docs.find((d) => d.id === id) || null;
}
