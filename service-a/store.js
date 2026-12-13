import fs from 'node:fs';
import path from 'node:path';

export function createVaultStore(filePath) {
  function ensureData() {
    if (!fs.existsSync(filePath)) {
      return { kekVersions: {}, items: [], shares: [] };
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      kekVersions: parsed.kekVersions || {},
      items: Array.isArray(parsed.items)
        ? parsed.items
        : Array.isArray(parsed.secrets)
          ? parsed.secrets
          : [],
      shares: Array.isArray(parsed.shares) ? parsed.shares : [],
    };
  }

  function write(data) {
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${filePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmpPath, filePath);
  }

  function read() {
    return ensureData();
  }

  function getKekVersion(ownerSub) {
    const data = ensureData();
    return data.kekVersions[ownerSub] || 1;
  }

  function bumpKekVersion(ownerSub) {
    const data = ensureData();
    const next = (data.kekVersions[ownerSub] || 1) + 1;
    data.kekVersions[ownerSub] = next;
    write(data);
    return next;
  }

  return { read, write, getKekVersion, bumpKekVersion };
}
