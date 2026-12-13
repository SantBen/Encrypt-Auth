import fs from 'node:fs';
import path from 'node:path';

export function createDeployStore(filePath) {
  function read() {
    if (!fs.existsSync(filePath)) {
      return { releases: [] };
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      releases: Array.isArray(parsed.releases) ? parsed.releases : [],
    };
  }

  function write(data) {
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${filePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmpPath, filePath);
  }

  return { read, write };
}
