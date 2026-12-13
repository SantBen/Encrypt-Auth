import path from 'node:path';
import { config } from '../shared/config.js';
import { createOidcClient } from '../shared/oidc.js';
import { createServiceAApp } from './app.js';

const PORT = Number(process.env.PORT_A || 3001);
const oidcClient = createOidcClient(config.clients.vault);

const app = createServiceAApp({
  storePath: path.resolve(process.cwd(), 'data', 'vault.json'),
  keyFilePath: path.resolve(process.cwd(), 'data', 'vault-keys.json'),
  masterKey: config.vaultMasterKey,
  sessionSecret: config.sessionSecretVault,
  oidcClient,
  cookieName: config.clients.vault.cookieName,
  peerServiceUrl: config.serviceBUrl,
});

app.listen(PORT, () => {
  console.log(`[SecretVault] listening on http://localhost:${PORT} (cookie: ${config.clients.vault.cookieName})`);
});
