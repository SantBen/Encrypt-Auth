import path from 'node:path';
import { config } from '../shared/config.js';
import { createOidcClient } from '../shared/oidc.js';
import { createServiceBApp } from './app.js';

const PORT = Number(process.env.PORT_B || 3002);
const oidcClient = createOidcClient(config.clients.deploy);

const app = createServiceBApp({
  storePath: path.resolve(process.cwd(), 'data', 'deployments.json'),
  serviceAUrl: config.serviceAUrl,
  sessionSecret: config.sessionSecretDeploy,
  oidcClient,
  cookieName: config.clients.deploy.cookieName,
});

app.listen(PORT, () => {
  console.log(`[DeployBoard] listening on http://localhost:${PORT} (cookie: ${config.clients.deploy.cookieName})`);
});
