import fs from 'node:fs';
import path from 'node:path';

export function loadEnv(envPath = path.resolve(process.cwd(), '.env')) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadEnv();

const keycloakUrl = (process.env.KEYCLOAK_URL || 'http://localhost:8080').replace(/\/$/, '');
const realm = process.env.KEYCLOAK_REALM || 'secret-sso';
const serviceAUrl = (process.env.SERVICE_A_URL || 'http://localhost:3001').replace(/\/$/, '');
const serviceBUrl = (process.env.SERVICE_B_URL || 'http://localhost:3002').replace(/\/$/, '');

export const config = {
  keycloakUrl,
  realm,
  serviceAUrl,
  serviceBUrl,
  vaultMasterKey: process.env.VAULT_MASTER_KEY || 'change-me-32-byte-secret-for-dev',
  sessionSecretVault: process.env.SESSION_SECRET_VAULT || 'vault-session-secret',
  sessionSecretDeploy: process.env.SESSION_SECRET_DEPLOY || 'deploy-session-secret',
  clients: {
    vault: {
      keycloakUrl,
      realm,
      clientId: process.env.VAULT_CLIENT_ID || 'secret-vault',
      clientSecret: process.env.VAULT_CLIENT_SECRET || 'secret-vault-client-secret',
      redirectUri: `${serviceAUrl}/callback`,
      postLogoutRedirectUri: `${serviceAUrl}/logged-out`,
      cookieName: 'sid.vault',
    },
    deploy: {
      keycloakUrl,
      realm,
      clientId: process.env.DEPLOY_CLIENT_ID || 'deploy-board',
      clientSecret: process.env.DEPLOY_CLIENT_SECRET || 'deploy-board-client-secret',
      redirectUri: `${serviceBUrl}/callback`,
      postLogoutRedirectUri: `${serviceBUrl}/logged-out`,
      cookieName: 'sid.deploy',
    },
  },
};
