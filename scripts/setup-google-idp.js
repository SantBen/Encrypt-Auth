import fs from 'node:fs';
import path from 'node:path';

function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadDotEnv(path.resolve(process.cwd(), '.env'));

const KEYCLOAK_URL = (process.env.KEYCLOAK_URL || 'http://localhost:8080').replace(/\/$/, '');
const KEYCLOAK_REALM = process.env.KEYCLOAK_REALM || 'secret-sso';
const KEYCLOAK_ADMIN = process.env.KEYCLOAK_ADMIN || 'admin';
const KEYCLOAK_ADMIN_PASSWORD = process.env.KEYCLOAK_ADMIN_PASSWORD || 'admin';
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || '').trim();

if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
  console.error('[setup:google] Missing GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET in .env');
  console.error('Copy .env.example to .env, fill in your Google OAuth credentials, and re-run: npm run setup:google');
  process.exit(1);
}

async function getAdminToken() {
  const tokenUrl = `${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`;
  const body = new URLSearchParams({
    grant_type: 'password',
    client_id: 'admin-cli',
    username: KEYCLOAK_ADMIN,
    password: KEYCLOAK_ADMIN_PASSWORD,
  });

  const res = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Failed to obtain Keycloak admin token (${res.status}): ${text}`);
  }
  const data = await res.json();
  return data.access_token;
}

async function upsertGoogleIdp(token) {
  const base = `${KEYCLOAK_URL}/admin/realms/${encodeURIComponent(KEYCLOAK_REALM)}/identity-provider/instances`;
  const payload = {
    alias: 'google',
    displayName: 'Google',
    providerId: 'google',
    enabled: true,
    trustEmail: true,
    storeToken: false,
    addReadTokenRoleOnCreate: false,
    authenticateByDefault: false,
    linkOnly: false,
    firstBrokerLoginFlowAlias: 'first broker login',
    config: {
      clientId: GOOGLE_CLIENT_ID,
      clientSecret: GOOGLE_CLIENT_SECRET,
      defaultScope: 'openid profile email',
      prompt: 'select_account',
      useJwksUrl: 'true',
      syncMode: 'IMPORT',
    },
  };

  const checkRes = await fetch(`${base}/google`, {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (checkRes.status === 200) {
    const updateRes = await fetch(`${base}/google`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    if (!updateRes.ok) {
      throw new Error(`Failed to update Google IdP (${updateRes.status}): ${await updateRes.text()}`);
    }
    console.log(`[setup:google] Updated Google IdP in realm '${KEYCLOAK_REALM}' (prompt=select_account).`);
    return;
  }

  if (checkRes.status !== 404) {
    throw new Error(`Unexpected response checking Google IdP (${checkRes.status}): ${await checkRes.text()}`);
  }

  const createRes = await fetch(base, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });
  if (!createRes.ok) {
    throw new Error(`Failed to create Google IdP (${createRes.status}): ${await createRes.text()}`);
  }
  console.log(`[setup:google] Created Google IdP in realm '${KEYCLOAK_REALM}' (prompt=select_account).`);
}

try {
  const token = await getAdminToken();
  await upsertGoogleIdp(token);
  console.log(`[setup:google] Redirect URI expected by Google Cloud Console:`);
  console.log(`  ${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/broker/google/endpoint`);
} catch (err) {
  console.error(`[setup:google] Error: ${err.message}`);
  process.exit(1);
}
