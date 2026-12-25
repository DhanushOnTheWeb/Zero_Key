import {
  AUTH_TOKEN_BYTES,
  HEX64_RE,
  decodeB64Strict,
  handleError,
  listVaultFiles,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../_lib/auth.js';
import { getSql } from '../_lib/db.js';

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;
  try {
    let body;
    try {
      body = readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid JSON payload' });
    }

    const vaultId = body.vault_id;
    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }

    let authToken, l2Token;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      l2Token = decodeB64Strict(body.layer2_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
    } catch {
      return sendJson(res, 400, { error: 'Invalid auth tokens' });
    }

    const auth = await verifyVaultAuth(vaultId, authToken, l2Token);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }

    const now = Math.floor(Date.now() / 1000);
    const sql = getSql();
    await sql`UPDATE vaults SET last_visited_at = ${now} WHERE vault_id = ${vaultId}`;
    const files = await listVaultFiles(vaultId);

    return sendJson(res, 200, { version: auth.version, files });
  } catch (err) {
    return handleError(res, '/api/vault/unlock-layer2', err);
  }
}
