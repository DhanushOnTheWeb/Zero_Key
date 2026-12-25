import {
  AUTH_TOKEN_BYTES,
  HEX64_RE,
  decodeB64Strict,
  handleError,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../../_lib/auth.js';
import { getSql } from '../../_lib/db.js';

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

    let authToken, curL2Token;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      curL2Token = decodeB64Strict(body.current_layer2_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
    } catch {
      return sendJson(res, 400, { error: 'Invalid auth tokens' });
    }

    const auth = await verifyVaultAuth(vaultId, authToken, curL2Token);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }

    const now = Math.floor(Date.now() / 1000);
    const sql = getSql();
    await sql`
      UPDATE vaults
      SET layer2_kdf_salt = NULL, layer2_salt = NULL, layer2_hash = NULL, updated_at = ${now}
      WHERE vault_id = ${vaultId}
    `;

    return sendJson(res, 200, { status: 'disabled' });
  } catch (err) {
    return handleError(res, '/api/vault/layer2/disable', err);
  }
}
