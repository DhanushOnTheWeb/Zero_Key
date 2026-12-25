import crypto from 'node:crypto';
import {
  AUTH_TOKEN_BYTES,
  HEX64_RE,
  decodeB64Strict,
  handleError,
  hashAuthToken,
  parseOptionalLayer2,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../../_lib/auth.js';
import { getSql, toByteaHex } from '../../_lib/db.js';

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

    let authToken, kdfSalt, newL2Token, curL2Token;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      kdfSalt = decodeB64Strict(body.layer2_kdf_salt, 16, 16);
      newL2Token = decodeB64Strict(body.layer2_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      curL2Token = parseOptionalLayer2(body.current_layer2_token);
    } catch {
      return sendJson(res, 400, { error: 'Invalid Layer-2 payload' });
    }

    const auth = await verifyVaultAuth(vaultId, authToken, curL2Token);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }

    const now = Math.floor(Date.now() / 1000);
    const serverSalt = crypto.randomBytes(16);
    const serverHash = hashAuthToken(newL2Token, serverSalt);
    const sql = getSql();
    await sql`
      UPDATE vaults
      SET
        layer2_kdf_salt = ${toByteaHex(kdfSalt)}::bytea,
        layer2_salt = ${toByteaHex(serverSalt)}::bytea,
        layer2_hash = ${toByteaHex(serverHash)}::bytea,
        updated_at = ${now}
      WHERE vault_id = ${vaultId}
    `;

    return sendJson(res, 200, { status: 'enabled' });
  } catch (err) {
    return handleError(res, '/api/vault/layer2/set', err);
  }
}
