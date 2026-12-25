import {
  AUTH_TOKEN_BYTES,
  FILE_ID_RE,
  HEX64_RE,
  decodeB64Strict,
  handleError,
  parseOptionalLayer2,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../_lib/auth.js';
import { deletePrefix, filePrefix } from '../_lib/b2.js';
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
    const fileId = body.id;
    const expectedVersion = body.expected_version;

    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }
    if (typeof fileId !== 'string' || !FILE_ID_RE.test(fileId)) {
      return sendJson(res, 400, { error: 'Invalid file id' });
    }
    if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
      return sendJson(res, 400, { error: 'Invalid expected_version' });
    }

    let authToken, l2Token;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      l2Token = parseOptionalLayer2(body.layer2_token);
    } catch {
      return sendJson(res, 400, { error: 'Invalid auth tokens' });
    }

    const auth = await verifyVaultAuth(vaultId, authToken, l2Token);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }

    const now = Math.floor(Date.now() / 1000);
    const sql = getSql();
    const result = await sql`
      WITH bumped AS (
        UPDATE vaults
        SET version = version + 1, updated_at = ${now}
        WHERE vault_id = ${vaultId} AND version = ${expectedVersion}
        RETURNING version
      ), removed AS (
        DELETE FROM vault_files
        WHERE vault_id = ${vaultId} AND id = ${fileId} AND EXISTS (SELECT 1 FROM bumped)
        RETURNING id
      )
      SELECT version FROM bumped
    `;

    if (!result.length) {
      return sendJson(res, 409, { error: 'Vault modified in another tab; reload and retry' });
    }

    try {
      await deletePrefix(filePrefix(vaultId, fileId));
    } catch (err) {
      console.error('[ZERO_KEY] Warning: failed deleting B2 prefix:', err?.name || 'Error');
    }

    return sendJson(res, 200, { status: 'deleted', version: Number(result[0].version) });
  } catch (err) {
    return handleError(res, '/api/file/delete', err);
  }
}
