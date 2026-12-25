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
} from '../../_lib/auth.js';
import { deletePrefix, filePrefix } from '../../_lib/b2.js';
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
    const fileId = body.id;
    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }
    if (typeof fileId !== 'string' || !FILE_ID_RE.test(fileId)) {
      return sendJson(res, 400, { error: 'Invalid file id' });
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

    // Refuse to abort/delete a file that is already committed in DB
    const sql = getSql();
    const existing = await sql`
      SELECT 1 FROM vault_files WHERE vault_id = ${vaultId} AND id = ${fileId} LIMIT 1
    `;
    if (existing.length) {
      return sendJson(res, 409, { error: 'File already committed; use delete instead' });
    }

    await deletePrefix(filePrefix(vaultId, fileId));
    return sendJson(res, 200, { status: 'aborted' });
  } catch (err) {
    return handleError(res, '/api/file/upload/abort', err);
  }
}
