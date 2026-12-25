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
import { signGetChunk } from '../../_lib/b2.js';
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
    const index = body.index;

    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }
    if (typeof fileId !== 'string' || !FILE_ID_RE.test(fileId)) {
      return sendJson(res, 400, { error: 'Invalid file id' });
    }
    if (!Number.isInteger(index) || index < 0) {
      return sendJson(res, 400, { error: 'Invalid chunk index' });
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

    const sql = getSql();
    const rows = await sql`
      SELECT chunk_count FROM vault_files WHERE vault_id = ${vaultId} AND id = ${fileId} LIMIT 1
    `;
    if (!rows.length) {
      return sendJson(res, 404, { error: 'File not found' });
    }
    if (index >= Number(rows[0].chunk_count)) {
      return sendJson(res, 400, { error: 'Chunk index out of range' });
    }

    const url = await signGetChunk(vaultId, fileId, index, 3600);
    return sendJson(res, 200, { url });
  } catch (err) {
    return handleError(res, '/api/file/chunk/sign', err);
  }
}
