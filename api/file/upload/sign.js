import {
  AUTH_TOKEN_BYTES,
  FILE_ID_RE,
  HEX64_RE,
  MAX_CHUNKS,
  decodeB64Strict,
  handleError,
  parseOptionalLayer2,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../../_lib/auth.js';
import { signPutChunk } from '../../_lib/b2.js';

const MAX_BATCH = 32;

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
    const indices = body.indices;

    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }
    if (typeof fileId !== 'string' || !FILE_ID_RE.test(fileId)) {
      return sendJson(res, 400, { error: 'Invalid file id' });
    }
    if (!Array.isArray(indices) || indices.length < 1 || indices.length > MAX_BATCH) {
      return sendJson(res, 400, { error: 'Invalid chunk indices batch' });
    }
    for (const idx of indices) {
      if (!Number.isInteger(idx) || idx < 0 || idx >= MAX_CHUNKS) {
        return sendJson(res, 400, { error: 'Chunk index out of range' });
      }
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

    const urls = {};
    for (const idx of indices) {
      urls[idx] = await signPutChunk(vaultId, fileId, idx, 3600);
    }

    return sendJson(res, 200, { urls });
  } catch (err) {
    return handleError(res, '/api/file/upload/sign', err);
  }
}
