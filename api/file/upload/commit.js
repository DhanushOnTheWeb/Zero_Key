import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  AUTH_TOKEN_BYTES,
  FILE_ID_RE,
  HEX64_RE,
  MAX_CHUNKS,
  MAX_ENC_CHUNK_BYTES,
  MAX_META_CT_BYTES,
  MIN_ENC_CHUNK_BYTES,
  decodeB64Strict,
  handleError,
  parseOptionalLayer2,
  readJsonBody,
  requirePost,
  sendJson,
  verifyVaultAuth,
} from '../../_lib/auth.js';
import { chunkKey, filePrefix, listPrefix } from '../../_lib/b2.js';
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
    const fileId = body.id;
    const expectedVersion = body.expected_version;
    const chunkCount = body.chunk_count;

    if (typeof vaultId !== 'string' || !HEX64_RE.test(vaultId)) {
      return sendJson(res, 400, { error: 'Invalid vault_id' });
    }
    if (typeof fileId !== 'string' || !FILE_ID_RE.test(fileId)) {
      return sendJson(res, 400, { error: 'Invalid file id' });
    }
    if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
      return sendJson(res, 400, { error: 'Invalid expected_version' });
    }
    if (!Number.isInteger(chunkCount) || chunkCount < 1 || chunkCount > MAX_CHUNKS) {
      return sendJson(res, 400, { error: 'Invalid chunk_count' });
    }

    let authToken, l2Token, metaIv, metaCt;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
      l2Token = parseOptionalLayer2(body.layer2_token);
      metaIv = decodeB64Strict(body.meta_iv, AES_GCM_IV_BYTES, AES_GCM_IV_BYTES);
      metaCt = decodeB64Strict(body.meta_ct, MAX_META_CT_BYTES);
    } catch {
      return sendJson(res, 400, { error: 'Invalid commit fields' });
    }
    if (metaCt.length < AES_GCM_TAG_BYTES) {
      return sendJson(res, 400, { error: 'Invalid encrypted metadata' });
    }

    const auth = await verifyVaultAuth(vaultId, authToken, l2Token);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }

    // Verify all chunks exist in Backblaze B2 and have valid encrypted sizes
    const objects = await listPrefix(filePrefix(vaultId, fileId));
    const sizeMap = new Map(objects.map((o) => [o.Key, o.Size]));
    let encBytes = 0;

    for (let i = 0; i < chunkCount; i++) {
      const k = chunkKey(vaultId, fileId, i);
      if (!sizeMap.has(k)) {
        return sendJson(res, 400, { error: `Missing chunk ${i} in storage` });
      }
      const sz = sizeMap.get(k);
      if (sz < MIN_ENC_CHUNK_BYTES || sz > MAX_ENC_CHUNK_BYTES) {
        return sendJson(res, 400, { error: `Invalid chunk size at index ${i}` });
      }
      encBytes += sz;
    }

    const now = Math.floor(Date.now() / 1000);
    const sql = getSql();
    // Atomic version bump + insert via CTE
    const result = await sql`
      WITH bumped AS (
        UPDATE vaults
        SET version = version + 1, updated_at = ${now}
        WHERE vault_id = ${vaultId}
          AND version = ${expectedVersion}
          AND NOT EXISTS (
            SELECT 1 FROM vault_files WHERE vault_id = ${vaultId} AND id = ${fileId}
          )
        RETURNING version
      ), inserted AS (
        INSERT INTO vault_files (vault_id, id, meta_iv, meta_ct, chunk_count, enc_bytes)
        SELECT ${vaultId}, ${fileId}, ${toByteaHex(metaIv)}::bytea, ${toByteaHex(metaCt)}::bytea, ${chunkCount}, ${encBytes}
        FROM bumped
        RETURNING id
      )
      SELECT version FROM bumped
    `;

    if (!result.length) {
      return sendJson(res, 409, { error: 'Vault modified in another tab or duplicate file ID; reload and retry' });
    }

    return sendJson(res, 200, { status: 'saved', version: Number(result[0].version) });
  } catch (err) {
    return handleError(res, '/api/file/upload/commit', err);
  }
}
