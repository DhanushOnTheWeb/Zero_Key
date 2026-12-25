import crypto from 'node:crypto';
import {
  AUTH_TOKEN_BYTES,
  HEX64_RE,
  decodeB64Strict,
  handleError,
  hashAuthToken,
  listVaultFiles,
  readJsonBody,
  requirePost,
  safeEqual,
  sendJson,
} from '../_lib/auth.js';
import { ensureSchema, fromBytea, getSql, purgeExpiredVaults, toByteaHex } from '../_lib/db.js';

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

    let authToken;
    try {
      authToken = decodeB64Strict(body.auth_token, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
    } catch {
      return sendJson(res, 400, { error: 'Invalid auth_token' });
    }

    await ensureSchema();
    // Clean up any expired vaults (>30 days inactive) before opening
    await purgeExpiredVaults(10);

    const now = Math.floor(Date.now() / 1000);
    const newSalt = crypto.randomBytes(16);
    const newHash = hashAuthToken(authToken, newSalt);
    const sql = getSql();

    await sql`
      INSERT INTO vaults (vault_id, auth_salt, auth_hash, version, updated_at, last_visited_at)
      VALUES (${vaultId}, ${toByteaHex(newSalt)}::bytea, ${toByteaHex(newHash)}::bytea, 1, ${now}, ${now})
      ON CONFLICT (vault_id) DO NOTHING
    `;

    const rows = await sql`
      SELECT auth_salt, auth_hash, version, layer2_kdf_salt, layer2_salt
      FROM vaults
      WHERE vault_id = ${vaultId}
      LIMIT 1
    `;
    const row = rows[0];
    const salt = fromBytea(row.auth_salt);
    const storedHash = fromBytea(row.auth_hash);
    const isNew = safeEqual(salt, newSalt);

    if (!isNew) {
      if (!safeEqual(hashAuthToken(authToken, salt), storedHash)) {
        return sendJson(res, 401, { error: 'Authentication failed' });
      }
      const l2KdfSalt = fromBytea(row.layer2_kdf_salt);
      const l2Salt = fromBytea(row.layer2_salt);
      if (l2Salt && l2KdfSalt) {
        return sendJson(res, 200, {
          layer2_required: true,
          layer2_kdf_salt: l2KdfSalt.toString('base64'),
        });
      }
      await sql`
        UPDATE vaults SET last_visited_at = ${now} WHERE vault_id = ${vaultId}
      `;
    }

    const files = await listVaultFiles(vaultId);
    return sendJson(res, 200, {
      layer2_required: false,
      version: Number(row.version),
      files,
    });
  } catch (err) {
    return handleError(res, '/api/vault/open', err);
  }
}
