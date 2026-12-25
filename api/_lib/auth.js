import crypto from 'node:crypto';
import { ensureSchema, fromBytea, getSql } from './db.js';

export const MAX_META_CT_BYTES = 8 * 1024;
export const MAX_FILE_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB
export const CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB
export const MAX_CHUNKS = Math.ceil(MAX_FILE_BYTES / CHUNK_SIZE); // 320
export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;
export const MIN_ENC_CHUNK_BYTES = AES_GCM_IV_BYTES + AES_GCM_TAG_BYTES;
export const MAX_ENC_CHUNK_BYTES = CHUNK_SIZE + AES_GCM_IV_BYTES + AES_GCM_TAG_BYTES;
export const AUTH_TOKEN_BYTES = 32;
export const SERVER_PBKDF2_ITERS = 100_000;
export const VAULT_INACTIVITY_DAYS = 30;
export const VAULT_INACTIVITY_SECONDS = VAULT_INACTIVITY_DAYS * 24 * 60 * 60;

export const HEX64_RE = /^[0-9a-f]{64}$/;
export const FILE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const STRICT_B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

export function hashAuthToken(authTokenBuf, saltBuf) {
  return crypto.pbkdf2Sync(authTokenBuf, saltBuf, SERVER_PBKDF2_ITERS, 32, 'sha256');
}

export function safeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function decodeB64Strict(value, maxBytes, exactBytes = null) {
  if (typeof value !== 'string' || !value) {
    throw new Error('Missing base64 field');
  }
  if (value.length % 4 !== 0 || !STRICT_B64_RE.test(value)) {
    throw new Error('Invalid base64 encoding');
  }
  if (value.length > Math.ceil((maxBytes + 2) / 3) * 4 + 4) {
    throw new Error('Encoded field too large');
  }
  const raw = Buffer.from(value, 'base64');
  if (exactBytes !== null && raw.length !== exactBytes) {
    throw new Error('Unexpected field length');
  }
  if (raw.length > maxBytes) {
    throw new Error('Decoded field too large');
  }
  return raw;
}

export function parseOptionalLayer2(value) {
  if (value === undefined || value === null || value === '') return null;
  return decodeB64Strict(value, AUTH_TOKEN_BYTES, AUTH_TOKEN_BYTES);
}

export function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(payload));
}

export function requirePost(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'Method not allowed' });
    return false;
  }
  return true;
}

export function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (typeof req.body === 'string' && req.body.length > 0) {
    const parsed = JSON.parse(req.body);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  }
  throw new Error('Invalid JSON payload');
}

export async function verifyVaultAuth(vaultId, authTokenBuf, layer2TokenBuf = null) {
  await ensureSchema();
  const sql = getSql();
  const rows = await sql`
    SELECT auth_salt, auth_hash, version, layer2_salt, layer2_hash
    FROM vaults
    WHERE vault_id = ${vaultId}
    LIMIT 1
  `;
  if (!rows.length) {
    return { ok: false, status: 404, error: 'Vault not found' };
  }
  const row = rows[0];
  const salt = fromBytea(row.auth_salt);
  const storedHash = fromBytea(row.auth_hash);
  if (!safeEqual(hashAuthToken(authTokenBuf, salt), storedHash)) {
    return { ok: false, status: 401, error: 'Authentication failed' };
  }
  const l2Salt = fromBytea(row.layer2_salt);
  const l2Hash = fromBytea(row.layer2_hash);
  if (l2Salt && l2Hash) {
    if (!layer2TokenBuf) {
      return { ok: false, status: 401, error: 'Layer-2 key required' };
    }
    if (!safeEqual(hashAuthToken(layer2TokenBuf, l2Salt), l2Hash)) {
      return { ok: false, status: 401, error: 'Invalid Layer-2 key' };
    }
  }
  return { ok: true, status: 200, version: Number(row.version) };
}

export function handleError(res, route, err) {
  console.error(`[ZERO_KEY] Error in ${route}:`, err?.name || 'Error', err?.message || '');
  sendJson(res, 500, { error: 'Internal server error' });
}

export async function listVaultFiles(vaultId) {
  const sql = getSql();
  const rows = await sql`
    SELECT id, meta_iv, meta_ct, chunk_count
    FROM vault_files
    WHERE vault_id = ${vaultId}
  `;
  return rows.map((r) => ({
    id: r.id,
    meta_iv: fromBytea(r.meta_iv).toString('base64'),
    meta_ct: fromBytea(r.meta_ct).toString('base64'),
    chunk_count: Number(r.chunk_count),
  }));
}
