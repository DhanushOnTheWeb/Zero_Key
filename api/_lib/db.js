import { neon } from '@neondatabase/serverless';
import { VAULT_INACTIVITY_SECONDS } from './auth.js';
import { deletePrefix, vaultPrefix } from './b2.js';

let cachedSql = null;
let schemaReadyPromise = null;

export function getSql() {
  if (!cachedSql) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error('Missing DATABASE_URL environment variable');
    cachedSql = neon(url);
  }
  return cachedSql;
}

export function toByteaHex(buf) {
  return '\\x' + Buffer.from(buf).toString('hex');
}

export function fromBytea(val) {
  if (val == null) return null;
  if (Buffer.isBuffer(val)) return val;
  if (val instanceof Uint8Array) return Buffer.from(val);
  if (typeof val === 'string') {
    if (val.startsWith('\\x')) return Buffer.from(val.slice(2), 'hex');
    return Buffer.from(val, 'base64');
  }
  throw new Error('Unsupported BYTEA value');
}

export async function ensureSchema() {
  if (!schemaReadyPromise) {
    schemaReadyPromise = (async () => {
      const sql = getSql();
      await sql`
        CREATE TABLE IF NOT EXISTS vaults (
          vault_id TEXT PRIMARY KEY,
          auth_salt BYTEA NOT NULL,
          auth_hash BYTEA NOT NULL,
          version INTEGER NOT NULL DEFAULT 1,
          updated_at BIGINT NOT NULL,
          last_visited_at BIGINT NOT NULL,
          layer2_kdf_salt BYTEA,
          layer2_salt BYTEA,
          layer2_hash BYTEA
        )
      `;
      await sql`
        CREATE INDEX IF NOT EXISTS idx_vaults_last_visited ON vaults(last_visited_at)
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS vault_files (
          vault_id TEXT NOT NULL REFERENCES vaults(vault_id) ON DELETE CASCADE,
          id TEXT NOT NULL,
          meta_iv BYTEA NOT NULL,
          meta_ct BYTEA NOT NULL,
          chunk_count INTEGER NOT NULL,
          enc_bytes BIGINT NOT NULL,
          PRIMARY KEY (vault_id, id)
        )
      `;
      await sql`
        CREATE INDEX IF NOT EXISTS idx_vault_files_vid ON vault_files(vault_id)
      `;
    })().catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  await schemaReadyPromise;
}

export async function purgeExpiredVaults(limit = 50) {
  await ensureSchema();
  const sql = getSql();
  const cutoff = Math.floor(Date.now() / 1000) - VAULT_INACTIVITY_SECONDS;

  const expired = await sql`
    DELETE FROM vaults
    WHERE vault_id IN (
      SELECT vault_id FROM vaults
      WHERE last_visited_at < ${cutoff}
      LIMIT ${limit}
    )
    RETURNING vault_id
  `;

  let deletedObjects = 0;
  for (const row of expired) {
    try {
      deletedObjects += await deletePrefix(vaultPrefix(row.vault_id));
    } catch (err) {
      console.error('[ZERO_KEY] Failed deleting B2 objects for expired vault:', err?.name || 'Error');
    }
  }
  return { purgedVaults: expired.length, deletedObjects };
}
