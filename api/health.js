import { GetBucketCorsCommand, ListObjectsV2Command } from '@aws-sdk/client-s3';
import { sendJson } from './_lib/auth.js';
import { getB2 } from './_lib/b2.js';
import { ensureSchema, getSql } from './_lib/db.js';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return sendJson(res, 405, { error: 'Method not allowed' });
  }

  const requiredEnv = [
    'DATABASE_URL',
    'B2_ENDPOINT',
    'B2_REGION',
    'B2_BUCKET',
    'B2_KEY_ID',
    'B2_APP_KEY',
    'CRON_SECRET',
  ];
  const envStatus = {};
  for (const name of requiredEnv) {
    envStatus[name] = Boolean((process.env[name] || '').trim());
  }

  const report = {
    vercel: { ok: true, node: process.version },
    env: envStatus,
    neon: { ok: false },
    backblaze_b2: { ok: false, cors_ok: false },
  };

  // 1. Check Neon Postgres connectivity + schema
  try {
    await ensureSchema();
    const sql = getSql();
    const rows = await sql`
      SELECT
        (SELECT COUNT(*)::int FROM vaults) AS vaults,
        (SELECT COUNT(*)::int FROM vault_files) AS files
    `;
    report.neon = {
      ok: true,
      vaults: rows[0]?.vaults ?? 0,
      files: rows[0]?.files ?? 0,
    };
  } catch (err) {
    const safeMsg = String(err?.message || '').replace(/postgresql:\/\/\S+/gi, 'postgresql://***').slice(0, 140);
    report.neon = { ok: false, error: err?.name || 'Error', message: safeMsg };
  }

  // 2. Check Backblaze B2 connectivity + CORS rules
  try {
    const { client, bucket } = getB2();
    await client.send(new ListObjectsV2Command({ Bucket: bucket, MaxKeys: 1 }));
    report.backblaze_b2 = { ok: true, cors_ok: false, cors_rules: [] };

    try {
      const cors = await client.send(new GetBucketCorsCommand({ Bucket: bucket }));
      const rules = cors.CORSRules || [];
      const allowsPut = rules.some((r) =>
        (r.AllowedMethods || []).some((m) => m.toUpperCase() === 'PUT')
      );
      const allowsGet = rules.some((r) =>
        (r.AllowedMethods || []).some((m) => m.toUpperCase() === 'GET')
      );
      report.backblaze_b2.cors_ok = allowsPut && allowsGet;
      report.backblaze_b2.cors_rules = rules.map((r) => ({
        origins: r.AllowedOrigins || [],
        methods: r.AllowedMethods || [],
        headers: r.AllowedHeaders || [],
      }));
    } catch (corsErr) {
      report.backblaze_b2.cors_error = corsErr?.name || 'NoSuchCORSConfiguration';
    }
  } catch (err) {
    report.backblaze_b2 = {
      ok: false,
      cors_ok: false,
      error: err?.name || 'Error',
      message: String(err?.message || '').slice(0, 160),
    };
  }

  const allOk =
    Object.values(envStatus).every(Boolean) &&
    report.neon.ok &&
    report.backblaze_b2.ok &&
    report.backblaze_b2.cors_ok;

  return sendJson(res, allOk ? 200 : 503, { ok: allOk, ...report });
}
