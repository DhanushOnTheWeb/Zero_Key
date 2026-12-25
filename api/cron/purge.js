import { handleError, safeEqual, sendJson } from '../_lib/auth.js';
import { purgeExpiredVaults } from '../_lib/db.js';

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return sendJson(res, 405, { error: 'Method not allowed' });
  }
  try {
    const secret = process.env.CRON_SECRET || '';
    if (!secret) {
      return sendJson(res, 503, { error: 'CRON_SECRET not configured' });
    }
    const authHeader = req.headers.authorization || '';
    const expected = Buffer.from(`Bearer ${secret}`, 'utf8');
    const actual = Buffer.from(authHeader, 'utf8');
    if (!safeEqual(actual, expected)) {
      return sendJson(res, 401, { error: 'Unauthorized' });
    }

    const result = await purgeExpiredVaults(100);
    return sendJson(res, 200, { status: 'ok', ...result });
  } catch (err) {
    return handleError(res, '/api/cron/purge', err);
  }
}
