import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const MAX_BODY_BYTES = 64 * 1024; // 64 KB hard limit against memory DoS
const MAX_WEBHOOK_SKEW_SECONDS = 300; // 5-minute replay protection window
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_VERIFY = 30;
const MAX_PROCESSED_WEBHOOK_IDS = 5_000;

export function hashLicenseKey(key) {
  return crypto.createHash('sha256').update(String(key).trim()).digest('hex');
}

/**
 * Standard Webhooks v1 secret decoding (used by Dodo Payments).
 * Secrets prefixed with `whsec_` are base64-encoded bytes.
 */
function decodeWebhookSecret(secret) {
  const clean = String(secret || '').trim();
  if (!clean) return null;
  if (clean.startsWith('whsec_')) {
    return Buffer.from(clean.slice(6), 'base64');
  }
  return Buffer.from(clean, 'utf8');
}

/**
 * Verifies a Standard Webhooks signature (Dodo Payments compatible):
 *   signed_content = `${webhook-id}.${webhook-timestamp}.${rawBody}`
 *   header format  = `v1,<base64_sig> [v1,<base64_sig2> ...]`
 */
export function verifyStandardWebhook(
  rawBody,
  headers,
  secret,
  nowSec = Math.floor(Date.now() / 1000)
) {
  const keyBytes = decodeWebhookSecret(secret);
  const msgId = String(headers['webhook-id'] || '').trim();
  const tsRaw = String(headers['webhook-timestamp'] || '').trim();
  const sigHeader = String(headers['webhook-signature'] || '').trim();

  if (!keyBytes || !msgId || !tsRaw || !sigHeader) {
    return { ok: false, reason: 'Missing Standard Webhooks headers.' };
  }
  const ts = Number(tsRaw);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_WEBHOOK_SKEW_SECONDS) {
    return { ok: false, reason: 'Webhook timestamp outside allowed window.' };
  }

  const signedContent = `${msgId}.${tsRaw}.${rawBody}`;
  const expected = crypto.createHmac('sha256', keyBytes).update(signedContent).digest();

  // Header may contain multiple space-separated signatures during secret rotation
  const parts = sigHeader.split(/\s+/).filter(Boolean);
  for (const part of parts) {
    const [version, b64] = part.split(',', 2);
    if (version !== 'v1' || !b64) continue;
    let candidate;
    try {
      candidate = Buffer.from(b64, 'base64');
    } catch {
      continue;
    }
    if (candidate.length === expected.length && crypto.timingSafeEqual(expected, candidate)) {
      return { ok: true, msgId };
    }
  }

  return { ok: false, reason: 'Invalid signature.' };
}

/**
 * Atomic JSON-file persistent license store (zero native deps, survives restarts).
 * Drop-in replaceable with a Supabase/PostgreSQL adapter implementing the same API.
 */
export function createFileLicenseStore(filePath) {
  const resolved = path.resolve(filePath);
  const map = new Map();

  if (fs.existsSync(resolved)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        for (const [k, v] of Object.entries(parsed)) {
          map.set(k, v);
        }
      }
    } catch {
      // Corrupted file starts clean instead of crashing server
    }
  }

  function flush() {
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const obj = Object.fromEntries(map.entries());
    const tmp = `${resolved}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, resolved);
  }

  return {
    get: (hash) => map.get(hash),
    has: (hash) => map.has(hash),
    set: (hash, record) => {
      map.set(hash, record);
      flush();
    },
    size: () => map.size,
  };
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        chunks.length = 0;
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function getClientIp(req, trustProxy) {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      return xff.split(',')[0].trim();
    }
  }
  return String(req.socket.remoteAddress || 'unknown');
}

export function createLicenseServer(options = {}) {
  const webhookSecret = options.webhookSecret ?? process.env.DODO_WEBHOOK_SECRET ?? '';
  const trustProxy = options.trustProxy ?? process.env.TRUST_PROXY === 'true';
  const licenseStore =
    options.licenseStore ??
    (process.env.LICENSE_STORE_FILE ? createFileLicenseStore(process.env.LICENSE_STORE_FILE) : new Map());

  const rateBuckets = new Map(); // ip -> { count, resetAt }
  const processedWebhookIds = new Map(); // webhook-id -> expiryMs (idempotency)

  function pruneMaps(now = Date.now()) {
    for (const [ip, bucket] of rateBuckets.entries()) {
      if (now > bucket.resetAt) rateBuckets.delete(ip);
    }
    for (const [id, exp] of processedWebhookIds.entries()) {
      if (now > exp) processedWebhookIds.delete(id);
    }
    // Cap idempotency cache size defensively
    while (processedWebhookIds.size > MAX_PROCESSED_WEBHOOK_IDS) {
      const oldestKey = processedWebhookIds.keys().next().value;
      if (oldestKey === undefined) break;
      processedWebhookIds.delete(oldestKey);
    }
  }

  function checkRateLimit(ip) {
    const now = Date.now();
    if (rateBuckets.size > 200) pruneMaps(now);
    const bucket = rateBuckets.get(ip);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
      return true;
    }
    if (bucket.count >= RATE_LIMIT_MAX_VERIFY) return false;
    bucket.count += 1;
    return true;
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const urlPath = (req.url || '/').split('?')[0];

    try {
      if (method === 'GET' && urlPath === '/health') {
        return sendJson(res, 200, { ok: true, service: 'envguard-license-api' });
      }

      if (method === 'POST' && urlPath === '/webhooks/dodo') {
        const rawBody = await readBody(req);
        const check = verifyStandardWebhook(rawBody, req.headers, webhookSecret);
        if (!check.ok) {
          return sendJson(res, 401, { error: check.reason });
        }

        // Idempotency: ignore already-processed webhook-id deliveries
        pruneMaps();
        if (processedWebhookIds.has(check.msgId)) {
          return sendJson(res, 200, { ok: true, action: 'duplicate_ignored' });
        }

        let event;
        try {
          event = JSON.parse(rawBody);
        } catch {
          return sendJson(res, 400, { error: 'Invalid JSON payload.' });
        }

        const eventType = String(event?.type || '');
        const data = event?.data || {};
        const key = String(data?.license_key || '').trim();
        const tier = data?.tier === 'team' ? 'team' : 'pro';

        if (!key) {
          return sendJson(res, 400, { error: 'Missing license_key in event data.' });
        }

        const keyHash = hashLicenseKey(key);
        processedWebhookIds.set(check.msgId, Date.now() + MAX_WEBHOOK_SKEW_SECONDS * 2000);

        if (eventType === 'subscription.active' || eventType === 'subscription.renewed' || eventType === 'payment.succeeded') {
          licenseStore.set(keyHash, {
            active: true,
            tier,
            email: typeof data.customer_email === 'string' ? data.customer_email : null,
            expiresAt: typeof data.expires_at === 'string' ? data.expires_at : null,
            updatedAt: new Date().toISOString(),
          });
          return sendJson(res, 200, { ok: true, action: 'activated', tier });
        }

        if (
          eventType === 'subscription.cancelled' ||
          eventType === 'subscription.expired' ||
          eventType === 'refund.succeeded' ||
          eventType === 'dispute.opened'
        ) {
          licenseStore.set(keyHash, {
            active: false,
            tier,
            email: null,
            expiresAt: null,
            updatedAt: new Date().toISOString(),
          });
          return sendJson(res, 200, { ok: true, action: 'revoked' });
        }

        return sendJson(res, 200, { ok: true, action: 'ignored' });
      }

      if (method === 'POST' && urlPath === '/api/license/verify') {
        const ip = getClientIp(req, trustProxy);
        if (!checkRateLimit(ip)) {
          return sendJson(res, 429, { error: 'Too many requests. Try again in a minute.' });
        }
        const rawBody = await readBody(req);
        let parsed;
        try {
          parsed = JSON.parse(rawBody);
        } catch {
          return sendJson(res, 400, { error: 'Invalid JSON payload.' });
        }
        const key = String(parsed?.licenseKey || '').trim();
        if (!key || key.length < 16 || key.length > 80) {
          return sendJson(res, 400, { error: 'Invalid license key format.' });
        }
        const record = licenseStore.get(hashLicenseKey(key));
        if (!record || !record.active) {
          return sendJson(res, 200, { active: false, tier: 'free' });
        }
        return sendJson(res, 200, {
          active: true,
          tier: record.tier,
          email: record.email,
          expiresAt: record.expiresAt,
        });
      }

      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      if (err && err.status === 413) {
        return sendJson(res, 413, { error: 'Payload too large' }, { Connection: 'close' });
      }
      return sendJson(res, 500, { error: 'Internal server error' });
    }
  });

  // Expose helper for testing/monitoring
  server.pruneExpired = pruneMaps;
  return server;
}

// Direct CLI entrypoint
if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, '/')}`) {
  const port = Number(process.env.PORT || 8787);
  const storeFile = process.env.LICENSE_STORE_FILE || path.join(process.cwd(), 'data/licenses.json');
  if (!process.env.DODO_WEBHOOK_SECRET) {
    console.warn('Warning: DODO_WEBHOOK_SECRET is not set — all webhooks will be rejected with 401.');
  }
  const store = createFileLicenseStore(storeFile);
  createLicenseServer({ licenseStore: store }).listen(port, () => {
    console.log(`EnvGuard license API listening on http://localhost:${port} (store: ${storeFile})`);
  });
}
