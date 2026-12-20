import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createFileLicenseStore, createLicenseServer, hashLicenseKey } from './server.mjs';

const RAW_SECRET = crypto.randomBytes(24);
const SECRET = `whsec_${RAW_SECRET.toString('base64')}`;

function signStd(rawBody, msgId, ts, secret = SECRET) {
  const key = secret.startsWith('whsec_') ? Buffer.from(secret.slice(6), 'base64') : Buffer.from(secret, 'utf8');
  const sig = crypto.createHmac('sha256', key).update(`${msgId}.${ts}.${rawBody}`).digest('base64');
  return `v1,${sig}`;
}

async function withServer(opts, fn) {
  const store = opts.licenseStore || new Map();
  const server = createLicenseServer({ webhookSecret: SECRET, licenseStore: store, trustProxy: opts.trustProxy });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl, store);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test('server: health check returns 200 and security headers', async () => {
  await withServer({}, async (baseUrl) => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });
});

test('server: Standard Webhooks activates (hashed), dedupes duplicate id, supports rotation, and revokes on refund', async () => {
  await withServer({}, async (baseUrl, store) => {
    const key = 'EG-PRO-ABCD-1234-WXYZ';
    const activateBody = JSON.stringify({
      type: 'subscription.active',
      data: { license_key: key, tier: 'pro', customer_email: 'buyer@example.com' },
    });
    const ts = Math.floor(Date.now() / 1000);
    const msgId = 'msg_test_001';
    // Simulate secret rotation: old invalid sig + valid new sig separated by space
    const rotatedHeader = `v1,invalidoldsig== ${signStd(activateBody, msgId, ts)}`;

    const res = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId,
        'webhook-timestamp': String(ts),
        'webhook-signature': rotatedHeader,
      },
      body: activateBody,
    });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).action, 'activated');
    assert.equal(store.has(key), false);
    assert.equal(store.has(hashLicenseKey(key)), true);

    // Duplicate delivery with same webhook-id must be ignored idempotently
    const dup = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId,
        'webhook-timestamp': String(ts),
        'webhook-signature': signStd(activateBody, msgId, ts),
      },
      body: activateBody,
    });
    assert.equal(dup.status, 200);
    assert.equal((await dup.json()).action, 'duplicate_ignored');

    // Verify endpoint reports active Pro
    const ver = await fetch(`${baseUrl}/api/license/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: key }),
    });
    assert.deepEqual(await ver.json(), { active: true, tier: 'pro', email: 'buyer@example.com', expiresAt: null });

    // Refund revokes license
    const refundBody = JSON.stringify({ type: 'refund.succeeded', data: { license_key: key, tier: 'pro' } });
    const ts2 = Math.floor(Date.now() / 1000);
    const msgId2 = 'msg_test_002';
    const rRes = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId2,
        'webhook-timestamp': String(ts2),
        'webhook-signature': signStd(refundBody, msgId2, ts2),
      },
      body: refundBody,
    });
    assert.equal(rRes.status, 200);
    assert.equal((await rRes.json()).action, 'revoked');

    const ver2 = await fetch(`${baseUrl}/api/license/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ licenseKey: key }),
    });
    assert.equal((await ver2.json()).active, false);
  });
});

test('server: file store persists licenses across server restarts', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envguard-store-'));
  const file = path.join(dir, 'licenses.json');
  const key = 'EG-TEAM-9999-AAAA-BBBB';
  try {
    // First server instance writes license
    await withServer({ licenseStore: createFileLicenseStore(file) }, async (baseUrl) => {
      const body = JSON.stringify({ type: 'subscription.renewed', data: { license_key: key, tier: 'team' } });
      const ts = Math.floor(Date.now() / 1000);
      const id = 'msg_persist_1';
      const r = await fetch(`${baseUrl}/webhooks/dodo`, {
        method: 'POST',
        headers: { 'webhook-id': id, 'webhook-timestamp': String(ts), 'webhook-signature': signStd(body, id, ts) },
        body,
      });
      assert.equal(r.status, 200);
    });

    // Fresh second server instance reads from disk
    await withServer({ licenseStore: createFileLicenseStore(file) }, async (baseUrl) => {
      const ver = await fetch(`${baseUrl}/api/license/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ licenseKey: key }),
      });
      const data = await ver.json();
      assert.equal(data.active, true);
      assert.equal(data.tier, 'team');
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('server: rejects missing headers, bad signature, tampered webhook-id, and stale replay', async () => {
  await withServer({}, async (baseUrl) => {
    const body = JSON.stringify({ type: 'subscription.active', data: { license_key: 'EG-PRO-1111-2222-3333' } });
    const now = Math.floor(Date.now() / 1000);

    const r1 = await fetch(`${baseUrl}/webhooks/dodo`, { method: 'POST', body });
    assert.equal(r1.status, 401);

    const r2 = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: { 'webhook-id': 'm1', 'webhook-timestamp': String(now), 'webhook-signature': signStd(body, 'm1', now, 'whsec_d3JvbmdzZWNyZXQ=') },
      body,
    });
    assert.equal(r2.status, 401);

    // Valid signature for m1 presented with swapped webhook-id m2 -> MUST fail
    const r3 = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: { 'webhook-id': 'm2', 'webhook-timestamp': String(now), 'webhook-signature': signStd(body, 'm1', now) },
      body,
    });
    assert.equal(r3.status, 401);

    // Stale replay (10 min old)
    const stale = now - 600;
    const r4 = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: { 'webhook-id': 'm3', 'webhook-timestamp': String(stale), 'webhook-signature': signStd(body, 'm3', stale) },
      body,
    });
    assert.equal(r4.status, 401);
  });
});

test('server: rejects malformed JSON and oversized payloads cleanly with 400 / 413', async () => {
  await withServer({}, async (baseUrl) => {
    const now = Math.floor(Date.now() / 1000);
    const badJson = '{not-json';
    const r1 = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: { 'webhook-id': 'mbad', 'webhook-timestamp': String(now), 'webhook-signature': signStd(badJson, 'mbad', now) },
      body: badJson,
    });
    assert.equal(r1.status, 400);

    const huge = 'x'.repeat(70 * 1024);
    const r2 = await fetch(`${baseUrl}/webhooks/dodo`, {
      method: 'POST',
      headers: { 'webhook-id': 'mbig', 'webhook-timestamp': String(now), 'webhook-signature': signStd(huge, 'mbig', now) },
      body: huge,
    });
    assert.equal(r2.status, 413);
  });
});

test('server: enforces per-IP rate limiting when TRUST_PROXY is enabled', async () => {
  await withServer({ trustProxy: true }, async (baseUrl) => {
    let lastA = 0;
    for (let i = 0; i < 31; i += 1) {
      const res = await fetch(`${baseUrl}/api/license/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.10' },
        body: JSON.stringify({ licenseKey: 'EG-PRO-0000-0000-0000' }),
      });
      lastA = res.status;
    }
    assert.equal(lastA, 429);

    // Different IP must NOT be blocked by IP A's bucket
    const resB = await fetch(`${baseUrl}/api/license/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.20' },
      body: JSON.stringify({ licenseKey: 'EG-PRO-0000-0000-0000' }),
    });
    assert.equal(resB.status, 200);
  });
});
