import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { decryptPayload, encryptPayload } from './crypto.ts';
import { isValidLicenseKeyFormat, maskLicenseKey } from './license.ts';
import { validateCustomRegex } from './regex-safety.ts';
import { createDefaultConfig, redactText, restoreText } from './redactor.ts';
import { pruneExpiredEntries } from './storage.ts';

// --- 1. CRYPTO / ENCRYPTED BACKUP SECURITY ---

test('crypto: AES-256-GCM round-trip succeeds and uses unique salt+IV per export', async () => {
  const secretData = { customTerms: ['ClientX'], vaults: { prod: { '[EMAIL_1]': { original: 'a@b.co' } } } };
  const pass = 'StrongPassphrase!2026';

  const e1 = await encryptPayload(secretData, pass);
  const e2 = await encryptPayload(secretData, pass);

  assert.equal(e1.alg, 'AES-256-GCM');
  assert.equal(e1.kdf, 'PBKDF2-SHA256');
  assert.ok(e1.iterations >= 200_000);
  assert.notEqual(e1.salt, e2.salt, 'Salt must be unique per encryption');
  assert.notEqual(e1.iv, e2.iv, 'IV must be unique per encryption');
  assert.notEqual(e1.ciphertext, e2.ciphertext, 'Ciphertext must not repeat');

  const decoded = await decryptPayload<typeof secretData>(e1, pass);
  assert.deepEqual(decoded, secretData);
});

test('crypto: wrong passphrase and 1-bit tampered ciphertext are rejected', async () => {
  const env = await encryptPayload({ hello: 'secret' }, 'CorrectHorseBattery9');

  await assert.rejects(() => decryptPayload(env, 'WrongPassphrase99'));

  // Flip a single byte in the ciphertext (GCM auth tag must detect tampering!)
  const buf = Buffer.from(env.ciphertext, 'base64');
  buf[0] ^= 0xff;
  const tampered = { ...env, ciphertext: buf.toString('base64') };
  await assert.rejects(() => decryptPayload(tampered, 'CorrectHorseBattery9'));
});

test('crypto: rejects short passphrases and downgraded iterations', async () => {
  await assert.rejects(() => encryptPayload({ a: 1 }, 'short'));
  const env = await encryptPayload({ a: 1 }, 'ValidPass123!');
  await assert.rejects(() => decryptPayload({ ...env, iterations: 1000 }, 'ValidPass123!'));
  await assert.rejects(() => decryptPayload({ ...env, alg: 'NONE' }, 'ValidPass123!'));
});

// --- 2. REDOS & CUSTOM REGEX SAFETY ---

test('regex-safety: blocks catastrophic backtracking & unsafe patterns', () => {
  const bad = [
    '(a+)+$',
    '([a-zA-Z]+)*$',
    '(a|aa)+$',
    '(a+)\\1',
    '(?=foo)bar',
    '',
    'a*', // matches empty string
    'x'.repeat(200),
    '[unclosed',
  ];
  for (const pat of bad) {
    const res = validateCustomRegex(pat, 'TEST_KEY');
    assert.equal(res.safe, false, `Expected pattern to be rejected: ${pat}`);
  }

  assert.equal(validateCustomRegex('PRJ-[0-9]{6}', 'PROJECT_ID').safe, true);
  assert.equal(validateCustomRegex('INV-[A-Z]{2}-[0-9]{4}', 'INVOICE').safe, true);
  assert.equal(validateCustomRegex('PRJ-[0-9]{6}', 'bad_prefix').safe, false);
});

test('redactor: ignores tampered unsafe customRegexRules imported from untrusted JSON', () => {
  const cfg = createDefaultConfig();
  cfg.customRegexRules = [
    { id: 'evil', label: 'Evil', tokenPrefix: 'EVIL', pattern: '(a+)+$' },
    { id: 'good', label: 'Good', tokenPrefix: 'PRJ_ID', pattern: 'PRJ-[0-9]{5}' },
  ];
  const t0 = performance.now();
  const out = redactText('Ticket PRJ-12345 and ' + 'a'.repeat(40) + '!', cfg);
  const elapsed = performance.now() - t0;

  assert.ok(elapsed < 100, `Expected fast execution (<100ms), got ${elapsed}ms`);
  assert.ok(out.redacted.includes('[PRJ_ID_1]'));
  assert.ok(!out.redacted.includes('[EVIL_1]'));
});

test('performance: 500 KB adversarial log finishes within budget', () => {
  const line = '2026-12-19 INFO request_id=abc123 user=alice@example.com path=/api/v1/orders status=200\n';
  const big = line.repeat(5500); // ~500 KB
  const t0 = performance.now();
  const res = redactText(big);
  const elapsed = performance.now() - t0;
  assert.ok(res.replacedCount === 5500);
  assert.ok(elapsed < 500, `500KB redaction took too long: ${elapsed.toFixed(1)}ms`);
});

// --- 3. IDEMPOTENCY, PRIVATE KEYS & SPECIAL REPLACE CHARS ---

test('redactor: idempotent re-redaction & PEM private key + $ replacement safety', () => {
  const pem = [
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');
  const raw = `${pem}\nPASSWORD="p@$$w0rd$&\\$1"\nUNICODE=🚀नमस्ते`;

  const first = redactText(raw);
  assert.ok(!first.redacted.includes('MIIEowIBAAKCAQEA'));
  assert.ok(first.redacted.includes('[PRIVATE_KEY_1]'));
  assert.ok(first.redacted.includes('🚀नमस्ते'));

  // Re-redacting already-redacted output must NOT double-wrap tokens!
  const second = redactText(first.redacted, createDefaultConfig(), first.vault);
  assert.equal(second.replacedCount, 0);
  assert.equal(second.redacted, first.redacted);

  // Restore exact bytes including $$, $&, \$1
  const restored = restoreText(first.redacted, first.vault);
  assert.equal(restored.restored, raw);
});

// --- 4. XSS / STATIC SINK & MANIFEST V3 AUDIT ---

test('security-audit: zero dangerous DOM/code execution sinks in src/', () => {
  const srcDir = path.join(process.cwd(), 'src');
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) files.push(full);
    }
  };
  walk(srcDir);

  const forbidden = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function)\b/;
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    assert.equal(forbidden.test(content), false, `Forbidden unsafe sink in ${file}`);
  }
});

test('security-audit: manifest enforces MV3 least privilege & no inline scripts in popup', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(!JSON.stringify(manifest).includes('<all_urls>'), 'Must not request <all_urls>');
  assert.ok(!JSON.stringify(manifest).includes('unsafe-eval'), 'Must not allow unsafe-eval');
  assert.ok(!manifest.permissions.includes('cookies'), 'Must not request cookies permission');
  assert.ok(!manifest.permissions.includes('tabs'), 'Must not request broad tabs permission');

  const html = fs.readFileSync(path.join(process.cwd(), 'src/popup/index.html'), 'utf8');
  const inlineHandlers = /\son[a-z]+\s*=/i;
  assert.equal(inlineHandlers.test(html), false, 'Popup HTML must not contain inline event handlers');
});

test('security-audit: malicious HTML/script payloads stay inert in round-trip', () => {
  const cfg = createDefaultConfig();
  cfg.customTerms = ['<script>alert(1)</script>'];
  const raw = 'note: <script>alert(1)</script> <img src=x onerror=alert(2)>';
  const r = redactText(raw, cfg);
  assert.ok(!r.redacted.includes('<script>'));
  assert.equal(restoreText(r.redacted, r.vault).restored, raw);
});

test('license: format validation and key masking', () => {
  assert.equal(isValidLicenseKeyFormat('EG-PRO-ABCD-1234-WXYZ'), true);
  assert.equal(isValidLicenseKeyFormat('EG-TEAM-9999-AAAA-BBBB'), true);
  assert.equal(isValidLicenseKeyFormat('fake'), false);
  assert.equal(isValidLicenseKeyFormat('EG-PRO-12;DROP TABLE'), false);
  assert.equal(maskLicenseKey('EG-PRO-ABCD-1234-WXYZ'), 'EG-P••••WXYZ');
});

test('storage: vault TTL pruning removes only expired entries', () => {
  const now = 1_700_000_000_000;
  const vault = {
    '[EMAIL_1]': { token: '[EMAIL_1]', original: 'old@example.com', label: 'Email', category: 'pii_email' as const, count: 1, createdAt: now - 25 * 3600 * 1000 },
    '[EMAIL_2]': { token: '[EMAIL_2]', original: 'new@example.com', label: 'Email', category: 'pii_email' as const, count: 1, createdAt: now - 2 * 3600 * 1000 },
  };
  const res = pruneExpiredEntries(vault, 24, now);
  assert.equal(res.removedCount, 1);
  assert.equal('[EMAIL_1]' in res.pruned, false);
  assert.equal('[EMAIL_2]' in res.pruned, true);

  // ttlHours=0 disables expiry
  const off = pruneExpiredEntries(vault, 0, now);
  assert.equal(off.removedCount, 0);
  assert.equal(Object.keys(off.pruned).length, 2);
});
