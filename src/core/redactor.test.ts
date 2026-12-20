import test from 'node:test';
import assert from 'node:assert/strict';
import { createDefaultConfig, redactText, restoreText } from './redactor.ts';

test('round-trips API keys, DB URLs, JWTs, emails, and custom terms losslessly', () => {
  const config = createDefaultConfig();
  config.customTerms = ['Acme Corp', 'Project Falcon'];

  const sample = [
    'Client: Acme Corp (Project Falcon)',
    'DATABASE_URL=postgresql://admin:Sup3r$ecret$&@db.acme.internal:5432/prod',
    'OPENAI_API_KEY=sk-proj-abc123def456ghi789jkl012mno345',
    'ANTHROPIC_API_KEY=sk-ant-api03-xyz987uvw654rst321qpo',
    'GEMINI_KEY=AIzaSyA1234567890abcdefghijklmnopqrstuvwx',
    'JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    'Contact: founder@acme-corp.io or +91 9876543210',
    'Repeat key: sk-proj-abc123def456ghi789jkl012mno345',
  ].join('\n');

  const { redacted, replacedCount, vault } = redactText(sample, config);

  assert.ok(replacedCount >= 8, `Expected >= 8 replacements, got ${replacedCount}`);
  assert.ok(!redacted.includes('Acme Corp'));
  assert.ok(!redacted.includes('Project Falcon'));
  assert.ok(!redacted.includes('Sup3r$ecret$&'));
  assert.ok(!redacted.includes('sk-proj-abc123def456ghi789jkl012mno345'));
  assert.ok(!redacted.includes('founder@acme-corp.io'));
  assert.ok(redacted.includes('[OPENAI_KEY_1]'));
  assert.ok(redacted.includes('[DB_URL_1]'));

  // Same secret must reuse the exact same placeholder
  const openAiMatches = redacted.match(/\[OPENAI_KEY_1\]/g) || [];
  assert.equal(openAiMatches.length, 2);

  // Restore round-trip (including special $& inside password!)
  const { restored, restoredCount } = restoreText(redacted, vault);
  assert.equal(restored, sample);
  assert.equal(restoredCount, replacedCount);
});

test('keeps .env key names intact while masking values', () => {
  const raw = 'STRIPE_WEBHOOK_SECRET=my_super_secret_value_1234\nPORT=5001';
  const { redacted, vault } = redactText(raw);

  assert.ok(redacted.includes('STRIPE_WEBHOOK_SECRET=[SECRET_VAL_1]'));
  assert.ok(redacted.includes('PORT=5001'));
  assert.equal(restoreText(redacted, vault).restored, raw);
});

test('does not collide [TOKEN_1] inside [TOKEN_10] when restoring', () => {
  const vault = {
    '[EMAIL_1]': { token: '[EMAIL_1]', original: 'one@example.com', label: 'Email', category: 'pii_email' as const, count: 1, createdAt: 1 },
    '[EMAIL_10]': { token: '[EMAIL_10]', original: 'ten@example.com', label: 'Email', category: 'pii_email' as const, count: 1, createdAt: 1 },
  };
  const out = restoreText('First: [EMAIL_1], Tenth: [EMAIL_10]', vault);
  assert.equal(out.restored, 'First: one@example.com, Tenth: ten@example.com');
  assert.equal(out.restoredCount, 2);
});

test('skips loopback IPv4 when ipv4 category is enabled', () => {
  const config = createDefaultConfig();
  config.enabledCategories.ipv4 = true;
  const raw = 'local=127.0.0.1 bind=0.0.0.0 prod=203.0.113.42';
  const { redacted } = redactText(raw, config);
  assert.ok(redacted.includes('127.0.0.1'));
  assert.ok(redacted.includes('0.0.0.0'));
  assert.ok(redacted.includes('[IPV4_1]'));
});

test('preserves existing vault tokens across multiple pastes', () => {
  const first = redactText('email=alice@company.com');
  const second = redactText('reply to alice@company.com and bob@company.com', createDefaultConfig(), first.vault);
  assert.ok(second.redacted.includes('[EMAIL_1]'));
  assert.ok(second.redacted.includes('[EMAIL_2]'));
  assert.equal(restoreText(second.redacted, second.vault).restored, 'reply to alice@company.com and bob@company.com');
});

test('avoids colliding with literal placeholder text already present in input', () => {
  const raw = 'Literal [[[[EMAIL_1]]]] and real alice@corp.io';
  const res = redactText(raw);
  assert.ok(res.redacted.includes('[[[[EMAIL_1]]]]'));
  assert.ok(res.redacted.includes('[EMAIL_2]'));
  assert.equal(restoreText(res.redacted, res.vault).restored, raw);
});
