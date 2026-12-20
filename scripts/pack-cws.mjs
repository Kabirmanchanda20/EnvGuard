import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const DIST = path.join(ROOT, 'dist');
const MANIFEST_PATH = path.join(DIST, 'manifest.json');

if (!fs.existsSync(DIST) || !fs.existsSync(MANIFEST_PATH)) {
  console.error('dist/ not found. Run `npm run build` first.');
  process.exit(1);
}

const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
const version = manifest.version || '1.0.0';

// Verify every file referenced by manifest exists
const required = [
  manifest.background?.service_worker,
  manifest.action?.default_popup,
  ...Object.values(manifest.icons || {}),
  ...Object.values(manifest.action?.default_icon || {}),
  ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
].filter(Boolean);

for (const rel of required) {
  if (!fs.existsSync(path.join(DIST, rel))) {
    console.error(`Missing required manifest file in dist/: ${rel}`);
    process.exit(1);
  }
}

// Security sanity check: reject accidental leaked secrets in dist/ (skip intentional fake demo placeholder)
const KNOWN_DEMO_KEYS = ['sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345'];
const SECRET_LEAK_RE = /\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{16,})\b/g;
for (const file of fs.readdirSync(DIST)) {
  const full = path.join(DIST, file);
  if (!fs.statSync(full).isFile() || file.endsWith('.png')) continue;
  const content = fs.readFileSync(full, 'utf8');
  const hits = (content.match(SECRET_LEAK_RE) || []).filter((h) => !KNOWN_DEMO_KEYS.includes(h));
  if (hits.length > 0) {
    console.error(`SECURITY FAIL: potential live secret found in dist/${file}: ${hits[0].slice(0, 14)}...`);
    process.exit(1);
  }
}

const outZip = path.join(ROOT, `envguard-cws-v${version}.zip`);
if (fs.existsSync(outZip)) fs.rmSync(outZip);

if (process.platform === 'win32') {
  execFileSync(
    'powershell.exe',
    ['-NoProfile', '-Command', `Compress-Archive -Path '${DIST}\\*' -DestinationPath '${outZip}' -Force`],
    { stdio: 'inherit' }
  );
} else {
  execFileSync('zip', ['-r', outZip, '.'], { cwd: DIST, stdio: 'inherit' });
}

const size = fs.statSync(outZip).size;
console.log(`Packaged Chrome Web Store ZIP: ${outZip} (${size} bytes)`);
