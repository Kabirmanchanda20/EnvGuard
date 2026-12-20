import * as esbuild from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const DIST = path.join(ROOT, 'dist');

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(DIST, 'icons'), { recursive: true });

// Copy static extension assets
fs.copyFileSync(path.join(ROOT, 'manifest.json'), path.join(DIST, 'manifest.json'));
fs.copyFileSync(path.join(ROOT, 'src/popup/index.html'), path.join(DIST, 'popup.html'));
fs.copyFileSync(path.join(ROOT, 'src/popup/styles.css'), path.join(DIST, 'styles.css'));
for (const size of [16, 48, 128]) {
  fs.copyFileSync(path.join(ROOT, `icons/icon-${size}.png`), path.join(DIST, `icons/icon-${size}.png`));
}

// Bundle scripts
await Promise.all([
  esbuild.build({
    entryPoints: ['src/popup/popup.ts'],
    bundle: true,
    format: 'iife',
    target: 'chrome120',
    outfile: 'dist/popup.js',
    minify: true,
  }),
  esbuild.build({
    entryPoints: ['src/content/content.ts'],
    bundle: true,
    format: 'iife',
    target: 'chrome120',
    outfile: 'dist/content.js',
    minify: true,
  }),
  esbuild.build({
    entryPoints: ['src/background/service-worker.ts'],
    bundle: true,
    format: 'esm',
    target: 'chrome120',
    outfile: 'dist/background.js',
    minify: true,
  }),
]);

console.log('Built EnvGuard Chrome extension -> dist/');
