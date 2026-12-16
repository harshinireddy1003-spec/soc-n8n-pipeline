#!/usr/bin/env node
/**
 * Builds a copy of this repo that is safe to publish, then zips it.
 *   node tools/package-for-github.mjs
 *   -> dist/soc-n8n-pipeline/      everything except secrets/, dist/, .git/ and node_modules/
 *   -> dist/soc-n8n-pipeline.zip   the same folder, zipped (upload it, or unzip it into a git clone)
 * It runs tools/publish-check.mjs on the copy first and writes no zip if the check finds anything.
 */
import { cpSync, rmSync, mkdirSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NAME = 'soc-n8n-pipeline';
const DIST = path.join(REPO, 'dist');
const OUT = path.join(DIST, NAME);
const ZIP = path.join(DIST, `${NAME}.zip`);
const SKIP = new Set(['secrets', 'dist', '.git', 'node_modules']);

rmSync(OUT, { recursive: true, force: true });
rmSync(ZIP, { force: true });
mkdirSync(OUT, { recursive: true });
for (const entry of readdirSync(REPO)) {
  if (!SKIP.has(entry)) cpSync(path.join(REPO, entry), path.join(OUT, entry), { recursive: true });
}
console.log(`Copied the repo to ${OUT} (without ${[...SKIP].join(', ')})`);

const check = spawnSync(process.execPath, [path.join(REPO, 'tools', 'publish-check.mjs'), OUT], { stdio: 'inherit' });
if (check.status !== 0) {
  console.error('\nThe publish check found something; no zip was written. Fix the files listed above and re-run.');
  process.exit(1);
}

// Windows' own tar.exe (bsdtar) writes zip files; elsewhere use zip.
const zip = process.platform === 'win32'
  ? spawnSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe'), ['-a', '-c', '-f', ZIP, '-C', DIST, NAME], { stdio: 'inherit' })
  : spawnSync('zip', ['-r', '-q', ZIP, NAME], { cwd: DIST, stdio: 'inherit' });
if (zip.status !== 0) {
  console.error('Zipping failed; the checked copy is still in', OUT);
  process.exit(1);
}
console.log(`\nWrote ${ZIP}`);
