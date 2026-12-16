#!/usr/bin/env node
/**
 * Run before you push this repo to GitHub or share a copy of it.
 *   node tools/publish-check.mjs [dir]        (default: the repo this file is in)
 *
 * Scans every text file under [dir], except secrets/, dist/, .git/ and node_modules/, for:
 *   - the contents of each file in <repo>/secrets/ (database passwords, webhook token),
 *   - each line of <repo>/secrets/publish-denylist.txt, ignoring case (optional: your LAN addresses,
 *     host names, your name, your Windows user name; one per line, # starts a comment),
 *   - credentials: Slack tokens and channel/user IDs, JWTs (n8n API keys), private keys, AWS keys,
 *   - personal data: e-mail addresses, MAC addresses, Windows user-profile paths.
 * Prints the file, line and rule for each finding, never the value itself. Exits 1 if anything is
 * found. Images are not read: look at each one yourself before publishing it.
 */
import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TARGET = path.resolve(process.argv[2] || REPO);
const SECRETS = path.join(REPO, 'secrets');
const SKIP_DIRS = new Set(['secrets', 'dist', '.git', 'node_modules']);
const IMAGE = /\.(png|jpe?g|gif|webp|bmp|ico)$/i;

// Placeholders and documentation values that look like credentials but are not.
const ALLOWED = new Set(['xoxb-REPLACE-ME', 'CTESTCHAN01', '00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff']);
const ALLOWED_EMAIL_DOMAIN = /@example\.(com|org|net)$/i;

const RULES = [
  ['slack-token', /xox[abposr]-[A-Za-z0-9-]{6,}/g],
  ['slack-id', /\b[CDGUW](?=[A-Z0-9]*\d)[A-Z0-9]{8,11}\b/g],
  ['jwt', /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  ['private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ['aws-key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['email', /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g],
  ['mac-address', /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g],
  ['windows-profile-path', /\b[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s"'`]+|\/[a-z]\/Users\/[^/\s"'`]+/gi],
];

function literalsFromSecrets() {
  const out = [];
  if (!existsSync(SECRETS)) return out;
  for (const name of readdirSync(SECRETS)) {
    const file = path.join(SECRETS, name);
    if (!statSync(file).isFile()) continue;
    const text = readFileSync(file, 'utf8');
    if (name === 'publish-denylist.txt') {
      text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
        .forEach((l, i) => out.push({ rule: `denylist line ${i + 1}`, value: l.toLowerCase(), ignoreCase: true }));
    } else if (text.trim().length >= 8) {
      out.push({ rule: `contents of secrets/${name}`, value: text.trim(), ignoreCase: false });
    }
  }
  return out;
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(path.join(dir, entry.name));
    } else if (entry.isFile()) {
      yield path.join(dir, entry.name);
    }
  }
}

const literals = literalsFromSecrets();
const findings = [];
const images = [];
let scanned = 0;
for (const file of walk(TARGET)) {
  const rel = path.relative(TARGET, file).split(path.sep).join('/');
  if (IMAGE.test(file)) { images.push(rel); continue; }
  const buf = readFileSync(file);
  if (buf.subarray(0, 8000).includes(0)) { findings.push(`${rel}: binary file, not checked; remove it or look at it yourself`); continue; }
  scanned += 1;
  buf.toString('utf8').split(/\r?\n/).forEach((line, i) => {
    const lower = line.toLowerCase();
    for (const { rule, value, ignoreCase } of literals) {
      if ((ignoreCase ? lower : line).includes(value)) findings.push(`${rel}:${i + 1}: ${rule}`);
    }
    for (const [rule, re] of RULES) {
      for (const m of line.matchAll(re)) {
        if (ALLOWED.has(m[0]) || (rule === 'email' && ALLOWED_EMAIL_DOMAIN.test(m[0]))) continue;
        findings.push(`${rel}:${i + 1}: ${rule}`);
      }
    }
  });
}

console.log(`Checked ${scanned} text files in ${TARGET} against ${literals.length} secret/denylist values and ${RULES.length} patterns.`);
if (!existsSync(path.join(SECRETS, 'publish-denylist.txt'))) {
  console.log('Tip: list your LAN addresses, host names and user names in secrets/publish-denylist.txt to check for them too.');
}
if (images.length) console.log(`Not read (look at each one yourself): ${images.join(', ')}`);
const unique = [...new Set(findings)];
if (unique.length) {
  console.log(`\n${unique.length} finding(s):`);
  for (const f of unique) console.log(`  ${f}`);
  process.exit(1);
}
console.log('No secrets or personal data found.');
