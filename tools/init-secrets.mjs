#!/usr/bin/env node
/**
 * Creates secrets/ for a new install: two database passwords and the webhook token.
 *   node tools/init-secrets.mjs
 *
 *   secrets/pg_admin_password.txt   Postgres owner login soc_admin                (32 characters)
 *   secrets/pg_n8n_password.txt     n8n's least-privilege login soc_n8n           (32 characters)
 *   secrets/webhook_token.txt       X-SO-Token that Security Onion sends to n8n   (48 characters)
 *   secrets/publish-denylist.txt    your private strings for tools/publish-check.mjs (comments only)
 *
 * Values are letters and digits from a cryptographic RNG, with no line break at the end.
 * A file that already exists is kept as it is, and no value is ever printed.
 * secrets/ is git-ignored: keep it out of every commit and every copy you share.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SECRETS = path.join(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'), 'secrets');
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** `length` random letters and digits. Bytes 248-255 are skipped, so every character is equally likely. */
function randomText(length) {
  let out = '';
  while (out.length < length) {
    for (const byte of randomBytes(length * 2)) {
      if (byte < 248 && out.length < length) out += ALNUM[byte % ALNUM.length];
    }
  }
  return out;
}

const DENYLIST = [
  '# Private strings that must never be published: one per line, matched ignoring case.',
  '# tools/publish-check.mjs lists each file and line that contains one, never the value.',
  '# Add, for example, your LAN subnet (such as 192.168.1.), host names, your name and your',
  '# Windows user name. Lines that start with # are comments.',
  '',
].join('\n');

const FILES = [
  ['pg_admin_password.txt', () => randomText(32)],
  ['pg_n8n_password.txt', () => randomText(32)],
  ['webhook_token.txt', () => randomText(48)],
  ['publish-denylist.txt', () => DENYLIST],
];

mkdirSync(SECRETS, { recursive: true });
for (const [name, make] of FILES) {
  const rel = `secrets/${name}`;
  const file = path.join(SECRETS, name);
  if (existsSync(file)) {
    console.log(`  = ${rel} already exists, kept as it is`);
    continue;
  }
  writeFileSync(file, make(), { flag: 'wx', mode: 0o600 });   // wx: never overwrite
  console.log(`  + ${rel} created`);
}
console.log('No value was printed. secrets/ is git-ignored: never commit it or share it.');
