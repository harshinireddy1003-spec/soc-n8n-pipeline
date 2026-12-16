#!/usr/bin/env node
/**
 * End-to-end test: posts the sample attack story to the n8n ingest webhook the way ElastAlert does
 * (one POST per alert), then a re-delivery, a malformed payload and a request with a wrong token.
 *
 *   node tests/send-test-alerts.mjs [--url http://localhost:9090] [--run-analysis]
 *
 * The webhook token is read from secrets/webhook_token.txt and never printed.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : dflt; };
const BASE = opt('--url', process.env.N8N_URL || 'http://localhost:9090').replace(/\/+$/, '');
const TOKEN = readFileSync(path.join(ROOT, 'secrets/webhook_token.txt'), 'utf8').trim();

function loadSamples() {
  const now = Date.now();
  return JSON.parse(readFileSync(path.join(ROOT, 'tests/samples/attack-story.json'), 'utf8')).map((d) => {
    const doc = { ...d };
    delete doc._comment;
    const m = /^NOW-(\d+)$/.exec(doc['@timestamp'] || '');
    if (m) doc['@timestamp'] = new Date(now - Number(m[1]) * 1000).toISOString();
    return doc;
  });
}

async function post(route, body, token = TOKEN) {
  const res = await fetch(`${BASE}/webhook/${route}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': 'soc-pipeline-test', 'X-SO-Token': token },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, json, text };
}

const show = (label, r) => {
  const j = r.json || {};
  const detail = r.json && j.status === 'accepted'
    ? `new=${j.new_events} dup=${j.duplicates} supp=${j.suppressed} rej=${j.rejected} groups+${j.groups_created} merged=${j.groups_merged}`
    : r.text.slice(0, 160);
  console.log(`${String(r.status).padEnd(4)} ${label.padEnd(58)} ${detail}`);
};

const samples = loadSamples();
console.log(`Posting ${samples.length} alerts to ${BASE}/webhook/security-onion/alerts\n`);
for (const doc of samples) show(doc.rule?.name || doc.kibana?.alert?.rule?.name || doc._id, await post('security-onion/alerts', doc));
show('re-delivery of the exploit alert (same _id)', await post('security-onion/alerts', samples[3]));
show('malformed payload', await post('security-onion/alerts', { foo: 'bar' }));
show('wrong token (must be rejected)', await post('security-onion/alerts', samples[0], 'wrong-token'));

if (argv.includes('--run-analysis')) {
  show('start batch analysis', await post('soc/analysis/run', {}));
}
