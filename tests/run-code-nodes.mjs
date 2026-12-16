#!/usr/bin/env node
/**
 * Offline test of the three n8n Code nodes with the sample attack story, no n8n needed.
 *   node tests/run-code-nodes.mjs            -> prints a summary
 *   node tests/run-code-nodes.mjs --verbose  -> also prints the LLM context and Slack payload
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const verbose = process.argv.includes('--verbose');
const code = (f) => readFileSync(path.join(ROOT, 'n8n/code', f), 'utf8');

/** Run Code-node source with a minimal n8n-like context. */
function runNode(src, inputItems, named = {}) {
  const $input = { all: () => inputItems, first: () => inputItems[0] };
  const $ = (name) => {
    if (!named[name]) throw new Error(`unknown node ${name}`);
    return { first: () => named[name][0], all: () => named[name] };
  };
  return new Function('$input', '$', '$execution', src)($input, $, { id: 'test-exec' });
}

export function loadSamples() {
  const now = Date.now();
  const raw = JSON.parse(readFileSync(path.join(ROOT, 'tests/samples/attack-story.json'), 'utf8'));
  return raw.map((d) => {
    const doc = { ...d };
    delete doc._comment;
    const m = /^NOW-(\d+)$/.exec(doc['@timestamp'] || '');
    if (m) doc['@timestamp'] = new Date(now - Number(m[1]) * 1000).toISOString();
    return doc;
  });
}

const samples = loadSamples();
const body = [...samples, samples[3], { foo: 'bar' }];       // + an exact re-delivery and a malformed record
const [ingest] = runNode(code('ingest-normalize.js'), [{ json: { headers: { 'user-agent': 'ElastAlert 2' }, body } }]);
const { alerts, rejects, meta, received } = ingest.json;

console.log(`ingest: received=${received} alerts=${alerts.length} rejects=${rejects.length} (${rejects.map((r) => r.reason)}) dupInRequest=${meta.duplicates_in_request}`);
for (const a of alerts) {
  console.log(`  ${a.source_type.padEnd(9)} sev=${a.severity} risk=${String(a.risk_score).padStart(3)} dir=${a.direction.padEnd(8)} entity=${String(a.entity_key).padEnd(18)} actor=${String(a.actor_key).padEnd(18)} host_ip=${a.host_ip ?? '-'}  ${a.rule_name}`);
  console.log(`            tactics=${a.mitre_tactics.join(',') || '-'} techniques=${a.mitre_techniques.join(',') || '-'} tags=${a.tags.join(',') || '-'}`);
}

// --- assertions on normalization
const byUid = Object.fromEntries(alerts.map((a) => [a.event_uid, a]));
assert.equal(alerts.length, 10, 'ten unique alerts');
assert.equal(meta.duplicates_in_request, 1, 'the re-delivered exploit alert is dropped in-request');
assert.deepEqual(rejects.map((r) => r.reason), ['missing_required_fields']);
const scans = alerts.filter((a) => a.rule_name.startsWith('ET SCAN'));
assert.equal(new Set(scans.map((a) => a.dedup_key)).size, 1, 'scan alerts on different ports share one dedup key');
assert.equal(byUid['es:test-sur-exploit-1'].severity, 3, 'Suricata priority 1 -> high');
assert.equal(byUid['es:test-sur-exploit-1'].host_name, null, 'sensor name is not treated as the affected host');
assert.equal(byUid['es:test-sur-exploit-1'].observer, 'so-eval');
assert.equal(byUid['es:test-endpoint-shadow-1'].severity, 4, 'kibana.alert.severity critical -> 4');
assert.equal(byUid['es:test-sigma-revshell-1'].host_ip, '10.10.0.20');
assert.ok(!JSON.stringify(byUid['es:test-sigma-revshell-1']).includes('SuperSecret123'), 'token in the command line is redacted');
assert.equal(byUid['es:test-sur-c2-1'].direction, 'outbound');
assert.equal(byUid['es:test-sur-c2-1'].entity_key, 'ip:10.10.0.20');
assert.equal(byUid['es:test-sur-c2-1'].actor_key, 'ip:198.51.100.77');
assert.ok(byUid['es:test-sur-info-1'].tags.includes('noise:informational'));
assert.ok(byUid['es:test-sur-info-1'].risk_score < 15, 'informational rules are scored down');
assert.ok(byUid['es:test-sur-exploit-1'].mitre_tactics.includes('Initial Access'));

// --- Security Onion 3.x Sigma detections: 1-5 event.severity, sigma_level wins over the generic label
const sigmaDoc = (extra) => ({ '@timestamp': new Date().toISOString(), event: { module: 'sigma', dataset: 'sigma.alert', ...extra.event }, rule: { name: 'Security Onion IDH - Telnet Login Attempt' }, ...extra.top });
const [so] = runNode(code('ingest-normalize.js'), [{ json: { body: [
  sigmaDoc({ event: { severity: 5 }, top: { _id: 'so-sigma-1' } }),
  sigmaDoc({ event: { severity: 4, severity_label: 'critical' }, top: { _id: 'so-sigma-2', sigma_level: 'high' } }),
] } }]);
assert.equal(so.json.alerts[0].severity, 4, 'event.severity 5 without a label -> critical');
assert.equal(so.json.alerts[1].severity, 3, 'sigma_level high beats a generic critical label');
assert.equal(so.json.alerts[0].source_type, 'sigma');

// --- SO detection alerts nest the triggering event under event_data (shape of a real SO 3.4 alert)
const soLogin = {
  '@timestamp': '2026-12-10T04:33:35Z', _id: 'so-sigma-ssh-1', _index: '.ds-logs-detections.alerts-so-2026.12.09-000001',
  event: { kind: 'alert', module: 'sigma', dataset: 'sigma.alert', severity: 4, severity_label: 'high' },
  rule: { name: 'Security Onion - Grid Node Login Failure (SSH)', uuid: '923421c7-9b1e-45d4-80cc-e21d060c8723', product: 'linux', service: 'auth' },
  sigma_level: 'high', tags: ['alert'], num_hits: 1, num_matches: 1,
  event_data: {
    '@timestamp': '2026-12-10T04:31:00Z',
    event: { kind: 'event', module: 'system', dataset: 'system.auth', action: 'ssh_login', outcome: 'failure', severity: 1 },
    host: { name: 'so-eval', ip: ['10.10.0.250', '2001:db8::a00:27ff:fe00:fa', 'fe80::a00:27ff:fe00:fa', '172.17.1.1'] },
    source: { ip: '10.10.0.131', address: '10.10.0.131' },
    user: { name: 'n8n-pipeline-test' },
    process: { name: 'sshd-session' },
    message: 'Invalid user n8n-pipeline-test from 10.10.0.131 port 63531',
  },
};
const login = runNode(code('ingest-normalize.js'), [{ json: { body: soLogin } }])[0].json.alerts[0];
assert.equal(login.source_type, 'sigma', 'the alert, not the nested event, decides the source type');
assert.equal(login.event_dataset, 'sigma.alert');
assert.equal(login.severity, 3, 'severity comes from the alert, not the nested event');
assert.equal(login.src_ip, '10.10.0.131');
assert.equal(login.user_name, 'n8n-pipeline-test');
assert.equal(login.host_name, 'so-eval');
assert.equal(login.host_ip, '10.10.0.250');
assert.equal(login.process_name, 'sshd-session');
assert.equal(login.message, 'Invalid user n8n-pipeline-test from 10.10.0.131 port 63531');
assert.equal(login.event_time, '2026-12-10T04:31:00.000Z', 'when the login failed, not when the detection ran');
assert.equal(login.entity_key, 'host:so-eval');
assert.equal(login.actor_key, 'ip:10.10.0.131', 'the remote source of a host alert is the other side');
assert.ok(login.tags.includes('origin:system.auth'));
assert.ok(login.mitre_tactics.includes('Credential Access'));
const localLogin = runNode(code('ingest-normalize.js'), [{ json: { body: { ...soLogin, _id: 'so-sigma-ssh-2',
  event_data: { ...soLogin.event_data, source: { ip: '10.10.0.250' } } } } }])[0].json.alerts[0];
assert.equal(localLogin.actor_key, null, "the host's own address is not an actor");

// --- Elastic Defend malware alert (shape of the EICAR alert from the Kali test): no rule.name, the message is the title
const defend = runNode(code('ingest-normalize.js'), [{ json: { body: {
  '@timestamp': '2026-12-10T17:27:42.532Z', _id: 'test-defend-eicar-1', _index: '.ds-logs-endpoint.alerts-default-2026.12.10-000001',
  message: 'Malware Prevention Alert', tags: ['alerts'], rule: { ruleset: 'production' },
  event: { kind: 'alert', module: 'endpoint', dataset: 'endpoint.alerts', code: 'malicious_file', action: 'modification',
    category: ['malware', 'intrusion_detection', 'file'], type: ['info', 'change', 'denied'], severity: 73, risk_score: 73 },
  host: { name: 'kali-lab', ip: ['10.0.2.15'] }, user: { name: 'analyst' }, process: { name: 'base64' },
  file: { name: 'eicar-test.com', path: '/home/analyst/eicar-test.com',
    hash: { sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f' } },
} } }])[0].json.alerts[0];
assert.equal(defend.source_type, 'endpoint');
assert.equal(defend.rule_name, 'Malware Prevention Alert', 'an Elastic Defend malware alert is named by its message');
assert.equal(defend.severity, 3, 'event.severity 73 on the 0-100 scale -> high');
assert.deepEqual(defend.mitre_tactics, [], 'a malware file on a host is not evidence of C2 traffic');
assert.equal(defend.entity_key, 'host:kali-lab');
assert.equal(defend.file_name, 'eicar-test.com');
assert.ok(defend.dedup_key.startsWith('endpoint|malware prevention alert|'));
// The word "malware" still points to C2 for network alerts
const etMalware = runNode(code('ingest-normalize.js'), [{ json: { body: {
  '@timestamp': '2026-12-10T17:27:42Z', _id: 'test-sur-malware-1',
  event: { module: 'suricata', dataset: 'suricata.alert', severity: 3 },
  rule: { name: 'ET MALWARE Example Family Checkin', category: 'A Network Trojan was detected' },
  source: { ip: '10.10.0.20', port: 50123 }, destination: { ip: '203.0.113.9', port: 443 }, network: { transport: 'tcp' },
} } }])[0].json.alerts[0];
assert.ok(etMalware.mitre_tactics.includes('Command and Control'), 'ET MALWARE traffic still maps to Command and Control');

// --- emulate what Postgres does: fold into groups and hand a claimed batch to the correlator
const groups = new Map();
for (const a of alerts) {
  const g = groups.get(a.dedup_key);
  if (g) { g.count += 1; g.risk = Math.max(g.risk, a.risk_score); g.last_seen = a.event_time; continue; }
  groups.set(a.dedup_key, {
    id: groups.size + 1, source_type: a.source_type, rule: a.rule_name, rule_id: a.rule_id, category: a.rule_category,
    severity: a.severity, risk: a.risk_score, count: 1, first_seen: a.event_time, last_seen: a.event_time,
    src: a.src_ip, src_port: a.src_port, dst: a.dst_ip, dst_port: a.dst_port, proto: a.protocol, direction: a.direction,
    host: a.host_name, host_ip: a.host_ip, user: a.user_name, process: a.process_name, file: a.file_name, url: a.url,
    domain: a.domain, entity: a.entity_key, actor: a.actor_key, tactics: a.mitre_tactics, techniques: a.mitre_techniques,
    message: a.message, attempt: 1,
  });
}
const sorted = [...groups.values()].sort((x, y) => y.risk - x.risk);
const claim = {
  batch_id: '00000000-0000-4000-8000-000000000001', status: 'claimed', group_count: sorted.length, event_count: String(alerts.length),
  window_start: alerts[0].event_time, window_end: alerts[alerts.length - 1].event_time, backlog: 0,
  groups_json: sorted, history_json: [{ entity_key: 'host:web01', prior_signals: 2, prior_events: 5, prior_max_severity: 2, prior_rules: ['SSH brute force'] }],
};
const config = [{ json: { llm_max_signals: 40, slack_channel: '#soc-alerts', min_risk_to_post: 'low', mention_on_high: true, model_label: 'test model' } }];
const [prep] = runNode(code('batch-correlate.js'), [{ json: claim }], { Config: config });
const ctx = prep.json.context;
console.log(`\ncorrelate: signals=${ctx.signals.length} prompt_chars=${prep.json.stats.prompt_chars} incidents=${(ctx.incident_candidates || []).length} actors=${(ctx.repeat_actors || []).length}`);
for (const i of ctx.incident_candidates || []) console.log(`  incident ${i.entity} score=${i.correlation_score} flags=${i.flags} tactics=${i.tactics} aka=${i.also_known_as || '-'} signals=${i.signals}`);
for (const r of ctx.repeat_actors || []) console.log(`  actor ${r.actor} targets=${r.targets} rules=${r.distinct_rules} signals=${r.signals}`);
const web = (ctx.incident_candidates || []).find((i) => i.entity === 'host:web01');
assert.ok(web, 'web01 is an incident candidate');
assert.ok(web.flags.includes('network_and_host_evidence'), 'network alerts on 10.10.0.20 joined with host alerts on web01');
assert.ok(web.flags.includes('multi_stage'));
assert.ok(web.flags.includes('seen_in_previous_24h'));
if (verbose) console.log(JSON.stringify(ctx, null, 2));

// --- Slack report from a fake model answer (with hostile strings to prove escaping)
const llmOutput = {
  output: {
    analyst_notes: 'x', overall_risk: 'High', confidence: 'medium',
    executive_summary: 'web01 was exploited <!channel> & beaconed out.',
    key_findings: [{ title: 'Web server compromise <https://evil.example|click>', severity: 'critical', assessment: 'likely_malicious', signals: ['G1', 'G2'], entities: ['host:web01'], mitre: ['T1190'], explanation: 'Exploit then shell.' }],
    correlated_incidents: [{ name: 'Apache exploitation to C2', attack_stage: 'Command and Control', entities: ['host:web01'], signals: ['G1'], narrative: 'Scan, exploit, shell, credential access, C2.' }],
    recommendations: [{ priority: 'P1', action: 'Isolate web01', target: 'host:web01', rationale: 'Active C2' }, { priority: 'urgent', action: 'Block 198.51.100.77' }],
    false_positive_candidates: [{ signal: 'G9', reason: 'ET INFO DNS to .cloud' }],
    iocs: ['198.51.100.77', '203.0.113.50'],
  },
};
const [report] = runNode(code('slack-report.js'), [{ json: { batch_id: claim.batch_id, llm_seconds: '182.4', overall_risk: 'high' } }], {
  Config: config,
  'Correlate & build LLM context': [prep],
  'SOC analyst (local LLM)': [{ json: llmOutput }],
});
const payload = JSON.stringify(report.json.payload);
assert.equal(report.json.post, true);
assert.ok(report.json.text.startsWith('<!here> '), 'template adds @here for high risk');
assert.ok(!payload.includes('<!channel>') && !payload.includes('<https://evil'), 'model/alert text cannot inject mentions or links');
assert.ok(!report.json.text.includes('<!channel>') && !report.json.text.includes('<https://'), 'the plain-text fallback (notifications) escapes model text too');
assert.ok(payload.includes('*P2* Block 198.51.100.77'), 'unknown priority falls back to P2');
console.log(`\nslack: post=${report.json.post} risk=${report.json.overall_risk} blocks=${report.json.payload.blocks.length} chars=${payload.length}`);
if (verbose) console.log(JSON.stringify(report.json.payload, null, 2));
console.log('\nAll code-node checks passed.');
