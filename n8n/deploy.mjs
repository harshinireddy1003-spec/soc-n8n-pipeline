#!/usr/bin/env node
/**
 * Deploys the Security Onion -> n8n -> Postgres buffer -> local LLM -> Slack pipeline
 * through the n8n public REST API. Safe to re-run: credentials and workflows are matched
 * by name and updated in place, node IDs are stable, and the Slack credential is never
 * overwritten once it exists (you paste the real bot token into it in the n8n UI).
 *
 *   node n8n/deploy.mjs --key-file <file holding the n8n API key> [--url http://localhost:9090] [--no-publish]
 *
 * Environment alternatives: N8N_URL, N8N_API_KEY_FILE, N8N_API_KEY.
 * Secrets are read from ../secrets/*.txt and are never printed.
 * Slack channel IDs are never written to the repo: channel fields stay blank here and in workflows/.
 * A re-run keeps the channel already set in n8n (see slack-setup.mjs).
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SETUP_NOTE, SLACK_NODE_TYPE, SLACK_SETUP, blankChannel, blankSlackChannels, keepLiveChannels, slackSetupNote, stableId,
} from './slack-setup.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };

const N8N_URL = (opt('--url') || process.env.N8N_URL || 'http://localhost:9090').replace(/\/+$/, '');
const KEY_FILE = opt('--key-file') || process.env.N8N_API_KEY_FILE;
const API_KEY = (process.env.N8N_API_KEY || (KEY_FILE ? readFileSync(KEY_FILE, 'utf8') : '')).trim();
const PUBLISH = !argv.includes('--no-publish');
if (!API_KEY) {
  console.error('Missing API key: pass --key-file <file> or set N8N_API_KEY_FILE.');
  process.exit(2);
}

// ----------------------------------------------------------------------------- settings
const CFG = {
  timezone: 'America/New_York',
  ollamaUrl: 'http://host.docker.internal:11434',
  model: 'hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M',
  modelLabel: 'Foundation-Sec-8B (local Ollama)',
  ingestPath: 'security-onion/alerts',
  runNowPath: 'soc/analysis/run',
  internalN8n: 'http://localhost:5678',   // n8n as seen from inside its own container
  tag: 'SOC pipeline',
};

const read = (rel) => readFileSync(path.join(ROOT, rel), 'utf8');
const secret = (file) => read(`secrets/${file}`).replace(/[\r\n]+$/, '');

// ----------------------------------------------------------------------------- API client
async function api(method, route, body) {
  const res = await fetch(`${N8N_URL}/api/v1${route}`, {
    method,
    headers: { 'X-N8N-API-KEY': API_KEY, accept: 'application/json', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const msg = data && typeof data === 'object' ? (data.message || JSON.stringify(data)) : String(data);
    throw new Error(`${method} ${route} -> HTTP ${res.status}: ${String(msg).slice(0, 700)}`);
  }
  return data;
}
async function listAll(route) {
  const out = [];
  let cursor;
  do {
    const sep = route.includes('?') ? '&' : '?';
    const page = await api('GET', `${route}${sep}limit=250${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`);
    out.push(...((page && page.data) || []));
    cursor = page && page.nextCursor;
  } while (cursor);
  return out;
}

// ----------------------------------------------------------------------------- builders
class Flow {
  constructor(name) { this.name = name; this.nodes = []; this.connections = {}; }
  add(name, type, typeVersion, position, parameters = {}, extra = {}) {
    if (this.nodes.some((n) => n.name === name)) throw new Error(`duplicate node name: ${name}`);
    this.nodes.push({ id: stableId(this.name, name), name, type, typeVersion, position, parameters, ...extra });
    return name;
  }
  link(from, to, { output = 0, input = 0, type = 'main' } = {}) {
    const byType = (this.connections[from] ??= {});
    const outputs = (byType[type] ??= []);
    while (outputs.length <= output) outputs.push([]);
    outputs[output].push({ node: to, type, index: input });
  }
  chain(...names) { for (let i = 1; i < names.length; i++) this.link(names[i - 1], names[i]); }
  note(name, position, width, height, content, color = 7) {
    return this.add(name, 'n8n-nodes-base.stickyNote', 1, position, { content, width, height, color });
  }
  /** Setup note beside this workflow's Slack node; the layout lives in slack-setup.mjs. */
  slackSetup() {
    const target = SLACK_SETUP[this.name]?.nodeName;
    if (!this.nodes.some((n) => n.type === SLACK_NODE_TYPE && n.name === target)) throw new Error(`${this.name}: no Slack node "${target}"`);
    if (this.nodes.some((n) => n.name === SETUP_NOTE)) throw new Error(`duplicate node name: ${SETUP_NOTE}`);
    this.nodes.push(slackSetupNote(this.name));
  }
}

/** n8n expression snippet that escapes a value for Slack mrkdwn (&, <, >). */
const esc = (x) => `String(${x} ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')`;

/** Filter / If conditions (filter version 4 = If 2.4 / Filter 2.4). */
const conditions = (combinator, list) => ({
  options: { caseSensitive: true, leftValue: '', typeValidation: 'strict', version: 4 },
  conditions: list.map((c, i) => ({ id: stableId('condition', JSON.stringify(c), String(i)), ...c })),
  combinator,
});
const isTrue = (leftValue) => ({ leftValue, rightValue: '', operator: { type: 'boolean', operation: 'true', singleValue: true } });
const equals = (leftValue, rightValue) => ({ leftValue, rightValue, operator: { type: 'string', operation: 'equals' } });
const gte = (leftValue, rightValue) => ({ leftValue, rightValue, operator: { type: 'number', operation: 'gte' } });

const assignment = (flow, name, type, value) => ({ id: stableId(flow, 'assign', name), name, value, type });

let CRED = {};
const credRef = (key) => ({ id: CRED[key].id, name: CRED[key].name });

function postgres(flow, name, position, query, replacement, extra = {}) {
  return flow.add(name, 'n8n-nodes-base.postgres', 2.9, position,
    { operation: 'executeQuery', query, options: replacement ? { queryReplacement: replacement } : {} },
    { credentials: { postgres: credRef('postgres') }, ...extra });
}
function slackText(flow, name, position, text, extra = {}) {
  return flow.add(name, 'n8n-nodes-base.slack', 2.7, position, {
    authentication: 'accessToken',
    resource: 'message',
    operation: 'post',
    select: 'channel',
    channelId: blankChannel(),   // chosen by ID in n8n; never committed (see slack-setup.mjs)
    messageType: 'text',
    text,
    otherOptions: { includeLinkToWorkflow: false, unfurl_links: false, unfurl_media: false },
  }, { credentials: { slackApi: credRef('slack') }, ...extra });
}
function code(flow, name, position, file, extra = {}) {
  return flow.add(name, 'n8n-nodes-base.code', 2, position,
    { mode: 'runOnceForAllItems', language: 'javaScript', jsCode: read(file) }, extra);
}
const webhookAuth = () => ({ credentials: { httpHeaderAuth: credRef('webhook') } });

const baseSettings = (extra = {}) => ({
  executionOrder: 'v1',
  saveManualExecutions: true,
  saveDataErrorExecution: 'all',
  saveDataSuccessExecution: 'all',
  saveExecutionProgress: false,
  timezone: CFG.timezone,
  callerPolicy: 'workflowsFromSameOwner',
  ...extra,
});

// ----------------------------------------------------------------------------- SOC-00 error handler
function buildErrorHandler() {
  const f = new Flow('SOC-00 · Error handler');
  f.note('About', [-40, -200], 900, 170,
    '## SOC-00 · Error handler\nRuns whenever SOC-01/02/03 fail. Logs the error to `soc.pipeline_errors` (the hourly health check '
    + 'counts these) and posts a short, escaped notice to Slack. Both steps continue on failure so a broken Slack token '
    + 'never hides the database record.');

  const trigger = f.add('On workflow error', 'n8n-nodes-base.errorTrigger', 1, [0, 0], {});
  const slackMessage = '={{ ' + [
    `':x: *SOC pipeline error* in _' + ${esc(`($json.workflow?.name ?? 'unknown workflow')`)} + '_'`,
    `($json.execution?.lastNodeExecuted ? ' at node *' + ${esc('$json.execution.lastNodeExecuted')} + '*' : '')`,
    `'\\n> ' + ${esc(`String($json.execution?.error?.message ?? $json.trigger?.error?.message ?? 'unknown error').slice(0, 700).replace(/\\s+/g, ' ')`)}`,
    `($json.execution?.id ? '\\n_Execution ' + $json.execution.id + ' · details in soc.pipeline_errors_' : '')`,
  ].join(' + ') + ' }}';
  const shape = f.add('Shape error record', 'n8n-nodes-base.set', 3.5, [240, 0], {
    mode: 'manual',
    assignments: {
      assignments: [
        assignment(f.name, 'workflow_id', 'string', "={{ $json.workflow?.id ?? '' }}"),
        assignment(f.name, 'workflow_name', 'string', "={{ $json.workflow?.name ?? 'unknown workflow' }}"),
        assignment(f.name, 'execution_id', 'string', "={{ $json.execution?.id ?? '' }}"),
        assignment(f.name, 'execution_url', 'string', "={{ $json.execution?.url ?? '' }}"),
        assignment(f.name, 'mode', 'string', "={{ $json.execution?.mode ?? $json.trigger?.mode ?? '' }}"),
        assignment(f.name, 'last_node', 'string', "={{ $json.execution?.lastNodeExecuted ?? '' }}"),
        assignment(f.name, 'error_message', 'string', "={{ $json.execution?.error?.message ?? $json.trigger?.error?.message ?? 'unknown error' }}"),
        assignment(f.name, 'error_stack', 'string', "={{ String($json.execution?.error?.stack ?? $json.trigger?.error?.stack ?? '').slice(0, 8000) }}"),
        assignment(f.name, 'slack_text', 'string', slackMessage),
      ],
    },
    includeOtherFields: false,
    options: {},
  });
  const log = postgres(f, 'Log to soc.pipeline_errors', [480, 0],
    'INSERT INTO soc.pipeline_errors (workflow_id, workflow_name, execution_id, execution_url, mode, last_node, error_message, error_stack)\n'
    + 'VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::text, left($7::text, 4000), $8::text)\nRETURNING id;',
    '={{ $json.workflow_id }},{{ $json.workflow_name }},{{ $json.execution_id }},{{ $json.execution_url }},{{ $json.mode }},{{ $json.last_node }},{{ $json.error_message }},{{ $json.error_stack }}',
    { onError: 'continueRegularOutput' });
  const notify = slackText(f, 'Notify Slack', [720, 0], "={{ $('Shape error record').first().json.slack_text }}",
    { onError: 'continueRegularOutput' });
  f.chain(trigger, shape, log, notify);
  f.slackSetup();
  return f;
}

// ----------------------------------------------------------------------------- SOC-01 ingest
function buildIngest() {
  const f = new Flow('SOC-01 · Security Onion ingest');
  f.note('About', [-40, -330], 1500, 290,
    '## SOC-01 · Security Onion alert ingest\n'
    + `**Webhook** \`POST /webhook/${CFG.ingestPath}\` (header \`X-SO-Token\`) → **Normalize, enrich & pre-dedup** `
    + '(ECS / Suricata / Sigma / Elastic Defend / Zeek / YARA → one schema; MITRE ATT&CK tactics, traffic direction, '
    + 'risk 0-100, entity and actor keys, secret redaction) → **Postgres buffer** `soc.ingest_alerts()` in one transaction '
    + '(exact re-deliveries dropped by `event_uid`, repeats folded into alert groups by `dedup_key`, suppression rules, '
    + 'dead-letter for bad payloads) → **202 Accepted** back to Security Onion.\n\n'
    + 'If the database is down the webhook answers 500, so ElastAlert retries; nothing is lost.\n'
    + '**Critical fast path:** newly opened critical / risk ≥ 90 groups → rate-limited Slack heads-up (one per 5 min) → '
    + 'starts the LLM batch analysis right away instead of waiting for the 10-minute schedule.\n'
    + 'Successful executions are not stored (high volume); failed ones are, and go to SOC-00.');
  f.note('Fast path note', [1020, 230], 1180, 120,
    '### Critical fast path\nOnly runs when this request opened a new critical group. `soc.notify_gate()` allows one heads-up per 5 minutes '
    + 'and counts the rest, so an alert storm becomes one message plus the batch report.', 3);

  const hook = f.add('Security Onion webhook', 'n8n-nodes-base.webhook', 2.3, [0, 0], {
    httpMethod: 'POST',
    path: CFG.ingestPath,
    authentication: 'headerAuth',
    responseMode: 'responseNode',
    options: {},
  }, { webhookId: stableId(f.name, 'webhook'), ...webhookAuth() });

  const normalize = code(f, 'Normalize, enrich & pre-dedup', [240, 0], 'n8n/code/ingest-normalize.js',
    { notes: 'Normalization, validation, enrichment, correlation keys and fingerprinting. See the comment at the top of the code.' });

  const buffer = postgres(f, 'Buffer in Postgres (dedup + group)', [480, 0],
    'SELECT soc.ingest_alerts($1::jsonb, $2::jsonb, $3::int, $4::text, $5::jsonb) AS result;',
    '={{ JSON.stringify($json.alerts) }},{{ JSON.stringify($json.rejects) }},{{ $json.received }},{{ $json.source }},{{ JSON.stringify($json.meta) }}',
    { retryOnFail: true, maxTries: 3, waitBetweenTries: 2000 });

  const respond = f.add('202 Accepted', 'n8n-nodes-base.respondToWebhook', 1.5, [720, 0], {
    respondWith: 'json',
    responseBody: "={{ { status: 'accepted', request_id: $json.result.request_id, received: $json.result.received, "
      + 'new_events: $json.result.new_events, duplicates: $json.result.duplicates, suppressed: $json.result.suppressed, '
      + 'rejected: $json.result.rejected, groups_created: $json.result.groups_created, groups_merged: $json.result.groups_merged } }}',
    options: { responseCode: 202 },
  });

  const split = f.add('New alert groups', 'n8n-nodes-base.splitOut', 1, [960, 0], {
    fieldToSplitOut: 'result.new_groups',
    include: 'noOtherFields',
    options: {},
  });
  const critical = f.add('Critical only', 'n8n-nodes-base.filter', 2.4, [1180, 0], {
    conditions: conditions('or', [gte('={{ $json.severity }}', 4), gte('={{ $json.risk_score }}', 90)]),
    looseTypeValidation: false,
    options: {},
  });
  const collect = f.add('Collect critical signals', 'n8n-nodes-base.aggregate', 1, [1400, 0], {
    aggregate: 'aggregateAllItemData',
    destinationFieldName: 'critical',
    include: 'allFields',
    options: {},
  });
  const gate = postgres(f, 'Rate limit (notify gate)', [1620, 0],
    "SELECT soc.notify_gate('critical-fastpath', 300, $1::int) AS gate;",
    '={{ $json.critical.length }}');
  const allowed = f.add('Heads-up allowed?', 'n8n-nodes-base.if', 2.4, [1840, 0], {
    conditions: conditions('and', [isTrue('={{ $json.gate.allowed }}')]),
    looseTypeValidation: false,
    options: {},
  });

  const C = "$('Collect critical signals').first().json.critical";
  const headsUp = '={{ ' + [
    `':rotating_light: *Critical detection from Security Onion* — AI triage of the full batch follows in the next report.\\n'`,
    `${C}.slice(0, 5).map(g => '• *' + ${esc("(g.rule_name ?? 'unknown rule')")} + '* · '`
      + ` + ${esc("(g.host_name ?? ((g.src_ip ?? '?') + ' → ' + (g.dst_ip ?? '?')))")}`
      + ` + ' · risk ' + g.risk_score + (g.event_count > 1 ? ' · ' + g.event_count + ' alerts' : '')).join('\\n')`,
    `(${C}.length > 5 ? '\\n…and ' + (${C}.length - 5) + ' more critical signal(s)' : '')`,
    `($json.gate.suppressed_since_last > 0 ? '\\n_' + $json.gate.suppressed_since_last + ' more critical signal(s) arrived during the last quiet period; they are in the batch queue._' : '')`,
  ].join(' + ') + ' }}';
  const slack = slackText(f, 'Slack heads-up', [2080, -100], headsUp,
    { onError: 'continueRegularOutput', retryOnFail: true, maxTries: 2, waitBetweenTries: 3000 });

  const kick = f.add('Start LLM analysis now', 'n8n-nodes-base.httpRequest', 4.2, [2320, -100], {
    method: 'POST',
    url: `${CFG.internalN8n}/webhook/${CFG.runNowPath}`,
    authentication: 'genericCredentialType',
    genericAuthType: 'httpHeaderAuth',
    options: { timeout: 10000 },
  }, { onError: 'continueRegularOutput', ...webhookAuth() });

  f.chain(hook, normalize, buffer, respond, split, critical, collect, gate, allowed);
  f.link(allowed, slack, { output: 0 });
  f.link(slack, kick);
  f.slackSetup();
  return f;
}

// ----------------------------------------------------------------------------- SOC-02 batch analysis
function buildAnalysis() {
  const f = new Flow('SOC-02 · Batch AI triage → Slack');
  f.note('About', [-40, -420], 1900, 330,
    '## SOC-02 · Batch AI triage (local LLM → Slack)\n'
    + `Every 10 minutes, on demand (\`POST /webhook/${CFG.runNowPath}\`), or manually:\n`
    + '1. **Claim batch** – `soc.claim_batch()`: single-flight (advisory lock), up to 300 alert groups by risk, '
    + 'recovers stale batches, retries failed groups up to 3 times.\n'
    + '2. **Correlate** – entity clusters, kill-chain stages, network + host evidence, repeat actors, 24 h history; '
    + 'builds a compact context (top signals in detail, the rest summarised).\n'
    + `3. **Basic LLM Chain + Ollama** (${CFG.modelLabel}) with a **Structured Output Parser** (JSON schema, no auto-fix).\n`
    + '4. **Save** the report and the exact LLM context in `soc.analysis_batches` (audit / replay).\n'
    + '5. **Slack** Block Kit report (escaped, `@here` only for high/critical) and the message timestamp is recorded.\n\n'
    + 'LLM failure → groups re-queued, the run fails into SOC-00. Tune everything in **Config**.');
  f.note('LLM note', [1060, 380], 760, 150,
    '### Local LLM\nOllama on the host (`host.docker.internal:11434`), JSON mode, temperature 0.1, 12k context, up to 4096 '
    + 'output tokens: the model reasons before it answers (even with thinking off), and that uses the same budget. '
    + 'No auto-fix: an answer that does not fit the schema re-queues the batch, because a repair call cannot see the '
    + 'alerts and may invent a report.', 4);

  const schedule = f.add('Every 10 minutes', 'n8n-nodes-base.scheduleTrigger', 1.2, [0, -60], {
    rule: { interval: [{ field: 'minutes', minutesInterval: 10 }] },
  });
  const runNow = f.add('Run analysis now (API)', 'n8n-nodes-base.webhook', 2.3, [0, 140], {
    httpMethod: 'POST',
    path: CFG.runNowPath,
    authentication: 'headerAuth',
    responseMode: 'onReceived',
    options: {
      responseCode: { values: { responseCode: 'customCode', customCode: 202 } },
      responseData: '{"status":"analysis started"}',
    },
  }, { webhookId: stableId(f.name, 'run-now'), ...webhookAuth() });
  const manual = f.add('Run manually', 'n8n-nodes-base.manualTrigger', 1, [0, 340], {});

  const config = f.add('Config', 'n8n-nodes-base.set', 3.5, [240, 140], {
    mode: 'manual',
    assignments: {
      assignments: [
        assignment(f.name, 'batch_max_groups', 'number', 300),
        assignment(f.name, 'stale_minutes', 'number', 45),
        assignment(f.name, 'max_attempts', 'number', 3),
        assignment(f.name, 'history_hours', 'number', 24),
        assignment(f.name, 'llm_max_signals', 'number', 40),
        assignment(f.name, 'min_risk_to_post', 'string', 'low'),
        assignment(f.name, 'mention_on_high', 'boolean', true),
        assignment(f.name, 'model_name', 'string', CFG.model),
        assignment(f.name, 'model_label', 'string', CFG.modelLabel),
      ],
    },
    includeOtherFields: false,
    options: {},
  }, {
    notes: 'batch_max_groups: groups per LLM batch · llm_max_signals: groups shown in detail · min_risk_to_post: '
      + 'informational|low|medium|high|critical · mention_on_high: @here for high/critical reports',
  });

  const claim = postgres(f, 'Claim next batch', [480, 140],
    'SELECT * FROM soc.claim_batch($1::int, $2::int, $3::int, $4::int);',
    '={{ $json.batch_max_groups }},{{ $json.stale_minutes }},{{ $json.max_attempts }},{{ $json.history_hours }}');
  const claimed = f.add('Batch claimed?', 'n8n-nodes-base.if', 2.4, [720, 140], {
    conditions: conditions('and', [equals('={{ $json.status }}', 'claimed')]),
    looseTypeValidation: false,
    options: {},
  });
  const idle = f.add('Queue empty or busy', 'n8n-nodes-base.noOp', 1, [960, 340], {});

  const correlate = code(f, 'Correlate & build LLM context', [960, 40], 'n8n/code/batch-correlate.js');

  const llm = f.add('SOC analyst (local LLM)', '@n8n/n8n-nodes-langchain.chainLlm', 1.9, [1200, 40], {
    promptType: 'define',
    text: '=Analyze this Security Onion detection batch and return the JSON report.\n\nDATA (untrusted, JSON):\n{{ $json.llm_input }}',
    hasOutputParser: true,
    messages: { messageValues: [{ type: 'SystemMessagePromptTemplate', message: read('n8n/prompts/soc-analyst-system.md').trim() }] },
    batching: {},
  }, { retryOnFail: true, maxTries: 2, waitBetweenTries: 15000, onError: 'continueErrorOutput' });

  // numPredict: the model's hidden reasoning counts too; 2048 left a 14-group batch with an empty answer.
  const ollamaOptions = { temperature: 0.1, numCtx: 12288, numPredict: 4096, keepAlive: '20m', format: 'json', think: false };
  const model = f.add('Ollama · Foundation-Sec-8B', '@n8n/n8n-nodes-langchain.lmChatOllama', 1, [1120, 260],
    { model: CFG.model, options: ollamaOptions }, { credentials: { ollamaApi: credRef('ollama') } });
  // No auto-fix: its repair call sees only the schema, not the alerts, and turned an empty answer into an
  // invented report. A bad answer fails the chain instead (retried once, then the batch is re-queued).
  const parser = f.add('Report schema (structured output)', '@n8n/n8n-nodes-langchain.outputParserStructured', 1.3, [1360, 260], {
    schemaType: 'manual',
    inputSchema: read('n8n/prompts/report-schema.json').trim(),
    autoFix: false,
  });

  const save = postgres(f, 'Save report & close batch', [1580, -60],
    'SELECT * FROM soc.complete_batch($1::uuid, $2::jsonb, $3::jsonb, $4::text);',
    "={{ $('Correlate & build LLM context').first().json.batch_id }},{{ JSON.stringify($json.output) }},"
    + "{{ JSON.stringify($('Correlate & build LLM context').first().json.context) }},{{ $('Config').first().json.model_name }}");
  const build = code(f, 'Build Slack report', [1820, -60], 'n8n/code/slack-report.js');
  const worth = f.add('Worth posting?', 'n8n-nodes-base.if', 2.4, [2060, -60], {
    conditions: conditions('and', [isTrue('={{ $json.post }}')]),
    looseTypeValidation: false,
    options: {},
  });
  const quiet = f.add('Below posting threshold', 'n8n-nodes-base.noOp', 1, [2300, 120], {});
  const slack = f.add('Post report to Slack', 'n8n-nodes-base.slack', 2.7, [2300, -160], {
    authentication: 'accessToken',
    resource: 'message',
    operation: 'post',
    select: 'channel',
    channelId: blankChannel(),   // chosen by ID in n8n; never committed (see slack-setup.mjs)
    messageType: 'block',
    blocksUi: '={{ $json.payload }}',
    text: '={{ $json.text }}',
    otherOptions: { includeLinkToWorkflow: false, unfurl_links: false, unfurl_media: false },
  }, { credentials: { slackApi: credRef('slack') }, retryOnFail: true, maxTries: 3, waitBetweenTries: 5000, onError: 'continueErrorOutput' });
  f.slackSetup();
  const delivered = postgres(f, 'Record Slack delivery', [2540, -260],
    'SELECT soc.record_slack_delivery($1::uuid, $2::text, $3::text);',
    "={{ $('Build Slack report').first().json.batch_id }},{{ $json.channel }},{{ $json.ts ?? $json.message?.ts }}");
  const slackFailed = f.add('Slack delivery failed', 'n8n-nodes-base.stopAndError', 1, [2540, -60], {
    errorType: 'errorMessage',
    errorMessage: "={{ 'Slack delivery failed for batch ' + $('Build Slack report').first().json.batch_id + ': ' "
      + "+ String($json.error?.message ?? $json.error ?? 'unknown error').slice(0, 400) + ' (the report is saved in soc.analysis_batches)' }}",
  });

  const requeue = postgres(f, 'Re-queue batch (LLM failed)', [1580, 160],
    'SELECT soc.fail_batch($1::uuid, $2::text, $3::int) AS result;',
    "={{ $('Correlate & build LLM context').first().json.batch_id }},"
    + "{{ String($json.error?.message ?? $json.error ?? $json.message ?? 'LLM analysis failed').slice(0, 1500) }},"
    + "{{ $('Config').first().json.max_attempts }}");
  const llmFailed = f.add('Fail run (batch re-queued)', 'n8n-nodes-base.stopAndError', 1, [1820, 160], {
    errorType: 'errorMessage',
    errorMessage: "={{ 'LLM analysis failed for batch ' + $json.result.batch_id + '; re-queued ' + $json.result.requeued "
      + "+ ' group(s), gave up on ' + $json.result.gave_up + '.' }}",
  });

  for (const t of [schedule, runNow, manual]) f.link(t, config);
  f.chain(config, claim, claimed);
  f.link(claimed, correlate, { output: 0 });
  f.link(claimed, idle, { output: 1 });
  f.link(correlate, llm);
  f.link(model, llm, { type: 'ai_languageModel' });
  f.link(parser, llm, { type: 'ai_outputParser' });
  f.link(llm, save, { output: 0 });
  f.link(llm, requeue, { output: 1 });
  f.link(requeue, llmFailed);
  f.chain(save, build, worth);
  f.link(worth, slack, { output: 0 });
  f.link(worth, quiet, { output: 1 });
  f.link(slack, delivered, { output: 0 });
  f.link(slack, slackFailed, { output: 1 });
  return f;
}

// ----------------------------------------------------------------------------- SOC-03 maintenance & health
function buildMaintenance() {
  const f = new Flow('SOC-03 · Health & retention');
  f.note('About', [-40, -260], 1000, 220,
    '## SOC-03 · Pipeline health & data retention\n'
    + '**Hourly (:07)** `soc.health_check()` looks for: no data / silence from Security Onion, LLM backlog, old queue items, '
    + 'failed batches or groups, dead-letter payloads and workflow errors. Slack is only told when the set of problems '
    + 'changes (or every 6 h while it persists), plus one all-clear message.\n'
    + '**Daily 03:15** `soc.run_retention()` deletes raw events after 30 days, analysed groups after 90 days and '
    + 'reports after 365 days (the n8n login cannot delete anything else).');

  const hourly = f.add('Hourly at :07', 'n8n-nodes-base.scheduleTrigger', 1.2, [0, 0], {
    rule: { interval: [{ field: 'hours', hoursInterval: 1, triggerAtMinute: 7 }] },
  });
  const health = postgres(f, 'Check pipeline health', [240, 0],
    'SELECT * FROM soc.health_check(12, 1000, 90, 6);  -- silence hours, backlog limit, queue age minutes, re-notify hours');
  const changed = f.add('Notify?', 'n8n-nodes-base.if', 2.4, [480, 0], {
    conditions: conditions('and', [isTrue('={{ $json.notify }}')]),
    looseTypeValidation: false,
    options: {},
  });
  const M = '$json.metrics';
  const healthText = '={{ ' + [
    `($json.ok ? ':large_green_circle: *SOC pipeline is healthy again.*' : ':warning: *SOC pipeline needs attention*\\n' + $json.issues.map(i => '• ' + i.message).join('\\n'))`,
    `'\\n_Queue: ' + ${M}.queue_pending + ' pending, ' + ${M}.queue_retry + ' retry · last 24 h: ' + ${M}.events_last_24h + ' alerts, '`
      + ` + ${M}.batches_ok_24h + ' LLM batches ok, ' + ${M}.batches_failed_24h + ' failed · last alert: '`
      + ` + (${M}.last_ingest_utc ? String(${M}.last_ingest_utc).slice(0, 16).replace('T', ' ') + ' UTC' : 'never') + '_'`,
  ].join(' + ') + ' }}';
  const post = slackText(f, 'Post health status', [720, -80], healthText,
    { retryOnFail: true, maxTries: 2, waitBetweenTries: 5000 });
  f.slackSetup();
  const ok = f.add('Nothing new', 'n8n-nodes-base.noOp', 1, [720, 120], {});

  const daily = f.add('Daily at 03:15', 'n8n-nodes-base.scheduleTrigger', 1.2, [0, 320], {
    rule: { interval: [{ field: 'days', daysInterval: 1, triggerAtHour: 3, triggerAtMinute: 15 }] },
  });
  const retention = postgres(f, 'Apply retention policy', [240, 320],
    'SELECT soc.run_retention(30, 90, 365) AS result;  -- event days, group days, report days');

  f.chain(hourly, health, changed);
  f.link(changed, post, { output: 0 });
  f.link(changed, ok, { output: 1 });
  f.link(daily, retention);
  return f;
}

// ----------------------------------------------------------------------------- deploy
async function ensureCredentials() {
  const defs = {
    postgres: {
      name: 'SOC Postgres buffer', type: 'postgres',
      data: { host: 'soc-postgres', port: 5432, database: 'soc', user: 'soc_n8n', password: secret('pg_n8n_password.txt'),
        ssl: 'disable', allowUnauthorizedCerts: false, maxConnections: 10, sshTunnel: false },
    },
    webhook: {
      name: 'SOC webhook token (X-SO-Token)', type: 'httpHeaderAuth',
      data: { name: 'X-SO-Token', value: secret('webhook_token.txt') },
    },
    ollama: { name: 'Ollama (local host)', type: 'ollamaApi', data: { baseUrl: CFG.ollamaUrl } },
    slack: {
      name: 'SOC Slack bot', type: 'slackApi', keepExisting: true,
      data: { accessToken: 'xoxb-REPLACE-ME', signatureSecret: 'REPLACE-ME' },
    },
  };
  const existing = await listAll('/credentials');
  const out = {};
  for (const [key, def] of Object.entries(defs)) {
    const found = existing.find((c) => c.name === def.name && c.type === def.type);
    if (found && def.keepExisting) {
      out[key] = found;
      console.log(`  = credential "${def.name}" kept as is`);
    } else if (found) {
      await api('PATCH', `/credentials/${found.id}`, { name: def.name, data: def.data });
      out[key] = found;
      console.log(`  ~ credential "${def.name}" updated`);
    } else {
      out[key] = await api('POST', '/credentials', { name: def.name, type: def.type, data: def.data });
      console.log(`  + credential "${def.name}" created`);
    }
  }
  return out;
}

async function ensureTag(name) {
  const tags = await listAll('/tags');
  return tags.find((t) => t.name === name) || api('POST', '/tags', { name });
}

async function upsertWorkflow(flow, settings, existing) {
  const found = existing.find((w) => w.name === flow.name && !w.isArchived);
  const live = found ? await api('GET', `/workflows/${found.id}`) : null;
  for (const name of keepLiveChannels(flow.nodes, live)) {
    console.log(`  ! "${flow.name}": no Slack channel yet for "${name}"; set it in n8n (see the Slack setup note)`);
  }
  const body = { name: flow.name, nodes: flow.nodes, connections: flow.connections, settings };
  const wf = found ? await api('PUT', `/workflows/${found.id}`, body) : await api('POST', '/workflows', body);
  console.log(`  ${found ? '~' : '+'} workflow "${flow.name}" (${wf.id})`);
  return wf;
}

async function main() {
  console.log(`n8n: ${N8N_URL}`);
  console.log('Credentials');
  CRED = await ensureCredentials();

  console.log('Workflows');
  const existing = await listAll('/workflows');
  const tag = await ensureTag(CFG.tag);
  const errorWf = await upsertWorkflow(buildErrorHandler(), baseSettings(), existing);
  const linked = { errorWorkflow: String(errorWf.id) };
  const deployed = [
    errorWf,
    await upsertWorkflow(buildIngest(), baseSettings({ ...linked, saveDataSuccessExecution: 'none', executionTimeout: 120 }), existing),
    await upsertWorkflow(buildAnalysis(), baseSettings({ ...linked, executionTimeout: 1800 }), existing),
    await upsertWorkflow(buildMaintenance(), baseSettings({ ...linked, executionTimeout: 300 }), existing),
  ];

  for (const wf of deployed) {
    await api('PUT', `/workflows/${wf.id}/tags`, [{ id: tag.id }]);
    if (!PUBLISH) continue;
    const current = await api('GET', `/workflows/${wf.id}`);
    if (current.active && current.activeVersionId === current.versionId) { console.log(`  = "${wf.name}" already published`); continue; }
    try {
      await api('POST', `/workflows/${wf.id}/publish`, {});
      console.log(`  ✓ published "${wf.name}"`);
    } catch (e) {
      console.log(`  ! "${wf.name}" not published: ${e.message}`);
    }
  }

  console.log('Export');
  const outDir = path.join(ROOT, 'workflows');
  mkdirSync(outDir, { recursive: true });
  for (const wf of deployed) {
    const full = await api('GET', `/workflows/${wf.id}`);
    const file = path.join(outDir, `${full.name.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '')}.json`);
    const clean = { name: full.name, nodes: blankSlackChannels(full.nodes), connections: full.connections, settings: full.settings, pinData: {}, tags: [{ name: CFG.tag }] };
    writeFileSync(file, JSON.stringify(clean, null, 2) + '\n');
    console.log(`  ${path.relative(ROOT, file)}`);
  }

  console.log('\nEndpoints');
  console.log(`  Security Onion → POST ${N8N_URL}/webhook/${CFG.ingestPath}  (header X-SO-Token)`);
  console.log(`  Run analysis now → POST ${N8N_URL}/webhook/${CFG.runNowPath}  (header X-SO-Token)`);
}

main().catch((e) => { console.error(`Deploy failed: ${e.message}`); process.exit(1); });
