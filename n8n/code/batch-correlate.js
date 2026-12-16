/**
 * SOC-02 · Correlate the claimed batch and build a compact, token-efficient context for the local LLM.
 *
 * Input : one row from soc.claim_batch() (groups_json = deduplicated alert groups, history_json = 24 h entity history)
 * Output: one item { batch_id, llm_input (JSON text for the prompt), context (same, stored for audit), stats }
 *
 * Correlation done here (deterministic, before the LLM sees anything):
 *   - entity clustering: all signals that touch the same internal asset
 *   - kill-chain progression: an asset hit by several ATT&CK tactics in order
 *   - network + host evidence: Suricata/Zeek AND Sigma/Defend/YARA on the same asset
 *   - repeat actors: one external/internal source touching several assets (horizontal scans, spraying)
 *   - history: the same asset already produced signals in the previous 24 h
 */
const cfg = $('Config').first().json;
const MAX_SIGNALS = Number(cfg.llm_max_signals) || 40;
const MAX_INCIDENTS = 6;
const MAX_ACTORS = 6;
const KILL_CHAIN = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
  'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];
const SEV = ['unknown', 'low', 'medium', 'high', 'critical'];
const NETWORK_SOURCES = new Set(['suricata', 'zeek']);
const HOST_SOURCES = new Set(['sigma', 'endpoint', 'yara', 'elastic-rule']);

const claim = $input.first().json;
const groups = Array.isArray(claim.groups_json) ? claim.groups_json : [];
const history = new Map((Array.isArray(claim.history_json) ? claim.history_json : []).map((h) => [h.entity_key, h]));

const cut = (s, n) => (s === undefined || s === null ? undefined : (String(s).length > n ? String(s).slice(0, n - 1) + '…' : String(s)));
const iso = (t) => (t ? new Date(t).toISOString().replace('.000Z', 'Z') : undefined);
const prune = (o) => {
  for (const k of Object.keys(o)) {
    const v = o[k];
    if (v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)) delete o[k];
  }
  return o;
};

// 1) Stable short references, highest risk first (SQL already sorted).
groups.forEach((g, i) => { g.ref = 'G' + (i + 1); });

// 2) Asset aliasing: host-based alerts say which internal IP belongs to which host, so network alerts
//    keyed "ip:10.0.0.5" and endpoint alerts keyed "host:web01" end up in the same cluster.
const alias = new Map();
for (const g of groups) {
  if (g.host && g.host_ip) alias.set('ip:' + g.host_ip, 'host:' + String(g.host).toLowerCase());
}
const canon = (key) => (key && alias.get(key)) || key;
for (const g of groups) {
  g.entity_original = g.entity;
  g.entity = canon(g.entity);
  g.actor = canon(g.actor);
}

// 3) Entity clustering.
const entities = new Map();
for (const g of groups) {
  const key = g.entity || 'unknown';
  if (!entities.has(key)) {
    entities.set(key, { entity: key, originals: new Set(), refs: [], rules: new Set(), tactics: new Set(), sources: new Set(), actors: new Set(), events: 0, maxRisk: 0, maxSev: 0 });
  }
  const e = entities.get(key);
  if (g.entity_original) e.originals.add(g.entity_original);
  e.refs.push(g.ref);
  if (g.rule) e.rules.add(g.rule);
  for (const t of g.tactics || []) e.tactics.add(t);
  e.sources.add(g.source_type);
  if (g.actor) e.actors.add(g.actor);
  e.events += Number(g.count) || 0;
  e.maxRisk = Math.max(e.maxRisk, Number(g.risk) || 0);
  e.maxSev = Math.max(e.maxSev, Number(g.severity) || 0);
}

/** 24 h history of an asset, merged over every key it was seen under (host name and its IP). */
function historyOf(keys) {
  let out = null;
  for (const k of new Set(keys)) {
    const h = history.get(k);
    if (!h) continue;
    out = out || { prior_signals: 0, prior_events: 0, prior_rules: [] };
    out.prior_signals += Number(h.prior_signals) || 0;
    out.prior_events += Number(h.prior_events) || 0;
    for (const r of h.prior_rules || []) if (r && !out.prior_rules.includes(r)) out.prior_rules.push(r);
  }
  return out;
}

const incidents = [];
for (const e of entities.values()) {
  if (e.entity === 'unknown') continue;
  const tactics = KILL_CHAIN.filter((t) => e.tactics.has(t));
  const sources = [...e.sources];
  const hist = historyOf([e.entity, ...e.originals]);
  const flags = [];
  if (tactics.length >= 2) flags.push('multi_stage');
  if (sources.some((s) => NETWORK_SOURCES.has(s)) && sources.some((s) => HOST_SOURCES.has(s))) flags.push('network_and_host_evidence');
  if (e.rules.size >= 3) flags.push('many_detections');
  if (hist && hist.prior_signals > 0) flags.push('seen_in_previous_24h');
  const score = Math.min(100, e.maxRisk
    + 8 * Math.max(0, tactics.length - 1)
    + (flags.includes('network_and_host_evidence') ? 12 : 0)
    + Math.min(10, Math.round(Math.log2(1 + e.events) * 2))
    + (hist ? 5 : 0));
  incidents.push(prune({
    entity: e.entity,
    correlation_score: score,
    flags,
    tactics,
    signals: e.refs.slice(0, 12),
    distinct_rules: e.rules.size,
    events: e.events,
    max_severity: SEV[e.maxSev],
    actors: [...e.actors].slice(0, 5),
    also_known_as: [...e.originals].filter((k) => k !== e.entity).slice(0, 3),
    history_24h: hist ? prune({ prior_signals: hist.prior_signals, prior_events: hist.prior_events, prior_rules: hist.prior_rules.slice(0, 5) }) : undefined,
  }));
}
incidents.sort((a, b) => b.correlation_score - a.correlation_score);
const incidentCandidates = incidents.filter((i) => (i.flags && i.flags.length) || i.correlation_score >= 60).slice(0, MAX_INCIDENTS);

// 4) Repeat actors: one source touching several assets.
const actors = new Map();
for (const g of groups) {
  if (!g.actor) continue;
  if (!actors.has(g.actor)) actors.set(g.actor, { actor: g.actor, targets: new Set(), rules: new Set(), refs: [], events: 0 });
  const a = actors.get(g.actor);
  if (g.entity) a.targets.add(g.entity);
  if (g.rule) a.rules.add(g.rule);
  a.refs.push(g.ref);
  a.events += Number(g.count) || 0;
}
const repeatActors = [...actors.values()]
  .filter((a) => a.targets.size >= 2 || a.rules.size >= 3)
  .sort((x, y) => y.targets.size - x.targets.size || y.events - x.events)
  .slice(0, MAX_ACTORS)
  .map((a) => ({ actor: a.actor, targets: a.targets.size, distinct_rules: a.rules.size, events: a.events, signals: a.refs.slice(0, 10) }));

// 5) Mix statistics.
const severityMix = { critical: 0, high: 0, medium: 0, low: 0 };
const sourceMix = {};
for (const g of groups) {
  const label = SEV[Number(g.severity) || 0];
  if (severityMix[label] !== undefined) severityMix[label] += 1;
  sourceMix[g.source_type] = (sourceMix[g.source_type] || 0) + 1;
}

// 6) Compact signal list for the prompt (top N in detail, the rest summarised).
const endpoint = (ip, port) => (ip ? (port !== undefined && port !== null ? ip + ':' + port : ip) : undefined);
const signals = groups.slice(0, MAX_SIGNALS).map((g) => prune({
  id: g.ref,
  type: g.source_type,
  rule: cut(g.rule, 140),
  rule_id: g.rule_id,
  category: cut(g.category, 60),
  sev: SEV[Number(g.severity) || 0],
  risk: g.risk,
  count: g.count,
  first: iso(g.first_seen),
  last: iso(g.last_seen),
  src: g.src,
  dst: endpoint(g.dst, g.dst_port),
  proto: g.proto,
  dir: g.direction !== 'unknown' ? g.direction : undefined,
  asset: g.entity,
  host: g.host,
  user: g.user,
  process: cut(g.process, 80),
  file: cut(g.file, 80),
  hash: g.hash,
  domain: cut(g.domain, 80),
  url: cut(g.url, 120),
  tactics: g.tactics,
  techniques: g.techniques,
  msg: cut(g.message, 160),
  retry: Number(g.attempt) > 1 ? Number(g.attempt) : undefined,
}));
const omittedGroups = groups.slice(MAX_SIGNALS);
const omitted = omittedGroups.length ? {
  signals: omittedGroups.length,
  events: omittedGroups.reduce((n, g) => n + (Number(g.count) || 0), 0),
  by_severity: omittedGroups.reduce((m, g) => { const l = SEV[Number(g.severity) || 0]; m[l] = (m[l] || 0) + 1; return m; }, {}),
  top_rules: Object.entries(omittedGroups.reduce((m, g) => { if (g.rule) m[g.rule] = (m[g.rule] || 0) + (Number(g.count) || 0); return m; }, {}))
    .sort((a, b) => b[1] - a[1]).slice(0, 8).map(([rule, events]) => ({ rule: cut(rule, 100), events })),
} : undefined;

const context = prune({
  batch: {
    id: claim.batch_id,
    window_utc: [iso(claim.window_start), iso(claim.window_end)],
    signals: Number(claim.group_count) || groups.length,
    events: Number(claim.event_count) || 0,
    backlog_after_this_batch: Number(claim.backlog) || 0,
  },
  severity_mix: severityMix,
  source_mix: sourceMix,
  incident_candidates: incidentCandidates,
  repeat_actors: repeatActors,
  signals,
  omitted_signals: omitted,
});

return [{
  json: {
    batch_id: claim.batch_id,
    llm_input: JSON.stringify(context),
    context,
    stats: {
      signals: Number(claim.group_count) || groups.length,
      events: Number(claim.event_count) || 0,
      window_start: iso(claim.window_start),
      window_end: iso(claim.window_end),
      backlog: Number(claim.backlog) || 0,
      severity_mix: severityMix,
      source_mix: sourceMix,
      incident_candidates: incidentCandidates.length,
      top_entities: incidentCandidates.slice(0, 3).map((i) => i.entity),
      prompt_chars: JSON.stringify(context).length,
    },
  },
}];
