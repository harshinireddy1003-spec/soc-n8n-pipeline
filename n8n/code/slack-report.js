/**
 * SOC-02 · Turn the LLM's structured report into a Slack Block Kit message.
 *
 * Safety: every model- or alert-derived string is escaped for Slack (&, <, >), so text in alerts cannot
 * create @channel/@here pings, user mentions or disguised links. Only this template adds a mention.
 */
const cfg = $('Config').first().json;
const prep = $('Correlate & build LLM context').first().json;
const llm = $('SOC analyst (local LLM)').first().json;
const saved = $input.first().json;                    // row returned by soc.complete_batch()
const report = (llm && llm.output && typeof llm.output === 'object') ? llm.output : {};
const stats = prep.stats || {};

const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
const ICON = { critical: ':red_circle:', high: ':large_orange_circle:', medium: ':large_yellow_circle:', low: ':large_blue_circle:', informational: ':white_circle:' };
const ASSESS = { likely_malicious: 'likely malicious', needs_investigation: 'needs investigation', likely_benign: 'likely benign' };

const esc = (s) => String(s === undefined || s === null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const cut = (s, n) => { const t = String(s === undefined || s === null ? '' : s).trim(); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
const level = (v) => {
  const s = String(v || '').toLowerCase().trim();
  if (s.startsWith('crit')) return 'critical';
  if (s.startsWith('high')) return 'high';
  if (s.startsWith('med')) return 'medium';
  if (s.startsWith('low')) return 'low';
  if (s.startsWith('info') || s === 'none') return 'informational';
  return 'medium';
};
const arr = (v) => (Array.isArray(v) ? v : []);
const list = (v, n) => arr(v).slice(0, n).map((x) => esc(cut(x, 60))).join(', ');
const section = (text) => ({ type: 'section', text: { type: 'mrkdwn', text: cut(text, 2900) } });
const hhmm = (t) => (t ? String(t).slice(11, 16) : '?');

const overall = level(report.overall_risk || saved.overall_risk);
const rank = LEVELS.indexOf(overall);
const minRank = LEVELS.indexOf(level(cfg.min_risk_to_post || 'low'));
const mention = cfg.mention_on_high && rank >= LEVELS.indexOf('high') ? '<!here> ' : '';
const batchShort = String(prep.batch_id || '').slice(0, 8);
const mix = stats.severity_mix || {};
const windowText = stats.window_start ? `${String(stats.window_start).slice(0, 10)} ${hhmm(stats.window_start)}–${hhmm(stats.window_end)} UTC` : 'n/a';
const llmSeconds = saved.llm_seconds !== undefined && saved.llm_seconds !== null ? `${Math.round(Number(saved.llm_seconds))}s` : 'n/a';

const blocks = [];
blocks.push({ type: 'header', text: { type: 'plain_text', text: cut(`SOC batch report · ${overall.toUpperCase()} risk`, 150), emoji: true } });
blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text: cut(
  `${ICON[overall]} Batch \`${batchShort}\` · ${stats.signals || 0} signals from ${stats.events || 0} alerts · ${windowText} · ${esc(cfg.model_label)} · ${llmSeconds}`
  + (stats.backlog ? ` · backlog ${stats.backlog}` : ''), 2900) }] });
blocks.push(section(`${mention}*Summary*\n${esc(cut(report.executive_summary || 'The model returned no summary.', 1500))}`));
blocks.push({ type: 'section', fields: [
  { type: 'mrkdwn', text: `*Severity mix*\n:red_circle: ${mix.critical || 0}  :large_orange_circle: ${mix.high || 0}  :large_yellow_circle: ${mix.medium || 0}  :large_blue_circle: ${mix.low || 0}` },
  { type: 'mrkdwn', text: `*Confidence*\n${esc(cut(report.confidence || 'n/a', 40))}` },
] });

const findings = arr(report.key_findings).slice(0, 5);
if (findings.length) {
  blocks.push({ type: 'divider' });
  blocks.push(section('*Key findings*\n' + findings.map((f) => {
    const sev = level(f.severity);
    const refs = [list(f.signals, 6), list(f.entities, 3), list(f.mitre, 4)].filter(Boolean).join(' · ');
    const verdict = ASSESS[String(f.assessment || '').toLowerCase()] || esc(cut(f.assessment, 40));
    return `${ICON[sev]} *${esc(cut(f.title, 120))}*${verdict ? ` _(${verdict})_` : ''}\n${esc(cut(f.explanation, 400))}${refs ? `\n ↳ ${refs}` : ''}`;
  }).join('\n\n')));
}

const incidents = arr(report.correlated_incidents).slice(0, 3);
if (incidents.length) {
  blocks.push(section('*Correlated activity*\n' + incidents.map((i) => {
    const refs = [list(i.entities, 3), list(i.signals, 6)].filter(Boolean).join(' · ');
    return `:link: *${esc(cut(i.name, 100))}*${i.attack_stage ? ` — ${esc(cut(i.attack_stage, 60))}` : ''}\n${esc(cut(i.narrative, 450))}${refs ? `\n ↳ ${refs}` : ''}`;
  }).join('\n\n')));
}

const recs = arr(report.recommendations).slice(0, 6);
if (recs.length) {
  blocks.push({ type: 'divider' });
  blocks.push(section('*Recommended actions*\n' + recs.map((r) => {
    const p = /^p[123]$/i.test(String(r.priority || '').trim()) ? String(r.priority).trim().toUpperCase() : 'P2';
    return `*${p}* ${esc(cut(r.action, 220))}${r.target ? ` — _${esc(cut(r.target, 80))}_` : ''}${r.rationale ? `\n ${esc(cut(r.rationale, 200))}` : ''}`;
  }).join('\n')));
}

const fps = arr(report.false_positive_candidates).slice(0, 5);
if (fps.length) {
  blocks.push(section('*Likely noise (tuning candidates)*\n' + fps.map((f) => `• ${esc(cut(f.signal, 20))}: ${esc(cut(f.reason, 200))}`).join('\n')));
}

const iocs = arr(report.iocs).map((x) => cut(x, 120)).filter(Boolean).slice(0, 12);
if (iocs.length) {
  blocks.push(section('*Indicators to hunt / block*\n```' + iocs.map(esc).join('\n') + '```'));
}

blocks.push({ type: 'context', elements: [{ type: 'mrkdwn', text:
  `Generated by a local LLM from deduplicated Security Onion alerts — verify in SOC before acting. Full report: \`soc.analysis_batches\` batch \`${esc(prep.batch_id)}\`` }] });

const fallback = `${mention}SOC batch report: ${overall.toUpperCase()} risk, ${stats.signals || 0} signals / ${stats.events || 0} alerts. ${esc(cut(report.executive_summary || '', 300))}`;

return [{
  json: {
    batch_id: prep.batch_id,
    channel: cfg.slack_channel,
    overall_risk: overall,
    post: rank >= minRank,
    text: fallback,
    payload: { blocks: blocks.slice(0, 48) },
  },
}];
