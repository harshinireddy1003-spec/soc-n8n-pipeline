/**
 * SOC-01 · Normalize, validate, enrich and pre-deduplicate Security Onion alerts.
 *
 * Accepts any of these webhook bodies:
 *   - one alert document (ElastAlert "post2" alerter, SOC actions, curl tests)
 *   - an array of alert documents
 *   - { alerts: [...] } | { events: [...] } | { matches: [...] } | { records: [...] }
 *   - an Elasticsearch search response { hits: { hits: [ { _id, _source } ] } }
 *   - NDJSON text (one JSON document per line)
 *
 * Techniques applied here:
 *   normalization   ECS / Suricata / Sigma / Elastic Defend / Strelka fields -> one flat schema;
 *                   SO detection alerts keep the triggering event under event_data, which fills the context
 *   validation      required fields, sane ports and IPs, size limits; bad records go to the dead-letter table
 *   enrichment      internal vs external IPs, traffic direction, MITRE ATT&CK tactics, risk score 0-100
 *   correlation     entity_key (affected internal asset) and actor_key (the other side) for batch correlation
 *   deduplication   event_uid (exact re-delivery) and dedup_key (same alert pattern), finished in Postgres
 *   redaction       passwords / tokens / API keys in URLs and messages are masked before storage and the LLM
 *
 * Output: ONE item -> one atomic database call (soc.ingest_alerts).
 */
const CFG = {
  source: 'security-onion',
  maxEventsPerRequest: 5000,
  maxRawChars: 12000,
  maxMessage: 600,
};

// ---------------------------------------------------------------------------- helpers
const SEV_WORDS = {
  informational: 1, info: 1, low: 1, minor: 1,
  medium: 2, moderate: 2, warning: 2,
  high: 3, major: 3,
  critical: 4, severe: 4,
};

const TACTIC_NAMES = {
  reconnaissance: 'Reconnaissance', ta0043: 'Reconnaissance',
  resource_development: 'Resource Development', ta0042: 'Resource Development',
  initial_access: 'Initial Access', ta0001: 'Initial Access',
  execution: 'Execution', ta0002: 'Execution',
  persistence: 'Persistence', ta0003: 'Persistence',
  privilege_escalation: 'Privilege Escalation', ta0004: 'Privilege Escalation',
  defense_evasion: 'Defense Evasion', ta0005: 'Defense Evasion',
  credential_access: 'Credential Access', ta0006: 'Credential Access',
  discovery: 'Discovery', ta0007: 'Discovery',
  lateral_movement: 'Lateral Movement', ta0008: 'Lateral Movement',
  collection: 'Collection', ta0009: 'Collection',
  command_and_control: 'Command and Control', ta0011: 'Command and Control',
  exfiltration: 'Exfiltration', ta0010: 'Exfiltration',
  impact: 'Impact', ta0040: 'Impact',
};

// Keyword hints used when an alert carries no explicit ATT&CK tags (typical for Suricata).
// A hint marked 'network' is skipped for host-based detections (HOST_SOURCES).
const TACTIC_HINTS = [
  ['Reconnaissance', /\b(SCAN|SCANNER|NMAP|MASSCAN|ZMAP|PORT ?SCAN|RECON|SWEEP|PROBE)\b|attempted-recon|network-scan/i],
  ['Initial Access', /\b(EXPLOIT|SHELLCODE|OVERFLOW|RCE|SQL ?INJECTION|XSS|TRAVERSAL|LOG4J|WEBSHELL)\b|CVE-\d{4}-\d+|web-application-attack|attempted-admin|attempted-user/i],
  ['Execution', /\b(POWERSHELL|CMD\.EXE|WSCRIPT|CSCRIPT|MSHTA|RUNDLL32|REGSVR32|REVERSE SHELL|COMMAND EXECUTION)\b/i],
  ['Persistence', /\b(PERSISTENCE|RUN ?KEY|SCHEDULED TASK|SCHTASKS|SERVICE INSTALL|CRONTAB|AUTORUN|STARTUP FOLDER)\b/i],
  ['Privilege Escalation', /\b(PRIVILEGE ESCALATION|PRIV ?ESC|UAC BYPASS|SETUID|SUDO)\b/i],
  ['Defense Evasion', /\b(EVASION|OBFUSCAT\w*|TIMESTOMP|PROCESS HOLLOW\w*|LOG CLEAR\w*|DISABLE\w* (DEFENDER|ANTIVIRUS|FIREWALL))\b/i],
  ['Credential Access', /\b(BRUTE ?FORCE|PASSWORD SPRAY|CREDENTIAL|MIMIKATZ|LSASS|KERBEROAST\w*|HASHDUMP|LOGIN FAIL\w*|AUTHENTICATION FAIL\w*)\b/i],
  ['Discovery', /\b(DISCOVERY|ENUMERAT\w*|WHOAMI|NET USER|NET GROUP|LDAP QUERY|SHARE ENUM\w*)\b/i],
  ['Lateral Movement', /\b(LATERAL|PSEXEC|WMIEXEC|SMBEXEC|WINRM|PASS THE HASH|REMOTE SERVICE)\b/i],
  ['Command and Control', /\b(CNC|C2|BOTNET|BEACON\w*|COBALT ?STRIKE|SLIVER|METERPRETER|RAT|DGA|COMMAND AND CONTROL)\b|command-and-control/i],
  // Suricata names malware traffic "ET MALWARE ..." ("A Network Trojan was detected"). On a host, a
  // malware file (Elastic Defend "Malware Prevention Alert") says nothing about C2 traffic.
  ['Command and Control', /\b(TROJAN|MALWARE)\b|trojan-activity/i, 'network'],
  ['Exfiltration', /\b(EXFIL\w*|DATA LEAK|DNS TUNNEL\w*)\b/i],
  ['Impact', /\b(RANSOM\w*|WIPER|DDOS|DENIAL OF SERVICE|COINMINER|CRYPTO ?MIN\w*)\b/i],
];

// Informational / protocol-anomaly rules: still buffered, but scored lower.
const NOISY_RULE = /^(ET INFO|ET POLICY|GPL ICMP_INFO|ET DNS Query|SURICATA (STREAM|TCPv4|UDPv4|ICMPv4|IPv4|IPv6|Applayer|TLS|HTTP|SMTP|FRAG|QUIC))/i;

const REDACTIONS = [
  [/((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|session(?:id)?|jwt)\s*[=:]\s*)([^\s&"';,]+)/gi, '$1[REDACTED]'],
  [/(authorization\s*:\s*(?:basic|bearer)\s+)[A-Za-z0-9._~+\/=-]+/gi, '$1[REDACTED]'],
  [/(\/\/[^\/\s:@]+:)[^@\s\/]+@/g, '$1[REDACTED]@'],
];
const redact = (s) => (typeof s === 'string' ? REDACTIONS.reduce((acc, [re, rep]) => acc.replace(re, rep), s) : s);
// Field names whose values are always secrets (checked on the last segment of dotted keys).
const SECRET_KEY = /^(password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|proxy-authorization|cookie|set-cookie|session[_-]?id)$/i;
/** Deep copy with secrets masked, used for everything that is stored (raw copy, dead letter). */
function scrub(value, depth = 0) {
  if (depth > 16) return '[TRUNCATED]';
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map((v) => scrub(v, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = SECRET_KEY.test(k.split('.').pop()) ? '[REDACTED]' : scrub(v, depth + 1);
    return out;
  }
  return value;
}

/** All values at a dotted path. Handles nested objects, literal dotted keys ("rule.name") and arrays. */
function getAll(obj, path) {
  const out = [];
  const walk = (o, parts) => {
    if (o === undefined || o === null) return;
    if (Array.isArray(o)) { for (const x of o) walk(x, parts); return; }
    if (parts.length === 0) { out.push(o); return; }
    if (typeof o !== 'object') return;
    for (let i = parts.length; i >= 1; i--) {
      const key = parts.slice(0, i).join('.');
      if (Object.prototype.hasOwnProperty.call(o, key)) walk(o[key], parts.slice(i));
    }
  };
  walk(obj, path.split('.'));
  return out;
}
function first(obj, paths) {
  for (const p of paths) {
    for (const v of getAll(obj, p)) {
      if (v !== undefined && v !== null && v !== '' && typeof v !== 'object') return v;
    }
  }
  return undefined;
}
// Security Onion detection alerts (Sigma and other ElastAlert-based rules) store the event that
// triggered them under event_data. The alert itself decides rule, severity and source type; the
// context (addresses, user, host, process, message) falls back to the nested event.
const NESTED_EVENT = 'event_data';
const withNested = (paths) => [...paths, ...paths.map((p) => NESTED_EVENT + '.' + p)];
function allValues(obj, paths, limit = 40) {
  const out = [];
  for (const p of paths) for (const v of getAll(obj, p)) {
    if (v !== undefined && v !== null && v !== '' && typeof v !== 'object') out.push(String(v));
  }
  return [...new Set(out)].slice(0, limit);
}
function clean(v, max = 255) {
  if (v === undefined || v === null) return null;
  let s = typeof v === 'string' ? v : String(v);
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!s) return null;
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}
function toIso(v) {
  if (v === undefined || v === null || v === '') return null;
  const d = typeof v === 'number' ? new Date(v > 1e12 ? v : v * 1000) : new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
function toPort(v) {
  const n = Number(v);
  return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null;
}
function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}
const V4_INTERNAL = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16]]
  .map(([net, bits]) => [parseIPv4(net), bits]);
function inNet(ip, [net, bits]) {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}
function classifyIp(raw) {
  if (raw === undefined || raw === null) return null;
  let s = String(raw).trim();
  if (!s) return null;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone > 0) s = s.slice(0, zone);
  const v4 = parseIPv4(s);
  if (v4 !== null) return { ip: s, internal: V4_INTERNAL.some((n) => inNet(v4, n)) };
  const lower = s.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return classifyIp(mapped[1]);
  if (lower.includes(':') && lower.length <= 45 && /^[0-9a-f:.]+$/.test(lower)) {
    const head = parseInt(lower.split(':')[0] || '0', 16) || 0;
    const internal = lower === '::1' || (head & 0xfe00) === 0xfc00 || (head & 0xffc0) === 0xfe80;
    return { ip: lower, internal };
  }
  return null;
}
function directionOf(src, dst) {
  if (src && dst) {
    if (src.internal && dst.internal) return 'lateral';
    if (!src.internal && dst.internal) return 'inbound';
    if (src.internal && !dst.internal) return 'outbound';
    return 'external';
  }
  return 'unknown';
}
/** Fast 2x53-bit string hash for fingerprints (no crypto module needed in the n8n sandbox). */
function cyrb53(str, seed) {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}
const fingerprint = (s) => cyrb53(s, 1).toString(16).padStart(14, '0') + cyrb53(s, 7).toString(16).padStart(14, '0');

// ---------------------------------------------------------------------------- body -> documents
function extractEvents(body) {
  if (body === undefined || body === null || body === '') return [];
  if (typeof body === 'string') {
    const text = body.trim();
    if (!text) return [];
    try {
      return extractEvents(JSON.parse(text));
    } catch (e) {
      const out = [];
      for (const line of text.split(/\r?\n/)) {
        const l = line.trim();
        if (!l) continue;
        try { out.push(JSON.parse(l)); } catch (e2) { out.push({ __unparsable: l.slice(0, 2000) }); }
      }
      return out;
    }
  }
  if (Array.isArray(body)) return body.flatMap((b) => (Array.isArray(b) ? b : [b]));
  if (typeof body === 'object') {
    if (body.hits && Array.isArray(body.hits.hits)) return body.hits.hits;
    for (const k of ['alerts', 'events', 'matches', 'records']) if (Array.isArray(body[k])) return body[k];
    return [body];
  }
  return [{ __unparsable: String(body).slice(0, 2000) }];
}
function unwrap(e) {
  if (e && typeof e === 'object' && e._source && typeof e._source === 'object') {
    return Object.assign({}, e._source, { _id: e._id, _index: e._index });
  }
  return e;
}
function excerpt(doc) {
  try {
    const clean = scrub(doc);
    const s = JSON.stringify(clean);
    return s === undefined || s.length <= 4000 ? clean : { excerpt: s.slice(0, 4000), original_size: s.length };
  } catch (e) {
    return { excerpt: redact(String(doc)).slice(0, 4000) };
  }
}
function trimRaw(doc) {
  const clean = scrub(doc);
  const s = JSON.stringify(clean);
  if (s.length <= CFG.maxRawChars) return clean;
  return { _truncated: true, _original_size: s.length, keys: Object.keys(doc).slice(0, 80), excerpt: s.slice(0, CFG.maxRawChars - 600) };
}

// ---------------------------------------------------------------------------- classification
function sourceTypeOf(doc) {
  const module = String(first(doc, ['event.module']) || '').toLowerCase();
  const dataset = String(first(doc, ['event.dataset']) || '').toLowerCase();
  if (module.includes('suricata') || first(doc, ['alert.signature_id', 'rule.gid']) !== undefined) return 'suricata';
  if (module.includes('strelka') || dataset.includes('strelka') || dataset.includes('yara')) return 'yara';
  if (module === 'endpoint' || dataset.startsWith('endpoint.')) return 'endpoint';
  if (module.includes('sigma') || dataset.includes('detections') || module === 'elastalert'
      || first(doc, ['sigma_level', 'rule.level']) !== undefined) return 'sigma';
  if (module === 'zeek' || dataset.startsWith('zeek')) return 'zeek';
  if (module.includes('playbook')) return 'playbook';
  if (first(doc, ['kibana.alert.rule.name']) !== undefined) return 'elastic-rule';
  return 'other';
}
function severityOf(doc) {
  // Most specific label first: SO 3.x Sigma detections carry sigma_level and use a 1-5 event.severity.
  const label = first(doc, ['sigma_level', 'kibana.alert.severity', 'event.severity_label', 'rule.level', 'alert.severity_label', 'level']);
  if (typeof label === 'string' && SEV_WORDS[label.toLowerCase()] !== undefined) return { sev: SEV_WORDS[label.toLowerCase()], inferred: false };
  const es = Number(first(doc, ['event.severity']));
  if (Number.isFinite(es) && es >= 1) {
    if (es <= 4) return { sev: Math.round(es), inferred: false };                       // Security Onion: 1 low .. 4 critical
    if (es === 5) return { sev: 4, inferred: false };                                   // SO Sigma detections: 5 = critical
    return { sev: es >= 90 ? 4 : es >= 70 ? 3 : es >= 40 ? 2 : 1, inferred: false };   // 0-100 scales (Elastic Defend)
  }
  const prio = Number(first(doc, ['alert.severity', 'rule.severity']));                    // Suricata priority: 1 = most severe
  if (Number.isFinite(prio) && prio >= 1) return { sev: prio === 1 ? 3 : prio === 2 ? 2 : 1, inferred: false };
  const risk = Number(first(doc, ['kibana.alert.risk_score', 'event.risk_score', 'risk_score']));
  if (Number.isFinite(risk)) return { sev: risk >= 90 ? 4 : risk >= 70 ? 3 : risk >= 40 ? 2 : 1, inferred: false };
  return { sev: 2, inferred: true };
}
const HOST_SOURCES = new Set(['endpoint', 'yara']);
function mitreOf(doc, text, sourceType) {
  const tactics = new Set();
  const techniques = new Set();
  const values = allValues(doc, ['tags', 'rule.tags', 'sigma.tags', 'threat.technique.id', 'threat.technique.subtechnique.id',
    'threat.tactic.name', 'threat.tactic.id', 'kibana.alert.rule.threat.technique.id', 'kibana.alert.rule.threat.tactic.name'], 80);
  for (const raw of values) {
    const s = raw.trim();
    let m = /^(?:attack\.)?(t\d{4}(?:\.\d{3})?)$/i.exec(s);
    if (m) { techniques.add(m[1].toUpperCase()); continue; }
    m = /^attack\.([a-z_-]+)$/i.exec(s);
    const key = (m ? m[1] : s).toLowerCase().replace(/[\s-]+/g, '_');
    if (TACTIC_NAMES[key]) tactics.add(TACTIC_NAMES[key]);
  }
  for (const [name, re, scope] of TACTIC_HINTS) {
    if (scope === 'network' && HOST_SOURCES.has(sourceType)) continue;
    if (re.test(text)) tactics.add(name);
  }
  return { tactics: [...tactics], techniques: [...techniques].slice(0, 20) };
}
function riskOf(sev, text, direction, sourceType, tactics, noisy) {
  let r = [0, 15, 35, 60, 80][sev];
  if (/EXPLOIT|CVE-\d|SHELLCODE|RCE|INJECTION|WEBSHELL|web-application-attack|attempted-admin/i.test(text) && direction !== 'outbound') r += 10;
  if (/TROJAN|MALWARE|CNC|\bC2\b|BOTNET|BACKDOOR|RANSOM|COBALT|METERPRETER|trojan-activity/i.test(text)) r += 12;
  if ((sourceType === 'endpoint' || sourceType === 'sigma' || sourceType === 'yara') && sev >= 3) r += 5;
  if (tactics.includes('Command and Control') && direction === 'outbound') r += 5;
  if (noisy) r -= 15;
  return Math.max(1, Math.min(100, r));
}

// ---------------------------------------------------------------------------- one document -> one alert
function normalize(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { reject: 'not_an_object' };
  if (doc.__unparsable !== undefined) return { reject: 'invalid_json' };

  const sourceType = sourceTypeOf(doc);
  // The triggering event's time (when the activity happened) beats the detection's own timestamp.
  const ts = toIso(first(doc, [NESTED_EVENT + '.@timestamp', '@timestamp', 'timestamp', 'event.created', 'event.ingested', 'alert_time', 'match_time']));
  let ruleName = clean(first(doc, ['rule.name', 'alert.signature', 'kibana.alert.rule.name', 'signature', 'rule.title', 'rule_name', 'title']), 300);
  // Elastic Defend malware, memory-threat and ransomware alerts have no rule.name: their message is the title.
  if (!ruleName && sourceType === 'endpoint') {
    const title = first(doc, ['message']);
    if (typeof title === 'string' && title.length <= 120) ruleName = clean(redact(title), 120);
  }
  const rawMessage = first(doc, withNested(['message', 'summary', 'description', 'event.reason']));
  const cmdLine = clean(redact(first(doc, withNested(['process.command_line', 'process.args']))), 300);
  let message = clean(redact(rawMessage), CFG.maxMessage);
  if (message && message.startsWith('{') && sourceType === 'suricata') message = null; // SO stores the raw EVE JSON here
  if (!message && cmdLine) message = 'cmd: ' + cmdLine;
  if (!ts && !ruleName && !message) return { reject: 'missing_required_fields' };

  const ruleId = clean(first(doc, ['rule.uuid', 'rule.id', 'alert.signature_id', 'kibana.alert.rule.uuid', 'rule.sid', 'sid']), 120);
  const category = clean(first(doc, ['rule.category', 'alert.category', 'rule.classtype']), 120);
  const ruleset = clean(first(doc, ['rule.ruleset']), 80);
  const { sev, inferred } = severityOf(doc);

  const src = classifyIp(first(doc, withNested(['source.ip', 'src_ip', 'client.ip', 'source.address'])));
  const dst = classifyIp(first(doc, withNested(['destination.ip', 'dest_ip', 'dst_ip', 'server.ip', 'destination.address'])));
  const srcPort = toPort(first(doc, withNested(['source.port', 'src_port', 'client.port'])));
  const dstPort = toPort(first(doc, withNested(['destination.port', 'dest_port', 'dst_port', 'server.port'])));
  const protocol = clean(first(doc, withNested(['network.transport', 'proto', 'network.protocol'])), 20);
  const direction = directionOf(src, dst);

  const observerName = clean(first(doc, withNested(['observer.name', 'observer.hostname', 'sensor.name'])), 255);
  let hostName = clean(first(doc, withNested(['host.name', 'host.hostname', 'agent.hostname', 'winlog.computer_name'])), 255);
  let observer = observerName;
  // For network alerts host.name is the Security Onion sensor, not the affected asset.
  if (sourceType === 'suricata' || sourceType === 'zeek' || (hostName && observerName && hostName.toLowerCase() === observerName.toLowerCase())) {
    observer = observer || hostName;
    hostName = null;
  }
  // The host's own (internal) address lets the batch correlator join network alerts, keyed by IP,
  // with host alerts, keyed by name.
  let hostIp = null;
  let hostIps = [];
  if (hostName) {
    hostIps = allValues(doc, withNested(['host.ip', 'agent.ip']), 10).map(classifyIp).filter(Boolean);
    const pickIp = hostIps.find((x) => x.internal && x.ip.includes('.')) || hostIps.find((x) => x.internal);
    hostIp = pickIp ? pickIp.ip : null;
  }
  const userName = clean(first(doc, withNested(['user.name', 'user.target.name', 'winlog.event_data.TargetUserName', 'winlog.event_data.SubjectUserName', 'source.user.name'])), 120);
  const processName = clean(first(doc, withNested(['process.name', 'process.executable'])), 200);
  const fileName = clean(first(doc, withNested(['file.name', 'file.path'])), 255);
  const fileHash = clean(first(doc, withNested(['file.hash.sha256', 'hash.sha256', 'process.hash.sha256', 'file.hash.sha1', 'file.hash.md5'])), 128);
  const domain = clean(first(doc, withNested(['destination.domain', 'url.domain', 'http.hostname', 'http.virtual_host', 'dns.question.name', 'dns.query.name', 'tls.server_name', 'ssl.server_name'])), 255);
  const url = clean(redact(first(doc, withNested(['url.original', 'url.full', 'http.url', 'http.uri', 'url.path']))), 300);
  const communityId = clean(first(doc, withNested(['network.community_id', 'community_id'])), 80);
  const tags = allValues(doc, ['tags'], 20).map((t) => t.slice(0, 60));
  if (inferred) tags.push('severity:inferred');
  const origin = clean(first(doc, [NESTED_EVENT + '.event.dataset']), 60);
  if (origin) tags.push('origin:' + origin);

  const text = [ruleName, category, message].filter(Boolean).join(' ');
  const { tactics, techniques } = mitreOf(doc, text, sourceType);
  const noisy = NOISY_RULE.test(ruleName || '');
  const risk = riskOf(sev, text, direction, sourceType, tactics, noisy);
  if (noisy) tags.push('noise:informational');

  // Correlation keys: the internal asset affected, and the other side of the conversation.
  let entityKey = hostName ? 'host:' + hostName.toLowerCase() : null;
  let actorKey = null;
  if (src || dst) {
    if (direction === 'outbound') { entityKey = entityKey || 'ip:' + src.ip; actorKey = 'ip:' + dst.ip; }
    else if (direction === 'inbound' || direction === 'lateral' || direction === 'external') { entityKey = entityKey || 'ip:' + dst.ip; actorKey = 'ip:' + src.ip; }
    else {
      const one = src || dst;
      entityKey = entityKey || 'ip:' + one.ip;
      // A host alert with only a remote source (logins, web requests): that source is the other side.
      const local = src && (hostIps.some((x) => x.ip === src.ip) || src.ip.startsWith('127.') || src.ip === '::1');
      if (hostName && src && !dst && !local) actorKey = 'ip:' + src.ip;
    }
  }

  // Exact identity of this event (re-deliveries are dropped in Postgres).
  const esId = first(doc, ['_id']);
  const eventId = first(doc, ['event.id', 'kibana.alert.uuid', 'alert.uuid']);
  const eventUid = esId !== undefined ? 'es:' + String(esId).slice(0, 200)
    : eventId !== undefined ? 'id:' + String(eventId).slice(0, 200)
      : 'fp:' + fingerprint(JSON.stringify([ts, ruleId, ruleName, src && src.ip, srcPort, dst && dst.ip, dstPort, protocol, hostName, userName, processName, communityId, message && message.slice(0, 200)]));

  // Pattern identity: same rule + same parties (+ same destination port, except for scans).
  const scanLike = tactics.includes('Reconnaissance') || /\bSCAN\b/i.test(ruleName || '');
  const dedupKey = [sourceType, ruleId || ruleName || 'unknown-rule', src ? src.ip : '', dst ? dst.ip : '',
    scanLike ? '*' : (dstPort === null ? '' : dstPort), protocol || '', hostName || '', userName || '', processName || '', fileHash || '']
    .map((v) => String(v).toLowerCase()).join('|').slice(0, 600);

  return {
    alert: {
      event_uid: eventUid,
      event_time: ts || new Date().toISOString(),
      dedup_key: dedupKey,
      source_type: sourceType,
      event_module: clean(first(doc, ['event.module']), 60),
      event_dataset: clean(first(doc, ['event.dataset']), 80),
      rule_name: ruleName,
      rule_id: ruleId,
      rule_category: category,
      ruleset,
      severity: sev,
      risk_score: risk,
      src_ip: src ? src.ip : null,
      src_port: srcPort,
      dst_ip: dst ? dst.ip : null,
      dst_port: dstPort,
      protocol: protocol ? protocol.toLowerCase() : null,
      direction,
      host_name: hostName,
      host_ip: hostIp,
      user_name: userName,
      process_name: processName,
      file_name: fileName,
      file_hash: fileHash,
      domain,
      url,
      observer,
      community_id: communityId,
      entity_key: entityKey,
      actor_key: actorKey,
      mitre_tactics: tactics,
      mitre_techniques: techniques,
      tags,
      message,
      raw: trimRaw(doc),
    },
  };
}

// ---------------------------------------------------------------------------- main
const items = $input.all();
const alerts = [];
const rejects = [];
const seen = new Set();
let received = 0;
let duplicatesInRequest = 0;
const shapes = new Set();

for (const item of items) {
  const j = item.json || {};
  const body = Object.prototype.hasOwnProperty.call(j, 'body') ? j.body : j;
  shapes.add(Array.isArray(body) ? 'array' : (body && typeof body === 'object' && body.hits) ? 'es_hits' : typeof body);
  for (const rawDoc of extractEvents(body)) {
    received += 1;
    if (alerts.length + rejects.length >= CFG.maxEventsPerRequest) {
      rejects.push({ reason: 'request_limit_exceeded', payload: excerpt(rawDoc) });
      continue;
    }
    const result = normalize(unwrap(rawDoc));
    if (result.reject) { rejects.push({ reason: result.reject, payload: excerpt(rawDoc) }); continue; }
    if (seen.has(result.alert.event_uid)) { duplicatesInRequest += 1; continue; }
    seen.add(result.alert.event_uid);
    alerts.push(result.alert);
  }
}
if (received === 0) rejects.push({ reason: 'empty_body', payload: null });

const headers = (items[0] && items[0].json && items[0].json.headers) || {};
return [{
  json: {
    source: CFG.source,
    received,
    alerts,
    rejects,
    meta: {
      user_agent: clean(headers['user-agent'], 200),
      forwarded_for: clean(headers['x-forwarded-for'], 200),
      content_length: Number(headers['content-length']) || null,
      body_shapes: [...shapes],
      duplicates_in_request: duplicatesInRequest,
      n8n_execution_id: $execution.id,
    },
  },
}];
