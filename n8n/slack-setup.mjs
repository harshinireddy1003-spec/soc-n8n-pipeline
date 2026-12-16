// Slack channel helpers, shared by deploy.mjs and tests/slack-channels.mjs.
// The repo never holds a channel ID. Every Slack channel field is blank (chosen by ID) and gets its
// value once, in n8n. deploy.mjs keeps the value already set in n8n when it re-applies a workflow, so
// a re-run cannot blank a live channel. Exported workflows are written with the channel blanked too.
import { createHash } from 'node:crypto';

export const SLACK_NODE_TYPE = 'n8n-nodes-base.slack';
export const SETUP_NOTE = 'Slack setup';

/** Where each workflow's setup note sits: beside its Slack node, clear of every other node. */
export const SLACK_SETUP = {
  'SOC-00 · Error handler': { nodeName: 'Notify Slack', position: [900, -340], width: 460, height: 340 },
  'SOC-01 · Security Onion ingest': { nodeName: 'Slack heads-up', position: [2060, -460], width: 460, height: 340 },
  'SOC-02 · Batch AI triage → Slack': { nodeName: 'Post report to Slack', position: [2260, -740], width: 600, height: 340 },
  'SOC-03 · Health & retention': { nodeName: 'Post health status', position: [1000, -340], width: 460, height: 340 },
};

/** Deterministic UUID, so node IDs stay the same across deploys. */
export function stableId(...parts) {
  const h = createHash('sha1').update(parts.join('/')).digest('hex');
  const variant = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** The channel field as shipped: empty and chosen by ID. */
export const blankChannel = () => ({ __rl: true, value: '', mode: 'id' });

export function slackSetupText(nodeName) {
  return '### Slack setup — before going live\n'
    + `Set **Channel** on *${nodeName}* to your Slack **channel ID** (starts with a capital **C**), not the \`#name\`. `
    + 'In Slack: open the channel → **View channel details** → the ID is at the bottom.\n\n'
    + 'Then make Slack accept the post:\n'
    + '1. Paste a real bot token + signing secret into the **SOC Slack bot** credential.\n'
    + '2. Invite the bot to that channel: `/invite @your-bot`.\n'
    + '3. The bot token needs the `chat:write` scope.\n\n'
    + '`channel_not_found` means the bot is not in the channel, or a `#name` was used instead of the ID. '
    + 'The field is blank in the repo on purpose; a re-run of deploy.mjs keeps the ID already set in n8n.';
}

/** The setup note for one workflow, exactly as deploy.mjs adds it. */
export function slackSetupNote(flowName) {
  const layout = SLACK_SETUP[flowName];
  if (!layout) throw new Error(`no Slack setup layout for "${flowName}"`);
  return {
    id: stableId(flowName, SETUP_NOTE),
    name: SETUP_NOTE,
    type: 'n8n-nodes-base.stickyNote',
    typeVersion: 1,
    position: layout.position,
    parameters: { content: slackSetupText(layout.nodeName), width: layout.width, height: layout.height, color: 3 },
  };
}

/**
 * Puts back the channel already set in n8n on each Slack node whose template channel is blank.
 * Returns the names of Slack nodes that still have no channel. `live` is the workflow as n8n has it
 * now, or null for a workflow that does not exist yet.
 */
export function keepLiveChannels(nodes, live) {
  const current = new Map((live?.nodes ?? []).map((n) => [n.name, n.parameters?.channelId]));
  const missing = [];
  for (const node of nodes.filter((n) => n.type === SLACK_NODE_TYPE)) {
    if (node.parameters.channelId?.value) continue;
    const have = current.get(node.name);
    if (have?.mode === 'id' && have.value) node.parameters.channelId = have;
    else missing.push(node.name);
  }
  return missing;
}

/** Exported workflows never carry a live channel ID into the repo. */
export function blankSlackChannels(nodes) {
  return nodes.map((n) => (n.type === SLACK_NODE_TYPE
    ? { ...n, parameters: { ...n.parameters, channelId: blankChannel() } }
    : n));
}
