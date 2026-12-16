// Offline checks for the Slack channel setup: the helpers in n8n/slack-setup.mjs and the four exported
// workflows in workflows/. Run from anywhere: node tests/slack-channels.mjs
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SETUP_NOTE, SLACK_NODE_TYPE, SLACK_SETUP, blankChannel, blankSlackChannels, keepLiveChannels, slackSetupNote, stableId,
} from '../n8n/slack-setup.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const results = [];
function check(name, fn) {
  try {
    fn();
    results.push(true);
    console.log(`ok    ${name}`);
  } catch (e) {
    results.push(false);
    console.log(`FAIL  ${name}\n      ${e.message.split('\n').join('\n      ')}`);
  }
}

const slackNode = (name, value = '', mode = 'id') => ({
  id: stableId('test', name), name, type: SLACK_NODE_TYPE, typeVersion: 2.7, position: [0, 0],
  parameters: { channelId: { __rl: true, value, mode } },
});
const plainNode = (name) => ({
  id: stableId('test', name), name, type: 'n8n-nodes-base.noOp', typeVersion: 1, position: [0, 0], parameters: {},
});

// ---- shared helpers
check('keepLiveChannels keeps the channel already set in n8n', () => {
  const template = [slackNode('Post'), plainNode('Other')];
  const live = { nodes: [slackNode('Post', 'CTESTCHAN01'), plainNode('Other')] };
  assert.deepEqual(keepLiveChannels(template, live), []);
  assert.deepEqual(template[0].parameters.channelId, { __rl: true, value: 'CTESTCHAN01', mode: 'id' });
});

check('keepLiveChannels reports a Slack node that has no channel in n8n yet', () => {
  const template = [slackNode('Post')];
  assert.deepEqual(keepLiveChannels(template, null), ['Post']);
  assert.deepEqual(keepLiveChannels([slackNode('Post')], { nodes: [slackNode('Post', '', 'id')] }), ['Post']);
  assert.deepEqual(template[0].parameters.channelId, blankChannel());
});

check('keepLiveChannels does not copy a channel that is not an ID', () => {
  const template = [slackNode('Post')];
  assert.deepEqual(keepLiveChannels(template, { nodes: [slackNode('Post', '#soc-alerts', 'name')] }), ['Post']);
  assert.deepEqual(template[0].parameters.channelId, blankChannel());
});

check('blankSlackChannels blanks Slack channels and leaves other nodes as they are', () => {
  const nodes = [slackNode('Post', 'CTESTCHAN01'), plainNode('Other')];
  const out = blankSlackChannels(nodes);
  assert.deepEqual(out[0].parameters.channelId, blankChannel());
  assert.equal(out[1], nodes[1]);
  assert.equal(nodes[0].parameters.channelId.value, 'CTESTCHAN01', 'the input must not be changed');
});

check('each workflow has a setup note that names its Slack node', () => {
  for (const [flow, layout] of Object.entries(SLACK_SETUP)) {
    const note = slackSetupNote(flow);
    assert.equal(note.name, SETUP_NOTE);
    assert.deepEqual(note.position, layout.position);
    assert.ok(note.parameters.content.includes(layout.nodeName), `${flow}: text does not name "${layout.nodeName}"`);
  }
});

// ---- the exported workflows
const exported = readdirSync(path.join(ROOT, 'workflows')).filter((f) => f.endsWith('.json'))
  .map((file) => ({ file, wf: JSON.parse(readFileSync(path.join(ROOT, 'workflows', file), 'utf8')) }));

check('workflows/ holds one export per Slack workflow', () => {
  assert.deepEqual(exported.map((e) => e.wf.name).sort(), Object.keys(SLACK_SETUP).sort());
});

for (const { file, wf } of exported) {
  const layout = SLACK_SETUP[wf.name];
  if (!layout) continue; // reported by the check above

  check(`${file}: "${layout.nodeName}" is blank and chosen by ID`, () => {
    const slack = wf.nodes.filter((n) => n.type === SLACK_NODE_TYPE);
    assert.equal(slack.length, 1);
    assert.equal(slack[0].name, layout.nodeName);
    assert.deepEqual(slack[0].parameters.channelId, blankChannel());
  });

  check(`${file}: one setup note, exactly as the generator writes it`, () => {
    const notes = wf.nodes.filter((n) => n.name === SETUP_NOTE);
    assert.equal(notes.length, 1);
    const expected = slackSetupNote(wf.name);
    assert.equal(notes[0].parameters.content, expected.parameters.content);
    assert.deepEqual(notes[0].position, expected.position);
    assert.equal(notes[0].parameters.width, layout.width);
    assert.equal(notes[0].parameters.height, layout.height);
  });

  check(`${file}: the setup note overlaps no other node`, () => {
    const note = wf.nodes.find((n) => n.name === SETUP_NOTE);
    const box = (n) => {
      const isNote = n.type === 'n8n-nodes-base.stickyNote';
      const [x0, y0] = n.position;
      const w = isNote ? (n.parameters.width ?? 480) : 100;
      const h = isNote ? (n.parameters.height ?? 200) : 100;
      return { x0, y0, x1: x0 + w, y1: y0 + h };
    };
    const a = box(note);
    for (const other of wf.nodes) {
      if (other === note) continue;
      const b = box(other);
      const overlap = a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;
      assert.ok(!overlap, `overlaps "${other.name}"`);
    }
  });
}

const failed = results.filter((ok) => !ok).length;
console.log(`\n${results.length - failed}/${results.length} checks passed`);
process.exitCode = failed ? 1 : 0;
