import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareReview } from '../plugin/lib/transport.mjs';

const evidence = n => '<review_policy>rules</review_policy>\n' + '🌿测abc'.repeat(n) + 'ACTION_END';
const packets = plan => plan.input.trimEnd().split('\n').map(l => JSON.parse(l).message.content);

test('a single review preserves UTF-8 and action order without an extra short turn', () => {
  for (const n of [1, 17500, 24500, 31600, 80000]) {
    const raw = evidence(n);
    const parts = packets(prepareReview(raw));
    assert.equal(parts.length, Math.ceil(Buffer.byteLength(raw) / 180000));
    assert.ok(parts.every(p => Buffer.byteLength(p) < 190000));
    assert.equal(parts.map(p => p.split('\nDATA\n')[1].split('\nEND ')[0]).join(''), raw);
    assert.ok(parts.at(-1).includes('ACTION_END'));
  }
});

function sample(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'transport-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const plan = prepareReview(evidence(40000));
  const parts = packets(plan);
  const id = 'test-review';
  const logs = path.join(home, '.gemini/antigravity-cli/brain', id, '.system_generated/logs');
  fs.mkdirSync(logs, { recursive: true });
  const rows = [], events = [{ event: 'init', conversation_id: id, init: {
    model: 'gemini-helium-low', agent: 'autoagy-guardian', tools: [], permission_mode: 'request-review',
  } }];
  const receipts = [];
  for (const [i, part] of parts.entries()) {
    rows.push({ type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: i * 2,
      content: '<USER_REQUEST>\n' + part + '\n</USER_REQUEST>' });
    for (const [j, step_type] of ['user_input', 'agent_response'].entries()) {
      events.push({ event: 'step_update', step_update: { conversation_id: id,
        step_index: i * 2 + j, state: 'DONE', step_type } });
    }
    const pair = [...part.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(m => m[1]);
    receipts.push(...pair);
    const obj = i === parts.length - 1 ? { receipts, outcome: 'allow' } : { receipts: pair };
    events.push({ event: 'result', result: { conversation_id: id, status: 'SUCCESS',
      usage: { input_tokens: 9 }, response: JSON.stringify(obj) } });
  }
  const lines = items => items.map(item => JSON.stringify(item)).join('\n');
  function run(extra, options) {
    fs.writeFileSync(path.join(logs, 'transcript_full.jsonl'), lines(rows));
    return plan.verify({ stdout: lines(events), status: 0, ...extra }, home, options);
  }
  return { run, plan, rows, events };
}

test('only the final assessment reaches the existing validator, with original step IDs', t => {
  const { run } = sample(t);
  const result = run();
  assert.throws(() => run(), { stage: 'transport' });
  const events = result.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(result.stepOffset, 4);
  assert.equal(events[1].step_update.step_index, 4);
  assert.equal(events.length, 4);
  assert.equal(events.at(-1).result.usage.input_tokens, 27);
});

const invalid = {
  'forged first receipt': ({ events }) => { events[3].result.response = '{"receipts":[]}'; },
  'replayed other attempt': ctx => { ctx.events.at(-1).result.response = '{"receipts":["old"],"outcome":"allow"}'; },
  'out-of-order receipts': ({ events }) => {
    const r = events.at(-1).result, obj = JSON.parse(r.response);
    obj.receipts.reverse();
    r.response = JSON.stringify(obj);
  },
  'receipt hidden behind duplicate key': ({ events }) => {
    const r = events.at(-1).result;
    r.response = '{"receipts":[],' + r.response.slice(1);
  },
  'escaped duplicate key': ({ events }) => {
    const r = events.at(-1).result;
    r.response = '{"\\u0072eceipts":[],' + r.response.slice(1);
  },
  'early decision': ({ events }) => {
    const r = events[3].result;
    r.response = JSON.stringify({ ...JSON.parse(r.response), outcome: 'allow' });
  },
  'receipt turn used tool': ({ events }) => { events[2].step_update.step_type = 'tool'; },
  'unfinished receipt': ({ events }) => { events[2].step_update.state = 'ACTIVE'; },
  'overlapping steps': ({ events }) => {
    const user = structuredClone(events[1]);
    user.step_update.state = 'ACTIVE';
    events.splice(1, 2, user, events[2], events[1]);
  },
  'receipt before user done': ({ events }) => {
    events[1].step_update.state = 'ACTIVE';
  },
  'missing packet': ({ events }) => events.splice(1, 3),
  'foreign conversation': ({ events }) => { events[3].result.conversation_id = 'other'; },
  'extra event': ({ events }) => events.push(events.at(-1)),
  'absent final response': ({ events }) => events.pop(),
  'truncated body with both nonces': ({ rows }) => { rows[0].content = rows[0].content.replace('🌿', ''); },
  'truncated action': ({ rows }) => { rows.at(-1).content = rows.at(-1).content.replace('ACTION_END',''); },
  'missing transcript row': ({ rows }) => rows.splice(1,1),
  'misordered transcript': ({ rows }) => rows.reverse(),
  'missing wrapper': ({ rows }) => { rows[0].content = rows[0].content.split('</USER_REQUEST>')[0]; },
  'timeout': () => ({ error: { code: 'ETIMEDOUT' } }),
  'killed': () => ({ signal: 'SIGKILL' }),
  'unsuccessful process': () => ({ status: 1 }),
  'malformed stream': () => ({ stdout: 'not-json' }),
};
for (const [name, mutate] of Object.entries(invalid)) {
  test('no assessment on ' + name, t => {
    const ctx = sample(t);
    const extra = mutate(ctx);
    assert.throws(() => ctx.run(extra), { stage: 'transport' });
  });
}


test('one usage report per attempt, including paid prefixes before a broken stream', t => {
  for (const failure of ['none', 'lost', 'bad ack', 'nonzero']) {
    const { events, run } = sample(t);
    const calls = [];
    const options = { onUsage: value => calls.push(value) };
    if (failure === 'lost') events.pop();
    if (failure === 'bad ack') events[3].result.response = '{}';
    if (failure === 'none') run({}, options);
    else assert.throws(() => run({ status: failure === 'nonzero' ? 3 : 0 }, options));
    assert.deepEqual(calls, [{ input_tokens: failure === 'lost' ? 18 : 27 }]);
  }
});
