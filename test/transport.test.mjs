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
  assert.throws(() => run(), { stage: 'transport:stream' });
  const events = result.stdout.trim().split('\n').map(l => JSON.parse(l));
  assert.equal(result.stepOffset, 4);
  assert.equal(events[1].step_update.step_index, 4);
  assert.equal(events.length, 4);
  assert.equal(events.at(-1).result.usage.input_tokens, 27);
});

const invalid = {
  'forged first receipt': ['transport:receipt', ({ events }) => { events[3].result.response = '{"receipts":[]}'; }],
  'replayed other attempt': ['transport:receipt', ctx => { ctx.events.at(-1).result.response = '{"receipts":["old"],"outcome":"allow"}'; }],
  'out-of-order receipts': ['transport:receipt', ({ events }) => {
    const r = events.at(-1).result, obj = JSON.parse(r.response);
    obj.receipts.reverse();
    r.response = JSON.stringify(obj);
  }],
  'receipt hidden behind duplicate key': ['transport:receipt', ({ events }) => {
    const r = events.at(-1).result;
    r.response = '{"receipts":[],' + r.response.slice(1);
  }],
  'escaped duplicate key': ['transport:receipt', ({ events }) => {
    const r = events.at(-1).result;
    r.response = '{"\\u0072eceipts":[],' + r.response.slice(1);
  }],
  'early decision': ['transport:receipt', ({ events }) => {
    const r = events[3].result;
    r.response = JSON.stringify({ ...JSON.parse(r.response), outcome: 'allow' });
  }],
  'receipt turn used tool': ['transport:stream', ({ events }) => { events[2].step_update.step_type = 'tool'; }],
  'unfinished receipt': ['transport:stream', ({ events }) => { events[2].step_update.state = 'ACTIVE'; }],
  'overlapping steps': ['transport:stream', ({ events }) => {
    const user = structuredClone(events[1]);
    user.step_update.state = 'ACTIVE';
    events.splice(1, 2, user, events[2], events[1]);
  }],
  'receipt before user done': ['transport:stream', ({ events }) => {
    events[1].step_update.state = 'ACTIVE';
  }],
  'missing packet': ['transport:stream', ({ events }) => events.splice(1, 3)],
  'foreign conversation': ['transport:stream', ({ events }) => { events[3].result.conversation_id = 'other'; }],
  'extra event': ['transport:stream', ({ events }) => events.push(events.at(-1))],
  'absent final response': ['transport:stream', ({ events }) => events.pop()],
  'truncated body with both nonces': ['transport:log', ({ rows }) => { rows[0].content = rows[0].content.replace('🌿', ''); }],
  'truncated action': ['transport:log', ({ rows }) => { rows.at(-1).content = rows.at(-1).content.replace('ACTION_END',''); }],
  'missing transcript row': ['transport:log', ({ rows }) => rows.splice(1,1)],
  'misordered transcript': ['transport:log', ({ rows }) => rows.reverse()],
  'missing wrapper': ['transport:log', ({ rows }) => { rows[0].content = rows[0].content.split('</USER_REQUEST>')[0]; }],
  'timeout': ['transport:process', () => ({ error: { code: 'ETIMEDOUT' } })],
  'killed': ['transport:process', () => ({ signal: 'SIGKILL' })],
  'unsuccessful process': ['transport:process', () => ({ status: 1 })],
  'malformed stream': ['transport:stream', () => ({ stdout: 'not-json' })],
};
for (const [name, [stage, mutate]] of Object.entries(invalid)) {
  test('no assessment on ' + name, t => {
    const ctx = sample(t);
    const extra = mutate(ctx);
    assert.throws(() => ctx.run(extra), { stage });
  });
}


test('one usage report per attempt, including paid prefixes before a broken stream', t => {
  for (const failure of ['none', 'lost', 'bad ack', 'nonzero', 'validate']) {
    const { events, run } = sample(t);
    const calls = [];
    const options = {
      onUsage: value => calls.push(value),
      ...(failure === 'validate' ? { validateFinal() { throw Object.assign(Error('bad session'), { stage: 'transport:session' }); } } : {}),
    };
    if (failure === 'lost') events.pop();
    if (failure === 'bad ack') events[3].result.response = '{}';
    if (failure === 'none') run({}, options);
    else assert.throws(() => run({ status: failure === 'nonzero' ? 3 : 0 }, options));
    assert.deepEqual(calls, [{ input_tokens: failure === 'lost' ? 18 : 27 }]);
  }
});

test('transient AGY error_message steps and verified step_index gaps succeed while unverified gaps fail', t => {
  const { run, rows, events } = sample(t);
  const id = events[0].conversation_id;
  // Insert explicit error_message on turn 0 (step 1) and skipped ERROR_MESSAGE gap on final turn (step 6).
  for (const row of rows) {
    if (row.step_index === 2) row.step_index = 3;
    else if (row.step_index === 4) row.step_index = 5;
  }
  rows.splice(1, 0, { step_index: 1, source: 'SYSTEM', type: 'ERROR_MESSAGE', status: 'DONE', error: 'API error (attempt 1): EOF' });
  rows.push({ step_index: 6, source: 'SYSTEM', type: 'ERROR_MESSAGE', status: 'DONE', error: 'API error (attempt 1): EOF' });
  for (const ev of events) {
    if (ev.event !== 'step_update') continue;
    const s = ev.step_update;
    if (s.step_index >= 1 && s.step_index <= 3) s.step_index += 1;
    else if (s.step_index === 4) s.step_index = 5;
    else if (s.step_index === 5) s.step_index = 7;
  }
  events.splice(2, 0, { event: 'step_update', step_update: { conversation_id: id, step_index: 1, state: 'DONE', step_type: 'error_message' } });
  const result = run();
  assert.equal(result.stepOffset, 5);

  // Unverified gap hiding a tool call in transcript_full.jsonl must be rejected as transport:log.
  const forged = sample(t);
  forged.events.at(-2).step_update.step_index = 6; // skips step 5 in final turn
  forged.rows.push({ step_index: 5, source: 'MODEL', type: 'PLANNER_RESPONSE', status: 'DONE', tool_calls: [{ name: 'run_command' }] });
  assert.throws(() => forged.run(), { stage: 'transport:log' });

  // Skipped step with missing transcript row must be rejected as transport:log.
  const missing = sample(t);
  missing.events.at(-2).step_update.step_index = 6;
  assert.throws(() => missing.run(), { stage: 'transport:log' });

  // Non-final turn error_message without subsequent agent_response must be rejected as transport:stream.
  const trailingErr = sample(t);
  trailingErr.events[2].step_update.step_type = 'error_message';
  assert.throws(() => trailingErr.run(), { stage: 'transport:stream' });
});

test('each packet splits one 20-hex nonce into random 6..14 head and tail halves verified strictly', t => {
  const headLengths = new Set();
  const seen = new Set();
  for (let i = 0; i < 120; i++) {
    const [part] = packets(prepareReview('payload-' + i));
    const head = /^BEGIN ([0-9a-f]+)$/m.exec(part)?.[1];
    const tail = /^END ([0-9a-f]+)$/m.exec(part)?.[1];
    assert.ok(head && tail, 'expected BEGIN and END hex codes');
    assert.match(head, /^[0-9a-f]{6,14}$/);
    assert.match(tail, /^[0-9a-f]{6,14}$/);
    assert.equal(head.length + tail.length, 20);
    headLengths.add(head.length);
    seen.add(head + tail);
  }
  assert.ok(headLengths.size >= 4, 'expected varied split lengths across 6..14, got ' + [...headLengths].join(','));
  assert.equal(seen.size, 120);

  // Concatenated single string instead of [head, tail] array must be rejected as retryable receipt mismatch.
  const concat = sample(t);
  const finalResult = concat.events.at(-1).result;
  const parsed = JSON.parse(finalResult.response);
  finalResult.response = JSON.stringify({ ...parsed, receipts: [parsed.receipts.join('')] });
  assert.throws(() => concat.run(), err => err.stage === 'transport:receipt' && err.kind === 'Receipt');

  // Duplicate key and early decision must remain non-retryable (no kind === 'Receipt').
  const dup = sample(t);
  dup.events.at(-1).result.response = '{"receipts":[],' + dup.events.at(-1).result.response.slice(1);
  assert.throws(() => dup.run(), err => err.stage === 'transport:receipt' && err.kind !== 'Receipt');

  const early = sample(t);
  early.events[3].result.response = JSON.stringify({ ...JSON.parse(early.events[3].result.response), outcome: 'allow' });
  assert.throws(() => early.run(), err => err.stage === 'transport:receipt' && err.kind !== 'Receipt');

  // Non-retryable protocol violations on later packets must take precedence over earlier packet receipt mismatches.
  const crossConflict = sample(t);
  crossConflict.events[3].result.response = '{"receipts":["deadbeef","cafebabe"]}';
  crossConflict.events.at(-1).result.structured_output = { receipts: [], outcome: 'deny' };
  assert.throws(() => crossConflict.run(), err => err.stage === 'transport:receipt' && err.kind !== 'Receipt' && err.kind !== 'Parse');

  const crossDup = sample(t);
  crossDup.events[3].result.response = '{"receipts":["deadbeef","cafebabe"]}';
  crossDup.events.at(-1).result.response = '{"receipts":[],' + crossDup.events.at(-1).result.response.slice(1);
  assert.throws(() => crossDup.run(), err => err.stage === 'transport:receipt' && err.kind !== 'Receipt' && err.kind !== 'Parse');

  const crossEarly = sample(t);
  crossEarly.events[3].result.response = '{"receipts":["deadbeef","cafebabe"]}';
  crossEarly.events[6].result.response = JSON.stringify({ ...JSON.parse(crossEarly.events[6].result.response), outcome: 'allow' });
  assert.throws(() => crossEarly.run(), err => err.stage === 'transport:receipt' && err.kind !== 'Receipt' && err.kind !== 'Parse');

  // Duplicate assessment keys must be non-retryable; empty final {} must be Parse, not Receipt.
  const dupOutcome = sample(t);
  dupOutcome.events.at(-1).result.response = '{"outcome":"deny",' + dupOutcome.events.at(-1).result.response.slice(1);
  assert.throws(() => dupOutcome.run(), err => err.stage === 'assessment' && err.kind !== 'Receipt' && err.kind !== 'Parse');

  const emptyFinal = sample(t);
  emptyFinal.events.at(-1).result.response = '{}';
  assert.throws(() => emptyFinal.run(), err => err.kind === 'Parse' && err.kind !== 'Receipt');
});
