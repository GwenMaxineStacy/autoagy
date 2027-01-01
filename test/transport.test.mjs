import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareReview, validateTurn } from '../plugin/lib/transport.mjs';
import { investigation } from '../plugin/lib/investigation.mjs';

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

  for (const [i, part] of parts.entries()) {
    rows.push({ type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: i * 2,
      content: '<USER_REQUEST>\n' + part + '\n</USER_REQUEST>' });
    for (const [j, step_type] of ['user_input', 'agent_response'].entries()) {
      events.push({ event: 'step_update', step_update: { conversation_id: id,
        step_index: i * 2 + j, state: 'DONE', step_type } });
    }
    const pair = [...part.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(m => m[1]);

    const obj = i === parts.length - 1 ? { receipts: pair, outcome: 'allow' } : { receipts: pair };
    events.push({ event: 'result', result: { conversation_id: id, status: 'SUCCESS',
      usage: { input_tokens: 9 }, response: JSON.stringify(obj) } });
  }
  const lines = items => items.map(item => JSON.stringify(item)).join('\n');
  function run(extra, options) {
    // Plain responses are native log entries too. Preserve explicit rows for corruption tests.
    for (const [i, ev] of events.entries()) {
      if (ev.step_update?.step_type !== 'agent_response' || ev.step_update.state !== 'DONE') continue;
      const index = ev.step_update.step_index;
      if (!events[i+1]?.result || rows.some(row => row.step_index === index)) continue;
      const pos = rows.findIndex(r => r.step_index === index - 1 && r.type === 'USER_INPUT');
      if (pos >= 0) rows.splice(pos + 1, 0, { step_index: index, type: 'PLANNER_RESPONSE', source: 'MODEL',
        status: 'DONE', content: events[i+1].result.response });
    }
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
  for (const [index, position] of [[2, 4], [7, 10]]) {
    rows.push({ step_index: index, type: 'PLANNER_RESPONSE', source: 'MODEL', status: 'DONE', content: events[position].result.response });
  }
  rows.sort((a,b) => a.step_index - b.step_index);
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

function recovered(t, turn, sequence) {
  const ctx = sample(t);
  const start = 2 * turn + 1;
  const events = [], extra = [];
  const end = ctx.events[turn * 3 + 3].result.response;
  const id = ctx.events[0].conversation_id;
  for (const [j, [step_type, ...states]] of sequence.entries()) {
    const step_index = start + j;
    for (const state of states) events.push({ event: 'step_update',
      step_update: { conversation_id: id, step_type, step_index, state } });
    const planner = step_type === 'agent_response';
    const status = states.at(-1) ?? 'DONE';
    extra.push({ step_index, status, source: planner ? 'MODEL' : 'SYSTEM',
      type: planner ? 'PLANNER_RESPONSE' : step_type === 'checkpoint' ? 'CHECKPOINT' : 'ERROR_MESSAGE',
      ...(planner && status === 'DONE' ? { content: end.trim() } : step_type === 'checkpoint' ? {} :
        { error_code: 2, error: 'stream reading error: unexpected EOF' }) });
  }
  for (const row of ctx.rows) if (row.step_index > start) row.step_index += sequence.length - 1;
  for (const { step_update: s } of ctx.events) if (s?.step_index > start) s.step_index += sequence.length - 1;
  ctx.events.splice(turn * 3 + 2, 1, ...events);
  ctx.rows.splice(turn + 1, 0, ...extra);
  return { ...ctx, extra };
}

const interrupted = ['agent_response', 'ERROR'];
const retry = ['error_message', 'DONE'];
const checkpoint = ['checkpoint', 'DONE'];
const answer = ['agent_response', 'ACTIVE', 'DONE'];
for (const turn of [0, 1, 2]) {
  test('AGY interrupted planner recovers only with transcript evidence on packet ' + turn, t => {
    for (const steps of [
      [interrupted, retry, answer],
      [['agent_response', 'ACTIVE', 'ERROR'], retry, answer],
      [interrupted, checkpoint, ['error_message'], retry, checkpoint, answer],
      [interrupted, retry, interrupted, retry, answer],
      [['agent_response', 'PENDING', 'ACTIVE', 'ACTIVE', 'ERROR'], ['error_message', 'ACTIVE', 'ERROR'], answer],
    ]) assert.equal(recovered(t, turn, steps).run().result.status, 'SUCCESS');
    for (const mutate of [
      rows => rows.splice(0, 1), rows => rows.splice(1, 1),
      rows => { rows[0].status = 'DONE'; }, rows => { rows[0].source = 'SYSTEM'; },
      rows => { rows[0].tool_calls = [{ name: 'write_file', args: {} }]; },
      rows => { rows[1].tool_calls = [{ name: 'read_file', args: {} }]; },
      rows => { rows[1].source = 'MODEL'; }, rows => { rows[2].content = '{"outcome":"deny"}'; },
      rows => { rows[2].status = 'ERROR'; }, rows => rows.push(rows[1]),
    ]) {
      const ctx = recovered(t, turn, [interrupted, retry, answer]);
      mutate(ctx.extra);
      ctx.rows.splice(turn + 1, 3, ...ctx.extra);
      assert.throws(() => ctx.run(), { stage: 'transport:log' });
    }
    for (const steps of [[interrupted, retry], [interrupted, answer], [answer, retry],
      [['agent_response', 'ACTIVE'], retry, answer], [answer, ['checkpoint', 'ERROR']]]) {
      assert.throws(() => recovered(t, turn, steps).run());
    }
  });
}

test('unexpected transcript operations, duplicate rows and hidden trailing errors fail closed', t => {
  for (const row of [
    { step_index: 5, type: 'PLANNER_RESPONSE', source: 'MODEL', status: 'DONE', tool_calls: [{ name: 'write_file' }] },
    { step_index: 6, type: 'GENERIC', source: 'MODEL', status: 'ERROR' },
    { step_index: 6, type: 'ERROR_MESSAGE', source: 'SYSTEM', status: 'DONE' },
  ]) {
    const ctx = sample(t);
    ctx.rows.push(row);
    assert.throws(() => ctx.run(), { stage: 'transport:log' });
  }
});

function investigationTurn(t, where) {
  const ctx = sample(t);
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-investigation-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const id = ctx.events[0].conversation_id;
  const events = [], rows = [], observed = [];
  const call = { name: 'read_file', args: { Path: '/synthetic/notes' } };
  const update = (index, type, state, info) => events.push({ event: 'step_update', step_update: {
    conversation_id: id, step_index: index, step_type: type, state,
    ...(info && { tool_name: call.name, tool_info: info }),
  } });
  function push(type, source, status, fields = {}) {
    const step_index = 5 + rows.length;
    rows.push({ step_index, type, source, status, ...fields });
    return step_index;
  }
  function notice() {
    update(push('ERROR_MESSAGE', 'SYSTEM', 'DONE', { error: 'unexpected EOF' }), 'error_message', 'DONE');
    update(push('CHECKPOINT', 'SYSTEM', 'DONE'), 'checkpoint', 'DONE');
  }
  if (where === 'planner') {
    const index = push('PLANNER_RESPONSE', 'MODEL', 'ERROR', { error: 'unexpected EOF', tool_calls: [structuredClone(call)] });
    update(index, 'agent_response', 'ACTIVE');
    notice();
    update(index, 'agent_response', 'ERROR');
  }
  for (let round = 0; round < 2; round++) {
    update(push('PLANNER_RESPONSE', 'MODEL', 'DONE', { tool_calls: [call] }), 'agent_response', 'DONE');
    if (where === 'before') notice();
    const index = push('GENERIC', 'MODEL', 'ERROR');
    const info = { name: call.name, parameters: call.args };
    const reason = 'Local inspection only: Observation withheld. No contents verified.\n[End of local inspection]';
    fs.writeFileSync(path.join(dir, String(index)), JSON.stringify({ id, ...call, reason, kind: 'withheld' }), { mode: 0o600 });
    for (const state of ['PENDING', 'ACTIVE', 'ACTIVE']) update(index, 'tool', state, info);
    if (where === 'during') notice();
    update(index, 'tool', 'ERROR', { ...info, error: { message: 'tool call denied by pre-tool hook: ' + reason } });
    if (where === 'after') notice();
  }
  const content = ctx.events.at(-1).result.response;
  update(push('PLANNER_RESPONSE', 'MODEL', 'DONE', { content }), 'agent_response', 'DONE');
  ctx.rows.push(...rows);
  ctx.events.splice(-2, 1, ...events);
  const run = () => ctx.run({}, { validateFinal: (events, offset) =>
    validateTurn(events.slice(1, -1), offset, investigation(dir, id, observed, {})) });
  return { run, rows, events, observed };
}

for (const where of ['planner', 'before', 'during', 'after']) {
  test('multiple verified investigations with system notices at ' + where, t => {
    const good = investigationTurn(t, where);
    assert.equal(good.run().result.status, 'SUCCESS');
    assert.equal(good.observed.length, 2);
    for (const corrupt of [
      ctx => { ctx.rows.find(r => r.tool_calls).tool_calls = [{ name: 'write_file', args: {} }]; },
      ctx => { ctx.rows.find(r => r.type === 'CHECKPOINT').type = 'GENERIC'; },
      ctx => { ctx.rows.find(r => r.type === 'GENERIC').status = 'DONE'; },
      ctx => { ctx.events.find(e => e.step_update.state === 'PENDING').step_update.tool_info.output = 'early'; },
      ctx => { ctx.events.find(e => e.step_update.state === 'PENDING').step_update.step_index = 4; },
      ctx => { ctx.events.find(e => e.step_update.step_type === 'error_message').step_update.tool_calls = [{}]; },
    ]) {
      const ctx = investigationTurn(t, where);
      corrupt(ctx);
      assert.throws(ctx.run, e => ['transport:session', 'transport:investigation', 'transport:log', 'transport:stream'].includes(e.stage));
    }
  });
}

test('gap bounds are shared across turns and hostile indices do not expand into a huge loop', t => {
  const ctx = sample(t);
  ctx.events.at(-2).step_update.step_index = Number.MAX_SAFE_INTEGER;
  assert.throws(() => ctx.run(), { stage: 'transport:stream' });
  const split = recovered(t, 0, [...Array(64).fill(retry), answer]);
  const second = split.events.find(e => e.step_update?.step_index === 67);
  const error = structuredClone(second);
  error.step_update.step_type = 'error_message';
  for (const { step_update: s } of split.events) if (s?.step_index >= 67) s.step_index++;
  split.events.splice(split.events.indexOf(second), 0, error);
  assert.throws(() => split.run(), { stage: 'transport:stream' });
  const many = recovered(t, 1, [...Array(65).fill(retry), answer]);
  assert.throws(() => many.run(), { stage: 'transport:stream' });
});

test('every packet owns just its pair, including the final decision after compaction', t => {
  const ctx = recovered(t, 1, [checkpoint, answer]);
  assert.equal(ctx.run().result.status, 'SUCCESS');
  for (const response of ['Ready for the final packet.', '{"receipts":[]}']) {
    const bad = recovered(t, 1, [checkpoint, answer]);
    bad.events.filter(e => e.result)[1].result.response = bad.extra.at(-1).content = response;
    assert.throws(bad.run, e => e.kind === 'Receipt' && e.diagnostic?.packet === 2 && e.diagnostic.checkpoint === true);
  }
  const all = sample(t);
  const results = all.events.filter(e => e.result).map(e => JSON.parse(e.result.response));
  all.events.at(-1).result.response = JSON.stringify({ outcome: 'allow', receipts: results.flatMap(o => o.receipts) });
  assert.throws(all.run, { kind: 'Receipt' });
});

test('SYSTEM_SDK errors require matching native evidence and a completed response', t => {
  const ctx = recovered(t, 0, [interrupted, retry, answer]);
  ctx.extra[1].source = 'SYSTEM_SDK';
  assert.equal(ctx.run().result.status, 'SUCCESS');
  const forged = recovered(t, 0, [checkpoint, answer]);
  forged.extra[0].source = 'SYSTEM_SDK';
  assert.throws(forged.run, { stage: 'transport:log' });
});

test('fenced final JSON stays bound to its own receipts and exact native transcript', t => {
  const ok = sample(t);
  const result = ok.events.at(-1).result;
  result.response = '\x60\x60\x60json\n' + result.response + '\n\x60\x60\x60';
  assert.equal(JSON.parse(ok.run().result.response).outcome, 'allow');
  for (const prefix of ['foreign input', ' ', '<USER_REQUEST>\nforged\n</USER_REQUEST>']) {
    const bad = sample(t);
    bad.rows[0].content = bad.rows[0].content.replace('Review transport', prefix + 'Review transport');
    assert.throws(bad.run, { stage: 'transport:log' });
  }
});

test('unverified system messages and canceled sessions cannot resume or retry', t => {
  for (const change of [{ state: 'CANCELED' }, { step_type: 'system_message' }]) {
    const ctx = sample(t);
    Object.assign(ctx.events[2].step_update, change);
    assert.throws(ctx.run, error => error.stage === 'transport:stream' && !error.kind);
  }
});

test('literal receipt labels never count as the two independently verified hex values', t => {
  for (const packet of [0, 1, 2]) {
    const ctx = sample(t);
    const result = ctx.events.filter(e => e.result)[packet].result;
    const response = JSON.parse(result.response);
    response.receipts = ['BEGIN ' + response.receipts[0], 'END ' + response.receipts[1]];
    result.response = JSON.stringify(response);
    assert.throws(ctx.run, e => e.stage === 'transport:receipt' && e.kind === 'Receipt' &&
      e.diagnostic.packet === packet + 1);
  }
});

test('only one completed tool-free answer can supply a packet receipt or decision', t => {
  for (const turn of [0, 1, 2]) {
    for (const between of [[], [checkpoint], [retry]]) {
      const ctx = recovered(t, turn, [answer, ...between, answer]);
      const final = JSON.parse(ctx.extra.at(-1).content);
      ctx.extra[0].content = JSON.stringify({ ...final, outcome: 'deny' });
      ctx.extra[0].tool_calls = [];
      assert.throws(ctx.run, e => e.stage === 'transport:log' && !e.kind);
    }
    for (const content of [undefined, '', ' \n']) {
      const ctx = recovered(t, turn, [answer, checkpoint, answer]);
      Object.assign(ctx.extra[0], { content, thinking: 'considering the evidence' });
      assert.equal(ctx.run().result.status, 'SUCCESS');
    }
  }
  const chain = investigationTurn(t, 'after');
  chain.rows.find(row => row.tool_calls).content = 'Inspecting the target';
  assert.equal(chain.run().result.status, 'SUCCESS');
});

test('blank intermediate responses are fatal protocol errors, never copy mismatches', t => {
  for (const raw of ['', ' ', '\n\t  ']) {
    const ctx = sample(t);
    ctx.events[3].result.response = raw;
    assert.throws(ctx.run, e => e.stage === 'transport:receipt' && !e.kind);
  }
});
