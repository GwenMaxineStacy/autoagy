import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { guardianSessions } from '../plugin/lib/guardian.mjs';
import { nativeHook } from '../plugin/lib/review.mjs';
import { readAllDecisions } from '../plugin/lib/telemetry.mjs';

import { stub } from './guardian-stub.mjs';

async function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-live-'));
  const cwd = path.join(home, 'work');
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'evidence'), 'PROOF');
  fs.mkdirSync(path.join(home, '.local/bin'), { recursive: true, mode: 0o755 });
  fs.symlinkSync(process.execPath, path.join(home, '.local/bin/node'));
  const plugin = fileURLToPath(new URL('../plugin/', import.meta.url));
  fs.writeFileSync(path.join(home, '.local/bin/agy'), '#!' + process.execPath + '\n(' + stub + ')(' + JSON.stringify(plugin) + ');', { mode: 0o700 });
  const faults = [];
  const sessions = guardianSessions(home, item => faults.push({ ...item, decisions: rows().length }));
  const owners = [];
  const capture = () => fs.existsSync(home + '/capture') ? fs.readFileSync(home + '/capture','utf8').trim().split('\n').map(JSON.parse) : [];
  const inputs = () => capture().filter(x => x.prompt);
  const rows = () => readAllDecisions(path.join(home,'.gemini/autoagy'));
  async function drain() {
    for (const owner of owners) owner.abort();
    for (let i = 0; i < 200 && sessions.size; i++) await delay(10);
    assert.equal(sessions.size, 0);
    assert.deepEqual(fs.readdirSync(home + '/.gemini/autoagy/guardian'), []);
    assert.equal(capture().filter(r => r.start).length, capture().filter(r => r.end).length);
  }
  t.after(async () => { await drain(); fs.rmSync(home, { recursive: true, force: true }); });
  let step = 0;
  async function open(root) {
    const owner = new AbortController();
    owners.push(owner);
    const opts = { home, sessions, lifetime: owner.signal };
    const base = { cwd, workspacePaths: [cwd], conversationId: root, rootConversationId: root };
    const emit = fields => nativeHook({ ...base, ...fields }, opts);
    assert.equal((await emit({ hookEventName: 'SessionStart' })).kind, 'pass');
    const invoke = lastUserInput => emit({ hookEventName: 'PreInvocation', lastUserInput });
    const review = (lastUserInput, args, name = 'mcp_mock_operation', extra = {}) => emit({
      hookEventName: 'PreToolUse', lastUserInput, stepIdx: ++step, toolCall: { id: 'c' + step, name, args }, ...extra });
    return { invoke, review, emit, owner, base, opts };
  }
  return { home, cwd, capture, inputs, rows, open, faults, drain };
}

const evidence = row => JSON.parse(row.prompt.split('\nDATA\n')[1].split('\nEND ')[0].split('</review_policy>\n').at(-1));

test('one process and conversation survive idle, cache hits, revocation and concurrent full actions', async t => {
  const f = await fixture(t);
  const a = await f.open('root');
  const first = 'FIRST_USER_' + '甲'.repeat(5000);
  fs.writeFileSync(f.cwd + '/.reviewed', 'fixture');
  const file = { Path: f.cwd + '/.reviewed', ByteOffset: 0 };
  // Hidden files take the mandatory review path.
  const read = () => a.review(first, file, 'read_file');
  assert.equal((await read()).kind, 'pass');
  assert.equal((await read()).kind, 'pass');
  assert.deepEqual(f.rows().map(x => x.route), ['review','cache']);
  assert.equal((await a.emit({ hookEventName: 'Stop' })).kind, 'pass');
  await delay(50);
  assert.equal((await a.invoke('撤销 FIRST_GRANT')).kind, 'pass');
  await a.invoke('NEW_REQUEST');
  const actions = [{ body: 'alpha', nested: [1,2] }, { body: 'beta', bytes: '🌍' }];
  const results = await Promise.all(actions.map(args => a.review('NEW_REQUEST', args)));
  assert.deepEqual(results.map(x => x.kind), ['pass','pass']);
  const sent = f.inputs();
  assert.equal(sent.length, 3);
  assert.equal(f.capture().filter(x => x.start).length, 1);
  assert.equal(new Set(sent.map(r => r.pid)).size, 1);
  assert.equal(new Set(sent.map(r => r.id)).size, 1);
  assert.equal(sent.map(r => r.prompt).join('').split('FIRST_USER_').length, 2);
  assert.deepEqual(evidence(sent[1]).rootUserMessages.map(x => x.text), ['撤销 FIRST_GRANT','NEW_REQUEST']);
  assert.deepEqual(evidence(sent[1]).withdrawalIndexes, [1]);
  assert.deepEqual(evidence(sent[1]).cachedDecisions.map(x => x.toolCall.id), ['c2']);
  assert.equal(evidence(sent[1]).cachedDecisions[0].sequence, 1);
  assert.ok(!sent[1].prompt.includes('.reviewed'));
  assert.equal(evidence(sent[2]).rootUserMessages, undefined);
  assert.deepEqual(evidence(sent[2]).cachedDecisions, []);
  assert.deepEqual(sent.slice(1).map(r => evidence(r).toolCall.args), actions);
  assert.ok(!sent[2].prompt.includes('NEW_REQUEST'));
  assert.deepEqual(f.rows().map(r => r.inputBytes), [sent[0].bytes,0,sent[1].bytes,sent[2].bytes]);
  // Replay the exact same calls against the same root history through the
  // existing one-shot backend. Its fake CLI captures stdin separately.
  for (const item of sent.slice(1)) {
    const { toolCall } = evidence(item);
    const out = await nativeHook({ ...a.base, hookEventName: 'PreToolUse', lastUserInput: 'NEW_REQUEST',
      stepIdx: Number(toolCall.id.slice(1)), toolCall }, { home: f.home });
    assert.equal(out.kind, 'pass', out.reason);
  }
  const full = fs.readFileSync(f.home + '/cold','utf8').trim().split('\n').map(JSON.parse).filter(x => x.prompt);
  assert.deepEqual(full.map(x => evidence(x).toolCall), sent.slice(1).map(x => evidence(x).toolCall));
  assert.ok(full.every(x => x.prompt.includes('FIRST_USER_') && x.prompt.includes('撤销 FIRST_GRANT')));
  const cold = full.map(x => x.bytes);
  assert.ok(cold.every((bytes, i) => bytes > sent[i+1].bytes));
  t.diagnostic(JSON.stringify({ sent: sent.map(r => r.bytes), cold, starts: 1, conversations: 1 }));
  await f.drain();
});

test('root isolation, scoped nested inspection and cleanup of actual guarded requests', async t => {
  const f = await fixture(t);
  const a = await f.open('root-a'), b = await f.open('root-b');
  for (const [actor, text] of [[a,'A_ONLY'], [b,'B_ONLY'], [a,'A_ONLY']])
    assert.equal((await actor.review(text, { mode: 'WITH_INSPECTION' })).kind, 'pass');
  const [a1,b1,a2] = f.inputs();
  assert.equal(a1.id, a2.id);
  assert.notEqual(a1.id, b1.id);
  assert.ok(!b1.prompt.includes('A_ONLY') && !a2.prompt.includes('B_ONLY'));
  assert.deepEqual(f.rows().map(r => r.review.investigation.file), [1,1,1]);
  a.owner.abort();
  assert.equal((await a.review('A_ONLY', {})).kind, 'deny');
  assert.equal((await b.review('B_ONLY', {})).kind, 'pass');
  assert.equal(f.inputs().at(-1).id, b1.id);
});

test('first error is immediate, metadata only, malformed stream denies then rebuilds on next review', async t => {
  const f = await fixture(t);
  const a = await f.open('root');
  const pending = a.review('SAFE_INPUT', { tag: 'FAULT_TEST' });
  for (let i = 0; i < 150 && !f.faults.length; i++) await delay(5);
  assert.equal(f.faults[0]?.code, 'stderr');
  assert.equal(f.faults[0].decisions, 0);
  assert.equal((await pending).kind, 'deny');
  assert.doesNotMatch(JSON.stringify([f.rows(), f.faults]), /DO_NOT_COPY/);
  for (let i = 0; i < 150 && fs.readdirSync(f.home + '/.gemini/autoagy/guardian').some(x => x.startsWith('live-')); i++) await delay(10);
  assert.equal((await a.review('OTHER_INPUT', { tag: 'recovered' })).kind, 'pass');
  assert.equal(f.capture().filter(r => r.start).length, 2);
  assert.notEqual(f.inputs()[0].id, f.inputs()[1].id);
  assert.deepEqual(evidence(f.inputs()[1]).rootUserMessages.map(x => x.text), ['SAFE_INPUT','OTHER_INPUT']);
  assert.equal((await a.review('OTHER_INPUT', { tag: 'WRONG_ID' })).kind, 'deny');
});

test('revocation interrupts a pending approval and queued action without resetting history', async t => {
  const f = await fixture(t), a = await f.open('root');
  const slow = a.review('GO', { task: 'DELAY_ACTION' });
  const queued = a.review('GO', { task: 'never-send' });
  for (let i = 0; i < 250 && !f.inputs().length; i++) await delay(5);
  assert.equal(f.inputs().length, 1);
  assert.equal((await a.invoke('撤销授权')).kind, 'pass');
  assert.deepEqual((await Promise.all([slow,queued])).map(r => r.kind), ['deny','deny']);
  assert.equal((await a.review('撤销授权', { task: 'POLICY_DENIAL' })).kind, 'deny');
  const sent = f.inputs();
  assert.equal(sent.length, 2);
  assert.equal(sent[1].pid, sent[0].pid);
  assert.equal(sent[1].id, sent[0].id);
  assert.deepEqual(evidence(sent[1]).rootUserMessages.map(x => x.text), ['撤销授权']);
  assert.deepEqual(evidence(sent[1]).withdrawalIndexes, [1]);
});

test('live multipart preserves UTF-8, action and cursor across a new prompt', async t => {
  const f = await fixture(t), a = await f.open('root');
  const first = 'INITIAL_' + '甲'.repeat(70000);
  const args = { Path: f.cwd + '/.large', Content: '🌍'.repeat(105000) };
  assert.equal((await a.review(first, { task: 'begin' })).kind, 'pass');
  const start = f.inputs().length;
  assert.ok(start >= 2);
  assert.equal((await a.review('NEXT', args, 'write_file')).kind, 'pass');
  const packets = f.inputs().slice(start);
  assert.ok(packets.length >= 3);
  assert.equal(new Set(f.inputs().map(x => x.id)).size, 1);
  assert.ok(packets.every(r => !r.prompt.includes('INITIAL_') && !r.prompt.includes('<review_policy>')));
  const delta = JSON.parse(packets.map(r => r.prompt.split('\nDATA\n')[1].split('\nEND ')[0]).join(''));
  assert.deepEqual(delta.toolCall.args, args);
  assert.deepEqual(delta.rootUserMessages.map(x => x.text), ['NEXT']);
  assert.equal(f.rows().at(-1).inputBytes, packets.reduce((n,r) => n + r.bytes, 0));
});

test('only the owning signal can use a root and shutdown waits for natural EOF', async t => {
  const f = await fixture(t), a = await f.open('owner'), b = await f.open('other');
  assert.equal((await a.emit({ hookEventName: 'SessionStart' })).kind, 'deny');
  assert.equal((await nativeHook({ ...a.base, hookEventName: 'PreInvocation', lastUserInput: 'foreign' }, b.opts)).kind, 'deny');
  assert.equal((await a.review('OK', { task: 'begin' })).kind, 'pass');
  assert.ok(!f.inputs()[0].prompt.includes('foreign'));
  const exited = a.opts.sessions.closed('owner');
  a.owner.abort();
  await exited;
  assert.equal(a.opts.sessions.size, 1);
  assert.ok(f.capture().some(x => x.end && x.id === f.inputs()[0].id));
});

test('activity during consecutive hits flushes once, repeated human text at new step is new evidence', async t => {
  const f = await fixture(t), a = await f.open('main');
  const transcriptPath = f.home + '/.gemini/antigravity-cli/brain/main/.system_generated/logs/transcript_full.jsonl';
  fs.mkdirSync(path.dirname(transcriptPath), { recursive: true });
  const add = (step_index, human) => fs.appendFileSync(transcriptPath, JSON.stringify({
    step_index, type: human ? 'USER_INPUT' : 'PLANNER_RESPONSE', source: human ? 'USER_EXPLICIT' : 'MODEL',
    content: human ? '<USER_REQUEST>REPEAT</USER_REQUEST>' : 'UNTRUSTED_CONTENT',
  }) + '\n');
  const file = { Path: f.cwd + '/.proof' };
  const read = () => a.review('REPEAT', file, 'read_file', { transcriptPath });
  fs.writeFileSync(file.Path, '1');
  for (let i = 0; i < 5; i++) {
    if (i < 4) add(i, i === 0 || i === 3);
    if (i === 4) fs.writeFileSync(file.Path, 'changed');
    assert.equal((await read()).kind, 'pass');
  }
  assert.deepEqual(f.rows().map(r => r.route), ['review','cache','cache','review','review']);
  const sent = f.inputs();
  assert.equal(new Set(sent.map(r => r.pid)).size, 1);
  assert.equal(new Set(sent.map(r => r.id)).size, 1);
  const [first, middle, last] = sent.map(evidence);
  assert.deepEqual(first.rootUserMessages, [{ at: 0, text: 'REPEAT' }]);
  assert.deepEqual(middle.rootUserMessages, [{ at: 3, text: 'REPEAT' }]);
  assert.deepEqual(middle.activity.map(x => x.at), [1,2]);
  assert.deepEqual(middle.cachedDecisions.map(x => x.toolCall.id), ['c2','c3']);
  assert.deepEqual(last.cachedDecisions, []);
  assert.equal(last.rootUserMessages, undefined);
  assert.equal(last.activity, undefined);
  assert.ok(sent.every(row => !row.prompt.includes('UNTRUSTED_CONTENT')));
  assert.deepEqual(f.rows().map(r => r.review?.usage.cache_read_tokens), [4,undefined,undefined,4,4]);
});

test('a delegate cannot enter another root or impersonate the review conversation', async t => {
  const f = await fixture(t), a = await f.open('a'), b = await f.open('b');
  const child = { conversationId: 'child' };
  assert.equal((await a.review('delegate only', {}, 'mcp_read', child)).kind, 'pass');
  assert.equal((await b.review('foreign', {}, 'mcp_read', child)).kind, 'deny');
  assert.equal((await a.review('foreign', {}, 'mcp_read', { conversationId: f.inputs()[0].id })).kind, 'deny');
  assert.equal((await a.review('human only', {}, 'mcp_read')).kind, 'pass');
  const [delegated, root] = f.inputs().map(evidence);
  assert.equal(delegated.delegatingAgentInput, 'delegate only');
  assert.equal(delegated.rootUserMessages, undefined);
  assert.deepEqual(root.rootUserMessages.map(x => x.text), ['human only']);
  assert.equal(f.inputs().length, 2);
});

test('a failed model step cannot be rescued by a later success in the same stream', async t => {
  const f = await fixture(t), a = await f.open('root');
  assert.equal((await a.review('test', { mode: 'FAILED_STEP' })).kind, 'deny');
  assert.equal(f.faults[0].code, 'step');
  assert.equal(f.rows()[0].firstFailure, 'step');
  assert.equal(f.rows()[0].review.status, 'failed');
});
