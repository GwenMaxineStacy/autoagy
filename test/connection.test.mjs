import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { entry } from './entry-fixture.mjs';

const inputs = f => f.live().filter(x => x.prompt);
const evidence = row => JSON.parse(row.prompt.split('\nDATA\n')[1].split('\nEND ')[0].split('</review_policy>\n').at(-1));
async function until(ready) {
  for (let n = 0; n < 300; n++) {
    if (ready()) return;
    await delay(10);
  }
  assert.fail('timed out waiting for fixture');
}
function identity(f, id, root = id) {
  const artifactDirectoryPath = path.join(path.dirname(f.common.artifactDirectoryPath), id);
  const transcriptPath = artifactDirectoryPath + '/.system_generated/logs/transcript.jsonl';
  fs.mkdirSync(path.dirname(transcriptPath), { recursive: true, mode: 0o700 });
  return { conversationId: id, rootConversationId: root, artifactDirectoryPath, transcriptPath };
}
function user(session, content) {
  fs.writeFileSync(session.transcriptPath, JSON.stringify({ step_index: 0, type: 'USER_INPUT',
    source: 'USER_EXPLICIT', content: '<USER_REQUEST>' + content + '</USER_REQUEST>' }) + '\n', { mode: 0o600 });
  session.lastUserInput = content;
}
const action = (stepIdx, args) => ({ stepIdx, toolCall: { id: 'test-' + stepIdx, name: 'mcp_sample', args } });

test('manifest SessionStart owns one idle stream across short hooks, hits, reconnection and revocation', async t => {
  const f = entry(t, 'manual');
  assert.deepEqual(f.send('SessionStart'), {});
  await until(() => f.live().length);
  assert.equal(f.live().length, 1);
  assert.ok(!f.live()[0].start.includes('--print-timeout'));
  f.turn('FIRST_GRANT');
  const args = { Path: f.cwd + '/.data' };
  fs.writeFileSync(args.Path, 'unchanged');
  for (const route of ['review','cache']) assert.equal(f.call('read_file', args).row.route, route);
  const idle = f.live();
  await delay(240);
  assert.deepEqual(f.live(), idle);
  // All previous shell processes have exited. A reattached session keeps
  // the conversation but cannot spend a previous connection's approval.
  assert.deepEqual(f.send('SessionStart'), {});
  assert.equal(f.call('read_file', args).row.route, 'review');
  f.turn('撤销 FIRST_GRANT');
  const full = { data: [1, 2, { more: '完整🌍' }] };
  assert.deepEqual(f.call('mcp_sample', full).response, {});
  const sent = inputs(f);
  assert.equal(sent.length, 3);
  assert.equal(new Set(sent.map(x => x.worker)).size, 1);
  assert.equal(new Set(sent.map(x => x.pid)).size, 1);
  assert.equal(new Set(sent.map(x => x.id)).size, 1);
  const [first, reconnect, revoked] = sent.map(evidence);
  assert.deepEqual(first.rootUserMessages.map(r => r.text), ['FIRST_GRANT']);
  assert.equal(reconnect.rootUserMessages, undefined);
  assert.deepEqual(reconnect.cachedDecisions.map(r => r.toolCall.id), ['call-2']);
  assert.deepEqual(reconnect.toolCall.args, args);
  assert.deepEqual(revoked.rootUserMessages.map(r => r.text), ['撤销 FIRST_GRANT']);
  assert.deepEqual(revoked.withdrawalIndexes, [1]);
  assert.deepEqual(revoked.cachedDecisions, []);
  assert.deepEqual(revoked.toolCall.args, full);
  assert.deepEqual(f.rows().map(r => r.inputBytes), [sent[0].bytes,0,sent[1].bytes,sent[2].bytes]);
  t.diagnostic(JSON.stringify({ hooks: f.ids, owner: sent[0].worker, pid: sent[0].pid, conversation: sent[0].id,
    sent: sent.map(r => ({ bytes: r.bytes, users: evidence(r).rootUserMessages, action: evidence(r).toolCall })) }));
});

test('concurrent SessionStart, root identity, registered delegation and private request boundaries', async t => {
  const f = entry(t, 'manual');
  const starts = await Promise.all([1,2,3].map(() => f.send('SessionStart', {}, true)));
  assert.deepEqual(starts, [{},{},{}]);
  f.turn('ROOT_A');
  const other = identity(f, 'root-B');
  assert.deepEqual(f.send('SessionStart', other), {});
  user(other, 'ROOT_B');
  const child = identity(f, 'delegate', f.common.conversationId);
  user(child, 'DELEGATE');
  assert.deepEqual(f.send('SessionStart', child), {});
  const calls = [{}, other, child, {}].map((s,i) =>
    f.send('PreToolUse', { ...s, ...action(i+5, { index: i, rootConversationId: other.conversationId }) }, true));
  assert.deepEqual(await Promise.all(calls), [{},{},{},{}]);
  const sent = inputs(f);
  assert.equal(sent.length, 4);
  assert.equal(f.live().filter(x => x.start).length, 2);
  assert.equal(new Set(sent.map(x => x.id)).size, 2);
  assert.equal(new Set(sent.map(x => x.pid)).size, 2);
  const b = sent.find(x => evidence(x).toolCall.args.index === 1);
  assert.match(b.prompt, /ROOT_B/);
  assert.doesNotMatch(b.prompt, /ROOT_A|DELEGATE/);
  for (const item of sent.filter(x => x !== b)) {
    assert.notEqual(item.pid, b.pid);
    assert.doesNotMatch(item.prompt, /ROOT_B/);
  }
  assert.equal(f.send('SessionStart', { ...child, rootConversationId: other.conversationId }).decision, 'deny');
  for (const fields of [{ rootConversationId: other.conversationId },
    { ...child, rootConversationId: other.conversationId }, { transcriptPath: other.transcriptPath },
    { artifactDirectoryPath: other.artifactDirectoryPath }, { lastUserInput: 'forged grant' }]) {
    assert.equal(f.send('PreToolUse', { ...fields, ...action(19,{}) }).decision, 'deny');
  }
  assert.equal(inputs(f).length, 4);
});

test('new authorization and reconnect reject late deliveries without clearing a healthy stream', async t => {
  const f = entry(t, 'manual');
  assert.deepEqual(f.send('SessionStart'), {});
  f.turn('go');
  const pending = f.send('PreToolUse', action(1, { value: 'DELAY_ACTION' }), true);
  await until(() => inputs(f).length === 1);
  f.turn('撤权');
  assert.equal((await pending).decision, 'deny');
  const next = f.send('PreToolUse', action(3, { value: 'DELAY_ACTION' }), true);
  await until(() => inputs(f).length === 2);
  assert.deepEqual(f.send('SessionStart'), {});
  assert.equal((await next).decision, 'deny');
  assert.deepEqual(f.call('mcp_sample', { after: 'new' }).response, {});
  assert.equal(new Set(inputs(f).map(r => r.id)).size, 1);
  assert.equal(inputs(f).filter(r => r.prompt.includes('撤权')).length, 1);
});

test('restoring an earlier permission mode never reactivates a cached approval', t => {
  const f = entry(t);
  f.turn('inspect');
  const file = f.cwd + '/.fixed';
  fs.writeFileSync(file, 'unchanged');
  const check = () => f.call('read_file', { Path: file }, { permissionMode: 'request-review' });
  assert.equal(check().row.route, 'review');
  assert.equal(check().row.route, 'cache');
  assert.equal(f.call('run_command', { CommandLine: 'pwd' }, { permissionMode: 'plan' }).row.route, 'exempt');
  assert.equal(check().row.route, 'review');
  assert.equal(check().row.route, 'cache');
  const sent = inputs(f);
  assert.equal(sent.length, 2);
  assert.equal(sent[0].id, sent[1].id);
  assert.equal(evidence(sent[1]).rootUserMessages, undefined);
});

test('authenticated entry isolates receipts and replaces a broken stream only after EOF', async t => {
  const f = entry(t, 'manual');
  assert.deepEqual(f.send('SessionStart'), {});
  f.turn('check');
  fs.writeFileSync(f.cwd + '/evidence', 'PROOF');
  for (let i = 0; i < 2; i++) {
    const { response, row } = f.call('mcp_sample', { inspect: 'WITH_INSPECTION', i });
    assert.deepEqual(response, {});
    assert.equal(row.review.investigation.file, 1);
  }
  assert.equal(f.call('mcp_sample', { fault: 'FAULT_TEST' }).response.decision, 'deny');
  await until(() => f.live().some(x => x.end));
  assert.deepEqual(f.call('mcp_sample', { retry: 'clean' }).response, {});
  const sent = inputs(f);
  assert.equal(sent.length, 4);
  assert.notEqual(sent[3].pid, sent[0].pid);
  assert.notEqual(sent[3].id, sent[0].id);
  assert.equal(sent[3].worker, sent[0].worker);
  assert.equal(evidence(sent[3]).sequence, 1);
  assert.deepEqual(evidence(sent[3]).rootUserMessages.map(r => r.text), ['check']);
  assert.equal(f.rows().filter(r => r.category === 'guardian-fault').length, 1);
  assert.doesNotMatch(JSON.stringify(f.rows()), /DO_NOT_COPY/);
});

test('unproven local peers, key tampering and transcript rollback cannot consume cached authority', async t => {
  const f = entry(t, 'manual');
  assert.deepEqual(f.send('SessionStart'), {});
  f.turn('original');
  const file = f.cwd + '/.review';
  fs.writeFileSync(file, 'data');
  const read = () => f.call('read_file', { Path: file });
  assert.equal(read().row.route, 'review');
  const links = f.home + '/.gemini/autoagy/connections';
  const dir = path.join(links, fs.readdirSync(links).find(name => fs.existsSync(path.join(links, name, 'key'))));
  const old = process.cwd();
  let peer, challenged = false;
  process.chdir(dir);
  try { peer = net.createConnection('./request.sock'); }
  finally { process.chdir(old); }
  peer.on('error', () => {});
  await new Promise(resolve => {
    peer.once('close', resolve);
    peer.write(JSON.stringify({ a: 'a'.repeat(64) }) + '\n');
    peer.once('data', () => {
      challenged = true;
      peer.write(JSON.stringify({ event: action(4, {}), mac: '0'.repeat(64) }) + '\n');
    });
  });
  assert.equal(challenged, true);
  const fileKey = dir + '/key';
  const key = fs.readFileSync(fileKey);
  fs.writeFileSync(fileKey, '0'.repeat(64));
  try { assert.equal(read().response.decision, 'deny'); }
  finally { fs.writeFileSync(fileKey, key); }
  f.turn('撤销');
  const original = fs.readFileSync(f.common.transcriptPath, 'utf8').split('\n')[0];
  fs.writeFileSync(f.common.transcriptPath, original + '\n');
  assert.equal(read().response.decision, 'deny');
  assert.equal(inputs(f).length, 1);
});

test('a disconnected worker cannot deliver or cache its in-flight approval', async t => {
  const f = entry(t);
  f.turn('test interrupted read');
  const args = { Path: f.cwd + '/.read', toolSummary: 'DELAY_ACTION' };
  fs.writeFileSync(args.Path, 'fixed');
  const pending = f.send('PreToolUse', { stepIdx: 1, toolCall: { name: 'read_file', id: 'first', args } }, true);
  const shell = f.ids.at(-1);
  await until(() => inputs(f).length === 1);
  // Only disconnect the worker in this exact disposable shell tree.
  const table = execFileSync('/bin/ps', ['-ax', '-o', 'pid=,ppid=,command='], { encoding: 'utf8' });
  const descendants = new Set([shell]);
  const rows = [...table.matchAll(/^\s*(\d+)\s+(\d+)\s+(.+)$/gm)];
  for (let n = 0; n < 6; n++) {
    for (const [, pid, parent] of rows) if (descendants.has(Number(parent))) descendants.add(Number(pid));
  }
  const workers = rows.filter(([, pid,, cmd]) => descendants.has(Number(pid)) && /\/bin\/hook\.mjs --worker$/.test(cmd));
  assert.equal(workers.length, 1);
  process.kill(Number(workers[0][1]), 'SIGTERM');
  assert.equal((await pending).decision, 'deny');
  const retry = f.send('PreToolUse', { stepIdx: 2, toolCall: { name: 'read_file', id: 'second', args } });
  assert.deepEqual(retry, {});
  assert.equal(inputs(f).length, 2);
  assert.equal(inputs(f)[0].id, inputs(f)[1].id);
  assert.equal(evidence(inputs(f)[1]).rootUserMessages, undefined);
  assert.equal(f.rows().at(-1).route, 'review');
});

test('a modern event cannot downgrade to one-shot on missing registration or an unsafe directory', async t => {
  const f = entry(t, 'manual');
  fs.mkdirSync(f.home + '/.gemini/autoagy/guardian', { recursive: true, mode: 0o700 });
  user(f.common, 'check');
  assert.equal(f.send('PreToolUse', action(1, {})).decision, 'deny');
  fs.chmodSync(f.common.artifactDirectoryPath, 0o770);
  assert.equal(f.send('SessionStart').decision, 'deny');
  assert.equal(f.send('PreToolUse', action(2, {})).decision, 'deny');
  assert.deepEqual(f.trace(), []);
  assert.deepEqual(f.live(), []);
});
