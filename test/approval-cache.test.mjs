import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { nativeHook, fileIdentity } from '../plugin/lib/review.mjs';
import { parseVerdict } from '../plugin/lib/reviewer.mjs';
import { readAllDecisions } from '../plugin/lib/telemetry.mjs';

function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-exemption-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, 'work');
  fs.mkdirSync(cwd);
  const file = path.join(cwd, 'notes');
  fs.writeFileSync(file, 'alpha');
  let calls = 0, step = 0;
  const reviewer = { verify: () => 'stable', review: async () => {
    calls++;
    return { response: JSON.stringify({ outcome: 'allow' }) };
  } };
  const run = (extra, CommandLine = 'file notes') => nativeHook({ cwd, workspacePaths: [cwd],
    hookEventName: 'PreToolUse', conversationId: 'a', rootConversationId: 'a', lastUserInput: 'inspect',
    stepIdx: ++step, toolCall: { id: String(step), name: 'run_command', args: { CommandLine } }, ...extra }, { home, reviewer, effects(event) {
      const line = event.toolCall.args.CommandLine;
      if (!line) return;
      return { effect: 'read', version: 'fixture-v1', targets: line.includes('notes') ? [file] : [] };
    } });
  const dir = path.join(home, '.gemini/autoagy');
  return { run, file, reviewer, calls: () => calls, rows: () => readAllDecisions(dir), dir };
}

test('separate hook invocations bind approval to session and live target across follow-ups', async t => {
  const { run, file, calls, rows } = fixture(t);
  for (const cmd of ['pwd', 'file notes', 'file notes']) assert.equal((await run({}, cmd)).kind, 'pass');
  assert.equal(calls(), 1);
  assert.deepEqual(rows().map(r => [r.route, r.attempts]), [['exempt', 0], ['review', 1], ['cache', 0]]);
  fs.writeFileSync(file, 'changed');
  await run();
  await run({ conversationId: 'b', rootConversationId: 'b' });
  await run({ lastUserInput: 'other' });
  await run({ retryReason: 'retry' });
  await run({ sandbox_permissions: 'require_escalated' });
  await run({ forceReview: true });
  assert.equal(calls(), 7);
});

test('unstable, denied and malformed records cannot create reusable approvals', async t => {
  const { run, file, reviewer, calls, dir } = fixture(t);
  reviewer.verify = () => 'changed';
  assert.equal((await run()).kind, 'deny');
  reviewer.verify = () => 'stable';
  await run();
  const folder = path.join(dir, 'approvals');
  const record = path.join(folder, fs.readdirSync(folder)[0]);
  fs.writeFileSync(record, 'broken');
  await run();
  assert.equal(calls(), 3);
  reviewer.review = async () => ({ response: '{"outcome":"deny","rationale":"no"}' });
  fs.writeFileSync(file, 'changed');
  assert.equal((await run()).kind, 'deny');
  assert.equal((await run()).kind, 'deny');
  assert.equal(JSON.parse(fs.readFileSync(record)).entries[0].outcome, 'deny');
});

test('replay and mandatory re-review retire the last session approval', async t => {
  const { run, calls, reviewer } = fixture(t);
  await run();
  await run();
  assert.equal(calls(), 1);
  await run({ stepIdx: 2 });
  assert.equal(calls(), 2);
  reviewer.review = async () => ({ response: '{"outcome":"deny","rationale":"no"}' });
  assert.equal((await run({ retry_reason: 'sandbox denied' })).kind, 'deny');
  assert.equal((await run()).kind, 'deny');
});

test('symlinked cache directory and expired approvals require review', async t => {
  const { run, dir, calls } = fixture(t);
  await run();
  const folder = path.join(dir, 'approvals');
  const record = path.join(folder, fs.readdirSync(folder)[0]);
  const old = JSON.parse(fs.readFileSync(record, 'utf8'));
  old.entries[0].time = 1;
  fs.writeFileSync(record, JSON.stringify(old));
  await run();
  assert.equal(calls(), 2);
  fs.renameSync(folder, folder + '-other');
  fs.symlinkSync(folder + '-other', folder);
  await run();
  assert.equal(calls(), 3);
});

test('multiple actions survive reordered fields and unrelated denials only within the same root revision', async t => {
  const { run, reviewer, calls, rows } = fixture(t);
  reviewer.counts = { file: 1, metadata: 0 };
  const call = (id, args) => ({ toolCall: { name: 'run_command', id, args } });
  await run(call('a', { CommandLine: 'file -b notes', WaitMs: 10 }));
  await run({}, 'strings notes');
  await run({}, 'uptime');
  assert.equal(calls(), 3);
  await run(call('b', { WaitMs: 10, CommandLine: 'file -b notes' }));
  assert.equal(rows().at(-1).route, 'cache');
  const allow = reviewer.review;
  reviewer.review = async () => ({ response: '{"outcome":"deny","rationale":"no"}' });
  assert.equal((await run({}, 'git fetch')).kind, 'deny');
  assert.equal((await run({}, 'uptime')).kind, 'pass');
  assert.equal((await run({ lastUserInput: '撤销授权' }, 'strings notes')).kind, 'deny');
  assert.equal((await run({}, 'strings notes')).kind, 'deny');
  assert.equal((await run({}, 'uptime')).kind, 'deny');
  assert.equal((await run(call('c', { WaitMs: 10, CommandLine: 'file -b notes' }))).kind, 'deny');
  reviewer.review = allow;
  await run({ rootConversationId: 'different' }, 'uptime');
  assert.equal(calls(), 4);
});

test('non-sliding TTL and bounded session slots', async t => {
  const { run, calls, dir } = fixture(t);
  const now = Date.now;
  let clock = now();
  t.mock.method(Date, 'now', () => clock);
  await run();
  clock += 14 * 60000;
  await run();
  assert.equal(calls(), 1);
  clock += 60000;
  await run();
  assert.equal(calls(), 2);
  for (let n = 1; n <= 65; n++) await run({ toolCall: { name: 'run_command', id: 'call' + n, args: { CommandLine: 'file notes', WaitMs: n } } });
  const folder = path.join(dir, 'approvals');
  const data = JSON.parse(fs.readFileSync(path.join(folder, fs.readdirSync(folder)[0])));
  assert.equal(data.entries.length, 64);
  await run();
  assert.equal(calls(), 68);
});

test('forced review with argument permission flag clears only its canonical slot', async t => {
  const { run, reviewer } = fixture(t);
  await run();
  await run({}, 'file -b notes');
  reviewer.review = async () => ({ response: '{"outcome":"deny","rationale":"no"}' });
  const retry = { toolCall: { name: 'run_command', id: 'retry', args: { CommandLine: 'file notes', retryReason: 'sandbox' } } };
  assert.equal((await run(retry)).kind, 'deny');
  assert.equal((await run()).kind, 'deny');
  assert.equal((await run({}, 'file -b notes')).kind, 'pass');
});

test('oversized event fails before hashing or invoking reviewer', async t => {
  const { run, calls } = fixture(t);
  let serialized = false;
  const extra = { huge: 'x'.repeat(200000), toJSON() { serialized = true; throw Error('unexpected serialization'); } };
  assert.equal((await run({ extra })).kind, 'deny');
  assert.equal(serialized, false);
  assert.equal(calls(), 0);
});

for (const outcome of ['allow', 'deny']) {
  test('target changed during a cache hit retires the old grant before re-review / ' + outcome, async t => {
    const { run, file, dir, reviewer, rows } = fixture(t);
    const folder = path.join(dir, 'approvals');
    assert.equal((await run()).kind, 'pass');
    const record = path.join(folder, fs.readdirSync(folder)[0]);
    const entries = () => JSON.parse(fs.readFileSync(record, 'utf8')).entries;
    const [old] = entries();
    const original = fs.lstatSync;
    let fingerprints = 0;
    t.mock.method(fs, 'lstatSync', function (target, opts) {
      if (target === file && opts?.bigint && ++fingerprints === 2) fs.writeFileSync(file, 'new version');
      return original(target, opts);
    });
    const seen = [];
    reviewer.review = async () => {
      seen.push(fs.readdirSync(folder));
      return { response: JSON.stringify({ outcome, rationale: 'changed' }) };
    };
    const expected = outcome === 'allow' ? 'pass' : 'deny';
    assert.equal((await run()).kind, expected);
    assert.deepEqual(seen, [[]]);
    assert.equal(rows().at(-1).route, 'review');
    if (outcome === 'allow') {
      const fresh = entries();
      assert.equal(fresh.length, 1);
      assert.equal(fresh[0].key, old.key);
      assert.notEqual(fresh[0].stamp, old.stamp);
      assert.equal(fresh[0].step, 2);
      assert.equal((await run()).kind, 'pass');
      assert.equal(rows().at(-1).route, 'cache');
      assert.equal(seen.length, 1);
    } else {
      assert.equal(entries()[0].outcome, 'deny');
      assert.equal((await run()).kind, 'deny');
      assert.equal(rows().at(-1).route, 'cache');
      assert.deepEqual(seen, [[]]);
      assert.equal(entries()[0].outcome, 'deny');
    }
  });
}

test('lock recovery requires expiry and a dead owner, including legacy empty directories', async t => {
  const { dir, run, rows } = fixture(t);
  await run();
  const folder = path.join(dir, 'approvals');
  const lock = path.join(folder, fs.readdirSync(folder)[0] + '.lock');
  const marker = pid => path.join(lock, pid + '-00000000-0000-0000-0000-000000000000');
  const age = () => fs.utimesSync(lock, 1, 1);
  fs.mkdirSync(lock);
  fs.writeFileSync(marker(process.pid), '');
  age();
  await run();
  assert.ok(fs.existsSync(marker(process.pid)));
  fs.renameSync(marker(process.pid), marker(2147483647));
  await run();
  assert.ok(fs.existsSync(lock));
  age();
  await run();
  assert.ok(!fs.existsSync(lock));
  fs.mkdirSync(lock);
  age();
  await run();
  assert.deepEqual(rows().map(r => r.route), ['review','review','review','cache','cache']);
});

test('cache identity tracks inode replacement and rejects aliases, missing files and linked parents', t => {
  const { file } = fixture(t);
  const event = { toolCall: { name: 'run_command' } };
  const identity = target => fileIdentity(event, target);
  const original = identity(file);
  assert.equal(original.cacheable, true);
  fs.renameSync(file, file + '.old');
  assert.equal(identity(file).cacheable, false);
  fs.writeFileSync(file, 'alpha');
  assert.notEqual(identity(file).stamp, original.stamp);
  fs.linkSync(file, file + '.alias');
  assert.equal(identity(file).cacheable, false);
  fs.unlinkSync(file + '.alias');
  fs.symlinkSync(path.dirname(file), file + '.parent');
  assert.equal(identity(path.join(file + '.parent', 'notes')).cacheable, false);
});

test('a stop instruction forces fresh review and cannot populate the cache', async t => {
  const { run, rows } = fixture(t);
  await run({ lastUserInput: 'stop on error' });
  await run();
  await run();
  assert.deepEqual(rows().map(r => r.route), ['review', 'review', 'cache']);
});

test('reap abandoned preparation directories and distinguish a reused PID from a live lock', async t => {
  const { run, dir, rows } = fixture(t);
  await run();
  const folder = path.join(dir, 'approvals');
  const lock = path.join(folder, fs.readdirSync(folder)[0] + '.lock');
  const marker = pid => pid + '-11111111-2222-4333-8444-555555555555';
  const prep = path.join(folder, marker(2147483647));
  const live = path.join(folder, marker(process.pid));
  for (const name of [live, prep]) {
    fs.mkdirSync(name);
    fs.writeFileSync(path.join(name, path.basename(name)), '');
    fs.utimesSync(name, 1, 1);
  }
  fs.mkdirSync(lock);
  fs.writeFileSync(path.join(lock, marker(process.pid)), '1');
  fs.utimesSync(lock, 1, 1);
  await run();
  assert.ok(fs.existsSync(live));
  assert.ok(!fs.existsSync(prep));
  assert.ok(!fs.existsSync(lock));
  assert.equal(rows().at(-1).route, 'cache');
});

test('all review paths require independent repeat proof, including non-command tools', async t => {
  const { dir, file, reviewer, rows } = fixture(t);
  const home = path.dirname(path.dirname(dir));
  const cwd = path.dirname(file);
  const target = path.join(cwd, '.review');
  fs.writeFileSync(target, 'example');
  let step = 0;
  async function call(name, args, proof, changes) {
    const result = await nativeHook({ hookEventName: 'PreToolUse', cwd, workspacePaths: [cwd],
      rootConversationId: 'root', conversationId: 'root', lastUserInput: 'inspect', stepIdx: ++step,
      toolCall: { id: 'call-' + step, name, args }, ...changes }, { home, reviewer, effects: proof && (() => proof) });
    assert.equal(result.kind, 'pass', name + ' ' + result.reason);
    return rows().at(-1).route;
  }
  for (const [name, args] of [
    ['run_command', { CommandLine: 'new-tool --inspect' }],
    ['mcp_other_read', { input: { raw: [1,2] }, effect: 'read' }],
    ['call_mcp_tool', { ServerName: 'server', ToolName: 'read', Arguments: { k: 'v' } }],
    ['read_url_content', { Url: 'https://example.invalid/read' }],
    ['send_command_input', { TaskId: 'root/task-1', Input: 'yes' }],
    ['write_file', { Path: target, Content: 'example' }],
    ['ask_permission', { Path: target }],
    ['unknown_tool', { repeatable: true }],
  ]) {
    const version = 'host-snapshot-1';
    const proof = { version, effect: 'idempotent', targets: [target], replayKey: 'single-delivery' };
    for (const invalid of [undefined, undefined, { ...proof, replayKey: '' }])
      assert.equal(await call(name, args, invalid), 'review', name);
    assert.equal(await call(name, args, proof), 'review', name);
    assert.equal(await call(name, args, proof), 'cache', name);
    assert.equal(await call(name, args, proof, { conversationId: 'other' }), 'review', name);
    assert.equal(await call(name, args, { ...proof, version: 'host-snapshot-2' }), 'review', name);
    assert.equal(await call(name, args, proof), 'review', name);
    assert.equal(await call(name, args, { ...proof, replayKey: 'another' }), 'review', name);
    assert.equal(await call(name, args, proof, { forceReview: true }), 'review', name);
    assert.equal(await call(name, args, proof), 'review', name);
    fs.appendFileSync(target, 'x');
    assert.equal(await call(name, args, proof), 'review', name);
  }
});

test('cached policy refusals stop the turn and a new grant invalidates them', async t => {
  const { run, reviewer, rows } = fixture(t);
  reviewer.review = async () => ({ response: '{"outcome":"deny","rationale":"policy"}' });
  for (let n = 0; n < 3; ++n) assert.equal((await run()).kind, 'deny');
  assert.deepEqual(rows().map(r => r.route), ['review','cache','cache']);
  assert.match((await run({}, 'pwd')).reason, /stopped this turn/);
  reviewer.review = async () => ({ response: '{"outcome":"allow"}' });
  assert.equal((await run({ lastUserInput: 'new grant' })).kind, 'pass');
  assert.equal(rows().at(-1).route, 'review');
});

test('uncovered inspection or technical failure cannot yield reusable decisions', async t => {
  const { run, reviewer, rows } = fixture(t);
  const allow = reviewer.review;
  reviewer.review = async (_, { attempt }) => {
    attempt.observed.push({ kind: 'search' });
    return allow();
  };
  await run();
  await run();
  reviewer.review = async () => { throw Error('transport'); };
  assert.equal((await run()).kind, 'deny');
  reviewer.review = allow;
  await run();
  await run();
  assert.deepEqual(rows().map(r => r.route), ['review','review','review','review','cache']);
});

test('reuse is typed, unique and checked against the effective verdict', () => {
  const parse = (fields, threshold) => parseVerdict({ response: JSON.stringify(fields) }, threshold).reuse;
  assert.equal(parse({ outcome: 'allow', reuse: 'same_read' }), 'same_read');
  assert.equal(parse({ outcome: 'allow', risk_level: 'high', reuse: 'same_read' }), 'never');
  assert.equal(parse({ outcome: 'allow', reuse: 'deny_invocation' }), 'never');
  assert.equal(parse({ p_deny: 90, reuse: 'same_read' }, 9000), 'never');
  assert.equal(parse({ p_deny: 90, reuse: 'deny_invocation' }, 9000), 'deny_invocation');
  assert.throws(() => parseVerdict({ response: '{"outcome":"allow","reuse":"never","re\\u0075se":"same_read"}' }));
  assert.throws(() => parseVerdict({ response: '{"outcome":"allow","reuse":"same_read"}',
    structured_output: { outcome: 'allow' } }));
});

test('a literal refusal tracks PATH changes without running the program or treating its name as proof', async t => {
  const { dir, reviewer, rows, file } = fixture(t);
  const home = path.dirname(path.dirname(dir));
  const cwd = path.dirname(file);
  const original = process.env.PATH;
  t.after(() => { process.env.PATH = original; });
  const other = path.join(cwd, 'other');
  fs.mkdirSync(other);
  process.env.PATH = other + path.delimiter + cwd;
  const program = path.join(cwd, 'arbitrary_probe');
  const marker = path.join(cwd, 'executed');
  fs.writeFileSync(program, '#!/bin/sh\ntouch ' + marker + '\n', { mode: 0o700 });
  let step = 0;
  const call = async route => {
    const response = await nativeHook({ hookEventName: 'PreToolUse', cwd, workspacePaths: [cwd],
      rootConversationId: 'root', conversationId: 'root', lastUserInput: 'review', stepIdx: ++step,
      toolCall: { id: String(step), name: 'run_command', args: { CommandLine: 'arbitrary_probe' } } }, { home, reviewer });
    assert.equal(rows().at(-1).route, route);
    return response;
  };
  reviewer.review = async () => ({ response: '{"outcome":"allow","reuse":"same_read"}' });
  await call('review');
  await call('review');
  reviewer.review = async () => ({ response: '{"outcome":"deny","reuse":"deny_invocation"}' });
  assert.equal((await call('review')).kind, 'deny');
  assert.equal((await call('cache')).kind, 'deny');
  fs.copyFileSync(program, path.join(other, 'arbitrary_probe'));
  assert.match((await call('review')).reason, /stopped this turn/);
  assert.ok(!fs.existsSync(marker));
});
