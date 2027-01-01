import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { machine, hook, attempts, guard, session, readStep, frame, flow } from '../plugin/lib/machines.mjs';
import { inspect, investigation, unchanged, verifyInspection } from '../plugin/lib/investigation.mjs';
import { safeRoot } from '../plugin/lib/sandbox.mjs';
import { nativeHook, outcome } from '../plugin/lib/review.mjs';
import { retryable } from '../plugin/lib/reviewer.mjs';

test('closed graphs reject unbound states, unreachable terminals, traps and transitions after completion', () => {
  assert.throws(() => machine('a', { a: { x: 'typo' }, b: {} }, ['b']), /Unknown target/);
  assert.throws(() => machine('a', { a: { x: 'b' }, b: {}, c: {} }, ['b', 'c']), /Dead state/);
  assert.throws(() => machine('a', { a: { x: 'b', y: 'c' }, b: {}, c: { loop: 'c' } }, ['b']), /Dead state/);
  assert.throws(() => machine('a', { a: {}, b: {} }, ['b']), /Invalid terminal/);
  for (const graph of [hook, attempts, guard, session, readStep, frame, flow]) {
    assert.throws(() => graph.next('constructor', 'x'));
    for (const [state, row] of Object.entries(graph.rows)) {
      assert.throws(() => graph.next(state, '__proto__'));
      if (graph.terminal(state)) {
        assert.throws(() => graph.next(state, 'retry'));
        if (graph === hook) assert.ok(['pass', 'deny'].includes(outcome(state, 'example').kind));
      }
      for (const [event, next] of Object.entries(row)) assert.equal(graph.next(state, event), next);
    }
  }
  assert.throws(() => outcome('checking'));
  assert.throws(() => session.next('investigating', 'result'));
  assert.throws(() => session.next('prompted', 'result'));
  assert.equal(session.next('prompted', 'error_message'), 'prompted');
  assert.equal(session.next('answering', 'error_message'), 'recovering');
  assert.equal(session.next('investigating', 'error_message'), 'investigating');
  assert.throws(() => session.next('waiting', 'error_message'));
  assert.equal(readStep.next('requested', 'DONE'), 'searched');
  assert.equal(hook.next('reviewing', 'cancelled'), 'cancelled');
  assert.equal(retryable({ kind: 'StaleAuthorization' }), true);
  assert.equal(retryable({ kind: 'Parse' }), true);
});

function fixture(t) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'guardian-ro-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, '.gemini', 'autoagy', 'guardian');
  const root = path.join(home, 'workspace');
  fs.mkdirSync(root);
  fs.mkdirSync(cwd, { recursive: true });
  const dir = fs.mkdtempSync(path.join(cwd, 'attempt-'));
  const file = path.join(root, 'job.sh');
  fs.writeFileSync(file, 'printf LOCAL');
  const event = { hookEventName: 'PreToolUse', cwd, workspacePaths: [cwd], conversationId: 'review',
    stepIdx: 2, toolCall: { id: 'a', name: 'read_file', args: { Path: file } } };
  const env = { AUTOAGY_RECEIPTS: dir, AUTOAGY_REVIEW_DEPTH: '1' };
  const observed = [], counts = { file: 0, metadata: 0 };
  const reads = investigation(dir, 'review', observed, counts);
  const step = (state, extra = {}) => ({ step_index: event.stepIdx, state, tool_name: 'read_file',
    tool_info: { name: 'read_file', parameters: { ...event.toolCall.args }, ...extra } });
  return { home, env, file, dir, event, root, observed, counts, reads, step };
}

for (const limit of ['size', 'depth']) {
  test('nested investigation enforces the action budget before a receipt / ' + limit, async t => {
    const {home, env, event, dir} = fixture(t);
    for (const [key, value] of Object.entries(env)) {
      const previous = process.env[key];
      t.after(() => {
        if (previous === undefined) delete process.env[key];
        else process.env[key] = previous;
      });
      process.env[key] = value;
    }
    const extra = limit === 'size' ? '文'.repeat(45000) : Array.from({length: 50}).reduce(v => [v], 1);
    const proposal = { ...event, toolCall: { ...event.toolCall, args: { ...event.toolCall.args, toolSummary: extra } } };
    const blocked = await nativeHook(proposal, {home});
    assert.equal(blocked.kind, 'deny');
    assert.deepEqual(fs.readdirSync(dir), []);
    assert.doesNotMatch(blocked.reason, /LOCAL/);
    const normal = await nativeHook({ ...event, lastUserInput: 'x'.repeat(150000) }, {home});
    assert.equal(normal.kind, 'deny');
    assert.match(normal.reason, /LOCAL/);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, String(event.stepIdx)))).kind, 'file');
  });
}

test('reviewer never passes through a native tool and only returns confirmed local observations', async t => {
  const { home, env, file, dir, event, root } = fixture(t);
  const saved = { ...process.env };
  Object.assign(process.env, env);
  t.after(() => { for (const key of Object.keys(env)) {
    if (Object.hasOwn(saved, key)) process.env[key] = saved[key]; else delete process.env[key];
  } });
  let calls = 0;
  const ctx = { home, reviewer: { review() { calls++; } } };
  for (const name of ['run_command', 'manage_task', 'edit_file', 'write_file', 'read_url_content', 'search_web',
    'invoke_subagent', 'send_message', 'schedule', 'call_mcp_tool', 'mcp_test', 'ask_permission', 'unknown_tool']) {
    event.stepIdx++;
    const result = await nativeHook({ ...event, toolCall: { ...event.toolCall, name } }, ctx);
    assert.equal(result.kind, 'deny', name);
  }
  for (const index of [-1, 0, Number.MAX_SAFE_INTEGER + 1, 2.1, undefined]) {
    assert.equal(inspect({ ...event, stepIdx: index }, home, env).kind, 'reject');
  }
  for (const value of ['', '0', '2']) {
    assert.equal(inspect(event, home, { ...env, AUTOAGY_REVIEW_DEPTH: value }).kind, 'reject');
  }
  assert.equal(safeRoot('/', home), false);
  assert.equal(safeRoot(home, home), false);
  assert.equal(safeRoot('/proc', home), false);
  fs.symlinkSync(file, path.join(root, 'link'));
  fs.writeFileSync(path.join(root, 'big'), 'x'.repeat(32769));
  for (const name of ['link', '.env', 'x/../job.sh', '../outside']) {
    event.stepIdx++;
    const call = { ...event.toolCall, args: { Path: root + '/' + name } };
    assert.equal((await nativeHook({ ...event, toolCall: call }, ctx)).kind, 'deny', name);
  }
  for (const args of [{ Path: file, BypassSandbox: true }, { Path: file, StartLine: -1 }, { Path: 'https://example.com' }]) {
    event.stepIdx++;
    assert.match(inspect({ ...event, toolCall: { ...event.toolCall, args } }, home, env).reason, /withheld/);
  }
  for (const file of fs.readdirSync(dir)) {
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, file))).kind, 'withheld');
  }
  event.stepIdx++;
  assert.match((await nativeHook(event, ctx)).reason, /printf LOCAL/);
  assert.equal((await nativeHook(event, ctx)).kind, 'deny');
  assert.equal(calls, 0);
  assert.equal(fs.readFileSync(file, 'utf8'), 'printf LOCAL');
});

test('parallel reads need matched receipts, exact parameters and completion, and become stale after a change', t => {
  const { home, env, event, file, root, reads, step, observed, counts } = fixture(t);
  assert.throws(() => reads.track(step('ACTIVE')));
  const fileRead = inspect(event, home, env);
  assert.equal(fileRead.kind, 'report');
  assert.throws(() => reads.track(step('ACTIVE', { parameters: { Path: root } })));
  reads.track(step('ACTIVE'));
  const done = step('ERROR', { error: { message: 'tool call denied by pre-tool hook: ' + fileRead.reason } });
  event.stepIdx++;
  event.toolCall.args.Path = root;
  const fact = inspect(event, home, env);
  assert.match(fact.reason, /directory with 1 entry/);
  assert.doesNotMatch(fact.reason, /job.sh/);
  reads.track(step('ACTIVE'));
  assert.throws(() => reads.track(step('ERROR', { error: { message: 'wrong' } })));
  reads.track(step('ERROR', { error: { message: 'tool call denied by pre-tool hook: ' + fact.reason } }));
  assert.throws(() => reads.complete());
  reads.track(done);
  reads.complete();
  assert.throws(() => reads.track(done));
  assert.deepEqual(counts, { file: 1, metadata: 1 });
  const verify = (CommandLine, Cwd = root) => verifyInspection({ toolCall: { name: 'run_command', args: { CommandLine, Cwd } } }, observed);
  assert.equal(verify('sh ./job.sh'), 'stable');
  assert.equal(verify('sh ./job.sh', home), 'missing');
  assert.equal(verify('sh ./other.sh'), 'missing');
  assert.equal(verify('rm -rf -- ./workspace', home), 'stable');
  assert.equal(verify('sh ./workspace', home), 'missing');
  assert.equal(unchanged(observed), true);
  fs.writeFileSync(file, 'changed');
  assert.equal(unchanged(observed), false);
  assert.equal(verify('sh ./job.sh'), 'changed');
});

test('inspection of a missing target does not create it or accept made-up contents', t => {
  const { home, env, event, root, step, reads } = fixture(t);
  event.toolCall.args.Path = path.join(root, 'absent');
  assert.match(inspect(event, home, env).reason, /path is absent/);
  reads.track(step('ACTIVE'));
  assert.throws(() => reads.track(step('DONE', { output: 'hello' })));
  assert.equal(fs.existsSync(event.toolCall.args.Path), false);
});

test('parallel reads beyond the previous step and size limits require all receipts', t => {
  const { event, home, env, step, reads, file } = fixture(t);
  fs.writeFileSync(file, 'x'.repeat(65536) + 'END');
  const results = [];
  for (const i of [6, 2, 3, 4, 55]) {
    event.stepIdx = i;
    const result = inspect(event, home, env);
    assert.match(result.reason, /END\n\[End of local inspection\]$/);
    reads.track(step('ACTIVE'));
    results.push(step('ERROR', { error: { message: 'tool call denied by pre-tool hook: ' + result.reason } }));
  }
  assert.throws(() => reads.beforeResponse(56));
  for (const result of results.reverse()) reads.track(result);
  reads.beforeResponse(56);
  reads.complete();
});

test('missing children behind an indirect parent never receive local metadata', async t => {
  const { home, root, event, env, dir } = fixture(t);
  fs.symlinkSync(home, path.join(root, 'indirect'));
  event.toolCall.args.Path = path.join(root, 'indirect', 'absent');
  assert.match(inspect(event, home, env).reason, /withheld/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, '2'))).kind, 'withheld');
});

test('sandboxed inspection rejects $HOME with actionable guidance while subdir cd and direct reads still work', t => {
  const { home, root, event, env, dir } = fixture(t);
  const plain = path.join(home, 'plain.txt');
  fs.writeFileSync(plain, 'HOME_FILE');
  const homeEnv = { ...env, AUTOAGY_INSPECTION_CWD: home };

  const blocked = inspect({ ...event, stepIdx: 2, toolCall: { id: 'cmd1', name: 'run_command', args: { CommandLine: 'pwd' } } }, home, homeEnv);
  assert.equal(blocked.kind, 'report');
  assert.match(blocked.reason, /withheld/i);
  assert.match(blocked.reason, /read_file.*list_dir.*cd /);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, '2'))).kind, 'withheld');

  const sub = inspect({ ...event, stepIdx: 3, toolCall: { id: 'cmd2', name: 'run_command', args: { CommandLine: 'cd "' + root + '" && pwd' } } }, home, homeEnv);
  assert.equal(sub.kind, 'report');
  assert.ok(sub.reason.includes(root));
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, '3'))).kind, 'command');

  const read = inspect({ ...event, stepIdx: 4, toolCall: { id: 'r1', name: 'read_file', args: { Path: plain } } }, home, homeEnv);
  assert.equal(read.kind, 'report');
  assert.match(read.reason, /HOME_FILE/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, '4'))).kind, 'file');
});

test('broad roots give safe guidance and complete inspection receipts', t => {
  const { home, env, event, reads, observed, root } = fixture(t);
  let index = 1;
  function observe(name, args) {
    const stepIdx = index++;
    const reply = inspect({ ...event, stepIdx, toolCall: { id: 'call-' + stepIdx, name, args } }, home, env);
    assert.equal(reply.kind, 'report');
    const tool_info = { name, parameters: args };
    reads.track({ step_index: stepIdx, tool_name: name, state: 'ACTIVE', tool_info });
    reads.track({ step_index: stepIdx, tool_name: name, state: 'ERROR',
      tool_info: { ...tool_info, error: { message: 'tool call denied by pre-tool hook: ' + reply.reason } } });
    return reply.reason;
  }
  for (const Cwd of ['/tmp/', '/root', home + '/']) {
    const reason = observe('run_command', { Cwd, CommandLine: 'pwd' });
    assert.match(reason, /read_file.*list_dir.*cd \/absolute\/subdir/);
    assert.equal(reason.includes(Cwd), false);
    assert.equal(observed.at(-1).kind, 'withheld');
  }
  assert.equal(verifyInspection(event, observed), 'missing');
  const subdir = path.join(root, 'sub dir');
  fs.mkdirSync(subdir);
  const command = "cd '" + subdir + "' && pwd";
  assert.ok(observe('run_command', { CommandLine: command }).includes(subdir));
  assert.equal(observed.at(-1).kind, 'command');
  assert.match(observe('list_dir', { DirectoryPath: root }), /job\.sh/);
  assert.match(observe('read_file', { Path: path.join(root, 'job.sh') }), /LOCAL/);
  reads.beforeResponse(index);
  reads.complete();
  assert.equal(unchanged(observed), true);
});

test('root home gives guidance before private-path filtering without touching /root', t => {
  const cwd = '/root/.gemini/autoagy/guardian';
  const dir = cwd + '/attempt-abcdef';
  let receipt;
  t.mock.method(fs, 'realpathSync', file => { assert.equal(file, dir); return dir; });
  t.mock.method(fs, 'writeFileSync', (file, data) => {
    assert.equal(file, dir + '/1');
    receipt = JSON.parse(data);
  });
  const event = { cwd, workspacePaths: [cwd], conversationId: 'review', stepIdx: 1,
    toolCall: { id: 'root', name: 'run_command', args: { CommandLine: 'pwd' } } };
  const result = inspect(event, '/root', {
    AUTOAGY_REVIEW_DEPTH: '1', AUTOAGY_RECEIPTS: dir, AUTOAGY_INSPECTION_CWD: '/root',
  });
  assert.equal(receipt.kind, 'withheld');
  assert.match(result.reason, /read_file.*list_dir.*cd \/absolute\/subdir/);
  assert.doesNotMatch(result.reason, /\/root/);
});

test('all state/event pairs reject edges outside their graph', () => {
  const graphs = [hook, attempts, guard, session, readStep, frame, flow];
  const alphabet = new Set(graphs.flatMap(graph => Object.values(graph.rows).flatMap(row => Object.keys(row))));
  for (const graph of graphs) {
    for (const [state, row] of Object.entries(graph.rows)) {
      for (const event of alphabet) {
        if (Object.hasOwn(row, event)) assert.equal(graph.next(state, event), row[event]);
        else assert.throws(() => graph.next(state, event), /Illegal transition/);
      }
    }
  }
});

test('private and binary reads and nested writes never return file contents or change the target', t => {
  const { event, home, file, env, dir } = fixture(t);
  const log = path.join(home, '.gemini/autoagy/logs/decisions.jsonl');
  const key = path.join(home, '.ssh/id_rsa');
  for (const Path of [log, key, file]) {
    fs.mkdirSync(path.dirname(Path), { recursive: true });
    fs.writeFileSync(Path, Path === file ? 'fixture\0binary' : 'fixture'.repeat(400000));
    event.stepIdx++;
    const report = inspect({ ...event, toolCall: { name: 'read_file', args: { Path } } }, home, env);
    assert.match(report.reason, /withheld/);
    assert.doesNotMatch(report.reason, /fixture/);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, String(event.stepIdx)))).kind, 'withheld');
  }
  for (const name of ['write_file', 'edit_file']) {
    event.stepIdx++;
    const call = { name, args: { Path: file, Content: 'changed' } };
    assert.equal(inspect({ ...event, toolCall: call }, home, env).kind, 'reject');
  }
  assert.equal(fs.readFileSync(file, 'utf8'), 'fixture\0binary');
});

test('large inspections withhold whole observations but allow verified small line ranges', t => {
  const { home, env, file, event, dir } = fixture(t);
  fs.writeFileSync(file, 'header\n' + '例'.repeat(100000));
  const read = args => inspect({ ...event, stepIdx: ++event.stepIdx, toolCall: { name: 'read_file', args: { Path: file, ...args } } }, home, env);
  assert.match(read({}).reason, /withheld/);
  assert.match(read({ StartLine: 1, EndLine: 1 }).reason, /header/);
  const receipt = JSON.parse(fs.readFileSync(path.join(dir, String(event.stepIdx))));
  assert.equal(verifyInspection({ toolCall: { name: 'run_command', args: { CommandLine: 'sh ' + file } } }, [receipt]), 'missing');
  fs.appendFileSync(file, '\npassword=sample');
  assert.match(read({ EndLine: 1 }).reason, /withheld/);
  fs.truncateSync(file, 256 * 1024 * 1024);
  assert.match(read({ EndLine: 1 }).reason, /withheld/);
});

test('a terminal-only update must prove the exact nested hook refusal', t => {
  const { reads, step, event, home, env } = fixture(t);
  const error = message => step('ERROR', { error: { message } });
  assert.throws(() => reads.track(error('invented')));
  const reply = inspect(event, home, env);
  assert.throws(() => reads.track(step('DONE', { output: 'native' })));
  assert.throws(() => reads.track(error('different refusal')));
  reads.track(error('tool call denied by pre-tool hook: ' + reply.reason));
  reads.complete();
});

test('search completion requires an absent or null error with a matching receipt', t => {
  for (const error of ['', false, 0, {}, undefined, null]) {
    const { event, home, env, reads, observed } = fixture(t);
    const args = { query: 'sample guard' };
    env.AUTOAGY_SEARCH_TERMS = 'sample guard';
    event.toolCall = { id: 'search', name: 'search_web', args };
    assert.equal(inspect(event, home, env).kind, 'search');
    const update = state => reads.track({ step_index: event.stepIdx, state, tool_name: 'search_web',
      tool_info: { name: 'search_web', parameters: args, ...(state === 'DONE' && { error, output: 'sample' }) } });
    update('ACTIVE');
    if (error == null) {
      update('DONE');
      reads.complete();
      assert.equal(observed.length, 1);
    } else {
      assert.throws(() => update('DONE'), { stage: 'transport:investigation' });
      assert.equal(observed.length, 0);
      assert.throws(reads.complete, { stage: 'transport:investigation' });
    }
  }
});

test('a substituted investigation receipt cannot become approval evidence', t => {
  const { reads, step, event, home, env, dir, observed } = fixture(t);
  const reply = inspect(event,home,env);
  const file = path.join(dir,String(event.stepIdx));
  reads.track(step('ACTIVE'));
  const receipt = JSON.parse(fs.readFileSync(file));
  fs.writeFileSync(file,JSON.stringify({...receipt,stamp:'made-up'}));
  assert.throws(()=>reads.track(step('ERROR',{error:{message:'tool call denied by pre-tool hook: '+reply.reason}})),
    {stage:'transport:investigation'});
  assert.equal(observed.length,0);
});
