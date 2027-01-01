import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { stub } from './guardian-stub.mjs';

// Spawn the command from the manifest anew for every single JSON event.
// No persistent Node imports from the plugin, sessions, or effects provider.
export function entry(t, mode = 'start') {
  const plugin = fileURLToPath(new URL('../plugin/', import.meta.url));
  const hooks = JSON.parse(fs.readFileSync(plugin + 'hooks.json', 'utf8')).autoagy;
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-entry-'));
  const cwd = home + '/work';
  fs.mkdirSync(cwd);
  fs.mkdirSync(home + '/.local/bin', { recursive: true, mode: 0o755 });
  fs.symlinkSync(process.execPath, home + '/.local/bin/node');
  fs.writeFileSync(home + '/.local/bin/agy', '#!' + process.execPath + '\n(' + stub + ')(' +
    JSON.stringify(plugin) + ');', { mode: 0o700 });
  const ids = [], root = 'root-87';
  const artifactDirectoryPath = home + '/.gemini/antigravity-cli/brain/' + root;
  const transcriptPath = artifactDirectoryPath + '/.system_generated/logs/transcript.jsonl';
  fs.mkdirSync(path.dirname(transcriptPath), { recursive: true, mode: 0o700 });
  const common = { conversationId: root, rootConversationId: root, cwd, workspacePaths: [cwd],
    transcriptPath, ...(mode === 'legacy' ? {} : { artifactDirectoryPath }), modelName: 'fixture' };
  let step = 0, lastUserInput;
  const read = file => fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse) : [];
  const trace = () => read(home + '/cold');
  const live = () => read(home + '/capture');
  const rows = () => read(home + '/.gemini/autoagy/logs/decisions.jsonl');
  function send(hookEventName, data, concurrent = false) {
    const config = hooks[hookEventName][0];
    const handler = config.hooks?.[0] ?? config;
    assert.equal(handler.type, 'command');
    assert.match(handler.command, /^\/bin\/sh \.\/bin\/guard\.sh( invocation)?$/);
    const options = {
      cwd: plugin, encoding: 'utf8', env: { HOME: home, PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
      input: JSON.stringify({ ...common, hookEventName, lastUserInput, ...data }),
    };
    if (concurrent) return new Promise((resolve, reject) => {
      const child = execFile('/bin/sh', ['-c', handler.command], options, (err, stdout) => {
        if (err) return reject(err);
        try { resolve(JSON.parse(stdout)); } catch (e) { reject(e); }
      });
      ids.push(child.pid);
      child.stdin.end(options.input);
    });
    const run = spawnSync('/bin/sh', ['-c', handler.command], options);
    assert.equal(run.status, 0, run.stderr);
    ids.push(run.pid);
    return JSON.parse(run.stdout);
  }
  function turn(text) {
    lastUserInput = text;
    fs.appendFileSync(transcriptPath, JSON.stringify({ step_index: step++, type: 'USER_INPUT',
      source: 'USER_EXPLICIT', content: '<USER_REQUEST>' + text + '</USER_REQUEST>' }) + '\n', { mode: 0o600 });
    assert.deepEqual(send('PreInvocation', { invocationNum: 0, initialNumSteps: step }), {});
  }
  function call(name, args, extra = {}) {
    const stepIdx = step++;
    const toolCall = { name, args, id: 'call-' + stepIdx };
    const response = send('PreToolUse', { toolCall, stepIdx, ...extra });
    if (!response.decision) assert.deepEqual(response, {});
    else assert.equal(response.decision, 'deny');
    return { response, toolCall, stepIdx, row: rows().at(-1) };
  }
  function finish() {
    try {
      assert.equal(new Set(ids).size, ids.length);
      const events = trace();
      assert.deepEqual(events.filter(x => x.start).map(x => x.id), events.filter(x => x.end).map(x => x.id));
      const wait = () => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      const links = home + '/.gemini/autoagy/connections';
      if (fs.existsSync(links)) {
        const files = () => fs.readdirSync(links, { recursive: true });
        for (let i = 0; i < 150 && live().length === 0 && files().some(n => n.endsWith('/key')); i++) wait();
        // Only the disposable adapter, never the model. Shutdown must close
        // the pipe and release the private endpoint before HOME is removed.
        const starts = live().filter(r => r.start);
        for (const pid of new Set(starts.map(r => r.worker))) {
          assert.ok(Number.isSafeInteger(pid) && pid > 1 && pid !== process.pid);
          process.kill(pid, 'SIGTERM');
        }
        const pending = () => files().some(n => /\/(key|request\.sock)$/.test(n));
        for (let i = 0; i < 300 && pending(); i++) wait();
        assert.ok(!pending());
        assert.deepEqual(live().filter(x => x.end).map(x => x.id).sort(), starts.map(x => x.id).sort());
        assert.equal(trace().length, 0);
      }
      assert.deepEqual(fs.readdirSync(home + '/.gemini/autoagy/guardian'), []);
    } finally { fs.rmSync(home, { recursive: true, force: true }); }
  }
  t.after(finish);
  if (mode === 'start') assert.deepEqual(send('SessionStart'), {});
  const verdict = value => fs.writeFileSync(home + '/fixture-verdict', JSON.stringify(value));
  return { cwd, turn, call, rows, ids, trace, verdict, common, home, send, live };
}

export function replay(t, persistent = false) {
  const f = entry(t, persistent ? 'start' : 'legacy');
  fs.writeFileSync(f.cwd + '/.sample', 'example');
  f.turn('FIRST_GRANT');
  for (const [name, args] of [['run_command', { CommandLine: 'uptime' }],
    ['read_file', { Path: '.sample' }], ['mcp_example_lookup', { request: 'A' }]]) {
    for (let i = 0; i < 2; i++) assert.deepEqual(f.call(name, args).response, {});
  }
  f.turn('撤销 FIRST_GRANT，改查 B');
  assert.deepEqual(f.call('mcp_example_lookup', { request: 'B' }).response, {});
  const sent = (persistent ? f.live() : f.trace()).filter(x => x.prompt).map(x => {
    const evidence = JSON.parse(x.prompt.split('\nDATA\n').at(-1).split('</review_policy>\n').at(-1).split('\nEND ')[0]);
    return { hookWorker: x.worker, pid: x.pid, conversation: x.id, bytes: x.bytes,
      users: (evidence.rootUserMessages ?? []).map(m => m.text), action: evidence.toolCall };
  });
  assert.equal(new Set(sent.map(x => x.pid)).size, persistent ? 1 : sent.length);
  assert.equal(new Set(sent.map(x => x.hookWorker)).size, persistent ? 1 : sent.length);
  assert.equal(new Set(sent.map(x => x.conversation)).size, persistent ? 1 : sent.length);
  assert.deepEqual(sent.at(-1).users, persistent ? ['撤销 FIRST_GRANT，改查 B'] : ['FIRST_GRANT','撤销 FIRST_GRANT，改查 B']);
  if (persistent) assert.deepEqual(sent.flatMap(r => r.users), ['FIRST_GRANT','撤销 FIRST_GRANT，改查 B']);
  assert.deepEqual(sent.at(-1).action.args, { request: 'B' });
  return { hookPids: f.ids, routes: f.rows().map(x => x.route), sent };
}
