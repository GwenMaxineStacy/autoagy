import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { entry, replay } from './entry-fixture.mjs';

test('identical calls across standalone hooks use one live conversation versus six legacy launches', t => {
  const report = replay(t);
  assert.deepEqual(report.routes, ['review','review','review','cache','review','review','review']);
  assert.equal(report.sent.length, 6);
  const live = replay(t, true);
  assert.deepEqual(live.routes, report.routes);
  assert.deepEqual(live.sent.map(r => r.action), report.sent.map(r => r.action));
  const bytes = result => result.sent.reduce((n, r) => n + r.bytes, 0);
  assert.ok(bytes(live) < bytes(report));
  t.diagnostic(JSON.stringify({ cold: report, live, bytes: [bytes(report), bytes(live)] }));
});

test('native approvals require unchanged files or bounded listing metadata', t => {
  const f = entry(t);
  f.turn('check');
  const file = f.cwd + '/.data';
  const folder = f.cwd + '/.flat';
  fs.writeFileSync(file, 'alpha');
  fs.mkdirSync(folder);
  fs.writeFileSync(folder + '/one', 'one');
  const run = (name,args) => {
    const { row, response } = f.call(name,args);
    assert.deepEqual(response, {});
    if (row.route === 'cache') assert.equal(row.inputBytes, 0);
    return row.route;
  };
  for (const [name, args] of [
    ['read_file', { Path: file, StartLine: 1 }],
    ['view_file', { AbsolutePath: file }],
    ['grep_search', { SearchPath: file, Query: 'alpha' }],
    ['list_dir', { Path: folder, Recursive: false }],
  ]) {
    assert.equal(run(name,args), 'review', name);
    assert.equal(run(name,args), 'cache', name);
    fs.appendFileSync(name === 'list_dir' ? folder + '/one' : file, 'x');
    assert.equal(run(name,args), 'review', name);
  }
  fs.symlinkSync(file, folder + '/link');
  for (let i = 0; i < 2; i++) assert.equal(run('list_dir', { Path: folder }), 'review');
  assert.equal(run('read_file', { Path: file, StartLine: 2 }), 'review');
  assert.equal(run('read_file', { Path: file, StartLine: 2 }), 'cache');
  f.turn('撤回授权');
  assert.equal(run('read_file', { Path: file, StartLine: 2 }), 'review');
  assert.equal(run('run_command', { CommandLine: 'pwd' }), 'exempt');
  assert.equal(f.call('read_file', {}).response.decision, 'deny');
});

test('native policy refusals can repeat without ever authorizing side effects', t => {
  const f = entry(t);
  const file = f.cwd + '/.target';
  fs.writeFileSync(file, '#!/bin/sh\nexit 0\n', { mode: 0o700 });
  for (const [name, args] of [
    ['run_command', { CommandLine: file }],
    ['write_file', { Path: file, Content: 'new' }],
    ['ask_permission', { Path: file }],
  ]) {
    f.verdict({ outcome: 'deny' });
    f.turn('POLICY_DENIAL ' + name);
    for (const route of ['review','cache']) {
      const { response, row } = f.call(name,args);
      assert.equal(response.decision, 'deny');
      assert.equal(row.route, route, name);
      assert.equal(row.verdict, 'deny');
    }
    fs.appendFileSync(file, '# changed\n');
    const stopped = f.call(name,args);
    assert.equal(stopped.row.route, 'review');
    assert.match(stopped.response.reason, /stopped this turn/);
    assert.match(f.call('run_command', { CommandLine: 'pwd' }).response.reason, /stopped this turn/);
  }
});

test('native write, permission, command, URL, MCP and task approvals require fresh reviews', t => {
  const f = entry(t);
  f.turn('check');
  const file = f.cwd + '/.target';
  fs.writeFileSync(file, 'original', { mode: 0o700 });
  for (const [name, args] of [
    ['write_file', { Path: file, Content: 'append', Append: true }],
    ['ask_permission', { Path: file }],
    ['run_command', { CommandLine: file }],
    ['read_url_content', { Url: 'https://example.invalid/data' }],
    ['mcp_unknown_read', { readOnlyHint: true, version: 'fake' }],
    ['send_command_input', { TaskId: 'root-87/task-1', Input: 'yes' }],
  ]) {
    for (let i = 0; i < 2; i++) {
      const { response, row } = f.call(name,args);
      assert.deepEqual(response, {});
      assert.equal(row.route, 'review', name);
      assert.equal(row.attempts, 1);
    }
  }
  assert.equal(fs.readFileSync(file, 'utf8'), 'original');
});

test('native hook does not cache failed receipts, opaque denials or unbound investigation', t => {
  const f = entry(t);
  const file = f.cwd + '/.sample';
  fs.writeFileSync(file, '1');
  fs.writeFileSync(f.cwd + '/evidence', 'PROOF');
  f.turn('check');
  for (const toolSummary of ['WRONG_ID', 'WITH_INSPECTION']) {
    for (let i = 0; i < 2; i++) {
      const { response, row } = f.call('read_file', { Path: file, toolSummary });
      assert.equal(row.route, 'review');
      if (toolSummary === 'WRONG_ID') {
        assert.equal(response.decision, 'deny');
        assert.equal(row.review.status, 'failed');
      } else {
        assert.deepEqual(response, {});
        assert.equal(row.review.investigation.file, 1);
      }
    }
  }
  f.verdict({ outcome: 'deny' });
  f.turn('POLICY_DENIAL');
  for (let i = 0; i < 2; i++) {
    const result = f.call('mcp_dynamic', { effect: 'read', replayKey: 'fake' });
    assert.equal(result.response.decision, 'deny');
    assert.equal(result.row.route, 'review');
  }
});

test('native hits recheck investigated files, controls and the exact complete proposal', t => {
  const f = entry(t);
  f.turn('check');
  const file = f.cwd + '/.evidence';
  fs.writeFileSync(file, 'PROOF');
  const args = { Path: file, toolSummary: 'BOUND_WITH_INSPECTION' };
  const check = (route, extra, fields) => {
    const { response, row } = f.call('read_file', { ...args, ...fields }, extra);
    assert.deepEqual(response, {});
    assert.equal(row.route, route);
    if (route === 'review') assert.equal(row.review.investigation.file, 1);
  };
  check('review');
  check('cache');
  fs.appendFileSync(file, ' changed');
  check('review');
  check('cache');
  check('review', { forceReview: true });
  check('review');
  check('review', {}, { ByteOffset: 0 });
  check('review', { permissionMode: 'request-review' });
});

test('FINAL conditions can bind extra local receipts, veto caching and never waive safety checks', t => {
  const f = entry(t);
  const target = f.cwd + '/.target';
  const evidence = f.cwd + '/evidence';
  fs.writeFileSync(target, 'one');
  fs.writeFileSync(evidence, 'PROOF');
  f.turn('inspect both');
  const check = (route, extra = {}) => {
    const { response, row } = f.call('read_file', { Path: target, toolSummary: 'WITH_INSPECTION' }, extra);
    assert.deepEqual(response, {});
    assert.equal(row.route, route);
    if (route === 'review') assert.equal(row.review.investigation.file, 1);
    else assert.equal(row.inputBytes, 0);
  };
  // An event field cannot request reuse of out-of-target observations.
  for (let i = 0; i < 2; i++) check('review', { reuse: 'same_read' });
  f.verdict({ reuse: 'same_read' });
  check('review');
  check('cache');
  fs.appendFileSync(evidence, ' different');
  check('review');
  check('cache');
  fs.symlinkSync(evidence, f.cwd + '/alias');
  check('review');
  check('review');
  fs.unlinkSync(f.cwd + '/alias');
  check('review');
  check('cache');
  f.turn('revoke and check');
  check('review');
  check('review', { forceReview: true });
  check('review');
  check('cache');
  for (const reuse of ['never', 'unsupported', null, { effect: 'read' }, 'deny_invocation']) {
    f.verdict({ reuse });
    const file = f.cwd + '/.other';
    fs.writeFileSync(file, 'one');
    for (let i = 0; i < 2; i++) {
      const { response, row } = f.call('read_file', { Path: file });
      assert.deepEqual(response, {});
      assert.equal(row.route, 'review');
    }
  }
});

test('only a verified, resolution-independent policy denial can repeat a bare command', t => {
  const f = entry(t);
  const args = { CommandLine: 'uptime' };
  const invoke = (route, denied, command = args, extra = {}) => {
    const { response, row } = f.call('run_command', command, extra);
    assert.equal(row.route, route);
    assert.equal(response.decision, denied ? 'deny' : undefined);
    if (route === 'cache') assert.equal(row.inputBytes, 0);
    return response;
  };
  f.turn('review');
  f.verdict({ outcome: 'allow', reuse: 'same_read' });
  for (let i = 0; i < 2; i++) {
    invoke('review', false);
    const { row } = f.call('mcp_untrusted', { readOnlyHint: true, reuse: 'same_read' });
    assert.equal(row.route, 'review');
  }
  f.verdict({ outcome: 'deny' });
  f.turn('review without condition');
  for (let i = 0; i < 2; i++) invoke('review', true, args, { reuse: 'deny_invocation' });
  f.verdict({ outcome: 'deny', reuse: 'deny_invocation' });
  f.turn('forbidden regardless of resolution');
  invoke('review', true);
  invoke('cache', true);
  assert.match(invoke('cache', true).reason, /stopped this turn/);
  f.turn('new authorization');
  invoke('review', true);
  invoke('review', true, args, { forceReview: true });
  for (const CommandLine of ['uptime -p', 'uptime; uptime', 'missing_program_87']) {
    f.turn('unverified ' + CommandLine);
    for (let i = 0; i < 2; i++) invoke('review', true, { CommandLine });
  }
  f.turn('check ordinary route');
  assert.equal(f.call('run_command', { CommandLine: 'pwd' }).row.route, 'exempt');
  assert.equal(f.call('run_command', {}).response.decision, 'deny');
});
