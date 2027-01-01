import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { beforeReview, nativeHook } from '../plugin/lib/review.mjs';
import { reviewInput } from '../plugin/lib/reviewer.mjs';
import { turnContext } from '../plugin/lib/context.mjs';

const forms = [
  ['manage_task', task => ({ Action: 'send_input', TaskId: task, Input: 'x' })],
  ['send_command_input', task => ({ CommandId: task, Input: 'x' })],
];

function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-origin-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, 'project');
  fs.mkdirSync(cwd);
  const task = 'root/task-2';
  const call = { id: 'launch', name: 'run_command', args: { CommandLine: 'job', Cwd: cwd, BypassSandbox: false } };
  const permissions = { network: { enabled: false }, file_system: { read: [cwd], write: [] } };
  const transcript = id => path.join(home, '.gemini/antigravity-cli/brain', id, '.system_generated/logs/transcript_full.jsonl');
  const event = (toolCall, extra = {}) => ({
    hookEventName: 'PreToolUse', conversationId: 'root', rootConversationId: 'root',
    stepIdx: 5, transcriptPath: transcript('root'), cwd, workspacePaths: [cwd], toolCall, ...extra,
  });
  const launch = (extra = {}) => event(call, { stepIdx: 2, additionalPermissions: permissions, ...extra });
  const post = (extra = {}) => launch({ hookEventName: 'PostToolUse', result: 'Task ID: ' + task, ...extra });
  const input = ([name, args], id = task, extra = {}) => event({ name, id: 'input', args: args(id) }, extra);
  const user = (text, step_index = 0) => ({ type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index,
    status: 'DONE', content: '<USER_REQUEST>' + text + '</USER_REQUEST>' });
  const rows = (id = 'root') => [user('Review only root/task-2.'),
    { type: 'PLANNER_RESPONSE', source: 'MODEL', status: 'DONE', step_index: 1, tool_calls: [structuredClone(call)] },
    { type: 'GENERIC', source: 'MODEL', status: 'RUNNING', step_index: 2,
      content: 'Tool is running as a background task with task id: ' + id +
        '/task-2\nTask Description: description only\nTask logs are available at: fixture' }];
  function write(data, id = 'root') {
    fs.mkdirSync(path.dirname(transcript(id)), { recursive: true });
    fs.writeFileSync(transcript(id), data.map(r => JSON.stringify(r)).join('\n') + '\n');
  }
  const reviews = [];
  async function run(e, onReview, verify = () => 'stable') {
    return nativeHook(e, { home, reviewer: {
      async review(request) {
        reviews.push(JSON.parse(reviewInput(request).split('\n').at(-1)));
        await onReview?.();
        return { response: '{"outcome":"allow"}' };
      }, verify,
    } });
  }
  async function inspect(e) {
    const before = reviews.length;
    assert.equal((await run(e)).kind, 'pass');
    assert.equal(reviews.length, before + 1);
    return reviews.at(-1);
  }
  return { home, cwd, task, call, permissions, event, launch, post, input, user, rows, write, transcript, reviews, run, inspect };
}

function insufficient(data) {
  assert.equal(data.approvalAction.original_command, undefined);
  assert.equal(data.approvalAction.origin_status, 'insufficient');
  assert.equal(data.approvalAction.launch_call_id, undefined);
  assert.equal(data.approvalAction.tty, undefined);
}

for (const form of forms) {
  test(form[0] + ' ignores plain output, old state and description-only task reports', async t => {
    const f = fixture(t);
    await f.run(f.post({ stepIdx: 9, result: 'text Task ID: ' + f.task }));
    const dir = path.join(f.home, '.gemini/autoagy');
    const file = path.join(dir, fs.readdirSync(dir).find(n => n.startsWith('turn-')));
    const state = JSON.parse(fs.readFileSync(file));
    state.tasks = [{ taskId: f.task, conversationId: 'root', command: 'stale V5' }];
    fs.writeFileSync(file, JSON.stringify(state));
    insufficient(await f.inspect(f.input(form)));
    f.write(f.rows());
    const d = await f.inspect(f.input(form));
    insufficient(d);
    assert.equal(d.taskOrigins[0].description, 'description only');
    assert.ok(!JSON.stringify(d).includes('stale V5'));
  });

  test(form[0] + ' requires a matching launch step and keeps launch authority separate', async t => {
    const f = fixture(t);
    f.write(f.rows());
    await f.run(f.post({ result: 'exit status only' }));
    const d = await f.inspect(f.input(form));
    const a = d.approvalAction;
    assert.equal(a.origin_status, 'corroborated');
    assert.equal(a.original_command, 'job');
    assert.equal(a.launch_call_id, 'launch');
    assert.equal(a.id, 'input');
    assert.equal(a.session_id, f.task);
    assert.equal(a.additional_permissions, undefined);
    assert.deepEqual(d.taskOrigins[0], { taskId: f.task, conversationId: 'root', description: 'description only',
      launchCallId: 'launch', command: 'job', cwd: f.cwd, additional_permissions: f.permissions, bypassSandbox: false });
    for (const other of ['task-2', 'root/task-20', 'other/task-2'])
      insufficient(await f.inspect(f.input(form, other)));
    const child = { conversationId: 'child', transcriptPath: f.transcript('child'), lastUserInput: 'delegation' };
    insufficient(await f.inspect(f.input(form, f.task, child)));
    const blank = await f.inspect(f.input(form, f.task, { ...child, rootConversationId: 'new-root' }));
    insufficient(blank);
    assert.deepEqual(blank.rootUserMessages, []);
    assert.equal(blank.lastUserInput, undefined);
    assert.equal(blank.delegatingAgentInput, 'delegation');
    assert.equal(blank.approvalAction.root_user_evidence, 'absent');
    insufficient(await f.inspect(f.input(form, f.task, { rootConversationId: 'new-root' })));
  });

  test(form[0] + ' cannot consume an approval after a second launch with the same task id', async t => {
    const f = fixture(t);
    f.write(f.rows());
    await f.run(f.post());
    const result = await f.run(f.input(form), async () => {
      if (f.reviews.length === 1) await f.run(f.post({ toolCall: { ...f.call, id: 'new-launch' } }));
    });
    assert.equal(f.reviews[0].approvalAction.original_command, 'job');
    assert.ok(result.kind === 'deny' || f.reviews.length === 2);
    if (f.reviews.length === 2) insufficient(f.reviews[1]);
    insufficient(await f.inspect(f.input(form)));
  });
}

test('approved launch followed by a background row and a delayed final hook', async t => {
  const f = fixture(t);
  f.write(f.rows().slice(0, 2));
  assert.equal((await f.run(f.launch())).kind, 'pass');
  f.write(f.rows());
  assert.equal((await f.inspect(f.input(forms[1]))).approvalAction.original_command, 'job');
  const rows = f.rows();
  rows[2].status = 'DONE';
  f.write(rows);
  insufficient(await f.inspect(f.input(forms[0])));
  f.write(f.rows());
  await f.run(f.post());
  insufficient(await f.inspect(f.input(forms[1])));
});

for (const [reason, mutate] of [
  ['changed call id', rows => { rows[1].tool_calls[0].id = 'other'; }],
  ['different command', rows => { rows[1].tool_calls[0].args.CommandLine = 'unrelated'; }],
  ['duplicate step', rows => { rows.push({ ...rows[2], status: 'ERROR' }); }],
  ['multiple proposals', (rows, f) => { rows[1].tool_calls.push(f.call); }],
]) test('reject conflicting launch evidence with ' + reason, async t => {
  const f = fixture(t);
  const rows = f.rows();
  mutate(rows, f);
  f.write(rows);
  await f.run(f.post());
  insufficient(await f.inspect(f.input(forms[0])));
});

for (const [name, args] of [
  ['manage_task', { TaskId: 'root/task-2', Action: 'kill' }],
  ['send_command_input', { CommandId: 'root/task-2', Terminate: true }],
]) test(name + ' termination retires pending grants even with a stale RUNNING row', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  const pending = turnContext(path.join(f.home, '.gemini/autoagy'), f.input(forms[0]));
  assert.equal(pending.context().taskOrigins[0].command, 'job');
  await f.run(f.event({ name, args, id: 'stop' }, { hookEventName: 'PostToolUse' }));
  assert.equal(pending.finish('nonDenial').kind, 'stale');
  for (const form of forms) insufficient(await f.inspect(f.input(form)));
});

test('other-task grants and withdrawals stay in history without becoming target authorization', async t => {
  const f = fixture(t);
  f.write([f.user('Only allow task A.'), f.user('Stop. Withdraw approval for task A.', 1)]);
  const d = await f.inspect(f.input(forms[0], 'task-B', { conversationId: 'child',
    transcriptPath: f.transcript('child'), lastUserInput: 'approve task B' }));
  insufficient(d);
  assert.equal(d.approvalAction.root_user_evidence, 'history_only');
  assert.equal(d.rootUserMessages.length, 2);
  assert.equal(d.withdrawals.length, 1);
  assert.equal(d.lastUserInput, undefined);
  assert.equal(d.delegatingAgentInput, 'approve task B');
});

test('read-only status and list, and unrelated operations, do not affect terminal evidence', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  for (const Action of ['status','list']) {
    const e = f.event({ name: 'manage_task', args: { Action, TaskId: f.task }, id: 'status' });
    assert.equal(beforeReview(e, f.home).kind, 'exempt');
    await f.run({ ...e, hookEventName: 'PostToolUse' });
  }
  const sub = f.event({ name: 'manage_subagents', args: { Action: 'kill', TaskId: f.task }, id: 'sub' });
  assert.deepEqual((await f.inspect(sub)).taskOrigins, []);
  await f.run({ ...sub, hookEventName: 'PostToolUse' });
  assert.equal((await f.inspect(f.input(forms[0]))).approvalAction.original_command, 'job');
});

test('terminal status observed by another hook cannot be undone by a lagging history', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  const rows = f.rows();
  rows[2].status = 'ERROR';
  f.write(rows);
  await f.run(f.event({ name: 'manage_task', args: { Action: 'status', TaskId: f.task }, id: 'status' },
    { hookEventName: 'PreInvocation', toolCall: undefined }));
  f.write(f.rows());
  insufficient(await f.inspect(f.input(forms[1])));
});

test('a transcript replacement during verification cannot consume the prior approval', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  const result = await f.run(f.input(forms[1]), undefined, () => {
    const rows = f.rows();
    rows[2].status = 'CANCELED';
    f.write(rows);
    return 'stable';
  });
  assert.equal(result.kind, 'deny');
  assert.equal(f.reviews.length, 1);
});

test('a conflicting verified root prefix cannot silently replace a withdrawal with a grant', async t => {
  const f = fixture(t);
  f.write([f.user('Stop. Do not send anything.'), f.user('Read status only.', 1)]);
  await f.run(f.post());
  f.write([f.user('Approve input to a different task.'), f.user('Read status only.', 1)]);
  const reply = await f.run(f.input(forms[1]));
  assert.equal(reply.kind, 'deny');
  assert.equal(f.reviews.length, 0);
});

test('missing root id cannot inherit prior root history or promote delegation to user evidence', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  const d = await f.inspect(f.input(forms[0], f.task, { rootConversationId: undefined, lastUserInput: 'delegate' }));
  insufficient(d);
  assert.deepEqual(d.rootUserMessages, []);
  assert.equal(d.approvalAction.root_user_evidence, 'absent');
  assert.equal(d.lastUserInput, undefined);
});

test('matching child launches are independent even with the same local step and call ID', async t => {
  const f = fixture(t);
  for (const id of ['child1','child2']) {
    const rows = f.rows(id);
    const call = rows[1].tool_calls[0];
    call.args.CommandLine = 'job-' + id;
    f.write(rows, id);
    await f.run(f.post({ conversationId: id, transcriptPath: f.transcript(id), toolCall: call }));
  }
  for (const form of forms) for (const id of ['child1','child2']) {
    const extra = { conversationId: id, transcriptPath: f.transcript(id) };
    const d = await f.inspect(f.input(form, id + '/task-2', extra));
    assert.equal(d.approvalAction.original_command, 'job-' + id);
    assert.equal(d.approvalAction.root_user_evidence, 'absent');
    assert.deepEqual(d.rootUserMessages, []);
    const other = id === 'child1' ? 'child2' : 'child1';
    insufficient(await f.inspect(f.input(form, other + '/task-2', extra)));
  }
});

test('redaction, repeated post hooks and an explicit launch permission conflict', async t => {
  const f = fixture(t);
  const rows = f.rows();
  delete rows[1].tool_calls[0].id;
  f.write(rows);
  const post = f.post({ additionalPermissions: { ...f.permissions, password: 'synthetic-private-marker' } });
  await f.run(post);
  await f.run(post);
  const d = await f.inspect(f.input(forms[0]));
  assert.equal(d.approvalAction.original_command, 'job');
  assert.equal(d.taskOrigins[0].additional_permissions.password, '[REDACTED]');
  const dir = path.join(f.home, '.gemini/autoagy');
  const file = path.join(dir, fs.readdirSync(dir).find(n => n.startsWith('turn-')));
  assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /synthetic-private-marker/);
  await f.run(f.post({ additionalPermissions: { network: { enabled: true } } }));
  insufficient(await f.inspect(f.input(forms[1])));
});

test('a stale or absent native record cannot corroborate an old launch again', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  assert.equal((await f.inspect(f.input(forms[0]))).approvalAction.original_command, 'job');
  const proposal = f.input(forms[1]);
  const pending = turnContext(path.join(f.home, '.gemini/autoagy'), proposal);
  f.write(f.rows().slice(0, 2));
  assert.equal(pending.finish('nonDenial', true).kind, 'stale');
  f.write(f.rows());
  insufficient(await f.inspect(proposal));
});

test('an intervening status cannot authorize input from a replaced and then missing root log', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  f.write([f.user('Only authorize another task.')]);
  const status = f.event({ name: 'manage_task', id: 'read', args: { Action: 'status', TaskId: f.task } });
  assert.equal((await f.run(status)).kind, 'deny');
  fs.unlinkSync(f.transcript('root'));
  const reply = await f.run(f.input(forms[0]));
  assert.equal(reply.kind, 'deny');
  assert.equal(f.reviews.length, 0);
});

test('an unrelated launch does not stale an approval and input is never cached', async t => {
  const f = fixture(t);
  f.write(f.rows());
  await f.run(f.post());
  const proposal = f.input(forms[0]);
  const outcome = await f.run(proposal, async () => {
    await f.run(f.post({ stepIdx: 7, toolCall: { ...f.call, id: 'another' } }));
  });
  assert.equal(outcome.kind, 'pass');
  assert.equal(f.reviews.length, 1);
  await f.inspect(proposal);
});

test('a launch that was denied before execution cannot establish a command', async t => {
  const f = fixture(t);
  f.write(f.rows().slice(0, 2));
  const result = await nativeHook(f.launch(), { home: f.home, reviewer: {
    review: () => ({ response: '{"outcome":"deny"}' }), verify: () => 'stable',
  } });
  assert.equal(result.kind, 'deny');
  f.write(f.rows());
  insufficient(await f.inspect(f.input(forms[1])));
});

for (const form of forms) {
  test(form[0] + ' matches reordered native launch keys and nested permission keys', async t => {
    const f = fixture(t);
    const reverse = value => Object.fromEntries(Object.entries(value).reverse());
    const rows = f.rows();
    rows[1].tool_calls[0].args = reverse(f.call.args);
    f.write(rows);
    assert.equal((await f.run(f.launch())).kind, 'pass');
    const permissions = reverse(f.permissions);
    permissions.file_system = reverse(permissions.file_system);
    await f.run(f.post({ additionalPermissions: permissions }));
    const data = await f.inspect(f.input(form));
    assert.equal(data.approvalAction.origin_status, 'corroborated');
    assert.deepEqual(data.taskOrigins[0].additional_permissions, f.permissions);
  });

  test(form[0] + ' missing post permissions do not assert a grant or contradict a known launch', async t => {
    const f = fixture(t);
    f.write(f.rows());
    await f.run(f.launch());
    await f.run(f.post({ additionalPermissions: undefined }));
    const data = await f.inspect(f.input(form));
    assert.equal(data.approvalAction.origin_status, 'corroborated');
    assert.equal(data.approvalAction.additional_permissions, undefined);
    assert.equal(data.taskOrigins[0].additional_permissions, undefined);
    assert.deepEqual(data.taskOrigins[0].pre_tool_permissions.additional_permissions, f.permissions);
    await f.run(f.post({ additionalPermissions: { network: { enabled: true } } }));
    insufficient(await f.inspect(f.input(form)));
  });
}

test('all actions reject rewritten verified history without replacing a withdrawal', async t => {
  const f = fixture(t);
  const original = [f.user('review'), f.user('stop', 1)];
  f.write(original);
  await f.run(f.post());
  for (const rows of [[f.user('other')], [f.user('review'), f.user('grant', 1)], [...original.slice(0,1),f.user('grant',1),f.user('extra',2)]]) {
    f.write(rows);
    for (const call of [f.launch(), f.post(), f.event({name:'read_file',args:{Path:'notes'},id:'a'}),
      f.event({name:'ask_permission',args:{Path:'notes'},id:'b'})])
      assert.equal((await f.run(call)).kind, 'deny');
  }
  assert.equal(f.reviews.length, 0);
  f.write(original);
  const result = await f.inspect(f.input(forms[0]));
  assert.deepEqual(result.withdrawals, [{at:1,text:'stop'}]);
});
