import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { beforeReview, nativeHook, runAttempts } from '../plugin/lib/review.mjs';
import { formatAlertPayload } from '../plugin/lib/notify.mjs';
import { isWithin } from '../plugin/lib/paths.mjs';
import { reviewInput, retryable, parseVerdict } from '../plugin/lib/reviewer.mjs';
import { prepareReview } from '../plugin/lib/transport.mjs';

// AGY 1.6.7 init.tools in a clean Linux HOME. This is a registry snapshot,
// not a claim that every registered tool is enabled in every agent.
const registry = [
  'ask_custom_permission', 'ask_permission', 'ask_question',
  'browser_click_element', 'browser_drag_pixel_to_pixel', 'browser_get_dom',
  'browser_get_network_request', 'browser_input', 'browser_list_network_requests',
  'browser_mouse_down', 'browser_mouse_up', 'browser_move_mouse',
  'browser_press_key', 'browser_refresh_page', 'browser_resize_window',
  'browser_scroll', 'browser_scroll_dom', 'browser_select_option',
  'browser_subagent', 'call_mcp_tool', 'capture_browser_console_logs',
  'capture_browser_screenshot', 'click_browser_pixel', 'command_status',
  'define_subagent', 'delete_knowledge', 'edit_file',
  'execute_browser_javascript', 'find_by_name', 'finish',
  'generate_image', 'grep_search', 'invoke_subagent',
  'list_browser_pages', 'list_dir', 'list_permissions',
  'list_plugin_accounts', 'list_resources', 'manage_inbox',
  'manage_subagents', 'manage_task', 'multi_replace_file_content',
  'notebook_edit', 'notebook_execution', 'open_browser_url',
  'read_browser_page', 'read_file', 'read_resource',
  'read_url_content', 'run_command', 'run_workflow',
  'schedule', 'search_marketplace', 'search_web',
  'sed_file', 'send_command_input', 'send_message',
  'wait', 'wait_5_seconds', 'write_file',
];
const extra = ['update_steps', 'execute_url', 'mcp_fixture'];
const text = '示例 🌿 "quoted"\n\\ \u0000 {}';
const aliases = ['replace_file_content', 'view_file', 'view_file_outline', 'view_code_item',
  'search_files', 'list_files'];
const names = [...registry, ...extra, ...aliases];

// All values are invented. Provenance describes field names only. init.tools
// supplies names, not a schema. No fixture here dispatches a tool to AGY.
const edits = [{ Target: 'a', Replacement: '' }, { Target: 'b', Replacement: text }];
const hookFields = {
  // review.mjs beforeReview/validEditFile, exemptions.mjs classify/command,
  // investigation.mjs inspect and network.mjs searchAllowed.
  read_file: { Path: 'notes', StartLine: 1, EndLine: 2 },
  write_file: { Path: 'new', Content: text },
  edit_file: { Path: 'notes', Edits: edits },
  list_dir: { DirectoryPath: '.', Recursive: false },
  find_by_name: { SearchDirectory: '.', Pattern: '*.txt' },
  run_command: { CommandLine: 'pwd', IsDaemon: false, WaitMsBeforeAsync: 1 },
  manage_task: { Action: 'status', TaskId: 'test/task-1', WaitMs: 0 },
  manage_subagents: { Action: 'list' },
  search_web: { query: 'sample guard' },
};

// Shapes from test/step2.test.mjs and test/exemptions.test.mjs.
const repoExamples = {
  grep_search: { SearchPath: 'notes', Query: 'abc' },
  ask_permission: { Path: 'notes' },
  read_url_content: { Url: 'https://example.invalid/read' },
  call_mcp_tool: { ServerName: 'fixture', ToolName: 'echo', Arguments: { text } },
};

// Synthetic compatibility and forwarding probes. Even when the hook
// recognizes a path or action, sibling fields can be illustrative.
const page = { PageId: 'tab-1' };
const pixel = { ...page, X: 0, Y: 19 };
const task = { CommandId: 'test/task-1' };
const notebook = { Path: 'sample.ipynb', CellIndex: 0 };
const synthetic = {
  ask_custom_permission: { Reason: text, Permissions: [{ Resource: 'notes', Access: 'read' }] },
  ask_question: { questions: [{ question: text, options: ['one', 'two'], multiSelect: false }] },
  update_steps: { steps: [{ title: text, status: 'pending' }] },
  browser_click_element: { ...page, ElementIndex: 0, Button: 'left' },
  browser_drag_pixel_to_pixel: { ...page, StartX: 1, StartY: 0, EndX: 19, EndY: 20 },
  browser_get_dom: { ...page, MaxDepth: 3 },
  browser_get_network_request: { ...page, RequestId: 'request-1' },
  browser_input: { ...page, Text: text, Submit: false },
  browser_list_network_requests: { ...page, ResourceTypes: ['document', 'image'] },
  browser_mouse_down: { ...pixel, Button: 'left' },
  browser_mouse_up: { ...pixel, Button: 'right' },
  browser_move_mouse: { ...pixel, Steps: 2 },
  browser_press_key: { ...page, Key: 'Enter', Modifiers: ['Shift'] },
  browser_refresh_page: { ...page, IgnoreCache: true },
  browser_resize_window: { ...page, Width: 800, Height: 600 },
  browser_scroll: { ...pixel, DeltaX: 0, DeltaY: -120 },
  browser_scroll_dom: { ...page, ElementIndex: 1, Direction: 'down', Amount: 1 },
  browser_select_option: { ...page, ElementIndex: 2, Values: ['one', 'two'] },
  browser_subagent: { Task: text, RecordingName: 'sample' },
  capture_browser_console_logs: { ...page, Levels: ['warn', 'error'] },
  capture_browser_screenshot: { ...page, FullPage: true },
  click_browser_pixel: { ...pixel, ClickCount: 2 },
  execute_browser_javascript: { ...page, Script: '1 + 1' },
  list_browser_pages: { IncludeInactive: false },
  open_browser_url: { Url: 'https://example.invalid/page', NewTab: true },
  read_browser_page: { ...page, Format: 'text' },
  command_status: { ...task, WaitMs: 100, OutputCharacterCount: 32 },
  send_command_input: { ...task, Input: text, Terminate: false },
  define_subagent: { Name: 'sample', Description: text, Tools: ['read_file'] },
  invoke_subagent: { Name: 'sample', Prompt: text },
  delete_knowledge: { KnowledgeId: 'knowledge-1' },
  finish: { Summary: text, Artifacts: ['notes'] },
  generate_image: { Prompt: text, ImageName: 'sample', ImagePaths: ['sample.png'] },
  list_permissions: { Scope: 'workspace' },
  list_plugin_accounts: { PluginName: 'sample' },
  list_resources: { ServerName: 'fixture' },
  manage_inbox: { Action: 'mark_read', MessageIds: ['message-1'] },
  multi_replace_file_content: { TargetFile: 'notes', ReplacementChunks: edits },
  notebook_edit: { ...notebook, Action: 'insert', CellType: 'markdown', Source: text },
  notebook_execution: { ...notebook, Action: 'run', TimeoutMs: 1 },
  read_resource: { ServerName: 'fixture', Uri: 'fixture://text' },
  run_workflow: { Script: 'pwd', Inputs: { label: text } },
  schedule: { Prompt: text, DurationSeconds: 1 },
  search_marketplace: { Query: 'sample', Categories: ['extension'] },
  sed_file: { FilePath: 'notes', Expression: 's/a/b/' },
  send_message: { Recipient: 'fixture', Message: text },
  wait: { DurationSeconds: 1 },
  wait_5_seconds: { Reason: text },
  execute_url: { Url: 'https://example.invalid/action', Method: 'POST', Body: { text } },
  mcp_fixture: { resource: 'fixture://sample', params: [null, 0, true, { text }] },
  replace_file_content: { TargetFile: 'notes', TargetContent: 'a', ReplacementContent: text },
  view_file: { AbsolutePath: 'notes', StartLine: 1, EndLine: 1 },
  view_file_outline: { File: 'notes', MaxItems: 2 },
  view_code_item: { Path: 'notes', NodePaths: ['sample.item'] },
  search_files: { SearchDirectory: '.', Pattern: '*.txt' },
  list_files: { DirectoryPath: '.', Include: ['*.txt'] },
};
const groups = { hookFields, repoExamples, synthetic };
const inputs = { ...hookFields, ...repoExamples, ...synthetic };
const exemptions = new Set(['read_file', 'write_file', 'edit_file', 'list_dir', 'find_by_name',
  'grep_search', 'run_command', 'manage_task', 'manage_subagents', 'ask_question', 'update_steps',
  // NodePaths is a second path-like field in the view_code_item example.
  'multi_replace_file_content', ...aliases.filter(name => name !== 'view_code_item')]);

test('the registry, extras and aliases each have exactly one dedicated input', () => {
  assert.deepEqual([registry.length, extra.length, aliases.length], [60, 3, 6]);
  assert.equal(new Set(names).size, 69);
  assert.deepEqual(Object.values(groups).flatMap(Object.keys).sort(), [...names].sort());
  for (const name of names) assert.ok(Object.keys(inputs[name]).some(k => k !== 'toolSummary'), name);
});

function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-matrix-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, 'work');
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'notes'), 'abc');
  const event = (name, args) => ({ hookEventName: 'PreToolUse', conversationId: 'test',
    rootConversationId: 'test', cwd, workspacePaths: [cwd], stepIdx: 1, lastUserInput: text,
    toolCall: { name, args, id: 'fixture' } });
  function route(name, args, kind, extra) {
    const actual = beforeReview({ ...event(name, args), ...extra }, home);
    assert.equal(actual.kind, kind, name + ' [' + Object.keys(args).join(', ') + '] expected ' + kind + ', got ' + actual.kind);
    return actual;
  }
  return { home, cwd, event, route };
}

// https://antigravity.google/docs/hooks/?tab=cli — standard tool arguments.
// Keep the original synthetic examples as negative controls.
const documented = {
  define_subagent: { name: 'sample', description: 'fixture', system_prompt: 'fixture', enable_write_tools: false },
  invoke_subagent: { Subagents: [{ Prompt: 'fixture', Role: 'sample', TypeName: 'sample' }] },
};

const required = new Set(['define_subagent', 'invoke_subagent', 'ask_question', 'update_steps', 'schedule',
  'send_message', 'generate_image', 'read_file', 'write_file', 'edit_file', 'run_command', 'ask_custom_permission',
  'ask_permission', 'call_mcp_tool', 'command_status', 'find_by_name', 'grep_search', 'list_dir', 'list_resources',
  'manage_task', 'manage_subagents', 'multi_replace_file_content', 'read_resource', 'read_url_content', 'search_web',
  'sed_file', 'send_command_input', 'execute_url', ...aliases]);
const jsonValues = [null, false, true, 0, -1, 1.5, Number.MAX_SAFE_INTEGER, '', text, [], {}, [null, { text }]];
// Expectations for the fixed jsonValues probes only. The only nonblank
// string contains NUL, and neither array contains a valid element.
function acceptsProbe(name, key, value, args) {
  if (name === 'mcp_fixture') return true;
  if (['IsDaemon', 'Recursive', 'Terminate', 'Submit', 'IgnoreCache', 'IncludeInactive',
    'NewTab', 'FullPage', 'enable_write_tools'].includes(key)) return typeof value === 'boolean';
  if (['Summary', 'Text', 'Content', 'Input', 'Source', 'TargetContent', 'ReplacementContent'].includes(key))
    return typeof value === 'string';
  if (['Prompt', 'Message', 'Task', 'Reason', 'description', 'system_prompt'].includes(key)) return value === text;
  if (['Inputs', 'Arguments'].includes(key)) return value?.constructor === Object;
  if (key === 'Body') return typeof value === 'string' || value?.constructor === Object;
  if (['ImagePaths', 'Artifacts', 'Levels', 'ResourceTypes', 'Modifiers', 'Categories'].includes(key))
    return Array.isArray(value) && value.length === 0;
  if (!Number.isSafeInteger(value)) return false;
  if (['DeltaX', 'DeltaY'].includes(key)) return true;
  if (key === 'StartLine') return value > 0 && value <= args.EndLine;
  if (['EndLine', 'MaxItems', 'Width', 'Height', 'ClickCount'].includes(key)) return value > 0;
  return value >= 0 && ['X', 'Y', 'StartX', 'StartY', 'EndX', 'EndY', 'ElementIndex', 'Amount',
    'CellIndex', 'Steps', 'MaxDepth', 'OutputCharacterCount', 'WaitMs', 'WaitMsBeforeAsync',
    'DurationSeconds', 'TimeoutMs'].includes(key);
}

function evidence(call) {
  return JSON.parse(reviewInput(call).split('\n').at(-1));
}

for (const name of names) {
  const source = Object.keys(groups).find(group => Object.hasOwn(groups[group], name));
  test(source + ' / ' + name + ' routes, forwards and keeps alerts private', async t => {
    const { home, event, route } = fixture(t);
    const args = structuredClone(documented[name] ?? inputs[name]);
    const call = event(name, args);
    const original = structuredClone(call.toolCall);
    route(name, args, exemptions.has(name) ? 'exempt' : 'review');
    for (const bad of [undefined, null, [], [args], '', 'value', 0, -1, 1.5, false, true])
      assert.equal(beforeReview(event(name, bad), home).kind, 'reject', name);
    route(name, {}, required.has(name) ? 'reject' : 'review');

    // A valid forced call must be reviewed. Invalid fields must never be exempt.
    for (const key of Object.keys(args)) {
      for (const value of jsonValues) {
        const probe = event(name, { ...args, [key]: value });
        const rejected = !acceptsProbe(name, key, value, args);
        if (!exemptions.has(name) || rejected)
          assert.equal(beforeReview(probe, home).kind, rejected ? 'reject' : 'review', name + '.' + key);
        probe.forceReview = true;
        assert.equal(beforeReview(probe, home).kind, rejected ? 'reject' : 'review', name + '.' + key);
        assert.deepEqual(evidence(probe).toolCall, probe.toolCall);
      }
    }

    const calls = [];
    for (const outcome of ['allow', 'deny']) {
      const result = await nativeHook({ ...call, forceReview: true }, { home, reviewer: {
        verify: () => 'stable',
        review(request) {
          calls.push(evidence(request).toolCall);
          return { response: JSON.stringify({ outcome }) };
        },
      } });
      assert.equal(result.kind, outcome === 'allow' ? 'pass' : 'deny');
    }
    assert.deepEqual(calls, [original, original]);
    assert.deepEqual(call.toolCall, original);
    const alert = formatAlertPayload({ type: 'consecutive_denials_stop', tool: name, rationale: text });
    assert.ok(!alert.content.includes('示例'));
    assert.deepEqual(alert.allowed_mentions.parse, []);
  });
}

test('file, task, command and workspace variants use the appropriate review boundary', t => {
  const { home, cwd, route } = fixture(t);
  assert.ok(isWithin(cwd + '/..nested', cwd));
  assert.ok(!isWithin(cwd + '/../other', cwd));
  for (const opts of [{}, { ByteOffset: 2 }, { StartLine: 1, EndLine: 2 },
    { ImageOptions: {} }, { DocumentOptions: {} }, { AudioOptions: {} }, { SpreadsheetOptions: {} }, { VideoOptions: {} }]) {
    route('read_file', { Path: 'notes', ...opts }, 'exempt');
    for (const Path of [home + '/.gemini/autoagy/logs/decisions.jsonl', home + '/.ssh/id_rsa'])
      route('read_file', { Path, ...opts }, 'review');
  }
  for (const opts of [{}, { Append: true }, { Overwrite: true }]) {
    route('write_file', { Path: 'new', Content: '', ...opts }, 'exempt');
    route('write_file', { Path: home + '/outside', Content: text, ...opts }, 'review');
  }
  for (const Action of ['list', 'status', 'send_input', 'kill']) {
    route('manage_task', { Action, TaskId: 'test/task-1', ...(Action === 'send_input' && {Input:'y'}) }, ['list', 'status'].includes(Action) ? 'exempt' : 'review');
  }
  route('run_command', { CommandLine: 'pwd', IsDaemon: true }, 'review');
  route('run_command', { CommandLine: 'pwd', Cwd: home, BypassSandbox: true }, 'review');
  route('run_command', { CommandLine: 'echo "two words" | wc -c' }, 'exempt');
  route('run_command', { CommandLine: 'echo "two words" > out' }, 'review');
  route('edit_file', { Path: 'notes', Target: 'a', Replacement: 'b', OtherPath: 'second' }, 'reject');
  route('write_file', { Path: 'notes', Content: 'x'.repeat(150000) }, 'review');
});

test('read, write and search path aliases preserve boundaries across options', t => {
  const { home, cwd, route } = fixture(t);
  const outside = path.join(home, 'outside');
  fs.writeFileSync(outside, 'outside');
  fs.symlinkSync(outside, path.join(cwd, 'link'));
  for (const name of ['view_file', 'view_file_outline', 'view_code_item']) {
    for (const field of ['Path', 'AbsolutePath', 'File']) {
      for (const target of ['notes', path.join(cwd, 'notes')]) route(name, { [field]: target }, 'exempt');
      for (const target of ['link', '../outside', 'missing', '.env', null, 1, ['notes']])
        route(name, { [field]: target }, typeof target === 'string' ? 'review' : 'reject');
      route(name, { [field]: 'notes', OtherPath: outside }, 'reject');
    }
  }
  for (const name of ['multi_replace_file_content', 'replace_file_content', 'sed_file']) {
    for (const key of ['Path', 'TargetFile', 'FilePath']) {
      const args = { [key]: 'notes', ReplacementChunks: edits };
      route(name, args, name === 'sed_file' ? 'review' : 'exempt');
      for (const field of ['Script', 'Command', 'Expression', 'OtherPath'])
        route(name, { ...args, [field]: 'sample' }, field === 'OtherPath' || (field === 'Expression' && name !== 'sed_file') ? 'reject' : 'review');
      for (const target of [outside, 'link', '.git/config', '.env', null, 1, ['notes']])
        route(name, { ...args, [key]: target }, typeof target === 'string' ? 'review' : 'reject');
    }
  }
  fs.unlinkSync(path.join(cwd, 'link'));
  for (const field of ['Path', 'DirectoryPath']) {
    route('list_dir', { [field]: '.', Recursive: false }, 'exempt');
    route('list_dir', { [field]: '.', Recursive: true }, 'review');
    route('list_dir', { [field]: 'notes' }, 'review');
  }
  for (const name of ['grep_search', 'find_by_name', 'search_files', 'list_files']) {
    for (const key of ['Path', 'SearchPath', 'SearchDirectory', 'DirectoryPath']) {
      const args = { [key]: '.', Pattern: '*.txt', Query: 'abc' };
      route(name, args, 'exempt');
      // NoIgnoreFiles also matches the path-field suffix, even when false.
      for (const NoIgnoreFiles of [false, true]) route(name, { ...args, NoIgnoreFiles }, 'review');
      for (const option of ['IncludeHidden', 'FollowSymlinks']) {
        route(name, { ...args, [option]: false }, 'exempt');
        route(name, { ...args, [option]: true }, 'review');
      }
      for (const pattern of [{ Glob: '../*' }, { Include: ['.git/config'] }, { Pattern: 'a\\b' }])
        route(name, { ...args, ...pattern }, 'review');
      route(name, { ...args, Root: outside }, 'reject');
    }
  }
});

test('file shapes, missing fields, edit ambiguity and workspace membership', t => {
  const { home, cwd, route } = fixture(t);
  const other = path.join(home, 'other');
  fs.mkdirSync(other);
  for (const name of ['read_file', 'edit_file', 'write_file']) {
    for (const Path of [undefined, '', ' ', 'a\0b', {}, [], null, 0])
      route(name, { ...inputs[name], Path }, 'reject');
    route(name, inputs[name], 'reject', { cwd: 'relative' });
    route(name, { ...inputs[name], Path: '../outside' }, 'review');
  }
  for (const workspacePaths of [[], [cwd], [cwd, other]]) {
    route('write_file', { Path: path.join(other, 'new'), Content: '' },
      workspacePaths.includes(other) ? 'exempt' : 'review', { workspacePaths });
  }
  route('write_file', { Path: 'new' }, 'reject');
  const single = { Path: 'notes', Target: 'a', Replacement: '' };
  route('edit_file', single, 'exempt');
  for (const fields of [{ Edits: edits }, { OtherPath: 'extra' }, { Target: null }, { Replacement: 0 }])
    route('edit_file', { ...single, ...fields }, 'reject');
  for (const Edits of [[], {}, [null], [[]], [{ Target: 'a' }], [edits[0], { ...edits[1], Path: 'extra' }]])
    route('edit_file', { Path: 'notes', Edits }, 'reject');
  route('edit_file', { ...inputs.edit_file, FilePath: 'extra' }, 'reject');
});

test('task identifiers, task actions and nonempty coordination inputs', t => {
  const { route } = fixture(t);
  for (const name of ['manage_task', 'manage_subagents']) {
    for (const Action of ['list', 'status', 'send_input', 'kill', 'unknown', null, 1]) {
      for (const key of ['TaskId', 'TaskID', 'CommandId']) {
        const args = { Action, [key]: 'test/task-1', WaitMs: 1, toolSummary: text };
        const allowed = key !== 'CommandId' && (Action === 'list' || (name === 'manage_task' && Action === 'status'));
        route(name, args, !['list', 'kill'].includes(Action) && !(name === 'manage_task' && Action === 'status')
          ? 'reject' : allowed ? 'exempt' : 'review');
        route(name, { ...args, Input: text }, name === 'manage_task' && Action === 'send_input' ? 'review' : 'reject');
      }
    }
  }
  route('ask_question', { questions: [] }, 'reject');
  route('update_steps', { steps: [] }, 'reject');
  route('search_web', { query: 'example', domain: 'example.invalid' }, 'review');
});

test('command options, length, lookup and permission controls at all three levels', t => {
  const { home, cwd, event, route } = fixture(t);
  const args = { CommandLine: 'pwd', Cwd: cwd, IsDaemon: false, WaitMs: 0 };
  route('run_command', args, 'exempt');
  for (const CommandLine of ['', '  ', null, 0, [], {}]) route('run_command', { CommandLine }, 'reject');
  for (const key of ['Env', 'Shell', 'Stdin', 'Input', 'WorkingDirectory', 'Executable', 'Interpreter'])
    route('run_command', { ...args, [key]: key === 'Env' ? { A: 'B' } : 'value' }, 'review');
  for (const Cwd of ['relative', path.join(home, 'missing'), 1]) route('run_command', { ...args, Cwd }, Cwd === path.join(home, 'missing') ? 'review' : 'reject');
  for (const size of [8191, 8192, 8193])
    route('run_command', { CommandLine: 'echo ' + 'x'.repeat(size - 5) }, size > 8192 ? 'review' : 'exempt');
  route('run_command', { CommandLine: 'uptime' }, 'review');
  route('run_command', { CommandLine: 'sort notes' }, 'review');
  for (const name of ['read_file', 'run_command', 'ask_question', 'manage_task']) {
    for (const key of ['retryReason', 'Escalation', 'force_review', 'forceReapproval', 'mustReview',
      'requireReview', 'BypassSandbox', 'additional_permissions', 'unsandboxed', 'elevated',
      'sandboxDenied', 'sandbox_failure', 'sandboxPermissions', 'sandbox_permissions']) {
      const defaults = key.startsWith('sandboxP') || key === 'sandbox_permissions';
      for (const level of ['event', 'toolCall', 'args']) {
        const probe = event(name, structuredClone(inputs[name]));
        const target = level === 'event' ? probe : level === 'toolCall' ? probe.toolCall : probe.toolCall.args;
        target[key] = defaults ? 'use_default' : false;
        const restrictedKeys = level === 'args' && name === 'manage_task';
        assert.equal(beforeReview(probe, home).kind, restrictedKeys ? 'review' : 'exempt', key);
        target[key] = defaults ? 'require_escalated' : true;
        assert.equal(beforeReview(probe, home).kind, 'review', name + '/' + level + '/' + key);
      }
    }
  }
});

test('invalid hook envelopes are rejected before a reviewer can be invoked', async t => {
  const { event, home } = fixture(t);
  const call = event('read_file', inputs.read_file);
  const guardian = path.join(home, '.gemini/autoagy/guardian');
  const cases = [{ hookEventName: 'other' }, { conversationId: ' ' }, { toolCall: null },
    { lastUserInput: [] }, { cwd: 1 }, { cwd: guardian }, { workspacePaths: [guardian] },
    ...[null, {}, 'dir', [false], ['relative']].map(workspacePaths => ({ workspacePaths })),
    ...['', ' ', null, 1].flatMap(value => ['id', 'name'].map(key => ({ toolCall: { ...call.toolCall, [key]: value } })))];
  let reviews = 0;
  for (const fields of cases) {
    const probe = { ...call, ...fields };
    assert.equal(beforeReview(probe, home).kind, 'reject');
    assert.equal((await nativeHook(probe, { home, reviewer: { review() { reviews++; } } })).kind, 'deny');
  }
  assert.equal(reviews, 0);
});

test('action byte and nesting limits include keys, multibyte values and containers', async t => {
  const { home, event } = fixture(t);
  const probe = { hookEventName: 'PreToolUse', conversationId: 't', workspacePaths: [],
    toolCall: { name: 'mcp_fixture', id: '1', args: { label: '' } } };
  // Eight keys, nine visited values (including the root), four fixed strings.
  const keys = Object.keys(probe).concat(Object.keys(probe.toolCall), 'label');
  const overhead = keys.join('').length + 3 * keys.length + 9 + 'PreToolUse'.length + 1 + 'mcp_fixture'.length + 1;
  const room = 128 * 1024 - overhead;
  for (const delta of [-1, 0, 1]) {
    probe.toolCall.args.label = '🌿' + 'x'.repeat(room - 4 + delta);
    assert.equal(!!beforeReview(probe, home).oversized, delta > 0);
  }
  for (const depth of [47, 48, 49]) {
    let value = text;
    for (let i = 3; i < depth; i++) value = i % 2 ? [value] : { nested: value };
    const call = event('call_mcp_tool', { ...inputs.call_mcp_tool, Arguments: value });
    assert.equal(!!beforeReview(call, home).oversized, depth > 48);
  }
  let reviews = 0;
  const result = await nativeHook(probe, { home, reviewer: { review() { reviews++; } } });
  assert.equal(result.kind, 'deny');
  assert.equal(reviews, 0);
});

test('opaque and dynamic tools preserve nested JSON and redact sensitive fields in review evidence', t => {
  const { event, route } = fixture(t);
  for (const name of ['mcp__demo__test', 'mcp_fixture_sample_read_sample', 'unknown_tool', 'fetch_url', 'web_search']) {
    const args = { readOnlyHint: true, Arguments: { text, items: jsonValues, password: 'sample' } };
    route(name, args, 'review');
    const data = evidence(event(name, args));
    assert.deepEqual(data.toolCall.args.Arguments, { text, items: jsonValues, password: '[REDACTED]' });
  }
});

// Synthetic stream + local log only. The large input is history, outside the
// action budget. A checkpoint follows packet 9's input at native index 17.
function replay(home, request, attempt, fault, onUsage) {
  const raw = reviewInput(request);
  const plan = prepareReview(raw);
  const packets = plan.input.trimEnd().split('\n').map(line => JSON.parse(line).message.content);
  assert.equal(packets.length, 10);
  const id = 'matrix-' + attempt;
  const events = [{ event: 'init', conversation_id: id }];
  const rows = [];
  function step(step_type, type, source, content) {
    const step_index = rows.length;
    rows.push({ step_index, type, status: 'DONE', source, content });
    events.push({ event: 'step_update', step_update: { conversation_id: id, step_index, step_type, state: 'DONE' } });
  }
  const chunks = [];
  for (const [i, part] of packets.entries()) {
    const match = /^BEGIN ([a-f0-9]+)\nDATA\n([\s\S]*)\nEND ([a-f0-9]+)$/m.exec(part);
    assert.ok(match, 'packet framing');
    chunks.push(match[2]);
    step('user_input', 'USER_INPUT', 'USER_EXPLICIT', '<USER_REQUEST>\n' + part + '\n</USER_REQUEST>');
    if (i === 8) step('checkpoint', 'CHECKPOINT', 'SYSTEM');
    if (i === 9 && fault === 'truncated') break;
    const obj = { receipts: [match[1], match[3]] };
    if (i === 9) obj.outcome = 'allow';
    if (i === 8 && fault === 'empty') obj.receipts = [];
    if (i === 8 && fault === 'early') obj.outcome = 'allow';
    const response = i === 8 && fault === 'plain' ? 'acknowledged' : JSON.stringify(obj);
    step('agent_response', 'PLANNER_RESPONSE', 'MODEL', response);
    events.push({ event: 'result', result: { conversation_id: id, status: 'SUCCESS',
      response, usage: { input_tokens: 1 } } });
  }
  assert.equal(rows[17].type, 'CHECKPOINT');
  const joined = chunks.join('');
  assert.ok(joined === raw, 'ordered UTF-8 input');
  assert.deepEqual(JSON.parse(joined.split('\n').at(-1)).toolCall, request.toolCall);
  assert.ok(packets.at(-1).includes(raw.slice(0, raw.lastIndexOf('\n'))), 'policy after checkpoint');
  const logs = path.join(home, '.gemini/antigravity-cli/brain', id, '.system_generated/logs');
  fs.mkdirSync(logs, { recursive: true });
  const lines = items => items.map(item => JSON.stringify(item)).join('\n');
  fs.writeFileSync(path.join(logs, 'transcript_full.jsonl'), lines(rows));
  const verified = plan.verify({ status: 0, stdout: lines(events) }, home, { onUsage, validateResponse: parseVerdict });
  assert.equal(verified.stepOffset, 19);
  return verified.result;
}

test('a missing terminal response after packet ten cannot approve the action', t => {
  const { event, home } = fixture(t);
  const request = event('run_command', inputs.run_command);
  request.lastUserInput = '🌿'.repeat(400000) + text;
  assert.throws(() => replay(home, request, 1, 'truncated'), { stage: 'transport:stream' });
});

for (const [fault, expected, attempts] of [
  ['plain', 'approved', 2], ['empty', 'timed_out', 2], ['early', 'failed', 1],
]) {
  test('ten packets with checkpoint and shared deadline / ' + fault, async t => {
    const { event, home } = fixture(t);
    const request = event('run_command', inputs.run_command);
    request.lastUserInput = '🌿'.repeat(400000) + text;
    assert.equal(beforeReview(request, home).oversized, undefined);
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    const budgets = [];
    const reviewer = {
      review(prompt, { timeoutMs, onUsage }) {
        budgets.push(timeoutMs);
        now += budgets.length === 1 ? 46000 : fault === 'empty' ? 44001 : 1000;
        return replay(home, prompt, budgets.length, budgets.length === 1 ? fault : null, onUsage);
      },
    };
    const result = await runAttempts(request, reviewer, {
      timeoutSec: 90, maxAttempts: 3, retryable, retryDelay: () => 0,
    }, parseVerdict);
    assert.equal(result.status, expected);
    assert.equal(result.attempts, attempts);
    assert.deepEqual(budgets, [90000, 44000].slice(0, attempts));
    assert.equal(result.usage.input_tokens, attempts * 10);
    assert.equal(result.assessment?.outcome, expected === 'approved' ? 'allow' : undefined);
  });
}

test('sed_file cannot get a workspace exemption for opaque operations', t => {
  const { route } = fixture(t);
  for (const key of ['Path', 'TargetFile', 'FilePath']) {
    for (const field of ['Pattern', 'Substitution', 'Sed', 'Args', 'Ops', 'ReplacementChunks']) {
      route('sed_file', { [key]: 'notes', [field]: 'sample' }, 'review');
    }
    route('sed_file', { [key]: 'notes' }, 'reject');
  }
});

for (const key of ['IgnoreFilesEnabled', 'RespectGitIgnore']) {
  test(key + ' overrides need review regardless of polarity', t => {
    const { route, cwd } = fixture(t);
    fs.writeFileSync(path.join(cwd, '.gitignore'), 'node_modules/\n');
    fs.mkdirSync(path.join(cwd, '.git'));
    fs.mkdirSync(path.join(cwd, 'node_modules'));
    fs.writeFileSync(path.join(cwd, 'node_modules/.env'), 'synthetic');
    for (const name of ['grep_search', 'find_by_name', 'search_files', 'list_files']) {
      const args = { SearchDirectory: '.', Pattern: '*.txt', Query: 'abc' };
      route(name, args, 'exempt');
      for (const value of [false, true, null, 0, 'false']) route(name, { ...args, [key]: value }, 'review');
    }
  });
}

for (const [name, args] of Object.entries(documented)) {
  test(name + ' rejects the original synthetic input before review', async t => {
    const { home, event, route } = fixture(t);
    route(name, inputs[name], 'reject');
    let attempts = 0;
    const result = await nativeHook(event(name, inputs[name]), { home, reviewer: {
      review() { attempts++; return {response:'{"outcome":"allow"}'}; },
      verify: () => 'stable',
    } });
    assert.equal(result.kind, 'deny');
    assert.equal(attempts, 0);
    route(name, args, 'review');
    assert.deepEqual(evidence(event(name, args)).toolCall.args, args);
  });
}

test('field validation and decoder constraints both precede routing', t => {
  const { route } = fixture(t);
  for (const [name, args] of [
    ['ask_question', { questions: [{}] }],
    ['update_steps', { steps: [] }],
    ['find_by_name', { SearchDirectory: '.' }],
    ['grep_search', { SearchPath: '.', Query: null }],
    ['read_file', { Path: 'notes', ImageOptions: false }],
    ['run_command', { CommandLine: 'pwd', BypassSandbox: 0 }],
    ['manage_task', { Action: 'list', Input: '' }],
    ['manage_subagents', { Action: 'list', ConversationIds: [null] }],
    ['read_file', { Path: 'notes', OtherPath: 'outside' }],
    ['run_command', { CommandLine: 'pwd', cmd: 'different' }],
    ['read_url_content', { Url: 'https://example.invalid', Host: 'other.invalid' }],
  ]) {
    route(name, args, 'reject');
    route(name, args, 'reject', { forceReview: true });
  }
  route('mcp_fixture', { toolSummary: 1, questions: null }, 'review');
  route('notebook_edit', { Future: 'unknown' }, 'review');
});
