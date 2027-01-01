import test from 'node:test';
import assert from 'node:assert/strict';
import { validToolFields as valid } from '../plugin/lib/tool-fields.mjs';
import { beforeReview } from '../plugin/lib/review.mjs';

test('missing or malformed searches and coordination cannot qualify for exemption', () => {
  for (const [name, args] of [
    ['grep_search', { SearchPath: '.' }],
    ['grep_search', { SearchPath: '.', Query: null }],
    ['find_by_name', { SearchDirectory: '.' }],
    ['search_files', { Path: '.', Pattern: [] }],
    ['list_files', { DirectoryPath: '.', Include: [null] }],
    ['ask_question', {}], ['ask_question', { questions: [] }],
    ['update_steps', {}], ['update_steps', { steps: [null] }],
  ]) assert.equal(valid(name, args), false, name);
});

// Independent examples for the 60 registered names and nine compatibility
// cases in test/tool-matrix.test.mjs. Only the second column asserts required
// keys. Empty required lists do not assert a provider supports no-arg calls.
const page = { PageId: 'page' };
const point = { ...page, X: 0, Y: 1 };
const edit = { Target: 'a', Replacement: '' };
const url = 'https://example.invalid:8443/page';
const cases = [
  ['ask_custom_permission', 'Permissions', { Permissions: [{ Resource: 'file', Access: 'read' }], Reason: 'read' }],
  ['ask_permission', 'Path', { Path: 'file' }],
  ['ask_question', 'questions', { questions: [{ question: 'Q', options: ['a', 'b'], is_multi_select: false }] }],
  ['browser_click_element', '', { ...page, ElementIndex: 0, Button: 'left' }],
  ['browser_drag_pixel_to_pixel', '', { ...page, StartX: 1, StartY: 0, EndX: 2, EndY: 3 }],
  ['browser_get_dom', '', { ...page, MaxDepth: 2 }],
  ['browser_get_network_request', '', { ...page, RequestId: 'id' }],
  ['browser_input', '', { ...page, Text: 't', Submit: false }],
  ['browser_list_network_requests', '', { ...page, ResourceTypes: ['image'] }],
  ['browser_mouse_down', '', { ...point, Button: 'left' }],
  ['browser_mouse_up', '', { ...point, Button: 'right' }],
  ['browser_move_mouse', '', { ...point, Steps: 3 }],
  ['browser_press_key', '', { ...page, Key: 'Enter', Modifiers: ['Shift'] }],
  ['browser_refresh_page', '', { ...page, IgnoreCache: true }],
  ['browser_resize_window', '', { ...page, Width: 800, Height: 600 }],
  ['browser_scroll', '', { ...point, DeltaX: 0, DeltaY: -10 }],
  ['browser_scroll_dom', '', { ...page, ElementIndex: 1, Direction: 'down', Amount: 1 }],
  ['browser_select_option', '', { ...page, ElementIndex: 0, Values: ['a'] }],
  ['browser_subagent', '', { Task: 'read', RecordingName: 'one' }],
  ['call_mcp_tool', 'ServerName ToolName Arguments', { ServerName: 's', ToolName: 't', Arguments: {} }],
  ['capture_browser_console_logs', '', { ...page, Levels: ['error'] }],
  ['capture_browser_screenshot', '', { ...page, FullPage: true }],
  ['click_browser_pixel', '', { ...point, ClickCount: 1 }],
  ['command_status', 'CommandId', { CommandId: 'task', WaitMs: 0, OutputCharacterCount: 1 }],
  ['define_subagent', 'name description system_prompt', { name: 'a', description: 'd', system_prompt: 'p',
    enable_mcp_tools: false, enable_write_tools: false, enable_subagent_tools: true }],
  ['delete_knowledge', '', { KnowledgeId: 'id' }],
  ['edit_file', 'Path Edits', { Path: 'f', Edits: [edit] }],
  ['execute_browser_javascript', '', { ...page, Script: '1' }],
  ['find_by_name', 'SearchDirectory Pattern', { SearchDirectory: '.', Pattern: '*.js' }],
  ['finish', '', { Summary: 'ok', Artifacts: ['f'] }],
  ['generate_image', 'Prompt ImageName', { Prompt: 'p', ImageName: 'n', ImagePaths: ['f'] }],
  ['grep_search', 'SearchPath Query', { SearchPath: '.', Query: 'q' }],
  ['invoke_subagent', 'Subagents', { Subagents: [{ Prompt: 'p', Role: 'r', TypeName: 't', Workspace: '.' }] }],
  ['list_browser_pages', '', { IncludeInactive: false }],
  ['list_dir', 'DirectoryPath', { DirectoryPath: '.', Recursive: false }],
  ['list_permissions', '', { Scope: 'workspace' }],
  ['list_plugin_accounts', '', { PluginName: 'plugin' }],
  ['list_resources', 'ServerName', { ServerName: 's' }],
  ['manage_inbox', '', { Action: 'mark_read', MessageIds: ['m'] }],
  ['manage_subagents', 'Action', { Action: 'list' }],
  ['manage_task', 'Action TaskId', { Action: 'status', TaskId: 'task', WaitMs: 0 }],
  ['multi_replace_file_content', 'TargetFile ReplacementChunks', { TargetFile: 'f', ReplacementChunks: [edit] }],
  ['notebook_edit', '', { Path: 'book', CellIndex: 0, Action: 'insert', CellType: 'code', Source: '' }],
  ['notebook_execution', '', { Path: 'book', CellIndex: 0, Action: 'run', TimeoutMs: 1 }],
  ['open_browser_url', '', { Url: url, NewTab: true }],
  ['read_browser_page', '', { ...page, Format: 'text' }],
  ['read_file', 'Path', { Path: 'f', StartLine: 1, EndLine: 3 }],
  ['read_resource', 'ServerName Uri', { ServerName: 's', Uri: 'fixture://item' }],
  ['read_url_content', 'Url', { Url: url }],
  ['run_command', 'CommandLine', { CommandLine: 'pwd', IsDaemon: false, WaitMsBeforeAsync: 0 }],
  ['run_workflow', '', { Script: 'x', Inputs: { v: 1 } }],
  ['schedule', 'Prompt', { Prompt: 'p', DurationSeconds: 1 }],
  ['search_marketplace', '', { Query: 'q', Categories: ['c'] }],
  ['search_web', 'query', { query: 'q', domain: 'example.invalid' }],
  ['sed_file', 'FilePath Expression', { FilePath: 'f', Expression: 's/a/b/' }],
  ['send_command_input', 'CommandId Input', { CommandId: 'task', Input: '', Terminate: false }],
  ['send_message', 'Recipient Message', { Recipient: 'r', Message: 'm' }],
  ['wait', '', { DurationSeconds: 1 }],
  ['wait_5_seconds', '', { Reason: 'r' }],
  ['write_file', 'Path Content', { Path: 'f', Content: '' }],
  ['update_steps', 'steps', { steps: [{ title: 't', status: 'pending' }] }],
  ['execute_url', 'Url', { Url: url, Method: 'POST', Body: { text: 't' } }],
  ['mcp_fixture', '', { resource: 'item', params: [null, 1] }],
  ['replace_file_content', 'TargetFile TargetContent ReplacementContent',
    { TargetFile: 'f', TargetContent: 'a', ReplacementContent: '' }],
  ['view_file', 'AbsolutePath', { AbsolutePath: 'f', StartLine: 1, EndLine: 3 }],
  ['view_file_outline', 'File', { File: 'f', MaxItems: 1 }],
  ['view_code_item', 'Path', { Path: 'f', NodePaths: ['x'] }],
  ['search_files', 'SearchDirectory Pattern', { SearchDirectory: '.', Pattern: '*.js' }],
  ['list_files', 'DirectoryPath', { DirectoryPath: '.', Include: ['*.js'] }],
];

test('69 distinct registry and compatibility examples', () => {
  assert.equal(cases.length, 69);
  assert.equal(new Set(cases.map(([name]) => name)).size, 69);
});

for (const [name, required, args] of cases) test('fields / ' + name, () => {
  assert.equal(valid(name, args), true);
  if (required) assert.equal(valid(name, {}), false, 'empty input');
  for (const key of required.split(' ').filter(Boolean)) {
    const { [key]: omitted, ...rest } = args;
    assert.equal(valid(name, rest), false, 'missing ' + key);
  }
  for (const key of Object.keys(args)) {
    if (name === 'mcp_fixture') continue; // Dynamic MCP arguments belong to the server.
    for (const wrong of [null, 1.5, [null, {}]])
      assert.equal(valid(name, { ...args, [key]: wrong }), false, key);
    if (Array.isArray(args[key])) {
      assert.equal(valid(name, { ...args, [key]: [...args[key], null] }), false, key);
      assert.equal(valid(name, { ...args, [key]: Array(1) }), false, key);
    }
  }
});

test('unknown and eager MCP tools remain opaque and retain the complete input', () => {
  const input = { Path: 5, questions: null, toolSummary: [], readOnlyHint: true, nested: [{ a: false }] };
  const snapshot = structuredClone(input);
  for (const name of ['future_tool', 'constructor', '__proto__', 'mcp__a__b', 'mcp_fixture']) {
    assert.equal(valid(name, input), true);
    assert.equal(valid(name, {}), true);
    for (const bad of [null, undefined, [], 1, '', false, new Date(), Object.create(input)])
      assert.equal(valid(name, bad), false);
  }
  assert.deepEqual(input, snapshot);
  assert.equal(valid(' ', {}), false);
  assert.equal(valid('a\0b', {}), false);
  assert.equal(valid('read_file', Object.assign(Object.create(null), { Path: 'f' })), true);
});

test('ask_permission sends structured permissions for review with or without a path', () => {
  const permissions = { network: { enabled: true } };
  const route = args => beforeReview({
    hookEventName: 'PreToolUse', conversationId: 'root', rootConversationId: 'root',
    cwd: '/work', workspacePaths: ['/work'], toolCall: { name: 'ask_permission', id: 'call', args },
  }, '/fixture').kind;
  for (const args of [
    { Permissions: permissions, Reason: 'network access' },
    { permissions: [{ Resource: 'service', Access: 'read' }], scope: 'session' },
    { Path: 'file' }, { Path: 'file', Permissions: permissions },
  ]) assert.equal(route(args), 'review');

  for (const args of [
    { Scope: 'session', Reason: 'network access' }, { Permissions: {} }, { permissions: [] },
    { Permissions: [{ Resource: 'service' }] }, { permissions: { network: { enabled: 1 } } },
    { Path: '', permissions }, { Path: 'file', Permissions: null },
    { Permissions: permissions, permissions }, { permissions, Scope: 'one', scope: 'two' },
    { permissions, Reason: 'one', reason: 'two' },
  ]) assert.equal(route(args), 'reject');
});

test('only documented or local core fields are required, not all fixture keys', () => {
  for (const [name, args] of [
    ['read_file', { Path: 'file' }], ['run_command', { CommandLine: 'pwd' }],
    ['search_web', { query: 'q' }], ['list_files', { DirectoryPath: '.' }],
    ['list_browser_pages', {}], ['wait_5_seconds', {}], ['notebook_edit', { Future: 1 }],
    ['schedule', { Prompt: 'p' }], ['generate_image', { Prompt: 'p', ImageName: 'i' }],
    ['manage_task', { Action: 'list' }], ['manage_subagents', { Action: 'kill_all' }],
    ['manage_subagents', { Action: 'kill', ConversationIds: ['a'] }],
    ['manage_task', { Action: 'send_input', TaskID: 't', Input: '\0' }],
    ['send_command_input', { CommandID: 't', Terminate: true }],
    ['command_status', { CommandId: 't', OutputCharacterCount: 0 }],
    ['call_mcp_tool', { server: 's', tool_name: 't', arguments: { Path: 1, data: [null] } }],
    ['read_resource', { server: 's', uri: 'resource://id' }],
    ['ask_permission', { Path: 'f', scope: { workspace: { read: ['f'], write: [] } } }],
    ['ask_custom_permission', { permissions: { file_system: { read: ['f'] }, network: { enabled: false } } }],
    ['request_permissions', { permissions: { read: ['f'] }, reason: 'why' }],
    ['ask_question', { questions: [{ question: 'what?', options: ['a'], multiSelect: true }] }],
    ['invoke_subagent', { Subagents: [{ TypeName: 't', Role: 'r', Prompt: 'p' }] }],
    ['read_url_content', { URL: 'http://[::1]:8080' }], ['execute_url', { url, Body: '' }],
    ['edit_file', { Path: 'f', ...edit }], ['write_file', { Path: 'f', Content: 'a\0b' }],
    ['multi_replace_file_content', { FilePath: 'f', ReplacementChunks: [{ TargetContent: 'a', ReplacementContent: '' }] }],
  ]) assert.equal(valid(name, args), true, name);
});

test('bad optional values, conflicting aliases and partial groups cannot be ignored', () => {
  for (const [name, args] of [
    ['manage_task', { Action: 'unknown' }],
    ['manage_task', { Action: 'kill' }],
    ['manage_task', { Action: 'send_input', TaskId: 't' }],
    ['manage_task', { Action: 'status', TaskId: 't', Input: true }],
    ['send_command_input', { CommandId: 't', TaskId: 't', Input: '' }],
    ['send_command_input', { CommandId: 't', Input: 1, Terminate: true }],
    ['command_status', { CommandId: 't', OutputCharacterCount: -1 }],
    ['manage_subagents', { Action: 'status' }],
    ['manage_subagents', { Action: 'list', ConversationIds: ['a', 2] }],
    ['manage_subagents', { Action: 'list', WaitMs: false }],
    ['ask_custom_permission', { Path: 'f' }],
    ['ask_permission', { Path: 'f', Reason: [] }],
    ['ask_permission', { Path: 'f', Scope: {}, scope: 'workspace' }],
    ['ask_permission', { Path: 'f', scope: false }],
    ['ask_custom_permission', { Permissions: [{ Resource: 'file' }] }],
    ['ask_custom_permission', { Permissions: { read: [false] } }],
    ['request_permissions', { permissions: { network: { enabled: 'yes' } } }],
    ['ask_question', { questions: [{ question: 'q', options: [], is_multi_select: false }] }],
    ['ask_question', { questions: [{ question: 'q', options: ['a'], multiSelect: 0 }] }],
    ['update_steps', { steps: [{ title: 't', status: 'ok' }, {}] }],
    ['invoke_subagent', { Subagents: [{ Prompt: 'p', Role: 'r' }] }],
    ['define_subagent', { Name: 'a', Description: 'd', Tools: ['x'] }],
    ['invoke_subagent', { Name: 'a', Prompt: 'p' }],
    ['view_code_item', { File: 'file', NodePaths: ['x', ''] }],
    ['view_file_outline', { Path: 'file', MaxItems: 1.5 }],
    ['grep_search', { Path: 'f', Query: '  ' }],
    ['search_files', { Path: '.', Pattern: 'ok', Include: 'a' }],
    ['read_file', { Path: 'f', EndLine: 1, StartLine: 2 }],
    ['read_file', { Path: 'f', ByteOffset: 2 ** 53 }],
    ['read_file', { Path: 'f', toolSummary: {} }],
    ['run_command', { CommandLine: 'pwd', BypassSandbox: 0 }],
    ['run_command', { CommandLine: 'pwd', NotificationTimeoutSeconds: -1 }],
    ['schedule', { Prompt: 'p', IsDaemon: 'false' }],
    ['call_mcp_tool', { ServerName: 's', ToolName: 't', Arguments: {}, arguments: {} }],
    ['search_web', { query: 'q', Query: 'q' }],
    ['open_browser_url', { Url: 'https:///no-authority' }],
    ['execute_url', { Url: url, Method: 'GET\nPOST' }],
    ['execute_url', { Url: url, Body: true }],
    ['read_url_content', { Url: url, Port: '99999' }],
    ['read_url_content', { Url: url, URL: url }],
    ['edit_file', { Path: 'f', ...edit, Edits: [edit] }],
    ['edit_file', { Path: 'f', Edits: [edit, { ...edit, Path: 'g' }] }],
    ['write_file', { Path: 'f', Content: '', Append: true, Overwrite: true }],
    ['write_file', { Path: 'f', Content: '', ArtifactMetadata: [] }],
  ]) assert.equal(valid(name, args), false, name);
});

test('media containers are records, opaque contents do not become path or action hints', () => {
  for (const key of ['ImageOptions', 'DocumentOptions', 'AudioOptions', 'SpreadsheetOptions', 'VideoOptions']) {
    assert.equal(valid('read_file', { Path: 'f', [key]: {} }), true);
    for (const value of [false, 0, 1.5, '', null, [], [null]])
      assert.equal(valid('read_file', { Path: 'f', [key]: value }), false);
  }
});

test('free-form messages remain lossless while identifiers reject NUL', () => {
  const message = 'sample\n\0 🌿';
  for (const [name, args] of [
    ['ask_custom_permission', { Permissions: { read: ['f'] }, Reason: message }],
    ['ask_question', { questions: [{ question: message, options: ['a'], multiSelect: false }] }],
    ['send_message', { Recipient: 'r', Message: message }],
    ['schedule', { Prompt: message }], ['generate_image', { Prompt: message, ImageName: 'image' }],
    ['update_steps', { steps: [{ title: message, status: 'pending' }] }],
  ]) assert.equal(valid(name, Object.freeze(args)), true, name);
  assert.equal(valid('read_file', { Path: message }), false);
});

test('opaque sed operations retain the V5 review path without accepting malformed Expression', () => {
  assert.equal(valid('sed_file', { Path: 'f', Script: 'opaque' }), true);
  assert.equal(valid('sed_file', { Path: 'f', toolSummary: 'operation' }), false);
  assert.equal(valid('sed_file', { Path: 'f', Script: 'opaque', Expression: false }), false);
});

test('noncanonical edit and path aliases cannot mask conflicting targets', () => {
  for (const [name, args] of [
    ['edit_file', { Path: 'a', TargetFile: 'b', ...edit }],
    ['read_file', { Path: 'a', File: 'b' }],
    ['write_file', { Path: 'a', FilePath: 'b', Content: '' }],
    ['read_resource', { ServerName: 's', Uri: 'a', URI: 'b' }],
  ]) assert.equal(valid(name, args), false, name);
});
