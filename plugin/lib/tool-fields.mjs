// Shape checks on parsed Hook JSON only. A true result never grants an exemption.
// Keep the original args for review. The decoder still checks cwd, ambiguity,
// permission controls, attribution and routing. Do not infer schemas from names.
const own = (o, k) => Object.hasOwn(o, k);
const record = v => v !== null && typeof v === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(v)) && !Array.isArray(v);
const string = v => typeof v === 'string';
const prose = v => string(v) && v.trim() !== '';
const text = v => prose(v) && !v.includes('\0');
const bool = v => typeof v === 'boolean';
const arrayOf = (check, min = 1) => values => {
  if (!Array.isArray(values) || values.length < min) return false;
  for (let i = 0; i < values.length; i++) {
    if (!own(values, i) || !check(values[i])) return false;
  }
  return true;
};
const strings = arrayOf(text);
function fields(args, required, optional = {}) {
  return Object.entries(required).every(([k, check]) => own(args, k) && check(args[k])) &&
    Object.entries(optional).every(([k, check]) => !own(args, k) || check(args[k]));
}
function one(args, names, check, required = true) {
  const keys = names.filter(k => own(args, k));
  return keys.length === 0 ? !required : keys.length === 1 && check(args[keys[0]]);
}

// Preserve the V5 path aliases and reject competing targets across families.
// The decoder additionally checks path-like extension names and resolution.
const pathKeys = ['Path', 'AbsolutePath', 'File', 'FilePath', 'TargetFile', 'DirectoryPath',
  'SearchPath', 'SearchDirectory'];
function target(args, allowed) {
  return one(args, pathKeys, text) && allowed.some(k => own(args, k));
}

// Local search contract (test/tool-matrix.test.mjs). The registry supplies
// names only. Require a search term before considering an ordinary local search.
function search(name, a) {
  const required = name === 'grep_search' ? { Query: text } : name === 'list_files' ? {} : { Pattern: text };
  return target(a, ['Path', 'DirectoryPath', 'SearchPath', 'SearchDirectory']) &&
    fields(a, required,
      { Query: text, Pattern: text, Include: strings, Glob: text, IncludeHidden: bool,
        NoIgnoreFiles: bool, FollowSymlinks: bool, Recursive: bool });
}

// https://antigravity.google/docs/hooks/?tab=cli — standard tools and arguments.
// multiSelect and update_steps are local compatibility forms.
const question = v => record(v) && fields(v, { question: prose, options: strings }) &&
  one(v, ['is_multi_select', 'multiSelect'], bool);
const step = v => record(v) && fields(v, { title: prose, status: text });

const count = v => Number.isSafeInteger(v) && v >= 0;
const positive = v => count(v) && v > 0;
const labels = arrayOf(text, 0);
const body = v => string(v) || record(v);
const nonempty = v => record(v) && Object.keys(v).length > 0;
const page = { PageId: text };
const point = { ...page, X: count, Y: count };
const notebook = { Path: text, CellIndex: count, Action: text };

// The remaining registry examples in test/tool-matrix.test.mjs:73-130 do
// not establish mandatory fields. Check these local shapes only if present.
// These calls must still be reviewed, including {} and unfamiliar extensions.
const optional = {
  browser_click_element: { ...page, ElementIndex: count, Button: text },
  browser_drag_pixel_to_pixel: { ...page, StartX: count, StartY: count, EndX: count, EndY: count },
  browser_get_dom: { ...page, MaxDepth: count },
  browser_get_network_request: { ...page, RequestId: text },
  browser_input: { ...page, Text: string, Submit: bool },
  browser_list_network_requests: { ...page, ResourceTypes: labels },
  browser_mouse_down: { ...point, Button: text },
  browser_mouse_up: { ...point, Button: text },
  browser_move_mouse: { ...point, Steps: count },
  browser_press_key: { ...page, Key: text, Modifiers: labels },
  browser_refresh_page: { ...page, IgnoreCache: bool },
  browser_resize_window: { ...page, Width: positive, Height: positive },
  browser_scroll: { ...point, DeltaX: Number.isSafeInteger, DeltaY: Number.isSafeInteger },
  browser_scroll_dom: { ...page, ElementIndex: count, Direction: text, Amount: count },
  browser_select_option: { ...page, ElementIndex: count, Values: strings },
  browser_subagent: { Task: prose, RecordingName: text },
  capture_browser_console_logs: { ...page, Levels: labels },
  capture_browser_screenshot: { ...page, FullPage: bool },
  click_browser_pixel: { ...point, ClickCount: positive },
  execute_browser_javascript: { ...page, Script: text },
  list_browser_pages: { IncludeInactive: bool },
  read_browser_page: { ...page, Format: text },
  delete_knowledge: { KnowledgeId: text },
  finish: { Summary: string, Artifacts: labels },
  list_permissions: { Scope: scope },
  list_plugin_accounts: { PluginName: text },
  manage_inbox: { Action: text, MessageIds: strings },
  notebook_edit: { ...notebook, CellType: text, Source: string },
  notebook_execution: { ...notebook, TimeoutMs: count },
  run_workflow: { Script: text, Inputs: record },
  search_marketplace: { Query: text, Categories: labels },
  wait: { DurationSeconds: count },
  wait_5_seconds: { Reason: prose },
};

const fileScope = v => nonempty(v) && fields(v, {}, { read: labels, write: labels });
function scope(v) {
  return text(v) || (nonempty(v) && fields(v, {}, {
    read: labels, write: labels, file_system: fileScope, workspace: fileScope,
    network: n => nonempty(n) && fields(n, {}, { enabled: bool }),
  }));
}
const permissions = v => (record(v) && scope(v)) ||
  arrayOf(item => record(item) && fields(item, { Resource: text, Access: text }))(v);
function permission(name, a) {
  // Only ask_permission can use a path alone. Validate both forms when supplied.
  const pathOnlyAllowed = name === 'ask_permission' && own(a, 'Path');
  return fields(a, {}, { Path: text }) &&
    one(a, ['Permissions', 'permissions'], permissions, !pathOnlyAllowed) &&
    one(a, ['Scope', 'scope'], scope, false) && one(a, ['Reason', 'reason'], prose, false);
}

function task(name, a) {
  const ids = ['TaskId', 'TaskID', 'CommandId', 'CommandID'];
  if (!fields(a, {}, { WaitMs: count, OutputCharacterCount: count })) return false;
  if (name === 'manage_subagents') {
    return fields(a, { Action: text }, { ConversationIds: strings }) && one(a, ids, text, false) &&
      !own(a, 'Input') && !own(a, 'Terminate') &&
      ['list', 'kill', 'kill_all'].includes(a.Action);
  }
  const action = name === 'manage_task' ? a.Action : name === 'command_status' ? 'status' : 'send_input';
  if (!['list', 'kill', 'status', 'send_input'].includes(action) ||
      (own(a, 'Action') && a.Action !== action) ||
      !one(a, ids, text, action !== 'list') ||
      !fields(a, {}, { Input: string, Terminate: bool })) return false;
  return action === 'send_input' ? own(a, 'Input') || a.Terminate === true
    : !own(a, 'Input') && !own(a, 'Terminate');
}

const readOptions = {
  StartLine: positive, EndLine: positive, ByteOffset: count, MaxItems: positive, NodePaths: strings,
  ImageOptions: record, DocumentOptions: record, AudioOptions: record,
  SpreadsheetOptions: record, VideoOptions: record,
};
function read(name, a) {
  return target(a, name === 'read_file' ? ['Path'] : ['Path', 'AbsolutePath', 'File']) &&
    fields(a, {}, readOptions) && !(a.StartLine > a.EndLine);
}

// Accept both documented single edits and the observed Edits array. No
// mixed forms, partial pairs or extra per-chunk targets. Deletion is valid.
const pair = { Target: string, Replacement: string };
const legacyPair = { TargetContent: string, ReplacementContent: string };
const edits = legacy => arrayOf(v => record(v) && Object.keys(v).length === 2 &&
  (fields(v, pair) || (legacy && fields(v, legacyPair))));
function patch(name, a) {
  const direct = name === 'write_file' || name === 'edit_file';
  if (!target(a, direct ? ['Path'] : ['Path', 'TargetFile', 'FilePath']) ||
      !fields(a, {}, { ArtifactMetadata: record })) return false;
  // sed_file has no verified provider schema. As in tool-call.mjs, require
  // an operation, and leave non-Expression forms opaque for full review.
  if (name === 'sed_file') {
    if (own(a, 'Expression')) return text(a.Expression);
    return Object.keys(a).some(k => !pathKeys.includes(k) && k !== 'toolSummary' &&
      (prose(a[k]) || (Array.isArray(a[k]) && a[k].length > 0)));
  }
  const forms = [pair, legacyPair, { Content: string }, { Edits: edits(false) },
    { ReplacementChunks: edits(true) }, { Expression: text }];
  const present = forms.filter(form => Object.keys(form).some(k => own(a, k)));
  if (present.length !== 1 || !fields(a, present[0])) return false;
  switch (name) {
    case 'write_file': return own(a, 'Content') && fields(a, {}, { Append: bool, Overwrite: bool }) &&
      !(a.Append && a.Overwrite);
    case 'edit_file': return own(a, 'Edits') || own(a, 'Target');
    default: return own(a, 'ReplacementChunks') || (name === 'replace_file_content' && own(a, 'TargetContent'));
  }
}

function httpUrl(value) {
  if (!text(value) || /[\s\\\x00-\x1f]/.test(value)) return false;
  const authority = /^https?:\/\/([^/?#]+)/i.exec(value)?.[1];
  if (!authority || authority.endsWith(':')) return false;
  try { return new URL(value).port !== '0'; } catch { return false; }
}
const urlKeys = ['Url', 'URL', 'url'];
const port = v => (Number.isInteger(v) || (string(v) && /^\d+$/.test(v))) && v > 0 && v <= 65535;
function network(name, a) {
  // The decoder also checks consistency with the literal destination.
  return one(a, urlKeys, httpUrl, name !== 'open_browser_url') &&
    fields(a, {}, { Method: v => text(v) && /^[!#$%&'*+.^_|~0-9A-Za-z-]+$/.test(v), Body: body,
      Host: text, host: text, Hostname: text, hostname: text, Protocol: text, protocol: text,
      Port: port, port, NewTab: bool });
}

const agent = v => record(v) && fields(v, { Prompt: prose, Role: text, TypeName: text }, { Workspace: text });
// Documented fields with local compatibility (update_steps, Cwd, WaitMs).
const simple = {
  ask_question: [{ questions: arrayOf(question) }],
  update_steps: [{ steps: arrayOf(step) }],
  schedule: [{ Prompt: prose }, { DurationSeconds: count, CronExpression: text, MaxIterations: count,
    TimerCondition: text, IsDaemon: bool, ExactTiming: bool }],
  send_message: [{ Recipient: text, Message: prose }],
  generate_image: [{ Prompt: prose, ImageName: text }, { ImagePaths: labels }],
  define_subagent: [{ name: text, description: prose, system_prompt: prose },
    { enable_mcp_tools: bool, enable_write_tools: bool, enable_subagent_tools: bool }],
  invoke_subagent: [{ Subagents: arrayOf(agent) }],
  // V5 also accepts a bare command. The CLI example omits toolSummary.
  run_command: [{ CommandLine: text }, { Cwd: v => text(v) && v.startsWith('/'), WaitMs: count,
    WaitMsBeforeAsync: count, IsDaemon: bool, BypassSandbox: bool, NotificationTimeoutSeconds: count }],
};

function knownFields(name, input) {
  if (own(simple, name)) return fields(input, ...simple[name]);
  switch (name) {
    case 'grep_search': case 'find_by_name': case 'search_files': case 'list_files':
      return search(name, input);
    case 'read_file': case 'view_file': case 'view_file_outline': case 'view_code_item':
      return read(name, input);
    case 'list_dir':
      return target(input, ['Path', 'DirectoryPath']) && fields(input, {}, { Recursive: bool });
    case 'write_file': case 'edit_file': case 'sed_file':
    case 'replace_file_content': case 'multi_replace_file_content':
      return patch(name, input);
    case 'ask_permission': case 'ask_custom_permission': case 'request_permissions':
      return permission(name, input);
    case 'manage_subagents': case 'manage_task': case 'command_status': case 'send_command_input':
      return task(name, input);
    case 'search_web':
      return !own(input, 'Query') && fields(input, { query: text }, { domain: text });
    case 'read_url_content': case 'execute_url': case 'open_browser_url':
      return network(name, input);
    case 'call_mcp_tool': case 'list_resources': case 'read_resource':
      return one(input, ['ServerName', 'server'], text) &&
        (name !== 'call_mcp_tool' || (one(input, ['ToolName', 'tool_name'], text) &&
          one(input, ['Arguments', 'arguments'], record))) &&
        (name !== 'read_resource' || one(input, ['Uri', 'URI', 'uri'], text));
    default:
      if (own(optional, name)) return fields(input, {}, optional[name]);
      return undefined;
  }
}

// Unknown names, including eager MCP calls, have provider-owned argument
// keys. Even a field called toolSummary may be part of that payload.
export function validToolFields(name, input) {
  if (!text(name) || !record(input)) return false;
  const valid = knownFields(name, input);
  return valid === undefined || (valid && (!own(input, 'toolSummary') || string(input.toolSummary)));
}
