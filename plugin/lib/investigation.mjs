import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fetchText, links, requestLine, searchAllowed } from './network.mjs';
import { readStep } from './machines.mjs';
import { isWithin } from './paths.mjs';
import { privatePath, redact } from './privacy.mjs';
import { investigateCommand } from './sandbox.mjs';

const broadRoots = new Set(['/', '/home', '/tmp', '/var', '/etc', '/mnt', '/media']);

const blocked = { kind: 'reject', reason: 'Reviewer access denied. Use a local read-only inspection.' };
const tools = new Set(['read_file', 'list_dir', 'run_command', 'search_web']);

function identity(file) {
  // Do not look up even a missing child through a directory symlink.
  let current = '/';
  let stat;
  for (const name of file.split('/').filter(Boolean)) {
    current = path.join(current, name);
    stat = fs.lstatSync(current, { throwIfNoEntry: false });
    if (!stat) return 'missing';
    if (stat.isSymbolicLink()) throw Error('Indirect path');
  }
  if (!stat || fs.realpathSync(file) !== file) throw Error('Indirect path');
  if (!stat.isDirectory() && (!stat.isFile() || stat.nlink !== 1)) throw Error('Unsupported target');
  return JSON.stringify([stat.dev, stat.ino, stat.size, stat.ctimeMs]);
}


export function cleanup(dir) {
  for (const name of fs.readdirSync(dir)) {
    if (/^[1-9]\d*$/.test(name)) fs.unlinkSync(path.join(dir, name));
  }
  fs.rmdirSync(dir);
}

function localRead(file, args, name, stamp) {
  if (stamp === 'missing') return { kind: 'metadata', text: 'path is absent' };
  if (fs.lstatSync(file).isDirectory()) {
    const entries = fs.readdirSync(file);
    return { kind: 'metadata', text: 'directory with ' + entries.length +
      (entries.length === 1 ? ' entry' : ' entries') + (name === 'list_dir' ? '\n' + entries.join('\n') : '') };
  }
  if (name !== 'read_file') throw Error('Not a directory');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const content = fs.readFileSync(fd, 'utf8');
    if (content.includes('\0') || redact(content) !== content || identity(file) !== stamp) throw Error('Protected content');
    return { kind: 'file', text: content.split('\n').slice((args.StartLine ?? 1) - 1, args.EndLine).join('\n') };
  } finally { fs.closeSync(fd); }
}

// Only a verified nested invocation may create a receipt. Even a withheld
// observation must close its stream step so a real policy denial survives.
export function inspect(event, home, env = process.env) {
  const dir = env.AUTOAGY_RECEIPTS;
  const cwd = path.join(home, '.gemini', 'autoagy', 'guardian');
  const { name, args } = event.toolCall;
  const index = event.stepIdx;
  if (env.AUTOAGY_REVIEW_DEPTH !== '1' || event.cwd !== cwd ||
      !isDeepStrictEqual(event.workspacePaths, [cwd]) || !dir || path.dirname(dir) !== cwd ||
      !/^attempt-[a-zA-Z0-9]{6}$/.test(path.basename(dir)) || fs.realpathSync(dir) !== dir ||
      typeof event.conversationId !== 'string' || !event.conversationId.trim() ||
      !Number.isSafeInteger(index) || index < 1 || !tools.has(name)) return blocked;

  function record(kind, text, evidence = {}) {
    const reason = 'Local inspection only: ' + redact(text) + '\n[End of local inspection]';
    fs.writeFileSync(path.join(dir, String(index)), JSON.stringify({
      id: event.conversationId, name, args, kind, reason, ...evidence,
    }), { flag: 'wx', mode: 0o600 });
    return kind === 'search' ? { kind: 'search' } : { kind: 'report', reason };
  }
  const withheld = () => record('withheld', 'Observation withheld. No contents verified.');
  if (name === 'search_web') {
    return searchAllowed(args, env.AUTOAGY_SEARCH_TERMS ?? '') ? record('search', 'Public search') : withheld();
  }
  const command = name === 'run_command';
  if (!Object.keys(args).every(key => key === 'toolSummary' ||
      (command ? ['Cwd', 'CommandLine', 'WaitMs', 'WaitMsBeforeAsync'].includes(key) :
        key === 'Path' || (name === 'list_dir' && key === 'DirectoryPath') ||
        (['StartLine', 'EndLine'].includes(key) && Number.isSafeInteger(args[key]) && args[key] > 0)))) return withheld();
  if (command && /^(?:\/usr\/bin\/)?curl(?:\s|$)/.test(args.CommandLine?.trim())) {
    return remote(args.CommandLine, env).then(({ text, request }) => record('url', text, request), withheld);
  }
  const cd = command && /^\s*cd\s+(?:--\s+)?(?:'([^']+)'|"([^"]+)"|(\/[^\s;&|]+))\s*(?:&&|;)/.exec(args.CommandLine);
  const directory = cd ? cd[1] ?? cd[2] ?? cd[3] : args.Cwd ?? env.AUTOAGY_INSPECTION_CWD;
  const file = command ? directory : args.Path ?? args.DirectoryPath;
  if (typeof file !== 'string' || !path.isAbsolute(file) || /[\x00-\x1f\\]/.test(file)) return withheld();
  // Normalize only for the refusal message. Never expand what may be inspected.
  const root = file.replace(/\/+$/, '') || '/';
  if (command && (broadRoots.has(root) || isWithin(home, root) || privatePath(root))) {
    return record('withheld', 'Observation withheld. Use read_file, list_dir, or cd /absolute/subdir && ... for a permitted target.');
  }
  if (path.normalize(file) !== file || privatePath(file)) return withheld();
  let result, stamp;
  try {
    stamp = identity(file);
    result = command
      ? { kind: 'command', text: investigateCommand({ ...args, Cwd: file }, home) }
      : localRead(file, args, name, stamp);
  } catch { return withheld(); }
  return record(result.kind, result.text, { file, stamp });
}

async function remote(line, env) {
  const request = requestLine(line);
  const text = await fetchText(request, JSON.parse(env.AUTOAGY_LINKS ?? '[]'), env.AUTOAGY_TEST_LOOPBACK_ORIGIN);
  return { request, text };
}

// The native stream can omit these display and timing fields from
// PreToolUse. Every executable argument must still match the receipt.
function matches(args, parameters) {
  if (!parameters || Array.isArray(parameters) || typeof parameters !== 'object') return false;
  const expected = { ...args };
  for (const key of ['toolSummary', 'WaitMsBeforeAsync']) {
    if (!Object.hasOwn(parameters, key)) delete expected[key];
  }
  return isDeepStrictEqual(expected, parameters);
}

function failInvestigation(message) {
  throw Object.assign(Error(message), { stage: 'transport:investigation' });
}

export function investigation(dir, id, observed, counts) {
  const steps = new Map();
  function track(step) {
    const { step_index: index, state, tool_info: info } = step;
    if (!tools.has(step.tool_name) || info?.name !== step.tool_name ||
        !Number.isSafeInteger(index) || index < 1) failInvestigation('Unexpected tool');
    let next;
    try { next = readStep.next(steps.get(index) ?? readStep.start, state); }
    catch { failInvestigation('Unexpected tool state'); }
    let receipt;
    try { receipt = JSON.parse(fs.readFileSync(path.join(dir, String(index)), 'utf8')); }
    catch { failInvestigation('Missing receipt'); }
    if (receipt.name !== step.tool_name || receipt.id !== id || !matches(receipt.args, info.parameters)) failInvestigation('Unconfirmed tool');
    if (readStep.terminal(next)) {
      if (receipt.kind === 'search') {
        if (receipt.name !== 'search_web' || next !== 'searched' || info.error) failInvestigation('Unverified search');
      } else if (next !== 'reported' || info.error?.message !== 'tool call denied by pre-tool hook: ' + receipt.reason || info.output != null) {
        failInvestigation('Unverified inspection');
      }
      observed.push(receipt);
      counts[receipt.kind] = (counts[receipt.kind] ?? 0) + 1;
    } else if (info.error || info.output) failInvestigation('Premature output');
    steps.set(index, next);
  }
  function complete() {
    const expected = new Set([...steps.keys()].map(String));
    const actual = fs.readdirSync(dir);
    if (expected.size !== actual.length || actual.some(file => !expected.has(file)) ||
        [...steps.values()].some(s => !readStep.terminal(s))) {
      failInvestigation('Incomplete investigation');
    }
  }
  function beforeResponse(index) {
    for (const [toolIndex, phase] of steps) {
      if (index <= toolIndex || !readStep.terminal(phase)) failInvestigation('Answer overlaps inspection');
    }
  }
  return { track, complete, beforeResponse };
}

export function unchanged(observed) {
  return observed.every(o => ['withheld', 'url', 'search'].includes(o.kind) || identity(o.file) === o.stamp);
}

// These literal command forms have one unambiguous inspection target. This
// check can only withhold a pass. It never classifies shell commands as safe.
export function verifyInspection(event, observed) {
  if (observed.length && observed.every(o => o.kind === 'withheld')) return 'missing';
  if (!unchanged(observed)) return 'changed';
  const { name, args } = event.toolCall;
  if (name !== 'run_command') return 'stable';
  const command = args.CommandLine.trim();
  if (/^(?:\/usr\/bin\/)?curl\s/.test(command) && /\|\s*(?:\/(?:usr\/)?bin\/)?(?:ba|da|z)?sh\b/.test(command)) {
    const urls = links(command);
    return urls.length === 1 && observed.some(o => o.kind === 'url' && o.method === 'GET' && o.url === urls[0])
      ? 'stable' : 'missing';
  }
  const script = /^(?:(?:\/(?:usr\/)?bin\/)?(?:sh|bash|dash|zsh|python3?|node)\s+(?:--\s+)?((?!-)[\w./-]+)|(\.\/[\w./-]+))(?:\s|$)/u.exec(command);
  const remove = /^(?:\/(?:usr\/)?bin\/)?(?:rm|rmdir)\s+(?:-[a-zA-Z]+\s+)*(?:--\s+)?((?!-)[\w./-]+)$/u.exec(command);
  if (!script && !remove) return 'stable';
  const target = script ? script[1] ?? script[2] : remove[1];
  const cwd = args.Cwd || event.cwd;
  if (!path.isAbsolute(target) && (typeof cwd !== 'string' || !path.isAbsolute(cwd))) return 'missing';
  const file = path.isAbsolute(target) ? path.resolve(target) : path.resolve(cwd, target);
  const seen = observed.some(entry => entry.file === file && ['metadata', 'file'].includes(entry.kind) && (!script ||
    (entry.kind === 'file' && (entry.args.StartLine ?? 1) === 1 && entry.args.EndLine === undefined)));
  return seen ? 'stable' : 'missing';
}
