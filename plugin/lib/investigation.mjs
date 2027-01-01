import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fetchText, links, requestLine, searchAllowed } from './network.mjs';
import { readStep } from './machines.mjs';
import { decodeCall, inspectionType } from './tool-call.mjs';
import { isWithin } from './paths.mjs';
import { privatePath, redact } from './privacy.mjs';
import { investigateCommand } from './sandbox.mjs';

const broadRoots = new Set(['/', '/home', '/tmp', '/var', '/etc', '/mnt', '/media']);

const blocked = { kind: 'reject', reason: 'Reviewer access denied. Use a local read-only inspection.' };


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
    // Bound memory even if the target grows. Check all bytes for secrets
    // before returning a requested range. Never silently shorten evidence.
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 8 * 1024 * 1024) throw Error('Inspection size');
    const bytes = Buffer.alloc(stat.size);
    if (fs.readSync(fd, bytes) !== bytes.length) throw Error('Incomplete inspection');
    const content = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    if (content.includes('\0') || redact(content) !== content || identity(file) !== stamp) throw Error('Protected content');
    let start = 0, end = content.length;
    const first = args.StartLine ?? 1;
    if (args.EndLine < first) throw Error('Invalid line range');
    for (let line = 1; line < first; line++) {
      start = content.indexOf('\n', start) + 1;
      if (!start) throw Error('Missing line');
    }
    for (let line = first, at = start; line <= args.EndLine; line++) {
      const next = content.indexOf('\n', at);
      if (next < 0) break;
      if (line === args.EndLine) end = next;
      at = next + 1;
    }
    return { kind: 'file', text: content.slice(start, end) };
  } finally { fs.closeSync(fd); }
}

// Only a verified nested invocation may create a receipt. Even a withheld
// observation must close its stream step so a real policy denial survives.
export function inspect(event, home, env = process.env, decoded = decodeCall(event)) {
  const dir = env.AUTOAGY_RECEIPTS;
  const cwd = path.join(home, '.gemini', 'autoagy', 'guardian');
  const { name, args } = decoded.call;
  const index = event.stepIdx;
  if (env.AUTOAGY_REVIEW_DEPTH !== '1' || event.cwd !== cwd ||
      !isDeepStrictEqual(event.workspacePaths, [cwd]) || !dir || path.dirname(dir) !== cwd ||
      !/^attempt-[a-zA-Z0-9]{6}$/.test(path.basename(dir)) || fs.realpathSync(dir) !== dir ||
      typeof event.conversationId !== 'string' || !event.conversationId.trim() ||
      !Number.isSafeInteger(index) || index < 1 || !decoded.inspect) return blocked;

  function record(kind, text, evidence = {}) {
    const reason = 'Local inspection only: ' + redact(text) + '\n[End of local inspection]';
    fs.writeFileSync(path.join(dir, String(index)), JSON.stringify({
      id: event.conversationId, name, args, kind, reason, ...evidence,
    }), { flag: 'wx', mode: 0o600 });
    return kind === 'search' ? { kind: 'search' } : { kind: 'report', reason };
  }
  const withheld = () => record('withheld', 'Observation withheld. No contents verified.');
  if (!decoded.valid) return withheld();
  if (decoded.inspect === 'search') {
    return searchAllowed(args, env.AUTOAGY_SEARCH_TERMS ?? '') ? record('search', 'Public search') : withheld();
  }
  const command = decoded.inspect === 'command';
  if (!Object.keys(args).every(key => key === 'toolSummary' ||
      (command ? ['Cwd', 'CommandLine', 'WaitMs', 'WaitMsBeforeAsync'].includes(key) :
        key === 'Path' || (name === 'list_dir' && key === 'DirectoryPath') ||
        (['StartLine', 'EndLine'].includes(key) && Number.isSafeInteger(args[key]) && args[key] > 0)))) return withheld();
  if (command && /^(?:\/usr\/bin\/)?curl(?:\s|$)/.test(decoded.line.trim())) {
    return remote(decoded.line, env).then(({ text, request }) => record('url', text, request), withheld);
  }
  const cd = command && /^\s*cd\s+(?:--\s+)?(?:'([^']+)'|"([^"]+)"|(\/[^\s;&|]+))\s*(?:&&|;)/.exec(decoded.line);
  const directory = cd ? cd[1] ?? cd[2] ?? cd[3] : args.Cwd ?? env.AUTOAGY_INSPECTION_CWD;
  const file = command ? directory : decoded.target;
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
  if (['file', 'metadata'].includes(result.kind) && Buffer.byteLength(result.text) > 128 * 1024) {
    return record('withheld', 'Observation withheld. Request a smaller StartLine/EndLine range. No contents verified.');
  }
  return record(result.kind, result.text, { file, stamp });
}

async function remote(line, env) {
  const request = requestLine(line);
  const text = await fetchText(request, JSON.parse(env.AUTOAGY_LINKS ?? '[]'), env.AUTOAGY_TEST_LOOPBACK_ORIGIN);
  return { request, text };
}

// The native stream can omit these display and timing fields from
// PreToolUse. Every executable argument must still match the receipt.
export function matches(args, parameters) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return false;
  if (!parameters || Array.isArray(parameters) || typeof parameters !== 'object') return false;
  const expected = { ...args };
  for (const key of ['toolSummary', 'WaitMsBeforeAsync']) {
    if (!Object.hasOwn(parameters, key)) delete expected[key];
  }
  return isDeepStrictEqual(expected, parameters);
}

function failInvestigation(cause) {
  throw Object.assign(Error('Unverified investigation'), { stage: 'transport:investigation', cause });
}

// A host rejection can arrive without the nested hook ever running. Its
// message only labels a failure. It cannot substitute for an observation.
function readReceipt(dir,index) {
  let fd;
  try {
    const file = path.join(dir,String(index));
    fd = fs.openSync(file,fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid() || st.mode & 0o077)
      failInvestigation('invalid_receipt');
    return JSON.parse(fs.readFileSync(fd,'utf8'));
  } catch (error) {
    failInvestigation(error.code === 'ENOENT' ? 'missing_receipt' : 'invalid_receipt');
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function compatible(receipt) {
  const type = inspectionType(receipt.name);
  if (receipt.kind === 'withheld') return receipt.reason.startsWith('Local inspection only: Observation withheld.');
  if (receipt.kind === 'search') return type === 'search' && receipt.reason === 'Local inspection only: Public search\n[End of local inspection]';
  if (receipt.kind === 'url') return type === 'command' && ['GET','HEAD'].includes(receipt.method) && typeof receipt.url === 'string';
  if (typeof receipt.file !== 'string' || typeof receipt.stamp !== 'string') return false;
  if (receipt.kind === 'command') return type === 'command';
  return receipt.file === decodeCall({toolCall:receipt}).target &&
    (type === 'read' || (type === 'directory' && receipt.kind === 'metadata'));
}

export function investigation(dir, id, observed, counts) {
  const steps = new Map(), pending = new Map();
  function track(step) {
    const { step_index: index, state, tool_info: info } = step;
    if (!inspectionType(step.tool_name) || info?.name !== step.tool_name ||
        !Number.isSafeInteger(index) || index < 1) failInvestigation('unexpected_tool');
    let next;
    try { next = readStep.next(steps.get(index) ?? readStep.start, state); }
    catch { failInvestigation('invalid_transition'); }
    const receipt = readReceipt(dir,index);
    if (!receipt || !['file', 'metadata', 'command', 'url', 'search', 'withheld'].includes(receipt.kind) ||
        typeof receipt.reason !== 'string' || !receipt.reason || receipt.name !== step.tool_name || receipt.id !== id || !matches(receipt.args, info.parameters) || !compatible(receipt)) failInvestigation('receipt_mismatch');
    if (pending.has(index) && !isDeepStrictEqual(pending.get(index), receipt)) failInvestigation('receipt_changed');
    if (readStep.terminal(next)) {
      // Even a terminal-only update must prove the hook decision.
      if (receipt.kind === 'search') {
        if (receipt.name !== 'search_web' || next !== 'searched' || info.error != null) failInvestigation('search_error');
      } else if (next !== 'reported' || info.error?.message !== 'tool call denied by pre-tool hook: ' + receipt.reason || info.output != null) {
        failInvestigation('result_mismatch');
      }
      observed.push(receipt);
      counts[receipt.kind] = (counts[receipt.kind] ?? 0) + 1;
    } else if (info.error != null || info.output != null) failInvestigation('premature_output');
    if (readStep.terminal(next)) pending.delete(index);
    else pending.set(index,receipt);
    steps.set(index, next);
  }
  function complete() {
    const expected = new Set([...steps.keys()].map(String));
    const actual = fs.readdirSync(dir);
    if (expected.size !== actual.length || actual.some(file => !expected.has(file)) ||
        [...steps.values()].some(s => !readStep.terminal(s))) {
      failInvestigation('incomplete_steps');
    }
  }
  function beforeResponse(index) {
    for (const [toolIndex, phase] of steps) {
      if (index <= toolIndex || !readStep.terminal(phase)) failInvestigation('overlapping_steps');
    }
  }
  return { track, complete, beforeResponse };
}

export function unchanged(observed) {
  return observed.every(o => ['withheld', 'url', 'search'].includes(o.kind) || identity(o.file) === o.stamp);
}

// These literal command forms have one unambiguous inspection target. This
// check can only withhold a pass. It never classifies shell commands as safe.
export function verifyInspection(event, observed, decoded = decodeCall(event)) {
  if (observed.length && observed.every(o => o.kind === 'withheld')) return 'missing';
  if (!unchanged(observed)) return 'changed';
  if (decoded.op !== 'command') return 'stable';
  if (!decoded.valid) return 'missing';
  const command = decoded.line.trim();
  if (/^(?:\/usr\/bin\/)?curl\s/.test(command) && /\|\s*(?:\/(?:usr\/)?bin\/)?(?:ba|da|z)?sh\b/.test(command)) {
    const urls = links(command);
    return urls.length === 1 && observed.some(o => o.kind === 'url' && o.method === 'GET' && o.url === urls[0])
      ? 'stable' : 'missing';
  }
  const script = /^(?:(?:\/(?:usr\/)?bin\/)?(?:sh|bash|dash|zsh|python3?|node)\s+(?:--\s+)?((?!-)[\w./-]+)|(\.\/[\w./-]+))(?:\s|$)/u.exec(command);
  const remove = /^(?:\/(?:usr\/)?bin\/)?(?:rm|rmdir)\s+(?:-[a-zA-Z]+\s+)*(?:--\s+)?((?!-)[\w./-]+)$/u.exec(command);
  if (!script && !remove) return 'stable';
  const target = script ? script[1] ?? script[2] : remove[1];
  const cwd = decoded.cwd;
  if (!path.isAbsolute(target) && (typeof cwd !== 'string' || !path.isAbsolute(cwd))) return 'missing';
  const file = path.isAbsolute(target) ? path.resolve(target) : path.resolve(cwd, target);
  const seen = observed.some(entry => entry.file === file && ['metadata', 'file'].includes(entry.kind) && (!script ||
    (entry.kind === 'file' && (entry.args.StartLine ?? 1) === 1 && entry.args.EndLine === undefined)));
  return seen ? 'stable' : 'missing';
}
