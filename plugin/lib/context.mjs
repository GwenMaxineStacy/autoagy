// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { revoked } from './exemptions.mjs';
import { acquire, release } from './lock.mjs';
import { readHistory } from './history.mjs';
import { flow } from './machines.mjs';
import { isWithin } from './paths.mjs';
import { privatePath, redact } from './privacy.mjs';

const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function read(file, privateFile = false) {
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!st) return '';
  if (!st.isFile() || st.nlink !== 1 || fs.realpathSync(file) !== file ||
      (privateFile && st.uid !== process.getuid())) throw Error('Unsafe context source');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try { return fs.readFileSync(fd, 'utf8'); }
  finally { fs.closeSync(fd); }
}

function transcript(home, event, id, previous = []) {
  const tasks = [];
  if (!event.transcriptPath) return { messages: [], tasks };
  const file = event.transcriptPath.replace(/^~\//, () => home + '/');
  const brain = ['antigravity-cli', 'antigravity', 'antigravity-ide'].map(app => path.join(home, '.gemini', app, 'brain'))
    .find(base => file === path.join(base, event.conversationId, '.system_generated/logs', path.basename(file)));
  if (!brain || ![id, event.conversationId].every(x => /^[\w-]+$/.test(x)) ||
      !/^transcript(?:_full)?\.jsonl$/.test(path.basename(file))) throw Error('Unexpected transcript');
  const logs = path.join(brain, id, '.system_generated/logs');
  const full = read(path.join(logs, 'transcript_full.jsonl'), true);
  const source = full || read(path.join(logs, 'transcript.jsonl'), true);
  let rows;
  try { rows = source.split('\n').filter(line => line.trim()).map(line => JSON.parse(line)); }
  catch { throw Object.assign(Error('Unreadable history'), { code: 'INCOMPLETE_HISTORY' }); }
  const history = readHistory(rows, id, { full: Boolean(full), previous });
  for (const row of rows) {
    if (typeof row.content !== 'string') continue;
    // AGY 1.6.7 may return only the final exit status to the tool hook.
    // Accept the native RUNNING envelope, never arbitrary command output.
    if (row.type === 'GENERIC' && row.source === 'MODEL' && row.status === 'RUNNING' &&
        Number.isSafeInteger(row.step_index) && row.step_index >= 0) {
      const taskId = id + '/task-' + row.step_index;
      const match = /^(?:Created At: [^\r\n]+\r?\n)?Tool is running as a background task with task id: ([\w/-]+)\r?\nTask Description: ([^\r\n]+)\r?\nTask logs are available at: /.exec(row.content);
      if (match && match[1] === taskId) tasks.push({ taskId, conversationId: id, command: redact(match[2]) });
    }
  }
  return { ...history, tasks };
}

function rules(event) {
  const roots = (event.workspacePaths ?? []).map(p => {
    if (!path.isAbsolute(p)) throw Error('Missing project root');
    return path.resolve(p);
  });
  const paths = new Set(roots);
  if (path.isAbsolute(event.cwd ?? '')) {
    for (let p = path.resolve(event.cwd); !paths.has(p) && path.dirname(p) !== p; p = path.dirname(p)) {
      paths.add(p);
      if (!roots.some(root => isWithin(p, root))) break;
    }
  }
  const seen = new Set(), files = [];
  for (const p of paths) {
    const owner = roots.filter(root => isWithin(p, root)).sort((a, b) => b.length - a.length)[0];
    for (const name of ['AGENTS.md', 'GEMINI.md']) {
      const file = path.join(p, name);
      try {
        // Resolve project aliases only. State and transcript reads still
        // use the original path and reject all indirection.
        const target = fs.realpathSync(file);
        if (seen.has(target) || privatePath(target)) continue;
        if (target !== file && (!owner || !isWithin(target, fs.realpathSync(owner)))) continue;
        const content = read(target);
        if (!content) continue;
        const clean = redact(content);
        if (target !== file && clean !== content) continue;
        seen.add(target);
        files.push({ file, content: clean });
      } catch {
        // A missing, broken, inaccessible or non-regular rule contributes no evidence.
      }
    }
  }
  return files;
}

// Keep one short transaction per observation or completed review. The model
// runs outside the lock. A late result can never reopen a stopped or newer turn.
function transaction(file, fn) {
  const lock = file + '.lock';
  const temp = file + '-' + randomUUID();
  const end = performance.now() + 2000;
  let owner;
  while (!owner) {
    try { owner = acquire(lock); }
    catch (error) {
      if (!['EEXIST', 'ENOTEMPTY', 'ENOENT'].includes(error.code)) throw error;
    }
    if (owner) break;
    if (performance.now() >= end) throw Error('Turn state busy');
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
  }
  try {
    const saved = read(file, true);
    const state = saved ? JSON.parse(saved) : { users: [], window: [], stopped: false, generation: 0 };
    const result = fn(state);
    const next = JSON.stringify(state);
    if (next !== saved) {
      fs.writeFileSync(temp, next, { flag: 'wx', mode: 0o600 });
      fs.renameSync(temp, file);
    }
    return result;
  } finally {
    try { fs.rmSync(temp, { force: true }); }
    finally { release(lock, owner); }
  }
}

function advance(state, action, fresh = false) {
  const wasStopped = Boolean(state.stopped);
  let phase = flow.next(flow.start, fresh ? 'fresh' : state.stopped ? 'interrupted' : 'same');
  if (phase === 'active') phase = flow.next(phase, action);
  if (phase === 'count') {
    state.window = [...state.window, action === 'denial'].slice(-50);
    const consecutive = state.window.length - 1 - state.window.lastIndexOf(false);
    const recent = state.window.filter(Boolean).length;
    state.stopped = consecutive >= 3 || recent >= 10;
    phase = flow.next(phase, state.stopped ? 'limit' : 'below');
  }
  if (phase !== 'stop') return { kind: phase };
  const consecutive = state.window.length - 1 - state.window.lastIndexOf(false);
  return {
    kind: phase,
    newlyStopped: !wasStopped && Boolean(state.stopped),
    consecutiveDenials: consecutive,
    reason: 'Automatic review stopped this turn after ' +
      (consecutive >= 3 ? '3 consecutive policy denials.' : '10 policy denials in the last 50 reviews.') +
      ' Stop and wait for a new user message.',
  };
}

// The root revision distinguishes repeated instructions. Persisting a pending
// message only replaces its temporary step ID. Activity and quote provenance
// remain available to the reviewer but do not change the grant.
export function authorizationSnapshot(context, event) {
  const { activity, confirmedQuotes, rootUserMessages, withdrawals, ...binding } = context;
  return digest({
    ...binding,
    rootUserMessages: rootUserMessages.map(row => row.text),
    withdrawals: withdrawals.map(row => row.text),
    mode: event.mode, permissionMode: event.permissionMode, sandbox: event.sandbox,
    sandboxPermissions: event.sandboxPermissions ?? event.sandbox_permissions,
    additionalPermissions: event.additionalPermissions ?? event.additional_permissions,
    escalation: event.escalation, retryReason: event.retryReason,
  });
}

// A worker can see its first explicit root message while review is in flight.
// Check every newly arrived message, including that first one.
export function canRefreshAuthorization(previous, next) {
  const prior = previous.rootUserMessages;
  const fresh = next.rootUserMessages;
  return fresh.length >= prior.length &&
    prior.every((row, i) => row.text === fresh[i].text) &&
    !fresh.slice(prior.length).some(row => revoked(row.text));
}

export function turnContext(dir, event) {
  const root = event.rootConversationId ?? event.conversationId;
  if (typeof root !== 'string' || !root.trim() || typeof event.conversationId !== 'string' || !event.conversationId.trim()) {
    throw Error('Missing session');
  }
  const home = path.dirname(path.dirname(dir));
  const file = path.join(dir, 'turn-' + digest(root));
  const delegated = root !== event.conversationId;
  const trusted = event.rootConversationId === event.conversationId;
  const snapshot = transaction(file, state => {
    const verified = state.verifiedUsers ? state.users.filter(row => Number.isSafeInteger(row.at)) : [];
    const { messages, tasks: running, activity = [] } = event.rootConversationId
      ? transcript(home, event, root, verified) : { messages: [], tasks: [] };
    const child = delegated ? transcript(home, event, event.conversationId) : { messages: [], tasks: [] };
    if (running.length || child.tasks.length) {
      // Explicit PostToolUse metadata wins over transcript descriptions.
      const origins = new Map([...running, ...child.tasks, ...(state.tasks ?? [])].map(t => [t.taskId, t]));
      state.tasks = [...origins.values()];
    }
    const latest = trusted && event.hookEventName !== 'PostToolUse' && typeof event.lastUserInput === 'string' ? redact(event.lastUserInput.trim()) : '';
    // A hook can race the append to transcript.jsonl. Keep a pending prompt
    // until the native step appears. Identical prompts at new indexes count.
    // Sessions created by earlier versions may still contain framed text.
    for (const row of state.users) row.text = row.text.trim();
    const previous = state.users.at(-1);
    const pending = String(previous?.at).startsWith('pending-');
    const behind = messages.length < state.users.length;
    const users = messages.length && !behind ? [...messages] : [...state.users];
    if (latest && users.at(-1)?.text !== latest) {
      users.push({ at: 'pending-' + users.length, text: latest });
    }
    const current = users.at(-1);
    const fresh = users.length > state.users.length || (current && (pending
      ? current.text !== previous.text
      : current.text !== previous.text || current.at !== previous.at));
    if (fresh) {
      state.window = [];
      state.stopped = false;
      state.generation += Math.max(1, users.length - state.users.length);
    }
    state.users = users;
    if (!behind && messages.length) state.verifiedUsers = true;
    if (event.hookEventName === 'PostToolUse' && event.toolCall?.name === 'run_command') {
      const task = /(?:task[_ ]?id|command[_ ]?id)[\s\x22\x27\x60:=]+([\w.-]+(?:\/[\w.-]+)*)/i.exec(event.result ?? '');
      if (task && typeof event.toolCall.args?.CommandLine === 'string') {
        const item = { taskId: task[1].replace(/\.+$/, ''), conversationId: event.conversationId, command: redact(event.toolCall.args.CommandLine) };
        state.tasks = [...(state.tasks ?? []).filter(t => t.taskId !== item.taskId), item];
      }
    }
    const status = advance(state, 'observe', fresh);
    const args = event.toolCall?.args;
    const taskId = args?.TaskId ?? args?.TaskID ?? args?.CommandId;
    const tasks = event.toolCall?.name === 'manage_task'
      ? (state.tasks ?? []).filter(t => t.taskId === String(taskId)) : [];
    const confirmedRoots = behind ? verified : messages;
    const confirmedQuotes = [...confirmedRoots, ...child.messages].map(row => row.text)
      .filter(text => text.includes('<truncated '));
    return { status, users, generation: state.generation, tasks, activity, confirmedQuotes, delegation: child.messages };
  });
  if (snapshot.status.kind === 'stop') return snapshot.status;
  const { users, generation } = snapshot;
  const withdrawals = users.slice(1).filter(row => revoked(row.text));
  const context = () => ({
    rootConversationId: root, conversationId: event.conversationId,
    activity: snapshot.activity, confirmedQuotes: snapshot.confirmedQuotes, taskOrigins: snapshot.tasks,
    userMessageRevision: generation, rootUserMessages: users, withdrawals, projectRules: rules(event),
    ...(delegated ? { delegationMessages: snapshot.delegation } : {}),
  });
  return {
    kind: 'continue', context, revision: generation,
    // The original hook input must never be appended over newer user messages.
    refresh: () => turnContext(dir, { ...event, lastUserInput: undefined }),
    finish(action) {
      return transaction(file, state => state.generation !== generation
        ? { kind: flow.next(flow.start, 'stale'), reason: 'User instructions changed during review. Request a new review.' }
        : advance(state, action));
    },
  };
}
