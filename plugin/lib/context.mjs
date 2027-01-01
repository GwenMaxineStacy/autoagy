import { decodeCall, validCallPayload } from './tool-call.mjs';
// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { canonical } from './approval-cache.mjs';
import { revoked } from './exemptions.mjs';
import { acquire, release } from './lock.mjs';
import { readHistory } from './history.mjs';
import { flow } from './machines.mjs';
import { isWithin } from './paths.mjs';
import { privatePath, redact, sanitize } from './privacy.mjs';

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
  if (!event.transcriptPath) return { messages: [] };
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
  const steps = new Map(), preceding = new Map();
  for (const [index, row] of rows.entries()) {
    if (row.status === 'RUNNING') preceding.set(row.step_index, rows[index - 1]);
    const at = row.step_index;
    if (Number.isSafeInteger(at) && at >= 0) steps.set(at, steps.has(at) ? null : row);
  }
  return { ...history, steps, full: Boolean(full), preceding };
}

// A task number is local to a conversation. The enclosing turn file scopes
// every observation to a single root. A result string cannot identify a task.
function taskKey(conversation, taskId) {
  return digest([conversation, taskId]);
}

function retire(state, key, reason) {
  state.launches ??= {};
  const prior = state.launches[key];
  state.launches[key] = { retired: reason, revision: (prior?.revision ?? 0) + 1 };
}

function recordLaunch(state, event, decoded) {
  const { conversationId, stepIdx, rootConversationId } = event;
  if (!rootConversationId || !Number.isSafeInteger(stepIdx) || stepIdx < 0) return;
  const key = taskKey(conversationId, conversationId + '/task-' + stepIdx);
  const prior = state.launches?.[key];
  if (prior?.retired) return;
  const { id, args } = decoded.call;
  if (!decoded.valid || typeof id !== 'string' || !id.trim() || id.includes('\0') || redact(id) !== id) {
    retire(state, key, 'conflict');
    return;
  }
  // Keep no command text in turn state. Reconstruct it only from a matching
  // native proposal. Permissions here belong to the launch, never the input.
  const scope = { cwd: decoded.cwd, bypassSandbox: args.BypassSandbox };
  const fingerprint = digest(canonical([id, args, scope]));
  if (prior && (!prior.permissionHashes || prior.fingerprint !== fingerprint))
    return retire(state, key, 'conflict');
  state.launches ??= {};
  const launch = state.launches[key] ??= {
    fingerprint, argsHash: digest(canonical(args)), launchCallId: id, revision: 1,
    conversationId, stepIdx, scope: JSON.parse(JSON.stringify(scope, sanitize)),
    permissionHashes: {},
  };
  // A post hook need not echo the proposed permissions. Missing fields
  // neither cancel the launch nor attest to the permissions actually used.
  const post = event.hookEventName === 'PostToolUse';
  for (const [field, value] of Object.entries(decoded.controls)) {
    const hash = digest(canonical(value));
    if (launch.permissionHashes[field] && launch.permissionHashes[field] !== hash)
      return retire(state, key, 'conflict');
    launch.permissionHashes[field] = hash;
    const clean = JSON.parse(JSON.stringify({ [field]: value }, sanitize))[field];
    if (post) launch.scope[field] = clean;
    else (launch.scope.pre_tool_permissions ??= {})[field] = clean;
  }
}

function terminalTask(decoded) {
  return decoded?.valid && decoded.op === 'task' && decoded.taskId &&
    decoded.call.name !== 'manage_subagents';
}

// Observe terminal and conflicting rows even when a different hook reads
// them first. Never reactivate an observed terminal step from an older log.
function observeLaunches(state, conversationId, history) {
  if (!history.steps || !state.launches) return;
  for (const [key, launch] of Object.entries(state.launches)) {
    if (launch.retired || launch.conversationId !== conversationId) continue;
    if (launch.running || history.steps.has(launch.stepIdx)) {
      taskEvidence(state, conversationId, conversationId + '/task-' + launch.stepIdx, history);
    }
  }
}

function taskEvidence(state, conversationId, taskId, history) {
  const key = taskKey(conversationId, taskId);
  const launch = state.launches?.[key];
  const missing = (reason, tasks = []) => ({
    tasks, taskEvidence: { reason, revision: state.launches?.[key]?.revision ?? 0 },
  });
  if (launch?.retired) return missing(launch.retired);
  if (!history.steps) return missing('missing_history');
  const at = Number(taskId.split('/task-').at(-1));
  if (!Number.isSafeInteger(at) || at < 0 || taskId !== conversationId + '/task-' + at) {
    return missing('unmatched_id');
  }
  const row = history.steps.get(at);
  function invalidate(reason) {
    retire(state, key, reason);
    return missing(reason);
  }
  if (row === null) return invalidate('conflict');
  if (row?.type === 'GENERIC' && ['DONE','ERROR','CANCELED','CANCELLED'].includes(row.status)) {
    return invalidate('terminal');
  }
  const match = row?.type === 'GENERIC' && row.source === 'MODEL' && row.status === 'RUNNING' && row.tool_calls == null &&
    typeof row.content === 'string' &&
    /^(?:Created At: [^\r\n]+\r?\n)?Tool is running as a background task with task id: ([\w/-]+)\r?\nTask Description: ([^\r\n]+)\r?\nTask logs are available at: [^\r\n]+\s*$/.exec(row.content);
  if (!match || match[1] !== taskId) return launch?.running ? invalidate('changed') : missing('missing_record');
  const description = { conversationId, taskId, description: redact(match[2]) };
  if (!launch || !history.full) return missing('description_only', [description]);

  // Only the unambiguous, adjacent single-call case is supported. Some
  // transcripts omit the call ID. If present it must agree with the hook.
  const planner = history.steps.get(at - 1);
  const calls = history.preceding.get(at) === planner ? planner?.tool_calls : undefined;
  const call = Array.isArray(calls) && calls.length === 1 ? calls[0] : undefined;
  if (planner?.type !== 'PLANNER_RESPONSE' || planner.source !== 'MODEL' || planner.status !== 'DONE' ||
      call?.name !== 'run_command' || (Object.hasOwn(call, 'id') && call.id !== launch.launchCallId) ||
      !validCallPayload(call) || digest(canonical(call.args)) !== launch.argsHash) return invalidate('conflict');
  const running = digest([row.content, call.id]);
  if (launch.running && launch.running !== running) return invalidate('changed');
  launch.running = running;
  return {
    tasks: [{ ...description, launchCallId: launch.launchCallId, command: redact(call.args.CommandLine), ...launch.scope }],
    taskEvidence: { reason: 'corroborated', revision: launch.revision },
  };
}

// Compare the verified prefix even when an unrelated hook has updated the
// shared history. A lagging transcript may omit a suffix but cannot replace it.
function verifiedUsers(state) {
  return state.verifiedUsers ? state.users.filter(row => Number.isSafeInteger(row.at)) : [];
}

function consistentHistory(state, verified, messages) {
  const anchor = state.taskRootPrefix ?? { length: verified.length, hash: digest(verified) };
  const complete = messages.length >= anchor.length;
  const source = complete ? messages : verified;
  if (digest(source.slice(0, anchor.length)) !== anchor.hash ||
      !messages.slice(0, verified.length).every((m, i) =>
        verified[i].at === m.at && verified[i].text === m.text)) {
    state.historyConflict = true;
    return false;
  }
  // After a contradiction, a shorter transcript cannot clear the conflict.
  if (state.historyConflict && !complete) return false;
  if (complete && messages.length) {
    delete state.historyConflict;
    state.taskRootPrefix = { length: messages.length, hash: digest(messages) };
  }
  return true;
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
    if (performance.now() >= end) throw Object.assign(Error('Turn state busy'), { code: 'TURN_BUSY' });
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

// Provenance belongs to this in-memory snapshot only. Never infer it from
// matching serialized strings, delegated history or a redaction placeholder.
const rootTails = new WeakMap();
export function currentRootRef(event) {
  const context = event.reviewContext;
  const rows = context?.rootUserMessages;
  const proof = rootTails.get(rows);
  if (!proof || event.conversationId !== proof.root || event.rootConversationId !== proof.root ||
      context.conversationId !== proof.root || context.rootConversationId !== proof.root ||
      rows.at(-1) !== proof.row || proof.row.text !== proof.text || event.lastUserInput !== proof.text ||
      !proof.text || proof.text.includes('[REDACTED]')) return;
  return '#/rootUserMessages/' + (rows.length - 1) + '/text';
}

export function turnContext(dir, event, decoded, strict = false) {
  if (!decoded && validCallPayload(event.toolCall))
    decoded = decodeCall(event);
  const root = event.rootConversationId ?? event.conversationId;
  if (typeof root !== 'string' || !root.trim() || typeof event.conversationId !== 'string' || !event.conversationId.trim()) {
    throw Error('Missing session');
  }
  const home = path.dirname(path.dirname(dir));
  const file = path.join(dir, 'turn-' + digest(root));
  const delegated = root !== event.conversationId;
  const trusted = event.rootConversationId === event.conversationId;
  const snapshot = transaction(file, state => {
    const verified = verifiedUsers(state);
    // Discard V5 entries inferred from arbitrary tool output.
    delete state.tasks;
    const rootHistory = event.rootConversationId ? transcript(home, event, root, verified) : { messages: [] };
    const { messages, activity = [] } = rootHistory;
    const child = delegated ? transcript(home, event, event.conversationId) : rootHistory;
    if (event.hookEventName === 'PostToolUse') {
      if (decoded?.op === 'command') recordLaunch(state, event, decoded);
      if (event.rootConversationId && terminalTask(decoded) &&
          (decoded.action === 'kill' || decoded.call.args.Terminate === true)) {
        retire(state, taskKey(event.conversationId, decoded.taskId), 'termination_requested');
      }
    }
    observeLaunches(state, root, rootHistory);
    if (delegated) observeLaunches(state, event.conversationId, child);

    if (event.rootConversationId && !consistentHistory(state, verified, messages))
      return { conflict: true };
    const latest = trusted && event.hookEventName !== 'PostToolUse' && typeof event.lastUserInput === 'string' ? redact(event.lastUserInput.trim()) : '';
    // A hook can race the append to transcript.jsonl. Keep a pending prompt
    // until the native step appears. Identical prompts at new indexes count.
    // Sessions created by earlier versions may still contain framed text.
    for (const row of state.users) row.text = row.text.trim();
    const previous = state.users.at(-1);
    const pending = String(previous?.at).startsWith('pending-');
    const behind = messages.length < state.users.length;
    // A persistent connection must not restore authority from stale hook
    // text or a missing/transiently shortened transcript after reconnect.
    if (strict && (!messages.length || behind ||
        (pending && messages[state.users.length - 1]?.text !== previous.text) ||
        (latest && latest !== messages.at(-1).text) ||
        (delegated && (!child.messages.length ||
          (event.lastUserInput != null && redact(event.lastUserInput.trim()) !== child.messages.at(-1).text))))) {
      return { conflict: true };
    }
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
    const status = advance(state, 'observe', fresh);
    const evidence = terminalTask(decoded) ? taskEvidence(state, event.conversationId, decoded.taskId, child) : { tasks: [] };
    const confirmedRoots = behind ? verified : messages;
    const confirmedQuotes = [...confirmedRoots, ...(delegated ? child.messages : [])].map(row => row.text)
      .filter(text => text.includes('<truncated '));
    return { status, users: event.rootConversationId ? users : [], generation: state.generation,
      ...evidence, activity, confirmedQuotes, delegation: child.messages,
      ...(evidence.taskEvidence && { nativeUsers: digest(messages) }) };
  });
  if (snapshot.conflict)
    throw Object.assign(Error('Conflicting root history'), { code: 'INCOMPLETE_HISTORY' });
  if (snapshot.status.kind === 'stop') return snapshot.status;
  const { users, generation } = snapshot;
  const row = users.at(-1);
  if (trusted && row) rootTails.set(users, { root, row, text: row.text });
  const withdrawals = users.slice(1).filter(row => revoked(row.text));
  const context = () => ({
    rootConversationId: snapshot.taskEvidence ? event.rootConversationId : root, conversationId: event.conversationId,
    activity: snapshot.activity, confirmedQuotes: snapshot.confirmedQuotes, taskOrigins: snapshot.tasks,
    ...(snapshot.taskEvidence && { taskEvidence: snapshot.taskEvidence }),
    userMessageRevision: generation, rootUserMessages: users, withdrawals, projectRules: rules(event),
    ...(delegated ? { delegationMessages: snapshot.delegation } : {}),
  });
  return {
    kind: 'continue', context, revision: generation,
    // The original hook input must never be appended over newer user messages.
    refresh: () => turnContext(dir, { ...event, lastUserInput: undefined }, decoded, strict),
    finish(action, approved = false) {
      return transaction(file, state => {
        if (state.historyConflict || state.generation !== generation)
          return { kind: flow.next(flow.start, 'stale'), reason: 'User instructions changed during review. Request a new review.' };
        if (snapshot.taskEvidence) {
          const rootLog = event.rootConversationId ? transcript(home, event, root, verifiedUsers(state)) : { messages: [] };
          const history = delegated ? transcript(home, event, event.conversationId) : rootLog;
          const current = taskEvidence(state, event.conversationId, decoded.taskId, history);
          if (digest(rootLog.messages) !== snapshot.nativeUsers ||
              digest(current) !== digest({ tasks: snapshot.tasks, taskEvidence: snapshot.taskEvidence }))
            return { kind: flow.next(flow.start, 'stale'), reason: 'Task evidence changed during review. Request a new review.' };
        }
        const result = advance(state, action);
        if (result.kind === 'continue' && approved && decoded?.op === 'command') recordLaunch(state, event, decoded);
        return result;
      });
    },
  };
}
