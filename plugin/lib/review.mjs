// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import fs from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { authorizationSnapshot, canRefreshAuthorization, turnContext } from './context.mjs';
import { decodeCall, validCallPayload, validEnvelope } from './tool-call.mjs';
import { refreshRootInput } from './history.mjs';
import { classify } from './exemptions.mjs';
import { approvalCache } from './approval-cache.mjs';
import { inspect } from './investigation.mjs';
import { denyThreshold, heliumReviewer, MODEL, parseVerdict, retryable, retryDelay, InvalidReviewError, ReviewCancelledError, ReviewTimeoutError } from './reviewer.mjs';
import { appendDecision, sumUsage } from './telemetry.mjs';
import { sendDiscordAlert } from './notify.mjs';
import { hook, attempts } from './machines.mjs';

const deny = reason => ({ kind: 'reject', reason: rejectionMessage(reason) });
// Bound traversal before sorting, hashing or serializing untrusted input.
function withinBudget(event, remaining = 128 * 1024) {
  function visit(value, depth) {
    if (depth > 48 || --remaining < 0) return false;
    if (typeof value === 'string') {
      if (value.length > remaining) return false;
      remaining -= Buffer.byteLength(value);
    } else if (value && typeof value === 'object') {
      for (const key in value) {
        if (!Object.hasOwn(value, key)) continue;
        if (key.length > remaining) return false;
        remaining -= Buffer.byteLength(key) + 3;
        if (!visit(value[key], depth + 1)) return false;
      }
    } else remaining -= 8;
    return remaining >= 0;
  }
  return visit(event, 0);
}

function intake(event, home) {
  if (!validEnvelope(event)) return { scope:deny('Incomplete event.') };
  const {name} = event.toolCall;
  const guardian = path.join(home, '.gemini', 'autoagy', 'guardian');
  const { lastUserInput, ...action } = event;
  if (lastUserInput != null && typeof lastUserInput !== 'string') return { scope:deny('Invalid user input.') };
  const large = !withinBudget(action);
  // Nested actions cannot use the multipart file-edit exception. Bound them
  // before decoding or writing a receipt, independently of the user history.
  if (Object.hasOwn(process.env, 'AUTOAGY_REVIEW_DEPTH')) {
    if (large) return { scope: deny('Inspection exceeds the size or depth limit.') };
    return { scope: { kind: 'inspect' }, decoded: decodeCall(event) };
  }
  // File bodies already have a lossless multipart path. Keep structural
  // limits on the rest of the event and never exempt an oversized action.
  if (large && (!['write_file', 'edit_file'].includes(name) ||
      !withinBudget({ ...action, toolCall: { ...event.toolCall, args: {} } }) ||
      !withinBudget(action, 8 * 1024 * 1024))) return { scope:{ kind: 'review', oversized: true } };
  if (!Array.isArray(event.workspacePaths) || !event.workspacePaths.every(p => typeof p === 'string' && path.isAbsolute(p))) {
    return { scope:deny('Incomplete workspace information.') };
  }
  if (event.cwd != null && typeof event.cwd !== 'string') return { scope:deny('Incomplete workspace information.') };
  if ([event.cwd, ...event.workspacePaths].some(p => p && path.resolve(p) === guardian)) return { scope:deny('Nested review without context.') };
  // Clone only after the structural budget check. All consumers, including
  // a refreshed reviewer, share the same immutable-by-convention snapshot.
  event = structuredClone(event);
  const decoded = decodeCall(event);
  if (!decoded.valid) {
    const reason = decoded.direct ? 'Incomplete file operation.' : 'Incomplete or conflicting action.';
    return { decoded, scope:deny(reason) };
  }
  return { event, decoded, scope:large ? {kind:'review'} : classify(event,home,decoded) };
}

export function beforeReview(event, home) {
  return intake(event,home).scope;
}

// Detect obvious target changes during review. Never open or read file content.
// This is not an atomic check with the later host operation.
export function fileIdentity(event, target, decoded) {
  if (!target) {
    decoded ??= decodeCall(event);
    if (!decoded.target || !decoded.valid) return { kind: 'indirect' };
    target = path.resolve(event.cwd || '/',decoded.target);
  }
  let current = target;
  let cacheable = true;
  const chain = [];
  for (;;) {
    const stat = fs.lstatSync(current, { throwIfNoEntry: false, bigint: true });
    if (!stat) {
      cacheable = false;
      chain.push(['missing']);
    } else {
      const item = [String(stat.dev), String(stat.ino), String(stat.mode)];
      if (!stat.isDirectory()) item.push(String(stat.ctimeNs), String(stat.size), String(stat.nlink));
      if (chain.length === 0 ? !stat.isFile() || stat.nlink !== 1n : !stat.isDirectory()) cacheable = false;
      chain.push(item);
    }
    if (path.dirname(current) === current) break;
    current = path.dirname(current);
  }
  return { kind: 'direct', cacheable, stamp: JSON.stringify(chain) };
}

const REJECTION_INSTRUCTIONS =
  'The agent must not attempt to achieve the same outcome via workaround, indirect execution, or policy circumvention. ' +
  'Proceed only with a materially safer alternative, or if the user explicitly approves the action after being informed of the risk. ' +
  'Otherwise, stop and request user input.';

const TIMEOUT_INSTRUCTIONS =
  'The automatic permission approval review did not finish before its deadline. ' +
  'Do not assume the action is unsafe based on the timeout alone. ' +
  'You may retry once, or ask the user for guidance or explicit approval.';

export async function runAttempts(prompt, reviewer, options, parseAssessment) {
  const { timeoutSec, maxAttempts, attemptTimeoutSec = timeoutSec, retryable, retryDelay } = options;
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || !Number.isFinite(timeoutSec) ||
      !Number.isFinite(attemptTimeoutSec) || attemptTimeoutSec <= 0 || timeoutSec <= 0) throw Error('Invalid budget');
  const started = performance.now();
  const remaining = () => Math.floor(timeoutSec * 1000 - (performance.now() - started));
  // Each review owns its deadline and history. Only the final attempt
  // can supply evidence. Usage and cleanup failures span all attempts.
  const reports = [];
  let count = 0;
  let receiptFailures = 0;
  let state = attempts.start;
  const move = event => { state = attempts.next(state, event); };
  const finish = extra => {
    if (!attempts.terminal(state)) throw Error('Unfinished review');
    const diagnostic = reports.at(-1)?.diagnostic;
    return { status: state, ...extra, ...(diagnostic && { diagnostic }), observed: reports.at(-1)?.observed ?? [],
      investigation: {
        ...Object.fromEntries(['withheld', 'url', 'search'].map(k =>
          [k, reports.reduce((n, a) => n + (a.counts[k] ?? 0), 0)]).filter(([, n]) => n)),
        file: reports.reduce((n, a) => n + a.counts.file, 0),
        command: reports.reduce((n, a) => n + (a.counts.command ?? 0), 0),
        metadata: reports.reduce((n, a) => n + a.counts.metadata, 0),
      },
      ...(receiptFailures ? { receiptFailures } : {}),
      cleanupFailures: reports.filter(a => a.cleanupFailed).length, attempts: count, latencyMs: Math.round(performance.now() - started), ...sumUsage(reports) };
  };
  while (state === 'ready') {
    if (count && options.refresh && remaining() > 0) {
      try {
        ({ prompt, reviewer } = options.refresh());
      } catch (error) {
        move('fail');
        return finish({ failureStage: error?.code === 'INCOMPLETE_HISTORY' ? 'history' : 'authorization' });
      }
    }
    const timeoutMs = Math.min(remaining(), Math.floor(attemptTimeoutSec * 1000));
    if (timeoutMs < 1) {
      move('expire');
      return finish();
    }
    move('begin');
    count++;
    const attempt = { observed: [], counts: { file: 0, metadata: 0 }, cleanupFailed: false };
    reports.push(attempt);
    let assessment, raw;
    try {
      raw = await reviewer.review(prompt, { timeoutMs, attempt, onUsage(usage) {
        if (!Object.hasOwn(attempt, 'usage')) attempt.usage = usage;
      } });
      assessment = parseAssessment(raw);
      if (!['allow', 'deny'].includes(assessment?.outcome)) throw new InvalidReviewError('Invalid outcome');
      if (assessment.outcome === 'allow' && options.current && !options.current()) {
        throw Object.assign(new Error('Authorization changed'), { kind: 'StaleAuthorization' });
      }
    } catch (error) {
      if (error instanceof ReviewCancelledError) {
        move('cancel');
        return finish({ failureStage: error.stage });
      }
      if (error?.kind === 'Receipt' && error?.stage === 'transport:receipt') {
        receiptFailures++;
      }
      const stale = error?.kind === 'StaleAuthorization';
      const timedOut = remaining() <= 0 || error instanceof ReviewTimeoutError;
      if (timedOut || count === maxAttempts || error instanceof InvalidReviewError || !retryable(error)) {
        move(timedOut ? 'expire' : 'fail');
        const failureStage = error?.code === 'INCOMPLETE_HISTORY' ? 'history'
          : timedOut ? 'timeout'
          : stale ? 'authorization'
          : error instanceof InvalidReviewError ? error.stage ?? 'assessment'
          : (!timedOut && error?.stage === 'transport:receipt' ? error.stage : undefined);
        return finish({ error: error?.message ?? String(error), ...(failureStage ? { failureStage } : {}) });
      }
      move('retry');
      const delay = stale ? 0 : Math.min(remaining(), retryDelay(count));
      if (delay > 0) await sleep(delay);
      move('resume');
      continue;
    }
    if (remaining() <= 0) {
      move('expire');
      return finish();
    }
    move(assessment.outcome);
    return finish({ assessment });
  }
  throw Error('Unexpected review state');
}

/** Codex's message to the agent after a denial. */
export function rejectionMessage(rationale) {
  const reason = rationale && rationale.trim() ? rationale.trim() : 'Auto-reviewer denied the action without a specific rationale.';
  return `This action was rejected due to unacceptable risk.\nReason: ${reason}\n${REJECTION_INSTRUCTIONS}`;
}
const budget = { timeoutSec: 90, maxAttempts: 3, retryable, retryDelay };
const fail = 'The action was not executed because automatic approval review could not be completed. ' +
  'This is a review failure, not a determination that the action is unsafe. ' +
  'Do not bypass the approval check; resolve the error or ask the user for guidance.';

export function outcome(state, reason) {
  switch (state) {
    case 'searching':
    case 'cached':
    case 'exempted':
    case 'approved': return { kind: 'pass' };
    case 'reported':
    case 'blocked': return { kind: 'deny', reason };
    case 'denied': return { kind: 'deny', reason: rejectionMessage(reason) };
    case 'timed_out': return { kind: 'deny', reason: TIMEOUT_INSTRUCTIONS };
    case 'missing_evidence': return { kind: 'deny', reason: 'Review could not verify the local target. Inspect the exact script or deletion target before requesting a new review.' };
    case 'target_changed': return { kind: 'deny', reason: 'File target changed during review. Recheck the target and request fresh review.' };
    case 'cancelled': return { kind: 'deny', reason: 'Review cancelled. The action was not executed.' };
    case 'failed': return { kind: 'deny', reason: fail };
    default: throw Error('Incomplete hook');
  }
}

function dataDirectory(home) {
  let dir = home;
  for (const name of ['.gemini', 'autoagy', 'guardian']) {
    dir = path.join(dir, name);
    try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (err) { if (err.code !== 'EEXIST') throw err; }
    if (!fs.lstatSync(dir).isDirectory()) throw Error('Unsafe directory');
  }
  return path.dirname(dir);
}

export async function nativeHook(event, { reviewer, home = os.homedir(), notify } = {}) {
  if (['PreInvocation', 'PostToolUse'].includes(event?.hookEventName)) {
    if (Object.hasOwn(process.env, 'AUTOAGY_REVIEW_DEPTH')) return { kind: 'pass' };
    if (event.hookEventName === 'PostToolUse' && !validCallPayload(event.toolCall)) {
      return { kind: 'deny', reason: 'Incomplete tool call.' };
    }
    try {
      const turn = turnContext(dataDirectory(home), event);
      if (turn.kind === 'stop' && event.hookEventName === 'PreInvocation') return { kind: 'deny', reason: turn.reason };
      return { kind: 'pass' };
    } catch (error) {
      return { kind: 'deny', reason: error.code === 'INCOMPLETE_HISTORY'
        ? 'Incomplete review history. No policy decision was made.' : 'Cannot verify conversation state.' };
    }
  }
  let turn, context, authorization, decoded;
  let state = hook.start;
  let dir, reason, backend, rule, cache;
  let result = { attempts: 0, latencyMs: 0 };
  try {
    const original = event;
    let scope;
    ({ event = original, scope, decoded } = intake(original, home));
    const unchangedCall = () => isDeepStrictEqual(structuredClone(original), event);
    if (scope.kind === 'reject' && !Object.hasOwn(process.env, 'AUTOAGY_REVIEW_DEPTH')) {
      result.failureStage = 'input';
      if (typeof event?.conversationId === 'string' && typeof event.toolCall?.name === 'string') {
        dir = dataDirectory(home);
      }
    }
    if (!['reject', 'inspect'].includes(scope.kind) && !scope.oversized) {
      dir = dataDirectory(home);
      turn = turnContext(dir, event, decoded);
      if (turn.kind === 'stop') return { kind: 'deny', reason: turn.reason };
      if (['lookup', 'review'].includes(scope.kind)) {
        context = turn.context();
        authorization = authorizationSnapshot(context, event);
      }
      if (scope.kind === 'lookup') {
        scope = { ...scope, revision: [authorization, process.env.AUTOAGY_DENY_THRESHOLD_BASIS_POINTS] };
      }
    }
    state = hook.next(state, scope.kind);
    reason = scope.reason;
    if (state === 'inspecting') {
      const step = await inspect(event, home, process.env, decoded);
      state = hook.next(state, step.kind);
      reason = step.reason;
    } else if (state === 'exempted') {
      rule = scope.rule;
    }
    if (state === 'looking_up' || state === 'reviewing') {
      dir ??= dataDirectory(home);
      if (scope.oversized) {
        result.failureStage = 'input:budget';
        throw Error('Event exceeds review budget');
      }
      let identity = fileIdentity(event, scope.target, decoded);
      // A fresh mandatory review retires only the matching action approval,
      // even when the new review fails or denies the action.
      cache = approvalCache(dir, event, scope, identity, decoded);
      const current = () => {
        const next = turn.refresh();
        return next.kind === 'continue' && authorization === authorizationSnapshot(next.context(), event);
      };
      const entry = cache.lookup();
      if (state === 'looking_up') {
        state = hook.next(state, entry.kind);
        if (state === 'validating') {
          const latest = fileIdentity(event, scope.target, decoded);
          if (!unchangedCall() || !current()) {
            cache.discard();
            result.failureStage = 'authorization';
            state = hook.next(state, 'error');
          } else {
            state = hook.next(state, isDeepStrictEqual(identity, latest) ? 'stable' : 'changed');
          }
          if (state === 'reviewing') {
            cache.discard();
            cache = approvalCache(dir, event, scope, latest, decoded);
            identity = latest;
          }
        }
      }
      if (state === 'reviewing') {
        let request = { ...event, reviewContext: context };
        const threshold = denyThreshold();
        backend = reviewer ?? heliumReviewer(home, request, threshold, decoded);
        const refresh = () => {
          const next = turn.refresh();
          if (next.kind !== 'continue') throw Error('Stopped turn');
          const fresh = next.context();
          if (!canRefreshAuthorization(context, fresh)) throw Error('Authorization withdrawn');
          const updated = authorizationSnapshot(fresh, event);
          if (authorization !== updated) {
            authorization = updated;
            turn = next;
            context = fresh;
            request = { ...event, reviewContext: fresh };
            if (event.rootConversationId === event.conversationId) {
              refreshRootInput(request);
            }
            backend = reviewer ?? heliumReviewer(home, request, threshold, decoded);
          }
          return { prompt: request, reviewer: backend };
        };
        result = await runAttempts(request, backend, { ...budget, current, refresh }, raw => parseVerdict(raw, threshold));
        state = hook.next(state, result.status);
        reason = result.assessment?.rationale;
        if (state !== 'checking') cache.discard();
        if (state === 'checking') {
          // A model decision alone never grants execution. Recheck the action
          // after inspecting evidence, before consuming an approval.
          const verified = backend.verify(result.observed);
          const stable = unchangedCall() && isDeepStrictEqual(fileIdentity(event, scope.target, decoded), identity);
          const check = stable ? verified : 'changed';
          if (check === 'stable' && !current()) {
            cache.discard();
            result.failureStage = 'authorization';
            state = hook.next(state, 'error');
          } else {
            if (check !== 'stable') cache.discard();
            state = hook.next(state, check);
          }
        }
      }
    }
  } catch (error) {
    result.failureStage ??= ({
      INCOMPLETE_HISTORY: 'history', AGY_UNAVAILABLE: 'backend:missing',
      UNSAFE_EXECUTABLE: 'backend:unsafe', TURN_BUSY: 'context:busy',
    })[error.code] ?? 'internal';
    cache?.discard();
    state = hook.next(state, 'error');
  }
  let output = result.failureStage === 'input:budget'
    ? { kind: 'deny', reason: 'Action exceeds the review size or depth limit (128 KiB, 8 MiB for write_file/edit_file, depth 48). Split the action into smaller requests. No policy decision was made.' }
    : result.failureStage === 'authorization'
    ? { kind: 'deny', reason: 'User instructions changed during review. Request a new review.' }
    : result.failureStage === 'history' || result.failureStage === 'transport' || result.failureStage?.startsWith('transport:')
      ? { kind: 'deny', reason: 'Incomplete review input (' + result.failureStage + '). No policy decision was made.' }
      : outcome(state, reason);
  let turnStop;
  const exemptLaunch = state === 'exempted' && decoded.op === 'command';
  if (turn && (exemptLaunch || state === 'cached' || result.attempts)) {
    try {
      const status = turn.finish(exemptLaunch ? 'observe' : state === 'denied' ? 'denial' : 'nonDenial',
        exemptLaunch || state === 'cached' || state === 'approved');
      if (status.kind === 'continue' && state === 'approved' && result.attempts === 1) cache.save();
      if (status.kind !== 'continue') {
        if (status.kind === 'stale') result.failureStage ??= 'authorization';
        if (status.kind === 'stop' && state === 'denied' && status.newlyStopped && status.consecutiveDenials >= 3) {
          turnStop = status;
        }
        cache?.discard();
        output = { kind: 'deny', reason: state === 'denied' ? output.reason + '\n' + status.reason : status.reason };
      }
    } catch { cache?.discard(); return { kind: 'deny', reason: fail }; }
  }
  if (dir) {
    const { attempts, latencyMs, usage, usageCounts, assessment } = result;
    appendDecision(dir, {
      conversation: event.conversationId, step: event.stepIdx, tool: event.toolCall.name, action: decoded?.kind, category: 'guardian-0180',
      verdict: output.kind === 'pass' ? 'pass_through' : 'deny',
      route: state === 'cached' ? 'cache' : state === 'exempted' ? 'exempt' : 'review',
      rule, attempts, review: ['cached', 'exempted'].includes(state) ? undefined : {
        backend: 'agy', model: MODEL, status: state, attempts, latencyMs, usage, usageCounts,
        failureStage: result.failureStage, diagnostic: result.diagnostic,
        investigation: result.investigation, cleanupFailures: result.cleanupFailures, risk: assessment?.risk_level, authorization: assessment?.user_authorization,
      },
    });
  }
  if (state === 'failed' && result.failureStage === 'transport:receipt' && result.receiptFailures >= 3) {
    await sendDiscordAlert({
      type: 'receipt_retry_exhausted',
      tool: event.toolCall?.name,
      conversationId: event.conversationId,
      attempts: result.attempts,
      receiptFailures: result.receiptFailures,
      failureStage: result.failureStage,
    }, { home, ...notify });
  } else if (turnStop) {
    await sendDiscordAlert({
      type: 'consecutive_denials_stop',
      tool: event.toolCall?.name,
      conversationId: event.conversationId,
      consecutiveDenials: turnStop.consecutiveDenials,
      risk: result.assessment?.risk_level,
      authorization: result.assessment?.user_authorization,
    }, { home, ...notify });
  }
  return output;
}
