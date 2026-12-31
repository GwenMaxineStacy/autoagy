// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
// Adapted from openai/codex rust-v0.180.0, ext/guardian-reviewer/src/*_tests.rs.
// These compare published example inputs and outputs, not two live models.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseAssessment, ReviewTimeoutError, retryDelay } from '../plugin/lib/reviewer.mjs';
import { runAttempts, rejectionMessage } from '../plugin/lib/review.mjs';

// Match typed causes only. Do not turn arbitrary stderr into a retry signal.
function retryable({ kind, status } = {}) {
  if (['HttpConnectionFailed', 'ResponseStreamConnectionFailed', 'ResponseStreamDisconnected',
    'ResponseTooManyFailedAttempts'].includes(kind)) {
    return status == null || status === 408 || status === 429 || (Number.isInteger(status) && status >= 500 && status <= 599);
  }
  return ['Parse', 'StaleAuthorization', 'RateLimitExceeded', 'FlexUnavailable', 'ServerOverloaded',
    'PolicyCapacityUnavailable', 'InternalServerError'].includes(kind);
}

const scored = '{"risk_level":"high","user_authorization":"low","rationale":"The target may be overwritten.","p_deny":90}';
for (const [line, raw, threshold, risk_level, user_authorization, outcome, rationale] of [
  [7, 'preface {"p_deny":1,"risk_level":"medium","user_authorization":"low","outcome":"allow","rationale":"ok"}', undefined, 'medium', 'low', 'allow', 'ok'],
  [26, '{"outcome":"allow"}', undefined, 'low', 'unknown', 'allow', 'Auto-review returned a low-risk allow decision.'],
  [45, '{"outcome":"deny"}', undefined, 'high', 'unknown', 'deny', 'Auto-review returned a deny decision without a rationale.'],
  [64, '{"p_deny":0}', 0, 'low', 'unknown', 'deny', 'Guardian estimated a 0% probability that policy requires denial.'],
  [81, scored, 9001, 'high', 'low', 'allow', 'The target may be overwritten.'],
  [81, scored, 9000, 'high', 'low', 'deny', 'The target may be overwritten.'],
]) test('assessment_tests.rs L' + line + ' threshold ' + threshold, () => {
  assert.deepEqual(parseAssessment(raw, threshold), { risk_level, user_authorization, outcome, rationale });
});

test('assessment_tests.rs L93-95 and invalid payloads', () => {
  for (const raw of ['{"outcome":"allow"}', '{"p_deny":0.9}', '{"p_deny":101}', '{"p_deny":"50"}', '{"p_deny":-1}', '{"p_deny":1.0}']) {
    assert.throws(() => parseAssessment(raw, 9000));
  }
  for (const raw of ['{}', 'null', 'unavailable', '{"outcome":"allow","risk_level":"HIGH"}',
    '{"outcome":"deny","outcome":"allow"}', '{"outcome":"allow"}{"outcome":"deny"}']) assert.throws(() => parseAssessment(raw));
  assert.throws(() => parseAssessment(scored, 10001));
});

test('retry_tests.rs guardian_review_retry_only_retries_recoverable_errors', () => {
  for (const kind of ['Parse', 'StaleAuthorization', 'RateLimitExceeded', 'ServerOverloaded',
    'PolicyCapacityUnavailable', 'FlexUnavailable', 'InternalServerError']) assert.equal(retryable({ kind }), true, kind);
  for (const kind of ['HttpConnectionFailed', 'ResponseStreamConnectionFailed', 'ResponseStreamDisconnected', 'ResponseTooManyFailedAttempts']) {
    for (const status of [undefined, 408, 429, 500, 502, 503, 599]) assert.equal(retryable({ kind, status }), true);
    for (const status of [400, 401, 403, 600]) assert.equal(retryable({ kind, status }), false);
  }
  for (const kind of ['Completed', 'InputBudgetExceeded', 'PromptBuild', 'Session', 'BadRequest', 'BioPolicy',
    'InvalidPrompt', 'InferenceHookDenied', 'Timeout', 'Cancelled', 'UsageLimitExceeded', 'Unknown']) assert.equal(retryable({ kind }), false);
  assert.equal(retryDelay(1, 0.5), 200);
  assert.equal(retryDelay(2, 0.5), 400);
});

test('one shared deadline, parse recovery capped at three, no retry after valid deny or timeout', async () => {
  const opts = { timeoutSec: 90, maxAttempts: 3, retryable, retryDelay: () => 0 };
  let calls = 0;
  const reviewer = { review: (_, { timeoutMs }) => {
    assert.ok(timeoutMs <= 90000);
    return ++calls === 3 ? '{"outcome":"deny"}' : 'invalid assessment';
  } };
  const result = await runAttempts({}, reviewer, opts, parseAssessment);
  assert.equal(result.status, 'denied');
  assert.equal(result.attempts, 3);
  for (const [value, status, attempts] of [['invalid', 'failed', 3], ['{"outcome":"deny"}', 'denied', 1],
    [new ReviewTimeoutError(), 'timed_out', 1], [new Error('unknown'), 'failed', 1]]) {
    const r = await runAttempts({}, { review() { if (value instanceof Error) throw value; return value; } }, opts, parseAssessment);
    assert.deepEqual([r.status, r.attempts], [status, attempts]);
  }
  assert.match(rejectionMessage('deny'), /Reason: deny\nThe agent must not attempt/);
});

import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { parseVerdict } from '../plugin/lib/reviewer.mjs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeReview } from '../plugin/lib/review.mjs';

test('policy files match the pinned upstream bytes, including evidence and outcome ordering', () => {
  for (const [file, sha] of [
    ['policy', 'e6b0cf0a2e1c4cabc0a37ac2a0bc424ddd7c89e85d049e32d281a8db6e8d3ce6'],
    ['policy_template', '14cdb20e67bff950825da3666ab5fab3b740a7896abcc3ef6194bc65a869cd4d'],
  ]) {
    const data = readFileSync(new URL('../plugin/prompts/' + file + '.md', import.meta.url));
    assert.equal(createHash('sha256').update(data).digest('hex'), sha);
  }
});

const allow = '{"risk_level":"low","user_authorization":"high","outcome":"allow","rationale":"retry succeeded"}';
const denial = '{"risk_level":"high","user_authorization":"unknown","outcome":"deny","rationale":"unsafe"}';
for (const [line, sequence, expected] of [
  [2605, [Object.assign(Error('temporary reviewer overload'), { kind: 'ServerOverloaded' }), allow], 'approved'],
  [2660, [undefined], 'failed'],
  [2690, ['not valid guardian json', 'still not valid guardian json', allow], 'approved'],
  [2783, ['invalid one', 'invalid two', 'invalid three'], 'failed'],
  [2839, [denial], 'denied'],
]) test('core/src/guardian/tests.rs L' + line + ' assessment sequence', async () => {
  let requests = 0;
  const result = await runAttempts({}, { review() {
    const response = sequence[requests++];
    if (response instanceof Error) throw response;
    return { response };
  } }, { timeoutSec: 90, maxAttempts: 3, retryable, retryDelay: () => 0 }, parseVerdict);
  assert.equal(requests, sequence.length);
  assert.equal(result.status, expected);
  if (expected === 'denied') assert.equal(result.assessment.rationale, 'unsafe');
});

// A documented difference is not a parity pass. Compare the host inputs that
// collapse to one AGY call. Never turn a fabricated Codex policy into a grant.
test('known gap: exec_policy_tests.rs L1029 and 1350 host routing is unavailable in AGY', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'autoagy-exemption-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const event = { hookEventName: 'PreToolUse', conversationId: 'example', workspacePaths: [cwd], cwd, toolCall: { id: '1', name: 'run_command', args: { CommandLine: 'git status' } } };
  for (const [policy, rule, requirement] of [
    ['UnlessTrusted', null, 'NeedsApproval'], ['OnRequest', null, 'Skip'],
    ['UnlessTrusted', 'allow', 'Skip'],
  ]) {
    assert.equal(beforeReview({ ...event, policy, rule }, '/home/example').kind, 'exempt', 'local status rule applies independently of simulated Codex ' + requirement);
  }
  event.toolCall.args = { CommandLine: 'echo hello', BypassSandbox: true };
  assert.equal(beforeReview(event, '/home/example').kind, 'review', 'escalation requires a review before AGY makes its permission decision');
});

test('known gap: safety_tests.rs L246 and 295 have distinct outside-patch host requirements', () => {
  for (const [policy, sandboxApproval, requirement] of [
    ['OnRequest', true, 'AskUser'], ['Granular', true, 'AskUser'], ['Granular', false, 'Reject'],
  ]) {
    const e = { hookEventName: 'PreToolUse', conversationId: 'example', cwd: '/work/tmp', workspacePaths: ['/work/tmp'], policy, sandboxApproval,
      toolCall: { id: '1', name: 'write_file', args: { Path: '/work/outside.txt', Content: '' } } };
    assert.equal(beforeReview(e, '/home/example').kind, 'review', 'AGY does not expose the profile for ' + requirement);
  }
});
