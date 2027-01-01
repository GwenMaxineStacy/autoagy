// The only AGY protocol encoder. The parent shell owns the last-resort
// denial if even this module fails to load or runs past its hard deadline.
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { guard } from '../lib/machines.mjs';

async function dispatch(event) {
  switch (event?.hookEventName) {
    case 'SessionStart':
    case 'PreInvocation':
    case 'PostToolUse':
    case 'PreToolUse': {
      const { commandHook } = await import('../lib/connection.mjs');
      return commandHook(event);
    }
    default: return { kind: 'deny', reason: 'Unsupported hook event.' };
  }
}

if (process.argv[2] === '--worker') {
  console.log(JSON.stringify(await dispatch(JSON.parse(fs.readFileSync(0, 'utf8')))));
} else {
  supervise();
}

function supervise() {
  let state = guard.start;
  let reason = 'Automatic review failed. Do not bypass the approval check.';
  try {
    const run = spawnSync(process.execPath, [process.argv[1], '--worker'], {
      stdio: [0, 'pipe', 'ignore'], encoding: 'utf8', maxBuffer: Infinity,
    });
    state = guard.next(state, !run.error && run.status === 0 ? 'success' : 'error');
    if (state === 'decoding') {
      const result = JSON.parse(run.stdout);
      if (result?.kind === 'pass' && run.stdout === '{"kind":"pass"}\n') {
        state = guard.next(state, 'pass');
      } else if (result?.kind === 'deny' && typeof result.reason === 'string' && result.reason.trim()) {
        reason = result.reason;
        state = guard.next(state, 'deny');
      } else {
        state = guard.next(state, 'error');
      }
    }
  } catch {
    state = guard.next(state, 'error');
  }
  const blocked = process.argv[2] === 'invocation'
    ? { terminationBehavior: 'terminate', injectSteps: [{ systemMessage: { systemMessage: reason } }, { errorMessage: { userMessage: reason } }] }
    : { decision: 'deny', reason };
  console.log(JSON.stringify(state === 'pass' ? {} : blocked));
}
