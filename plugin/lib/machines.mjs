// Rows are source states. Columns are accepted events. Only named terminals
// may have no outgoing edge. Check reachability in both directions at load.
export function machine(start, rows, terminals) {
  const states = Object.keys(rows);
  const ends = new Set(terminals);
  if (!Object.hasOwn(rows, start) || !ends.size || ends.size !== terminals.length) throw Error('Invalid machine');
  const incoming = new Map(states.map(s => [s, []]));
  for (const source of states) {
    const targets = Object.values(rows[source]);
    if (ends.has(source) !== (targets.length === 0)) throw Error('Invalid terminal ' + source);
    for (const target of targets) {
      if (!incoming.has(target)) throw Error('Unknown target ' + target);
      incoming.get(target).push(source);
    }
    Object.freeze(rows[source]);
  }
  Object.freeze(rows);
  function visit(seeds, adjacent) {
    const seen = new Set(seeds);
    for (const state of seen) {
      if (!incoming.has(state)) throw Error('Unknown state ' + state);
      for (const next of adjacent(state)) seen.add(next);
    }
    if (seen.size !== states.length) throw Error('Dead state ' + states.find(s => !seen.has(s)));
  }
  visit([start], s => Object.values(rows[s]));
  visit(ends, s => incoming.get(s));
  function next(state, event) {
    if (typeof state !== 'string' || typeof event !== 'string' ||
        !Object.hasOwn(rows, state) || !Object.hasOwn(rows[state], event)) {
      throw Error('Illegal transition');
    }
    return rows[state][event];
  }
  return Object.freeze({ start, rows, next, terminal: state => ends.has(state) });
}

export const flow = machine('load', {
  load: { same: 'active', fresh: 'active', interrupted: 'stop', stale: 'stale' },
  active: { observe: 'continue', denial: 'count', nonDenial: 'count' },
  count: { below: 'continue', limit: 'stop' },
  continue: {}, stop: {}, stale: {},
}, ['continue', 'stop', 'stale']);

export const hook = machine('received', {
  received: { reject: 'blocked', exempt: 'exempted', lookup: 'looking_up', inspect: 'inspecting', review: 'reviewing', error: 'failed' },
  looking_up: { hit: 'validating', miss: 'reviewing', error: 'failed' },
  validating: { stable: 'cached', refusal: 'denied', changed: 'reviewing', error: 'failed' },
  inspecting: { search: 'searching', report: 'reported', reject: 'blocked', error: 'failed' },
  reviewing: { cancelled: 'cancelled', approved: 'checking', denied: 'denied', timed_out: 'timed_out', failed: 'failed', error: 'failed' },
  checking: { stable: 'approved', missing: 'missing_evidence', changed: 'target_changed', error: 'failed' },
  cancelled: {}, searching: {}, blocked: {}, reported: {}, exempted: {}, cached: {}, failed: {}, approved: {}, denied: {}, timed_out: {}, missing_evidence: {}, target_changed: {},
}, ['cancelled', 'searching', 'blocked', 'reported', 'exempted', 'cached', 'failed', 'approved', 'denied', 'timed_out', 'missing_evidence', 'target_changed']);

export const attempts = machine('ready', {
  ready: { begin: 'running', fail: 'failed', expire: 'timed_out' },
  running: { cancel: 'cancelled', allow: 'approved', deny: 'denied', expire: 'timed_out', fail: 'failed', retry: 'backoff' },
  backoff: { resume: 'ready' },
  cancelled: {}, approved: {}, denied: {}, timed_out: {}, failed: {},
}, ['cancelled', 'approved', 'denied', 'timed_out', 'failed']);

export const session = machine('start', {
  start: { init: 'waiting' },
  waiting: { user_input: 'prompted' },
  prompted: { agent_response: 'answering', checkpoint: 'prompted', error_message: 'prompted' },
  recovering: { agent_response: 'answering', checkpoint: 'recovering', error_message: 'recovering', tool: 'investigating' },
  answering: { agent_response: 'answering', checkpoint: 'answering', error_message: 'recovering', tool: 'investigating', result: 'complete' },
  investigating: { tool: 'investigating', agent_response: 'answering', checkpoint: 'investigating', error_message: 'investigating' },
  complete: {},
}, ['complete']);

// Stream updates for one non-tool step. AGY can emit DONE without ACTIVE.
export const frame = machine('new', {
  new: { PENDING: 'pending', ACTIVE: 'streaming', DONE: 'finished', ERROR: 'failed' },
  pending: { PENDING: 'pending', ACTIVE: 'streaming', DONE: 'finished', ERROR: 'failed' },
  streaming: { ACTIVE: 'streaming', DONE: 'finished', ERROR: 'failed' },
  finished: {}, failed: {},
}, ['finished', 'failed']);

export const readStep = machine('requested', {
  requested: { PENDING: 'requested', ACTIVE: 'reading', ERROR: 'reported', DONE: 'searched' },
  reading: { ACTIVE: 'reading', ERROR: 'reported', DONE: 'searched' },
  reported: {}, searched: {},
}, ['reported', 'searched']);

export const guard = machine('starting', {
  starting: { success: 'decoding', error: 'deny' },
  decoding: { pass: 'pass', deny: 'deny', error: 'deny' },
  pass: {}, deny: {},
}, ['pass', 'deny']);
