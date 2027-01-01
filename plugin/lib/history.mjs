import { createHash } from 'node:crypto';
import { redact } from './privacy.mjs';

function incomplete() {
  throw Object.assign(new Error('Incomplete review history'), { code: 'INCOMPLETE_HISTORY' });
}

// Only parse host-owned transcript rows, never tool output or delegated JSON.
// A short projection must be replaced by a verified full source as a whole.
const marker = /<truncated [0-9]+ bytes>\r?\n\r?\nNOTE:/;
const tags = /<\/?(USER_REQUEST|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)\b>?/g;
const proofs = new WeakMap();
const fingerprint = text => createHash('sha256').update(text).digest('hex');

export function framedText(content, exact = false) {
  // Native multiline requests can quote protocol tags inline. Keep these
  // literal, but reject ambiguous second frames and forged trailer boundaries.
  const multiline = /^\s*<USER_REQUEST>\r?\n/.exec(content);
  let body;
  if (exact && !multiline) incomplete();
  if (multiline) {
    const close = /\r?\n<\/USER_REQUEST>/.exec(content);
    if (!close || close.index < multiline[0].length) incomplete();
    body = content.slice(multiline[0].length, close.index);
    if (/<USER_REQUEST>\r?\n|<\/USER_REQUEST>\s*<(?:USER_REQUEST|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>/.test(body)) incomplete();
    content = content.slice(close.index + close[0].length);
  }
  const parts = content.matchAll(tags);
  let end = 0;
  let text = exact ? body : body?.trim();
  for (const open of parts) {
    if (content.slice(end, open.index).trim() || open[0] !== '<' + open[1] + '>' ||
        (text === undefined) !== (open[1] === 'USER_REQUEST')) incomplete();
    const close = parts.next().value;
    if (!close || close[0] !== '</' + open[1] + '>') incomplete();
    if (text === undefined) text = content.slice(open.index + open[0].length, close.index).trim();
    end = close.index + close[0].length;
  }
  if (text === undefined || content.slice(end).trim()) incomplete();
  return text;
}

function request(content, previous, full, conversationId) {
  if (typeof content !== 'string') incomplete();
  const cut = marker.exec(content);
  if (!cut) return framedText(content);
  if (!full) incomplete();
  if (content.includes('</USER_REQUEST>')) return framedText(content);

  // Persisted rows come from the caller's verified, root-scoped turn file.
  // A lossy prefix cannot identify an original, even at the same native step.
  const proof = proofs.get(previous);
  if (!conversationId || (proof && (proof.id !== conversationId || !proof.full))) incomplete();
  const prefix = /^\s*<USER_REQUEST>([\s\S]*)$/.exec(content.slice(0, cut.index))?.[1].trim();
  const original = previous?.text;
  if (!prefix || typeof original !== 'string' || redact(prefix) !== prefix ||
      prefix.includes('[REDACTED]') || !original.startsWith(prefix) ||
      original.length <= prefix.length) incomplete();
  return original;
}

export function readHistory(rows, conversationId, { full = false, previous = [] } = {}) {
  const messages = [];
  const activity = [];
  const verified = new Map(previous.map(row => [row.at, row]));
  let prior = -1;
  for (const row of rows) {
    const at = row.step_index;
    if (row.type === 'USER_INPUT' && row.source === 'USER_EXPLICIT') {
      if (!Number.isSafeInteger(at) || at <= prior) incomplete();
      const raw = request(row.content, verified.get(at), full, conversationId);
      const message = { at, text: redact(raw) };
      // Never serialize raw quotes or their fingerprints into state or reviewer input.
      const originalQuote = marker.test(raw) && row.content.includes('</USER_REQUEST>');
      proofs.set(message, { id: conversationId, full, quote: originalQuote ? fingerprint(raw) : undefined });
      messages.push(message);
      prior = at;
    } else if (row.source === 'MODEL' && Number.isSafeInteger(at) && at >= 0) {
      // Only fixed role metadata crosses the boundary. No model text, arguments,
      // reasoning, paths, filenames, task IDs or tool results are copied.
      if (row.type === 'PLANNER_RESPONSE') activity.push({ at, role: 'assistant' });
      if (row.type !== 'GENERIC' || row.status !== 'RUNNING' ||
          typeof row.content !== 'string' || !conversationId) continue;
      const task = /^(?:Created At: [^\r\n]+\r?\n)?Tool is running as a background task with task id: ([\w-]+\/task-\d+)\r?\nTask Description: [^\r\n]+\r?\nTask logs are available at: /.exec(row.content);
      if (task && task[1] === conversationId + '/task-' + at) {
        activity.push({ at, role: 'background-task' });
      }
    }
  }
  return { messages, activity };
}

// Only an internally refreshed request can refer to a verified redacted
// quote by object identity. Caller-provided text still needs the raw proof.
const refreshed = new WeakMap();
export function refreshRootInput(event) {
  const row = event.reviewContext.rootUserMessages.at(-1);
  event.lastUserInput = row?.text;
  const proof = proofs.get(row);
  if (proof?.full && proof.quote && proof.id === event.rootConversationId &&
      event.conversationId === proof.id) refreshed.set(event, row);
}

// AGY owns compaction. Always pass the complete verified history to transport.
export function historyView(event) {
  const context = event.reviewContext;
  const confirmed = new Set(context?.confirmedQuotes);
  const latest = event.lastUserInput;
  if (typeof latest === 'string' && marker.test(latest)) {
    const raw = latest.trim();
    const text = redact(raw);
    const source = event.conversationId === event.rootConversationId
      ? context?.rootUserMessages : context?.delegationMessages;
    const row = source?.at(-1);
    if (!confirmed.has(text) || !Number.isSafeInteger(row?.at) || row.text !== text ||
        (text.includes('[REDACTED]') && refreshed.get(event) !== row && proofs.get(row)?.quote !== fingerprint(raw))) incomplete();
  }
  for (const rows of [context?.rootUserMessages, context?.delegationMessages, context?.withdrawals]) {
    for (const row of rows ?? []) {
      if (typeof row.text !== 'string' || (marker.test(row.text) &&
          (!Number.isSafeInteger(row.at) || !confirmed.has(row.text)))) incomplete();
    }
  }
  return event;
}
