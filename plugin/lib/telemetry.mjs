// Metadata-only log.
import fs from 'node:fs';
import path from 'node:path';

const MAX_LOG_BYTES = 5 * 1024 * 1024;

function logDir(autoagyHome) {
  return path.join(autoagyHome, 'logs');
}

function decisionLogPath(autoagyHome) {
  return path.join(logDir(autoagyHome), 'decisions.jsonl');
}

function safeFile(file) {
  if (fs.realpathSync.native(path.dirname(file)) !== path.resolve(path.dirname(file))) return false;
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  return !stat || (stat.isFile() && stat.nlink === 1);
}

function withFile(file, flags, fn) {
  const { O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  const fd = fs.openSync(file, flags | O_NOFOLLOW | O_NONBLOCK, 0o600);
  try {
    const stat = fs.fstatSync(fd);
    if (stat.isFile() && stat.nlink === 1) return fn(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function appendDecision(autoagyHome, record) {
  const file = decisionLogPath(autoagyHome);
  const rotated = file.replace(/\.jsonl$/, '.1.jsonl');
  try {
    if (record.category === 'guardian-0180' && fs.realpathSync.native(autoagyHome) !== path.resolve(autoagyHome)) return;
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    if (!safeFile(file)) return;
    if (fs.lstatSync(file, { throwIfNoEntry: false })?.size > MAX_LOG_BYTES) {
      if (!safeFile(rotated)) return;
      fs.renameSync(file, rotated);
    }
    const { O_WRONLY, O_APPEND, O_CREAT } = fs.constants;
    const line = JSON.stringify({ time: new Date().toISOString(), ...record }) + '\n';
    withFile(file, O_WRONLY | O_APPEND | O_CREAT, (fd) => fs.writeFileSync(fd, line));
  } catch {
    // Statistics are best-effort and cannot change a verdict.
  }
}

// Rotated records precede the current log.
export function readAllDecisions(autoagyHome) {
  const current = decisionLogPath(autoagyHome);
  const records = [];
  for (const file of [current.replace(/\.jsonl$/, '.1.jsonl'), current]) {
    let text = '';
    try {
      if (!safeFile(file)) continue;
      text = withFile(file, fs.constants.O_RDONLY, (fd) => fs.readFileSync(fd, 'utf8'));
      if (!text) continue;
    } catch {
      continue;
    }
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      try {
        records.push(JSON.parse(line));
      } catch {
        // a line cut short by a crash
      }
    }
  }
  return records;
}

// agy reports overlapping counters. Only its terminal total_tokens is a total.
const FIELDS = ['input_tokens', 'output_tokens', 'thinking_tokens', 'cache_read_tokens', 'total_tokens'];

// Combine attempts into a review, or logged reviews into a stats window.
// A timeout may have spent tokens even when it did not report any.
export function sumUsage(records) {
  const usage = {};
  const usageCounts = {};
  for (const record of records) {
    for (const field of FIELDS) {
      const value = record.usage?.[field];
      const count = record.usageCounts?.[field] ?? 1;
      if (!Number.isSafeInteger(value) || value < 0 || !Number.isSafeInteger(count) || count < 1) continue;
      usage[field] = (usage[field] ?? 0) + value;
      usageCounts[field] = (usageCounts[field] ?? 0) + count;
    }
  }
  return Object.keys(usage).length ? { usage, usageCounts } : { usage: undefined, usageCounts: undefined };
}

function formatUsage(reviews) {
  const { usage, usageCounts } = sumUsage(reviews);
  if (!usage) return 'unknown (no verified counters)';
  const attempts = reviews.reduce((n, r) => n + (Number.isSafeInteger(r.attempts) && r.attempts >= 0 ? r.attempts : 1), 0);
  return FIELDS.map((field) => {
    const count = usageCounts[field];
    const coverage = count && count < attempts ? ` (${count}/${attempts} attempts)` : '';
    return `${field.replace('_tokens', '')} ${usage[field] ?? 'unknown'}${coverage}`;
  }).join(', ');
}

const fmtTime = (iso) => (iso ? iso.replace('T', ' ').replace(/\.\d+Z$/, 'Z') : '');

export function printStats(autoagyHome, days = 0) {
  const since = Number.isFinite(days) && days > 0 ? Date.now() - days * 24 * 3600 * 1000 : 0;
  // All of it, rotated file included — see readAllDecisions.
  const records = readAllDecisions(autoagyHome).filter((r) => r && (r.category === 'guardian-0180') && (!since || Date.parse(r.time ?? 0) >= since));
  if (records.length === 0) {
    console.log(since > 0 ? `No decisions in the last ${days} day(s).` : 'No decisions logged yet.');
    console.log('AGY tokens: unknown. Subscription quota share: unknown.');
    return;
  }

  const count = (list, key) => {
    const map = new Map();
    for (const item of list) {
      const name = key(item);
      if (name === undefined || name === null) continue;
      map.set(name, (map.get(name) ?? 0) + 1);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]);
  };
  const line = (label, pairs, limit = 8) => `  ${label.padEnd(14)}${pairs.slice(0, limit).map(([k, v]) => `${k} ${v}`).join(', ') || '—'}`;

  const reviews = records.filter((r) => r.review);
  const latencies = reviews.map((r) => r.review.latencyMs).filter((ms) => Number.isFinite(ms) && ms >= 0).sort((a, b) => a - b);
  const pct = (p) => (latencies.length === 0 ? undefined : latencies[Math.min(latencies.length - 1, Math.floor((latencies.length - 1) * p))]);
  const secs = (ms) => (ms === undefined ? '—' : `${(ms / 1000).toFixed(1)}s`);

  const first = records[0].time;
  const last = records[records.length - 1].time;
  console.log(`autoagy stats — ${fmtTime(first)} → ${fmtTime(last)}${since > 0 ? `, last ${days} day(s)` : ''}`);
  console.log(line('routes', count(records, r => r.route)));
  const bytes = records.filter(r => Number.isSafeInteger(r.inputBytes));
  if (bytes.length) console.log('  plugin input  ' + bytes.reduce((n, r) => n + r.inputBytes, 0) +
    ' bytes over ' + bytes.length + ' decisions');
  console.log('');
  console.log(line('verdicts', count(records, (r) => r.verdict)));
  console.log(line('tools', count(records, (r) => r.tool), 6));
  console.log(
    line('reviews', [
      ['total', reviews.length],
      ...count(reviews, (r) => r.review.status),
    ]),
  );
  if (!latencies.length) console.log('  review time   unknown');
  if (latencies.length > 0) {
    console.log(
      `  ${'review time'.padEnd(14)}p50 ${secs(pct(0.5))}, p90 ${secs(pct(0.9))}, max ${secs(latencies[latencies.length - 1])}, ` +
        `total ${(latencies.reduce((a, b) => a + b, 0) / 1000).toFixed(0)}s over ${latencies.length} review(s)`,
    );
  }
  const agyReviews = reviews.map((r) => r.review).filter((r) => r.backend === 'agy');
  if (agyReviews.length) console.log(`  ${'agy tokens'.padEnd(14)}${formatUsage(agyReviews)}`);
  const risks = count(reviews, (r) => r.review.risk);
  if (risks.length > 0) console.log(line('risk', risks));
  const categories = count(records, (r) => r.category);
  if (categories.length > 0) console.log(line('categories', categories, 6));
  console.log(line('authorization', count(agyReviews, r => r.authorization ?? 'unknown')));
  const attempts = agyReviews.map((r) => r.attempts);
  const total = attempts.every((n) => Number.isSafeInteger(n) && n >= 0)
    ? attempts.reduce((sum, n) => sum + n, 0) : 'unknown';
  console.log('  attempts      ' + total);
  console.log('  Only recorded plugin reviews. AGY subscription quota share: unknown.');
  return records;
}
