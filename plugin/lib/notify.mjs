// Optional best-effort local Discord webhook notifications.
// Platform-independent (Linux / macOS), zero external dependencies.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

const MAX_CONFIG_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 4000;
const RISK_LEVELS = new Set(['low', 'medium', 'high', 'critical']);
const AUTHORIZATION_LEVELS = new Set(['unknown', 'low', 'medium', 'high']);
const ALLOWED_STAGES = new Set(['transport:receipt']);
const ALLOWED_PLATFORMS = new Set(['linux', 'darwin', 'win32']);
const ALLOWED_TOOLS = new Set([
  'run_command', 'read_file', 'write_file', 'edit_file', 'list_dir',
  'search_web', 'multi_replace_file_content', 'replace_file_content',
  'sed_file', 'execute_url',
]);
const PROXY_ENV_KEYS = [
  'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'ALL_PROXY',
  'https_proxy', 'http_proxy', 'no_proxy', 'all_proxy',
  'LANG', 'LC_ALL', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
];
const STRICT_DISCORD_WEBHOOK_RE = /^https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9._-]+$/;

export function validDiscordWebhookUrl(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return null;
  if (!STRICT_DISCORD_WEBHOOK_RE.test(raw)) return null;
  const token = raw.slice(raw.lastIndexOf('/') + 1);
  if (token === '.' || token === '..') return null;
  let parsed;
  try { parsed = new URL(raw); } catch { return null; }
  if (parsed.href !== raw || parsed.search || parsed.hash || parsed.port || parsed.username || parsed.password) {
    return null;
  }
  return raw;
}

function validLoopbackEndpoint(raw) {
  if (typeof raw !== 'string') return null;
  if (!raw || raw.length > 512 || /[\s\x00-\x1f\x7f\\]/.test(raw)) return null;
  let parsed;
  try { parsed = new URL(raw); } catch { return null; }
  if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1' || !parsed.port) return null;
  if (parsed.username || parsed.password || parsed.hash) return null;
  return parsed.href;
}

export function loadDiscordWebhookUrl(home = os.homedir()) {
  if (typeof home !== 'string' || !home) return null;
  const dir = path.join(home, '.gemini', 'autoagy');
  const file = path.join(dir, 'config.json');
  try {
    const dirStat = fs.lstatSync(dir, { throwIfNoEntry: false });
    if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) return null;
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.size > MAX_CONFIG_BYTES) return null;
      if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return null;
      if (st.mode & 0o002) return null;
      const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
      return validDiscordWebhookUrl(parsed.discordWebhookUrl);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

function sessionDigest(conversationId) {
  if (typeof conversationId !== 'string' || !conversationId.trim()) return 'unknown';
  return createHash('sha256').update(conversationId).digest('hex').slice(0, 8);
}

export function formatAlertPayload(alert) {
  const timestamp = typeof alert?.time === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(alert.time)
    ? alert.time : new Date().toISOString();
  const rawPlatform = alert?.platform ?? process.platform;
  const platform = ALLOWED_PLATFORMS.has(rawPlatform) ? rawPlatform : 'other';
  const tool = ALLOWED_TOOLS.has(alert?.tool) ? alert.tool : 'other';
  const sessionHash = sessionDigest(alert?.conversationId);
  const lines = [];

  if (alert?.type === 'receipt_retry_exhausted') {
    const attempts = Number.isSafeInteger(alert.attempts) && alert.attempts > 0 ? alert.attempts : 3;
    const failures = Number.isSafeInteger(alert.receiptFailures) && alert.receiptFailures > 0 ? alert.receiptFailures : attempts;
    const stage = ALLOWED_STAGES.has(alert.failureStage) ? alert.failureStage : 'transport:receipt';
    lines.push('[autoagy] Alert: receipt_retry_exhausted');
    lines.push(`Time: ${timestamp} | Platform: ${platform}`);
    lines.push(`Tool: ${tool} | Session: ${sessionHash}`);
    lines.push(`Attempts: ${attempts} (receipt failures: ${failures}) | Stage: ${stage}`);
    lines.push('Reason: Reviewer failed receipt verification on 3 consecutive attempts; action denied (not counted as policy denial).');
  } else if (alert?.type === 'consecutive_denials_stop') {
    const denials = Number.isSafeInteger(alert.consecutiveDenials) && alert.consecutiveDenials > 0 ? alert.consecutiveDenials : 3;
    const risk = RISK_LEVELS.has(alert.risk) ? alert.risk : 'unknown';
    const authorization = AUTHORIZATION_LEVELS.has(alert.authorization) ? alert.authorization : 'unknown';
    lines.push('[autoagy] Alert: consecutive_denials_stop');
    lines.push(`Time: ${timestamp} | Platform: ${platform}`);
    lines.push(`Tool: ${tool} | Session: ${sessionHash}`);
    lines.push(`Consecutive denials: ${denials} | Risk: ${risk} | Authorization: ${authorization}`);
    lines.push('Reason: Automatic review stopped this turn after 3 consecutive policy denials.');
  } else {
    return null;
  }

  return {
    content: lines.join('\n').slice(0, 1800),
    allowed_mentions: { parse: [] },
  };
}

function curlQuote(value) {
  return '"' + String(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t') + '"';
}

export function formatCurlConfig(url, body) {
  return `url = ${curlQuote(url)}\ndata-raw = ${curlQuote(body)}\n`;
}

export function curlArgs(timeoutMs) {
  const secs = String(Math.max(1, Math.ceil(timeoutMs / 1000)));
  return [
    '-q', '--globoff', '--silent', '--fail',
    '--max-time', secs, '--connect-timeout', secs,
    '--proto', '=https', '--proto-redir', '=https', '--max-redirs', '0',
    '-X', 'POST', '-H', 'Content-Type: application/json',
    '-K', '-',
  ];
}

function trustedCurlBinary() {
  for (const candidate of ['/usr/bin/curl', '/usr/local/bin/curl']) {
    try {
      const st = fs.statSync(candidate);
      if (st.isFile() && (st.mode & 0o111) && !(st.mode & 0o002)) return candidate;
    } catch {}
  }
  return null;
}

function hasProxyEnv(env = process.env) {
  return Boolean(env.HTTPS_PROXY || env.https_proxy || env.ALL_PROXY || env.all_proxy);
}

function sendViaCurl(curlBin, url, body, timeoutMs) {
  return new Promise((resolve) => {
    const env = {};
    for (const key of PROXY_ENV_KEYS) {
      if (process.env[key]) env[key] = process.env[key];
    }
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    let child;
    try {
      child = spawn(curlBin, curlArgs(timeoutMs), { stdio: ['pipe', 'ignore', 'ignore'], env });
    } catch {
      return resolve({ sent: false, reason: 'spawn_error' });
    }
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      done({ sent: false, reason: 'timeout' });
    }, timeoutMs);
    timer.unref?.();
    child.on('error', () => done({ sent: false, reason: 'network_error' }));
    child.on('close', (code) => done(code === 0 ? { sent: true } : { sent: false, reason: 'http_error' }));
    child.stdin.on('error', () => {});
    child.stdin.end(formatCurlConfig(url, body));
  });
}

async function sendViaFetch(url, body, timeoutMs) {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    return res.ok ? { sent: true } : { sent: false, reason: 'http_error' };
  } catch (error) {
    return { sent: false, reason: error?.name === 'TimeoutError' ? 'timeout' : 'network_error' };
  }
}

export async function sendDiscordAlert(alert, { home = os.homedir(), timeoutMs = DEFAULT_TIMEOUT_MS, endpoint } = {}) {
  try {
    const configured = loadDiscordWebhookUrl(home);
    if (!configured) return { sent: false, reason: 'unconfigured' };
    const payload = formatAlertPayload(alert);
    if (!payload) return { sent: false, reason: 'invalid_alert' };
    const body = JSON.stringify(payload);
    const limit = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, 10000) : DEFAULT_TIMEOUT_MS;
    if (endpoint !== undefined) {
      const target = validLoopbackEndpoint(endpoint);
      if (!target) return { sent: false, reason: 'invalid_endpoint' };
      return await sendViaFetch(target, body, limit);
    }
    if (hasProxyEnv()) {
      const curlBin = trustedCurlBinary();
      if (curlBin) return await sendViaCurl(curlBin, configured, body, limit);
    }
    return await sendViaFetch(configured, body, limit);
  } catch {
    return { sent: false, reason: 'error' };
  }
}
