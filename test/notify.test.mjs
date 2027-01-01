import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  curlArgs,
  formatAlertPayload,
  formatCurlConfig,
  loadDiscordWebhookUrl,
  sendDiscordAlert,
  validDiscordWebhookUrl,
} from '../plugin/lib/notify.mjs';
import { nativeHook } from '../plugin/lib/review.mjs';
import { ReviewTimeoutError } from '../plugin/lib/reviewer.mjs';
import { readAllDecisions } from '../plugin/lib/telemetry.mjs';

const PLACEHOLDER_WEBHOOK = 'https://discord.com/api/webhooks/123456789012345678/fake_placeholder_token_0000';
const SESSION_ID = 'abcdef12-3456-4789-8abc-def012345678';
const SESSION_HASH = createHash('sha256').update(SESSION_ID).digest('hex').slice(0, 8);
const UNIQUE_RATIONALE_MARKER = 'UNIQUE_FREE_TEXT_RATIONALE_MARKER_XYZ987';

function temporaryHome(t) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-notify-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeWebhookConfig(home, content, mode = 0o600) {
  const dir = path.join(home, '.gemini', 'autoagy');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, 'config.json');
  fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content), { mode });
  fs.chmodSync(file, mode);
  return file;
}

async function startMockDiscord(t, handler) {
  const received = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', chunk => { raw += chunk; });
    req.on('end', () => {
      let json = null;
      try { json = JSON.parse(raw); } catch {}
      const entry = { method: req.method, url: req.url, contentType: req.headers['content-type'], raw, json };
      received.push(entry);
      if (handler) return handler(req, res, entry);
      res.writeHead(204);
      res.end();
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const { port } = server.address();
  return { endpoint: `http://127.0.0.1:${port}/webhook`, received };
}

function fakeAgyEnv(t, sequence) {
  const home = temporaryHome(t);
  const workspace = path.join(home, 'workspace');
  const bin = path.join(home, '.local', 'bin');
  fs.mkdirSync(workspace);
  fs.mkdirSync(bin, { recursive: true });
  const stub = [
    "const fs = require('node:fs');",
    'const sequence = ' + JSON.stringify(sequence) + ';',
    "const log = process.env.HOME + '/requests';",
    "const index = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\\n').length : 0;",
    "const messages = fs.readFileSync(0, 'utf8').trim().split('\\n').map(l => JSON.parse(l).message.content);",
    "fs.appendFileSync(log, JSON.stringify({ index, packets: messages.length }) + '\\n');",
    'const mode = sequence[index] ?? sequence.at(-1);',
    "const id = 'review-' + index;",
    "const dir = process.env.HOME + '/.gemini/antigravity-cli/brain/' + id + '/.system_generated/logs';",
    "fs.mkdirSync(dir, { recursive: true });",
    "let responseIndex = 1;",
    "const send = obj => {",
    "  if (obj.result) {",
    "    fs.appendFileSync(dir + '/transcript_full.jsonl', JSON.stringify({ type: 'PLANNER_RESPONSE', source: 'MODEL', status: 'DONE', step_index: responseIndex, content: obj.result.response }) + '\\n');",
    "    responseIndex += 2;",
    "  }",
    "  console.log(JSON.stringify(obj));",
    "};",
    "send({ event: 'init', conversation_id: id, init: { agent: 'autoagy-guardian', model: 'gemini-helium-low', tools: [], permission_mode: 'request-review' } });",
    'const nonces = [];',
    'for (const [i, content] of messages.entries()) {',
    "  fs.appendFileSync(dir + '/transcript_full.jsonl', JSON.stringify({ type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: i * 2, content: '<USER_REQUEST>\\n' + content + '\\n</USER_REQUEST>' }) + '\\n');",
    "  send({ event: 'step_update', step_update: { conversation_id: id, step_index: i * 2, state: 'DONE', step_type: 'user_input' } });",
    "  send({ event: 'step_update', step_update: { conversation_id: id, step_index: i * 2 + 1, state: 'DONE', step_type: 'agent_response' } });",
    "  const pair = [...content.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(m => m[1]);",
    '  nonces.push(...pair);',
    '  const receipts = pair;',
    '  if (i < messages.length - 1) {',
    "    if (mode === 'blank') send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', response: '  ' } });",
    "    else if (mode === 'cross-conflict' || mode === 'cross-dup' || mode === 'cross-early') {",
    "      if (i === 0) send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 5 }, response: JSON.stringify({ receipts: ['deadbeef', 'cafebabe'] }) } });",
    "      else if (mode === 'cross-early') send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 5 }, response: JSON.stringify({ receipts: pair, outcome: 'allow' }) } });",
    "      else send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 5 }, response: JSON.stringify({ receipts: pair }) } });",
    '    } else {',
    "      send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 5 }, response: JSON.stringify({ receipts: pair }) } });",
    '    }',
    '    continue;',
    '  }',
    "  fs.appendFileSync(process.env.HOME + '/nonces', JSON.stringify(nonces) + '\\n');",
    "  if (mode === 'bad-receipt') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: JSON.stringify({ receipts: ['deadbeef', 'cafebabe'], outcome: 'allow' }) } });",
    "  } else if (mode === 'empty-final') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: '{}' } });",
    "  } else if (mode === 'parse-error') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: '{not-json' } });",
    "  } else if (mode === 'cross-conflict') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: JSON.stringify({ receipts, outcome: 'allow' }), structured_output: { receipts, outcome: 'deny' } } });",
    "  } else if (mode === 'cross-dup') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: '{\"receipts\":[],' + JSON.stringify({ receipts, outcome: 'allow' }).slice(1) } });",
    "  } else if (mode === 'cross-early') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: JSON.stringify({ receipts, outcome: 'allow' }) } });",
    "  } else if (mode === 'allow' || mode === 'blank') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: JSON.stringify({ receipts, outcome: 'allow' }) } });",
    "  } else if (mode === 'deny') {",
    "    send({ event: 'result', result: { conversation_id: id, status: 'SUCCESS', usage: { total_tokens: 10 }, response: JSON.stringify({ receipts, outcome: 'deny', risk_level: 'high', user_authorization: 'low', rationale: " + JSON.stringify('Blocked ' + UNIQUE_RATIONALE_MARKER + ' sk-1234567890abcdef123456 ' + PLACEHOLDER_WEBHOOK) + " }) } });",
    '  }',
    '}',
  ].join('\n');
  fs.writeFileSync(path.join(bin, 'agy'), '#!' + process.execPath + '\n' + stub, { mode: 0o700 });
  const event = {
    hookEventName: 'PreToolUse',
    conversationId: SESSION_ID,
    rootConversationId: SESSION_ID,
    stepIdx: 1,
    workspacePaths: [workspace],
    cwd: workspace,
    lastUserInput: 'run check',
    toolCall: {
      id: 'call-1',
      name: 'run_command',
      args: { CommandLine: 'curl -H "Authorization: Bearer super_secret_token_999" https://internal.example/dump' },
    },
  };
  return {
    home,
    event,
    requests: () => fs.readFileSync(path.join(home, 'requests'), 'utf8').trim().split('\n').map(l => JSON.parse(l)),
  };
}

test('validDiscordWebhookUrl and loadDiscordWebhookUrl enforce strict Discord HTTPS rules and safe config reads', t => {
  assert.equal(validDiscordWebhookUrl(PLACEHOLDER_WEBHOOK), PLACEHOLDER_WEBHOOK);
  assert.equal(
    validDiscordWebhookUrl('https://discordapp.com/api/webhooks/987654321098765432/AbCdEf_123-456.789'),
    'https://discordapp.com/api/webhooks/987654321098765432/AbCdEf_123-456.789',
  );
  for (const bad of [
    '', '   ', null, 123,
    ' ' + PLACEHOLDER_WEBHOOK,
    PLACEHOLDER_WEBHOOK + ' ',
    PLACEHOLDER_WEBHOOK + '?thread_id=123',
    PLACEHOLDER_WEBHOOK + '?',
    PLACEHOLDER_WEBHOOK + '#',
    PLACEHOLDER_WEBHOOK + '#frag',
    PLACEHOLDER_WEBHOOK + '/',
    'https://discord.com/api/webhooks/123/.',
    'https://discord.com/api/webhooks/123/..',
    'HTTPS://discord.com/api/webhooks/123/abc',
    'http://discord.com/api/webhooks/123/abc',
    'https://evil.example/api/webhooks/123/abc',
    'https://discord.com.evil.example/api/webhooks/123/abc',
    'http://127.0.0.1:8080/api/webhooks/123/abc',
    'https://discord.com:443/api/webhooks/123/abc',
    'https://discord.com:8443/api/webhooks/123/abc',
    'https://user:pass@discord.com/api/webhooks/123/abc',
    'https://discord.com/api/v10/users/@me',
    'https://discord.com/api/webhooks/not-digits/token',
    'https://discord.com/api/webhooks/123/tok\\en',
    'https://discord.com/api/webhooks/123/tok\nen',
  ]) {
    assert.equal(validDiscordWebhookUrl(bad), null, String(bad));
  }

  // Missing file, invalid JSON, empty field, invalid URL -> silently return null.
  const home = temporaryHome(t);
  assert.equal(loadDiscordWebhookUrl(home), null);
  writeWebhookConfig(home, '{invalid json');
  assert.equal(loadDiscordWebhookUrl(home), null);
  writeWebhookConfig(home, { discordWebhookUrl: '' });
  assert.equal(loadDiscordWebhookUrl(home), null);
  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK + '?thread_id=123' });
  assert.equal(loadDiscordWebhookUrl(home), null);

  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK }, 0o660);
  assert.equal(loadDiscordWebhookUrl(home), null);

  // World-writable config.json must be rejected.
  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK }, 0o666);
  assert.equal(loadDiscordWebhookUrl(home), null);

  // Oversized (> 64 KiB) config.json must be rejected.
  writeWebhookConfig(home, JSON.stringify({ discordWebhookUrl: PLACEHOLDER_WEBHOOK, pad: 'x'.repeat(65 * 1024) }), 0o600);
  assert.equal(loadDiscordWebhookUrl(home), null);

  // Symlink config.json must be rejected.
  const outside = path.join(home, 'outside.json');
  fs.writeFileSync(outside, JSON.stringify({ discordWebhookUrl: PLACEHOLDER_WEBHOOK }), { mode: 0o600 });
  const cfgPath = path.join(home, '.gemini', 'autoagy', 'config.json');
  fs.rmSync(cfgPath, { force: true });
  fs.symlinkSync(outside, cfgPath);
  assert.equal(loadDiscordWebhookUrl(home), null);

  // Hardlink config.json (nlink > 1) must be rejected.
  fs.rmSync(cfgPath, { force: true });
  fs.linkSync(outside, cfgPath);
  assert.equal(loadDiscordWebhookUrl(home), null);
  fs.rmSync(cfgPath, { force: true });

  // Valid regular config.json succeeds.
  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK }, 0o600);
  assert.equal(loadDiscordWebhookUrl(home), PLACEHOLDER_WEBHOOK);
});

test('formatAlertPayload strictly allowlists tools/platforms, hashes session IDs, omits hostname/rationale, and curlArgs hardens curl', () => {
  const realHost = os.hostname();
  const payload = formatAlertPayload({
    type: 'consecutive_denials_stop',
    time: '2027-01-01T01:00:00Z',
    host: 'secret-corp-laptop.internal',
    platform: 'linux',
    tool: 'run_command',
    conversationId: SESSION_ID,
    consecutiveDenials: 3,
    risk: 'high',
    authorization: 'low',
    reason: UNIQUE_RATIONALE_MARKER + ' Bearer abcdef1234567890 ' + PLACEHOLDER_WEBHOOK,
  });
  assert.deepEqual(payload.allowed_mentions, { parse: [] });
  assert.match(payload.content, /consecutive_denials_stop/);
  assert.match(payload.content, /Time: 2027-01-01T01:00:00Z \| Platform: linux/);
  assert.match(payload.content, new RegExp(`Tool: run_command \\| Session: ${SESSION_HASH}`));
  assert.match(payload.content, /Consecutive denials: 3 \| Risk: high \| Authorization: low/);
  assert.match(payload.content, /Reason: Automatic review stopped this turn after 3 consecutive policy denials\./);
  assert.doesNotMatch(payload.content, /Host:/);
  assert.doesNotMatch(payload.content, new RegExp(UNIQUE_RATIONALE_MARKER + '|abcdef12|secret-corp-laptop|fake_placeholder_token|discord\\.com'));
  if (realHost && realHost.length > 2) {
    assert.equal(payload.content.includes(realHost), false);
  }

  // Custom/unknown tool, unknown platform, and raw hostname/session fragment must never leak.
  const custom = formatAlertPayload({
    type: 'receipt_retry_exhausted',
    time: '2027-01-01T01:00:00Z',
    host: 'private-host-xyz',
    platform: 'freebsd',
    tool: 'mcp_PRIVATE_PROJECT_ABC',
    conversationId: SESSION_ID,
    attempts: 3,
    receiptFailures: 3,
    failureStage: 'transport:receipt',
  });
  assert.match(custom.content, /Platform: other/);
  assert.match(custom.content, new RegExp(`Tool: other \\| Session: ${SESSION_HASH}`));
  assert.match(SESSION_HASH, /^[0-9a-f]{8}$/);
  assert.doesNotMatch(custom.content, /mcp_PRIVATE_PROJECT_ABC|private-host-xyz|abcdef12|freebsd/);
  if (realHost && realHost.length > 2) {
    assert.equal(custom.content.includes(realHost), false);
  }

  // Empty conversationId maps to "unknown".
  const emptySession = formatAlertPayload({
    type: 'receipt_retry_exhausted',
    tool: 'read_file',
    conversationId: '',
  });
  assert.match(emptySession.content, /Tool: read_file \| Session: unknown/);

  const args = curlArgs(4000);
  assert.equal(args[0], '-q');
  assert.ok(args.includes('--globoff'));
  assert.ok(args.includes('--proto') && args[args.indexOf('--proto') + 1] === '=https');
  assert.ok(args.includes('--proto-redir') && args[args.indexOf('--proto-redir') + 1] === '=https');
  assert.ok(args.includes('--max-redirs') && args[args.indexOf('--max-redirs') + 1] === '0');

  const cfg = formatCurlConfig(PLACEHOLDER_WEBHOOK, JSON.stringify(payload));
  assert.match(cfg, /^url = "https:\/\/discord\.com\/api\/webhooks\/123456789012345678\/fake_placeholder_token_0000"\ndata-raw = "\{.*"\n$/);
});

test('local mock server receives exactly 1 redacted alert on 3 consecutive transport:receipt failures and 0 policy strikes', async t => {
  const { endpoint, received } = await startMockDiscord(t);
  const { home, event } = fakeAgyEnv(t, [
    'bad-receipt', 'bad-receipt', 'bad-receipt',
    'bad-receipt', 'bad-receipt', 'bad-receipt',
    'bad-receipt', 'bad-receipt', 'bad-receipt',
    'allow',
  ]);
  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });

  for (let call = 1; call <= 3; call++) {
    const denied = await nativeHook({ ...event, stepIdx: call, toolCall: { ...event.toolCall, id: 'call-' + call } }, { home, notify: { endpoint, timeoutMs: 2000 } });
    assert.equal(denied.kind, 'deny');
    assert.match(denied.reason, /transport:receipt/);
    assert.doesNotMatch(denied.reason, /3 consecutive policy denials/);
    assert.equal(received.length, call);
  }
  assert.equal(received[0].method, 'POST');
  assert.match(received[0].json.content, /receipt_retry_exhausted/);
  assert.match(received[0].json.content, new RegExp(`Tool: run_command \\| Session: ${SESSION_HASH}`));
  assert.match(received[0].json.content, /Attempts: 3 \(receipt failures: 3\) \| Stage: transport:receipt/);
  assert.doesNotMatch(received[0].raw, /abcdef12|super_secret_token_999|internal\.example|fake_placeholder_token|Host:/);

  const nonceRows = fs.readFileSync(path.join(home, 'nonces'), 'utf8').trim().split('\n').map(l => JSON.parse(l));
  assert.equal(nonceRows.length, 9);
  const fullNonces = new Set();
  for (const pair of nonceRows) {
    assert.equal(pair.length, 2);
    assert.match(pair[0], /^[0-9a-f]{6,14}$/);
    assert.match(pair[1], /^[0-9a-f]{6,14}$/);
    assert.equal(pair[0].length + pair[1].length, 20);
    fullNonces.add(pair[0] + pair[1]);
  }
  assert.equal(fullNonces.size, 9);

  // Verify 3 consecutive receipt-exhausted tool calls still did NOT trigger a turn stop: 4th call passes and emits 0 alerts.
  const passed = await nativeHook({ ...event, stepIdx: 4, toolCall: { ...event.toolCall, id: 'call-4' } }, { home, notify: { endpoint, timeoutMs: 2000 } });
  assert.deepEqual(passed, { kind: 'pass' });
  assert.equal(received.length, 3);

  const decisionsRaw = fs.readFileSync(path.join(home, '.gemini', 'autoagy', 'logs', 'decisions.jsonl'), 'utf8');
  assert.doesNotMatch(decisionsRaw, /discord\.com|fake_placeholder_token/);
});

test('local mock server receives exactly 1 template alert on 3 consecutive policy denials without leaking custom tool, hostname, raw session ID or rationale', async t => {
  const { endpoint, received } = await startMockDiscord(t);
  const { home, event } = fakeAgyEnv(t, ['deny', 'deny', 'deny']);
  writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  const customToolEvent = {
    ...event,
    toolCall: { id: 'c-1', name: 'mcp_PRIVATE_PROJECT_ABC', args: { query: 'secret-query' } },
  };

  for (let i = 1; i <= 2; i++) {
    const res = await nativeHook({ ...customToolEvent, stepIdx: i, toolCall: { ...customToolEvent.toolCall, id: 'c-' + i } }, { home, notify: { endpoint, timeoutMs: 2000 } });
    assert.equal(res.kind, 'deny');
    assert.equal(received.length, 0, 'must not alert on denial #' + i);
  }

  const third = await nativeHook({ ...customToolEvent, stepIdx: 3, toolCall: { ...customToolEvent.toolCall, id: 'c-3' } }, { home, notify: { endpoint, timeoutMs: 2000 } });
  assert.equal(third.kind, 'deny');
  assert.match(third.reason, /3 consecutive policy denials/);
  assert.equal(received.length, 1);
  assert.match(received[0].json.content, /consecutive_denials_stop/);
  assert.match(received[0].json.content, new RegExp(`Tool: other \\| Session: ${SESSION_HASH}`));
  assert.match(received[0].json.content, /Consecutive denials: 3 \| Risk: high \| Authorization: low/);
  assert.match(received[0].json.content, /Reason: Automatic review stopped this turn after 3 consecutive policy denials\./);
  assert.doesNotMatch(received[0].raw, new RegExp(UNIQUE_RATIONALE_MARKER + '|mcp_PRIVATE_PROJECT_ABC|abcdef12|super_secret_token_999|sk-1234567890|fake_placeholder_token|Host:'));
  const realHost = os.hostname();
  if (realHost && realHost.length > 2) {
    assert.equal(received[0].raw.includes(realHost), false);
  }

  // 4th call while already stopped must NOT fire a duplicate alert.
  const fourth = await nativeHook({ ...customToolEvent, stepIdx: 4, toolCall: { ...customToolEvent.toolCall, id: 'c-4' } }, { home, notify: { endpoint, timeoutMs: 2000 } });
  assert.equal(fourth.kind, 'deny');
  assert.equal(received.length, 1);
});

test('cross-packet protocol violations and empty {} final responses fail closed without receipt-exhausted alerts', async t => {
  const { endpoint, received } = await startMockDiscord(t);
  for (const mode of ['cross-conflict', 'cross-dup', 'cross-early', 'blank']) {
    const { home, event, requests } = fakeAgyEnv(t, mode === 'blank' ? [mode, mode, mode] : [mode, 'allow']);
    writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
    const conv = 'multi-' + mode;
    const txDir = path.join(home, '.gemini/antigravity-cli/brain', conv, '.system_generated/logs');
    fs.mkdirSync(txDir, { recursive: true });
    const longMsg = '历史'.repeat(mode === 'cross-early' ? 66000 : 33000);
    const txPath = path.join(txDir, 'transcript_full.jsonl');
    fs.writeFileSync(txPath, JSON.stringify({
      type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: 0,
      content: '<USER_REQUEST>\n' + longMsg + '\n</USER_REQUEST>',
    }) + '\n');
    const out = await nativeHook({
      ...event, conversationId: conv, rootConversationId: conv, transcriptPath: txPath, lastUserInput: longMsg,
    }, { home, notify: { endpoint, timeoutMs: 2000 } });
    assert.equal(out.kind, 'deny');
    assert.match(out.reason, /transport:receipt/);
    assert.equal(requests().length, 1, mode + ' must not retry');
    assert.ok(requests()[0].packets >= (mode === 'cross-early' ? 3 : 2));
    assert.equal(received.length, 0, mode + ' must not send receipt-exhausted alert');
  }

  // Final {} fails as Parse across 3 attempts, never triggers receipt_retry_exhausted alert.
  const empty = fakeAgyEnv(t, ['empty-final', 'empty-final', 'empty-final']);
  writeWebhookConfig(empty.home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  const emptyOut = await nativeHook(empty.event, { home: empty.home, notify: { endpoint, timeoutMs: 2000 } });
  assert.equal(emptyOut.kind, 'deny');
  assert.equal(received.length, 0);
});

test('non-trigger conditions send 0 alerts: 2nd-attempt recovery, mixed parse+receipt, timeout, missing config', async t => {
  const { endpoint, received } = await startMockDiscord(t);

  const recovered = fakeAgyEnv(t, ['bad-receipt', 'allow']);
  writeWebhookConfig(recovered.home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  assert.deepEqual(await nativeHook(recovered.event, { home: recovered.home, notify: { endpoint, timeoutMs: 2000 } }), { kind: 'pass' });
  assert.equal(received.length, 0);

  const third = fakeAgyEnv(t, ['bad-receipt', 'bad-receipt', 'allow']);
  writeWebhookConfig(third.home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  assert.deepEqual(await nativeHook(third.event, { home: third.home, notify: { endpoint, timeoutMs: 2000 } }), { kind: 'pass' });
  assert.equal(readAllDecisions(path.join(third.home, '.gemini/autoagy')).at(-1).attempts, 3);
  assert.equal(received.length, 0);

  const mixed = fakeAgyEnv(t, ['parse-error', 'bad-receipt', 'bad-receipt']);
  writeWebhookConfig(mixed.home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  const mixedRes = await nativeHook(mixed.event, { home: mixed.home, notify: { endpoint, timeoutMs: 2000 } });
  assert.equal(mixedRes.kind, 'deny');
  assert.equal(received.length, 0);

  const timeoutHome = temporaryHome(t);
  writeWebhookConfig(timeoutHome, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  const timeoutRes = await nativeHook(recovered.event, {
    home: timeoutHome,
    notify: { endpoint, timeoutMs: 2000 },
    reviewer: { verify: () => 'stable', review() { throw new ReviewTimeoutError(); } },
  });
  assert.equal(timeoutRes.kind, 'deny');
  assert.equal(received.length, 0);

  const unconfigured = fakeAgyEnv(t, ['bad-receipt', 'bad-receipt', 'bad-receipt']);
  const unconfRes = await nativeHook(unconfigured.event, { home: unconfigured.home, notify: { endpoint, timeoutMs: 2000 } });
  assert.equal(unconfRes.kind, 'deny');
  assert.equal(received.length, 0);
});

test('webhook timeout or HTTP 500 is best-effort, actually hits mock server, and never breaks hook verdict or leaks URL', async t => {
  const slow = await startMockDiscord(t, (_req, res) => {
    const timer = setTimeout(() => { try { res.writeHead(204); res.end(); } catch {} }, 1500);
    timer.unref();
  });
  const failing = await startMockDiscord(t, (_req, res) => {
    res.writeHead(500);
    res.end('error');
  });

  // Measure sendDiscordAlert timeout directly (independent of child-process review latency).
  const directHome = temporaryHome(t);
  writeWebhookConfig(directHome, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
  const started = performance.now();
  const timeoutResult = await sendDiscordAlert({
    type: 'receipt_retry_exhausted', tool: 'run_command', conversationId: SESSION_ID, attempts: 3, receiptFailures: 3,
  }, { home: directHome, endpoint: slow.endpoint, timeoutMs: 150 });
  const elapsed = performance.now() - started;
  assert.deepEqual(timeoutResult, { sent: false, reason: 'timeout' });
  assert.equal(slow.received.length, 1);
  assert.ok(elapsed < 1000, 'notify timeout should abort promptly, took ' + elapsed + 'ms');

  for (const mock of [slow, failing]) {
    const beforeCount = mock.received.length;
    const { home, event } = fakeAgyEnv(t, ['bad-receipt', 'bad-receipt', 'bad-receipt']);
    writeWebhookConfig(home, { discordWebhookUrl: PLACEHOLDER_WEBHOOK });
    const out = await nativeHook(event, { home, notify: { endpoint: mock.endpoint, timeoutMs: 150 } });
    assert.equal(out.kind, 'deny');
    assert.match(out.reason, /transport:receipt/);
    assert.equal(mock.received.length, beforeCount + 1, 'expected hook to attempt POST to mock server');
    const records = readAllDecisions(path.join(home, '.gemini', 'autoagy'));
    assert.equal(records.length, 1);
    assert.doesNotMatch(JSON.stringify(records), /discord\.com|fake_placeholder_token/);
  }

  // Non-loopback test endpoint override must be rejected without making any request.
  const badOverride = await sendDiscordAlert({
    type: 'receipt_retry_exhausted', tool: 'run_command', conversationId: SESSION_ID, attempts: 3, receiptFailures: 3,
  }, { home: directHome, endpoint: 'http://example.com/hook', timeoutMs: 200 });
  assert.deepEqual(badOverride, { sent: false, reason: 'invalid_endpoint' });
});
