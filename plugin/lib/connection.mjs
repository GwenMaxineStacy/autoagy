// One private listener per registered native root. No endpoint, credential,
// role or shutdown instruction is ever taken from tool arguments.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fork } from 'node:child_process';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { guardianSessions } from './guardian.mjs';
import { nativeHook } from './review.mjs';
import { canonical, policyRevision } from './approval-cache.mjs';
import { appendDecision } from './telemetry.mjs';

const here = fileURLToPath(import.meta.url);
const home = os.homedir();
const data = path.join(home, '.gemini/autoagy');
const links = path.join(data, 'connections');
const socketName = './request.sock';
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const nonce = () => randomBytes(32).toString('hex');
const deny = { kind: 'deny', reason: 'Guardian identity or connection unavailable. Request a fresh review.' };
function check(ok) { if (!ok) throw Error('Unverified Guardian connection'); }
const stat = file => fs.lstatSync(file, { throwIfNoEntry: false });
const owned = st => st && st.uid === process.getuid() && !(st.mode & 0o022);
function directory(dir, create = false, privateOnly = false) {
  if (create) {
    try { fs.mkdirSync(dir, { mode: 0o700 }); }
    catch (e) { if (e.code !== 'EEXIST') throw e; }
  }
  const st = stat(dir);
  check(owned(st) && st.isDirectory() && (!privateOnly || !(st.mode & 0o077)) && fs.realpathSync.native(dir) === dir);
  return [st.dev, st.ino, st.birthtimeMs];
}
function readPrivate(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const st = fs.fstatSync(fd);
    check(owned(st) && st.isFile() && !(st.mode & 0o077) && st.nlink === 1 && st.size === 64);
    const value = fs.readFileSync(fd, 'utf8');
    check(/^[a-f0-9]{64}$/.test(value));
    return value;
  } finally { fs.closeSync(fd); }
}

const folder = id => path.join(links, hash(id));
// Publish a nonempty directory atomically even if two roots race for the same
// caller. These names contain only digests, never instructions or grants.
function claim(id, binding, register) {
  const dir = folder(id);
  directory(dir, register, true);
  const dest = path.join(dir, 'identity');
  if (register && !stat(dest)) {
    const tmp = fs.mkdtempSync(path.join(dir, 'claim-'));
    const file = path.join(tmp, 'binding');
    try {
      fs.writeFileSync(file, binding, { flag: 'wx', mode: 0o600 });
      fs.renameSync(tmp, dest);
    } catch (e) {
      if (stat(file)) fs.unlinkSync(file);
      fs.rmdirSync(tmp);
      if (!['EEXIST','ENOTEMPTY'].includes(e.code)) throw e;
    }
  }
  directory(dest, false, true);
  check(readPrivate(path.join(dest, 'binding')) === binding);
}

function identity(event, register = false) {
  const { rootConversationId: root, conversationId: caller } = event;
  check([root, caller].every(id => typeof id === 'string' && /^[\w-]{1,128}$/.test(id)));
  check(process.getuid() === process.geteuid());
  directory(home);
  directory(path.join(home, '.gemini'));
  directory(data, register);
  directory(links, register, true);
  const expand = s => typeof s === 'string' && s.replace(/^~\//, () => home + '/');
  const artifact = expand(event.artifactDirectoryPath);
  const brain = ['antigravity-cli','antigravity','antigravity-ide']
    .map(app => path.join(home, '.gemini', app, 'brain'))
    .find(dir => artifact === path.join(dir, caller));
  check(brain);
  directory(path.dirname(brain));
  directory(brain);
  const rootDir = path.join(brain, root);
  const binding = hash([root, rootDir, directory(rootDir)]);
  const callerBinding = caller === root ? binding : hash([binding, caller, directory(artifact)]);
  if (event.hookEventName !== 'SessionStart' || event.transcriptPath) {
    const file = expand(event.transcriptPath);
    check(file && ['transcript.jsonl','transcript_full.jsonl'].some(name =>
      file === path.join(artifact, '.system_generated/logs', name)));
  }
  if (event.hookEventName === 'PreToolUse') {
    for (const base of new Set([rootDir, artifact])) {
      const generated = path.join(base, '.system_generated');
      directory(generated);
      const logs = path.join(generated, 'logs');
      directory(logs);
      for (const name of ['transcript.jsonl', 'transcript_full.jsonl']) {
        const entry = stat(path.join(logs, name));
        if (entry) check(owned(entry) && entry.isFile() && entry.nlink === 1);
      }
    }
  }
  claim(root, binding, register && root === caller);
  if (root !== caller) claim(caller, callerBinding, register);
  return binding;
}

function ownerEnvironment() {
  const names = ['HOME','PATH','SHELL','USER','LOGNAME','LANG','LC_ALL','SSL_CERT_FILE','SSL_CERT_DIR',
    'HTTPS_PROXY','HTTP_PROXY','NO_PROXY','ALL_PROXY','https_proxy','http_proxy','no_proxy','all_proxy',
    'XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS','RIPGREP_CONFIG_PATH','AUTOAGY_DENY_THRESHOLD_BASIS_POINTS',
    'GIT_PAGER', ...Object.keys(process.env).filter(k => /^GIT_(CONFIG|DIR|WORK_TREE|COMMON_DIR|EXTERNAL_DIFF|EXEC_PATH)/.test(k))];
  return Object.fromEntries(names.sort().filter(k => process.env[k] !== undefined).map(k => [k, process.env[k]]));
}
function runtime() {
  // Do not run a new hook against stale code, threshold or shell settings.
  return hash([here, policyRevision(), ownerEnvironment()]);
}

// Each connection carries one bounded request. Both sides prove possession
// of the per-owner key before the hook transmits user history or tool data.
const sign = (key, ...parts) => createHmac('sha256', key).update(JSON.stringify(parts)).digest('hex');
function verify(value, expected) {
  check(typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) &&
    timingSafeEqual(Buffer.from(value, 'hex'), Buffer.from(expected, 'hex')));
}
function wire(socket, limit) {
  socket.setEncoding('utf8');
  socket.on('error', () => socket.destroy());
  // Deadline for this request only. There is no timer on the owner or Guardian.
  const deadline = setTimeout(() => socket.destroy(), 98000);
  socket.once('close', () => clearTimeout(deadline));
  let pending, buffer = '';
  const closed = () => { pending?.reject(Error('Disconnected')); pending = undefined; };
  socket.on('close', closed);
  socket.on('end', closed);
  socket.on('data', chunk => {
    buffer += chunk;
    if (!pending || buffer.length > limit) return socket.destroy();
    if (!buffer.includes('\n')) return;
    try {
      check(buffer.indexOf('\n') === buffer.length - 1);
      pending.resolve(JSON.parse(buffer));
      pending = undefined;
      buffer = '';
    } catch { socket.destroy(); }
  });
  return {
    read: (size = limit) => new Promise((resolve, reject) => {
      limit = size;
      check(!pending && !socket.destroyed && !socket.readableEnded);
      pending = { resolve, reject };
    }),
    send: obj => socket.write(JSON.stringify(obj) + '\n'),
  };
}

async function request(event, binding) {
  const key = readPrivate('key');
  const st = stat(socketName);
  check(owned(st) && st.isSocket() && !(st.mode & 0o077));
  const socket = net.createConnection(socketName);
  try {
    const io = wire(socket, 1024 * 1024);
    const a = nonce();
    io.send({ a });
    const { b, proof } = await io.read();
    check(typeof b === 'string' && /^[a-f0-9]{64}$/.test(b));
    const session = [binding, runtime(), a, b];
    verify(proof, sign(key, 'owner', session));
    const mac = sign(key, 'hook', session, event);
    io.send({ event, mac });
    const { reply, seal } = await io.read();
    verify(seal, sign(key, 'reply', mac, reply));
    check(identity(event) === binding && readPrivate('key') === key);
    return reply;
  } finally { socket.destroy(); }
}

async function serve(start) {
  process.umask(0o077);
  const root = start.rootConversationId;
  check(start.hookEventName === 'SessionStart' && root === start.conversationId);
  const binding = identity(start);
  const revision = runtime();
  const dir = folder(root);
  process.chdir(dir); // Short relative socket name even under a long macOS HOME.
  const owner = new AbortController();
  const sessions = guardianSessions(home,
    fault => appendDecision(data, { category: 'guardian-fault', ...fault }),
    id => claim(id, hash(['reviewer', binding, nonce()]), true));
  const options = { home, sessions, lifetime: owner.signal };
  const key = nonce();
  let epoch = nonce();
  const permissions = new Map();
  const clients = new Set();
  async function handle(socket) {
    const io = wire(socket, 256);
    const { a } = await io.read();
    check(typeof a === 'string' && /^[a-f0-9]{64}$/.test(a));
    const b = nonce();
    const session = [binding, revision, a, b];
    io.send({ b, proof: sign(key, 'owner', session) });
    const { event, mac } = await io.read(24 * 1024 * 1024);
    verify(mac, sign(key, 'hook', session, event));
    check(event.rootConversationId === root && identity(event) === binding && runtime() === revision);
    const start = event.hookEventName === 'SessionStart';
    // Invalidate the entire root's approvals on an observed permission
    // transition, even if the original mode is later restored. Different
    // callers can legitimately have different steady-state restrictions.
    const caller = event.conversationId;
    const fields = ['mode', 'permissionMode', 'sandbox', 'sandboxPermissions', 'sandbox_permissions',
      'additionalPermissions', 'additional_permissions'];
    if (start) {
      epoch = nonce();
      permissions.delete(caller);
    } else if (event.hookEventName === 'PreToolUse' || fields.some(k => Object.hasOwn(event, k))) {
      const snapshot = hash(canonical(fields.map(k => [Object.hasOwn(event, k), event[k]])));
      if (permissions.has(caller) && permissions.get(caller) !== snapshot) epoch = nonce();
      permissions.set(caller, snapshot);
    }
    const stamp = epoch;
    const current = () => {
      try {
        return !owner.signal.aborted && !socket.destroyed && !socket.readableEnded &&
          epoch === stamp && identity(event) === binding && runtime() === revision && readPrivate('key') === key;
      } catch { return false; }
    };
    check(['SessionStart','PreToolUse','PostToolUse','PreInvocation'].includes(event.hookEventName));
    const result = start && event.conversationId === root ? { kind: 'pass' } :
      await nativeHook(event, { ...options, connection: { epoch, current } });
    const reply = current() ? result : deny;
    io.send({ reply, seal: sign(key, 'reply', mac, reply) });
    socket.end();
  }
  const server = net.createServer(socket => {
    clients.add(socket);
    socket.once('close', () => clients.delete(socket));
    handle(socket).catch(() => socket.destroy());
  });
  server.maxConnections = 64;
  let published = false;
  async function stop() {
    if (owner.signal.aborted) return;
    if (server.listening) server.close();
    for (const client of clients) client.destroy();
    owner.abort();
    await sessions.closed(root);
    if (published) {
      try { if (readPrivate('key') === key) fs.unlinkSync('key'); }
      catch { /* Leave an unrecognized endpoint blocked. */ }
    }
  }
  try {
    // The cross-process owner lock is acquired before Guardian is spawned.
    check(!stat(socketName) && !stat('key'));
    check((await nativeHook(start, options)).kind === 'pass');
    fs.writeFileSync('key', key, { flag: 'wx', mode: 0o600 });
    published = true;
    process.once('SIGTERM', () => void stop());
    server.on('error', () => void stop());
    server.listen(socketName);
  } catch { await stop(); }
}

export async function commandHook(event) {
  try {
    if (Object.hasOwn(process.env, 'AUTOAGY_REVIEW_DEPTH')) {
      return event.hookEventName === 'SessionStart' ? { kind: 'pass' } : nativeHook(event);
    }
    const start = event.hookEventName === 'SessionStart';
    const root = event.rootConversationId;
    // Legacy hosts without SessionStart retain their one-shot path. Once
    // either ID is registered, missing or damaged routing must fail closed.
    if (!start && !Object.hasOwn(event, 'artifactDirectoryPath') &&
        !stat(folder(root ?? null)) && !stat(folder(event.conversationId ?? null))) return nativeHook(event);
    const binding = identity(event, start);
    process.chdir(folder(root));
    if (start && root === event.conversationId && !stat(socketName) && !stat('key')) {
      const child = fork(here, ['--owner'], { detached: true, env: ownerEnvironment(), stdio: ['ignore','ignore','ignore','ipc'] });
      child.on('error', () => {});
      child.send({ hookEventName: 'SessionStart', rootConversationId: root, conversationId: root,
        artifactDirectoryPath: event.artifactDirectoryPath, cwd: event.cwd, workspacePaths: event.workspacePaths });
      child.disconnect();
      child.unref();
    }
    if (start) {
      for (let i = 0; i < 200 && !stat(socketName); ++i) await delay(15);
    }
    return await request(event, binding);
  } catch { return deny; }
}

if (process.argv[1] === here && process.argv[2] === '--owner' && process.send) {
  process.once('message', start => { void serve(start).catch(() => { process.exitCode = 1; }); });
}
