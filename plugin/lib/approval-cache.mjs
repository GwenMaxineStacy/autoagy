import fs from 'node:fs';
import path from 'node:path';
import { acquire, release } from './lock.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { privatePath } from './privacy.mjs';
import { unchanged } from './investigation.mjs';
import { controlField, forced } from './exemptions.mjs';

const ttl = 15 * 60 * 1000;
const limit = 64;
const miss = Object.freeze({ kind: 'miss' });
const disabled = { lookup: () => miss, save: () => false, discard: () => false };

export function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

const digest = value => createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');

// Derive proof from decoded operations and live metadata only. A refusal
// performs no proposed write, grant or command. Its evidence cannot justify
// re-executing the same action on an earlier approval.
function nativeEvidence(decoded) {
  const { op, call: { args }, target } = decoded;
  if (decoded.opaque) return;
  const only = (...fields) => Object.keys(args).every(k => k === 'toolSummary' || fields.includes(k));
  const read = { effect: 'read', version: 'local-read', targets: [target] };
  const refusal = file => ({ effect: 'refusal', version: 'local-refusal', targets: [file] });
  if (op === 'read' && only('Path','AbsolutePath','File','StartLine','EndLine','ByteOffset','MaxItems'))
    return read;
  if (op === 'find' && only('Path','DirectoryPath','SearchPath','SearchDirectory','Query','Pattern'))
    return read; // Single regular files only. No traversal or follow options.
  if (op === 'directory' && !args.Recursive && only('Path','DirectoryPath','Recursive'))
    return read;
  if (op === 'patch' && only('Path','FilePath','TargetFile','Content','Append','Overwrite',
      'Edits','Target','Replacement','TargetContent','ReplacementContent','ReplacementChunks'))
    return refusal(target);
  if (op === 'permission' && only('Path','Reason','reason') && args.Path)
    return refusal(args.Path);
  // Limit refusal evidence to literal commands with no shell operands.
  // No inference about the executable's effects, even if it looks read-only.
  if (op !== 'command' || args.IsDaemon ||
      !only('CommandLine','Cwd','IsDaemon','WaitMs','WaitMsBeforeAsync','NotificationTimeoutSeconds','BypassSandbox')) return;
  if (/^\/[a-zA-Z0-9._/-]+$/.test(decoded.line)) return refusal(decoded.line);

  // The hook's PATH cannot prove what a later shell executes. At most it
  // can invalidate a resolution-independent refusal when a candidate changes.
  if (!/^[A-Za-z][A-Za-z0-9_.-]{0,127}$/.test(decoded.line)) return;
  const search = process.env.PATH?.split(path.delimiter);
  if (!search || search.length > 64 || !path.isAbsolute(decoded.cwd ?? '') ||
      fs.realpathSync.native(decoded.cwd) !== decoded.cwd) return;
  const cwd = fs.lstatSync(decoded.cwd, { bigint: true });
  if (!cwd.isDirectory()) return;
  for (const dir of search) {
    if (!path.isAbsolute(dir) || path.resolve(dir) !== dir || privatePath(dir)) return;
    const candidate = path.join(dir, decoded.line);
    if (privatePath(candidate)) return;
    if (!fs.lstatSync(candidate, { throwIfNoEntry: false })) continue;
    fs.accessSync(candidate, fs.constants.X_OK);
    return { ...refusal(candidate), requires: 'deny_invocation',
      version: digest(['command-refusal', search, String(cwd.dev), String(cwd.ino)]) };
  }
}

// Nonrecursive listings of small flat workspace directories only. Keep
// names and metadata in memory, persist just the digest. Do not open files.
function listing(event, file, identify, required) {
  const missing = required && new Set(required);
  if (file === '/' || privatePath(file) || !event.workspacePaths.some(root => root !== '/' &&
      (file.startsWith(path.resolve(root) + '/') || (required && file === path.resolve(root))) &&
      fs.realpathSync.native(root) === path.resolve(root))) return;
  const stamp = () => {
    const st = fs.lstatSync(file, { bigint: true });
    if (!st.isDirectory() || fs.realpathSync.native(file) !== file) throw Error('Indirect listing');
    return [st.dev, st.ino, st.mode, st.uid, st.gid, st.ctimeNs, st.mtimeNs].join('.');
  };
  const before = stamp();
  const children = [];
  const dir = fs.opendirSync(file, { encoding: 'buffer' });
  try {
    for (let item; (item = dir.readSync());) {
      if (children.length >= 64 || !item.isFile()) return;
      const name = item.name.toString('utf8');
      if (!Buffer.from(name).equals(item.name)) return;
      const child = path.join(file, name);
      if (privatePath(child)) return;
      const id = identify(event, child);
      if (!id.cacheable) return;
      missing?.delete(child);
      children.push(digest([name, id.stamp]));
    }
  } finally { dir.closeSync(); }
  if (missing?.size || stamp() !== before) return;
  return { cacheable: true, stamp: digest([before, children.sort()]) };
}

export function repeatEvidence(event, decoded, provider, identify) {
  if (forced(event) || !decoded.valid) return;
  try {
    const proof = provider ? provider(structuredClone(event)) : nativeEvidence(decoded);
    const refusalOnly = !provider && proof?.effect === 'refusal';
    if (!proof || typeof proof.version !== 'string' || !proof.version.trim() ||
        !Array.isArray(proof.targets) || proof.targets.length > 32 ||
        (!refusalOnly && !['read', 'idempotent'].includes(proof.effect))) return;
    // A host deduplication guarantee must cover the exact operation and
    // recipient, including writes, grants and input sent to running tasks.
    const deduplicated = proof.effect === 'idempotent';
    if (deduplicated && (typeof proof.replayKey !== 'string' || !proof.replayKey.trim())) return;
    if (!refusalOnly && !deduplicated && (['patch','permission','task'].includes(decoded.op) ||
        decoded.call.args.IsDaemon || decoded.opaque)) return;
    const targets = new Map();
    for (const raw of proof.targets) {
      if (typeof raw !== 'string' || !raw || raw.split('/').includes('..')) return;
      const base = decoded.cwd ?? event.cwd;
      if (!path.isAbsolute(raw) && (!path.isAbsolute(base ?? '') || base.split('/').includes('..') ||
          fs.realpathSync.native(base) !== path.resolve(base))) return;
      const file = path.resolve(base || '/', raw);
      if (!provider && (privatePath(file) || /^\/(?:proc|dev|sys|run)(?:\/|$)/.test(file) ||
          (decoded.op !== 'directory' && raw.endsWith('/')) || fs.realpathSync.native(file) !== file)) return;
      const identity = !provider && decoded.op === 'directory'
        ? listing(event, file, identify) : identify(event, file, decoded);
      if (!identity?.cacheable) return;
      targets.set(file, identity.stamp);
    }
    if (decoded.target && !targets.has(path.resolve(event.cwd || '/', decoded.target))) return;
    return { effect: proof.effect, version: proof.version, targets: [...targets], localRead: !provider && proof.effect === 'read',
      refusalOnly, requires: provider ? undefined : proof.requires, replayKey: deduplicated ? proof.replayKey : undefined };
  } catch { return; }
}

export function policyRevision() {
  return digest(['guardian-0180-v7', process.env.AUTOAGY_DENY_THRESHOLD_BASIS_POINTS,
    ...['../prompts/policy.md','../prompts/policy_template.md','../agents/autoagy-guardian.md',
      'machines.mjs','paths.mjs','lock.mjs','connection.mjs','guardian.mjs','reviewer.mjs','review.mjs','investigation.mjs','approval-cache.mjs','tool-call.mjs','transport.mjs',
      'tool-fields.mjs','command-safety.mjs','exemptions.mjs','context.mjs','privacy.mjs','sandbox.mjs','history.mjs','network.mjs']
      .map(file => fs.readFileSync(new URL(file, import.meta.url), 'utf8'))]);
}

// The slot identifies an action. Active review controls retire that slot,
// but the stamp always covers the complete envelope except call/step IDs.
export function approvalCache(dir, event, scope, proof, identify) {
  const { rootConversationId: root, conversationId, stepIdx: step, toolCall, cwd, workspacePaths, ...rest } = event;
  if (typeof root !== 'string' || !root.trim()) return disabled;
  const session = digest(['v7', root, conversationId]);
  const folder = path.join(dir, 'approvals');
  const file = path.join(folder, session);
  const lock = file + '.lock';
  const args = Object.fromEntries(Object.entries(toolCall.args).filter(([key]) => !controlField(key)));
  const key = digest([toolCall.name, args, cwd, workspacePaths]);
  const { id, ...operation } = toolCall;
  const stamp = digest([operation, rest, proof, scope.revision]);
  const call = digest(id);
  function permits(outcome, reuse) {
    if (proof?.requires && proof.requires !== reuse) return false;
    if (reuse === 'deny_invocation') return outcome === 'deny' && proof?.refusalOnly && toolCall.name === 'run_command';
    if (reuse === 'same_read') return outcome === 'allow' && proof?.effect === 'read';
    return reuse === undefined && (outcome === 'deny' || (outcome === 'allow' && proof?.refusalOnly === false));
  }

  // Only a verified FINAL can request additional evidence. Derive its
  // location from the action, never from a model-supplied path. Recompute
  // the entire small directory so no evidence names need to be persisted.
  function siblings(required) {
    try {
      if (!proof?.localRead || proof.targets.length !== 1) return;
      const [file] = proof.targets[0];
      const parent = fs.lstatSync(file).isDirectory() ? file : path.dirname(file);
      return listing(event, parent, identify, required)?.stamp;
    } catch { return; }
  }
  const eligible = !!proof && Number.isSafeInteger(step) && step >= 0 &&
    typeof event.lastUserInput === 'string' && !!event.lastUserInput.trim();
  try {
    fs.mkdirSync(folder, { mode: 0o700, recursive: true });
    const st = fs.lstatSync(folder);
    if (!st.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o077) ||
        fs.realpathSync(folder) !== folder) return disabled;
  } catch { return disabled; }

  function read(now) {
    const st = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!st) return [];
    if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid() || (st.mode & 0o077)) throw Error('Unsafe cache');
    if (st.size > 131072) return [];
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const record = JSON.parse(fs.readFileSync(fd, 'utf8'));
      if (record.session !== session || !Array.isArray(record.entries) || record.entries.length > limit) return [];
      return record.entries.filter(e => e && Number.isSafeInteger(e.time) && ['allow','deny'].includes(e.outcome) && e.time <= now && now - e.time < ttl &&
        Number.isSafeInteger(e.step) && e.step >= 0 && [e.key, e.stamp, e.call].every(v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)));
    } catch { return []; }
    finally { fs.closeSync(fd); }
  }

  function publish(entries) {
    if (!entries.length) {
      if (fs.existsSync(file)) fs.unlinkSync(file);
      return;
    }
    const tmp = path.join(folder, randomUUID());
    try {
      fs.writeFileSync(tmp, JSON.stringify({ session, entries: entries.slice(-limit) }), { flag: 'wx', mode: 0o600 });
      fs.renameSync(tmp, file);
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* Already published or never created. */ }
    }
  }

  // Hold the lock only for synchronous metadata operations. Contention
  // requires a fresh review and never extends an existing approval.
  function update(action, outcome, sequence, evidence, reuse, related) {
    let owner;
    try { owner = acquire(lock); } catch { return false; }
    if (!owner) return false;
    try {
      const now = Date.now();
      const entries = read(now);
      const old = entries.find(e => e.key === key);
      const others = entries.filter(e => e.key !== key);
      if (action === 'save' && eligible) {
        if (old && old.step >= step) return false;
        const seal = digest([session, key, stamp, outcome, sequence, evidence, reuse, related, now]);
        publish([...others, { key, stamp, call, step, outcome, sequence, evidence, reuse, related, seal, time: now }]);
        return true;
      }
      if (action === 'lookup' && eligible && old && permits(old.outcome, old.reuse) &&
          old.stamp === stamp && old.call !== call && old.step < step &&
          old.seal === digest([session, key, stamp, old.outcome, old.sequence, old.evidence, old.reuse, old.related, old.time])) {
        const current = () => old.related === undefined ||
          (old.reuse === 'same_read' && typeof old.related === 'string' && siblings(new Set()) === old.related);
        if (current()) {
          publish([...others, { ...old, step, call }]);
          return { kind: 'hit', outcome: old.outcome, sequence: old.sequence, current };
        }
      }
      if (old || !entries.length) publish(others);
      return false;
    } catch { return false; }
    finally { release(lock, owner); }
  }
  return {
    lookup() {
      return update('lookup') || miss;
    },
    save(outcome, observed, sequence, reuse) {
      if (!eligible || !permits(outcome, reuse) || (reuse === 'deny_invocation' && observed.length)) return false;
      const extra = new Set();
      for (const item of observed) {
        if (!['file','metadata'].includes(item.kind)) return false;
        if (proof.targets.some(([file]) => file === item.file)) continue;
        if (reuse !== 'same_read' || item.kind !== 'file') return false;
        extra.add(item.file);
      }
      const related = extra.size ? siblings(extra) : undefined;
      if (extra.size && !related) return false;
      if (!unchanged(observed)) return false;
      return update('save', outcome, sequence, digest(observed), reuse, related);
    },
    discard: () => update('discard'),
  };
}
