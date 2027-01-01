import fs from 'node:fs';
import path from 'node:path';
import { acquire, release } from './lock.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { controlField } from './exemptions.mjs';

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

// The slot identifies an action, the stamp identifies this version of its
// target. Keeping them separate lets a changed target evict the old grant.
export function approvalCache(dir, event, scope, identity, decoded) {
  const { rootConversationId: root, conversationId, stepIdx: step, toolCall, cwd, workspacePaths } = event;
  if (typeof root !== 'string' || !root.trim() || decoded?.op !== 'command') return disabled;
  const session = digest(['v4', root, conversationId]);
  const folder = path.join(dir, 'approvals');
  const file = path.join(folder, session);
  const lock = file + '.lock';
  const args = Object.fromEntries(Object.entries(toolCall.args).filter(([key]) =>
    key !== 'toolSummary' && !controlField(key)));
  const key = digest([toolCall.name, args, cwd, workspacePaths]);
  const stamp = digest([identity, event.mode, event.permissionMode, event.sandbox, scope.revision]);
  const call = digest(toolCall.id);
  const eligible = scope.kind === 'lookup' && Number.isSafeInteger(step) && step >= 0 &&
    (identity.cacheable || scope.stateless) && typeof event.lastUserInput === 'string' && !!event.lastUserInput.trim();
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
    if (st.size > 32768) return [];
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const record = JSON.parse(fs.readFileSync(fd, 'utf8'));
      if (record.session !== session || !Array.isArray(record.entries) || record.entries.length > limit) return [];
      return record.entries.filter(e => e && Number.isSafeInteger(e.time) && e.time <= now && now - e.time < ttl &&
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
  function update(action) {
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
        publish([...others, { key, stamp, call, step, time: now }]);
        return true;
      }
      if (action === 'lookup' && eligible && old && old.stamp === stamp && old.call !== call && old.step < step) {
        publish([...others, { ...old, step, call }]);
        return true;
      }
      if (old || !entries.length) publish(others);
      return false;
    } catch { return false; }
    finally { release(lock, owner); }
  }
  return { lookup: () => update('lookup') ? { kind: 'hit' } : miss,
    save: () => update('save'), discard: () => update('discard') };
}
