import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';

const ownerName = /^([1-9]\d{0,9})-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const DARWIN_PY = [
  '/Library/Developer/CommandLineTools/usr/bin/python3',
  '/Applications/Xcode.app/Contents/Developer/usr/bin/python3',
  '/opt/homebrew/bin/python3',
  '/usr/local/bin/python3',
  '/usr/bin/python3',
];
// proc_pidinfo(pid, PROC_PIDTBSDINFO=3, 0, buf, 136): pbi_start_tvsec/usec at offset 120.
const DARWIN_START_SCRIPT = [
  'import ctypes,struct,sys',
  'lib=ctypes.CDLL("/usr/lib/libSystem.B.dylib")',
  'fn=lib.proc_pidinfo',
  'fn.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_int]',
  'fn.restype=ctypes.c_int',
  'b=ctypes.create_string_buffer(136)',
  'if fn(int(sys.argv[1]),3,0,b,136)!=136: sys.exit(1)',
  's,u=struct.unpack_from("<QQ",b,120)',
  'print(s*1000000+u)',
].join('\n');

let darwinPython;
let selfIdentity;

function darwinStartUs(pid) {
  if (darwinPython === undefined) {
    darwinPython = DARWIN_PY.find((bin) => {
      try { fs.accessSync(bin, fs.constants.X_OK); return true; }
      catch { return false; }
    }) ?? null;
  }
  if (darwinPython) {
    const out = execFileSync(darwinPython, ['-I', '-S', '-c', DARWIN_START_SCRIPT, String(pid)], {
      env: {}, timeout: 1000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (!/^\d+$/.test(out)) throw Error('Missing process identity');
    return out;
  }
  const out = execFileSync('/bin/ps', ['-p', String(pid), '-o', 'lstart='], {
    env: { LC_ALL: 'C', TZ: 'UTC' }, timeout: 1000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
  const ms = out ? Date.parse(out + ' UTC') : NaN;
  if (!Number.isFinite(ms) || ms <= 0) throw Error('Missing process identity');
  return String(Math.trunc(ms) * 1000);
}

// Linux /proc stat field 22 (ticks since boot), or macOS proc_pidinfo start time (epoch us).
function startTicks(pid) {
  if (pid === process.pid && selfIdentity) return selfIdentity;
  let id;
  if (process.platform === 'darwin') {
    id = darwinStartUs(pid);
  } else {
    const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
    id = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19];
    if (!/^\d+$/.test(id)) throw Error('Missing process identity');
  }
  if (pid === process.pid) selfIdentity = id;
  return id;
}

function ownerGone(pid, marker) {
  try { process.kill(pid, 0); }
  catch (err) { return err.code === 'ESRCH'; }
  if (!marker) return false;
  const st = fs.lstatSync(marker);
  if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid() || st.size > 32) return false;
  const recorded = fs.readFileSync(marker, 'utf8');
  const ticks = startTicks(pid);
  if (recorded) return /^\d+$/.test(recorded) && recorded !== ticks;
  // Old empty markers have no process identity. Never evict on age alone.
  if (st.birthtimeMs <= 0 || Date.now() - st.birthtimeMs <= 120000) return false;
  if (process.platform === 'darwin') {
    return Number(ticks) / 1000 > st.birthtimeMs + 2000;
  }
  const hz = Number(execFileSync('/usr/bin/getconf', ['CLK_TCK'], { timeout: 500, encoding: 'utf8' }));
  const boot = Number(/^btime (\d+)$/m.exec(fs.readFileSync('/proc/stat', 'utf8'))?.[1]);
  return hz > 0 && boot > 0 && (boot + Number(ticks) / hz) * 1000 > st.birthtimeMs + 2000;
}

// Only remove a recognized owner's unique marker and then an empty directory.
// A replacement lock always contains its own distinct marker.
function reap(dir, preparedName) {
  const st = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (!st) return true;
  if (!st.isDirectory() || st.uid !== process.getuid() || Date.now() - st.mtimeMs <= 30000) return false;
  const names = fs.readdirSync(dir);
  if (names.length > 1 || (preparedName && names.length && names[0] !== preparedName)) return false;
  if (preparedName || names.length) {
    const match = ownerName.exec(preparedName ?? names[0]);
    const marker = names.length ? path.join(dir, names[0]) : undefined;
    if (!match || !ownerGone(Number(match[1]), marker)) return false;
    if (marker) fs.unlinkSync(marker);
  }
  fs.rmdirSync(dir);
  return true;
}

export function acquire(lock) {
  const folder = path.dirname(lock);
  for (const name of fs.readdirSync(folder)) {
    if (!ownerName.test(name)) continue;
    try { reap(path.join(folder, name), name); }
    catch { /* Concurrent publication or inaccessible metadata. */ }
  }
  if (!reap(lock)) return false;
  const name = process.pid + '-' + randomUUID();
  const prepared = path.join(folder, name);
  fs.mkdirSync(prepared, { mode: 0o700 });
  try {
    fs.writeFileSync(path.join(prepared, name), startTicks(process.pid), { flag: 'wx', mode: 0o600 });
    fs.renameSync(prepared, lock);
    return name;
  } catch (error) {
    fs.rmSync(prepared, { recursive: true, force: true });
    throw error;
  }
}

export function release(lock, owner) {
  try {
    fs.unlinkSync(path.join(lock, owner));
    fs.rmdirSync(lock);
  } catch { /* A contender must verify expiry and ownership. */ }
}
