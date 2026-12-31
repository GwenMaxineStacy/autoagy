import os from 'node:os';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { privatePath, redact } from './privacy.mjs';

// Linux seccomp_data.arch and .nr. Refuse compatibility ABIs, sockets
// (including Unix sockets), process access, kernel keyrings and io_uring.
function filter() {
  const [arch, blocked] = {
    x64: [0xc000003e, [41, 42, 44, 46, 53, 101, 248, 249, 250, 307, 310, 311]],
    arm64: [0xc00000b7, [198, 199, 203, 206, 211, 117, 217, 218, 219, 269, 270, 271]],
  }[process.arch];
  const instructions = [[0x20, 4], [0x15, arch, 1], [6, 0x80000000], [0x20, 0],
    [0x45, 0x40000000, 0, 1], [6, 0x50001]];
  for (const nr of [...blocked, 425, 426, 427]) instructions.push([0x15, nr, 0, 1], [6, 0x50001]);
  instructions.push([6, 0x7fff0000]);
  const bytes = Buffer.alloc(instructions.length * 8);
  instructions.forEach(([code, k, yes = 0, no = 0], i) => {
    bytes.writeUInt16LE(code, i * 8);
    bytes[i * 8 + 2] = yes;
    bytes[i * 8 + 3] = no;
    bytes.writeUInt32LE(k, i * 8 + 4);
  });
  return bytes;
}

export function safeRoot(root, home) {
  return typeof root === 'string' && path.isAbsolute(root) && path.resolve(root) === root &&
    ![home, '/', '/home', '/tmp', '/var', '/etc', '/mnt', '/media'].includes(root) &&
    !home.startsWith(root + '/') && !privatePath(root) && !/[\x00-\x1f]/.test(root) &&
    fs.realpathSync(root) === root && fs.statSync(root).isDirectory();
}

const inaccessible = error => error.code === 'EACCES' || error.code === 'EPERM';

// A single inode scan covers ordinary package manager links. A hidden
// or out-of-tree alias makes the entire group untrusted.
function protectedContent(file, budget) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || !(st.mode & 0o444) || st.size > budget.bytes) return true;
    let tail = '';
    for (;;) {
      if (performance.now() >= budget.end) throw Error('Scan deadline');
      const n = fs.readSync(fd, budget.buffer);
      if (!n) return false;
      if ((budget.bytes -= n) < 0) return true;
      const text = tail + budget.buffer.toString('latin1', 0, n);
      if (redact(text) !== text) return true;
      tail = text.slice(-256);
    }
  } catch (error) {
    if (inaccessible(error)) return true;
    throw error;
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function projection(root) {
  const mounts = ['--ro-bind', root, root];
  const budget = { bytes: 64 * 1024 * 1024, end: performance.now() + 1100, buffer: Buffer.alloc(65536) };
  const pending = [root], links = new Map();
  let remaining = 24000;
  const hide = file => mounts.push('--ro-bind', '/dev/null', file);
  const mask = file => mounts.push('--tmpfs', file, '--remount-ro', file);
  // bwrap 0.12 counts --args entries too. Never expose a partial scan.
  function check() {
    if (--remaining < 0 || performance.now() >= budget.end || mounts.length > 8000) throw Error('Scan budget');
  }
  while (pending.length) {
    const parent = pending.pop();
    let dir;
    try {
      dir = fs.opendirSync(parent);
      for (let item; (item = dir.readSync());) {
        check();
        if (item.isSymbolicLink()) continue;
        const file = path.join(parent, item.name);
        if (item.isDirectory()) {
          // Project commands do not need to traverse dependency trees.
          // A specific dependency directory can be selected as its own root.
          if (privatePath(file) || item.name === 'node_modules' || !(fs.lstatSync(file).mode & 0o444)) mask(file);
          else pending.push(file);
          continue;
        }
        if (!item.isFile() || privatePath(file)) { hide(file); continue; }
        const st = fs.lstatSync(file, { bigint: true });
        if (st.nlink === 1n) {
          if (protectedContent(file, budget)) hide(file);
          continue;
        }
        const key = st.dev + ':' + st.ino;
        if (!links.has(key)) links.set(key, { count: Number(st.nlink), files: [] });
        links.get(key).files.push(file);
      }
    } catch (error) {
      if (parent === root || !inaccessible(error)) throw error;
      mask(parent);
    } finally { dir?.closeSync(); }
  }
  for (const { count, files } of links.values()) {
    if (count !== files.length || protectedContent(files[0], budget)) files.forEach(hide);
  }
  check();
  return mounts;
}

// Never run a PATH wrapper to discover its own executable. Only expose a
// resolved, executable Linux binary, and only inside the restricted mount.
export function gitMounts(cwd, home, search = process.env.PATH ?? '') {
  const directories = new Set([...search.split(path.delimiter), '/usr/bin', '/usr/local/bin',
    '/bin', '/opt/git/bin', path.join(home, '.local/bin'), path.join(home, 'bin')]);
  const opt = path.join(home, '.local/opt');
  try {
    for (const entry of fs.readdirSync(opt)) {
      if (!/^git(?:[-_.]|$)/i.test(entry)) continue;
      directories.add(path.join(opt, entry, 'bin'));
      directories.add(path.join(opt, entry, 'usr/bin'));
    }
  } catch (error) {
    if (!['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(error.code)) throw error;
  }
  for (const dir of directories) {
    if (!path.isAbsolute(dir)) continue;
    const candidate = path.resolve(dir, 'git');
    if (candidate.startsWith(cwd + '/') || privatePath(candidate)) continue;
    try {
      const real = fs.realpathSync(candidate);
      if (real.startsWith(cwd + '/') || privatePath(real) || !fs.statSync(real).isFile()) continue;
      fs.accessSync(real, fs.constants.X_OK);
      const fd = fs.openSync(real, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      try {
        const magic = Buffer.alloc(4);
        if (fs.readSync(fd, magic) !== 4 || magic.readUInt32BE() !== 0x7f454c46) continue;
      } finally { fs.closeSync(fd); }
      return real === '/usr/bin/git' ? [] : ['--ro-bind', real, '/tools/git'];
    } catch { /* Skip unusable candidates without invoking them. */ }
  }
  return [];
}

export function investigateCommand({ Cwd, CommandLine }, home) {
  if (!safeRoot(Cwd, home) || typeof CommandLine !== 'string' || !CommandLine.trim()) throw Error('Missing command context');
  const args = ['--unshare-all', '--unshare-user', '--disable-userns', '--die-with-parent', '--new-session',
    '--cap-drop', 'ALL', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
    '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev-bind', '/dev/null', '/dev/null',
    ...gitMounts(Cwd, home),
    ...projection(Cwd), '--chdir', Cwd, '--remount-ro', '/'];
  // Use an anonymous, already unlinked file for the second input (BPF).
  const tmp = path.join(os.tmpdir(), 'autoagy-bpf-' + randomUUID());
  const fd = fs.openSync(tmp, 'wx+', 0o600);
  let result;
  try {
    fs.unlinkSync(tmp);
    const bytes = filter();
    if (fs.writeSync(fd, bytes, 0, bytes.length, 0) !== bytes.length) throw Error('Incomplete filter');
    result = spawnSync('/usr/bin/bwrap', ['--args', '0', '--seccomp', '3', '--',
      '/usr/bin/prlimit', '--nproc=64', '--cpu=2', '--as=1073741824', '--', '/bin/sh', '-c', CommandLine], {
      env: { PATH: '/tools:/usr/bin:/bin', LANG: 'C.UTF-8', GIT_OPTIONAL_LOCKS: '0', GIT_CONFIG_NOSYSTEM: '1',
        GIT_TERMINAL_PROMPT: '0', HOME: '/nonexistent' },
      stdio: ['pipe', 'pipe', 'pipe', fd], input: args.join('\0') + '\0',
      encoding: 'utf8', timeout: 2200, killSignal: 'SIGKILL',
    });
  } finally { fs.closeSync(fd); }
  if (result.error || !Number.isInteger(result.status) || /^bwrap:/.test(result.stderr)) throw Error('Sandbox unavailable');
  return redact('exit ' + result.status + '\n' + result.stdout + result.stderr);
}
