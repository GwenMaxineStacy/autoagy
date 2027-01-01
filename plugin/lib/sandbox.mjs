import os from 'node:os';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { isWithin } from './paths.mjs';
import { privatePath, redact } from './privacy.mjs';

const DARWIN = process.platform === 'darwin';
const BLOCKED_ROOTS = new Set(DARWIN
  ? ['/', '/home', '/users', '/tmp', '/var', '/etc', '/mnt', '/media',
     '/private', '/private/tmp', '/private/var', '/private/var/folders', '/private/etc',
     '/system', '/library', '/volumes', '/applications', '/cores']
  : ['/', '/home', '/tmp', '/var', '/etc', '/mnt', '/media']);
const MACHO_THIN_MAGIC = new Set([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe]);
const MACHO_FAT_MAGIC = new Set([0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca]);
const DARWIN_DEV_ROOTS = [
  '/Library/Developer/CommandLineTools',
  '/Applications/Xcode.app/Contents/Developer',
];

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
  if (typeof root !== 'string' || !path.isAbsolute(root) || path.resolve(root) !== root) return false;
  const key = DARWIN ? root.toLowerCase() : root;
  if (BLOCKED_ROOTS.has(key) || isWithin(home, root) || privatePath(root) || /[\x00-\x1f]/.test(root)) return false;
  try {
    // Use exactly the same spelling for the scan and the Seatbelt rules.
    if (DARWIN && fs.realpathSync.native(root) !== root) return false;
    return fs.realpathSync(root) === root && fs.statSync(root).isDirectory();
  } catch { return false; }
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

function scan(root) {
  const hiddenFiles = [], maskedDirs = [];
  const budget = { bytes: 64 * 1024 * 1024, end: performance.now() + 1100, buffer: Buffer.alloc(65536) };
  const pending = [root], links = new Map();
  let remaining = 24000, rules = 3;
  const hide = file => { hiddenFiles.push(file); rules += 3; };
  const mask = file => { maskedDirs.push(file); rules += 4; };
  // bwrap 0.12 counts --args entries too; keep the same rule budget on macOS.
  function check() {
    if (--remaining < 0 || performance.now() >= budget.end || rules > 8000) throw Error('Scan budget');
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
  return { hiddenFiles, maskedDirs };
}

function projection(root) {
  const { hiddenFiles, maskedDirs } = scan(root);
  const mounts = ['--ro-bind', root, root];
  for (const file of hiddenFiles) mounts.push('--ro-bind', '/dev/null', file);
  for (const dir of maskedDirs) mounts.push('--tmpfs', dir, '--remount-ro', dir);
  return mounts;
}

function isNativeBinary(fd) {
  const header = Buffer.alloc(8);
  const n = fs.readSync(fd, header, 0, 8, 0);
  if (n < 4) return false;
  const magic = header.readUInt32BE(0);
  if (!DARWIN) return magic === 0x7f454c46;
  if (MACHO_THIN_MAGIC.has(magic)) return true;
  if (!MACHO_FAT_MAGIC.has(magic) || n < 8) return false;
  // Distinguish Mach-O universal binaries from Java .class files (also 0xcafebabe).
  const count = (magic === 0xcafebabe || magic === 0xcafebabf)
    ? header.readUInt32BE(4) : header.readUInt32LE(4);
  return count >= 1 && count <= 32;
}

// Never run a PATH wrapper to discover its own executable. Only expose a
// resolved, native executable binary, and only inside the restricted sandbox.
export function gitMounts(cwd, home, search = process.env.PATH ?? '') {
  const defaults = DARWIN
    ? ['/opt/homebrew/bin', '/usr/local/bin', ...DARWIN_DEV_ROOTS.map(d => path.join(d, 'usr/bin')),
       '/opt/git/bin', path.join(home, '.local/bin'), path.join(home, 'bin')]
    : ['/usr/bin', '/usr/local/bin', '/bin', '/opt/git/bin', path.join(home, '.local/bin'), path.join(home, 'bin')];
  const directories = new Set([...search.split(path.delimiter), ...defaults]);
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
    if (isWithin(candidate, cwd) || privatePath(candidate)) continue;
    try {
      const real = fs.realpathSync(candidate);
      if (isWithin(real, cwd) || privatePath(real) || !fs.statSync(real).isFile()) continue;
      // On macOS /usr/bin/git is an xcrun stub that requires Xcode cache writes.
      if (DARWIN && real === '/usr/bin/git') continue;
      fs.accessSync(real, fs.constants.X_OK);
      const fd = fs.openSync(real, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      try {
        if (!isNativeBinary(fd)) continue;
      } finally { fs.closeSync(fd); }
      return real === '/usr/bin/git' ? [] : ['--ro-bind', real, '/tools/git'];
    } catch { /* Skip unusable candidates without invoking them. */ }
  }
  return [];
}

function sbplString(value) {
  if (/[\x00-\x1f]/.test(value)) throw Error('Unsafe sandbox path');
  return JSON.stringify(value);
}

function investigateDarwin(Cwd, CommandLine, home) {
  const { hiddenFiles, maskedDirs } = scan(Cwd);
  const externalGit = gitMounts(Cwd, home)[1];
  const devRoots = DARWIN_DEV_ROOTS.filter(d => fs.existsSync(d));
  const homebrewRoots = externalGit?.startsWith('/opt/homebrew/')
    ? ['/opt/homebrew/Cellar', '/opt/homebrew/opt', '/opt/homebrew/lib'].filter(d => fs.existsSync(d))
    : externalGit?.startsWith('/usr/local/Cellar/')
      ? ['/usr/local/Cellar', '/usr/local/opt', '/usr/local/lib'].filter(d => fs.existsSync(d))
      : [];
  const tmpBase = fs.realpathSync(os.tmpdir());
  const stage = fs.mkdtempSync(path.join(tmpBase, 'autoagy-sb-'));
  fs.chmodSync(stage, 0o700);
  const profileFile = path.join(stage, 'profile.sb');
  const toolsDir = path.join(stage, 'tools');
  try {
    if (externalGit) {
      fs.mkdirSync(toolsDir, { mode: 0o700 });
      fs.symlinkSync(externalGit, path.join(toolsDir, 'git'));
    }
    const sysSubpaths = ['/bin', '/sbin', '/usr', '/System', '/Library/Apple', ...devRoots, ...homebrewRoots];
    const ancestors = new Set(['/var', '/etc', '/tmp', '/private', '/dev']);
    for (const target of [Cwd, ...devRoots, ...homebrewRoots,
      '/private/var/select', '/private/var/db/timezone', '/private/etc/localtime',
      ...(externalGit ? [toolsDir, externalGit] : [])]) {
      for (let cur = path.dirname(target); cur !== '/'; cur = path.dirname(cur)) ancestors.add(cur);
    }
    const sysExpr = sysSubpaths.map(p => `(subpath ${sbplString(p)})`).join(' ');
    const gitExec = externalGit ? ` (literal ${sbplString(externalGit)})` : '';
    const rules = [
      '(version 1)',
      '(deny default)',
      '(deny file-write* (with errno EACCES))',
      '(deny network*)',
      '(deny system-socket)',
      '(deny syscall-unix (syscall-number SYS_socket SYS_socketpair SYS_connect SYS_bind SYS_listen SYS_accept SYS_sendto SYS_sendmsg SYS_ptrace))',
      '(allow process-fork)',
      `(allow process-exec ${sysExpr}${gitExec})`,
      '(allow signal (target same-sandbox))',
      '(allow process-info-pidinfo (target same-sandbox))',
      '(allow process-info-codesignature (target self))',
      '(allow sysctl-read)',
      '(allow file-read* (literal "/"))',
      '(allow file-read-metadata ' + [...ancestors].map(a => `(literal ${sbplString(a)})`).join(' ') + ')',
      `(allow file-read* file-map-executable ${sysExpr}${gitExec})`,
      '(allow file-read* (subpath "/private/var/select") (subpath "/private/var/db/timezone") (literal "/private/etc/localtime") ' +
        '(literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper"))',
      ...(externalGit ? [`(allow file-read* (literal ${sbplString(toolsDir)}) (literal ${sbplString(path.join(toolsDir, 'git'))}))`] : []),
      '(allow file-read-data file-write-data (subpath "/dev/fd"))',
      '(allow file-write-data (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper"))',
      '(allow file-ioctl (literal "/dev/null") (literal "/dev/dtracehelper"))',
      `(allow file-read* (subpath ${sbplString(Cwd)}))`,
      ...hiddenFiles.map(file => `(deny file-read* (with errno EACCES) (literal ${sbplString(file)}))`),
      ...maskedDirs.map(dir => `(deny file-read* (with errno EACCES) (subpath ${sbplString(dir)}))`),
    ];
    fs.writeFileSync(profileFile, rules.join('\n') + '\n', { flag: 'wx', mode: 0o600 });
    const envPath = [...(externalGit ? [toolsDir] : []), ...devRoots.map(d => path.join(d, 'usr/bin')), '/usr/bin', '/bin'].join(':');
    const result = spawnSync('/usr/bin/sandbox-exec', [
      '-f', profileFile, '/bin/sh', '-c', 'ulimit -t 2 && exec /bin/sh -c "$1"', 'sh', CommandLine,
    ], {
      cwd: Cwd,
      env: { PATH: envPath, LANG: 'C.UTF-8', GIT_OPTIONAL_LOCKS: '0', GIT_CONFIG_NOSYSTEM: '1',
        GIT_TERMINAL_PROMPT: '0', HOME: '/nonexistent' },
      encoding: 'utf8', timeout: 2200, killSignal: 'SIGKILL',
    });
    if (result.error || !Number.isInteger(result.status) || /^sandbox-exec:/.test(result.stderr)) throw Error('Sandbox unavailable');
    return redact('exit ' + result.status + '\n' + result.stdout + result.stderr);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

export function investigateCommand({ Cwd, CommandLine }, home) {
  if (!safeRoot(Cwd, home) || typeof CommandLine !== 'string' || !CommandLine.trim()) throw Error('Missing command context');
  if (DARWIN) return investigateDarwin(Cwd, CommandLine, home);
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
