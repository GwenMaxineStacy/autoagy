import { decodeCall } from './tool-call.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isWithin } from './paths.mjs';
import { privateStore, sensitive } from './privacy.mjs';
import { classifyCommand } from './command-safety.mjs';

const review = Object.freeze({ kind: 'review' });
const exempt = rule => ({ kind: 'exempt', rule });
const config = /^(?:hooks\.json|mcp[_-]?config\.json|plugin\.json(?:\.in)?|settings(?:\.local)?\.json|(?:agents|claude|gemini).*\.md|skill\.md)$/i;
const system = process.platform === 'darwin'
  ? /^\/(?:etc|proc|sys|dev|boot|bin|sbin|lib\d*|usr|var|run|root|opt|snap|lost\+found|system|library|applications|volumes|cores|private\/(?:etc|var(?!\/folders(?:\/|$))))(?:\/|$)/i
  : /^\/(?:etc|proc|sys|dev|boot|bin|sbin|lib\d*|usr|var|run|root|opt|snap|lost\+found)(?:\/|$)/;
const sensitiveStore = /(?:^|\/)(?:keyrings|Library\/(?:Keychains|Cookies))(?:\/|$)/i;
const sensitiveParent = /^\.(?:env.*|git|ssh|aws|gcloud|azure|config|kube|gnupg|docker|agents|vscode|gemini|codex|claude|local|cache|secrets?)$/i;
const metadata = new Set(['.gitignore', '.editorconfig', '.gitattributes', '.prettierignore', '.eslintignore']);
const protectedComponent = name => privateStore(name) || config.test(name) || sensitive(name);
const protectedName = name => name.startsWith('.') || protectedComponent(name);

// Exclude only the broad roots themselves. A separately declared project
// below one of these directories must still pass the ordinary path checks.
const broadRoots = new Set([
  '/', '/home', '/users', '/tmp', '/var', '/etc', '/mnt', '/media',
  '/private', '/private/tmp', '/private/var', '/private/var/folders', '/private/etc',
  '/system', '/library', '/volumes', '/applications', '/cores',
]);

function writeRoots(roots, home) {
  const homeReal = fs.realpathSync(home);
  // Never collapse '..' past an unchecked directory link.
  return roots.filter(root => path.isAbsolute(root) && !root.split('/').includes('..') && !root.includes('\\'))
    .map(root => path.resolve(root))
    .filter(root => !broadRoots.has(root.toLowerCase()) &&
      !isWithin(home, root) && !isWithin(homeReal, root));
}

// Even above a workspace root check links, system paths and credential stores.
// An ordinary hidden container such as .worktrees does not taint its contents.
function ordinary(raw, cwd, type, roots) {
  if (typeof raw !== 'string' || !raw.trim() || raw !== raw.trim() ||
      /[\x00-\x1f\\~$:*?\[\]{}]/.test(raw) || raw.split('/').includes('..') ||
      (!path.isAbsolute(raw) && !path.isAbsolute(cwd))) return false;
  const full = path.resolve(cwd, raw);
  if (full === '/' || system.test(full) || sensitiveStore.test(full)) return false;
  const workspace = roots.filter(r => r !== '/' && isWithin(full, r)).sort((a,b) => a.length - b.length)[0];
  if (type === 'write') {
    // On case-sensitive APFS the case-folded match may be a sibling.
    // Require a strict descendant so the walk verifies the root as a directory.
    if (!workspace || !full.startsWith(workspace + path.sep) ||
        (!path.isAbsolute(raw) && cwd.split('/').includes('..'))) return false;
    // accessSync uses real IDs. A different effective identity makes the check inconclusive.
    const uid = process.getuid?.();
    const gid = process.getgid?.();
    if (uid == null || gid == null || uid !== process.geteuid?.() || gid !== process.getegid?.()) return false;
  }
  let writeParent;
  let part = '/';
  for (const name of full.slice(1).split('/')) {
    part = path.join(part, name);
    const inRootPath = workspace && isWithin(workspace, part);
    const container = inRootPath && !isWithin(part, workspace) &&
      (type !== 'write' || name === '.worktrees');
    if (protectedComponent(name) || sensitiveParent.test(name) ||
        (name.startsWith('.') && !container && !(type === 'read' && part === full && metadata.has(name)))) return false;
    const stat = fs.lstatSync(part, { throwIfNoEntry: false });
    if (!stat) {
      if (type !== 'write' || inRootPath) return false;
      // The first missing component must be creatable in its existing parent.
      writeParent ??= path.dirname(part);
    } else if (part !== full || type === 'directory') {
      if (!stat.isDirectory()) return false;
    } else if (!stat.isFile() || stat.nlink !== 1) return false;
  }
  if (type === 'write') {
    // Any access error goes to review via classify. The host still enforces the write.
    fs.accessSync(writeParent ?? path.dirname(full), fs.constants.W_OK | fs.constants.X_OK);
    if (!writeParent) fs.accessSync(full, fs.constants.W_OK);
  }
  return true;
}

// Only trust literal directory rules in a repository. A negation or
// unreadable ignore file makes us walk the dependency tree normally.
function ignoresDependencies(parent, root) {
  let excluded = false;
  for (let dir = parent; dir !== path.dirname(dir); dir = path.dirname(dir)) {
    const ignore = path.join(dir, '.gitignore');
    const st = fs.lstatSync(ignore, { throwIfNoEntry: false });
    if (st) {
      if (!st.isFile() || st.nlink !== 1 || st.size > 65536) return false;
      const rules = fs.readFileSync(ignore, 'utf8').split(/\r?\n/);
      if (rules.some(rule => rule.startsWith('!'))) return false;
      if (rules.some(rule => /^(?:\*\*\/)?node_modules\/?$/.test(rule) ||
          (dir === parent && /^\/node_modules\/?$/.test(rule)))) excluded = true;
    }
    const git = fs.lstatSync(path.join(dir, '.git'), { throwIfNoEntry: false });
    if (git) return excluded && (git.isDirectory() || (git.isFile() && git.nlink === 1));
    if (dir === root) break;
  }
  return false;
}

// A parent override may re-include files even above the Git root. Check
// the entire ancestor chain without opening untrusted files or links.
// Descendant override files are caught by protectedName during traversal.
function hasSearchOverride(root) {
  for (let dir = root; ; dir = path.dirname(dir)) {
    for (const name of ['.ignore', '.rgignore']) {
      if (fs.lstatSync(path.join(dir, name), { throwIfNoEntry: false })) return true;
    }
    if (dir === path.dirname(dir)) return false;
  }
}

function cleanTree(root, skipsGit = true) {
  if (skipsGit && hasSearchOverride(root)) return false;
  const pending = [root];
  let remaining = 8192;
  while (pending.length) {
    const dir = fs.opendirSync(pending.pop());
    try {
      for (let item; (item = dir.readSync());) {
        if (--remaining < 0) return false;
        const file = path.join(dir.path, item.name);
        if (sensitiveStore.test(file)) return false;
        const st = fs.lstatSync(file);
        if (item.name === '.git') {
          if (skipsGit && (st.isDirectory() || (st.isFile() && st.nlink === 1))) continue;
          return false;
        }
        if (skipsGit && item.name === 'node_modules' && st.isDirectory() && ignoresDependencies(dir.path, root)) continue;
        if (protectedName(item.name) && !(metadata.has(item.name) && st.isFile())) return false;
        if (st.isDirectory()) pending.push(file);
        else if (!st.isFile() || st.nlink !== 1) return false;
      }
    } finally { dir.closeSync(); }
  }
  return true;
}

export function controlField(key) {
  return /retry|escalat|forcereview|forcereapproval|mustreview|requirereview|bypasssandbox|additionalpermissions|unsandboxed|elevated|sandboxdenied|sandboxfailure|sandboxpermissions/.test(key.replace(/[_-]/g, '').toLowerCase());
}

export function forced(event) {
  return [event, event.toolCall, event.toolCall?.args].some(obj => obj &&
    Object.entries(obj).some(([key, value]) => {
      if (value == null || !controlField(key)) return false;
      if (/^sandbox[_-]?permissions$/i.test(key)) return value !== 'use_default';
      return value !== false && value !== 0 && value !== '';
    }));
}

export const revoked = input => typeof input === 'string' &&
  /反悔|收回|算了|撤销|撤回|撤权|取消|停下|改主意|禁止|不再允许|不要|不得再|停止|不允许|未经授权|别再|不要再|拒绝|不准|不得|\b(?:revok\w*|withdraw\w*|forbid\w*|unauthori[sz]ed|stop|deny|do not|don't|no longer|cancel|abort|never mind)\b/i.test(input);

// Git may invoke repository-selected helpers even for a literal status
// or diff. Inspect simple local configuration without running Git. Delegate
// includes, worktrees, alternate repositories and unfamiliar keys to review.
function simpleGitConfig(cwd) {
  if (process.env.GIT_PAGER && process.env.GIT_PAGER !== 'cat') return false;
  if (Object.keys(process.env).some(k => /^GIT_(?:CONFIG|DIR|WORK_TREE|COMMON_DIR|EXTERNAL_DIFF|EXEC_PATH)/.test(k))) return false;
  const stat = file => fs.lstatSync(file, { throwIfNoEntry: false });
  for (let dir = cwd; ; dir = path.dirname(dir)) {
    if (stat(path.join(dir, 'HEAD')) && stat(path.join(dir, 'objects'))) return false;
    const git = path.join(dir, '.git');
    const entry = stat(git);
    if (entry) {
      if (!entry.isDirectory() || stat(path.join(git, 'commondir')) || stat(path.join(git, 'config.worktree'))) return false;
      const file = path.join(git, 'config');
      const info = stat(file);
      // An empty .git mount is not a repository. Keep checking its parents.
      if (!info && !fs.readdirSync(git).length) {
        if (dir === path.dirname(dir)) return true;
        continue;
      }
      if (!info?.isFile() || info.nlink !== 1 || info.size > 65536) return false;
      const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      try {
        const config = fs.readFileSync(fd, 'utf8');
        if (/[\\\0]/.test(config)) return false;
        const section = /^\[(?:core|remote "[^"]+"|branch "[^"]+"|user)\]$/i;
        const setting = /^(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks|url|fetch|remote|merge|name|email)\s*=/i;
        return config.split(/\r?\n/).every(raw => {
          const line = raw.trim();
          return !line || /^[#;]/.test(line) || section.test(line) || setting.test(line);
        });
      } finally { fs.closeSync(fd); }
    }
    if (dir === path.dirname(dir)) return true;
  }
}

// Unknown execution options need review even when the command itself is literal.
const commandFields = new Set(['CommandLine', 'Cwd', 'IsDaemon', 'WaitMs', 'WaitMsBeforeAsync',
  'toolSummary', 'NotificationTimeoutSeconds', 'BypassSandbox', 'sandboxPermissions', 'sandbox_permissions',
  // forced() has already routed active controls to review.
  'retryReason', 'Escalation', 'force_review', 'forceReapproval', 'mustReview', 'requireReview',
  'additional_permissions', 'unsandboxed', 'elevated', 'sandboxDenied', 'sandbox_failure']);

function command(event, home, decoded) {
  const {cwd,call:{args}} = decoded;
  const line = decoded.line.trim();
  const check = (p, type) => ordinary(p, cwd, type, event.workspacePaths);
  const override = /^(?:env(?:ironment)?(?:variables)?|shell|workdir|workingdirectory|args|argv|executable|interpreter|stdin|path|home|git_.+|(?:dy)?ld_.+|bash_env|node_options|pythonpath|ripgrep_config_path)$/i;
  if ([event, event.toolCall].some(source => Object.keys(source).some(key =>
        !(source === event.toolCall && key === 'args') && override.test(key))) ||
      args.IsDaemon || !path.isAbsolute(cwd) || !check(cwd, 'directory') || line.length > 8192 ||
      Object.keys(args).some(k => !commandFields.has(k)) ||
      /[$`{}<>()\n\r\\]/.test(line)) return review;
  const read = p => check(p, 'read');
  const directory = p => check(p, 'directory');
  const tree = (p, skipsGit = false) => read(p) || (directory(p) && cleanTree(path.resolve(cwd, p), skipsGit));
  const rgConfigured = Boolean(process.env.RIPGREP_CONFIG_PATH || args.RIPGREP_CONFIG_PATH);
  let safeGit;
  const git = () => safeGit ??= simpleGitConfig(path.resolve(cwd));
  const result = classifyCommand(line, { read, directory, tree, protectedName, rgConfigured, git });
  return result.target ? { ...result, target: path.resolve(cwd, result.target) } : result;
}

export function classify(event, home = os.homedir(), decoded = decodeCall(event)) {
  const { call:{name,args}, op, target, action } = decoded;
  if (!decoded.valid || decoded.opaque || forced(event)) return review;
  if (op === 'coordination') {
    return Object.keys(args).every(k => k === decoded.field || k === 'toolSummary' || controlField(k))
      ? exempt('coordination') : review;
  }
  if (op === 'task') {
    const read = name === 'manage_task' ? ['list','status'] : name === 'manage_subagents' ? ['list'] : [];
    return read.includes(action) && Object.keys(args).every(k => ['Action','TaskId','TaskID','WaitMs','toolSummary'].includes(k))
      ? exempt('coordination') : review;
  }
  const cwd = event.cwd ?? '';
  const check = type => ordinary(target, cwd, type,
    type === 'write' ? writeRoots(event.workspacePaths, home) : event.workspacePaths);
  try {
    if (op === 'command') return command(event, home, decoded);
    if (op === 'patch' && check('write')) return exempt('workspace-write');
    if (op === 'read' && check('read')) return exempt('file');
    if (op === 'directory' && !args.Recursive && check('directory')) return exempt('directory');
    if (op === 'find' &&
        !Object.keys(args).some(k => /ignore/i.test(k) || (/hidden|follow/i.test(k) && args[k]) ||
          (/glob|include|pattern/i.test(k) && /[/\\]|\.\.|\.git\b/i.test(String(args[k])))) &&
        (check('read') || (check('directory') && cleanTree(path.resolve(cwd, target))))) return exempt('search');
  } catch { return review; }
  return review;
}
