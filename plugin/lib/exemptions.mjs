import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isWithin } from './paths.mjs';
import { sensitive } from './privacy.mjs';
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
const protectedName = name => name.startsWith('.') || config.test(name) || sensitive(name);

// Exclude only the broad roots themselves. A separately declared project
// below one of these directories must still pass the ordinary path checks.
const broadRoots = new Set([
  '/', '/home', '/users', '/tmp', '/var', '/etc', '/mnt', '/media',
  '/private', '/private/tmp', '/private/var', '/private/var/folders', '/private/etc',
  '/system', '/library', '/volumes', '/applications', '/cores',
]);

function writeRoots(roots, home) {
  const homeReal = fs.realpathSync(home);
  return roots.filter(root => path.isAbsolute(root) &&
    !broadRoots.has(path.resolve(root).toLowerCase()) &&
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
  if (type === 'write' && !workspace) return false;
  // accessSync uses real IDs. A different effective identity makes the check inconclusive.
  if (type === 'write') {
    const uid = process.getuid?.();
    const gid = process.getgid?.();
    if (uid == null || gid == null || uid !== process.geteuid?.() || gid !== process.getegid?.()) return false;
  }
  let writeParent;
  let part = '/';
  for (const name of full.slice(1).split('/')) {
    part = path.join(part, name);
    const inRootPath = workspace && isWithin(workspace, part);
    const container = inRootPath && !isWithin(part, workspace);
    if (sensitive(name) || config.test(name) || sensitiveParent.test(name) ||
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

function command(event) {
  const args = event.toolCall.args;
  const cwd = args.Cwd ?? event.cwd;
  const line = args.CommandLine.trim();
  const check = (p, type) => ordinary(p, cwd, type, event.workspacePaths);
  if (!path.isAbsolute(cwd) || !check(cwd, 'directory') || line.length > 8192 ||
      Object.keys(args).some(k => /env|shell|stdin|input|workingdirectory|executable|interpreter/i.test(k) && args[k] != null) ||
      /[$`{}<>()\n\r\\]/.test(line)) return review;
  const read = p => check(p, 'read');
  const directory = p => check(p, 'directory');
  const tree = (p, skipsGit = false) => read(p) || (directory(p) && cleanTree(path.resolve(cwd, p), skipsGit));
  const rgConfigured = Boolean(process.env.RIPGREP_CONFIG_PATH || args.RIPGREP_CONFIG_PATH);
  const result = classifyCommand(line, { read, directory, tree, protectedName, rgConfigured });
  return result.target ? { ...result, target: path.resolve(cwd, result.target) } : result;
}

export function classify(event, home = os.homedir()) {
  const { name, args } = event.toolCall;
  if (forced(event)) return review;
  if (['ask_question', 'update_steps'].includes(name)) return exempt('coordination');
  if (['manage_task', 'manage_subagents'].includes(name)) {
    const actions = name === 'manage_task' ? ['list', 'status'] : ['list'];
    return actions.includes(args.Action) && Object.keys(args).every(k => ['Action', 'TaskId', 'TaskID', 'WaitMs', 'toolSummary'].includes(k))
      ? exempt('coordination') : review;
  }
  const cwd = event.cwd ?? '';
  const check = (p, type) => ordinary(p, cwd, type, event.workspacePaths);
  try {
    if (name === 'run_command') {
      return command(event);
    }
    const fields = Object.keys(args).filter(key => /path|folder|directory|root|files?$/i.test(key));
    if (fields.length !== 1) return review;
    const target = args[fields[0]];
    if (['write_file', 'edit_file', 'multi_replace_file_content', 'replace_file_content', 'sed_file'].includes(name)) {
      if (!['Path', 'TargetFile', 'FilePath'].includes(fields[0]) ||
          !ordinary(target, cwd, 'write', writeRoots(event.workspacePaths, home))) return review;
      if (['multi_replace_file_content', 'replace_file_content', 'sed_file'].includes(name) &&
          Object.keys(args).some(k => /script|command|expression/i.test(k))) return review;
      return exempt('workspace-write');
    }
    if (['read_file', 'view_file', 'view_file_outline', 'view_code_item'].includes(name) &&
        ['Path', 'AbsolutePath', 'File'].includes(fields[0]) && check(target, 'read')) return exempt('file');
    if (name === 'list_dir' && !args.Recursive && ['Path', 'DirectoryPath'].includes(fields[0]) &&
        check(target, 'directory')) return exempt('directory');
    if (['grep_search', 'find_by_name', 'search_files', 'list_files'].includes(name) &&
        ['Path', 'SearchPath', 'SearchDirectory', 'DirectoryPath'].includes(fields[0]) &&
        !Object.keys(args).some(k => (/hidden|ignorefiles|follow/i.test(k) && args[k]) ||
          (/glob|include|pattern/i.test(k) && /[/\\]|\.\.|\.git\b/i.test(String(args[k])))) &&
        (check(target, 'read') || (check(target, 'directory') && cleanTree(path.resolve(cwd, target))))) return exempt('search');
  } catch { return review; }
  return review;
}
