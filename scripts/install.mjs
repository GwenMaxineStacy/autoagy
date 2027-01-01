#!/usr/bin/env node
// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin/plugin.json'), 'utf8'));
if (manifest.version !== JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version) {
  throw Error('Plugin and package versions differ.');
}
const files = [
  'plugin.json', 'hooks.json', 'agents/autoagy-guardian.md', 'LICENSE', 'LICENSES/Apache-2.0.txt', 'NOTICE',
  'bin/guard.sh', 'bin/hook.mjs', 'bin/cli.mjs', 'prompts/policy.md', 'prompts/policy_template.md',
  'lib/tool-call.mjs', 'lib/tool-fields.mjs', 'lib/context.mjs', 'lib/lock.mjs', 'lib/privacy.mjs', 'lib/network.mjs', 'lib/notify.mjs', 'lib/sandbox.mjs',
  'lib/connection.mjs', 'lib/guardian.mjs', 'lib/review.mjs', 'lib/reviewer.mjs', 'lib/history.mjs', 'lib/transport.mjs', 'lib/telemetry.mjs', 'lib/investigation.mjs', 'lib/machines.mjs',
  'lib/exemptions.mjs', 'lib/approval-cache.mjs', 'lib/command-safety.mjs', 'lib/paths.mjs',
];

function stage(parent) {
  const dir = path.join(parent, 'autoagy');
  // Exclusive creation prevents stale rules or executables from sneaking in.
  fs.mkdirSync(dir, { mode: 0o700 });
  for (const file of files) {
    const source = path.join(root, 'plugin', file);
    const target = path.join(dir, file);
    if (!fs.lstatSync(source).isFile()) throw Error('Invalid source file: ' + file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL);
  }
  return dir;
}

// Build privately first. An interrupted copy cannot publish half a plugin.
// Reuse an identical output, never overwrite local changes or extra files.
function identical(source, target) {
  if (!fs.lstatSync(target, { throwIfNoEntry: false })?.isDirectory()) return false;
  const names = fs.readdirSync(source);
  if (names.length !== fs.readdirSync(target).length) return false;
  return names.every((name) => {
    const from = path.join(source, name);
    const to = path.join(target, name);
    if (fs.lstatSync(from).isDirectory()) return identical(from, to);
    return fs.lstatSync(to, { throwIfNoEntry: false })?.isFile() &&
      fs.readFileSync(from).equals(fs.readFileSync(to));
  });
}

function build(parent) {
  const tmp = fs.mkdtempSync(path.join(parent, '.stage-'));
  const target = path.join(parent, 'autoagy');
  try {
    const dir = stage(tmp);
    if (!fs.lstatSync(target, { throwIfNoEntry: false })) fs.renameSync(dir, target);
    else if (!identical(dir, target)) throw Error('dist/autoagy differs. Move it aside before rebuilding.');
    return target;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function agy(args, capture = false) {
  const run = spawnSync('agy', args, { stdio: capture ? 'pipe' : 'inherit', encoding: 'utf8' });
  if (run.error?.code === 'ENOENT') throw Error('agy is required on PATH.');
  if (run.status !== 0) throw Error('agy ' + args[0] + ' ' + (args[1] ?? '') + ' failed.');
  return run.stdout;
}

function checkPrevious(uninstall) {
  if (fs.existsSync(path.join(os.homedir(), '.gemini', 'autoagy', 'setup.json'))) {
    throw Error('Previous setup detected. Resolve legacy grants before changing this plugin.');
  }
  const list = JSON.parse(agy(['plugin', 'list', '--json'], true));
  if (!Array.isArray(list)) throw Error('Cannot verify installed plugins.');
  const previous = list.filter((item) => item.name === 'autoagy');
  const [item] = previous;
  // AGY omits optional empty arrays in "plugin list --json".
  if (uninstall && !item) throw Error('No autoagy installation found.');
  if (item && (!uninstall || previous.length !== 1 || item.version !== manifest.version ||
      !Array.isArray(item.agents) || item.agents.length !== 1 || item.agents[0] !== 'autoagy-guardian' ||
      !Array.isArray(item.hooks) || item.hooks.length !== 1 || item.hooks[0] !== 'autoagy' ||
      (item.rules !== undefined && (!Array.isArray(item.rules) || item.rules.length)))) {
    throw Error('Existing autoagy installation found. Inspect it before replacing or removing it.');
  }
}

function main() {
  const args = process.argv.slice(2);
  const actions = args.filter((x) => x !== '--dry-run');
  if (actions.length > 1 || actions.some((x) => !['--uninstall', '--validate', '--build'].includes(x))) {
    throw Error('Usage: node scripts/install.mjs [--build | --validate | --uninstall] [--dry-run]');
  }
  const action = actions[0] ?? '--install';
  if (args.includes('--dry-run')) {
    console.log('Dry run ' + action + ' (native plugin only, no setup or global grants).');
    return;
  }
  if (action === '--build') {
    const parent = path.join(root, 'dist');
    fs.mkdirSync(parent, { recursive: true });
    if (!fs.lstatSync(parent).isDirectory()) throw Error('Invalid dist directory');
    console.log(build(parent));
    return;
  }
  agy(['--version'], true);
  if (action === '--uninstall') {
    checkPrevious(true);
    agy(['plugin', 'uninstall', 'autoagy']);
    return;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'autoagy-package-'));
  try {
    const dir = stage(tmp);
    agy(['plugin', 'validate', '--strict', dir]);
    if (action === '--validate') return;
    checkPrevious(false);
    agy(['plugin', 'install', dir]);
    console.log('Review enabled. Disable with agy plugin disable autoagy. AGY retains permission checks.');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

try {
  main();
} catch (err) {
  console.error('autoagy: ' + err.message);
  process.exitCode = 1;
}
