// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
// One-way recovery for recorded 0.1/0.2 grants. No plugin imports.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';

const root = path.join(os.homedir(), '.gemini');
const data = path.resolve(process.env.AUTOAGY_HOME || path.join(root, 'autoagy'));
const record = path.join(data, 'setup.json');
const settings = path.join(root, 'antigravity-cli/settings.json');
const hooks = path.join(root, 'config/hooks.json');
const script = path.join(data, 'bin/tripwire.mjs');
const key = 'autoagy-tripwire';
const object = value => value && typeof value === 'object' && !Array.isArray(value);

function exists(file) {
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!st) return false;
  if (!st.isFile() || st.nlink !== 1 || fs.realpathSync(file) !== file || st.uid !== process.getuid())
    throw Error('Unsafe file: ' + file);
  return true;
}

function read(file) {
  if (!exists(file)) throw Error('Missing ' + file);
  let value;
  try { value = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw Error('Invalid JSON: ' + file); }
  if (!object(value)) throw Error('Expected object: ' + file);
  return value;
}

function replace(file, value) {
  const temp = file + '.' + randomUUID();
  fs.writeFileSync(temp, JSON.stringify(value, undefined, 2) + '\n', { mode: 0o600, flag: 'wx' });
  try { fs.renameSync(temp, file); }
  finally { fs.rmSync(temp, { force: true }); }
}

function restoreSettings() {
  const { settingsFile = settings, addedGrants, priorValues = {} } = read(record);
  if (settingsFile !== settings || !Array.isArray(addedGrants) ||
      !addedGrants.every(g => typeof g === 'string') || !object(priorValues)) throw Error('Invalid recovery record');
  const next = read(settings);
  if (next.permissions !== undefined && !object(next.permissions)) throw Error('Invalid permissions');
  const allow = next.permissions?.allow;
  if (allow !== undefined && !Array.isArray(allow)) throw Error('Invalid allow list');
  if (allow) next.permissions.allow = allow.filter(g => !addedGrants.includes(g));
  for (const [field, prior] of Object.entries(priorValues)) {
    if (!['enableTerminalSandbox', 'toolPermission', 'allowNonWorkspaceAccess'].includes(field) ||
        typeof prior?.present !== 'boolean' || (prior.present && !Object.hasOwn(prior, 'value')))
      throw Error('Unexpected setting in recovery record');
    if (prior.present) next[field] = prior.value;
    else delete next[field];
  }
  return { next, grants: allow ? allow.length - next.permissions.allow.length : 0,
    restored: Object.keys(priorValues).length };
}

function revoke(args) {
  const apply = args.length === 1 && args[0] === '--apply';
  if (args.length && !apply) throw Error('Usage: node legacy/revoke.mjs [--apply]');
  const registrations = exists(hooks) && read(hooks);
  const registered = registrations && Object.hasOwn(registrations, key);
  if (registered) {
    const command = registrations[key]?.PreToolUse?.[0]?.hooks?.[0]?.command;
    if (![script, JSON.stringify(script)].includes(command)) throw Error('Unrecognized tripwire registration');
    delete registrations[key];
  }
  const recorded = exists(record);
  if (!recorded && !registered) {
    console.log('No setup record or tripwire registration. Nothing changed.');
    return;
  }
  const recovery = recorded ? restoreSettings() : { grants: 0, restored: 0 };
  const installed = exists(script);
  console.log((apply ? 'Applying' : 'Preview') + ' removal of ' +
    recovery.grants + ' grants, restoring ' +
    recovery.restored + ' settings. Tripwire registered: ' + Boolean(registered));
  if (!apply) return;
  if (recorded) replace(settings, recovery.next);
  if (registered) replace(hooks, registrations);
  if (installed) fs.unlinkSync(script);
  if (recorded) fs.unlinkSync(record);
}

try { revoke(process.argv.slice(2)); }
catch (error) { console.error(error.message); process.exitCode = 1; }
