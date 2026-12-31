import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('legacy preview and failed recovery preserve all files, apply removes only recorded grants', t => {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-revoke-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const put = (file, data) => {
    const name = path.join(home, '.gemini', file);
    fs.mkdirSync(path.dirname(name), { recursive: true });
    fs.writeFileSync(name, JSON.stringify(data));
    return name;
  };
  const read = file => JSON.parse(fs.readFileSync(file));
  const run = (...args) => spawnSync(process.execPath,
    [fileURLToPath(new URL('../legacy/revoke.mjs', import.meta.url)), ...args], { env: { HOME: home } });
  const command = put('autoagy/bin/tripwire.mjs', 'fixture');
  const hooks = put('config/hooks.json', { keep: true, 'autoagy-tripwire': { PreToolUse: [{ hooks: [{ command }] }] } });
  const record = put('autoagy/setup.json', { addedGrants: ['command(*)'], priorValues: {
    toolPermission: { present: true, value: 'request-review' }, enableTerminalSandbox: { present: false },
  } });
  const original = { permissions: { allow: ['custom', 'command(*)'], deny: ['keep'] }, enableTerminalSandbox: true };
  const file = put('antigravity-cli/settings.json', original);
  assert.equal(run().status, 0);
  assert.deepEqual(read(file), original);
  fs.writeFileSync(file, 'broken');
  assert.equal(run('--apply').status, 1);
  assert.ok(fs.existsSync(record) && fs.existsSync(command) && read(hooks)['autoagy-tripwire']);
  put('antigravity-cli/settings.json', original);
  assert.equal(run('--apply').status, 0);
  assert.deepEqual(read(file), { permissions: { allow: ['custom'], deny: ['keep'] }, toolPermission: 'request-review' });
  assert.deepEqual(read(hooks), { keep: true });
  assert.ok(!fs.existsSync(record) && !fs.existsSync(command));
});

test('orphaned registration can be previewed and removed without touching settings', t => {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-revoke-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const hooks = path.join(home, '.gemini/config/hooks.json');
  const command = path.join(home, '.gemini/autoagy/bin/tripwire.mjs');
  const settings = path.join(home, '.gemini/antigravity-cli/settings.json');
  for (const file of [hooks, settings]) fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(settings, 'unrelated');
  const original = JSON.stringify({ keep: true, 'autoagy-tripwire': { PreToolUse: [{ hooks: [{ command }] }] } });
  fs.writeFileSync(hooks, original);
  const run = (...args) => spawnSync(process.execPath,
    [fileURLToPath(new URL('../legacy/revoke.mjs', import.meta.url)), ...args], { env: { HOME: home }, encoding: 'utf8' });
  assert.match(run().stdout, /Preview.*tripwire/i);
  assert.equal(fs.readFileSync(hooks, 'utf8'), original);
  assert.equal(run('--apply').status, 0);
  assert.deepEqual(JSON.parse(fs.readFileSync(hooks)), { keep: true });
  assert.equal(fs.readFileSync(settings, 'utf8'), 'unrelated');
});
