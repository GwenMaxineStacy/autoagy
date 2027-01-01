import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

function darwin(t) {
  const saved = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { value: 'darwin' });
  t.after(() => {
    Object.defineProperty(process, 'platform', saved);
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
}

const second = '1704067200000000';
const precise = '1704067200123456';
const stamp = 'Mon Jan  1 00:00:00 2024';

async function lockFixture(t, python, ps = stamp) {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-lock-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  darwin(t);
  const lock = path.join(dir, 'lock');
  const calls = [];
  t.mock.method(fs, 'accessSync', file => {
    if (python === null && file !== '/usr/bin/python3') throw Error('absent');
  });
  t.mock.method(childProcess, 'execFileSync', (file, args, opts) => {
    calls.push(file);
    if (file === '/bin/ps') {
      assert.equal(opts.env.TZ, 'UTC');
      assert.equal(opts.env.LC_ALL, 'C');
      return ps;
    }
    if (python instanceof Error) throw python;
    return python ?? precise;
  });
  syncBuiltinESMExports();
  // Each module instance represents a fresh guard with its own identity cache.
  const { acquire, release } = await import('../plugin/lib/lock.mjs?case=' + encodeURIComponent(t.name));
  return { dir, lock, calls, acquire: () => acquire(lock), release: name => release(lock, name) };
}

for (const [label, python] of [['stub only', null], ['timeout', Error('timeout')],
  ['invalid output', '???'], ['zero start', '0']]) {
  test('Darwin lock falls back to ps on ' + label, async t => {
    const { acquire, release, calls, dir } = await lockFixture(t, python);
    const owner = acquire();
    assert.ok(owner);
    assert.equal(calls.at(-1), '/bin/ps');
    assert.ok(!calls.includes('/usr/bin/python3'));
    assert.equal(acquire(), false);
    release(owner);
    assert.deepEqual(fs.readdirSync(dir), []);
  });
}

for (const [label, python, recorded, reused] of [
  ['precise owner and ps reader', Error('unavailable'), precise, false],
  ['legacy second owner and precise reader', precise, second, false],
  ['precise reuse', precise, '1704067200001234', true],
  ['ps reuse across seconds', Error('unavailable'), '1704067100123456', true],
]) {
  test('Darwin stale marker with live PID: ' + label, async t => {
    const { acquire, lock, release } = await lockFixture(t, python);
    fs.mkdirSync(lock);
    const file = path.join(lock, process.pid + '-11111111-2222-4333-8444-555555555555');
    fs.writeFileSync(file, recorded);
    fs.utimesSync(lock, 1, 1);
    const owner = acquire();
    assert.equal(Boolean(owner), reused);
    if (reused) release(owner);
    else assert.equal(fs.readFileSync(file, 'utf8'), recorded);
  });
}

test('Darwin fails closed when neither clock yields a start time', async t => {
  const { acquire, dir } = await lockFixture(t, Error('failed'), '2024');
  assert.throws(acquire, /Missing process identity/);
  assert.deepEqual(fs.readdirSync(dir), []);
});

test('Darwin sandbox requires the native spelling of the scanned root', async t => {
  darwin(t);
  const { safeRoot } = await import('../plugin/lib/sandbox.mjs?darwin');
  const root = '/Users/demo/Project';
  const home = '/Users/demo';
  t.mock.method(fs, 'realpathSync', file => file);
  t.mock.method(fs.realpathSync, 'native', file => {
    if (file === root + '/missing') throw Error('lookup failed');
    return file.toLowerCase() === root.toLowerCase() ? root : file;
  });
  t.mock.method(fs, 'statSync', () => ({ isDirectory: () => true }));
  assert.equal(safeRoot(root, home), true);
  assert.equal(safeRoot(root.toLowerCase(), home), false);
  assert.equal(safeRoot(root + '/missing', home), false);
  assert.equal(safeRoot('/PRIVATE/TMP', home), false);
});

test('a case-folded POSIX match alone cannot authorize writing to a different directory', async t => {
  darwin(t);
  const { classify } = await import('../plugin/lib/exemptions.mjs');
  const cwd = '/Users/demo/Repo';
  t.mock.method(fs, 'realpathSync', file => file);
  t.mock.method(fs, 'lstatSync', file => file.endsWith('/new') ? undefined : { isDirectory: () => true });
  t.mock.method(fs, 'accessSync', () => {});
  const write = root => classify({ cwd, workspacePaths: [root],
    toolCall: { name: 'write_file', args: { Path: 'new', Content: 'ok' } } }, '/Users/demo').kind;
  assert.equal(write(cwd), 'exempt');
  assert.equal(write('/Users/demo/repo'), 'review');
});
