import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { classify } from '../plugin/lib/exemptions.mjs';

const cwd = import.meta.dirname;
const file = import.meta.filename;
const fresh = path.join(cwd, 'write43-new.txt');
const nested = path.join(cwd, 'write43-missing', 'new.txt');

function route(Path, extra = {}, event = {}, name = 'write_file') {
  const args = name === 'edit_file' ? { Target: 'old', Replacement: 'new' } : { Content: 'new' };
  return classify({ cwd, workspacePaths: [cwd], ...event,
    toolCall: { name, args: { Path, ...args, ...extra } } }).kind;
}

// Query the actual mount without creating a probe or modifying any target.
function accessible(target, mode) {
  try { fs.accessSync(target, mode); return true; } catch { return false; }
}
const { W_OK, X_OK } = fs.constants;
const parentWritable = accessible(cwd, W_OK | X_OK);
const existingWritable = parentWritable && accessible(file, W_OK);

test(`existing file on this mount (writable=${existingWritable})`, () => {
  const expected = existingWritable ? 'exempt' : 'review';
  assert.equal(route(file, { Overwrite: true }), expected);
  assert.equal(route(file, { Append: true }), expected);
  assert.equal(route(file, {}, {}, 'edit_file'), expected);
});

test(`new files on this mount (parent writable=${parentWritable})`, () => {
  for (const target of [fresh, nested]) {
    assert.equal(fs.existsSync(target), false);
    assert.equal(route(target), parentWritable ? 'exempt' : 'review');
    assert.equal(fs.existsSync(target), false);
  }
});

for (const [label, blocked, bit, code] of [
  ['file', file, W_OK, 'EACCES'],
  ['parent', cwd, W_OK, 'EROFS'],
  ['parent traversal', cwd, X_OK, 'EACCES'],
  ['unknown access', cwd, W_OK, 'EIO'],
]) {
  test(`${label} unavailable requires review even with permissive event fields`, t => {
    t.mock.method(fs, 'accessSync', (target, mode) => {
      if (target === blocked && (mode & bit)) throw Object.assign(new Error(code), { code });
    });
    for (const target of blocked === file ? [file] : [file, fresh, nested]) {
      assert.equal(route(target, {}, { mode: 'auto', sandbox: 'writable' }), 'review');
    }
  });
}

test('multiple targets and linked files require review even if access succeeds', t => {
  t.mock.method(fs, 'accessSync', () => {});
  assert.equal(route(file, { TargetFile: fresh }), 'review');
  assert.equal(route(file, { Files: [fresh] }), 'review');
  const stat = fs.lstatSync;
  t.mock.method(fs, 'lstatSync', (target, options) => target === file
    ? { isFile: () => true, nlink: 2 } : stat(target, options));
  assert.equal(route(file), 'review');
});

test('link to a directory cannot authorize a new file', t => {
  t.mock.method(fs, 'accessSync', () => {});
  const stat = fs.lstatSync;
  t.mock.method(fs, 'lstatSync', (target, options) => target === path.dirname(nested)
    ? { isDirectory: () => false } : stat(target, options));
  assert.equal(route(nested), 'review');
});

test('broad write roots never qualify, but real temporary projects still do', t => {
  // Model writable directories without creating anything under system roots.
  t.mock.method(fs, 'accessSync', () => {});
  t.mock.method(fs, 'lstatSync', target => target.endsWith('/new') ? undefined : { isDirectory: () => true });
  const write = root => classify({ cwd: root, workspacePaths: [root],
    toolCall: { name: 'write_file', args: { Path: 'new', Content: 'sample' } } }, cwd).kind;
  for (const root of ['/', '/home', '/Users', '/tmp/', '/private', '/private/tmp', '/var',
    '/private/var', '/private/var/folders', '/etc', '/private/etc', '/System', '/Library', '/mnt', '/media']) {
    assert.equal(write(root), 'review', root);
  }
  for (const root of ['/private/tmp/autoagy-example/work', '/private/var/folders/ab/cd/T/project']) {
    assert.equal(write(root), 'exempt', root);
  }
});

test('unknown process identity cannot establish effective write access', t => {
  t.mock.method(fs, 'accessSync', () => {});
  t.mock.method(process, 'getuid', () => undefined);
  t.mock.method(process, 'geteuid', () => undefined);
  assert.equal(route(file), 'review');
});
