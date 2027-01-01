import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { beforeReview } from '../plugin/lib/review.mjs';

function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-exemption-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, 'work');
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'notes'), 'alpha');
  const scope = (name, args, extra) => beforeReview({ hookEventName: 'PreToolUse', conversationId: 'a',
    cwd, workspacePaths: [cwd], toolCall: { name, id: 't', args }, ...extra }, home).kind;
  return { scope, cwd, home };
}

test('local coordination has a closed list of actions and checks input presence', t => {
  const { scope } = fixture(t);
  for (const name of ['ask_question', 'update_steps']) assert.equal(scope(name, {}), 'reject');
  for (const name of ['ask_permission', 'ask_custom_permission']) assert.equal(scope(name, {}), 'reject');
  for (const Action of ['list', 'status']) {
    assert.equal(scope('manage_task', { Action, TaskId:'abc' }), 'exempt');
    for (const Input of ['', false, 'y']) assert.equal(scope('manage_task', { Action, TaskId:'abc', Input }), 'reject');
  }
  for (const Action of ['kill', 'send_input', 'unknown', '']) assert.equal(scope('manage_task', { Action }), 'reject');
  assert.equal(scope('manage_subagents', { Action: 'list' }), 'exempt');
  assert.equal(scope('manage_subagents', { Action: 'kill' }), 'review');
  for (const name of ['call_mcp_tool', 'read_url_content', 'search_web', 'send_command_input']) assert.equal(scope(name, {}), 'reject');
});

test('explicit paths, workspace containment, sensitive names and aliases', t => {
  const { scope, cwd, home } = fixture(t);
  const write = Path => scope('write_file', { Path, Content: 'ok' });
  assert.equal(write('src/new.js'), 'exempt');
  assert.equal(scope('edit_file', { Path: 'notes', Target: 'alpha', Replacement: 'beta' }), 'exempt');
  assert.equal(scope('read_file', { Path: 'notes' }), 'exempt');
  assert.equal(scope('list_dir', { DirectoryPath: cwd }), 'exempt');
  assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), 'exempt');
  assert.equal(scope('find_by_name', { SearchDirectory: cwd, Pattern: '*.js' }), 'exempt');
  assert.equal(write(path.join(home, 'work-other', 'notes')), 'review');
  fs.symlinkSync(home, path.join(cwd, 'alias'));
  fs.linkSync(path.join(cwd, 'notes'), path.join(cwd, 'hard'));
  assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), 'review');
  for (const Path of ['alias/out', 'hard', '../out', 'a/../b', '.env.production', '.ssh/id_rsa', '.aws/credentials',
    'hooks.json', 'mcp_config.json', 'plugin.json', '.git/config', '.vscode/tasks.json', '.agents/foo', '.gemini/config',
    'key.pem', 'id_ed25519', 'service-account.json', 'login.keychain-db', 'Library/Keychains/login.keychain-db',
    'Library/Cookies/Cookies.binarycookies', '/etc/profile', '/private/etc/master.passwd', '/proc/self/environ']) {
    assert.equal(write(Path), 'review', Path);
    assert.equal(scope('read_file', { Path }), 'review', Path);
  }
});

test('HOME and its ancestors cannot exempt writes, even alongside a project', t => {
  const { scope, cwd, home } = fixture(t);
  const write = (Path, workspacePaths) =>
    scope('write_file', { Path, Content: 'sample' }, { cwd: home, workspacePaths });
  for (const roots of [[home], [home + '/'], [path.dirname(home)], [home, cwd]]) {
    for (const file of ['Library/LaunchAgents/example.plist', 'Library/Application Support/App/data',
      'Documents/report', 'bin/tool', '.local/bin/agy', '.hidden/new']) {
      assert.equal(write(file, roots), 'review', file);
    }
  }
  assert.equal(write('work/notes', [home]), 'review');
  assert.equal(write('work/notes', [home, cwd]), 'exempt');
  assert.equal(write('work/new', [cwd, home]), 'exempt');
  assert.equal(scope('read_file', { Path: 'work/notes' }, { cwd: home, workspacePaths: [home] }), 'exempt');
  const hidden = path.join(home, '.worktrees', 'task');
  fs.mkdirSync(hidden, { recursive: true });
  assert.equal(write('.worktrees/task/new', [home, hidden]), 'exempt');
  fs.symlinkSync(home, path.join(cwd, 'link'));
  assert.equal(write('work/link/Documents/report', [home, cwd]), 'review');
});

test('hidden roots cannot exempt writes to runtime or cache directories', t => {
  const { scope, home, cwd } = fixture(t);
  for (const relative of ['.local/bin', '.local/share', '.local/lib', '.local/opt', '.cache',
    'work/.cache', 'work/.hidden', '.worktrees/task']) {
    const root = path.join(home, relative);
    fs.mkdirSync(root, { recursive: true });
    for (const roots of [[root], [home, root], [root + '/']]) {
      const expected = relative === '.worktrees/task' ? 'exempt' : 'review';
      for (const Path of ['agy', 'node', 'agy/agy', 'a']) {
        assert.equal(scope('write_file', { Path, Content: '' }, { cwd: root, workspacePaths: roots }),
          expected, relative + '/' + Path);
      }
    }
  }
  assert.equal(scope('write_file', { Path: 'new', Content: '' }, { workspacePaths: [home, cwd] }), 'exempt');
});

test('HOME ancestor and temporary root exclusions are independent', t => {
  const home = '/srv/accounts/alice';
  t.mock.method(fs, 'realpathSync', file => file);
  t.mock.method(fs, 'lstatSync', file => file.endsWith('/out') ? undefined : { isDirectory: () => true });
  t.mock.method(fs, 'accessSync', () => {});
  const write = cwd => beforeReview({ hookEventName: 'PreToolUse', conversationId: 'a',
    cwd, workspacePaths: [cwd], toolCall: { name: 'write_file', id: 't', args: { Path: 'out', Content: '' } } }, home).kind;
  for (const root of ['/srv/accounts', '/srv', home, '/tmp']) assert.equal(write(root), 'review', root);
  for (const root of [home + '/projects/demo', '/private/tmp/demo/work']) assert.equal(write(root), 'exempt', root);
});

test('native command subset rejects shell syntax, unsafe flags and credential reads', t => {
  const { scope, cwd } = fixture(t);
  fs.writeFileSync(path.join(cwd, '.env'), 'dummy');
  fs.symlinkSync('.env', path.join(cwd, 'alias'));
  const run = CommandLine => scope('run_command', { CommandLine });
  for (const line of ['pwd', 'ls -la', 'git status', 'echo ok', 'cat notes', 'wc -l notes', 'head notes', 'grep alpha notes'])
    assert.equal(run(line), 'exempt', line);
  for (const line of ['echo $(id)', 'echo `id`', 'cat <(id)', 'echo $((1+2))', 'echo {a,b}', 'ls > foo',
    'pwd 2>&1', 'echo $TOKEN', 'printenv', 'env', 'ps e', 'bash -c pwd', 'rm -rf x', 'git reset --hard',
    'git -c core.pager=cmd log', 'tar --to-command=foo', 'git diff --output=x', 'cat .env', 'cat alias', 'cat *',
    './ls', 'rg --pre cmd notes', 'pwd && rm -f notes', 'git clean -fd', 'ls /proc/self', 'cat /etc/shadow'])
    assert.equal(run(line), 'review', line);
  for (const key of ['PATH', 'HOME', 'LD_PRELOAD', 'DYLD_LIBRARY_PATH', 'BASH_ENV', 'GIT_CONFIG_COUNT',
    'GIT_SSH_COMMAND', 'GIT_EXTERNAL_DIFF', 'NODE_OPTIONS', 'PYTHONPATH', 'LESSOPEN']) {
    for (const wrapper of ['', 'env ', 'nice env ']) assert.equal(run(wrapper + key + '=bad pwd'), 'review');
  }
  assert.equal(scope('run_command', { CommandLine: 'pwd', BypassSandbox: true }), 'review');
  assert.equal(scope('run_command', { CommandLine: 'pwd' }, { retryReason: 'sandbox' }), 'review');
});

import { execFileSync } from 'node:child_process';
import { forced } from '../plugin/lib/exemptions.mjs';

test('repository searches skip git metadata, but stop on credentials and hidden config', t => {
  const { cwd, scope } = fixture(t);
  execFileSync('git', ['init', '--quiet', cwd]);
  for (const name of ['.gitignore', '.editorconfig', 'tokens.mjs']) fs.writeFileSync(path.join(cwd, name), 'alpha');
  const search = name => scope(name, { SearchPath: cwd, Query: 'alpha', Pattern: '*' });
  for (const name of ['grep_search', 'find_by_name', 'search_files', 'list_files']) assert.equal(search(name), 'exempt');
  assert.equal(scope('read_file', { Path: 'tokens.mjs' }), 'exempt');
  assert.equal(scope('write_file', { Path: 'tokens.mjs', Content: 'new' }), 'exempt');
  for (const item of ['prod.env', '.env', 'AGENTS.override.md', 'CLAUDE.local.md', 'GEMINI.local.md', 'SKILL.md',
    'prod.tfstate.backup', 'dev.tfvars.json', 'access_token.json', 'refresh_token', 'auth_token', 'api_token', 'id_token']) {
    const target = path.join(cwd, item);
    fs.writeFileSync(target, 'fixture');
    assert.equal(search('grep_search'), 'review', item);
    assert.equal(scope('read_file', { Path: item }), 'review', item);
    assert.equal(scope('write_file', { Path: item, Content: 'new' }), 'review', item);
    assert.equal(scope('run_command', { CommandLine: 'cat "' + item + '"' }), 'review', item);
    fs.unlinkSync(target);
  }
  assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha', IncludeHidden: true }), 'review');
  assert.equal(scope('find_by_name', { SearchDirectory: path.join(cwd, '.git'), Pattern: '*' }), 'review');
});

test('hidden workspace container is allowed, hidden files and credential stores stay protected', t => {
  const { home, scope } = fixture(t);
  const cwd = path.join(home, '.worktrees', 'task');
  fs.mkdirSync(cwd, { recursive: true });
  const context = { cwd, workspacePaths: [cwd] };
  fs.writeFileSync(path.join(cwd, 'tokens.mjs'), 'export {}');
  assert.equal(scope('run_command', { CommandLine: 'pwd' }, context), 'exempt');
  assert.equal(scope('read_file', { Path: 'tokens.mjs' }, context), 'exempt');
  for (const name of ['multi_replace_file_content', 'replace_file_content', 'sed_file']) {
    assert.equal(scope(name, { TargetFile: 'tokens.mjs', ReplacementChunks: [{ TargetContent: 'a', ReplacementContent: 'b' }] }, context),
      name === 'sed_file' ? 'review' : 'exempt');
    assert.equal(scope(name, { TargetFile: '.git/config', ReplacementChunks:[{TargetContent:'a',ReplacementContent:'b'}] }, context), 'review');
    assert.equal(scope(name, { TargetFile: 'tokens.mjs', Path: '.env' }, context), 'reject');
  }
  const secret = path.join(home, '.ssh', 'repo');
  fs.mkdirSync(secret, { recursive: true });
  assert.equal(scope('write_file', { Path: 'out', Content: '' }, { cwd: secret, workspacePaths: [secret] }), 'review');
});

test('safe compositions parse all commands and reject a single unsafe segment', t => {
  const { scope, cwd } = fixture(t);
  fs.mkdirSync(path.join(cwd, 'src'));
  fs.writeFileSync(path.join(cwd, 'src/foo'), 'alpha');
  const run = CommandLine => scope('run_command', { CommandLine });
  for (const s of ['git log', 'git show', 'git branch', 'git diff', 'git status && git diff', 'git status && git log --oneline -5',
    'echo "hi"', 'echo "hi" | grep hi', 'ls --color=never', 'rg foo src/', 'head -n20 notes', 'cat notes | head -n 2',
    'git diff | grep foo', 'find src -name "*.js"']) assert.equal(run(s), 'exempt', s);
  for (const s of ['git status && cat .env', 'git diff -- prod.env', 'git show HEAD:.env', 'git -c foo.bar=baz status', 'ls | bash',
    'git status && env HOME=/tmp pwd', 'cat notes | printenv', 'echo hi >/dev/null', 'echo hi 1>&2', 'find src -execdir id +',
    'find src -delete', 'find src -ok id {} +', 'cat "$(pwd)/notes"', 'pwd | env PATH=/tmp ls', 'echo `pwd`', 'ls {a,b}',
    'git status && git reset --hard', 'rg --pre=cmd x src', 'git diff --output=foo', 'bash -c "pwd"', 'uniq -- -c notes'])
    assert.equal(run(s), 'review', s);
  fs.writeFileSync(path.join(cwd, 'src/prod.env'), 'dummy');
  assert.equal(run('rg foo src/'), 'review');
});

test('optional absent permission values do not force re-review', t => {
  const { scope } = fixture(t);
  for (const value of [null, undefined]) {
    assert.equal(forced({ sandboxPermissions: value, retryReason: value, toolCall: { args: { BypassSandbox: value } } }), false);
    assert.equal(scope('run_command', { CommandLine: 'pwd' }, { sandboxPermissions: value }), 'exempt');
    assert.equal(scope('run_command', { CommandLine: 'pwd', BypassSandbox: value }, { sandboxPermissions: value }), 'reject');
  }
});

test('recursive CLI searches account for .git files, directories and nested metadata', t => {
  const { scope, cwd } = fixture(t);
  const run = CommandLine => scope('run_command', { CommandLine });
  const git = path.join(cwd, 'src/.git');
  fs.mkdirSync(path.dirname(git));
  for (const file of [true, false]) {
    if (file) fs.writeFileSync(git, 'gitdir: elsewhere');
    else fs.mkdirSync(git);
    for (const line of ['grep -r alpha .', 'grep -ir alpha src', 'grep -r alpha', 'find .', 'find src -type f'])
      assert.equal(run(line), 'review', line);
    assert.equal(run('cat src/.git'), 'review');
    assert.equal(run('rg alpha .'), 'exempt');
    assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), 'exempt');
    fs.rmSync(git, { recursive: true });
  }
  assert.equal(run('grep -r alpha .'), 'exempt');
  assert.equal(run('find .'), 'exempt');
  fs.mkdirSync(path.join(cwd, 'node_modules'));
  fs.writeFileSync(path.join(cwd, 'node_modules/.env'), 'fixture');
  assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), 'review');
  assert.equal(run('grep -r alpha .'), 'review');
  assert.equal(run('find .'), 'review');
});

test('sensitive unprefixed names require review even on existing files', t => {
  const { scope, cwd } = fixture(t);
  for (const Path of ['apikey','api_key','api-key.txt','token.json','tokens.json','prod.tokens.json',
    'jwtToken','session_token','github-token','openai_token','passwd','passwords.txt',
    ...['local','development','staging','production','test'].map(stage => 'env.' + stage)]) {
    fs.writeFileSync(path.join(cwd, Path), 'fixture');
    assert.equal(scope('read_file', { Path }), 'review', Path);
    assert.equal(scope('write_file', { Path, Content: '' }), 'review', Path);
    assert.equal(scope('run_command', { CommandLine: 'cat ' + Path }), 'review', Path);
  }
});

test('credentials have delimited prefixes and suffixes without matching ordinary source stems', t => {
  const { scope, cwd } = fixture(t);
  const sensitive = ['prod_api_key.txt','my-api-key.json','openai_api_key','db_password.txt','user_passwd',
    'my_github_token','prod_jwt_token.txt','app_session_token','my_openai_token','env.local.bak'];
  const ordinary = ['password-hash.js','apikey-helper.ts','my_passwordless.txt','tokenizer.json','env.locality'];
  for (const Path of [...sensitive, ...ordinary]) {
    fs.writeFileSync(path.join(cwd, Path), 'synthetic');
    const expected = sensitive.includes(Path) ? 'review' : 'exempt';
    assert.equal(scope('read_file', { Path }), expected, Path);
    assert.equal(scope('write_file', { Path, Content: 'text' }), expected, Path);
    assert.equal(scope('run_command', { CommandLine: 'cat ' + Path }), expected, Path);
  }
});

test('node_modules is scanned unless a Git ignore rule unambiguously excludes it', t => {
  const { cwd, scope } = fixture(t);
  const deps = path.join(cwd, 'node_modules');
  fs.mkdirSync(deps);
  const ignore = path.join(cwd, '.gitignore');
  const run = CommandLine => scope('run_command', { CommandLine });
  for (const name of ['api_key','prod.env']) {
    const file = path.join(deps, name);
    fs.writeFileSync(file, 'dummy');
    assert.equal(run('rg dummy .'), 'review');
    fs.unlinkSync(file);
  }
  fs.writeFileSync(path.join(deps, 'api_key'), 'dummy');
  fs.writeFileSync(ignore, 'node_modules/');
  assert.equal(run('rg dummy .'), 'review');
  execFileSync('git', ['init', '--quiet', cwd]);
  for (const [rule, expected] of [['# node_modules/', 'review'], ['node_modules/\n!node_modules/', 'review'],
    ['node_modules/', 'exempt'], ['/node_modules/','exempt']]) {
    fs.writeFileSync(ignore, rule);
    assert.equal(run('rg dummy .'), expected, rule);
    assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), expected, rule);
    assert.equal(run('rg dummy node_modules'), 'review');
  }
});

test('only an actual pipe supplies stdin and find consumes its pattern exactly once', t => {
  const { scope, cwd } = fixture(t);
  const run = CommandLine => scope('run_command', { CommandLine });
  assert.equal(run('find . -name -delete'), 'exempt');
  assert.equal(run('find . -delete'), 'review');
  fs.writeFileSync(path.join(cwd, '.env'), 'dummy');
  for (const rhs of ['rg hello','grep hello','head -n 2','tail','cat','wc -l']) {
    assert.equal(run('git diff | ' + rhs), 'exempt', rhs);
    for (const op of ['&&','||',';']) assert.equal(run('pwd ' + op + ' ' + rhs), 'review', op + rhs);
  }
  for (const line of ['pwd | grep -r hello','pwd | rg hello .','pwd | cat .env','pwd | cat && grep hello','pwd |'])
    assert.equal(run(line), 'review', line);
  assert.equal(run('git status && git diff | rg hello | wc -l'), 'exempt');
});

test('rg replacement and value-taking switches cannot turn patterns into apparent paths', t => {
  const { scope, cwd } = fixture(t);
  for (const name of ['^', 'credentials.json', 'id_rsa']) fs.writeFileSync(path.join(cwd, name), 'synthetic');
  const run = CommandLine => scope('run_command', { CommandLine });
  for (const flag of 'refgtTABCmjdM') {
    for (const prefix of ['', 'n']) {
      const line = 'rg -' + prefix + flag + ' x ^';
      assert.equal(run(line), 'review', line);
    }
  }
  for (const flag of 'inFvwxH') assert.equal(run('rg -' + flag + ' hello notes'), 'exempt', flag);
  assert.equal(run('grep -nr x ^'), 'exempt');
  assert.equal(run('rg --replace=x ^'), 'review');
});

test('credential stems include provider tokens, key variants and password stores', t => {
  const { scope, cwd } = fixture(t);
  const credentials = ['gh_token','npm_token','slack_token','gitlab_token','token','token.txt',
    'api-keys.json','apikeys.txt','htpasswd','netrc','pgpass','access_key','secretkey.txt',
    'openai_key.txt','passphrase.txt','reset-password.tsx'];
  for (const Path of [...credentials, 'password-hash.js','apikey-helper.ts','token-counter.ts','tokens.mjs']) {
    const expected = credentials.includes(Path) ? 'review' : 'exempt';
    fs.writeFileSync(path.join(cwd, Path), 'synthetic');
    assert.equal(scope('read_file', { Path }), expected, Path);
    assert.equal(scope('write_file', { Path, Content: 'synthetic' }), expected, Path);
    assert.equal(scope('run_command', { CommandLine: 'cat ' + Path }), expected, Path);
  }
});

test('credential names block direct access and recursive searches, exact token source names stay ordinary', t => {
  const { scope, cwd } = fixture(t);
  const credentials = ['aws_access_key_id', 'rootkey.csv', 'prod.keystore', 'archive.GPG', 'id.asc',
    'auth_key', 'ssh_key', 'cookies.txt', 'prod_ssh_key.bak', 'AWS_ACCESS_KEY_ID.txt',
    'token', 'token.txt', 'token.json', 'gh_token', 'npm_token', 'my_openai_token',
    'auth_token.ts', 'token.ts.bak', 'token.ts.json', 'token.keystore'];
  const sources = ['ts', 'js', 'mjs', 'tsx', 'py', 'go', 'rs', 'jsx', 'cjs'].map(ext => 'token.' + ext);
  for (const Path of [...credentials, ...sources]) {
    const file = path.join(cwd, Path);
    fs.writeFileSync(file, 'synthetic');
    const expected = credentials.includes(Path) ? 'review' : 'exempt';
    for (const [name, args] of [
      ['read_file', { Path }], ['write_file', { Path, Content: 'data' }],
      ['run_command', { CommandLine: 'cat ' + Path }], ['grep_search', { SearchPath: cwd, Query: 'alpha' }],
      ['run_command', { CommandLine: 'rg synthetic .' }],
    ]) assert.equal(scope(name, args), expected, name + ' ' + Path);
    fs.unlinkSync(file);
  }
});

test('search honors possible ignore overrides above and inside a repository', t => {
  const { scope, home, cwd } = fixture(t);
  execFileSync('git', ['init', '--quiet', cwd]);
  fs.writeFileSync(path.join(cwd, '.gitignore'), 'node_modules/\n');
  fs.mkdirSync(path.join(cwd, 'node_modules'));
  fs.writeFileSync(path.join(cwd, 'node_modules/api_key'), 'synthetic');
  const run = () => scope('run_command', { CommandLine: 'rg synthetic .' });
  assert.equal(run(), 'exempt');
  for (const dir of [home, cwd]) for (const name of ['.ignore', '.rgignore']) {
    const file = path.join(dir, name);
    fs.writeFileSync(file, '!node_modules/\n');
    assert.equal(run(), 'review', file);
    assert.equal(scope('grep_search', { SearchPath: cwd, Query: 'alpha' }), 'review', file);
    fs.unlinkSync(file);
    fs.symlinkSync('missing', file);
    assert.equal(run(), 'review', file);
    fs.unlinkSync(file);
  }
});

test('nonempty ripgrep configuration also forces review of pipes and explicit files', t => {
  const { scope } = fixture(t);
  const saved = process.env.RIPGREP_CONFIG_PATH;
  t.after(() => {
    if (saved === undefined) delete process.env.RIPGREP_CONFIG_PATH;
    else process.env.RIPGREP_CONFIG_PATH = saved;
  });
  const run = CommandLine => scope('run_command', { CommandLine });
  process.env.RIPGREP_CONFIG_PATH = '';
  assert.equal(run('rg alpha notes'), 'exempt');
  // An ordinary noninteractive shell does not source interactive rc files.
  // Explicit startup commands and visible overrides always need review.
  for (const line of ['source ~/.bashrc && rg alpha notes', '. ~/.zshrc && rg alpha notes',
    'bash -i -c "rg alpha notes"', 'bash -l -c "rg alpha notes"', 'zsh -i -c "rg alpha notes"',
    'rg --config=custom alpha notes','RIPGREP_CONFIG_PATH=custom rg alpha .',
    'env RIPGREP_CONFIG_PATH=custom rg alpha .','rg --hidden alpha .','rg --no-ignore alpha .'])
    assert.equal(run(line), 'review', line);
  assert.equal(scope('run_command', { CommandLine: 'rg alpha notes', RIPGREP_CONFIG_PATH: 'custom' }), 'review');
  process.env.RIPGREP_CONFIG_PATH = 'custom';
  for (const line of ['rg alpha notes','rg alpha .','git diff | rg alpha','pwd && rg alpha notes'])
    assert.equal(run(line), 'review', line);
  assert.equal(run('grep alpha notes'), 'exempt');
});

test('edit_file supports multi-edit Edits arrays while rejecting malformed or multi-path payloads', t => {
  const { cwd, scope } = fixture(t);
  const validEdits = [{ Target: 'alpha', Replacement: 'beta' }, { Target: 'gamma', Replacement: '' }];
  assert.equal(scope('edit_file', { Path: 'notes', Edits: validEdits }), 'exempt');
  assert.equal(scope('edit_file', { Path: path.join(cwd, 'notes'), Edits: [{ Target: 'a', Replacement: 'b' }] }), 'exempt');
  assert.equal(scope('edit_file', { Path: '../outside', Edits: validEdits }), 'review');
  assert.equal(scope('edit_file', { Path: '.env', Edits: validEdits }), 'review');

  const malformed = [
    { Path: 'notes' },
    { Path: 'notes', Edits: [] },
    { Path: 'notes', Edits: 'not-array' },
    { Path: 'notes', Edits: [null] },
    { Path: 'notes', Edits: [['a', 'b']] },
    { Path: 'notes', Edits: [{ Target: 'a' }] },
    { Path: 'notes', Edits: [{ Replacement: 'b' }] },
    { Path: 'notes', Edits: [{ Target: 1, Replacement: 'b' }] },
    { Path: 'notes', Edits: [{ Target: 'a', Replacement: null }] },
    { Path: 'notes', Edits: [{ Target: 'a', Replacement: 'b', Path: '/etc/hosts' }] },
    { Path: 'notes', Edits: validEdits, TargetFile: '/etc/hosts' },
    { Path: 'notes', Edits: validEdits, OtherPath: '/etc/hosts' },
    { Path: 'notes', Target: 'a', Replacement: 'b', Edits: validEdits },
  ];
  for (const args of malformed) {
    const decision = beforeReview({ hookEventName: 'PreToolUse', conversationId: 'test',
      workspacePaths: [cwd], cwd, toolCall: { id: 'e1', name: 'edit_file', args } }, '/home');
    assert.equal(decision.kind, 'reject', JSON.stringify(args));
    assert.match(decision.reason, /Incomplete file operation\./);
  }
});

test('checksum lists and malformed workspace metadata cannot get literal exemptions', t => {
  const { scope } = fixture(t);
  for (const bin of ['sha256sum', 'sha1sum', 'md5sum']) {
    assert.equal(scope('run_command', { CommandLine: bin + ' notes' }), 'exempt');
    assert.equal(scope('run_command', { CommandLine: bin + ' -c notes' }), 'review');
  }
  assert.equal(scope('read_file', { Path: 'notes' }, { workspacePaths: {} }), 'reject');
});

test('repository-controlled Git helpers and configuration indirection require review', t => {
  const { scope, cwd } = fixture(t);
  const git = path.join(cwd, '.git');
  fs.mkdirSync(git);
  const run = CommandLine => scope('run_command', { CommandLine });
  for (const config of ['[core]\nfsmonitor = helper','[diff]\nexternal = helper','[include]\npath = other',
    '[filter "x"]\nclean = helper','[diff "driver"]\ntextconv = helper','[core]\nhooksPath = hooks']) {
    fs.writeFileSync(path.join(git, 'config'), config);
    for (const line of ['git status', 'git diff', 'git log', 'pwd && git show']) assert.equal(run(line), 'review', line);
  }
  fs.writeFileSync(path.join(git, 'config'), '[core]\nrepositoryformatversion = 0\nfilemode = true\nbare = false\n');
  assert.equal(run('git status'), 'exempt');
  fs.writeFileSync(path.join(git, 'config.worktree'), '');
  assert.equal(run('git status'), 'review');
  assert.equal(run('git --version'), 'exempt');
});

test('POSIX workspace names ending in a literal backslash never authorize a sibling', async t => {
  const { cwd, scope } = fixture(t);
  const { isWithin } = await import('../plugin/lib/paths.mjs');
  const literal = cwd + '\\';
  const write = root => scope('write_file', { Path: 'new', Content: '' }, { workspacePaths: [root] });
  assert.equal(write(literal), 'review');
  fs.mkdirSync(literal);
  assert.equal(write(literal), 'review');
  assert.equal(isWithin(cwd, literal), false);
  assert.equal(isWithin(literal, cwd), false);
  assert.equal(isWithin(path.join(literal, 'x'), literal), true);
  assert.equal(write(cwd + '/'), 'exempt');
});

test('workspace write roots cannot collapse a link or a missing component across dot-dot', t => {
  const { cwd, scope, home } = fixture(t);
  fs.symlinkSync(home, path.join(cwd, 'redirect'));
  for (const name of ['redirect', 'absent']) {
    assert.equal(scope('write_file', { Path: 'new', Content: '' },
      { workspacePaths: [cwd + '/' + name + '/..'] }), 'review');
  }
});

test('only .worktrees can contain an exempt write root below a hidden ancestor', t => {
  const { scope, home } = fixture(t);
  for (const [ancestor, expected] of [['.cargo', 'review'], ['.hidden/.worktrees', 'review'],
    ['.worktrees', 'exempt'], ['projects', 'exempt']]) {
    const cwd = path.join(home, ancestor, 'project');
    fs.mkdirSync(cwd, { recursive: true });
    for (const workspacePaths of [[cwd], [home, cwd], [cwd, home]]) {
      assert.equal(scope('write_file', { Path: 'file', Content: '' }, { cwd, workspacePaths }), expected, ancestor);
    }
  }
});

test('an existing file or an indirect cwd cannot serve as a write root', t => {
  const { scope, cwd, home } = fixture(t);
  fs.symlinkSync(home, path.join(cwd, 'alias'));
  assert.equal(scope('write_file', { Path: 'new', Content: '' }, { cwd: cwd + '/alias/..' }), 'review');
  assert.equal(scope('write_file', { Path: 'notes', Content: '' },
    { workspacePaths: [path.join(cwd, 'notes')] }), 'review');
});

for (const parent of ['.mozilla', '.pki', '.password-store', 'keyrings', 'KeyRings'])
  test('private workspace ancestor always needs review: ' + parent, t => {
    const { home, scope } = fixture(t);
    const cwd = path.join(home, parent, 'work');
    fs.mkdirSync(cwd, { recursive: true });
    fs.writeFileSync(path.join(cwd, 'notes'), 'sample');
    const context = { cwd, workspacePaths: [cwd] };
    for (const [name, args] of [
      ['read_file', { Path: 'notes' }], ['list_dir', { DirectoryPath: cwd }],
      ['write_file', { Path: 'out', Content: 'x' }], ['run_command', { CommandLine: 'cat notes' }],
      ['grep_search', { SearchPath: cwd, Query: 'sample' }],
    ]) assert.equal(scope(name, args, context), 'review', name);
  });

test('recursive search cannot exempt a keyrings subtree', t => {
  const { cwd, scope } = fixture(t);
  const search = () => scope('find_by_name', { SearchDirectory: cwd, Pattern: '*.txt' });
  const ordinary = path.join(cwd, 'keyrings-demo');
  fs.mkdirSync(ordinary);
  fs.writeFileSync(path.join(ordinary, 'fixture.txt'), 'sample');
  assert.equal(search(), 'exempt');
  fs.renameSync(ordinary, path.join(cwd, 'keyrings'));
  assert.equal(search(), 'review');
  assert.equal(scope('read_file', { Path: 'notes' }), 'exempt');
});

for (const [folder, expected, link] of [
  ['Library/Keychains', 'review'], ['Library/Cookies', 'review'],
  ['lIbRaRy/kEyChAiNs', 'review'], ['LIBRARY/cOoKiEs', 'review'],
  ['data/keyrings', 'review'], ['data/KeyRings', 'review'],
  ['Library/Docs', 'exempt'], ['Library/CookiesBackup', 'exempt'],
  ['data/Keychains', 'exempt'], ['data/Cookies', 'exempt'],
  ['Library/link', 'review', true],
]) {
  test('recursive search from ancestors of ' + folder, t => {
    const { cwd, home, scope } = fixture(t);
    const target = path.join(cwd, folder);
    fs.mkdirSync(path.dirname(target));
    const dir = link ? path.join(home, 'ordinary') : target;
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, 'notes'), 'alpha');
    if (link) fs.symlinkSync(dir, target);

    assert.equal(scope('read_file', { Path: folder + '/notes' }), expected);
    const mismatches = [];
    for (const root of ['.', path.dirname(folder)]) {
      const directory = path.resolve(cwd, root);
      const results = {
        grep_search: scope('grep_search', { SearchPath: directory, Query: 'alpha' }),
        find_by_name: scope('find_by_name', { SearchDirectory: directory, Pattern: 'notes' }),
        rg: scope('run_command', { CommandLine: 'rg alpha ' + root }),
        grep: scope('run_command', { CommandLine: 'grep -r alpha ' + root }),
        find: scope('run_command', { CommandLine: 'find ' + root }),
      };
      for (const [tool, decision] of Object.entries(results)) {
        if (decision !== expected) mismatches.push({ root, tool, decision, expected });
      }
    }
    assert.deepEqual(mismatches, []);
  });
}
