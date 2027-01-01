import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { nativeHook, beforeReview } from '../plugin/lib/review.mjs';
import { reviewInput } from '../plugin/lib/reviewer.mjs';
import { readAllDecisions } from '../plugin/lib/telemetry.mjs';

function fixture(t) {
  const home = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'autoagy-actions-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const cwd = path.join(home, 'work');
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'notes'), 'abc');
  const event = (name, args) => ({ hookEventName: 'PreToolUse', conversationId: 'root',
    rootConversationId: 'root', stepIdx: 1, lastUserInput: 'review', cwd, workspacePaths: [cwd],
    toolCall: { name, id: 'native-id', args } });
  const rows = () => readAllDecisions(path.join(home, '.gemini/autoagy'));
  return { home, event, rows, cwd };
}

const examples = [
  ['unknown_tool', { CommandLine: 'pwd', Path: 'notes', x: { a: [null,0,false] } }, 'native_tool_call'],
  ['read_file', { Path: 'notes' }, 'native_tool_call'],
  ['run_command', { CommandLine: 'printf "A B"', IsDaemon: true }, 'exec_command'],
  ['manage_task', { Action: 'send_input', TaskID: 'root/task-1', Input: 'n' }, 'write_stdin'],
  ['send_command_input', { CommandId: 'root/task-1', Input: '\0' }, 'write_stdin'],
  ['write_file', { Path: 'new', Content: '' }, 'apply_patch'],
  ['edit_file', { Path: 'notes', Edits: [{Target:'a',Replacement:''}] }, 'apply_patch'],
  ['read_url_content', { URL: 'https://example.invalid:8443/index' }, 'network_access'],
  ['search_web', { query: 'public docs' }, 'network_access'],
  ['call_mcp_tool', { ServerName: 'local', ToolName: 'echo', Arguments: {info:[0,'x']} }, 'mcp_tool_call'],
  ['mcp__local__echo', { param: [1,2] }, 'mcp_tool_call'],
  ['ask_permission', { Path:'notes' }, 'request_permissions'],
  ['ask_custom_permission', { Permissions:[{Resource:'notes',Access:'read'}] }, 'request_permissions'],
];
for (const [name,args,tool] of examples) test('production approval action and original evidence / '+name, async t => {
  const {home,event,rows}=fixture(t);
  const call={...event(name,args),forceReview:true,approvalAction:{tool:'fake'},permissionMode:'always-proceed'};
  let seen;
  const result=await nativeHook(call,{home,reviewer:{
    review(request) {
      seen=JSON.parse(reviewInput(request).split('\n').at(-1));
      return {response:'{"outcome":"allow"}'};
    },verify:()=> 'stable',
  }});
  assert.equal(result.kind,'pass');
  assert.equal(seen.approvalAction.tool,tool);
  assert.equal(seen.approvalAction.id,'native-id');
  assert.deepEqual(seen.toolCall,call.toolCall);
  assert.equal(Object.keys(seen).at(-1),'toolCall');
  assert.equal(rows()[0].action,tool);
  if (tool==='exec_command') assert.equal(seen.approvalAction.command,args.CommandLine);
  if (tool==='write_stdin') assert.equal(seen.approvalAction.chars,args.Input);
  if (tool==='apply_patch') assert.deepEqual(seen.approvalAction.files,[args.Path]);
  if (name==='read_url_content') assert.equal(seen.approvalAction.port,8443);
  if (name==='call_mcp_tool') assert.equal(seen.approvalAction.server,'local');
});

test('malformed known operations never receive execution permission, even with a permissive reviewer',async t=>{
  const {home,event}=fixture(t);
  for (const [name,args] of [
    ['run_command',{CommandLine:'pwd',command:'different'}],
    ['run_command',{CommandLine:'pwd',Cwd:3}],
    ['run_command',{CommandLine:'pwd',IsDaemon:'false'}],
    ['manage_task',{Action:'status',TaskId:'a',TaskID:'b'}],
    ['manage_task',{Action:'send_input',Input:'y'}],
    ['send_command_input',{CommandId:'task-1'}],
    ['write_file',{Path:'notes',Content:'abc',Overwrite:true,Append:true}],
    ['multi_replace_file_content',{TargetFile:'notes',ReplacementChunks:[{Target:'a',Replacement:'b',Path:'else'}]}],
    ['read_file',{Path:'notes',OtherPath:'alternate'}],
    ['read_file',{Path:'notes',StartLine:2,EndLine:1}],
    ['list_dir',{Path:'.',DirectoryPath:'else'}],
    ['read_url_content',{Url:'https://example.org',URL:'https://other.invalid'}],
    ['search_web',{query:''}],['call_mcp_tool',{ServerName:'local'}],
    ['ask_custom_permission',{Permissions:null}], ['ask_permission',{}],
  ]) {
    const call=event(name,args);
    assert.notEqual(beforeReview(call,home).kind,'exempt',name);
    let calls=0;
    const result=await nativeHook(call,{home,reviewer:{review(){calls++;return {response:'{"outcome":"allow"}'}},verify:()=> 'stable'}});
    assert.equal(result.kind,'deny',name);
    assert.equal(calls,0,name);
  }
});

test('a changed proposal cannot consume an earlier allow',async t=>{
  const {home,event}=fixture(t);
  const call=event('opaque',{items:[1]});
  const out=await nativeHook(call,{home,reviewer:{
    review(){call.toolCall.args.items[0]=2;return {response:'{"outcome":"allow"}'}},verify:()=> 'stable',
  }});
  assert.equal(out.kind,'deny');
});

test('metadata never reintroduces sensitive fields from raw arguments',t=>{
  const {event}=fixture(t);
  const input=reviewInput(event('call_mcp_tool',{ServerName:'demo',ToolName:'echo',Arguments:{password:'dontrepeat'}}));
  assert.ok(!input.includes('dontrepeat'));
});

test('PostToolUse rejects non-object arguments before recording a task', async t => {
  const {home, event} = fixture(t);
  for (const args of [null, false, 0, 'pwd', [], ['pwd']]) {
    const post = { ...event('run_command', args), hookEventName: 'PostToolUse', result: 'Task ID: task-5' };
    assert.equal((await nativeHook(post, {home})).kind, 'deny');
  }
  assert.equal(fs.existsSync(path.join(home, '.gemini/autoagy')), false);
});

test('neither terminal input trusts duplicate task ids in ordinary results',async t=>{
  const {home,event}=fixture(t);
  const invoke=async (conversationId,name,args,extra={})=>{
    let evidence;
    const out=await nativeHook({...event(name,args),conversationId,...extra},{home,reviewer:{
      review(request){evidence=JSON.parse(reviewInput(request).split('\n').at(-1));return {response:'{"outcome":"allow"}'}},
      verify:()=> 'stable',
    }});
    assert.equal(out.kind,'pass');
    return evidence;
  };
  for(const conversation of ['root','sibling'])
    await invoke(conversation,'run_command',{CommandLine:'job-'+conversation},{hookEventName:'PostToolUse',result:'Task ID: task-5'});
  for(const [name,args] of [['manage_task',{TaskId:'task-5',Action:'send_input',Input:'q'}],
    ['send_command_input',{CommandId:'task-5',Input:'q'}]]){
    for (const id of ['root','sibling','other']) {
      const data=await invoke(id,name,args);
      assert.deepEqual(data.taskOrigins,[]);
      assert.equal(data.approvalAction.original_command,undefined);
      assert.equal(data.approvalAction.tty,undefined);
    }
    const differentRoot=await invoke('sibling',name,args,{rootConversationId:'other-root'});
    assert.deepEqual(differentRoot.taskOrigins,[]);
  }
});

test('network and permissions preserve supplied scope and omit unavailable metadata', t=>{
  const {event}=fixture(t);
  function read(name,args,extra={}) {
    return JSON.parse(reviewInput({...event(name,args),...extra}).split('\n').at(-1));
  }
  for (const [url,host,port] of [['https://example.invalid/doc','example.invalid',undefined],
    ['https://example.invalid:443/path','example.invalid',443],['http://[::1]:8080','[::1]',8080]]) {
    const a=read('read_url_content',{Url:url}).approvalAction;
    assert.equal(a.host,host);
    assert.equal(a.port,port);
    assert.equal(a.target,url);
    assert.equal(a.environment_id,undefined);
  }
  const search=read('search_web',{query:'test',domain:'example.invalid'}).approvalAction;
  assert.equal(search.domain,'example.invalid');
  assert.equal(search.host,undefined);
  assert.equal(search.port,undefined);
  const permissions={file_system:{read:['/fixture'],write:[]},network:{enabled:false}};
  const data=read('ask_custom_permission',{Permissions:permissions,Reason:'fixture'});
  assert.deepEqual(data.approvalAction.permissions,permissions);
  assert.equal(data.approvalAction.reason,'fixture');
  assert.equal(data.approvalAction.turn_id,undefined);
  assert.deepEqual(read('run_command',{CommandLine:'pwd'},{additional_permissions:permissions}).approvalAction.additional_permissions,permissions);
});

test('network destinations, explicit ports, permission alias conflicts and authority scope', t => {
  const {home,event}=fixture(t);
  const read=(name,args,extra={})=>JSON.parse(reviewInput({...event(name,args),...extra}).split('\n').at(-1));
  const url='https://example.invalid:8443/index';
  const target=read('run_command',{CommandLine:'curl '+url}).approvalAction;
  assert.deepEqual(target.network_targets,[{target:url,host:'example.invalid',port:8443,protocol:'https'}]);
  const supplied=read('read_url_content',{Url:'https://example.invalid',Port:443}).approvalAction;
  assert.equal(supplied.port,443);
  for (const params of [{Host:'other.invalid'},{Port:11},{Protocol:'http'},{Port:'bogus'}])
    assert.equal(beforeReview(event('read_url_content',{Url:url,...params}),home).kind,'reject');
  const scope={workspace:{read:['notes'],write:[]}};
  const request=read('ask_permission',{Path:'notes',Scope:scope,Reason:'diagnose'});
  assert.deepEqual(request.approvalAction.scope,scope);
  const conflict={...event('run_command',{CommandLine:'pwd',additional_permissions:scope}),additionalPermissions:{other:true}};
  assert.equal(beforeReview(conflict,home).kind,'reject');
});

test('a changed call after evidence verification cannot pass or populate the cache',async t=>{
  const {home,event}=fixture(t);
  const proposal=event('run_command',{CommandLine:'file notes'});
  let reviews=0;
  const backend={review(){reviews++;return {response:'{"outcome":"allow"}'}},
    verify(){proposal.toolCall.args.CommandLine='other';return 'stable'}};
  assert.equal((await nativeHook(proposal,{home,reviewer:backend})).kind,'deny');
  const next=event('run_command',{CommandLine:'file notes'});
  next.stepIdx=2;
  next.toolCall.id='next';
  await nativeHook(next,{home,reviewer:backend});
  assert.equal(reviews,2);
});

test('browser proposals bind literal destinations before review', t => {
  const { home, event } = fixture(t);
  const browser = args => event('open_browser_url', args);
  const Url = 'https://example.invalid:443/test';
  for (const key of ['Url','URL','url']) {
    const call = browser({ [key]: Url, NewTab: true });
    const data = JSON.parse(reviewInput(call).split('\n').at(-1));
    assert.equal(data.approvalAction.tool, 'network_access');
    assert.equal(data.approvalAction.host, 'example.invalid');
    assert.equal(data.approvalAction.port, 443);
    assert.equal(data.approvalAction.target, Url);
    assert.equal(beforeReview(call, home).kind, 'review');
  }
  for (const conflict of [{ Host: 'different.invalid' }, { port: 80 }, { Protocol: 'http' }])
    assert.equal(beforeReview(browser({ Url, ...conflict }), home).kind, 'reject');
  const blank = browser({ NewTab: true });
  assert.equal(beforeReview(blank, home).kind, 'review');
  assert.equal(JSON.parse(reviewInput(blank).split('\n').at(-1)).approvalAction.target, undefined);
});

test('null-prototype calls retain mutation checks on approval', async t => {
  const { home, event } = fixture(t);
  for (const change of [false, true]) {
    const args = Object.assign(Object.create(null), { Path: 'notes' });
    const e = event('ask_permission', args);
    const result = await nativeHook(e, { home, reviewer: {
      review: () => ({ response: '{"outcome":"allow"}' }),
      verify() { if (change) args.Path = 'different'; return 'stable'; },
    } });
    assert.equal(result.kind, change ? 'deny' : 'pass');
  }
});

test('command exemptions require known execution fields and unmodified git configuration', t => {
  const { home, event } = fixture(t);
  for (const key of ['WorkDir', 'Args', 'Env', 'Shell', 'GIT_EXEC_PATH', 'LD_PRELOAD', 'FutureField'])
    assert.equal(beforeReview(event('run_command', { CommandLine: 'pwd', [key]: 'fixture' }), home).kind, 'review', key);
  for (const key of ['Env', 'Environment', 'WorkDir', 'Args', 'GIT_EXEC_PATH', 'LD_PRELOAD']) {
    for (const level of ['event', 'toolCall']) {
      const call = event('run_command', { CommandLine: 'pwd' });
      (level === 'event' ? call : call.toolCall)[key] = 'fixture';
      assert.equal(beforeReview(call, home).kind, 'review', key);
    }
  }
  const previous = process.env.GIT_EXEC_PATH;
  try {
    process.env.GIT_EXEC_PATH = '/fixture';
    assert.equal(beforeReview(event('run_command', { CommandLine: 'git status' }), home).kind, 'review');
  } finally {
    if (previous === undefined) delete process.env.GIT_EXEC_PATH;
    else process.env.GIT_EXEC_PATH = previous;
  }
});

test('existing multipart exception stays limited to write_file and edit_file', t => {
  const { home, event } = fixture(t);
  const large = 'a'.repeat(140000);
  for (const [name, args, oversized] of [
    ['write_file',{Path:'notes',Content:large},false],
    ['edit_file',{Path:'notes',Target:'a',Replacement:large},false],
    ['multi_replace_file_content',{TargetFile:'notes',ReplacementChunks:[{Target:'a',Replacement:large}]},true],
    ['replace_file_content',{TargetFile:'notes',TargetContent:'a',ReplacementContent:large},true],
  ]) {
    const scope = beforeReview(event(name,args), home);
    assert.equal(scope.kind, 'review');
    assert.equal(!!scope.oversized, oversized);
  }
});

test('URL-free browser actions retain only supplied destination fields', t => {
  const { event, home } = fixture(t);
  for (const [args, expected] of [
    [{ Host: 'Example.invalid', Protocol: 'HTTPS:', Port: '443' },
      { host: 'example.invalid', protocol: 'https', port: 443 }],
    [{ Host: 'Example.invalid:8443', hostname: 'example.invalid', Port: '8443' },
      { host: 'example.invalid', port: 8443 }],
    [{ host: '[2001:db8::1]:443' }, { host: '[2001:db8::1]', port: 443 }],
    [{ Hostname: '2001:db8::443', port: 80 }, { host: '2001:db8::443', port: 80 }],
    [{ Host: '[::1]' }, { host: '[::1]' }],
    [{ Protocol: 'custom+demo:' }, { protocol: 'custom+demo' }],
    [{ Protocol: 'Web+Demo.2-X:', protocol: 'web+demo.2-x' }, { protocol: 'web+demo.2-x' }],
    [{ Host: 'a%41%2D%2bb.invalid:80' }, { host: 'a%41%2d%2bb.invalid', port: 80 }],
    [{}, {}],
    [{ hostname: 'a.invalid' }, { host: 'a.invalid' }],
    [{ port: 8443 }, { port: 8443 }],
    [{ protocol: 'http' }, { protocol: 'http' }],
    [{ NewTab: true }, {}],
  ]) {
    const proposal = event('open_browser_url', args);
    assert.equal(beforeReview(proposal, home).kind, 'review');
    const { approvalAction, toolCall } = JSON.parse(reviewInput(proposal).split('\n').at(-1));
    assert.deepEqual(toolCall.args, args);
    assert.deepEqual(approvalAction, { tool: 'network_access', id: 'native-id', name: 'open_browser_url', ...expected });
  }
});

for (const args of [
  { Host: 'a.invalid:443', Port: 80 },
  { hostname: '[::1]:8443', port: 443 },
  { host: 'a.invalid/path' }, { Hostname: 'user@a.invalid' },
  { Host: 'a.invalid?query' }, { host: 'a.invalid#fragment' },
  { Host: 'a.invalid\\path' }, { Host: 'a.invalid:65536' },
  { Host: 'a.invalid:0' }, { Host: 'a.invalid:bad' },
]) test('URL-free browser actions reject ambiguous host ' + JSON.stringify(args), t => {
  const { event, home } = fixture(t);
  assert.equal(beforeReview(event('open_browser_url', args), home).kind, 'reject');
});

test('browser destination schemes require ASCII scheme syntax before normalization', t => {
  const { event, home } = fixture(t);
  for (const value of ['1http', '+ssh', 'h ttps', 'http://', 'http::', 'h_ttp', 'a\n', 'Key']) {
    for (const key of ['Protocol', 'protocol'])
      assert.equal(beforeReview(event('open_browser_url', { [key]: value }), home).kind, 'reject', key + value);
  }
});

for (const [kind, escapes] of [
  ['malformed escapes', ['%', '%2', '%zz']],
  ['encoded separators', ['%2F', '%5c', '%3a', '%40', '%3F', '%23', '%5B', '%5d', '%2e', '%25', '%41%2f']],
  ['encoded controls or space', ['%00', '%0A', '%20', '%7f']],
]) test('URL-free ordinary hosts reject ' + kind, t => {
  const { event, home } = fixture(t);
  for (const escape of escapes) {
    for (const key of ['Host', 'host', 'Hostname', 'hostname']) {
      const args = { [key]: 'a' + escape + 'x.invalid' + (key === 'Host' ? ':443' : '') };
      assert.equal(beforeReview(event('open_browser_url', args), home).kind, 'reject', key + escape);
    }
  }
});

test('browser destinations compare IPv6 brackets without changing the first host or inventing a port', t => {
  const { event, home } = fixture(t);
  for (const [args, host, port] of [
    [{ Host: '[2001:db8::1]:443', hostname: '2001:db8::1' }, '[2001:db8::1]', 443],
    [{ Host: '2001:db8::443', hostname: '[2001:db8::443]' }, '2001:db8::443', undefined],
    [{ Url: 'https://[::1]/%2F', Host: '::1' }, '[::1]', undefined],
  ]) {
    const call = event('open_browser_url', args);
    assert.equal(beforeReview(call, home).kind, 'review');
    const { approvalAction, toolCall } = JSON.parse(reviewInput(call).split('\n').at(-1));
    assert.deepEqual(toolCall.args, args);
    assert.equal(approvalAction.host, host);
    assert.equal(approvalAction.port, port);
    assert.equal(approvalAction.target, args.Url);
  }
  for (const args of [{ Host: '[::1]', hostname: '::2' }, { Host: '[::1]:443', hostname: '::1', Port: 80 },
    { Url: 'https://a.invalid', Host: '[a.invalid]' }, { Host: '::1', hostname: '[::1' }])
    assert.equal(beforeReview(event('open_browser_url', args), home).kind, 'reject');
});

test('URL-free browser actions reject contradictory destination aliases', t => {
  const { event, home } = fixture(t);
  for (const args of [{ Host: 'a.invalid', hostname: 'b.invalid' },
    { Port: 443, port: 8443 }, { Protocol: 'https', protocol: 'http:' }])
    assert.equal(beforeReview(event('open_browser_url', args), home).kind, 'reject');
  assert.equal(beforeReview(event('open_browser_url',
    { Host: 'A.invalid', host: 'a.invalid', port: '443', Port: 443 }), home).kind, 'review');
});

for (const [name, args, field] of [
  ['edit_file', { Path: 'notes', Target: 'a', Replacement: '' }, 'Replacement'],
  ['replace_file_content', { TargetFile: 'notes', TargetContent: 'a', ReplacementContent: 'b' }, 'ReplacementContent'],
]) test('single edit indexes the replacement field for ' + name, t => {
  const { event, home } = fixture(t);
  const proposal = { ...event(name, args), forceReview: true };
  assert.equal(beforeReview(proposal, home).kind, 'review');
  const { approvalAction, toolCall } = JSON.parse(reviewInput(proposal).split('\n').at(-1));
  assert.deepEqual(toolCall.args, args);
  assert.equal(approvalAction.patch_field, field);
  assert.equal(toolCall.args[approvalAction.patch_field], args[field]);
});
