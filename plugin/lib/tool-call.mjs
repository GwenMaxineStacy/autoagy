// AGY provides an object payload. Keep the entire native call separate from
// the derived action. Never accept an action or verdict supplied by a caller.
import path from 'node:path';
import { isIPv6 } from 'node:net';
import { validToolFields } from './tool-fields.mjs';
import { links } from './network.mjs';
import { redact } from './privacy.mjs';
import { isDeepStrictEqual } from 'node:util';

const object = v => !!v && typeof v === 'object' && !Array.isArray(v) &&
  [null, Object.prototype].includes(Object.getPrototypeOf(v));
const text = v => typeof v === 'string' && !!v.trim() && !v.includes('\0');
const has = (args, key) => Object.hasOwn(args, key);
const fields = (args, names) => names.filter(key => has(args, key));
const one = (args, names) => {
  const keys = fields(args, names);
  return keys.length === 1 ? args[keys[0]] : undefined;
};

export function validCallPayload(call) {
  return object(call) && text(call.name) && object(call.args);
}

export function validEnvelope(event) {
  const call = event?.toolCall;
  return event?.hookEventName === 'PreToolUse' && text(event.conversationId) &&
    validCallPayload(call) && text(call.id);
}

const paths = {
  read_file: ['Path'], write_file: ['Path'], edit_file: ['Path'],
  view_file: ['Path','AbsolutePath','File'], view_file_outline: ['Path','AbsolutePath','File'],
  view_code_item: ['Path','AbsolutePath','File'],
  list_dir: ['Path','DirectoryPath'],
};
for (const name of ['grep_search','find_by_name','search_files','list_files'])
  paths[name] = ['Path','DirectoryPath','SearchPath','SearchDirectory'];
for (const name of ['multi_replace_file_content','replace_file_content','sed_file'])
  paths[name] = ['Path','TargetFile','FilePath'];

function file(name, args, cwd) {
  const target = one(args,paths[name]);
  const op = ['write_file','edit_file','replace_file_content','multi_replace_file_content','sed_file'].includes(name)
    ? 'patch' : name === 'list_dir' ? 'directory' : paths[name].includes('SearchPath') ? 'find' : 'read';
  const extra = Object.keys(args).some(k => /path|folder|directory|root|files?$/i.test(k) &&
    !paths[name].includes(k) && !(name === 'view_code_item' && k === 'NodePaths') && !(op === 'find' && k === 'NoIgnoreFiles'));
  const valid = text(target) && (path.isAbsolute(target) || path.isAbsolute(cwd ?? '')) && !extra &&
    ['StartLine','EndLine','ByteOffset'].every(k => !has(args,k) ||
      (Number.isSafeInteger(args[k]) && args[k] >= (k === 'ByteOffset' ? 0 : 1))) &&
    !(args.EndLine < args.StartLine) && (!has(args,'Recursive') || typeof args.Recursive === 'boolean');
  const inspect = inspectionType(name);
  return {kind:op === 'patch' ? 'apply_patch' : 'native_tool_call',op,target,valid,inspect,
    direct:['read_file','write_file','edit_file'].includes(name),
    opaque:name === 'sed_file' || has(args,'NodePaths') || Object.keys(args).some(k => /script|command|expression/i.test(k))};
}

function command(args, cwd) {
  const line = args.CommandLine;
  const valid = text(line) && !Object.keys(args).some(k =>
    !['CommandLine','Cwd'].includes(k) && /^(?:command_?line|command|cmd|argv|cwd)$/i.test(k)) &&
    (!has(args,'Cwd') || (text(args.Cwd) && path.isAbsolute(args.Cwd)));
  return {kind:'exec_command',op:'command',line,cwd:args.Cwd ?? cwd,valid,inspect:inspectionType('run_command')};
}

function task(name,args) {
  const action = name === 'send_command_input' ? 'send_input' :
    name === 'command_status' ? 'status' : args.Action;
  const taskId = one(args,['TaskId','TaskID','CommandId','CommandID']);
  const stdin = action === 'send_input' && name !== 'manage_subagents';
  const valid = !stdin || text(taskId);
  return {kind:stdin ? 'write_stdin' : 'native_tool_call',op:'task',taskId,action,valid};
}

// Only a literal URL supplies an origin. URL.port alone discards explicit
// default ports. Keep the supplied authority and never infer a missing port.
function destination(target, args = {}) {
  if (!text(target) || /[\s\\]/.test(target)) return;
  const authority = /^https?:\/\/([^/?#\\]+)/i.exec(target)?.[1];
  if (!authority || authority.endsWith(':')) return;
  let parsed;
  try { parsed = new URL(target); } catch { return; }
  const host = parsed.hostname;
  const protocol = parsed.protocol.slice(0,-1);
  const explicit = authority.match(/:(\d+)$/)?.[1];
  const port = explicit === undefined ? undefined : Number(explicit);
  return explicitDestination(args, {target,host,protocol,port});
}

// Check escape syntax and ambiguous octets without decoding the host.
// Include the label separator and a second escape introducer.
function ambiguousHostEscape(host) {
  for (const [, hex] of host.matchAll(/%([0-9a-f]{2})?/gi)) {
    if (!hex) return true;
    const byte = Number.parseInt(hex, 16);
    if (byte <= 0x20 || byte === 0x7f || '.%:/?#[]@\\'.includes(String.fromCharCode(byte))) return true;
  }
  return false;
}

function comparableHost(host) {
  if (!host.startsWith('[') || !host.endsWith(']') || host.includes('%')) return host;
  const bare = host.slice(1, -1);
  return isIPv6(bare) ? bare : host;
}

// Blank tabs can carry explicit fields. Check aliases against one another
// and any literal URL, without constructing a URL from partial evidence.
function explicitDestination(args, {target,host,protocol,port} = {}) {
  for (const key of ['Host','host','Hostname','hostname']) {
    if (!has(args,key)) continue;
    if (!text(args[key])) return;
    let value = args[key].toLowerCase();
    // Without a URL a Host field can include a port. A bare IPv6 address
    // never supplies one, even when its final group is all decimal digits.
    if (target === undefined && !isIPv6(value)) {
      const parts = /^(\[([^\]]+)\]|[^\s\x00-\x1f\x7f:/\\@?#\[\]]+)(?::(\d+))?$/.exec(value);
      if (!parts || (parts[2] !== undefined ? !isIPv6(parts[2]) : ambiguousHostEscape(parts[1]))) return;
      value = parts[1];
      if (parts[3] !== undefined) {
        const embedded = Number(parts[3]);
        if (port !== undefined && port !== embedded) return;
        port = embedded;
      }
    }
    if (host !== undefined && comparableHost(host) !== comparableHost(value)) return;
    host ??= value;
  }
  for (const key of ['Protocol','protocol']) {
    if (!has(args,key)) continue;
    if (typeof args[key] !== 'string' || !/^[A-Za-z][A-Za-z0-9+.-]*:?$/.test(args[key])) return;
    const value = args[key].toLowerCase().replace(/:$/,'');
    if (protocol !== undefined && protocol !== value) return;
    protocol = value;
  }
  for (const key of ['Port','port']) {
    if (!has(args,key)) continue;
    const n = args[key];
    if (!Number.isInteger(n) && !(typeof n === 'string' && /^\d+$/.test(n))) return;
    if (port !== undefined && port !== Number(n)) return;
    port = Number(n);
  }
  if (port !== undefined && (port < 1 || port > 65535)) return;
  return {target,host,protocol,port};
}

function network(name,args) {
  if (name === 'search_web') return {kind:'network_access',op:'search',inspect:inspectionType(name),
    valid:true,query:args.query};
  const url = one(args,['Url','URL','url']);
  const blank = name === 'open_browser_url' && !fields(args,['Url','URL','url']).length;
  const origin = blank ? explicitDestination(args) : destination(url,args);
  return {kind:'network_access',op:'url',url,valid:!!origin,origin};
}

function mcp(name,args) {
  if (name.startsWith('mcp_')) return {kind:'mcp_tool_call',op:'dynamic',valid:true};
  const server = one(args,['ServerName','server']);
  const tool = name === 'call_mcp_tool' ? one(args,['ToolName','tool_name']) : name;
  const valid = text(server) && text(tool) &&
    (name !== 'read_resource' || text(one(args,['Uri','URI','uri']))) &&
    fields(args,['Arguments','arguments']).length <= 1 &&
    ['Arguments','arguments'].every(k => !has(args,k) || object(args[k]));
  return {kind:'mcp_tool_call',op:'mcp',server,toolName:tool,valid};
}

function permission(args) {
  const permissions = one(args,['Permissions','permissions']);
  return {kind:'request_permissions',op:'permission',valid:true,permissions};
}

// One registry for native routing, approval projection, investigation and
// terminal origin lookup. Unknown calls are opaque, including command-like data.
function payload(name,args,cwd) {
  if (has(paths,name)) return file(name,args,cwd);
  if (name === 'run_command') return command(args,cwd);
  if (['manage_task','command_status','send_command_input','manage_subagents'].includes(name)) return task(name,args);
  if (['search_web','read_url_content','execute_url','open_browser_url'].includes(name)) return network(name,args);
  if (name.startsWith('mcp_') || ['call_mcp_tool','list_resources','read_resource'].includes(name)) return mcp(name,args);
  if (['ask_permission','ask_custom_permission','request_permissions'].includes(name)) return permission(args);
  if (['ask_question','update_steps'].includes(name)) {
    const field = name === 'ask_question' ? 'questions' : 'steps';
    return {kind:'native_tool_call',op:'coordination',field,valid:true};
  }
  return {kind:'native_tool_call',op:'opaque',valid:true};
}

export function decodeCall(event) {
  const call = event.toolCall;
  const {name,args} = call;
  const decoded = payload(name,args,event.cwd);
  // Field shapes never authorize a call. Keep the decoder's target, alias,
  // workspace and permission consistency checks independent.
  decoded.valid = decoded.valid && validToolFields(name, args);
  const permissions = {};
  for (const [field,alias] of [['additional_permissions','additionalPermissions'],['sandbox_permissions','sandboxPermissions']]) {
    const values = [event,call,args].flatMap(source => [source[field],source[alias]]).filter(v => v != null);
    if (values.length) {
      permissions[field] = values[0];
      if (!values.every(v => isDeepStrictEqual(v,values[0]))) decoded.valid = false;
    }
  }
  return {call,...decoded,controls:permissions,conversationId:event.conversationId,rootConversationId:event.rootConversationId};
}

export function investigationScope(decoded) {
  const line = decoded.valid ? decoded.line ?? decoded.url ?? decoded.query ?? '' : '';
  const urls = links(redact(line)).slice(0,8).filter(url => url.length <= 4096);
  return {line,urls};
}

// The action indexes the original call. Large patch bodies and opaque MCP
// arguments live once in toolCall.args, at the end of the evidence.
export function approvalAction(decoded,context) {
  const {call,kind,op,taskId,target} = decoded;
  const {name,id,args} = call;
  const base = {tool:kind,id,name,...decoded.controls};
  switch(kind) {
    case 'native_tool_call': return {...base,action:decoded.action,task_id:taskId,target};
    case 'exec_command': {
      const targets = investigationScope(decoded).urls.map(url => destination(url)).filter(Boolean);
      return {...base,command:decoded.line,cwd:decoded.cwd,daemon:args.IsDaemon,
        network_targets:targets.length ? targets : undefined};
    }
    case 'write_stdin': {
      const sameSession = decoded.rootConversationId && context?.rootConversationId === decoded.rootConversationId &&
        context.conversationId === decoded.conversationId;
      const origin = sameSession && context.taskEvidence?.reason === 'corroborated' &&
        context.taskOrigins?.length === 1 && context.taskOrigins[0];
      const matched = origin && origin.taskId === taskId && origin.conversationId === decoded.conversationId &&
        text(origin.launchCallId) && text(origin.command);
      // Neither a launch nor the presence of user history proves that this
      // specific input is authorized. Leave that decision to the reviewer.
      return {...base,session_id:taskId,chars:args.Input,terminate:args.Terminate,
        root_user_evidence:sameSession && context.rootUserMessages?.some(row => text(row.text)) ? 'history_only' : 'absent',
        origin_status:matched ? 'corroborated' : 'insufficient',
        ...(matched && {launch_call_id:origin.launchCallId,original_command:origin.command})};
    }
    case 'apply_patch': {
      const keys = ['Content','Edits','ReplacementChunks','Expression'];
      if (name === 'edit_file') keys.push('Replacement');
      if (name === 'replace_file_content') keys.push('ReplacementContent');
      return {...base,files:[target],patch_field:fields(args,keys)[0]};
    }
    case 'network_access': return {...base,...decoded.origin,query:decoded.query,domain:args.domain};
    case 'mcp_tool_call': return {...base,server:decoded.server,tool_name:decoded.toolName ?? name,
      arguments_field:op === 'dynamic' ? 'args' : fields(args,['Arguments','arguments'])[0]};
    case 'request_permissions': return {...base,reason:args.Reason ?? args.reason,permissions:decoded.permissions,path:args.Path,scope:args.Scope ?? args.scope};
    default: throw Error('Unknown approval action');
  }
}

const inspectors = new Map([['read_file','read'],['list_dir','directory'],['run_command','command'],['search_web','search']]);
export function inspectionType(name) { return inspectors.get(name); }
