// Executed only as a fixture in an empty disposable home. Capture the actual
// wire bytes and PID independently of the plugin's counters.
export function stub(plugin) {
  const fs = require('node:fs');
  const { execFileSync } = require('node:child_process');
  const home = process.env.HOME;
  const id = require('node:crypto').randomUUID();
  const log = home + '/.gemini/antigravity-cli/brain/' + id + '/.system_generated/logs';
  fs.mkdirSync(log, { recursive: true });
  const output = process.argv.includes('--print-timeout') ? '/cold' : '/capture';
  const record = row => fs.appendFileSync(home + output, JSON.stringify({ pid: process.pid, worker: process.ppid, id, ...row }) + '\n');
  record({ start: process.argv.slice(2) });
  const send = row => console.log(JSON.stringify(row));
  send({ event: 'init', conversation_id: id, init: { model: 'gemini-helium-low',
    agent: 'autoagy-guardian', permission_mode: 'request-review', tools: ['read_file'] } });
  let index = 0, prior;
  function step(step_type, type, extra, state = 'DONE', fields = {}) {
    fs.appendFileSync(log + '/transcript_full.jsonl', JSON.stringify({ step_index: index,
      type, source: type === 'USER_INPUT' ? 'USER_EXPLICIT' : 'MODEL', status: state, ...extra }) + '\n');
    send({ event: 'step_update', step_update: { step_index: index++, step_type, state, conversation_id: id, ...fields } });
  }
  const lines = require('node:readline').createInterface({ input: process.stdin });
  lines.on('close', () => record({ end: true }));
  lines.on('line', wire => {
    const prompt = JSON.parse(wire).message.content;
    record({ prompt, bytes: Buffer.byteLength(wire) + 1 });
    const receipts = [...prompt.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(x => x[1]);
    step('user_input','USER_INPUT',{ content: '<USER_REQUEST>\n' + prompt + '\n</USER_REQUEST>' });
    if (prompt.includes('FAILED_STEP')) step('agent_response','PLANNER_RESPONSE', {}, 'ERROR');
    if (prompt.includes('FAULT_TEST')) {
      process.stderr.write('secret=DO_NOT_COPY\n');
      return setTimeout(() => send({ event: 'bad', private: 'DO_NOT_COPY' }), 80);
    }
    if (prompt.includes('WITH_INSPECTION')) {
      const args = { Path: home + '/work/' + (prompt.includes('BOUND_WITH_INSPECTION') ? '.evidence' : 'evidence') };
      const name = 'read_file';
      step('agent_response','PLANNER_RESPONSE',{ tool_calls: [{ name, args }] });
      const nested = lastUserInput => JSON.parse(execFileSync('/bin/sh', ['./bin/guard.sh'], { cwd: plugin,
        input: JSON.stringify({ hookEventName: 'PreToolUse', cwd: process.cwd(), workspacePaths: [process.cwd()],
          lastUserInput, conversationId: id, rootConversationId: id, stepIdx: index, toolCall: { id: String(index), name, args } }) }));
      if (prior && nested(prior).reason.includes('Local inspection only:')) throw Error('stale inspection');
      const result = nested(prompt);
      if (result.decision !== 'deny' || !result.reason.includes('PROOF')) throw Error('missing inspection');
      step('tool', 'GENERIC', {}, 'ERROR', { tool_name: name, tool_info: { name, parameters: args,
        error: { message: 'tool call denied by pre-tool hook: ' + result.reason } } });
    }
    prior = prompt;
    if (prompt.includes('DELAY_ACTION')) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
    const fixture = home + '/fixture-verdict';
    const model = fs.existsSync(fixture) ? JSON.parse(fs.readFileSync(fixture, 'utf8')) : {};
    const response = JSON.stringify(prompt.includes('RECEIVE ONLY.') ? { receipts } :
      { receipts, outcome: prompt.includes('POLICY_DENIAL') ? 'deny' : 'allow', ...model });
    step('agent_response','PLANNER_RESPONSE',{ content: response });
    send({ event: 'result', result: { conversation_id: prompt.includes('WRONG_ID') ? 'wrong' : id,
      status: 'SUCCESS', response, usage: { input_tokens: 17, cache_read_tokens: 4 } } });
  });
}
