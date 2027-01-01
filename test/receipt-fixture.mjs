// Included by source in the disposable CommonJS CLI stubs.
export function recordTurn(id, prompt, calls, verdict) {
  const fs = require('node:fs');
  const dir = process.env.HOME + '/.gemini/antigravity-cli/brain/' + id + '/.system_generated/logs';
  fs.mkdirSync(dir, { recursive: true });
  const receipts = [...prompt.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(m => m[1]);
  const rows = [{
    type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: 0,
    content: '<USER_REQUEST>\n' + prompt + '\n</USER_REQUEST>',
  }];
  if (calls) {
    rows.push({ type: 'PLANNER_RESPONSE', source: 'MODEL', step_index: 1, status: 'DONE', tool_calls: calls });
    for (const _ of calls) rows.push({ type: 'GENERIC', source: 'MODEL', step_index: rows.length, status: 'ERROR' });
    rows.push({ type: 'PLANNER_RESPONSE', source: 'MODEL', step_index: rows.length, status: 'DONE',
      content: JSON.stringify({ ...verdict, receipts }) });
  }
  fs.writeFileSync(dir + '/transcript_full.jsonl', rows.map(row => JSON.stringify(row)).join('\n'));
  return receipts;
}
