// Included by source in the disposable CommonJS CLI stubs.
export function recordTurn(id, prompt) {
  const fs = require('node:fs');
  const dir = process.env.HOME + '/.gemini/antigravity-cli/brain/' + id + '/.system_generated/logs';
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(dir + '/transcript_full.jsonl', JSON.stringify({
    type: 'USER_INPUT', source: 'USER_EXPLICIT', step_index: 0,
    content: '<USER_REQUEST>\n' + prompt + '\n</USER_REQUEST>',
  }));
  return [...prompt.matchAll(/^(?:BEGIN|END) ([a-f0-9]+)$/gm)].map(m => m[1]);
}
