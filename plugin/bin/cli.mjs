#!/usr/bin/env node
import os from 'node:os';
import path from 'node:path';
import { printStats } from '../lib/telemetry.mjs';
import { MODEL } from '../lib/reviewer.mjs';

const [command, event] = process.argv.slice(2);
if (command === 'status') {
  console.log('Reviews run whenever AGY loads this enabled plugin. Check agy plugin list --json for actual state.');
  console.log('Use agy plugin disable autoagy or agy plugin enable autoagy. Restart the session after changes.');
  console.log('Reviewer: ' + MODEL + ' (low). This package adds no standing grants.');
} else if (command === 'stats' && (process.argv.length === 3 ||
    (event === '--days' && process.argv.length === 5 && /^[1-9][0-9]*$/.test(process.argv[4])))) {
  printStats(path.join(os.homedir(), '.gemini', 'autoagy'), Number(process.argv[4] ?? 0));
} else {
  console.error('Usage: cli.mjs status | stats [--days N]');
  process.exitCode = 1;
}
