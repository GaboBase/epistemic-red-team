#!/usr/bin/env node
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { auditArtifact, runPremortem } = require('../lib/red-team-core.cjs');

const [cmd, arg] = process.argv.slice(2);
if (!cmd || !arg) {
  console.log('Usage: ert <audit-file|premortem> <path|subject>');
  process.exit(0);
}
if (cmd === 'audit-file') {
  console.log(JSON.stringify(auditArtifact(fs.readFileSync(arg, 'utf8')), null, 2));
} else if (cmd === 'premortem') {
  console.log(JSON.stringify(runPremortem(arg), null, 2));
} else {
  console.error(`Unknown command: ${cmd}`);
  process.exit(2);
}
