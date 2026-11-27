// Runs the prototype's decoding-engine tests against an HTML file that contains <script id="core">.
// Usage: node test/run.mjs [path/to/b64core.js or a page with <script id="core">]   (default: b64core.js)
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const html = process.argv[2] || 'b64core.js';
const tmp = mkdtempSync(path.join(tmpdir(), 'b64-tests-'));
let failed = false;
for (const [name, args] of [
  ['core', [html]],
  ['ai', [html, tmp]],
  ['checks', [html]],
  ['limits', [html]],
]) {
  const out = execFileSync(
    process.execPath,
    [path.join('test', `${name}.test.mjs`), ...args],
    { encoding: 'utf8' }
  );
  const bad = out.split('\n').filter((l) => /^(FAIL|CRASH)/.test(l));
  console.log(
    `${name}: ${bad.length ? bad.length + ' failing' : 'all pass'}  (${(out.match(/^PASS/gm) || []).length} passed)`
  );
  bad.forEach((l) => console.log('  ' + l.slice(0, 200)));
  if (bad.length) failed = true;
}
process.exit(failed ? 1 : 0);
