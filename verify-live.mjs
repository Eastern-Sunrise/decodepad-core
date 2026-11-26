// Downloads https://decodepad.com/, extracts the <script id="core"> block and checks that it is
// byte-for-byte the b64core.js in this repository. Exit code 1 if it differs.
import crypto from 'node:crypto';
import fs from 'node:fs';

const url = process.argv[2] || 'https://decodepad.com/';
const html = await (await fetch(url, { headers: { 'user-agent': 'decodepad-core-verify (+https://github.com/Eastern-Sunrise/decodepad-core)' } })).text();
const m = html.replace(/\r\n/g, '\n').match(/<script id="core">([\s\S]*?)<\/script>/);
if (!m) { console.error('No <script id="core"> block found at ' + url); process.exit(1); }
const sha = (t) => crypto.createHash('sha256').update(Buffer.from(t, 'utf8')).digest('hex');
const live = sha(m[1]);
const repo = sha(fs.readFileSync(new URL('./b64core.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n'));
console.log(`live ${live}\nrepo ${repo}`);
if (live !== repo) { console.error('MISMATCH: the engine served at ' + url + ' differs from b64core.js'); process.exit(1); }
console.log('OK: the site serves exactly this engine.');
