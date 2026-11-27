// Sprint 2 (docs/design.md §11.7): decompression budget, file facts, layer inspection,
// and results that survive structuredClone (the Worker path must equal the main-thread path).
import crypto from 'node:crypto';
import fs from 'node:fs';
import zlib from 'node:zlib';

const html = fs.readFileSync(process.argv[2], 'utf8');
// accepts the page (index.html) or the published engine file (b64core.js)
new Function(
  process.argv[2].endsWith('.js')
    ? html
    : html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]
)();
const C = globalThis.B64Core;
const b64 = (x) => Buffer.from(x).toString('base64');
let fail = 0,
  pass = 0;
function ok(cond, name, got) {
  if (cond) {
    pass++;
    console.log('PASS ' + name);
  } else {
    fail++;
    console.log(
      'FAIL ' +
        name +
        (got !== undefined
          ? '  -> ' +
            JSON.stringify(got, (k, v) =>
              ArrayBuffer.isView(v) ? `<${v.length}B>` : v
            ).slice(0, 400)
          : '')
    );
  }
}
const MB = 1048576;

// limits are exported and sane
ok(
  C.LIMITS &&
    C.LIMITS.maxOutput === 64 * MB &&
    C.LIMITS.maxDepth === 10 &&
    C.LIMITS.timeoutMs === 15000 &&
    C.LIMITS.maxFile === 64 * MB,
  'LIMITS exported',
  C.LIMITS
);

// a gzip bomb stops at the budget, keeps the partial output, warns, and becomes a best guess
const bomb = b64(zlib.gzipSync(Buffer.alloc(5 * MB)));
{
  const r = await C.decodeSmart(bomb, { maxOutput: 1 * MB });
  const k = C.checks(r, { input: bomb });
  const last = r.layers[r.layers.length - 1];
  ok(
    r.mode === 'single' &&
      r.truncated &&
      last.label === 'gzip' &&
      last.bytes.length === 1 * MB &&
      /stopped/.test(last.detail),
    'gzip bomb truncated at the limit',
    { layers: r.layers, truncated: r.truncated }
  );
  ok(
    r.notes.some(
      (n) =>
        n ===
        'Decompression stopped at 1 MB — possible decompression bomb; the output is incomplete'
    ),
    'bomb note shows the limit',
    r.notes
  );
  ok(
    C.checks(r).items.some(
      (i) =>
        i.id === 'truncated' &&
        i.label ===
          'Decompression stopped at 1 MB — possible decompression bomb'
    ),
    'checks label shows the limit'
  );
  ok(
    k.status === 'guess' &&
      k.items.some((i) => i.id === 'truncated' && i.state === 'warn'),
    'bomb is a best guess with a warning',
    k
  );
}
// the budget is shared by all layers of one decode
{
  // layer 1 inflates to ~540 KB, layer 2 to 400 KB: each fits a 700 KB budget, together they do not
  const rnd = crypto.randomBytes(400 * 1024);
  const inner = zlib.gzipSync(rnd);
  const outer = zlib.gzipSync(Buffer.from(b64(inner)));
  const r = await C.decodeSmart(b64(outer), { maxOutput: 700 * 1024 });
  const labels = r.layers.map((l) => [l.label, l.detail]);
  ok(
    r.truncated &&
      r.layers.filter((l) => l.label === 'gzip').length === 2 &&
      /stopped/.test(r.layers[r.layers.length - 1].detail),
    'budget is cumulative across layers',
    labels
  );
}
// within the budget nothing changes
{
  const r = await C.decodeSmart(b64(zlib.gzipSync(Buffer.from('{"a":1}'))));
  ok(
    !r.truncated &&
      r.final.type === 'json' &&
      r.layers.map((l) => l.label).join('>') === 'Base64>gzip',
    'normal gzip unaffected',
    r.layers.map((l) => l.label)
  );
}
// a corrupt stream still fails over to binary, no partial result
{
  const gz = zlib.gzipSync(Buffer.from('hello hello hello hello'));
  gz[gz.length - 9] ^= 0xff;
  const bad = Buffer.concat([
    gz.subarray(0, 12),
    Buffer.from([0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8]),
  ]);
  const r = await C.decodeSmart(b64(bad));
  ok(
    r.mode === 'single' &&
      !r.truncated &&
      r.final.type === 'binary' &&
      r.final.magic &&
      r.final.magic.id === 'gzip',
    'corrupt gzip stays binary, not truncated',
    { truncated: r.truncated, type: r.final.type }
  );
}
// the default limit reads "64 MB", not "64.0 MB"
{
  const r = await C.decodeSmart(bomb);
  ok(
    r.mode === 'single' && !r.truncated,
    'a 5 MB bomb fits the 64 MB default',
    r.truncated
  );
}
// deepUnwrap shares one budget and reports truncation
{
  const raw = zlib.deflateRawSync(Buffer.from('a'.repeat(3 * MB)));
  const d = await C.deepUnwrap(b64(raw), { maxOutput: MB });
  ok(
    d.ok &&
      d.truncated &&
      d.note ===
        'Decompression stopped at 1 MB — possible decompression bomb; the output is incomplete',
    'deepUnwrap reports truncation',
    { ok: d.ok, path: d.path, truncated: d.truncated, note: d.note }
  );
}
// raw DEFLATE trial on random bytes never claims a bomb once the budget is used up
{
  const rows = [
    b64(zlib.gzipSync(Buffer.alloc(900 * 1024))),
    b64(crypto.randomBytes(64)),
    b64(crypto.randomBytes(64)),
  ].join('\n');
  const r = await C.decodeSmart(rows, { maxOutput: MB, lines: 'on' });
  ok(
    r.mode === 'lines' && !r.rows.slice(1).some((x) => /DEFLATE/.test(x.type)),
    'no fake raw DEFLATE layers after the budget is spent',
    r.rows.map((x) => x.type)
  );
}
// inflate keeps its old default for other callers (deepUnwrap)
ok(
  typeof C.inflate === 'function' &&
    (await C.inflate(zlib.gzipSync(Buffer.from('abc')), 'gzip')).length === 3,
  'inflate default budget'
);

// file facts
const png = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64'
);
const pdf = Buffer.from('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF');
const mp3 = Buffer.concat([
  Buffer.from('ID3'),
  Buffer.from([3, 0, 0, 0, 0, 0, 0]),
  Buffer.alloc(80, 0x55),
]);
const mp4 = Buffer.concat([
  Buffer.from([0, 0, 0, 0x18]),
  Buffer.from('ftypisom'),
  Buffer.alloc(40),
]);
const facts = (b) => C.fileInfo(new Uint8Array(b));
{
  const f = facts(png);
  ok(
    f.label === 'PNG image' &&
      f.mime === 'image/png' &&
      f.ext === 'png' &&
      f.size === png.length &&
      f.identified &&
      f.firstBytes.startsWith('89 50 4e 47'),
    'fileInfo PNG',
    f
  );
  ok(facts(pdf).mime === 'application/pdf', 'fileInfo PDF', facts(pdf));
  ok(facts(mp3).mime === 'audio/mpeg', 'fileInfo MP3', facts(mp3));
  ok(facts(mp4).mime === 'video/mp4', 'fileInfo MP4', facts(mp4));
  const u = facts(Buffer.from([1, 2, 3, 250, 251, 252, 9, 8, 7, 6]));
  ok(
    !u.identified &&
      u.mime === 'application/octet-stream' &&
      u.ext === 'bin' &&
      typeof u.entropy === 'number',
    'fileInfo unknown',
    u
  );
}
{
  const r = await C.decodeSmart(png.toString('base64'));
  const k = C.checks(r);
  ok(
    k.items.some((i) => i.id === 'format' && /image\/png/.test(i.detail)),
    'checks show the MIME of an identified file',
    k.items
  );
}

// stopping at a layer: inspectBytes does not peel further
{
  const gz = zlib.gzipSync(Buffer.from('{"a":1}'));
  const f = await C.inspectBytes(new Uint8Array(gz));
  ok(
    f.type === 'binary' && f.magic && f.magic.id === 'gzip',
    'inspectBytes keeps a gzip layer as-is',
    { type: f.type, magic: f.magic }
  );
  const t = await C.inspectBytes(new TextEncoder().encode('SGVsbG8='));
  ok(
    t.type !== 'binary' && t.text === 'SGVsbG8=',
    'inspectBytes keeps nested Base64 as text',
    { type: t.type, text: t.text }
  );
}

// Worker path == main-thread path: every result survives structuredClone with identical checks
const inputs = [
  b64('Hello, 世界! 👋'),
  'SGVsbG8gV29ybGQ',
  'SGVs bG8g\nV29y bGQ=',
  b64('???>>>?').replace(/=+$/, ''),
  b64('Hello') + '==',
  'data:image/png;base64,' + png.toString('base64'),
  png.toString('base64'),
  b64(pdf),
  b64(zlib.gzipSync(Buffer.from(b64('{"user":"ada"}')))),
  '48656c6c6f20576f726c64',
  '%E4%BD%A0%E5%A5%BD%20world',
  'hello world this is text',
  'deadbeef',
  'SGVsbG8*V29y!bGQ=',
  'SGVsbG8gV29ybGQhI',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  'apiVersion: v1\nkind: Secret\ndata:\n  password: c2VjcmV0LXB3\n  user: YWRtaW4=\n',
  [b64('first line here'), b64('second'), b64('third one')].join('\n'),
  'Authorization: Basic ' + b64('ada:s3cret'),
  '=?UTF-8?B?' + b64('Grüße') + '?=',
  b64(
    Buffer.from([
      0xc4, 0xe3, 0xba, 0xc3, 0xa3, 0xac, 0xca, 0xc0, 0xbd, 0xe7, 0xa3, 0xa1,
      0xd6, 0xd0, 0xce, 0xc4, 0xb1, 0xe0,
    ])
  ),
  bomb,
  '   ',
];
let cloneBad = 0;
for (const x of inputs) {
  const r = await C.decodeSmart(x, x === bomb ? { maxOutput: MB } : {});
  let c;
  try {
    c = structuredClone(r);
  } catch (e) {
    cloneBad++;
    console.log(
      'FAIL structuredClone threw for ' +
        JSON.stringify(x.slice(0, 40)) +
        ': ' +
        e.message
    );
    continue;
  }
  const a = JSON.stringify(C.checks(r, { input: x })),
    b = JSON.stringify(C.checks(c, { input: x }));
  if (a !== b) {
    cloneBad++;
    console.log(
      'FAIL checks differ after clone for ' + JSON.stringify(x.slice(0, 40))
    );
  }
}
ok(
  cloneBad === 0,
  `all ${inputs.length} results survive structuredClone with identical checks`
);

console.log(
  fail
    ? `limits: ${fail} FAILED, ${pass} passed`
    : `limits: all pass  (${pass} passed)`
);
