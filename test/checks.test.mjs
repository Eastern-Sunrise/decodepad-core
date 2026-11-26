// Sprint 1 (docs/design.md §11.3, §11.5): detection fixes and the Decoded / Repaired / Best guess checklist.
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
const b64 = (s) => Buffer.from(s).toString('base64');
let fail = 0,
  pass = 0;
async function t(name, input, check, ctx = {}, opts = {}) {
  try {
    const r = await C.decodeSmart(input, opts);
    const k = C.checks(r, { input, ...ctx });
    const ok = check(r, k);
    if (ok) {
      pass++;
      console.log('PASS ' + name);
    } else {
      fail++;
      console.log(
        'FAIL ' +
          name +
          '  -> ' +
          JSON.stringify({
            mode: r.mode,
            layers: r.layers?.map((l) => l.label),
            notes: r.notes,
            k,
          }).slice(0, 600)
      );
    }
  } catch (e) {
    fail++;
    console.log('CRASH ' + name, e);
  }
}
const item = (k, id) => k.items.find((i) => i.id === id);

// ---- detection fixes (§11.3) ----
await t(
  'hex input decoded as Hex, Base64 offered as alternative',
  '48656c6c6f20576f726c64',
  (r, k) =>
    r.layers[0].label === 'Hex' &&
    r.final.text === 'Hello World' &&
    r.alts.some((a) => a.codec === 'Base64') &&
    k.status === 'decoded' &&
    k.candidates[0].format === 'Base64'
);
await t(
  'hex that is not readable stays Base64',
  'deadbeef',
  (r) => r.layers[0].label === 'Base64'
);
await t(
  'URL-encoded input decoded as URL encoding, not an error',
  '%E4%BD%A0%E5%A5%BD%20world',
  (r, k) =>
    r.mode === 'single' &&
    r.layers[0].label === 'URL encoding' &&
    r.final.text === '你好 world' &&
    k.status === 'decoded' &&
    item(k, 'input')
);
await t(
  'Base64 with %3D escapes still decodes as Base64 (repaired)',
  'SGVsbG8gV29ybGQ%3D',
  (r, k) =>
    r.layers[0].label === 'Base64' &&
    r.final.text === 'Hello World' &&
    k.status === 'repaired' &&
    item(k, 'escape').state === 'fixed'
);
await t(
  'plain English is flagged as plain text',
  'hello world this is text',
  (r, k) => r.maybePlain && k.status === 'guess' && item(k, 'plain')
);
const der = Buffer.from([
  0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc3, 0x9a, 0x11, 0x42,
  0x07, 0xfe, 0x55,
]);
const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64')}\n-----END PUBLIC KEY-----`;
await t(
  'PEM armour is removed before decoding',
  pem,
  (r, k) =>
    r.mode === 'single' &&
    r.layers[0].label === 'Base64' &&
    r.pem === 'PUBLIC KEY' &&
    Buffer.from(r.layers[0].bytes).equals(der) &&
    item(k, 'prefix') &&
    item(k, 'alphabet').state === 'pass'
);
{
  const rp = await C.smartRepair('see SGVsbG8gV29ybGQ= here!!');
  if (rp.ok && rp.cleaned === 'SGVsbG8gV29ybGQ=' && !rp.speculative) {
    pass++;
    console.log('PASS smartRepair extraction');
  } else {
    fail++;
    console.log(
      'FAIL smartRepair extraction keeps only the Base64 word ->',
      JSON.stringify(rp)
    );
  }
  const sp = await C.smartRepair('SGVsbG8gV29ybGQhI');
  if (!sp.ok || sp.speculative === true) {
    pass++;
    console.log('PASS speculative flag');
  } else {
    fail++;
    console.log(
      'FAIL 4n+1 deletion is marked speculative ->',
      JSON.stringify(sp)
    );
  }
  const wrapped = await C.smartRepair(
    'token: "' +
      b64('a fairly long line of text for wrapping').replace(
        /(.{20})/g,
        '$1\n'
      ) +
      '"'
  );
  if (wrapped.ok && !/\s/.test(wrapped.cleaned)) {
    pass++;
    console.log('PASS wrapped extraction');
  } else {
    fail++;
    console.log(
      'FAIL wrapped Base64 inside text still extracted ->',
      JSON.stringify(wrapped)
    );
  }
}

// ---- three-state rules (§11.5) ----
await t(
  'strict standard Base64 = decoded',
  b64('Hello World!'),
  (r, k) =>
    k.status === 'decoded' &&
    item(k, 'alphabet').state === 'pass' &&
    item(k, 'padding').state === 'pass' &&
    item(k, 'charset').state === 'pass'
);
await t(
  'whitespace and line breaks = info only',
  'SGVs bG8g\nV29y bGQ=',
  (r, k) => k.status === 'decoded' && item(k, 'whitespace').state === 'info'
);
await t(
  'data: URI prefix = info only',
  'data:text/plain;base64,' + b64('hi there'),
  (r, k) => k.status === 'decoded' && item(k, 'prefix').state === 'info'
);
await t(
  'surrounding quotes = info only',
  '"' + b64('quoted value') + '"',
  (r, k) => k.status === 'decoded' && item(k, 'prefix').state === 'info'
);
await t(
  'Base64URL alphabet = info only',
  b64('{"a":"??>>~~"}').replace(/\+/g, '-').replace(/\//g, '_'),
  (r, k) => k.status === 'decoded' && item(k, 'alphabet').state === 'info'
);
await t(
  'unpadded without + or / = valid RFC 4648 §5, decoded',
  'SGVsbG8gV29ybGQ',
  (r, k) => k.status === 'decoded' && item(k, 'padding').state === 'info'
);
await t(
  'standard alphabet missing padding = repaired',
  b64('???>>>?').replace(/=+$/, ''),
  (r, k) => k.status === 'repaired' && item(k, 'padding').state === 'fixed'
);
await t(
  'extra padding = repaired',
  b64('Hello') + '==',
  (r, k) => k.status === 'repaired' && item(k, 'padding').state === 'fixed'
);
await t(
  'mixed alphabets = repaired',
  b64('??>>??>>').replace(/\//, '_'),
  (r, k) => k.status === 'repaired' && item(k, 'alphabet').state === 'fixed'
);
await t(
  'Smart repair applied (ctx) = repaired',
  b64('Hello World'),
  (r, k) => k.status === 'repaired' && item(k, 'repair').state === 'fixed',
  { repaired: true, repairSteps: ['Removed 2 stray characters'] }
);
await t(
  'speculative repair (ctx) = best guess',
  b64('Hello World'),
  (r, k) => k.status === 'guess' && item(k, 'speculative'),
  { repaired: true, speculative: true }
);
await t(
  'low charset confidence = best guess',
  'deadbeef',
  (r, k) => k.status === 'guess'
);
await t(
  'manual charset = info, not a guess',
  b64('plain text'),
  (r, k) => k.status === 'decoded' && item(k, 'charset').state === 'info',
  {},
  { charset: 'gbk' }
);
await t(
  'mixed text extraction = best guess',
  'apiVersion: v1\nkind: Secret\ndata:\n  password: c2VjcmV0LXB3\n  user: YWRtaW4=\n',
  (r, k) => r.mode === 'mixed' && k.status === 'guess'
);
await t(
  'JWT always warns signature not verified',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  (r, k) =>
    r.mode === 'jwt' &&
    k.status === 'decoded' &&
    item(k, 'signature').state === 'warn' &&
    item(k, 'exp').state === 'warn'
);
await t(
  'JSON result = valid JSON check',
  b64('{"user":"ada","role":"admin"}'),
  (r, k) => item(k, 'format').label === 'Valid JSON'
);
const png =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
await t(
  'file signature verified from magic bytes',
  png,
  (r, k) =>
    item(k, 'format').state === 'pass' && /PNG/.test(item(k, 'format').label)
);
await t(
  'nested layers listed',
  b64(zlib.gzipSync(Buffer.from('{"a":1}'))),
  (r, k) => /2 layers: Base64 → gzip/.test(item(k, 'layers').label)
);
await t(
  'invalid characters = error with positions',
  'SGVsbG8*V29y!bGQ=',
  (r, k) =>
    k.status === 'error' &&
    item(k, 'alphabet').state === 'fail' &&
    /8, 13/.test(item(k, 'alphabet').detail)
);
await t(
  'truncated = error',
  'SGVsbG8gV29ybGQhI',
  (r, k) => k.status === 'error' && item(k, 'length').state === 'fail'
);
await t(
  'lines: one repaired line makes the list repaired',
  [
    b64('first line here'),
    b64('???>>>?').replace(/=+$/, ''),
    b64('third one'),
  ].join('\n'),
  (r, k) => r.mode === 'lines' && k.status === 'repaired'
);
await t(
  'lines: all strict = decoded',
  [b64('first line here'), b64('second line'), b64('third one')].join('\n'),
  (r, k) => r.mode === 'lines' && k.status === 'decoded'
);
await t(
  'URL escapes around Base64 keep + and decode the Base64 (repaired)',
  'eyJtc2ciOiJI%0AZWxsbz8/PyB3b3JsZD4+PiBvayJ9',
  (r, k) =>
    r.layers[0].label === 'URL encoding' &&
    r.layers[1].label === 'Base64' &&
    r.final.type === 'json' &&
    r.final.text.includes('world>>>') &&
    k.status === 'repaired' &&
    item(k, 'escape').state === 'fixed'
);
await t(
  'form-encoded text: + means space',
  'caf%C3%A9+au+lait',
  (r, k) =>
    r.layers[0].label === 'URL encoding' &&
    r.final.text === 'café au lait' &&
    k.status === 'decoded'
);
await t(
  'lines: a low-confidence charset line makes the list a best guess',
  [
    b64('first line here'),
    Buffer.from([0xc4, 0xe3, 0xba, 0xc3]).toString('base64'),
  ].join('\n'),
  (r, k) => r.mode === 'lines' && k.status === 'guess' && item(k, 'lines-guess')
);
await t(
  'lines: an undecodable line is never shown as Decoded',
  [b64('first line here'), b64('second line'), 'SGVsbG8gV29ybGQhI'].join('\n'),
  (r, k) =>
    r.mode === 'lines' &&
    r.bad === 1 &&
    k.status !== 'decoded' &&
    item(k, 'bad'),
  {},
  { lines: 'on' }
);
const der2 = Buffer.from([
  0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xaa, 0xbb,
]);
await t(
  'PEM chain: first block decoded, block count reported',
  `-----BEGIN CERTIFICATE-----\n${der.toString('base64')}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n${der2.toString('base64')}\n-----END CERTIFICATE-----`,
  (r, k) =>
    r.mode === 'single' &&
    Buffer.from(r.layers[0].bytes).equals(der) &&
    r.notes.some((n) => /2 PEM blocks/.test(n)) &&
    k.status === 'decoded'
);
await t(
  'data: URI declared base64 is never read as Hex',
  'data:text/plain;base64,48656c6c6f20576f726c64',
  (r) => r.layers[0].label === 'Base64'
);
await t('empty input = no checks', '   ', (r, k) => k === null);

console.log(
  fail
    ? `checks: ${fail} FAILED, ${pass} passed`
    : `checks: all pass  (${pass} passed)`
);
