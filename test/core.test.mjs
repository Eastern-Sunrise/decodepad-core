import fs from 'node:fs';
import zlib from 'node:zlib';

const html = fs.readFileSync(process.argv[2], 'utf8');
// accepts the page (index.html) or the published engine file (b64core.js)
const core = process.argv[2].endsWith('.js')
  ? html
  : html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
new Function(core)();
const C = globalThis.B64Core;
const te = new TextEncoder();
const b64 = (s) =>
  Buffer.from(typeof s === 'string' ? te.encode(s) : s).toString('base64');
let fail = 0;
const dump = (r) =>
  JSON.stringify(r, (k, v) =>
    v instanceof Uint8Array ? `<${v.length}B>` : v
  ).slice(0, 500);
async function t(name, input, check, opts) {
  try {
    const r = await C.decodeSmart(input, opts);
    const ok = check(r);
    console.log(
      (ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '  -> ' + dump(r))
    );
    if (!ok) fail++;
  } catch (e) {
    console.log('CRASH ' + name, e);
    fail++;
  }
}
const GBK = Uint8Array.from([
  0xc4, 0xe3, 0xba, 0xc3, 0xa3, 0xac, 0xca, 0xc0, 0xbd, 0xe7, 0xa3, 0xa1, 0xd6,
  0xd0, 0xce, 0xc4, 0xb1, 0xe0, 0xc2, 0xeb, 0xb2, 0xe2, 0xca, 0xd4,
]);
const encodeAs = (cs, s) => {
  /* node has no legacy encoders; use known bytes */
};

await t(
  'utf8',
  b64('Hello, 世界! 👋'),
  (r) =>
    r.mode === 'single' &&
    r.final.text === 'Hello, 世界! 👋' &&
    r.final.det.charset === 'utf-8'
);
await t(
  'ascii',
  'SGVsbG8gV29ybGQ=',
  (r) => r.final.text === 'Hello World' && r.final.det.charset === 'ascii'
);
await t(
  'no padding',
  'SGVsbG8gV29ybGQ',
  (r) =>
    r.final.text === 'Hello World' && r.notes.some((n) => /padding/.test(n))
);
await t(
  'gbk',
  b64(GBK),
  (r) =>
    r.final.text === '你好，世界！中文编码测试' && r.final.det.charset === 'gbk'
);
await t('gbk short', b64(GBK.subarray(0, 6)), (r) => r.final.text === '你好，');
// Big5 for 我們的中文測試
const big5 = Buffer.from('a7dabcadaabaa4a4a4e5b4fab8d5', 'hex');
await t('big5', b64(big5), (r) => {
  console.log(
    '   big5 ->',
    r.final?.text,
    r.final?.det?.charset,
    r.final?.det?.confidence
  );
  return r.final.det?.charset === 'big5';
});
const sjis = new Uint8Array([
  0x82, 0xb1, 0x82, 0xf1, 0x82, 0xc9, 0x82, 0xbf, 0x82, 0xcd, 0x90, 0xa2, 0x8a,
  0x45,
]);
await t('sjis', b64(sjis), (r) => {
  console.log('   sjis ->', r.final?.text, r.final?.det?.charset);
  return r.final.det?.charset === 'shift_jis';
});
const euckr = new Uint8Array([
  0xbe, 0xc8, 0xb3, 0xe7, 0xc7, 0xcf, 0xbc, 0xbc, 0xbf, 0xe4,
]);
await t('euckr', b64(euckr), (r) => {
  console.log('   euckr ->', r.final?.text, r.final?.det?.charset);
  return r.final.det?.charset === 'euc-kr';
});
await t(
  'latin1',
  b64(Uint8Array.from([...'Café crème brûlée'].map((c) => c.charCodeAt(0)))),
  (r) => {
    console.log('   1252 ->', r.final?.text, r.final?.det?.charset);
    return r.final.text === 'Café crème brûlée';
  }
);
await t(
  'utf16le',
  Buffer.from("Write-Host 'Hi'; Get-Date", 'utf16le').toString('base64'),
  (r) =>
    r.final.text === "Write-Host 'Hi'; Get-Date" &&
    r.final.det.charset === 'utf-16le'
);
await t(
  'urlsafe',
  b64('subject?id=42&tags=<a>,<b>~~~ ✓')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, ''),
  (r) =>
    r.final.text === 'subject?id=42&tags=<a>,<b>~~~ ✓' &&
    r.layers[0].label === 'Base64URL'
);
await t(
  'nested3',
  b64(b64(b64('{"a":1,"b":[1,2]}'))),
  (r) => r.final.type === 'json' && r.layers.length === 3
);
await t('json', b64('{"x":1}'), (r) => r.final.type === 'json');
await t(
  'gzip',
  zlib.gzipSync(Buffer.from('{"service":"checkout"}')).toString('base64'),
  (r) => r.final.type === 'json' && r.layers.some((l) => l.label === 'gzip')
);
await t(
  'zlib',
  zlib.deflateSync(Buffer.from('hello zlib world')).toString('base64'),
  (r) => r.final.text === 'hello zlib world'
);
const png = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a9a40000000049454e44ae426082',
  'hex'
);
await t(
  'png',
  png.toString('base64'),
  (r) => r.final.type === 'binary' && r.final.magic.id === 'png'
);
await t(
  'datauri mismatch',
  'data:image/jpeg;base64,' + png.toString('base64'),
  (r) =>
    r.final.magic.id === 'png' &&
    r.warnings.length === 1 &&
    r.notes.some((n) => /data:/.test(n))
);
await t(
  'wrapped76',
  b64('x'.repeat(300))
    .match(/.{1,76}/g)
    .join('\n'),
  (r) => r.mode === 'single' && r.final.text === 'x'.repeat(300)
);
await t(
  'wrapped64 text',
  b64('The quick brown fox jumps over the lazy dog. '.repeat(5))
    .match(/.{1,64}/g)
    .join('\n'),
  (r) => r.mode === 'single'
);
await t(
  'lines',
  ['alice', 'bob@example.com', 'carol'].map(b64).join('\n'),
  (r) => r.mode === 'lines' && r.rows.length === 3 && r.rows[0].text === 'alice'
);
await t(
  'lines w/ bad',
  [
    b64('alice@example.com'),
    'ZXJpY0BleGFtcGxl!!',
    b64('frank@example.com'),
  ].join('\n'),
  (r) => {
    console.log('   mode', r.mode);
    return r.mode === 'lines' || r.mode === 'mixed';
  }
);
await t(
  'jwt',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  (r) => r.mode === 'jwt' && r.jwt.payload.name === 'John Doe'
);
const jwtR = await C.decodeSmart(
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
);
const v = await C.verifyJWT(jwtR.jwt, 'your-256-bit-secret');
console.log((v.ok ? 'PASS' : 'FAIL') + ' jwt verify', v.msg);
if (!v.ok) fail++;
await t(
  'bearer jwt',
  'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc',
  (r) => r.mode === 'jwt'
);
await t(
  'basic',
  'Authorization: Basic ' + b64('admin:pw'),
  (r) => r.final.basic && r.final.basic.pass === 'pw'
);
await t(
  'k8s',
  `data:\n  username: ${b64('admin')}\n  password: ${b64('s3cr3t-P@ssw0rd')}\n  config.json: ${b64('{"pool":10}')}`,
  (r) => {
    console.log(
      '   k8s',
      r.items?.map((i) => i.key + '=' + i.text)
    );
    return (
      r.mode === 'mixed' &&
      r.items.length === 3 &&
      r.items[0].key === 'username' &&
      r.items[1].text === 's3cr3t-P@ssw0rd' &&
      r.secrets.length > 0
    );
  }
);
await t(
  'log',
  `2026-11-26 10:32:01 ERROR request rejected payload=${b64('{"cart":"c_92"}')} trace_id=4bf92f3577b34da6a3ce929d0e0e4736 retry_token: ${b64('retry-after-30s')}`,
  (r) => {
    console.log(
      '   log items:',
      r.items?.map((i) => i.key + '=' + i.text)
    );
    return r.mode === 'mixed' && r.items.length === 2;
  }
);
await t(
  'broken',
  'SGVsbG8sIHRoaXMgaXMgYSB0ZXN0#IG1lc3NhZ2U!',
  (r) =>
    r.mode === 'error' && r.error.invalid[0].pos === 28 && !!r.error.partial
);
await t(
  'truncated',
  'SGVsbG8gV29ybGQhI',
  (r) => r.mode === 'error' && /truncated/i.test(r.error.title)
);
await t(
  'hex alt',
  '48:65:6c:6c:6f:2c:20:68:65:78:21',
  (r) =>
    r.mode === 'error' && r.error.alts.some((a) => a.text === 'Hello, hex!')
);
await t(
  'plain chinese',
  '你好世界',
  (r) =>
    r.mode === 'error' && r.error.suggestions.some((s) => s.action === 'encode')
);
await t(
  'hash32',
  Buffer.from(
    Array.from({ length: 32 }, (_, i) => (i * 97 + 13) % 256)
  ).toString('base64'),
  (r) =>
    r.final.type === 'binary' &&
    !r.final.magic &&
    /SHA-256/.test(r.final.diag.lines[0])
);
const rb = new Uint8Array(512);
for (let i = 0; i < 512; i++) rb[i] = Math.floor(Math.random() * 256);
await t(
  'random 512',
  Buffer.from(rb).toString('base64'),
  (r) =>
    r.final.type === 'binary' && /entropy/i.test(r.final.diag.lines.join(' '))
);
await t(
  'mime',
  `Subject: =?GB2312?B?${b64(GBK.subarray(0, 6))}?= =?UTF-8?B?${b64(' 👋 hi')}?=`,
  (r) =>
    r.final.text === 'Subject: 你好， 👋 hi' ||
    (console.log('   mime->', JSON.stringify(r.final.text)), false)
);
await t(
  'proxy sub',
  b64(
    [
      `vmess://${b64(JSON.stringify({ ps: 'Tokyo', add: 'jp.example.net', port: '443', net: 'ws' }))}`,
      `ss://${b64('aes-256-gcm:pw')}@sg.example.net:8388#SG`,
      'trojan://pw@us.example.net:443?type=grpc#US',
    ].join('\n')
  ),
  (r) => {
    console.log('   proxies', JSON.stringify(r.final.proxies));
    return (
      r.final.type === 'proxy' &&
      r.final.proxies.length === 3 &&
      r.final.proxies[0].name === 'Tokyo'
    );
  }
);
await t('url', b64('https://example.com/a?b=1'), (r) => r.final.type === 'url');
await t(
  'pem',
  b64('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'),
  (r) => r.final.type === 'pem' && r.secrets.length > 0
);
await t('quoted', '"SGVsbG8="', (r) => r.final.text === 'Hello');
await t('forced charset', b64(GBK), (r) => r.final.det.charset === 'big5', {
  charset: 'big5',
});
await t('url-escaped pad', 'SGVsbG8%3D', (r) => r.final.text === 'Hello');
await t('concat chunks', 'SGk=SGk=', (r) => r.final.text === 'HiHi');
await t('empty', '   ', (r) => r.mode === 'empty');
await t(
  'svg',
  b64(
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'
  ),
  (r) => r.final.type === 'svg'
);
await t('word', 'HelloWorld', (r) => {
  console.log(
    '   HelloWorld ->',
    r.mode,
    r.final?.type,
    JSON.stringify(r.final?.text)
  );
  return true;
});
await t(
  'java ser',
  'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAAAeA==',
  (r) => r.final.magic?.id === 'javaser'
);
const enc = C.encodeBytes(te.encode('hi?>'), { url: true, nopad: true });
console.log((enc === 'aGk_Pg' ? 'PASS' : 'FAIL') + ' encode ' + enc);
console.log(fail ? `\n${fail} FAILED` : '\nALL PASS');
// ---- negatives & regressions from review ----
const cyr = Buffer.from('cff0e8e2e5f22c20ece8f021204bfeede8eae5f2', 'hex'); // windows-1251 "Привет, мир! ..." approx
await t('cp1251', b64(cyr), (r) => {
  console.log('   1251 ->', r.final.text, r.final.det?.charset);
  return r.final.det?.charset === 'windows-1251';
});
for (const w of [
  'username',
  'password',
  'admin',
  '4155550100',
  '5551234567',
  'postgres',
  'hello world',
  '2026-11-26',
  'root',
  'P@ssw0rd!',
]) {
  await t(
    'no over-peel: ' + w,
    b64(w),
    (r) => r.mode === 'single' && r.layers.length === 1 && r.final.text === w
  );
}
for (const w of ['Password123', 'admin123', 'username', 'MyS3cretPass']) {
  await t(
    'plain input hint: ' + w,
    w,
    (r) => r.mode === 'single' && (r.maybePlain || r.final.type === 'binary')
  );
}
const samlXml =
  '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0"></samlp:AuthnRequest>';
await t(
  'SAML redirect (raw deflate)',
  zlib.deflateRawSync(Buffer.from(samlXml)).toString('base64'),
  (r) =>
    r.final.type === 'markup' &&
    r.final.sub === 'SAML message' &&
    r.layers.some((l) => l.label === 'raw DEFLATE')
);
console.log(
  fail ? `\n${fail} FAILED (incl. negatives)` : '\nALL PASS (incl. negatives)'
);
