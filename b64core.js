
(function (G) {
'use strict';
const te = new TextEncoder();
const MAX_DEPTH = 10;
// Resource limits (docs/design.md §11.7). maxOutput is the total decompressed size across all layers of one decode.
const LIMITS = { maxDepth: MAX_DEPTH, maxOutput: 64 * 1048576, timeoutMs: 15000, maxFile: 64 * 1048576 };

/* ---------- byte helpers ---------- */
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function concat(arrs) {
  const n = arrs.reduce((a, b) => a + b.length, 0), out = new Uint8Array(n);
  let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
function utf8(bytes) { return new TextDecoder('utf-8').decode(bytes); }
function utf8Strict(bytes) { try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { return null; } }
function hexToBytes(s) {
  const h = s.replace(/^0x/i, '').replace(/[\s:,-]|0x/gi, '');
  if (!h.length || h.length % 2 || /[^0-9a-f]/i.test(h)) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}
function base32ToBytes(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  s = s.replace(/=+$/, '').toUpperCase();
  let bits = 0, val = 0; const out = [];
  for (const c of s) {
    const i = A.indexOf(c); if (i < 0) return null;
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((val >>> bits) & 255); val &= (1 << bits) - 1; }
  }
  return new Uint8Array(out);
}
function entropy(bytes) {
  if (!bytes.length) return 0;
  const f = new Array(256).fill(0); for (const b of bytes) f[b]++;
  let e = 0; for (const c of f) if (c) { const p = c / bytes.length; e -= p * Math.log2(p); }
  return e;
}
function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}
// Streams the decompressed output and stops when the budget runs out (budget.cut = true for this call).
// A corrupt stream still throws, exactly as before; only our own limit returns a partial result.
async function inflate(bytes, format, budget = newBudget()) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format)).getReader();
  const chunks = []; let n = 0; budget.cut = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (n + value.length > budget.left) { chunks.push(value.subarray(0, Math.max(0, budget.left - n))); n = budget.left; budget.cut = true; break; }
      chunks.push(value); n += value.length;
    }
  } finally { if (budget.cut) await reader.cancel().catch(() => { }); }
  budget.left -= n;
  return concat(chunks);
}
const fmtLimit = n => n % 1048576 === 0 ? `${n / 1048576} MB` : fmtBytes(n);
const STOP_NOTE = limit => `Decompression stopped at ${fmtLimit(limit)} — possible decompression bomb; the output is incomplete`;
const newBudget = (limit = LIMITS.maxOutput) => ({ left: limit, limit });

/* ---------- magic bytes ---------- */
const at = (b, off, sig) => sig.every((v, i) => b[off + i] === v);
const ascii = (b, off, str) => at(b, off, [...str].map(c => c.charCodeAt(0)));
const MAGIC = [
  { id: 'png', t: b => at(b, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), mime: 'image/png', ext: 'png', label: 'PNG image', kind: 'image' },
  { id: 'jpg', t: b => at(b, 0, [0xff, 0xd8, 0xff]), mime: 'image/jpeg', ext: 'jpg', label: 'JPEG image', kind: 'image' },
  { id: 'gif', t: b => ascii(b, 0, 'GIF87a') || ascii(b, 0, 'GIF89a'), mime: 'image/gif', ext: 'gif', label: 'GIF image', kind: 'image' },
  { id: 'webp', t: b => ascii(b, 0, 'RIFF') && ascii(b, 8, 'WEBP'), mime: 'image/webp', ext: 'webp', label: 'WebP image', kind: 'image' },
  { id: 'wav', t: b => ascii(b, 0, 'RIFF') && ascii(b, 8, 'WAVE'), mime: 'audio/wav', ext: 'wav', label: 'WAV audio', kind: 'audio' },
  { id: 'avi', t: b => ascii(b, 0, 'RIFF') && ascii(b, 8, 'AVI '), mime: 'video/x-msvideo', ext: 'avi', label: 'AVI video', kind: 'binary' },
  { id: 'bmp', t: b => b.length > 26 && ascii(b, 0, 'BM') && b[14] >= 12 && b[14] <= 124 && b[15] === 0, mime: 'image/bmp', ext: 'bmp', label: 'BMP image', kind: 'image' },
  { id: 'ico', t: b => b.length > 22 && at(b, 0, [0, 0, 1, 0]) && b[4] > 0 && b[5] === 0, mime: 'image/x-icon', ext: 'ico', label: 'ICO icon', kind: 'image' },
  { id: 'tiff', t: b => at(b, 0, [0x49, 0x49, 0x2a, 0]) || at(b, 0, [0x4d, 0x4d, 0, 0x2a]), mime: 'image/tiff', ext: 'tiff', label: 'TIFF image', kind: 'binary' },
  { id: 'psd', t: b => ascii(b, 0, '8BPS'), mime: 'image/vnd.adobe.photoshop', ext: 'psd', label: 'Photoshop document', kind: 'binary' },
  { id: 'pdf', t: b => ascii(b, 0, '%PDF-'), mime: 'application/pdf', ext: 'pdf', label: 'PDF document', kind: 'pdf' },
  { id: 'zip', t: b => at(b, 0, [0x50, 0x4b, 0x03, 0x04]) || at(b, 0, [0x50, 0x4b, 0x05, 0x06]), mime: 'application/zip', ext: 'zip', label: 'ZIP archive', kind: 'archive' },
  { id: 'gzip', t: b => at(b, 0, [0x1f, 0x8b, 0x08]), mime: 'application/gzip', ext: 'gz', label: 'gzip data', kind: 'archive' },
  { id: 'zlib', t: b => b.length > 2 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]), mime: 'application/zlib', ext: 'zlib', label: 'zlib data', kind: 'archive' },
  { id: '7z', t: b => at(b, 0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]), mime: 'application/x-7z-compressed', ext: '7z', label: '7-Zip archive', kind: 'archive' },
  { id: 'rar', t: b => ascii(b, 0, 'Rar!\x1a\x07'), mime: 'application/vnd.rar', ext: 'rar', label: 'RAR archive', kind: 'archive' },
  { id: 'bz2', t: b => ascii(b, 0, 'BZh') && b[3] >= 0x31 && b[3] <= 0x39, mime: 'application/x-bzip2', ext: 'bz2', label: 'bzip2 data', kind: 'archive' },
  { id: 'xz', t: b => at(b, 0, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]), mime: 'application/x-xz', ext: 'xz', label: 'XZ data', kind: 'archive' },
  { id: 'mp3', t: b => ascii(b, 0, 'ID3') || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0 && b.length > 64), mime: 'audio/mpeg', ext: 'mp3', label: 'MP3 audio', kind: 'audio' },
  { id: 'ogg', t: b => ascii(b, 0, 'OggS'), mime: 'audio/ogg', ext: 'ogg', label: 'Ogg media', kind: 'audio' },
  { id: 'flac', t: b => ascii(b, 0, 'fLaC'), mime: 'audio/flac', ext: 'flac', label: 'FLAC audio', kind: 'audio' },
  { id: 'webm', t: b => at(b, 0, [0x1a, 0x45, 0xdf, 0xa3]), mime: 'video/webm', ext: 'webm', label: 'WebM / Matroska video', kind: 'video' },
  { id: 'ftyp', t: b => ascii(b, 4, 'ftyp'), mime: 'video/mp4', ext: 'mp4', label: 'MP4 video', kind: 'video' },
  { id: 'woff', t: b => ascii(b, 0, 'wOFF'), mime: 'font/woff', ext: 'woff', label: 'WOFF font', kind: 'font' },
  { id: 'woff2', t: b => ascii(b, 0, 'wOF2'), mime: 'font/woff2', ext: 'woff2', label: 'WOFF2 font', kind: 'font' },
  { id: 'ttf', t: b => b.length > 12 && at(b, 0, [0, 1, 0, 0]) && b[4] === 0, mime: 'font/ttf', ext: 'ttf', label: 'TrueType font', kind: 'font' },
  { id: 'otf', t: b => ascii(b, 0, 'OTTO'), mime: 'font/otf', ext: 'otf', label: 'OpenType font', kind: 'font' },
  { id: 'wasm', t: b => at(b, 0, [0, 0x61, 0x73, 0x6d]), mime: 'application/wasm', ext: 'wasm', label: 'WebAssembly module', kind: 'binary' },
  { id: 'elf', t: b => at(b, 0, [0x7f, 0x45, 0x4c, 0x46]), mime: 'application/x-elf', ext: 'elf', label: 'ELF executable (Linux)', kind: 'binary' },
  { id: 'exe', t: b => ascii(b, 0, 'MZ') && b.length > 64, mime: 'application/vnd.microsoft.portable-executable', ext: 'exe', label: 'Windows executable (PE)', kind: 'binary' },
  { id: 'macho', t: b => at(b, 0, [0xcf, 0xfa, 0xed, 0xfe]) || at(b, 0, [0xfe, 0xed, 0xfa, 0xcf]), mime: 'application/x-mach-binary', ext: 'bin', label: 'Mach-O executable (macOS)', kind: 'binary' },
  { id: 'class', t: b => at(b, 0, [0xca, 0xfe, 0xba, 0xbe]), mime: 'application/java-vm', ext: 'class', label: 'Java class file', kind: 'binary' },
  { id: 'javaser', t: b => at(b, 0, [0xac, 0xed, 0x00, 0x05]), mime: 'application/x-java-serialized-object', ext: 'ser', label: 'Java serialized object', kind: 'binary', note: 'Java serialization stream (base64 starts with "rO0AB"). Do not deserialize untrusted data — it is a common RCE vector.' },
  { id: 'sqlite', t: b => ascii(b, 0, 'SQLite format 3\0'), mime: 'application/vnd.sqlite3', ext: 'sqlite', label: 'SQLite database', kind: 'binary' },
  { id: 'der', t: b => b.length > 64 && b[0] === 0x30 && b[1] === 0x82 && ((b[2] << 8) | b[3]) + 4 === b.length, mime: 'application/pkix-cert', ext: 'der', label: 'ASN.1 DER (certificate or key)', kind: 'binary' },
];
function sniff(b) {
  for (const m of MAGIC) if (m.t(b)) {
    const r = { ...m }; delete r.t;
    if (m.id === 'ftyp') {
      const brand = String.fromCharCode(...b.subarray(8, 12));
      if (/avif|avis/.test(brand)) Object.assign(r, { mime: 'image/avif', ext: 'avif', label: 'AVIF image', kind: 'image' });
      else if (/heic|heix|mif1/.test(brand)) Object.assign(r, { mime: 'image/heic', ext: 'heic', label: 'HEIC image', kind: 'binary' });
      else if (/qt/.test(brand)) Object.assign(r, { mime: 'video/quicktime', ext: 'mov', label: 'QuickTime video', kind: 'video' });
      else if (/M4A/.test(brand)) Object.assign(r, { mime: 'audio/mp4', ext: 'm4a', label: 'M4A audio', kind: 'audio' });
    }
    if (m.id === 'zip') {
      const head = String.fromCharCode(...b.subarray(30, 80));
      if (head.includes('word/')) Object.assign(r, { label: 'Word document (DOCX)', ext: 'docx', mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' });
      else if (head.includes('xl/')) Object.assign(r, { label: 'Excel workbook (XLSX)', ext: 'xlsx', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
      else if (head.includes('ppt/')) Object.assign(r, { label: 'PowerPoint (PPTX)', ext: 'pptx', mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation' });
      else if (head.includes('META-INF')) Object.assign(r, { label: 'JAR / APK archive', ext: 'jar' });
      else if (head.includes('mimetypeapplication/epub')) Object.assign(r, { label: 'EPUB e-book', ext: 'epub', mime: 'application/epub+zip' });
    }
    return r;
  }
  return null;
}

/* ---------- charset detection ---------- */
const ZH = new Set('的一是在不了有和人这中大为上个国我以要他时来用们生到作地于出就分对成会可主发年动同工也能下过子说产种面而方后多定行学法所民得经十三之进着等部度家电力里如水化高自二理起小物现实加量都两体制机当使点从业本去把性好应开它合还因由其些然前外天政四日那社义事平形相全表间样与关各重新线内数正心反你明看原又么利比或但质气第向道命此变条只没结解问意建月公无系军很情者最立代想已通并提直题党程展五果料象员革位入常文总次品式活设及管特件长求老头基资边流路级少图山统接知较将组见计别她手角期根论运农指几九区强放决西被干做必战先回则任取据处府研信界己受世书码试测编值请户名密登录错误功失败数文件息服务器账号订单支付消返参欢迎您吗呢吧啊谢网站页面系统址版本更新用户删除修改查询确认取消保存失效'.split(''));
const TW = new Set('的一是不了在人有我他這個們中來上大為和國地到以說時要就出會可也你對生能而子那得於著下自之年過發後作裡用道行所然家種事成方多經麼去法學如都同現當沒動面起看定天分還進好小部其些主樣理心她本前開但因只從想實日軍者意無力它與長把機十民第公此已工使情明性知全三又關點正業外將兩高間由問很最重並物手應戰向頭文體政美相見被利什二等產或新己制身果加西斯月話合回特代內信表化老給世位次度門任常先海通教兒原東聲提立及比員解水名真論處走義各入幾口認條平系氣題活爾更別打女變四神總何電數安少報才結反受目太量再感建務做接必場件計管期市直德資命山金指克許統區保至隊形社便空決治展馬科司五基眼書非則聽白卻界達光放強即像難且權思王象完設式色路記南品住告類求據程北邊死張該交規萬取拉格望覺術領共確傳師觀清今切院讓識候帶導爭運笑飛風步改收根干造言聯持組每濟車親極林服快辦議往元英士證近失轉夫令準布始怎呢存未遠叫台單影具羅字愛擊流備兵連調深商算質團集百需價花黨華城石級整府離況亞請技際約示復病息究線似官火斷精滿支視消越器容照須九增研寫稱企八功嗎包片史委乎查輕易早曾除農找裝廣顯歡迎測試編碼'.split(''));
const KO = new Set('이의가에는을를하고다한로서지도기사자시대것수있는일들적인정어에서해전부나년과요니습까안녕세오주우리저제그무엇떻게입감합만원회국내외문화생활람간늘학교집친구말씀위께많좋새운울경관련통번처음모든른같신발표계획결상황역장업격후현재당중'.split(''));
const CS_NAMES = { 'utf-8': 'UTF-8', 'utf-16le': 'UTF-16 LE', 'utf-16be': 'UTF-16 BE', gbk: 'GBK', gb18030: 'GB18030', big5: 'Big5', shift_jis: 'Shift_JIS', 'euc-jp': 'EUC-JP', 'euc-kr': 'EUC-KR', 'windows-1252': 'Windows-1252', 'windows-1251': 'Windows-1251', 'koi8-r': 'KOI8-R', ascii: 'ASCII' };
const csName = c => CS_NAMES[c] || c;

function textStats(t) {
  let n = 0, bad = 0, han = 0, zh = 0, tw = 0, kana = 0, hangul = 0, ko = 0, high = 0, hwk = 0, cyr = 0;
  for (const ch of t) {
    n++; const c = ch.codePointAt(0);
    if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 13) || (c >= 0x7f && c < 0xa0)) bad++;
    else if (c >= 0x4e00 && c <= 0x9fff) { han++; if (ZH.has(ch)) zh++; if (TW.has(ch)) tw++; }
    else if (c >= 0x3040 && c <= 0x30ff) kana++;
    else if (c >= 0xac00 && c <= 0xd7af) { hangul++; if (KO.has(ch)) ko++; }
    else if (c >= 0xff61 && c <= 0xff9f) { hwk++; high++; }
    else if (c >= 0x0410 && c <= 0x044f) cyr++;
    else if (c >= 0x80) high++;
  }
  return { n: Math.max(1, n), bad, han, zh, tw, kana, hangul, ko, high, hwk, cyr };
}
function scoreAs(cs, t) {
  const s = textStats(t), n = s.n;
  let score = 1 - 3 * s.bad / n;
  if (cs === 'gbk') score += 0.6 * s.zh / n - 0.35 * (s.han - s.zh) / n;
  else if (cs === 'big5') score += 0.6 * s.tw / n - 0.35 * (s.han - s.tw) / n;
  else if (cs === 'shift_jis') score += 0.7 * s.kana / n - 0.6 * s.hwk / n - 0.25 * s.hangul / n - 0.1 * s.han / n;
  else if (cs === 'euc-kr') score += 0.7 * s.ko / n - 0.25 * (s.hangul - s.ko) / n - 0.35 * s.han / n;
  else if (cs === 'windows-1252') score -= 0.6 * s.high / n;
  else if (cs === 'windows-1251') score += 0.5 * s.cyr / n - 0.6 * s.high / n - 0.8 * (t.match(/[A-Za-z](?=[Ѐ-ӿ])|[Ѐ-ӿ](?=[A-Za-z])/g) || []).length / n;
  return score;
}
function decodeAs(cs, bytes) {
  try { return new TextDecoder(cs).decode(bytes); } catch { return utf8(bytes); }
}
// returns {isText, text, charset, confidence, candidates[]}
function detectText(bytes, forced) {
  if (forced) return { isText: true, text: decodeAs(forced, bytes), charset: forced, confidence: 'manual', candidates: [] };
  const n = bytes.length;
  if (!n) return { isText: true, text: '', charset: 'utf-8', confidence: 'high', candidates: [] };
  if (at(bytes, 0, [0xef, 0xbb, 0xbf])) return { isText: true, text: utf8(bytes.subarray(3)), charset: 'utf-8', bom: true, confidence: 'high', candidates: [] };
  if (at(bytes, 0, [0xff, 0xfe])) return { isText: true, text: decodeAs('utf-16le', bytes.subarray(2)), charset: 'utf-16le', bom: true, confidence: 'high', candidates: [] };
  if (at(bytes, 0, [0xfe, 0xff])) return { isText: true, text: decodeAs('utf-16be', bytes.subarray(2)), charset: 'utf-16be', bom: true, confidence: 'high', candidates: [] };
  // UTF-16 without BOM (e.g. PowerShell -EncodedCommand): zero bytes on one side
  if (n >= 4 && n % 2 === 0) {
    let ze = 0, zo = 0; for (let i = 0; i < n; i++) if (!bytes[i]) (i % 2 ? zo++ : ze++);
    const h = n / 2;
    for (const [cs, a, b] of [['utf-16le', zo, ze], ['utf-16be', ze, zo]]) {
      if (a / h > 0.3 && b / h < 0.05) {
        const t = decodeAs(cs, bytes), st = textStats(t);
        if (st.bad / st.n < 0.05) return { isText: true, text: t, charset: cs, confidence: 'high', candidates: [] };
      }
    }
  }
  let ctrl = 0, hi = 0;
  for (const b of bytes) { if ((b < 32 && b !== 9 && b !== 10 && b !== 13 && b !== 12 && b !== 27) || b === 127) ctrl++; if (b >= 0x80) hi++; }
  const strict = utf8Strict(bytes);
  if (strict !== null) {
    if (ctrl / n > 0.05 && n >= 8) return { isText: false, charset: null, ctrlRatio: ctrl / n };
    return { isText: true, text: strict, charset: hi ? 'utf-8' : 'ascii', confidence: 'high', candidates: [] };
  }
  if (n >= 8 && ctrl / n > 0.03) return { isText: false, charset: null, ctrlRatio: ctrl / n };
  const cands = ['gbk', 'big5', 'shift_jis', 'euc-kr', 'windows-1251', 'windows-1252'].map(cs => {
    const t = decodeAs(cs, bytes); return { cs, t, score: scoreAs(cs, t) };
  }).sort((a, b) => b.score - a.score);
  const best = cands[0], second = cands[1];
  if (best.score < 0.75) return { isText: false, charset: null, candidates: cands.map(c => ({ cs: c.cs, score: c.score })) };
  const margin = best.score - second.score;
  return {
    isText: true, text: best.t, charset: best.cs,
    confidence: n < 16 ? 'low' : margin > 0.2 ? 'high' : margin > 0.08 ? 'medium' : 'low',  // too few bytes to be sure
    candidates: cands.map(c => ({ cs: c.cs, score: +c.score.toFixed(3), preview: c.t.slice(0, 40) })),
  };
}

/* ---------- Base64 cleaning ---------- */
const WS = /\s/;
function cleanB64(input) {
  const notes = [];
  let s = input;
  if (/%(3D|2B|2F)/i.test(s)) {
    s = s.replace(/%3D/gi, '=').replace(/%2B/gi, '+').replace(/%2F/gi, '/');
    notes.push('Unescaped %3D / %2B / %2F');
  }
  if (/\\u00(3d|2b|2f)|\\\//i.test(s)) {  // JSON-escaped: \u003d  \u002b  \u002f  \/
    s = s.replace(/\\u003d/gi, '=').replace(/\\u002b/gi, '+').replace(/\\u002f/gi, '/').replace(/\\\//g, '/');
    notes.push('Unescaped JSON escapes (\\u003d, \\/)');
  }
  let body, ws = 0;
  if (/^[A-Za-z0-9+/=_\-\s]*$/.test(s)) {
    body = s.replace(/\s+/g, ''); ws = s.length - body.length;
  } else {
    const invalid = []; const parts = [];
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (WS.test(c)) continue;
      if (/[A-Za-z0-9+/=_-]/.test(c)) parts.push(c); else invalid.push({ ch: c, pos: i });
    }
    return { ok: false, reason: 'invalid', invalid, body: parts.join(''), src: s, notes };
  }
  if (ws) notes.push(`Ignored ${ws} whitespace / line break${ws > 1 ? 's' : ''}`);
  const hasUrl = /[-_]/.test(body), hasStd = /[+/]/.test(body);
  let alphabet = 'standard';
  if (hasUrl) {
    alphabet = hasStd ? 'mixed' : 'url';
    body = body.replace(/-/g, '+').replace(/_/g, '/');
    notes.push(hasStd ? 'Mixed standard and URL-safe characters — accepted both' : 'Base64URL detected (- and _) — converted automatically');
  }
  const trimmed = body.replace(/=+$/, '');
  const parts = trimmed.includes('=') ? body.split(/(?<==)(?=[^=])/) : [body];
  if (parts.length > 1) notes.push(`Padding found mid-string — decoded as ${parts.length} concatenated chunks`);
  const out = []; let added = false, removed = false;
  for (const p of parts) {
    const core = p.replace(/=+$/, ''), had = p.length - core.length, r = core.length % 4;
    if (r === 1) return { ok: false, reason: 'length', body, coreLen: core.length, alphabet, notes, src: s };
    const need = r ? 4 - r : 0;
    if (had < need) added = true; else if (had > need) removed = true;
    out.push(b64ToBytes(core + '='.repeat(need)));
  }
  if (added) notes.push('Added missing = padding');
  if (removed) notes.push('Removed extra = padding');
  return { ok: true, bytes: out.length === 1 ? out[0] : concat(out), alphabet, notes };
}
function partialDecode(body) {
  const std = body.replace(/-/g, '+').replace(/_/g, '/').replace(/=/g, '');
  const n = std.length - (std.length % 4);
  if (n < 4) return null;
  try { return b64ToBytes(std.slice(0, n)); } catch { return null; }
}

/* ---------- semantic helpers ---------- */
function isReadable(bytes, minLen = 2) {
  if (sniff(bytes)) return true;
  const t = utf8Strict(bytes);
  if (t !== null) return t.length >= minLen && !textStats(t).bad;
  if (bytes.length < 16) return false;
  const d = detectText(bytes);
  return d.isText && d.confidence === 'high' && d.charset !== 'windows-1252' && !textStats(d.text).bad;
}
function parseJWT(s) {
  if (s.length > 100000 || s.indexOf('.') < 0) return null;  // JWTs are small; avoids regex blow-ups on MB inputs
  const m = s.trim().match(/^([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{2,})\.([A-Za-z0-9_-]*)$/);
  if (!m) return null;
  try {
    const hc = cleanB64(m[1]); if (!hc.ok) return null;
    const header = JSON.parse(utf8(hc.bytes));
    if (!header || typeof header !== 'object' || !('alg' in header || 'typ' in header)) return null;
    const pc = cleanB64(m[2]); if (!pc.ok) return null;
    const payloadText = utf8(pc.bytes);
    let payload = null; try { payload = JSON.parse(payloadText); } catch { }
    return { header, payload, payloadText, signature: m[3], parts: [m[1], m[2], m[3]], raw: m[0] };
  } catch { return null; }
}
async function verifyJWT(jwt, secret) {
  const alg = jwt.header.alg, hash = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' }[alg];
  if (!hash) return { ok: null, msg: `${alg} needs a public key — only HMAC (HS256/384/512) can be checked with a secret here.` };
  if (!(G.crypto && crypto.subtle)) return { ok: null, msg: 'WebCrypto unavailable in this context.' };
  const key = await crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, te.encode(jwt.parts[0] + '.' + jwt.parts[1])));
  const b64u = bytesToB64(sig).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { ok: b64u === jwt.parts[2], msg: b64u === jwt.parts[2] ? 'Signature valid' : 'Signature does NOT match this secret' };
}
const PROXY_RE = /^(vmess|vless|ss|ssr|trojan|hysteria2?|hy2|tuic|socks5?|wireguard):\/\//i;
function safeB64Text(s) { const c = cleanB64(s); return c.ok ? utf8(c.bytes) : null; }
function parseProxy(line) {
  const proto = line.match(/^(\w+):\/\//)[1].toLowerCase();
  const r = { proto, name: '', server: '', port: '', extra: '' };
  try {
    if (proto === 'vmess') {
      const j = JSON.parse(safeB64Text(line.slice(8)) || '{}');
      Object.assign(r, { name: j.ps || '', server: j.add || '', port: j.port || '', extra: [j.net, j.tls].filter(Boolean).join(' · ') });
    } else if (proto === 'ssr') {
      const t = safeB64Text(line.slice(6)) || '';
      const [main, q = ''] = t.split('/?'); const p = main.split(':');
      const rem = (q.match(/remarks=([^&]+)/) || [])[1];
      Object.assign(r, { server: p[0], port: p[1], extra: p[3] || '', name: rem ? safeB64Text(rem) || '' : '' });
    } else {
      const hashIdx = line.indexOf('#');
      r.name = hashIdx >= 0 ? decodeURIComponent(line.slice(hashIdx + 1)) : '';
      let rest = line.slice(proto.length + 3, hashIdx >= 0 ? hashIdx : undefined);
      if (proto === 'ss' && !rest.includes('@')) { rest = safeB64Text(rest.split('?')[0]) || rest; }
      const hostPart = rest.split('@').pop().split(/[?/]/)[0];
      const m = hostPart.match(/^\[?([^\]]+?)\]?:(\d+)$/);
      if (m) { r.server = m[1]; r.port = m[2]; } else r.server = hostPart;
      if (proto === 'ss') { const u = rest.split('@')[0]; const dec = /:/.test(u) ? u : safeB64Text(decodeURIComponent(u)); r.extra = (dec || '').split(':')[0]; }
      const q = rest.match(/[?&]type=([^&]+)/); if (q) r.extra = q[1];
    }
  } catch { }
  return r;
}
const SECRETS = [
  [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----/, 'a private key'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'an AWS access key ID'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/, 'a GitHub token'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}/, 'a Slack token'],
  [/\bsk-(?:live|proj|ant)?[A-Za-z0-9_-]{20,}/, 'an API secret key (sk-…)'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/, 'a Google API key'],
  [/["']?(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token)["']?\s*[:=]/i, 'a password / secret field'],
];
function scanSecrets(text) {
  const hits = []; for (const [re, label] of SECRETS) if (re.test(text)) hits.push(label);
  return hits;
}
function classifyText(text, det, bytes) {
  const t = text.trim();
  const base = { text, bytes, det };
  if (/^[\[{]/.test(t)) { try { return { ...base, type: 'json', json: JSON.parse(t) }; } catch { } }
  const pem = t.match(/^-----BEGIN ([A-Z0-9 ]+)-----/);
  if (pem) return { ...base, type: 'pem', pemType: pem[1] };
  const lines = t.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (lines.length && lines.filter(l => PROXY_RE.test(l)).length >= Math.max(1, lines.length * 0.6))
    return { ...base, type: 'proxy', proxies: lines.filter(l => PROXY_RE.test(l)).map(parseProxy) };
  if (/^(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)*<svg[\s>]/i.test(t)) return { ...base, type: 'svg', magic: { mime: 'image/svg+xml', ext: 'svg', label: 'SVG image', kind: 'image' } };
  if (/^<[!?a-zA-Z]/.test(t) && />\s*$/.test(t)) return { ...base, type: 'markup', sub: /<(\w+:)?(AuthnRequest|Response|LogoutRequest|Assertion)\b[^>]*urn:oasis:names:tc:SAML/i.test(t) ? 'SAML message' : /^<!doctype html|<html/i.test(t) ? 'HTML' : 'XML' };
  if (!/\s/.test(t) && /^(https?|ftp|wss?):\/\/\S+$/i.test(t)) return { ...base, type: 'url' };
  if (/^magnet:\?/i.test(t)) return { ...base, type: 'url', magnet: true };
  const jwt = parseJWT(t); if (jwt) return { ...base, type: 'jwt', jwt };
  return { ...base, type: 'text' };
}
function binaryDiag(bytes) {
  const e = entropy(bytes), n = bytes.length;
  const sizes = { 16: 'MD5 hash, a UUID, or an AES-128 key / IV', 20: 'SHA-1 hash', 28: 'SHA-224 hash', 32: 'SHA-256 hash or a 256-bit key', 48: 'SHA-384 hash', 64: 'SHA-512 hash or an Ed25519 signature' };
  const lines = [];
  if (sizes[n]) lines.push(`Exactly ${n} bytes — the size of a ${sizes[n]}.`);
  if (n >= 64 && e > 7.2) lines.push(`High entropy (${e.toFixed(2)} bits/byte, max 8): looks encrypted, compressed or random. No charset will turn it into readable text.`);
  else if (n >= 16 && e > 5.5 && !sizes[n]) lines.push(`Entropy ${e.toFixed(2)} bits/byte: structured binary, such as protobuf, msgpack or a proprietary format.`);
  if (!lines.length) lines.push('These bytes are not text in any common charset.');
  return { entropy: e, lines };
}

/* ---------- pipeline ---------- */
function tryNested(text) {
  const t = text.trim();
  if (t.length < 8) return null;
  const du = t.match(/^data:([\w.+-]+\/[\w.+-]+)?(?:;[\w-]+=[^;,]+)*;base64,/i);
  if (du) { const c = cleanB64(t.slice(du[0].length)); if (c.ok) return { label: 'Data URI', bytes: c.bytes, notes: c.notes, mime: du[1] }; }
  if (/%[0-9a-f]{2}/i.test(t) && !/\s/.test(t)) {
    try { const u = decodeURIComponent(t); if (u !== t && (/^[A-Za-z0-9+/=_-]{8,}$/.test(u) || utf8Strict(te.encode(u)) !== null && /[^\x00-\x7f]|[{<]/.test(u))) return { label: 'URL decode', bytes: te.encode(u), notes: [] }; } catch { }
  }
  if (/[ \t]/.test(t)) return null; // prose, not an encoded blob
  const compact = t.replace(/\s+/g, '');
  if (/^(0x)?[0-9a-f]+$/i.test(compact) && /[a-f]|^0x/i.test(compact) && compact.replace(/^0x/i, '').length % 2 === 0 && compact.length >= 8) {
    const hb = hexToBytes(compact);
    if (hb && isReadable(hb, 3)) return { label: 'Hex', bytes: hb, notes: [] };
  }
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) return null;
  const c = cleanB64(compact);
  if (!c.ok || !c.bytes.length) return null;
  if (!isReadable(c.bytes, 3)) return null;
  return { label: c.alphabet === 'url' ? 'Base64URL' : 'Base64', bytes: c.bytes, notes: c.notes };
}
async function analyzeBytes(bytes, opts, layers, depth) {
  const magic = sniff(bytes);
  if (magic && (magic.id === 'gzip' || magic.id === 'zlib') && opts.peel && depth < MAX_DEPTH) {
    try {
      const out = await inflate(bytes, magic.id === 'gzip' ? 'gzip' : 'deflate', opts.budget);
      if (opts.budget && opts.budget.cut) return truncatedLayer(magic.id, bytes, out, opts, layers, depth);
      layers.push({ label: magic.id, detail: `${fmtBytes(bytes.length)} → ${fmtBytes(out.length)}`, bytes: out });
      return analyzeBytes(out, opts, layers, depth + 1);
    } catch { /* keep as binary */ }
  }
  if (magic && !opts.charset) return { type: 'binary', bytes, magic, diag: magic.kind === 'binary' || magic.kind === 'archive' ? binaryDiag(bytes) : null };
  const det = detectText(bytes, opts.charset);
  if (!det.isText && opts.peel && depth < MAX_DEPTH && bytes.length >= 8 && (!opts.budget || opts.budget.left > 0)) {
    try { // SAML HTTP-Redirect binding & others use raw DEFLATE (no header)
      const out = await inflate(bytes, 'deflate-raw', opts.budget);
      if (opts.budget && opts.budget.cut) {
        if (isReadable(out.subarray(0, 4096), 4)) return truncatedLayer('raw DEFLATE', bytes, out, opts, layers, depth);
        opts.budget.left += out.length; opts.budget.cut = false;  // a trial on random bytes: give the budget back
        throw new Error('not deflate');
      }
      if (utf8Strict(out) !== null && isReadable(out, 4)) { layers.push({ label: 'raw DEFLATE', detail: `${fmtBytes(bytes.length)} → ${fmtBytes(out.length)}`, bytes: out }); return analyzeBytes(out, opts, layers, depth + 1); }
    } catch { }
  }
  if (!det.isText) return { type: 'binary', bytes, magic: null, diag: binaryDiag(bytes), det };
  if (opts.peel && depth < MAX_DEPTH) {
    const n = tryNested(det.text);
    if (n) {
      layers.push({ label: n.label, bytes: n.bytes, detail: fmtBytes(n.bytes.length), notes: n.notes });
      return analyzeBytes(n.bytes, opts, layers, depth + 1);
    }
  }
  return classifyText(det.text, det, bytes);
}
async function truncatedLayer(label, src, out, opts, layers, depth) {
  layers.push({ label, detail: `${fmtBytes(src.length)} → ${fmtBytes(out.length)} (stopped)`, bytes: out, notes: [STOP_NOTE(opts.budget.limit)] });
  const f = await analyzeBytes(out, { ...opts, peel: false }, layers, depth + 1);
  f.truncated = true;
  return f;
}
// Facts about a decoded file, identified from its content.
function fileInfo(bytes, magic = sniff(bytes)) {
  const first = Array.from(bytes.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join(' ');
  return { label: magic ? magic.label : 'Unknown binary data', mime: magic ? magic.mime : 'application/octet-stream', ext: magic ? magic.ext : 'bin', kind: magic ? magic.kind : 'binary', size: bytes.length, firstBytes: first, identified: !!magic, entropy: +entropy(bytes).toFixed(2) };
}
// Treat a set of bytes as the end result (used when the user stops at a layer): no further peeling.
async function inspectBytes(bytes, opts = {}) {
  return analyzeBytes(bytes, { charset: opts.charset || '', lines: 'off', peel: false, budget: newBudget() }, [], MAX_DEPTH);
}
function prepare(raw) {
  const notes = []; let s = raw.trim(); let offset = raw.length - raw.trimStart().length; let mime = null;
  const q = s.match(/^(["'`])([\s\S]*)\1;?$/);
  if (q) { s = q[2]; offset += 1; notes.push('Removed surrounding quotes'); }
  const du = s.match(/^data:([\w.+-]+\/[\w.+-]+)?((?:;[\w-]+=[^;,]+)*);base64,/i);
  if (du) { mime = du[1] || null; s = s.slice(du[0].length); offset += du[0].length; notes.push(`Stripped data: URI prefix${mime ? ' (' + mime + ')' : ''}`); }
  return { s, notes, mime, offset };
}
function looksWrapped(lines) {
  if (lines.length < 2) return false;
  const L = lines[0].length, body = lines.slice(0, -1);
  return L >= 60 && L % 4 === 0 && body.every(l => l.length === L && !l.includes('=')) && lines[lines.length - 1].length <= L;
}
function guessAlternatives(src) {
  const alts = [];
  const compact = src.replace(/\s+/g, '');
  if (/^(0x)?([0-9a-f]{2}[:\s,-]?)+$/i.test(src.trim())) {
    const b = hexToBytes(src); if (b && isReadable(b, 2)) alts.push({ codec: 'Hex', text: utf8(b), bytes: b });
    else if (b) alts.push({ codec: 'Hex', text: null, bytes: b });
  }
  if (/^[A-Z2-7]+=*$/.test(compact) && compact.length >= 8) {
    const b = base32ToBytes(compact); if (b && isReadable(b, 2)) alts.push({ codec: 'Base32', text: utf8(b), bytes: b });
  }
  if (/%[0-9a-f]{2}/i.test(src)) { try { const t = decodeURIComponent(src); if (t !== src) alts.push({ codec: 'URL encoding', text: t }); } catch { } }
  return alts;
}
function buildError(c, prep, raw) {
  const err = { invalid: [], suggestions: [], partial: null, alts: guessAlternatives(prep.s) };
  if (c.reason === 'length') {
    err.title = 'Looks truncated — one character is missing or extra';
    err.detail = `Base64 data comes in groups of 4 characters, but this has ${c.coreLen} (4n + 1). This usually means the data was cut off when it was copied.`;
    err.suggestions.push('Check that you copied the whole string, including the end.');
    const p = partialDecode(c.body.slice(0, -1)); if (p) err.partial = p;
    return err;
  }
  err.invalid = c.invalid.map(x => ({ ch: x.ch, pos: x.pos + prep.offset }));
  const uniq = [...new Set(c.invalid.map(x => x.ch))];
  err.title = `Not valid Base64 — ${c.invalid.length} invalid character${c.invalid.length > 1 ? 's' : ''}`;
  err.detail = `Found ${uniq.slice(0, 8).map(ch => '“' + ch + '”').join(' ')}${uniq.length > 8 ? '…' : ''}. Base64 only uses A–Z, a–z, 0–9, + / (or - _) and = for padding.`;
  const first = c.invalid[0];
  err.snippet = { before: c.src.slice(Math.max(0, first.pos - 24), first.pos), ch: first.ch, after: c.src.slice(first.pos + 1, first.pos + 25) };
  const nonAscii = uniq.some(ch => ch.codePointAt(0) > 127);
  if (nonAscii && /[\p{L}]/u.test(uniq.join(''))) err.suggestions.push({ text: 'This looks like normal text, not Base64. Did you mean to encode it?', action: 'encode' });
  if (uniq.includes('.') && prep.s.split('.').length === 3) err.suggestions.push({ text: 'Three dot-separated parts look like a JWT, but one part did not decode. The token may be cut off.' });
  err.suggestions.push({ text: 'Remove the invalid characters and decode the rest', action: 'strip' });
  const p = partialDecode(c.body); if (p && isReadable(p, 1)) err.partial = p;
  return err;
}
async function decodeSingle(str, opts, preNotes = [], mime = null, prep = null) {
  prep = prep || { s: str, offset: 0, notes: [] };
  const c = cleanB64(str);
  if (!c.ok && c.reason === 'invalid' && c.invalid.every(x => x.ch === '%') && /%[0-9a-f]{2}/i.test(str)) {
    const u = await decodeUrlEncoded(str, opts, preNotes); if (u) return u;
  }
  if (!c.ok) return { mode: 'error', error: buildError(c, prep, str), notes: [...preNotes, ...c.notes] };
  const layers = [{ label: c.alphabet === 'url' ? 'Base64URL' : 'Base64', bytes: c.bytes, detail: fmtBytes(c.bytes.length) }];
  const final = await analyzeBytes(c.bytes, opts, layers, 0);
  const res = { mode: 'single', layers, final, notes: [...preNotes, ...c.notes], warnings: [], alts: [], src: str };
  if (final.truncated) { res.truncated = true; res.truncLimit = opts.budget.limit; res.notes.push(STOP_NOTE(opts.budget.limit)); }
  if (mime && final.type === 'binary' && final.magic && final.magic.mime !== mime && !(mime === 'image/jpg' && final.magic.id === 'jpg'))
    res.warnings.push(`The data URI says ${mime}, but the bytes are actually ${final.magic.label}.`);
  if (mime && final.type === 'binary' && !final.magic && /^image\//.test(mime)) res.warnings.push(`The data URI says ${mime}, but the bytes don't match any known image format. The image may be corrupted.`);
  if (final.text) res.secrets = scanSecrets(final.text);
  if (final.type === 'binary' && !final.magic) { res.alts = guessAlternatives(str); if (str.trim().length <= 40 && /^[A-Za-z0-9]+$/.test(str.trim())) res.maybePlain = true; }
  if (final.det && final.det.confidence === 'low' && !opts.charset && !/utf|ascii/.test(final.det.charset || '') && str.trim().length <= 40 && /^[A-Za-z0-9]+$/.test(str.trim())) res.maybePlain = true;
  if (final.type === 'binary' && !final.magic && looksLikeProse(str)) { res.maybePlain = true; res.notes.push('This looks like ordinary text, not Base64 (words separated by spaces)'); }
  return res;
}
function looksLikeProse(str) {
  const t = str.trim(); if (/\n/.test(t) || !/ /.test(t)) return false;
  const words = t.split(/ +/); return words.length >= 2 && words.every(w => /^[A-Za-z][a-z]*[.,!?]?$/.test(w));
}
async function decodeUrlEncoded(src, opts, preNotes = []) {
  let raw; try { raw = decodeURIComponent(src); } catch { return null; }
  if (raw === src) return null;
  if (raw.trim() && cleanB64(raw.trim()).ok) {
    // Base64 that went through a URL: undo the %XX escapes ('+' stays a Base64 character), then decode it
    const r = await decodeSingle(raw.trim(), opts, [...preNotes, 'Decoded %XX URL escapes around the Base64']);
    if (r.mode === 'single') { const ub = te.encode(raw); r.layers.unshift({ label: 'URL encoding', bytes: ub, detail: fmtBytes(ub.length) }); r.codeInput = src; return r; }
  }
  let t; try { t = decodeURIComponent(src.replace(/\+/g, ' ')); } catch { return null; }
  const bytes = te.encode(t);
  const layers = [{ label: 'URL encoding', bytes, detail: fmtBytes(bytes.length) }];
  const final = await analyzeBytes(bytes, opts, layers, 0);
  return { mode: 'single', layers, final, notes: [...preNotes, 'URL encoding (%XX) detected — decoded as URL encoding, not Base64'], warnings: [], alts: [], src, codeInput: src };
}
async function decodeHexInput(hx, body, opts, prep) {
  const hb = hexToBytes(hx);
  if (!hb || utf8Strict(hb) === null || !isReadable(hb, 3)) return null;
  const b = await decodeSingle(body, opts, prep.notes, prep.mime, prep);
  const b64Readable = b.mode === 'single' && b.final.det && b.final.det.confidence === 'high' && /utf|ascii/.test(b.final.det.charset || '') && !textStats(b.final.text || '').bad;
  if (b64Readable) { b.alts = [...(b.alts || []), { codec: 'Hex', text: utf8(hb), bytes: hb }]; b.ambiguous = true; return b; }
  const layers = [{ label: 'Hex', bytes: hb, detail: fmtBytes(hb.length) }];
  const final = await analyzeBytes(hb, opts, layers, 0);
  const alts = b.mode === 'single' && b.final.text ? [{ codec: 'Base64', text: b.final.text }] : [];
  return { mode: 'single', layers, final, notes: [...prep.notes, 'Hex detected (only 0–9 and a–f) — decoded as Hex, not Base64'], warnings: [], alts, src: body, codeInput: hx };
}
async function decodeLines(lines, opts) {
  const rows = [];
  const max = Math.min(lines.length, 5000);
  for (let i = 0; i < max; i++) {
    const line = lines[i];
    const jwt = parseJWT(line);
    if (jwt) { rows.push({ i: i + 1, input: line, ok: true, type: 'JWT', text: jwt.payloadText }); continue; }
    const p = prepare(line);
    const r = await decodeSingle(p.s, opts, [], p.mime, p);
    if (r.mode === 'error') { rows.push({ i: i + 1, input: line, ok: false, type: 'Error', text: '', err: r.error.title }); continue; }
    const f = r.final;
    const layers = r.layers.length;
    rows.push({ i: i + 1, input: line, ok: true, type: typeLabel(f) + (layers > 1 ? ` · ${layers} layers` : ''), text: f.text != null ? f.text : '', bytes: f.bytes, binary: f.type === 'binary', magic: f.magic, status: checks(r).status });
  }
  const bad = rows.filter(r => !r.ok).length;
  return { mode: 'lines', rows, total: lines.length, notes: [`${lines.length} separate entries found — each line decoded on its own`], bad };
}
async function extractMixed(raw, opts) {
  const items = [];
  const re = /eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*|data:[\w.+-]+\/[\w.+-]+;base64,[A-Za-z0-9+/=]+|[A-Za-z0-9+/_-]{4,}={0,2}/g;
  let m;
  while ((m = re.exec(raw)) && items.length < 300) {
    const tok = m[0], start = m.index;
    const before = raw.slice(Math.max(0, start - 64), start);
    const km = before.match(/([A-Za-z_][\w.\-]*)["']?\s*[:=]\s*["']?$/);
    const key = km ? km[1] : null;
    if (tok.startsWith('eyJ')) {
      const jwt = parseJWT(tok);
      if (jwt) { items.push({ start, end: start + tok.length, tok, key, kind: 'jwt', label: 'JWT', text: jwt.payloadText, jwt }); continue; }
    }
    if (tok.length < (key ? 4 : 12)) continue;
    if (/^[0-9a-f]+$/i.test(tok) && tok.length >= 16) continue; // hex hashes / ids
    let body = tok, mime = null;
    if (tok.startsWith('data:')) { const p = prepare(tok); body = p.s; mime = p.mime; }
    const c = cleanB64(body);
    if (!c.ok || c.bytes.length < 2) continue;
    const layers = [];
    const f = await analyzeBytes(c.bytes, opts, layers, 0);
    if (f.type === 'binary' && !f.magic) continue;
    if (f.text != null) {
      const st = textStats(f.text);
      if (st.bad || f.det && f.det.charset !== 'ascii' && f.det.charset !== 'utf-8' && tok.length < 24) continue;
      if (f.text.length < 3 && !key) continue;
    }
    items.push({ start, end: start + tok.length, tok, key, kind: f.type, label: typeLabel(f) + (layers.length ? ` · ${layers.length + 1} layers` : ''), text: f.text, final: f, mime });
  }
  return items;
}
function typeLabel(f) {
  switch (f.type) {
    case 'binary': return f.magic ? f.magic.label : 'Binary data';
    case 'json': return 'JSON';
    case 'jwt': return 'JWT';
    case 'url': return f.magnet ? 'Magnet link' : 'URL';
    case 'proxy': return 'Proxy list';
    case 'pem': return 'PEM ' + f.pemType.toLowerCase();
    case 'svg': return 'SVG image';
    case 'markup': return f.sub;
    default: return 'Text';
  }
}
async function decodeMimeWords(s, opts) {
  const notes = []; let count = 0;
  const out = s.replace(/=\?([\w-]+)\?([BbQq])\?([^?]*)\?=(\s+(?==\?))?/g, (all, cs, enc, data) => {
    count++;
    let bytes;
    if (enc.toUpperCase() === 'B') { const c = cleanB64(data); if (!c.ok) return all; bytes = c.bytes; }
    else { const t = data.replace(/_/g, ' ').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); bytes = Uint8Array.from(t, ch => ch.charCodeAt(0)); }
    let label = cs.toLowerCase(); if (label === 'gb2312') label = 'gbk';
    return decodeAs(label, bytes);
  });
  notes.push(`Decoded ${count} MIME encoded-word${count > 1 ? 's' : ''} (email header format =?charset?B?…?=)`);
  const bytes = te.encode(out);
  return { mode: 'single', layers: [{ label: 'MIME header', bytes, detail: fmtBytes(bytes.length) }], final: { type: 'text', text: out, bytes, det: { charset: 'mixed', confidence: 'high' } }, notes, warnings: [], alts: [] };
}

async function decodeSmart(raw, opts = {}) {
  const t0 = (G.performance || Date).now();
  const r = await _decode(raw, { charset: opts.charset || '', lines: opts.lines || 'auto', peel: opts.peel !== false, budget: newBudget(opts.maxOutput || LIMITS.maxOutput) });
  r.ms = (G.performance || Date).now() - t0;
  r.inputLen = raw.length;
  return r;
}
async function _decode(raw, opts) {
  if (!raw.trim()) return { mode: 'empty' };
  const s = raw.trim();
  // 1. JWT (also "Bearer …")
  const bearer = s.replace(/^(?:Authorization:\s*)?Bearer\s+/i, '');
  const jwt = parseJWT(bearer);
  if (jwt) return { mode: 'jwt', jwt, notes: bearer !== s ? ['Removed "Bearer" prefix'] : [], secrets: [] };
  // 2. HTTP Basic auth header
  const ba = s.match(/^(?:Authorization:\s*)?Basic\s+([A-Za-z0-9+/=_-]+)$/i);
  if (ba) {
    const r = await decodeSingle(ba[1], opts, ['Removed "Basic" prefix (HTTP Basic auth)']);
    if (r.mode === 'single' && r.final.text != null && r.final.text.includes(':')) {
      const i = r.final.text.indexOf(':'); r.final.basic = { user: r.final.text.slice(0, i), pass: r.final.text.slice(i + 1) };
      r.secrets = ['HTTP Basic credentials (username and password)'];
    }
    return r;
  }
  // 3. MIME encoded-words in email headers
  if (/=\?[\w-]+\?[BbQq]\?[^?]*\?=/.test(s)) return decodeMimeWords(s, opts);
  // 4. Proxy share links pasted directly
  const rawLines = s.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (rawLines.length && rawLines.every(l => PROXY_RE.test(l))) {
    const bytes = te.encode(s);
    const det = { charset: 'utf-8', confidence: 'high' };
    return { mode: 'single', layers: [{ label: 'Share links', bytes, detail: rawLines.length + ' lines' }], final: classifyText(s, det, bytes), notes: ['Recognised proxy share links — node payloads decoded'], warnings: [], alts: [] };
  }
  // 5. PEM armour: decode the body between BEGIN and END, never the header lines
  const pemAll = s.match(/-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g);
  const pem = pemAll && /^-----BEGIN/.test(s) && /-----$/.test(s) && pemAll[0].match(/^-----BEGIN ([A-Z0-9 ]+)-----\s*([\s\S]*?)\s*-----END \1-----$/);
  if (pem) {
    const pemBody = pem[2].split(/\r?\n/).filter(l => !l.includes(':')).join('').replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(pemBody)) {
      const r = await decodeSingle(pemBody, opts, [`Removed PEM header and footer (${pem[1]})`, ...(pemAll.length > 1 ? [`${pemAll.length} PEM blocks found — showing the first`] : [])]);
      if (r.mode === 'single') { r.pem = pem[1]; r.codeInput = pemBody; }
      return r;
    }
  }
  const prep = prepare(raw);
  const body = prep.s;
  const hx = body.replace(/\s+/g, '');
  if (!prep.notes.some(n => /data: URI/.test(n)) && /^[0-9a-f]+$/i.test(hx) && /[a-f]/i.test(hx) && /[0-9]/.test(hx) && hx.length % 2 === 0 && hx.length >= 8) {
    const h = await decodeHexInput(hx, body, opts, prep); if (h) return h;
  }
  if (/^[A-Za-z0-9+/=_\-\s%]*$/.test(body)) {
    const lines = body.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    let lineMode = opts.lines === 'on' || (opts.lines === 'auto' && lines.length > 1 && !looksWrapped(lines));
    if (opts.lines === 'auto' && lineMode) {
      // only split if lines decode better on their own (each line is complete Base64)
      const complete = lines.filter(l => { const c = l.replace(/=+$/, ''); return c.length % 4 !== 1 && (l.length % 4 === 0 || !l.includes('=')); });
      if (complete.length < lines.length * 0.8) lineMode = false;
      // a block wrapped at arbitrary width decodes fine as one; prefer one block if no line has inner padding & all but last are same length
      if (lines.slice(0, -1).every(l => l.length === lines[0].length && !l.includes('=')) && lines[0].length % 4 === 0 && lines[0].length >= 40) lineMode = false;
    }
    if (opts.lines === 'off') lineMode = false;
    if (lineMode && lines.length > 1) return decodeLines(lines, opts);
    return decodeSingle(body, opts, prep.notes, prep.mime, prep);
  }
  if (opts.lines === 'on') return decodeLines(rawLines, opts);
  if (opts.lines === 'auto' && rawLines.length > 2) {
    const pure = rawLines.filter(l => /^[A-Za-z0-9+/_-]{4,}={0,2}$/.test(l)).length;
    if (pure >= rawLines.length * 0.6) return decodeLines(rawLines, opts);
  }
  // contains non-Base64 characters: few → diagnose, many / spaced → extract from mixed text
  const c = cleanB64(body);
  const fewInvalid = c.invalid && c.invalid.length <= 3 && !/\s/.test(body.trim());
  if (!fewInvalid) {
    const items = await extractMixed(raw, opts);
    if (items.length) {
      const secrets = [...new Set(items.flatMap(it => [...(it.text ? scanSecrets(it.text) : []), ...(it.key && /pass|secret|token|key|cred|auth/i.test(it.key) ? ['a value stored under “' + it.key + '”'] : [])]))];
      return { mode: 'mixed', items, source: raw, notes: [`Found ${items.length} Base64 string${items.length > 1 ? 's' : ''} inside your text`], secrets };
    }
  }
  return decodeSingle(body, opts, prep.notes, prep.mime, prep);
}

/* ---------- encode ---------- */
function textToBytes(text, cs) {
  if (cs === 'utf-16le') { const out = new Uint8Array(text.length * 2); for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); out[i * 2] = c & 255; out[i * 2 + 1] = c >> 8; } return out; }
  if (cs === 'latin1') { const bad = [...text].filter(ch => ch.codePointAt(0) > 255); if (bad.length) throw new Error(`Latin-1 cannot represent “${bad[0]}”. Use UTF-8.`); return Uint8Array.from(text, ch => ch.charCodeAt(0)); }
  return te.encode(text);
}
function encodeBytes(bytes, o = {}) {
  let s = bytesToB64(bytes);
  if (o.url) s = s.replace(/\+/g, '-').replace(/\//g, '_');
  if (o.nopad) s = s.replace(/=+$/, '');
  if (o.wrap) s = s.match(/.{1,76}/g)?.join('\n') ?? '';
  return s;
}


/* ---------- AI privacy layer: redaction + minimised summaries ---------- */
const REDACT = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY[A-Z ]*-----|$)/g, 'PRIVATE_KEY'],
  [/eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*/g, 'JWT'],
  [/\bAKIA[0-9A-Z]{16}\b/g, 'AWS_KEY'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, 'GITHUB_TOKEN'],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}/g, 'SLACK_TOKEN'],
  [/\bsk-[A-Za-z0-9_-]{20,}/g, 'API_KEY'],
  [/((?:password|passwd|pwd|pass|secret|token|api[_-]?key|authorization|cookie|session|credential)s?["']?(?:\s*[:=]\s*|\s+)["']?)(?!<)[^\s"',;&]+/gi, 'KV'],
  [/\b([a-z][\w+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, 'URL_CREDS'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, 'EMAIL'],
  [/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, 'IP'],
  [/\+?\d[\d -]{8,}\d/g, 'PHONE_OR_NUMBER'],
  [/(?<![\w<])[A-Za-z0-9+/_-]{16,}={0,2}/g, 'TOKEN'],
];
function redact(text) {
  const counts = {}; let out = String(text);
  for (const [re, label] of REDACT) {
    out = out.replace(re, (...m) => {
      counts[label] = (counts[label] || 0) + 1;
      if (label === 'KV') return m[1] + '<SECRET>';
      if (label === 'URL_CREDS') return m[1] + '<USER>:<PASS>@';
      return `<${label}>`;
    });
  }
  return { text: out, counts, n: Object.values(counts).reduce((a, b) => a + b, 0) };
}
// keys can themselves be data (emails, IPs, tokens): keep only short identifier-like keys, otherwise <KEY_n>
function safeKey(k, red) {
  k = String(k);
  if (/^[A-Za-z_][\w.-]{0,40}$/.test(k) && redact(k).n === 0) return k;
  red.n = (red.n || 0) + 1; red.counts = red.counts || {}; red.counts.KEY = (red.counts.KEY || 0) + 1;
  return `<KEY_${red.counts.KEY}>`;
}
function schemaOf(v, depth = 0, red = { n: 0, counts: {} }) {
  if (depth > 6) return '…';
  if (v === null) return 'null';
  if (Array.isArray(v)) return v.length ? [`${v.length} items of:`, schemaOf(v[0], depth + 1, red)] : [];
  if (typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v).slice(0, 60)) o[safeKey(k, red)] = schemaOf(x, depth + 1, red); return o; }
  if (typeof v === 'string') return `string(${v.length})`;
  return typeof v;
}
// Builds the ONLY thing a cloud model may ever see. includeSample=false => metadata only.
function buildAISummary(r, includeSample = true) {
  const out = { task: 'Explain what this decoded Base64 data most likely is, how it was produced, risks, and the next step. Values are redacted on purpose; never ask for them.' };
  let red = { n: 0, counts: {} }, blocked = null;
  const sample = t => { const x = redact(t.slice(0, 1500)); red = x; return x.text; };
  if (r.mode === 'single') {
    const f = r.final;
    out.detected = { type: typeLabel(f), bytes: f.bytes.length, charset: f.det && f.det.charset || null, decodePath: r.layers.map(l => l.label) };
    if (f.type === 'binary') { out.detected.entropy = +entropy(f.bytes).toFixed(2); out.firstBytesHex = Array.from(f.bytes.subarray(0, 16), b => b.toString(16).padStart(2, '0')).join(' '); }
    if (f.type === 'pem' && /PRIVATE/.test(f.pemType)) blocked = 'This is a private key. Its content can never be sent to a cloud model.';
    if (f.basic) blocked = 'These are HTTP Basic credentials. They can never be sent to a cloud model.';
    if (includeSample && !blocked) {
      if (f.type === 'json') { const kr = { n: 0, counts: {} }; out.jsonSchema = schemaOf(f.json, 0, kr); red = kr; }
      else if (f.type === 'jwt') { const kr = { n: 0, counts: {} }; out.jwt = { header: { alg: f.jwt.header.alg, typ: f.jwt.header.typ }, claims: Object.keys(f.jwt.payload || {}).map(k => safeKey(k, kr)) }; red = kr; }
      else if (f.type === 'proxy') out.proxies = { count: f.proxies.length, protocols: [...new Set(f.proxies.map(x => x.proto))] };
      else if (f.type === 'pem') out.pemType = f.pemType;
      else if (f.text != null) {
        const t = f.text.trim();
        // a single short token-like value IS the secret: describe its shape, never its content
        if (!/\s/.test(t) && t.length <= 128) out.textShape = { length: t.length, charClasses: [/[A-Z]/.test(t) && 'upper', /[a-z]/.test(t) && 'lower', /\d/.test(t) && 'digit', /[^A-Za-z0-9]/.test(t) && 'symbol', /[^\x00-\x7f]/.test(t) && 'non-ascii'].filter(Boolean) };
        else out.redactedSample = sample(f.text);
      }
    }
  } else if (r.mode === 'jwt') {
    const p = r.jwt.payload || {};
    const kr = { n: 0, counts: {} };
    out.detected = { type: 'JWT', header: { alg: r.jwt.header.alg, typ: r.jwt.header.typ }, claimNames: Object.keys(p).map(k => safeKey(k, kr)), expired: typeof p.exp === 'number' ? p.exp < Date.now() / 1000 : null, signatureLength: r.jwt.signature.length };
    red = kr;
  } else if (r.mode === 'mixed') {
    const kr = { n: 0, counts: {} };
    out.detected = { type: 'Text containing Base64', found: r.items.map(it => ({ key: it.key ? safeKey(it.key, kr) : null, kind: it.label.replace(/^PEM .*/, 'PEM') })) };
    if (includeSample) {
      let ctx = '', last = 0;
      r.items.forEach((it, i) => { ctx += r.source.slice(last, it.start) + `<BASE64_${i + 1}:${it.label.replace(/\s.*/, '')}>`; last = it.end; });
      out.redactedContext = sample(ctx + r.source.slice(last));
      red.counts.BASE64_VALUE_WITHHELD = r.items.length; red.n += r.items.length;
      for (const [k, v] of Object.entries(kr.counts)) { red.counts[k] = (red.counts[k] || 0) + v; red.n += v; }
    }
  } else if (r.mode === 'lines') {
    const hist = {}; r.rows.forEach(x => hist[x.type] = (hist[x.type] || 0) + 1);
    out.detected = { type: 'Multi-line list', rows: r.rows.length, failed: r.bad, typeCounts: hist };
    out.rowShapes = r.rows.slice(0, 20).map(x => ({ type: x.type, length: (x.text || '').length }));  // never row contents
  } else if (r.mode === 'error') {
    out.detected = { type: 'Invalid Base64', problem: r.error.title, inputLength: r.inputLen };
    out.detected.invalidChars = [...new Set(r.error.invalid.map(x => x.ch))].filter(ch => !/[A-Za-z0-9]/.test(ch)).slice(0, 10);
    out.detected.firstInvalidPosition = r.error.invalid[0] ? r.error.invalid[0].pos : null;  // no input text
  }
  const payload = JSON.stringify(out, null, 2);
  return { payload, redactions: red, blocked, bytes: payload.length };
}
// Deterministic, offline explanation used when no model is available (and as grounding for models).
function localExplain(r) {
  const L = [];
  if (r.mode === 'single') {
    const f = r.final;
    L.push(`Detected: ${typeLabel(f)} (${fmtBytes(f.bytes.length)} after decoding).`);
    if (r.layers.length > 1) L.push(`It was wrapped ${r.layers.length} times (${r.layers.map(l => l.label).join(' → ')}). Nested wrapping like this is common in API payloads, cookies and obfuscated scripts.`);
    if (f.det && f.det.charset && !/utf-8|ascii/.test(f.det.charset)) L.push(`The text uses ${csName(f.det.charset)}, a legacy charset. Tools that assume UTF-8 would show it as garbage.`);
    if (f.det && /utf-16/.test(f.det.charset || '')) L.push('UTF-16 LE Base64 is how PowerShell -EncodedCommand stores scripts. Read it before you run anything.');
    if (f.type === 'binary' && !f.magic) L.push(...binaryDiag(f.bytes).lines);
    if (f.type === 'binary' && f.magic) L.push(f.magic.note || `Its magic bytes identify it as ${f.magic.label}. Save it with the .${f.magic.ext} extension to open it.`);
    if (f.type === 'json') L.push(`It is structured data with ${Array.isArray(f.json) ? f.json.length + ' items' : Object.keys(f.json).length + ' top-level keys'}. Use “To TypeScript” or CSV to reuse it.`);
    if (f.type === 'url') L.push('It is a link. Check the highlighted domain before you open it, because encoded links are a common phishing trick.');
    if (f.type === 'proxy') L.push('It is a proxy subscription: a list of server share links that a client app imports.');
    if (f.type === 'pem') L.push(/PRIVATE/.test(f.pemType) ? 'It is a private key. Treat it as compromised if it was shared anywhere public.' : `It is a PEM-encoded ${f.pemType.toLowerCase()}.`);
    if (/Invoke-Expression|IEX\b|DownloadString|FromBase64String|-nop\b|-w(indowstyle)?\s+hidden/i.test(f.text || '')) L.push('⚠ The script contains patterns often seen in malware droppers (IEX, DownloadString, hidden window). Do not run it.');
  } else if (r.mode === 'jwt') {
    const p = r.jwt.payload || {};
    L.push(`It is a JSON Web Token signed with ${r.jwt.header.alg}. The payload is only encoded, not encrypted, so anyone holding the token can read it.`);
    if (typeof p.exp === 'number') L.push(p.exp < Date.now() / 1000 ? 'It has expired, so a server should reject it.' : 'It has not expired yet. Treat it like a password until it does.');
    if (String(r.jwt.header.alg).toLowerCase() === 'none') L.push('⚠ alg "none" means the token is unsigned. Servers must never accept it.');
  } else if (r.mode === 'mixed') L.push(`Your text contains ${r.items.length} Base64 value(s), probably config values or encoded parameters. Each one was decoded where it appears.`);
  else if (r.mode === 'lines') L.push(`It is a list of ${r.rows.length} independent Base64 values${r.bad ? `, of which ${r.bad} are malformed (often truncated during copy)` : ''}.`);
  else if (r.mode === 'error') L.push(r.error.detail);
  return L;
}
const PY_CS = { gbk: 'gbk', gb18030: 'gb18030', big5: 'big5', shift_jis: 'shift_jis', 'euc-jp': 'euc_jp', 'euc-kr': 'euc_kr', 'windows-1252': 'cp1252', 'windows-1251': 'cp1251', 'koi8-r': 'koi8_r', 'utf-16le': 'utf-16-le', 'utf-16be': 'utf-16-be', ascii: 'utf-8', 'utf-8': 'utf-8' };
function codeSnippets(r, input) {
  input = r.codeInput || input;
  const f = r.final, cs = (f.det && f.det.charset) || 'utf-8', L = r.layers.map(l => l.label);
  const long = input.length > 160;
  const lit = JSON.stringify(input);
  const ext = f.magic ? f.magic.ext : null;
  // Python
  let py = ['import base64'];
  if (L.includes('gzip')) py.push('import gzip'); if (L.includes('zlib')) py.push('import zlib'); if (f.type === 'json') py.push('import json');
  if (L[0] === 'URL encoding') py.push('import urllib.parse');
  py.push('', long ? 'data = open("input.txt").read().strip()  # paste the Base64 into input.txt' : `data = ${lit}`, '');
  L.forEach((l, i) => {
    const src = i === 0 ? 'data' : 'raw';
    if (l === 'Base64URL') py.push(`raw = base64.urlsafe_b64decode(${src} + "=" * (-len(${src}) % 4))`);
    else if (l === 'Base64') py.push(i === 0 ? `raw = base64.b64decode(data + "=" * (-len(data) % 4))` : 'raw = base64.b64decode(raw)');
    else if (l === 'gzip') py.push('raw = gzip.decompress(raw)');
    else if (l === 'zlib') py.push('raw = zlib.decompress(raw)');
    else if (l === 'Hex') py.push(i === 0 ? 'raw = bytes.fromhex(data)' : 'raw = bytes.fromhex(raw.decode())');
    else if (l === 'URL encoding') py.push('raw = urllib.parse.unquote_to_bytes(data)');
    else if (l === 'Data URI') py.push('raw = base64.b64decode(raw.split(b",", 1)[1])');
  });
  if (ext) py.push(`open("decoded.${ext}", "wb").write(raw)`);
  else if (f.type === 'json') py.push(`obj = json.loads(raw.decode("${PY_CS[cs] || 'utf-8'}"))`, 'print(json.dumps(obj, indent=2, ensure_ascii=False))');
  else py.push(`print(raw.decode("${PY_CS[cs] || cs}"))`);
  // Node
  let js = [];
  if (L.some(l => l === 'gzip' || l === 'zlib')) js.push('const zlib = require("zlib");'); if (ext || long) js.push('const fs = require("fs");');
  js.push('', long ? 'const data = fs.readFileSync("input.txt", "utf8").trim();' : `const data = ${lit};`, '');
  L.forEach((l, i) => {
    if (i === 0) js.push(l === 'Hex' ? 'let buf = Buffer.from(data, "hex");' : l === 'URL encoding' ? 'let buf = Buffer.from(decodeURIComponent(data));' : `let buf = Buffer.from(data, "${l === 'Base64URL' ? 'base64url' : 'base64'}");`);
    else if (l === 'Base64' || l === 'Base64URL') js.push(`buf = Buffer.from(buf.toString(), "base64");`);
    else if (l === 'gzip') js.push('buf = zlib.gunzipSync(buf);');
    else if (l === 'zlib') js.push('buf = zlib.inflateSync(buf);');
    else if (l === 'Hex') js.push('buf = Buffer.from(buf.toString(), "hex");');
    else if (l === 'Data URI') js.push('buf = Buffer.from(buf.toString().split(",")[1], "base64");');
  });
  if (ext) js.push(`fs.writeFileSync("decoded.${ext}", buf);`);
  else js.push(`const text = new TextDecoder("${cs === 'ascii' ? 'utf-8' : cs}").decode(buf);`, f.type === 'json' ? 'console.log(JSON.parse(text));' : 'console.log(text);');
  // Shell
  let sh = [long ? 'cat input.txt' : `echo '${input.replace(/'/g, "'\\''")}'`];
  L.forEach((l, i) => {
    if (l === 'Base64URL') sh.push("tr '_-' '/+'", 'base64 -d');
    else if (l === 'Base64') sh.push('base64 -d');
    else if (l === 'gzip') sh.push('gunzip');
    else if (l === 'zlib') sh.push('zlib-flate -uncompress');
    else if (l === 'Hex') sh.push('xxd -r -p');
    else if (l === 'URL encoding') sh.push("python3 -c 'import sys,urllib.parse;sys.stdout.buffer.write(urllib.parse.unquote_to_bytes(sys.stdin.read().strip()))'");
    else if (l === 'Data URI') sh.push("cut -d, -f2", 'base64 -d');
  });
  if (!ext && !/utf-8|ascii/.test(cs)) sh.push(`iconv -f ${csName(cs).replace(/ /g, '')} -t UTF-8`);
  let shs = sh.join(' | ') + (ext ? ` > decoded.${ext}` : f.type === 'json' ? ' | jq .' : '');
  if (L[0] && /Base64/.test(L[0]) && input.replace(/\s/g, '').length % 4) shs = '# GNU base64 needs = padding; add "=" until the length is a multiple of 4\n' + shs;
  return { Python: py.join('\n'), 'Node.js': js.join('\n'), Shell: shs };
}

/* ---------- local "insight" engines (zero AI cost; AI is only the fallback) ---------- */
function extractEntities(text) {
  const uniq = a => [...new Set(a)];
  return {
    emails: uniq(text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []),
    urls: uniq(text.match(/\b(?:https?|wss?|ftp):\/\/[^\s"'<>)\]]+/g) || []),
    ips: uniq(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []),
  };
}
function securityCheck(r) {
  const items = []; let level = 'ok';
  const add = (lv, msg) => { items.push({ level: lv, msg }); if (lv === 'danger' || (lv === 'warn' && level === 'ok')) level = lv; };
  const text = r.mode === 'single' ? r.final.text : r.mode === 'jwt' ? r.jwt.payloadText : r.mode === 'mixed' ? r.items.map(i => i.text || '').join('\n') : '';
  if (r.mode === 'single' && r.final.type === 'binary' && r.final.magic && /exe|elf|macho|class|javaser|wasm/.test(r.final.magic.id)) add('danger', `This is executable code (${r.final.magic.label}). Do not run it unless you trust where it came from.`);
  if (r.mode === 'jwt' || (r.mode === 'single' && r.final.type === 'jwt')) {
    const j = r.mode === 'jwt' ? r.jwt : r.final.jwt, p = j.payload || {};
    if (String(j.header.alg).toLowerCase() === 'none') add('danger', 'alg "none": the token is unsigned, and a server must never accept it.');
    if (typeof p.exp !== 'number') add('warn', 'No exp claim: the token never expires.');
    else if (typeof p.iat === 'number' && p.exp - p.iat > 30 * 86400) add('warn', `Very long lifetime (${Math.round((p.exp - p.iat) / 86400)} days).`);
    if (/password|secret|ssn|card/i.test(Object.keys(p).join(' '))) add('danger', 'The payload contains a sensitive field. JWT payloads can be read by anyone who has the token.');
  }
  if (text) {
    for (const x of scanSecrets(text)) add('warn', `Contains ${x}.`);
    const t = text;
    const rules = [
      [/Invoke-Expression|\bIEX\b|DownloadString|DownloadFile|FromBase64String|-nop\b|-w(indowstyle)?\s+hidden|-enc(odedcommand)?\b/i, 'danger', 'PowerShell patterns typical of malware droppers (download + execute, hidden window).'],
      [/\beval\s*\(|new\s+Function\s*\(|document\.cookie|localStorage\.|\.innerHTML\s*=|atob\s*\(.*eval/i, 'danger', 'JavaScript that runs dynamic code or reads cookies / storage.'],
      [/curl[^|\n]*\|\s*(ba)?sh|wget[^|\n]*\|\s*(ba)?sh|base64\s+-d[^|\n]*\|\s*(ba)?sh|rm\s+-rf\s+\//i, 'danger', 'Shell command that downloads and runs code, or deletes files.'],
      [/<script\b|javascript:|onerror\s*=|onload\s*=/i, 'warn', 'HTML that can execute script (XSS payload pattern).'],
    ];
    for (const [re, lv, msg] of rules) if (re.test(t)) add(lv, msg);
    for (const u of extractEntities(t).urls.slice(0, 20)) {
      try {
        const url = new URL(u);
        if (/[?&](redirect|redirect_uri|url|next|return|returnTo|continue|dest|target)=/i.test(url.search)) add('warn', `Link has a redirect parameter: ${url.hostname}`);
        if (/xn--/.test(url.hostname)) add('warn', `Look-alike (punycode) domain: ${url.hostname}`);
        if (/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname)) add('warn', `Link points to a raw IP address: ${url.hostname}`);
        if (url.username) add('warn', `Link contains credentials before “@”: the real host is ${url.hostname}`);
      } catch { }
    }
  }
  if (!items.length) items.push({ level: 'ok', msg: 'No known risk patterns found by the local rules.' });
  return { level, items };
}
function humanSummary(r) {
  const ago = s => { const d = s - Date.now() / 1000, a = Math.abs(d), u = a < 3600 ? [a / 60, 'minute'] : a < 86400 ? [a / 3600, 'hour'] : [a / 86400, 'day']; const v = Math.round(u[0]); return (d < 0 ? '' : 'in ') + v + ' ' + u[1] + (v !== 1 ? 's' : '') + (d < 0 ? ' ago' : ''); };
  const jwt = r.mode === 'jwt' ? r.jwt : r.mode === 'single' && r.final.type === 'jwt' ? r.final.jwt : null;
  if (jwt) {
    const p = jwt.payload || {}; const who = p.name || p.email || p.sub; const role = p.role || (Array.isArray(p.roles) ? p.roles.join(', ') : p.scope);
    let s = `A login token (JWT) signed with ${jwt.header.alg}`;
    if (who) s += ` for ${who}${role ? ` (${role})` : ''}`;
    if (p.iss) s += `, issued by ${String(p.iss).replace(/^https?:\/\//, '')}`;
    if (typeof p.iat === 'number') s += ` ${ago(p.iat)}`;
    s += typeof p.exp === 'number' ? (p.exp < Date.now() / 1000 ? `. It expired ${ago(p.exp)}.` : `. It is valid until ${new Date(p.exp * 1000).toUTCString().slice(5, 22)} UTC.`) : '. It never expires.';
    return s;
  }
  if (r.mode === 'single') {
    const f = r.final;
    if (f.type === 'json') {
      const j = f.json, keys = Array.isArray(j) ? [] : Object.keys(j);
      const hint = /order|cart|total|price/i.test(keys.join()) ? 'commerce / order data' : /user|email|role|name/i.test(keys.join()) ? 'user account data' : /service|region|replica|config|host|port/i.test(keys.join()) ? 'service configuration' : 'structured data';
      return Array.isArray(j) ? `A JSON list of ${j.length} items.` : `JSON that looks like ${hint}, with ${keys.length} fields (${keys.slice(0, 5).join(', ')}${keys.length > 5 ? '…' : ''}).`;
    }
    if (f.type === 'binary') return f.magic ? `A ${f.magic.label} file (${fmtBytes(f.bytes.length)}).` : `Binary data that is not text (${fmtBytes(f.bytes.length)}). ${binaryDiag(f.bytes).lines[0]}`;
    if (f.type === 'url') return 'A web link. It was not opened. Check the domain before visiting it.';
    if (f.det && /utf-16/.test(f.det.charset || '')) return 'A script or text in UTF-16 (the PowerShell -EncodedCommand format).';
    return `Plain text, ${f.text.length.toLocaleString()} characters${f.det && !/utf-8|ascii/.test(f.det.charset || '') ? ` in ${csName(f.det.charset)}` : ''}.`;
  }
  if (r.mode === 'mixed') return `Text containing ${r.items.length} Base64 value(s)${r.items.some(i => i.key) ? ': ' + r.items.filter(i => i.key).slice(0, 4).map(i => i.key).join(', ') : ''}.`;
  if (r.mode === 'lines') return `A list of ${r.rows.length} separate Base64 values${r.bad ? `, ${r.bad} of them malformed` : ''}.`;
  return '';
}
// Deterministic repair for messy pastes; returns the cleaned Base64 and every step taken.
async function smartRepair(raw) {
  const steps = []; let s = raw;
  const step = (re, fn, msg) => { if (re.test(s)) { s = s.replace(re, fn); steps.push(msg); } };
  step(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)), 'Unescaped \\uXXXX sequences');
  step(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)), 'Unescaped \\xXX sequences');
  step(/&#x([0-9a-f]+);|&#(\d+);|&(equals|plus|sol);/gi, (m, h, d, n) => n ? ({ equals: '=', plus: '+', sol: '/' })[n.toLowerCase()] : String.fromCharCode(h ? parseInt(h, 16) : +d), 'Decoded HTML entities');
  step(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)), 'Decoded %XX URL escapes');
  step(/\\[nrt]|\\\//g, m => m === '\\/' ? '/' : ' ', 'Removed escaped line breaks');
  // pick the longest Base64-looking run (ignoring whitespace inside it)
  const prose = /\s/.test(s.trim()) || /["'`<>:]/.test(s);  // surrounding text present? otherwise just strip stray chars
  const runs = prose ? s.match(/[A-Za-z0-9+/_-][A-Za-z0-9+/_\-\r\n]{14,}={0,2}/g) || [] : [];  // line breaks may sit inside wrapped Base64; spaces separate words
  if (runs.length) {
    const best = runs.sort((a, b) => b.replace(/\s/g, '').length - a.replace(/\s/g, '').length)[0];
    if (best.trim() !== s.trim()) { steps.push(`Extracted the Base64 part (${best.replace(/\s/g, '').length} chars) and dropped the surrounding text`); s = best; }
  }
  const before = s.replace(/\s/g, '');
  s = before.replace(/[^A-Za-z0-9+/=_-]/g, '');
  if (s.length < before.length) steps.push(`Removed ${before.length - s.length} stray character${before.length - s.length > 1 ? 's' : ''}`);
  const core = s.replace(/=+$/, ''); let speculative = false;
  const score = b => { const t = utf8Strict(b); if (sniff(b)) return 2; if (t === null) return 0; const st = textStats(t); return 1 - st.bad / st.n; };
  if (core.length % 4 === 1) {
    // one character too many. Where? Find the longest readable prefix (binary search on 4-char blocks),
    // then try deleting characters only in a small window around that point. Never delete blindly.
    const readablePrefix = n => { try { const b = b64ToBytes(core.slice(0, n)); const t = new TextDecoder().decode(b.subarray(0, Math.max(0, b.length - 3))); return !textStats(t).bad; } catch { return false; } };
    let lo = 0, hi = Math.floor(core.length / 4);
    if (core.length > 8192) { while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (readablePrefix(mid * 4)) lo = mid; else hi = mid - 1; } }
    const from = core.length > 8192 ? Math.max(0, lo * 4 - 8) : 0, to = core.length > 8192 ? Math.min(core.length, lo * 4 + 12) : core.length;
    let best = null;
    for (let i = from; i < to; i++) {
      const cand = core.slice(0, i) + core.slice(i + 1); const c = cleanB64(cand);
      if (c.ok) {
        const sc = score(c.bytes);
        // tie-break: how natural do the bytes around the deletion look? (letters, digits, spaces)
        // same byte region for every candidate; lowercase/space/punctuation score 1, capitals 0.5 (mid-word capitals are suspicious)
        const st = Math.floor(from / 4) * 3, win = c.bytes.subarray(st, Math.floor(to / 4) * 3 + 6);
        let pl = 0; for (const x of win) pl += (x >= 97 && x <= 122) || x === 32 || x === 46 || x === 44 ? 1 : (x >= 65 && x <= 90) || (x >= 48 && x <= 57) ? 0.5 : 0;
        if (!best || sc > best.sc || (sc === best.sc && pl > best.pl)) best = { cand, sc, pl, i };
      }
    }
    if (best && best.sc > 0.98) { s = best.cand; speculative = true; steps.push(`Removed one extra character at position ${best.i + 1} (length was 4n+1) — a best guess, the original may differ`); }
    else return { ok: false, steps, suspect: core.length > 8192 ? lo * 4 : null, reason: 'Could not find the extra or missing character with confidence. The data may be truncated or binary.' };
  }
  const c = cleanB64(s);
  if (!c.ok) return { ok: false, steps };
  if (c.notes.length) steps.push(...c.notes);
  return { ok: true, cleaned: s, steps, speculative };
}
// "Archaeology" for results that are still unreadable: try other codec chains on the original input.
async function deepUnwrap(input, opts = {}) {
  const t = input.trim(), tries = [], budget = newBudget(opts.maxOutput || LIMITS.maxOutput);
  const readable = b => b && (sniff(b) || (utf8Strict(b) !== null && !textStats(utf8Strict(b)).bad && b.length >= 3));
  const rot13 = x => x.replace(/[A-Za-z]/g, ch => String.fromCharCode((ch <= 'Z' ? 90 : 122) >= (ch = ch.charCodeAt(0) + 13) ? ch : ch - 26));
  const chains = [
    ['Hex', () => hexToBytes(t)],
    ['Base32', () => /^[A-Z2-7=\s]+$/i.test(t) ? base32ToBytes(t.replace(/\s/g, '')) : null],
    ['URL decode → Base64', () => { const u = decodeURIComponent(t); const c = cleanB64(u); return u !== t && c.ok ? c.bytes : null; }],
    ['Reversed string → Base64', () => { const c = cleanB64([...t].reverse().join('')); return c.ok ? c.bytes : null; }],
    ['ROT13 → Base64', () => { const c = cleanB64(rot13(t)); return c.ok ? c.bytes : null; }],
    ['Base64 → raw DEFLATE', async () => { const c = cleanB64(t); return c.ok ? await inflate(c.bytes, 'deflate-raw', budget) : null; }],
  ];
  for (const [name, fn] of chains) {
    let b = null; try { b = await fn(); } catch { }
    tries.push(name);
    if (readable(b)) {
      const cut = !!budget.cut;
      const r = await decodeSmart(bytesToB64(b), { peel: true, maxOutput: Math.max(1, budget.left) });
      const truncated = cut || !!r.truncated;
      return { ok: true, path: name, tried: tries, result: r, text: r.final && r.final.text != null ? r.final.text : null, label: r.final ? typeLabel(r.final) : '', truncated, note: truncated ? STOP_NOTE(budget.limit) : null };
    }
  }
  return { ok: false, tried: tries };
}

// Strict RFC 4648 decode (§4 standard with correct padding, or §5 URL-safe where padding may be omitted).
// Used only to tell a clean decode from one that needed repairs.
function strictDecode(raw) {
  const s = prepare(raw).s.replace(/\s+/g, '');
  if (!s || /[^A-Za-z0-9+/=_-]/.test(s) || (/[+/]/.test(s) && /[-_]/.test(s))) return null;
  const core = s.replace(/=+$/, ''), pad = s.length - core.length;
  if (core.includes('=')) return null;
  const rem = core.length % 4; if (rem === 1) return null;
  const need = rem ? 4 - rem : 0;
  if (pad && pad !== need) return null;
  if (!pad && need && /[+/]/.test(core)) return null;
  try { return b64ToBytes(core.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(need)); } catch { return null; }
}
const sameBytes = (a, b) => !!a && !!b && a.length === b.length && a.every((x, i) => x === b[i]);
const RANK = { decoded: 0, repaired: 1, guess: 2 };
// Validation checklist for a decode result. Item state: pass | info | fixed | warn | fail.
// status: decoded (strict decode, nothing changed) | repaired (needed fixes) | guess (heuristic) | error.
function checks(r, ctx = {}) {
  if (!r || r.mode === 'empty') return null;
  const items = []; let status = 'decoded';
  const add = (id, state, label, detail = '') => items.push({ id, state, label, detail });
  const raise = st => { if (RANK[st] > RANK[status]) status = st; };
  const notes = r.notes || [], has = re => notes.some(n => re.test(n));
  const candidates = [];
  if (r.mode === 'error') {
    const e = r.error;
    if (e.invalid && e.invalid.length) add('alphabet', 'fail', `${e.invalid.length} invalid character${e.invalid.length > 1 ? 's' : ''}`, 'At position ' + e.invalid.slice(0, 5).map(x => x.pos + 1).join(', ') + (e.invalid.length > 5 ? '…' : ''));
    if (/truncated/i.test(e.title || '')) add('length', 'fail', 'Length is 4n + 1 — one character missing or extra', 'Usually the data was cut off when it was copied');
    if (e.partial) add('partial', 'info', 'A partial decode is available');
    for (const a of e.alts || []) candidates.push({ format: a.codec, text: a.text });
    return { status: 'error', items, candidates };
  }
  if (r.mode === 'jwt') {
    add('structure', 'pass', 'JWT structure valid (header.payload.signature)');
    add('json', 'pass', 'Header and payload are valid JSON');
    const exp = r.jwt.payload && r.jwt.payload.exp;
    if (typeof exp === 'number') { const gone = exp * 1000 < Date.now(); add('exp', gone ? 'warn' : 'info', gone ? 'Token has expired' : 'Token has not expired', new Date(exp * 1000).toISOString()); }
    add('signature', ctx.jwtVerified ? 'pass' : 'warn', ctx.jwtVerified ? 'Signature verified' : 'Signature not verified', ctx.jwtVerified ? '' : 'Decoding shows the content; it does not prove who issued the token');
    return { status, items, candidates };
  }
  if (r.mode === 'mixed') {
    add('extract', 'warn', `Found ${r.items.length} Base64 string${r.items.length > 1 ? 's' : ''} inside your text`, 'Each one was picked out of the surrounding text and decoded on its own');
    return { status: 'guess', items, candidates };
  }
  if (r.mode === 'lines') {
    for (const row of r.rows) if (row.ok && row.status) raise(row.status);
    add('lines', 'info', `${r.rows.length} separate values, each decoded on its own`);
    const rep = r.rows.filter(x => x.status === 'repaired').length, gs = r.rows.filter(x => x.status === 'guess').length;
    if (rep) add('lines-fixed', 'fixed', `${rep} value${rep > 1 ? 's' : ''} needed repairs`);
    if (gs) add('lines-guess', 'warn', `${gs} value${gs > 1 ? 's are' : ' is a'} best guess${gs > 1 ? 'es' : ''}`);
    if (r.bad) { add('bad', 'warn', `${r.bad} value${r.bad > 1 ? 's' : ''} could not be decoded`, 'Often cut off during copying'); raise('guess'); }
    return { status, items, candidates };
  }
  // single value
  const urlWrapped = r.layers[0].label === 'URL encoding' && r.layers[1] && /^Base64/.test(r.layers[1].label);
  const b64 = urlWrapped ? r.layers[1] : r.layers[0], first = b64.label;
  if (urlWrapped) { add('escape', 'fixed', 'Decoded %XX URL escapes around the Base64'); raise('repaired'); }
  if (first === 'Base64' || first === 'Base64URL') {
    const strictOk = sameBytes(strictDecode(r.src != null ? r.src : (ctx.input || '')), b64.bytes);
    if (!strictOk) raise('repaired');
    if (has(/Mixed standard/)) add('alphabet', 'fixed', 'Mixed standard and URL-safe characters — accepted both');
    else if (first === 'Base64URL') add('alphabet', 'info', 'Base64URL alphabet (- and _)', 'RFC 4648 §5');
    else add('alphabet', 'pass', 'Valid Base64 alphabet');
    if (has(/mid-string/)) add('padding', 'fixed', 'Padding in the middle — decoded as separate chunks');
    else if (has(/Added missing/)) add('padding', strictOk ? 'info' : 'fixed', strictOk ? 'No padding — allowed in Base64URL (RFC 4648 §5)' : 'Missing = padding added');
    else if (has(/Removed extra/)) add('padding', 'fixed', 'Extra = padding removed');
    else add('padding', 'pass', 'Padding valid');
    const ws = notes.find(n => /whitespace/.test(n)); if (ws) add('whitespace', 'info', ws);
    for (const n of notes) if (/Unescaped/.test(n) && !urlWrapped) add('escape', 'fixed', n);
    for (const n of notes) if (/quotes|data: URI|Bearer|Basic|PEM header|PEM blocks/.test(n)) add('prefix', 'info', n);
  } else {
    for (const n of notes) if (/detected —/.test(n)) add('input', 'info', n);
  }
  if (r.layers.length > 1) add('layers', 'info', `${r.layers.length} layers: ${r.layers.map(l => l.label).join(' → ')}`);
  const f = r.final;
  if (f.det && f.det.isText) {
    const cs = f.det.charset, conf = f.det.confidence;
    if (conf === 'manual') add('charset', 'info', `Charset set by you: ${csName(cs)}`);
    else if (/^(utf-8|ascii)$/.test(cs)) add('charset', 'pass', cs === 'ascii' ? 'Plain ASCII text' : 'Valid UTF-8 text');
    else {
      add('charset', conf === 'high' ? 'pass' : 'warn', `Read as ${csName(cs)} (confidence: ${conf})`, conf === 'high' ? '' : 'Another charset may be correct');
      if (conf === 'low') raise('guess');
      if (conf !== 'high') for (const c of (f.det.candidates || []).slice(1, 3)) candidates.push({ format: csName(c.cs), text: c.preview || null });
    }
  }
  if (f.type === 'json') add('format', 'pass', 'Valid JSON');
  else if (f.magic) add('format', 'pass', `${f.magic.label} — file signature matches`, `${f.magic.mime} · identified from the content (magic bytes), not a file name`);
  else if (f.type === 'binary') add('format', 'warn', 'Unknown binary data — no known file signature');
  for (const w of r.warnings || []) add('warning', 'warn', w);
  if (r.truncated || f.truncated) { add('truncated', 'warn', `Decompression stopped at ${fmtLimit(r.truncLimit || LIMITS.maxOutput)} — possible decompression bomb`, 'The output shown is incomplete'); raise('guess'); }
  if (r.maybePlain) { add('plain', 'warn', 'This may be plain text, not Base64'); raise('guess'); }
  if (r.ambiguous) { add('ambiguous', 'warn', 'Also valid as another format — check the alternatives'); raise('guess'); }
  if (ctx.repaired) { add('repair', 'fixed', 'Smart repair applied', (ctx.repairSteps || []).join(' · ')); raise('repaired'); }
  if (ctx.speculative) { add('speculative', 'warn', 'The repair is a best guess — the original data may differ'); raise('guess'); }
  for (const a of r.alts || []) if (a.text) candidates.unshift({ format: a.codec, text: a.text });
  return { status, items, candidates };
}
G.B64Core = { LIMITS, fileInfo, inspectBytes, checks, strictDecode, decodeSmart, cleanB64, detectText, sniff, entropy, parseJWT, verifyJWT, encodeBytes, textToBytes, bytesToB64, b64ToBytes, hexToBytes, fmtBytes, csName, typeLabel, utf8, utf8Strict, inflate, scanSecrets, redact, buildAISummary, localExplain, codeSnippets, extractEntities, securityCheck, humanSummary, smartRepair, deepUnwrap };
// Web Worker entry: the page starts this same script as a Worker and sends {id, op, input, opts}
// (op: decodeSmart by default, or deepUnwrap / inspectBytes).
if (typeof WorkerGlobalScope !== 'undefined' && G instanceof WorkerGlobalScope) {
  G.onmessage = async e => {
    const { id, op, input, opts } = e.data || {};
    try {
      const r = op === 'deepUnwrap' ? await deepUnwrap(input, opts || {}) : op === 'inspectBytes' ? await inspectBytes(input, opts || {}) : await decodeSmart(input, opts || {});
      const bufs = new Set();
      (function walk(v, d) { if (!v || typeof v !== 'object' || d > 6) return; if (ArrayBuffer.isView(v)) { if (v.buffer instanceof ArrayBuffer) bufs.add(v.buffer); return; } for (const k in v) walk(v[k], d + 1); })(r, 0);
      G.postMessage({ id, r }, [...bufs]);
    } catch (err) { G.postMessage({ id, error: String((err && err.message) || err) }); }
  };
}
})(typeof window !== 'undefined' ? window : globalThis);
