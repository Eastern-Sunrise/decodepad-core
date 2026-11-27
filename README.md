# decodepad-core

The Base64 decoding engine that runs inside [DecodePad](https://decodepad.com), published so anyone can review exactly what the page does with their data.

DecodePad decodes in the browser. The tool page's Content-Security-Policy sets `connect-src 'none'`, so the page cannot send your input anywhere. This repository is the other half of that promise: the code that does the decoding, byte for byte as the site serves it.

## What the engine does

- **Detects** what you pasted: Base64, Base64URL, JWT, data URI, PEM, Hex, URL encoding, Base64 inside other text, one value per line.
- **Decodes** with charset detection (UTF-8, UTF-16, GBK, Big5, Shift_JIS, EUC-KR, Windows-1251/1252), and peels nested layers (gzip, zlib, raw DEFLATE, Base64 inside Base64, Hex).
- **Identifies files** from their content (magic bytes): PNG, JPEG, GIF, WebP, PDF, ZIP, gzip and more.
- **Diagnoses** invalid input: exact position of invalid characters, truncated data (length 4n + 1), mixed alphabets, misplaced padding.
- **Repairs** messy pastes and labels the result honestly with `checks()`:
  - **Decoded**: a strict RFC 4648 decode succeeded and gave the same bytes.
  - **Repaired**: the result needed fixes (missing padding with `+`/`/`, stray characters, escapes…).
  - **Best guess**: a heuristic was involved (low charset confidence, extraction from text, guessing which character to remove).
- **Limits resources**: decompression stops at 64 MB per decode (all layers together), so a decompression bomb cannot exhaust memory; the result is labelled **Best guess** with the partial output (`LIMITS`).
- **Describes files**: `fileInfo()` gives type, MIME, size, first bytes and entropy, identified from the content.
- **Runs as a Web Worker**: the DecodePad page starts a background Worker from exactly this file, so decoding runs in the code published here.
- **Redacts** before anything could be shared with an AI model (`redact`, `buildAISummary`).

## Use

`b64core.js` is a plain script. It attaches `B64Core` to `globalThis`.

```js
import fs from 'node:fs';
new Function(fs.readFileSync('b64core.js', 'utf8'))();
const C = globalThis.B64Core;

const r = await C.decodeSmart('eyJ1c2VyIjoiYWRhIn0');
console.log(r.final.text);            // {"user":"ada"}
console.log(C.checks(r).status);      // "decoded"
```

In a browser, include it in a `<script>` tag and use `window.B64Core`.

## Verify the live site

The hash of the engine is the SHA-256 of the text between `<script id="core">` and `</script>`, with LF line endings, encoded as UTF-8. That text is exactly `b64core.js`.

```sh
sha256sum -c b64core.sha256          # this file matches its published hash
npm run verify-live                  # https://decodepad.com/ serves exactly this file
```

The `verify-live` workflow runs that check every day. The `verify-csp` workflow checks every week, in Chromium, Firefox and WebKit, that a Worker started by the page cannot reach the network (`npm run verify-csp`). The current hash is also shown at [decodepad.com/privacy-and-security](https://decodepad.com/privacy-and-security).

## Tests

```sh
PYTHON=python3 node test/run.mjs
```

The suites cover decoding (charsets, layers, files, errors), the AI privacy and redaction rules including leak probes, the Decoded / Repaired / Best guess checks, and resource limits. See [CHANGELOG.md](CHANGELOG.md).

## How this repository is updated

The engine is developed inside the DecodePad site, where it is the `<script id="core">` block of the tool page. Each change is exported here unchanged. Updates go one way, from the site to this repository: pull requests are welcome, and accepted changes are applied to the site and then exported back.

## License

MIT. See [LICENSE](LICENSE).
