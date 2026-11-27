# Changelog

## 1.1.0 — 2026-11-27

- **Resource limits** (`B64Core.LIMITS`): decompression is streamed and stops at 64 MB in total per decode, across all layers. A stopped layer is not peeled further, keeps the partial output, and `checks()` reports a warning and **Best guess**. A corrupt stream still fails over to binary as before.
- **`fileInfo(bytes)`**: type, MIME, extension, exact size, first 16 bytes and entropy, identified from the content.
- **`inspectBytes(bytes)`**: treat a layer as the final result without peeling further.
- **Web Worker entry**: when started as a Worker, the engine answers `{id, op, input, opts}` messages (`op`: `decodeSmart` by default, `deepUnwrap`, `inspectBytes`). The DecodePad page runs decoding in a Worker started from exactly this file.
- `deepUnwrap(input, opts)` shares one decompression budget and reports `truncated` with a note.
- `checks()` shows the MIME type of an identified file.
- Tests: `limits.test.mjs` (decompression bomb, shared budget, file facts, results that survive `structuredClone`).

## 1.0.0 — 2026-11-27

- First public release: detection (Base64, Base64URL, JWT, data URI, PEM, Hex, URL encoding, text extraction, lines), charset detection, nested layers, file signatures, diagnosis, repair, `checks()` with Decoded / Repaired / Best guess, AI redaction.
