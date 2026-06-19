# ⚡ HashGen Pro

A full-stack hash generator with **70 algorithms** across cryptographic hashing, checksums, HMAC, and password key-derivation — built on a vanilla JS frontend (zero external CDN dependencies) and an Express backend.

## Overview

HashGen Pro lets you hash text or files, compute keyed HMACs, derive password hashes (Bcrypt / Argon2id / Scrypt / PBKDF2), compare digests, and export results — all from a single-page app with no build step and no client-side framework.

## Features

- **Text Hashing** — live results as you type (debounced), 51 hash/checksum algorithms at once
- **File Hashing** — drag & drop or browse, up to 500 MB, streamed to a temp file and cleaned up after hashing
- **HMAC** — 15 keyed-hash variants (standard + SHA-3/BLAKE2 extended)
- **Password KDF** — Bcrypt (cost 4–14, with verify), Argon2id (configurable memory/time/parallelism, with verify), Scrypt, and PBKDF2 (5 digest choices, up to 10M iterations)
- **Compare** — paste two hashes for an exact match check with per-character diff positions
- **History** — last 30 operations, kept in `sessionStorage`
- **Export** — JSON, CSV, or TXT, plus one-click "copy all as JSON"
- **7 output encodings** — Hex, Base64, Base64URL, Bytes (hex+spaces), Binary (bit string), Uint8Array, Word Array (CryptoJS-style)
- **Dark / light theme** — persisted in `localStorage`
- **Keyboard shortcuts** — `Ctrl+1`–`6` to switch tabs, `?` for the shortcuts modal

## Supported Algorithms

### Cryptographic Hashes (32)

| Family | Algorithms | Engine |
|---|---|---|
| MD | MD5 | Node `crypto` |
| SHA-1 | SHA-1 | Node `crypto` |
| SHA-2 | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256 | Node `crypto` |
| SHA-3 / SHAKE | SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256 | `js-sha3` |
| Keccak | Keccak-224, Keccak-256 *(Ethereum padding)*, Keccak-384, Keccak-512 | `js-sha3` |
| BLAKE2 | BLAKE2b-512, BLAKE2s-256 | Node `crypto` |
| BLAKE3 | BLAKE3-256, BLAKE3 XOF (512-bit) | `@noble/hashes` |
| RIPEMD | RIPEMD-160 | Node `crypto` |
| Whirlpool | Whirlpool *(if OpenSSL build supports it)* | Node `crypto` |
| NIST SP 800-185 | KangarooTwelve, cSHAKE-128, cSHAKE-256, TupleHash128, TupleHash256, ParallelHash128, ParallelHash256 | `@noble/hashes` |

### Non-Cryptographic / Checksums (19)

| Family | Algorithms |
|---|---|
| CRC | CRC-8, CRC-16/ARC, CRC-16/CCITT, CRC-32, CRC-32C |
| Adler | Adler-32 |
| FNV | FNV-1-32, FNV-1a-32, FNV-1-64, FNV-1a-64 |
| MurmurHash3 | MurmurHash3-32, MurmurHash3-128 |
| xxHash | xxHash-32, xxHash-64 |
| SipHash | SipHash-2-4 |
| CityHash | CityHash-32, CityHash-64 |
| Other | DJB2-32, DJB2-64, SDBM |

All checksum/non-crypto algorithms are implemented as dependency-free pure JavaScript (`utils/non-crypto.js`) — no external library is used for CRC, FNV, Murmur, xxHash, SipHash, or CityHash.

### HMAC — Keyed Hashing (15)

HMAC over MD5, SHA-1, SHA-224/256/384/512, SHA-512/224, SHA-512/256, BLAKE2b-512, BLAKE2s-256, RIPEMD-160, and Whirlpool (12 standard, via Node `crypto`), plus HMAC-SHA3-256, HMAC-SHA3-512, and HMAC-BLAKE2b (3 extended, via `@noble/hashes`).

### Password / Key Derivation (4)

| Algorithm | Notes |
|---|---|
| Bcrypt | Cost factor 4–14, salt embedded, includes verify |
| Argon2id | Configurable memory cost, time cost, parallelism, output length, includes verify |
| Scrypt | Configurable N/r/p cost parameters and key length |
| PBKDF2 | NIST SP 800-132, configurable salt, iterations (up to 10M), key length, and digest (SHA-1/224/256/384/512) |

## Tech Stack

**Backend** — Node.js, Express, `body-parser`, `cors`, `multer` (file uploads), `bcryptjs`, `@node-rs/argon2` (prebuilt native bindings, no compiler needed), `js-sha3`, `@noble/hashes` (BLAKE3 + NIST SP 800-185 + extended HMAC).

**Frontend** — Vanilla HTML/CSS/JS. No framework, no build step, no CDN scripts — everything is served from `/public`.

## Project Structure

```
hash-generator/
├── server.js               # Express entry point, auto port-fallback, SPA catch-all
├── routes/
│   ├── hash.js              # /api/hash/* endpoints
│   └── file.js               # /api/file/* endpoints (multer upload + verify)
├── utils/
│   ├── constants.js         # Algorithm registry & category metadata
│   ├── hashers.js            # Hash engine: crypto / sha3 / noble / non-crypto dispatch
│   └── non-crypto.js         # Pure-JS: CRC, Adler, FNV, Murmur, xxHash, SipHash, CityHash, DJB2, SDBM
└── public/
    ├── index.html             # SPA shell (6 tabs)
    ├── css/styles.css          # Design system (dark + light theme)
    └── js/
        ├── api.js              # Fetch-based API client
        ├── ui.js                # Toast, Clipboard, Exporter, History renderer
        └── app.js               # Tab logic, state, event wiring
```

## Getting Started

```bash
# 1. Install dependencies
npm install

# 2. Start the server
npm start           # production
npm run dev         # development (nodemon, auto-restart)
```

The server runs at **http://localhost:3000** by default. If that port is busy, it automatically falls back to the next free port (3001, 3002, …) and prints the URL it bound to. Set `PORT=<port>` to choose a starting port explicitly.

## API Reference

| Method | Endpoint | Body | Description |
|---|---|---|---|
| GET | `/api/ping` | — | Health check |
| GET | `/api/hash/algorithms` | — | List all hash algorithms with availability flags |
| POST | `/api/hash/text` | `{text, algorithms?, encoding?, uppercase?}` | Hash text against one, many, or all algorithms |
| POST | `/api/hash/hmac` | `{text, key, algorithms?, encoding?, uppercase?}` | Compute HMAC(s) |
| POST | `/api/hash/bcrypt` | `{text, rounds?}` | Bcrypt hash (rounds clamped 4–14) |
| POST | `/api/hash/bcrypt-verify` | `{text, hash}` | Verify a Bcrypt hash |
| POST | `/api/hash/argon2` | `{text, memoryCost?, timeCost?, parallelism?, outputLen?}` | Argon2id hash |
| POST | `/api/hash/argon2-verify` | `{text, hash}` | Verify an Argon2id hash |
| POST | `/api/hash/scrypt` | `{text, salt?, N?, r?, p?, keylen?}` | Scrypt key derivation |
| POST | `/api/hash/pbkdf2` | `{text, salt?, iterations?, keylen?, digest?}` | PBKDF2 key derivation |
| GET | `/api/hash/pbkdf2-options` | — | List available PBKDF2 digests |
| POST | `/api/file/hash` | `multipart: {file, algorithms?, encoding?, uppercase?}` | Hash an uploaded file (≤500 MB) |
| POST | `/api/file/verify` | `{computedHash, expectedHash}` | Compare two hashes, case-insensitive, with diff positions |

All responses are JSON with a `success` boolean; failures return `{success: false, error}` with an appropriate HTTP status.

## Encoding Formats

Every hash/HMAC/file endpoint accepts an `encoding` field: `hex` (default), `base64`, `base64url`, `bytes` (space-separated hex pairs), `binary` (space-separated bit strings), `uint8array`, or `wordarray` (CryptoJS-style `{words, sigBytes}` object). An `uppercase` flag applies to `hex`/`bytes`/`binary` output.

## Keyboard Shortcuts

`Ctrl+1` Text · `Ctrl+2` File · `Ctrl+3` HMAC · `Ctrl+4` Password KDF · `Ctrl+5` Compare · `Ctrl+6` History · `?` Shortcuts help

## Security Notes

MD5, SHA-1, and most checksum/non-crypto algorithms (CRC, FNV, Murmur, xxHash, SipHash, CityHash, DJB2, SDBM) are included for compatibility, integrity-checking, and educational purposes — they are **not** collision-resistant and should not be relied on for security-sensitive use. For password storage, prefer Argon2id or Bcrypt over PBKDF2/Scrypt where possible, and never reuse salts across users.

## License

MIT