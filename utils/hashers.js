'use strict';

const crypto  = require('crypto');
const sha3lib = require('js-sha3');
const bcrypt  = require('bcryptjs');
const { ALGORITHMS, ALL_HMAC_ALGORITHMS, PBKDF2_DIGESTS } = require('./constants');
const { computeNonCrypto } = require('./non-crypto');

// ── @noble/hashes (optional dep with graceful fallback) ──────────────────────
let nobleBlake3, nobleSha3Addons, nobleHmacFn, nobleBlake2b, nobleSha3;
try {
  nobleBlake3     = require('@noble/hashes/blake3');
  nobleSha3Addons = require('@noble/hashes/sha3-addons');
  nobleHmacFn     = require('@noble/hashes/hmac');
  nobleBlake2b    = require('@noble/hashes/blake2b');
  nobleSha3       = require('@noble/hashes/sha3');
} catch (e) {
  console.warn('[noble-hashes] Not loaded:', e.message);
}

// ── Argon2 (@node-rs/argon2 — prebuilt binaries, no compiler needed) ─────────
let argon2Lib = null;
try {
  argon2Lib = require('@node-rs/argon2');
} catch {
  /* Not installed — routes will return helpful error */
}

// ── Supported crypto hashes (OpenSSL) ────────────────────────────────────────
const SUPPORTED_CRYPTO = new Set(crypto.getHashes());

// ── Encodings ─────────────────────────────────────────────────────────────────
function encodeHash(hexStr, encoding, uppercase) {
  if (!hexStr) return hexStr;
  const bytes = Buffer.from(hexStr, 'hex');
  let result;

  switch (encoding) {
    case 'base64':
      result = bytes.toString('base64');
      break;
    case 'base64url':
      result = bytes.toString('base64url');
      break;
    case 'bytes':
      // hex with spaces: "2c f2 4d ba …"
      result = [...bytes].map(b => b.toString(16).padStart(2,'0')).join(' ');
      break;
    case 'binary':
      // binary string: "00101100 11110010 …"
      result = [...bytes].map(b => b.toString(2).padStart(8,'0')).join(' ');
      break;
    case 'uint8array':
      // "[44, 242, 77, 186, …]"
      result = '[' + [...bytes].join(', ') + ']';
      break;
    case 'wordarray': {
      // CryptoJS WordArray: { words:[0x...], sigBytes: n }
      const words = [];
      for (let i = 0; i < bytes.length; i += 4) {
        const w = bytes.readUInt32BE(Math.min(i, bytes.length - 4) === bytes.length - (bytes.length % 4 || 4) && i >= bytes.length - 4 ? bytes.length - 4 : i);
        words.push('0x' + (bytes.slice(i, i + 4).reduce((acc, b, idx) => acc + (b << (24 - idx * 8)), 0) >>> 0).toString(16).padStart(8, '0'));
      }
      result = `{words:[${words.join(',')}],sigBytes:${bytes.length}}`;
      break;
    }
    default:
      result = hexStr; // hex
  }

  // uppercase only makes sense for hex/bytes/binary
  if (uppercase && ['hex', 'bytes', 'binary'].includes(encoding)) result = result.toUpperCase();
  return result;
}

// ── Noble hash dispatch ───────────────────────────────────────────────────────
function computeNobleHex(func, buf) {
  if (!nobleBlake3 || !nobleSha3Addons) throw new Error('@noble/hashes not available');

  const to = u8 => Buffer.from(u8).toString('hex');
  const { blake3 }                                               = nobleBlake3;
  const { k12, cshake128, cshake256, tuplehash128, tuplehash256, parallelhash128, parallelhash256 } = nobleSha3Addons;

  switch (func) {
    case 'blake3_256':      return to(blake3(buf, { dkLen: 32 }));
    case 'blake3_xof':      return to(blake3(buf, { dkLen: 64 }));
    case 'k12':             return to(k12(buf, { dkLen: 32 }));
    case 'cshake128':       return to(cshake128(buf, { dkLen: 32 }));
    case 'cshake256':       return to(cshake256(buf, { dkLen: 64 }));
    case 'tuplehash128':    return to(tuplehash128([buf], { dkLen: 32 }));
    case 'tuplehash256':    return to(tuplehash256([buf], { dkLen: 64 }));
    case 'parallelhash128': return to(parallelhash128(buf, { dkLen: 32, blockLen: 8 }));
    case 'parallelhash256': return to(parallelhash256(buf, { dkLen: 64, blockLen: 8 }));
    default: throw new Error(`Unknown noble func: ${func}`);
  }
}

// ── Noble HMAC dispatch ───────────────────────────────────────────────────────
function computeNobleHMAC(nobleHash, buf, keyBuf) {
  if (!nobleHmacFn || !nobleSha3 || !nobleBlake2b) throw new Error('@noble/hashes not available');
  const { hmac } = nobleHmacFn;
  const hashFns = { sha3_256: nobleSha3.sha3_256, sha3_512: nobleSha3.sha3_512, blake2b: nobleBlake2b.blake2b };
  const fn = hashFns[nobleHash];
  if (!fn) throw new Error(`Unknown noble hash for HMAC: ${nobleHash}`);
  return Buffer.from(hmac(fn, keyBuf, buf)).toString('hex');
}

// ── Single hex computation ────────────────────────────────────────────────────
function computeSingleHex(algo, buf) {
  if (algo.engine === 'crypto') {
    if (!SUPPORTED_CRYPTO.has(algo.cryptoName)) return null;
    return crypto.createHash(algo.cryptoName).update(buf).digest('hex');
  }
  if (algo.engine === 'sha3') {
    switch (algo.id) {
      case 'sha3_224':  return sha3lib.sha3_224(buf);
      case 'sha3_256':  return sha3lib.sha3_256(buf);
      case 'sha3_384':  return sha3lib.sha3_384(buf);
      case 'sha3_512':  return sha3lib.sha3_512(buf);
      case 'shake128':  return sha3lib.shake128.create(256).update(buf).hex();
      case 'shake256':  return sha3lib.shake256.create(512).update(buf).hex();
      case 'keccak224': return sha3lib.keccak224(buf);
      case 'keccak256': return sha3lib.keccak256(buf);
      case 'keccak384': return sha3lib.keccak384(buf);
      case 'keccak512': return sha3lib.keccak512(buf);
      default:          throw new Error(`Unknown sha3 id: ${algo.id}`);
    }
  }
  if (algo.engine === 'noble') return computeNobleHex(algo.nobleFunc, buf);
  if (algo.engine === 'noncrypto') return computeNonCrypto(algo.id, buf);
  throw new Error(`Unknown engine: ${algo.engine}`);
}

// ── Hash text / buffer ────────────────────────────────────────────────────────
function hashText(text, algoIds, encoding = 'hex', uppercase = false) {
  return hashBuffer(Buffer.from(text, 'utf8'), algoIds, encoding, uppercase);
}

function hashBuffer(buf, algoIds, encoding = 'hex', uppercase = false) {
  const targets = resolveAlgos(algoIds);
  return targets.map(algo => {
    const t0 = process.hrtime.bigint();
    let hexVal = null, error = null;
    try {
      hexVal = computeSingleHex(algo, buf);
      if (hexVal === null) error = `${algo.cryptoName || algo.id} not supported by this OpenSSL build`;
    } catch (e) { error = e.message; }
    const elapsed = Number(process.hrtime.bigint() - t0) / 1e6;
    return {
      id: algo.id, name: algo.name, category: algo.category, bits: algo.bits, description: algo.description,
      hash: hexVal ? encodeHash(hexVal, encoding, uppercase) : null,
      hexLength: hexVal ? hexVal.length : null,
      encoding, error: error || undefined, timeMs: parseFloat(elapsed.toFixed(4))
    };
  });
}

// ── HMAC (all algorithms including extended) ──────────────────────────────────
function computeHMAC(text, key, algoIds, encoding = 'hex', uppercase = false) {
  const buf    = Buffer.from(text, 'utf8');
  const keyBuf = Buffer.from(key,  'utf8');
  const targets = algoIds === 'all'
    ? ALL_HMAC_ALGORITHMS
    : ALL_HMAC_ALGORITHMS.filter(a => algoIds.includes(a.id));

  return targets.map(algo => {
    const t0 = process.hrtime.bigint();
    let hexVal = null, error = null;
    try {
      if (algo.engine === 'crypto') {
        if (!SUPPORTED_CRYPTO.has(algo.cryptoName)) error = `${algo.cryptoName} not supported by OpenSSL`;
        else hexVal = crypto.createHmac(algo.cryptoName, keyBuf).update(buf).digest('hex');
      } else if (algo.engine === 'noble-hmac') {
        hexVal = computeNobleHMAC(algo.nobleHash, buf, keyBuf);
      }
    } catch (e) { error = e.message; }
    const elapsed = Number(process.hrtime.bigint() - t0) / 1e6;
    return {
      id: algo.id, name: algo.name, category: 'hmac', bits: algo.bits, description: algo.description,
      hash: hexVal ? encodeHash(hexVal, encoding, uppercase) : null,
      hexLength: hexVal ? hexVal.length : null,
      encoding, error: error || undefined, timeMs: parseFloat(elapsed.toFixed(4))
    };
  });
}

// ── Bcrypt ────────────────────────────────────────────────────────────────────
async function computeBcrypt(text, rounds = 10) {
  const salt = await bcrypt.genSalt(rounds);
  const hash = await bcrypt.hash(text, salt);
  return { hash, salt, rounds };
}
async function verifyBcrypt(text, hash) { return bcrypt.compare(text, hash); }

// ── Argon2id ──────────────────────────────────────────────────────────────────
async function computeArgon2(text, opts = {}) {
  if (!argon2Lib) throw new Error('Argon2 not available. Run: npm install @node-rs/argon2');
  const { memoryCost = 65536, timeCost = 3, parallelism = 4, outputLen = 32 } = opts;
  return argon2Lib.hash(text, {
    algorithm:   argon2Lib.Algorithm.Argon2id,
    memoryCost, timeCost, parallelism, outputLen
  });
}
async function verifyArgon2(text, hash) {
  if (!argon2Lib) throw new Error('Argon2 not available. Run: npm install @node-rs/argon2');
  return argon2Lib.verify(hash, text);
}

// ── Scrypt ────────────────────────────────────────────────────────────────────
function computeScrypt(text, salt = 'hashgenpro-salt', N = 16384, r = 8, p = 1, keylen = 64) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(Buffer.from(text, 'utf8'), Buffer.from(salt, 'utf8'), keylen, { N, r, p, maxmem: N * r * 128 * 2 },
      (err, key) => err ? reject(err) : resolve(key.toString('hex')));
  });
}

// ── PBKDF2 ────────────────────────────────────────────────────────────────────
function computePBKDF2(text, salt, iterations, keylen, digest) {
  if (!PBKDF2_DIGESTS.includes(digest)) throw new Error(`Unsupported digest: ${digest}`);
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(text, salt, iterations, keylen, digest, (err, key) => err ? reject(err) : resolve(key.toString('hex')));
  });
}

// ── Utilities ─────────────────────────────────────────────────────────────────
function resolveAlgos(algoIds) {
  if (algoIds === 'all' || !Array.isArray(algoIds) || algoIds.length === 0) return ALGORITHMS;
  const map = new Map(ALGORITHMS.map(a => [a.id, a]));
  return algoIds.map(id => map.get(id)).filter(Boolean);
}

function listAlgorithms() {
  return ALGORITHMS.map(a => ({
    ...a,
    available: a.engine === 'crypto'
      ? SUPPORTED_CRYPTO.has(a.cryptoName)
      : a.engine === 'noble'
        ? !!nobleBlake3
        : true
  }));
}

module.exports = {
  hashText, hashBuffer, computeHMAC,
  computeBcrypt, verifyBcrypt,
  computeArgon2, verifyArgon2,
  computeScrypt, computePBKDF2,
  listAlgorithms, PBKDF2_DIGESTS
};
