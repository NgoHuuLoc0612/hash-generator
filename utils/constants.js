'use strict';

const ALGORITHMS = [
  // ── MD ─────────────────────────────────────────────────────────────────────
  { id: 'md5',           name: 'MD5',           category: 'md',      engine: 'crypto',    cryptoName: 'md5',         bits: 128, hmacCapable: true,  description: '128-bit legacy, not collision-resistant' },

  // ── SHA-1 ──────────────────────────────────────────────────────────────────
  { id: 'sha1',          name: 'SHA-1',         category: 'sha1',    engine: 'crypto',    cryptoName: 'sha1',        bits: 160, hmacCapable: true,  description: '160-bit, broken for collision resistance' },

  // ── SHA-2 ──────────────────────────────────────────────────────────────────
  { id: 'sha224',        name: 'SHA-224',       category: 'sha2',    engine: 'crypto',    cryptoName: 'sha224',      bits: 224, hmacCapable: true,  description: 'SHA-2 truncated to 224 bits' },
  { id: 'sha256',        name: 'SHA-256',       category: 'sha2',    engine: 'crypto',    cryptoName: 'sha256',      bits: 256, hmacCapable: true,  description: 'Most widely used SHA-2 variant' },
  { id: 'sha384',        name: 'SHA-384',       category: 'sha2',    engine: 'crypto',    cryptoName: 'sha384',      bits: 384, hmacCapable: true,  description: 'SHA-2 truncated from 512-bit state' },
  { id: 'sha512',        name: 'SHA-512',       category: 'sha2',    engine: 'crypto',    cryptoName: 'sha512',      bits: 512, hmacCapable: true,  description: '512-bit SHA-2, highest security' },
  { id: 'sha512_224',    name: 'SHA-512/224',   category: 'sha2',    engine: 'crypto',    cryptoName: 'sha512-224',  bits: 224, hmacCapable: true,  description: 'SHA-512 with 224-bit truncation' },
  { id: 'sha512_256',    name: 'SHA-512/256',   category: 'sha2',    engine: 'crypto',    cryptoName: 'sha512-256',  bits: 256, hmacCapable: true,  description: 'SHA-512 with 256-bit truncation' },

  // ── SHA-3 / SHAKE ──────────────────────────────────────────────────────────
  { id: 'sha3_224',      name: 'SHA3-224',      category: 'sha3',    engine: 'sha3',      bits: 224, hmacCapable: false, description: 'NIST SHA-3, 224-bit' },
  { id: 'sha3_256',      name: 'SHA3-256',      category: 'sha3',    engine: 'sha3',      bits: 256, hmacCapable: false, description: 'NIST SHA-3, 256-bit' },
  { id: 'sha3_384',      name: 'SHA3-384',      category: 'sha3',    engine: 'sha3',      bits: 384, hmacCapable: false, description: 'NIST SHA-3, 384-bit' },
  { id: 'sha3_512',      name: 'SHA3-512',      category: 'sha3',    engine: 'sha3',      bits: 512, hmacCapable: false, description: 'NIST SHA-3, 512-bit' },
  { id: 'shake128',      name: 'SHAKE-128',     category: 'sha3',    engine: 'sha3',      bits: 256, hmacCapable: false, description: 'XOF, 256-bit default output' },
  { id: 'shake256',      name: 'SHAKE-256',     category: 'sha3',    engine: 'sha3',      bits: 512, hmacCapable: false, description: 'XOF, 512-bit default output' },

  // ── Keccak ─────────────────────────────────────────────────────────────────
  { id: 'keccak224',     name: 'Keccak-224',    category: 'keccak',  engine: 'sha3',      bits: 224, hmacCapable: false, description: 'Original Keccak (pre-NIST), 224-bit' },
  { id: 'keccak256',     name: 'Keccak-256',    category: 'keccak',  engine: 'sha3',      bits: 256, hmacCapable: false, description: 'Used in Ethereum — original Keccak padding' },
  { id: 'keccak384',     name: 'Keccak-384',    category: 'keccak',  engine: 'sha3',      bits: 384, hmacCapable: false, description: 'Original Keccak, 384-bit' },
  { id: 'keccak512',     name: 'Keccak-512',    category: 'keccak',  engine: 'sha3',      bits: 512, hmacCapable: false, description: 'Original Keccak, 512-bit' },

  // ── BLAKE2 ─────────────────────────────────────────────────────────────────
  { id: 'blake2b512',    name: 'BLAKE2b-512',   category: 'blake',   engine: 'crypto',    cryptoName: 'blake2b512',  bits: 512, hmacCapable: true,  description: 'BLAKE2b optimised for 64-bit platforms' },
  { id: 'blake2s256',    name: 'BLAKE2s-256',   category: 'blake',   engine: 'crypto',    cryptoName: 'blake2s256',  bits: 256, hmacCapable: true,  description: 'BLAKE2s optimised for 32-bit platforms' },

  // ── BLAKE3 ─────────────────────────────────────────────────────────────────
  { id: 'blake3_256',    name: 'BLAKE3-256',    category: 'blake3',  engine: 'noble',     nobleFunc: 'blake3_256',   bits: 256, hmacCapable: false, description: 'BLAKE3 256-bit — fast, secure, parallel' },
  { id: 'blake3_xof',    name: 'BLAKE3 XOF',    category: 'blake3',  engine: 'noble',     nobleFunc: 'blake3_xof',   bits: 512, hmacCapable: false, description: 'BLAKE3 extended output — 512-bit default' },

  // ── RIPEMD ─────────────────────────────────────────────────────────────────
  { id: 'ripemd160',     name: 'RIPEMD-160',    category: 'ripemd',  engine: 'crypto',    cryptoName: 'ripemd160',   bits: 160, hmacCapable: true,  description: 'Bitcoin key hashing — 160-bit' },

  // ── Whirlpool ──────────────────────────────────────────────────────────────
  { id: 'whirlpool',     name: 'Whirlpool',     category: 'other-crypto', engine: 'crypto', cryptoName: 'whirlpool', bits: 512, hmacCapable: true, optional: true, description: '512-bit (requires OpenSSL Whirlpool support)' },

  // ── NIST SP 800-185 ────────────────────────────────────────────────────────
  { id: 'k12',           name: 'KangarooTwelve',category: 'sp800',   engine: 'noble',     nobleFunc: 'k12',          bits: 256, hmacCapable: false, description: 'K12 — faster SHA-3 with tree hashing (256-bit)' },
  { id: 'cshake128',     name: 'cSHAKE-128',    category: 'sp800',   engine: 'noble',     nobleFunc: 'cshake128',    bits: 256, hmacCapable: false, description: 'Customizable SHAKE-128 (NIST SP 800-185)' },
  { id: 'cshake256',     name: 'cSHAKE-256',    category: 'sp800',   engine: 'noble',     nobleFunc: 'cshake256',    bits: 512, hmacCapable: false, description: 'Customizable SHAKE-256 (NIST SP 800-185)' },
  { id: 'tuplehash128',  name: 'TupleHash128',  category: 'sp800',   engine: 'noble',     nobleFunc: 'tuplehash128', bits: 256, hmacCapable: false, description: 'Unambiguous tuple encoding hash (NIST SP 800-185)' },
  { id: 'tuplehash256',  name: 'TupleHash256',  category: 'sp800',   engine: 'noble',     nobleFunc: 'tuplehash256', bits: 512, hmacCapable: false, description: 'Unambiguous tuple encoding hash, 512-bit' },
  { id: 'parallelhash128', name: 'ParallelHash128', category: 'sp800', engine: 'noble',   nobleFunc: 'parallelhash128', bits: 256, hmacCapable: false, description: 'Parallel tree hash 128-bit (NIST SP 800-185)' },
  { id: 'parallelhash256', name: 'ParallelHash256', category: 'sp800', engine: 'noble',   nobleFunc: 'parallelhash256', bits: 512, hmacCapable: false, description: 'Parallel tree hash 256-bit (NIST SP 800-185)' },

  // ── Non-Crypto / Checksums ─────────────────────────────────────────────────
  { id: 'crc8',          name: 'CRC-8',         category: 'checksum', engine: 'noncrypto', bits: 8,   hmacCapable: false, description: 'CRC-8 checksum (poly 0x07)' },
  { id: 'crc16',         name: 'CRC-16/ARC',    category: 'checksum', engine: 'noncrypto', bits: 16,  hmacCapable: false, description: 'CRC-16 IBM variant (poly 0x8005)' },
  { id: 'crc16ccitt',    name: 'CRC-16/CCITT',  category: 'checksum', engine: 'noncrypto', bits: 16,  hmacCapable: false, description: 'CRC-16 CCITT (poly 0x1021)' },
  { id: 'crc32',         name: 'CRC-32',        category: 'checksum', engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Standard CRC-32 (Ethernet/ZIP, poly 0xEDB88320)' },
  { id: 'crc32c',        name: 'CRC-32C',       category: 'checksum', engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Castagnoli CRC-32C (iSCSI, poly 0x82F63B78)' },
  { id: 'adler32',       name: 'Adler-32',      category: 'checksum', engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Faster than CRC-32, used in zlib/PNG' },

  // ── FNV ────────────────────────────────────────────────────────────────────
  { id: 'fnv1_32',       name: 'FNV-1-32',      category: 'fnv',     engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Fowler-Noll-Vo 32-bit (multiply-then-XOR)' },
  { id: 'fnv1a_32',      name: 'FNV-1a-32',     category: 'fnv',     engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'FNV-1a 32-bit (XOR-then-multiply)' },
  { id: 'fnv1_64',       name: 'FNV-1-64',      category: 'fnv',     engine: 'noncrypto', bits: 64,  hmacCapable: false, description: 'Fowler-Noll-Vo 64-bit (multiply-then-XOR)' },
  { id: 'fnv1a_64',      name: 'FNV-1a-64',     category: 'fnv',     engine: 'noncrypto', bits: 64,  hmacCapable: false, description: 'FNV-1a 64-bit (XOR-then-multiply)' },

  // ── MurmurHash ─────────────────────────────────────────────────────────────
  { id: 'murmur3_32',    name: 'MurmurHash3-32',  category: 'murmur', engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'MurmurHash3 x86-32, seed=0' },
  { id: 'murmur3_128',   name: 'MurmurHash3-128', category: 'murmur', engine: 'noncrypto', bits: 128, hmacCapable: false, description: 'MurmurHash3 x64-128, seed=0' },

  // ── xxHash ─────────────────────────────────────────────────────────────────
  { id: 'xxhash32',      name: 'xxHash-32',     category: 'xxhash',  engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Extremely fast 32-bit hash, seed=0' },
  { id: 'xxhash64',      name: 'xxHash-64',     category: 'xxhash',  engine: 'noncrypto', bits: 64,  hmacCapable: false, description: 'Extremely fast 64-bit hash, seed=0' },

  // ── SipHash ────────────────────────────────────────────────────────────────
  { id: 'siphash24',     name: 'SipHash-2-4',   category: 'siphash', engine: 'noncrypto', bits: 64,  hmacCapable: false, description: 'SipHash PRF (2 compression rounds, 4 finalization, zero key)' },

  // ── CityHash ───────────────────────────────────────────────────────────────
  { id: 'cityhash32',    name: 'CityHash-32',   category: 'city',    engine: 'noncrypto', bits: 32,  hmacCapable: false, description: 'Google CityHash 32-bit' },
  { id: 'cityhash64',    name: 'CityHash-64',   category: 'city',    engine: 'noncrypto', bits: 64,  hmacCapable: false, description: 'Google CityHash 64-bit' },

  // ── Other Non-Crypto ────────────────────────────────────────────────────────
  { id: 'djb2_32',       name: 'DJB2-32',       category: 'other-noncrypto', engine: 'noncrypto', bits: 32, hmacCapable: false, description: 'Daniel J. Bernstein hash (hash*33+c), 32-bit' },
  { id: 'djb2_64',       name: 'DJB2-64',       category: 'other-noncrypto', engine: 'noncrypto', bits: 64, hmacCapable: false, description: 'Daniel J. Bernstein hash (hash*33+c), 64-bit' },
  { id: 'sdbm',          name: 'SDBM',          category: 'other-noncrypto', engine: 'noncrypto', bits: 32, hmacCapable: false, description: 'SDBM hash (hash*65599+c), used in gawk' },
];

// ── Category metadata ──────────────────────────────────────────────────────────
const CATEGORIES = {
  md:              { label: 'MD',               type: 'crypto'     },
  sha1:            { label: 'SHA-1',            type: 'crypto'     },
  sha2:            { label: 'SHA-2',            type: 'crypto'     },
  sha3:            { label: 'SHA-3 / SHAKE',    type: 'crypto'     },
  keccak:          { label: 'Keccak',           type: 'crypto'     },
  blake:           { label: 'BLAKE2',           type: 'crypto'     },
  blake3:          { label: 'BLAKE3',           type: 'crypto'     },
  ripemd:          { label: 'RIPEMD',           type: 'crypto'     },
  sp800:           { label: 'NIST SP 800-185',  type: 'crypto'     },
  'other-crypto':  { label: 'Other Crypto',     type: 'crypto'     },
  checksum:        { label: 'Checksums',        type: 'noncrypto'  },
  fnv:             { label: 'FNV',              type: 'noncrypto'  },
  murmur:          { label: 'MurmurHash',       type: 'noncrypto'  },
  xxhash:          { label: 'xxHash',           type: 'noncrypto'  },
  siphash:         { label: 'SipHash',          type: 'noncrypto'  },
  city:            { label: 'CityHash',         type: 'noncrypto'  },
  'other-noncrypto': { label: 'Other',          type: 'noncrypto'  },
};

// ── Standard HMAC (derived from crypto-engine algorithms) ─────────────────────
const HMAC_ALGORITHMS = ALGORITHMS
  .filter(a => a.hmacCapable && a.engine === 'crypto')
  .map(a => ({ ...a, id: `hmac_${a.id}`, name: `HMAC-${a.name}`, category: 'hmac' }));

// ── Extended HMAC (SHA-3 and BLAKE via @noble/hashes) ────────────────────────
const EXTENDED_HMAC = [
  {
    id: 'hmac_sha3_256', name: 'HMAC-SHA3-256', category: 'hmac',
    engine: 'noble-hmac', nobleHash: 'sha3_256', bits: 256,
    description: 'HMAC using SHA3-256 as the underlying hash'
  },
  {
    id: 'hmac_sha3_512', name: 'HMAC-SHA3-512', category: 'hmac',
    engine: 'noble-hmac', nobleHash: 'sha3_512', bits: 512,
    description: 'HMAC using SHA3-512 as the underlying hash'
  },
  {
    id: 'hmac_blake2b', name: 'HMAC-BLAKE2b', category: 'hmac',
    engine: 'noble-hmac', nobleHash: 'blake2b', bits: 512,
    description: 'HMAC construction over BLAKE2b-512'
  },
];

const ALL_HMAC_ALGORITHMS = [...HMAC_ALGORITHMS, ...EXTENDED_HMAC];

const PBKDF2_DIGESTS = ['sha256', 'sha512', 'sha1', 'sha384', 'sha224'];

module.exports = { ALGORITHMS, CATEGORIES, HMAC_ALGORITHMS, EXTENDED_HMAC, ALL_HMAC_ALGORITHMS, PBKDF2_DIGESTS };
