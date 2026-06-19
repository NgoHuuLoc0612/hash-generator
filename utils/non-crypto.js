'use strict';

// ─── CRC Tables ───────────────────────────────────────────────────────────────
let _crc8T = null, _crc16T = null, _crc16cT = null, _crc32T = null, _crc32cT = null;

function buildCRC8Table() {
  if (_crc8T) return _crc8T;
  _crc8T = new Uint8Array(256);
  for (let i = 0; i < 256; i++) { let c = i; for (let j = 0; j < 8; j++) c = (c & 0x80) ? (0x07 ^ (c << 1)) : (c << 1); _crc8T[i] = c & 0xFF; }
  return _crc8T;
}
function buildCRC16Table(poly) {
  const t = new Uint16Array(256);
  for (let i = 0; i < 256; i++) { let c = i; for (let j = 0; j < 8; j++) c = (c & 1) ? (poly ^ (c >>> 1)) : (c >>> 1); t[i] = c; }
  return t;
}
function buildCRC16CCITTTable() {
  if (_crc16cT) return _crc16cT;
  _crc16cT = new Uint16Array(256);
  for (let i = 0; i < 256; i++) { let c = i << 8; for (let j = 0; j < 8; j++) c = (c & 0x8000) ? (0x1021 ^ (c << 1)) : (c << 1); _crc16cT[i] = c & 0xFFFF; }
  return _crc16cT;
}
function buildCRC32Table(poly) {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) { let c = i; for (let j = 0; j < 8; j++) c = (c & 1) ? (poly ^ (c >>> 1)) : (c >>> 1); t[i] = c >>> 0; }
  return t;
}

const crc8       = b => { const t = buildCRC8Table(); let c = 0; for (const x of b) c = t[(c ^ x) & 0xFF]; return c.toString(16).padStart(2,'0'); };
const crc16      = b => { if (!_crc16T) _crc16T = buildCRC16Table(0xA001); let c = 0; for (const x of b) c = (_crc16T[(c ^ x) & 0xFF] ^ (c >>> 8)) & 0xFFFF; return c.toString(16).padStart(4,'0'); };
const crc16ccitt = b => { const t = buildCRC16CCITTTable(); let c = 0xFFFF; for (const x of b) c = ((c << 8) ^ t[((c >>> 8) ^ x) & 0xFF]) & 0xFFFF; return c.toString(16).padStart(4,'0'); };
const crc32      = b => { if (!_crc32T) _crc32T = buildCRC32Table(0xEDB88320); let c = 0xFFFFFFFF; for (const x of b) c = (_crc32T[(c ^ x) & 0xFF] ^ (c >>> 8)) >>> 0; return ((c ^ 0xFFFFFFFF) >>> 0).toString(16).padStart(8,'0'); };
const crc32c     = b => { if (!_crc32cT) _crc32cT = buildCRC32Table(0x82F63B78); let c = 0xFFFFFFFF; for (const x of b) c = (_crc32cT[(c ^ x) & 0xFF] ^ (c >>> 8)) >>> 0; return ((c ^ 0xFFFFFFFF) >>> 0).toString(16).padStart(8,'0'); };
const adler32    = b => { const M = 65521; let a = 1, bv = 0; for (const x of b) { a = (a + x) % M; bv = (bv + a) % M; } return ((bv * 65536 + a) >>> 0).toString(16).padStart(8,'0'); };

// ─── FNV ──────────────────────────────────────────────────────────────────────
const fnv1_32  = b => { let h = 0x811c9dc5; for (const x of b) { h = Math.imul(h, 0x01000193) >>> 0; h ^= x; h >>>= 0; } return (h >>> 0).toString(16).padStart(8,'0'); };
const fnv1a_32 = b => { let h = 0x811c9dc5; for (const x of b) { h ^= x; h = Math.imul(h, 0x01000193) >>> 0; } return (h >>> 0).toString(16).padStart(8,'0'); };
const fnv1_64  = b => { const P = 0x00000100000001b3n, M = 0xFFFFFFFFFFFFFFFFn; let h = 0xcbf29ce484222325n; for (const x of b) { h = (h * P) & M; h ^= BigInt(x); } return h.toString(16).padStart(16,'0'); };
const fnv1a_64 = b => { const P = 0x00000100000001b3n, M = 0xFFFFFFFFFFFFFFFFn; let h = 0xcbf29ce484222325n; for (const x of b) { h ^= BigInt(x); h = (h * P) & M; } return h.toString(16).padStart(16,'0'); };

// ─── MurmurHash3 ─────────────────────────────────────────────────────────────
function murmur3_32(buf, seed = 0) {
  const C1 = 0xcc9e2d51, C2 = 0x1b873593;
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const nblocks = Math.floor(data.length / 4);
  let h1 = seed >>> 0;
  for (let i = 0; i < nblocks; i++) {
    let k1 = data.readUInt32LE(i * 4);
    k1 = Math.imul(k1, C1) >>> 0; k1 = ((k1 << 15) | (k1 >>> 17)) >>> 0; k1 = Math.imul(k1, C2) >>> 0;
    h1 ^= k1; h1 = ((h1 << 13) | (h1 >>> 19)) >>> 0; h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }
  let k1 = 0; const tail = data.slice(nblocks * 4);
  switch (tail.length & 3) {
    case 3: k1 ^= tail[2] << 16; // falls through
    case 2: k1 ^= tail[1] << 8;  // falls through
    case 1: k1 ^= tail[0]; k1 = Math.imul(k1, C1) >>> 0; k1 = ((k1 << 15) | (k1 >>> 17)) >>> 0; k1 = Math.imul(k1, C2) >>> 0; h1 ^= k1;
  }
  h1 ^= data.length;
  h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b) >>> 0; h1 ^= h1 >>> 13; h1 = Math.imul(h1, 0xc2b2ae35) >>> 0; h1 ^= h1 >>> 16;
  return (h1 >>> 0).toString(16).padStart(8,'0');
}

function murmur3_128(buf, seed = 0) {
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = data.length, nblocks = Math.floor(len / 16);
  const MASK = 0xFFFFFFFFFFFFFFFFn, C1 = 0x87c37b91114253d5n, C2 = 0x4cf5ad432745937fn;
  const fmix64 = k => { k ^= k >> 33n; k = (k * 0xff51afd7ed558ccdn) & MASK; k ^= k >> 33n; k = (k * 0xc4ceb9fe1a85ec53n) & MASK; k ^= k >> 33n; return k; };
  const rotl64 = (x, r) => ((x << r) | (x >> (64n - r))) & MASK;
  let h1 = BigInt(seed), h2 = BigInt(seed);
  for (let i = 0; i < nblocks; i++) {
    const off = i * 16;
    let k1 = data.readBigUInt64LE(off), k2 = data.readBigUInt64LE(off + 8);
    k1 = (k1 * C1) & MASK; k1 = rotl64(k1, 31n); k1 = (k1 * C2) & MASK; h1 ^= k1;
    h1 = rotl64(h1, 27n); h1 = (h1 + h2) & MASK; h1 = ((h1 * 5n) + 0x52dce729n) & MASK;
    k2 = (k2 * C2) & MASK; k2 = rotl64(k2, 33n); k2 = (k2 * C1) & MASK; h2 ^= k2;
    h2 = rotl64(h2, 31n); h2 = (h2 + h1) & MASK; h2 = ((h2 * 5n) + 0x38495ab5n) & MASK;
  }
  const tail = data.slice(nblocks * 16); let k1 = 0n, k2 = 0n;
  switch (tail.length & 15) {
    case 15: k2 ^= BigInt(tail[14]) << 48n; // falls through
    case 14: k2 ^= BigInt(tail[13]) << 40n; // falls through
    case 13: k2 ^= BigInt(tail[12]) << 32n; // falls through
    case 12: k2 ^= BigInt(tail[11]) << 24n; // falls through
    case 11: k2 ^= BigInt(tail[10]) << 16n; // falls through
    case 10: k2 ^= BigInt(tail[9])  <<  8n; // falls through
    case  9: k2 ^= BigInt(tail[8]); k2 = (k2*C2)&MASK; k2=rotl64(k2,33n); k2=(k2*C1)&MASK; h2^=k2; // falls through
    case  8: k1 ^= BigInt(tail[7]) << 56n; // falls through
    case  7: k1 ^= BigInt(tail[6]) << 48n; // falls through
    case  6: k1 ^= BigInt(tail[5]) << 40n; // falls through
    case  5: k1 ^= BigInt(tail[4]) << 32n; // falls through
    case  4: k1 ^= BigInt(tail[3]) << 24n; // falls through
    case  3: k1 ^= BigInt(tail[2]) << 16n; // falls through
    case  2: k1 ^= BigInt(tail[1]) <<  8n; // falls through
    case  1: k1 ^= BigInt(tail[0]); k1=(k1*C1)&MASK; k1=rotl64(k1,31n); k1=(k1*C2)&MASK; h1^=k1;
  }
  h1 ^= BigInt(len); h2 ^= BigInt(len);
  h1 = (h1 + h2) & MASK; h2 = (h2 + h1) & MASK;
  h1 = fmix64(h1); h2 = fmix64(h2);
  h1 = (h1 + h2) & MASK; h2 = (h2 + h1) & MASK;
  return h1.toString(16).padStart(16,'0') + h2.toString(16).padStart(16,'0');
}

// ─── xxHash-32 ───────────────────────────────────────────────────────────────
function xxhash32(buf, seed = 0) {
  const P1=0x9e3779b1, P2=0x85ebca77, P3=0xc2b2ae3d, P4=0x27d4eb2f, P5=0x165667b1;
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = data.length; let pos = 0, h32;
  const rotl32 = (x, r) => (((x << r) | (x >>> (32 - r))) >>> 0);
  const round  = (acc, lane) => Math.imul(rotl32((Math.imul(acc, 0) + Math.imul(lane, P2)) >>> 0, 13), P1) >>> 0;
  if (len >= 16) {
    let v1=(seed+P1+P2)>>>0, v2=(seed+P2)>>>0, v3=seed>>>0, v4=(seed-P1)>>>0;
    while (pos <= len - 16) { v1=round(v1,data.readUInt32LE(pos)); pos+=4; v2=round(v2,data.readUInt32LE(pos)); pos+=4; v3=round(v3,data.readUInt32LE(pos)); pos+=4; v4=round(v4,data.readUInt32LE(pos)); pos+=4; }
    h32 = (rotl32(v1,1)+rotl32(v2,7)+rotl32(v3,12)+rotl32(v4,18)) >>> 0;
  } else { h32 = (seed + P5) >>> 0; }
  h32 = (h32 + len) >>> 0;
  while (pos <= len - 4) { h32 ^= Math.imul(data.readUInt32LE(pos), P3) >>> 0; h32 = (Math.imul(rotl32(h32, 17), P4)) >>> 0; pos += 4; }
  while (pos < len)      { h32 ^= Math.imul(data[pos], P5) >>> 0; h32 = (Math.imul(rotl32(h32, 11), P1)) >>> 0; pos++; }
  h32 ^= h32>>>15; h32=Math.imul(h32,P2)>>>0; h32^=h32>>>13; h32=Math.imul(h32,P3)>>>0; h32^=h32>>>16;
  return (h32 >>> 0).toString(16).padStart(8,'0');
}

// ─── xxHash-64 ───────────────────────────────────────────────────────────────
function xxhash64(buf, seed = 0n) {
  const MASK=0xFFFFFFFFFFFFFFFFn, P1=0x9e3779b185ebca87n, P2=0xc2b2ae3d27d4eb4fn, P3=0x165667b19e3779f9n, P4=0x85ebca77c2b2ae63n, P5=0x27d4eb2f165667c5n;
  const s = typeof seed === 'bigint' ? seed : BigInt(seed);
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = BigInt(data.length); let pos = 0; let h64;
  const rotl = (x,r) => ((x<<r)|(x>>(64n-r)))&MASK;
  const mul = (a,b) => BigInt.asUintN(64,a*b);
  const round = (acc,lane) => mul(rotl((mul(acc,0n)+mul(lane,P2))&MASK,31n),P1)&MASK;
  const mergeAcc = (h,acc) => mul((h^round(0n,acc))+P4*2n,P1)&MASK;
  if (Number(len) >= 32) {
    let v1=(s+P1+P2)&MASK, v2=(s+P2)&MASK, v3=s&MASK, v4=(s-P1+MASK+1n)&MASK;
    while (pos <= Number(len)-32) { v1=round(v1,data.readBigUInt64LE(pos)); pos+=8; v2=round(v2,data.readBigUInt64LE(pos)); pos+=8; v3=round(v3,data.readBigUInt64LE(pos)); pos+=8; v4=round(v4,data.readBigUInt64LE(pos)); pos+=8; }
    h64 = (rotl(v1,1n)+rotl(v2,7n)+rotl(v3,12n)+rotl(v4,18n))&MASK;
    h64=mergeAcc(h64,v1); h64=mergeAcc(h64,v2); h64=mergeAcc(h64,v3); h64=mergeAcc(h64,v4);
  } else { h64 = (s+P5)&MASK; }
  h64 = (h64+len)&MASK;
  while (pos <= Number(len)-8) { const lane=data.readBigUInt64LE(pos); h64=(mul(rotl(h64^round(0n,lane),27n),P1)+P4)&MASK; pos+=8; }
  while (pos <= Number(len)-4) { const lane=BigInt(data.readUInt32LE(pos)); h64=(mul(rotl(h64^mul(lane,P1),23n),P2)+P3)&MASK; pos+=4; }
  while (pos < Number(len)) { const lane=BigInt(data[pos]); h64=(mul(rotl(h64^mul(lane,P5),11n),P1))&MASK; pos++; }
  h64^=h64>>33n; h64=mul(h64,P2)&MASK; h64^=h64>>29n; h64=mul(h64,P3)&MASK; h64^=h64>>32n;
  return h64.toString(16).padStart(16,'0');
}

// ─── SipHash-2-4 (default key: 16 zero bytes) ────────────────────────────────
function siphash24(buf, key = Buffer.alloc(16, 0)) {
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const k = Buffer.isBuffer(key) ? key.slice(0, 16) : Buffer.from(key.toString().slice(0, 16).padEnd(16, '\0'));
  const MASK = 0xFFFFFFFFFFFFFFFFn;
  const k0 = k.readBigUInt64LE(0), k1 = k.readBigUInt64LE(8);
  const rotl = (x, r) => ((x << r) | (x >> (64n - r))) & MASK;
  const sipRound = (v0, v1, v2, v3) => {
    v0=(v0+v1)&MASK; v1=rotl(v1,13n); v1^=v0; v0=rotl(v0,32n);
    v2=(v2+v3)&MASK; v3=rotl(v3,16n); v3^=v2;
    v0=(v0+v3)&MASK; v3=rotl(v3,21n); v3^=v0;
    v2=(v2+v1)&MASK; v1=rotl(v1,17n); v1^=v2; v2=rotl(v2,32n);
    return [v0,v1,v2,v3];
  };
  let v0=k0^0x736f6d6570736575n, v1=k1^0x646f72616e646f6dn, v2=k0^0x6c7967656e657261n, v3=k1^0x7465646279746573n;
  const len = data.length, blocks = Math.floor(len / 8);
  for (let i = 0; i < blocks; i++) {
    const m = data.readBigUInt64LE(i * 8);
    v3 ^= m; [v0,v1,v2,v3] = sipRound(v0,v1,v2,v3); [v0,v1,v2,v3] = sipRound(v0,v1,v2,v3); v0 ^= m;
  }
  let last = BigInt(len & 0xff) << 56n;
  const tail = data.slice(blocks * 8);
  for (let i = 0; i < tail.length; i++) last |= BigInt(tail[i]) << BigInt(i * 8);
  v3 ^= last; [v0,v1,v2,v3] = sipRound(v0,v1,v2,v3); [v0,v1,v2,v3] = sipRound(v0,v1,v2,v3); v0 ^= last;
  v2 ^= 0xffn;
  for (let i = 0; i < 4; i++) [v0,v1,v2,v3] = sipRound(v0,v1,v2,v3);
  return ((v0^v1^v2^v3) & MASK).toString(16).padStart(16,'0');
}

// ─── CityHash-32 (Google CityHash, reference implementation) ─────────────────
function cityHash32(buf) {
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = data.length;
  const C1 = 0xcc9e2d51, C2 = 0x1b873593;
  const rotl32 = (v, n) => (((v << n) | (v >>> (32 - n))) >>> 0);
  const fetch32 = pos => data.readUInt32LE(pos);
  const mur = (a, h) => {
    a = Math.imul(a, C1) >>> 0; a = rotl32(a, 17); a = Math.imul(a, C2) >>> 0;
    h ^= a; h = rotl32(h, 19); return (Math.imul(h, 5) + 0xe6546b64) >>> 0;
  };
  const fmix = h => {
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b) >>> 0;
    h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35) >>> 0;
    return (h ^ (h >>> 16)) >>> 0;
  };
  if (len === 0) return '00000000';
  if (len <= 4) {
    let b = 0, c = 9;
    for (let i = 0; i < len; i++) { b = (Math.imul(b, C1) + (data[i] << 24 >> 24)) >>> 0; c ^= b; }
    return fmix(mur(b, mur(len, c))).toString(16).padStart(8, '0');
  }
  if (len <= 12) {
    const a = len, b = len * 5, c = 9, d = b;
    return fmix(mur(c, mur(fetch32(len - 4) + b, mur(fetch32(0) + a, d)))).toString(16).padStart(8, '0');
  }
  if (len <= 24) {
    const a = fetch32(Math.floor(len / 2) - 4);
    return fmix(mur(fetch32(len - 4), mur(fetch32(0), mur(fetch32(Math.floor(len / 2)), mur(fetch32(len - 8), mur(fetch32(4), mur(a, len))))))).toString(16).padStart(8, '0');
  }
  let h = len, g = (Math.imul(C1, len)) >>> 0, f = g;
  const a0 = Math.imul(rotl32(Math.imul(fetch32(len - 4), C1) >>> 0, 17), C2) >>> 0;
  const a1 = Math.imul(rotl32(Math.imul(fetch32(len - 8), C1) >>> 0, 17), C2) >>> 0;
  const a2 = Math.imul(rotl32(Math.imul(fetch32(len - 16), C1) >>> 0, 17), C2) >>> 0;
  const a3 = Math.imul(rotl32(Math.imul(fetch32(len - 12), C1) >>> 0, 17), C2) >>> 0;
  const a4 = Math.imul(rotl32(Math.imul(fetch32(len - 20), C1) >>> 0, 17), C2) >>> 0;
  h ^= a0; h = rotl32(h, 19); h = (Math.imul(h, 5) + 0xe6546b64) >>> 0;
  h ^= a2; h = rotl32(h, 19); h = (Math.imul(h, 5) + 0xe6546b64) >>> 0;
  g ^= a1; g = rotl32(g, 19); g = (Math.imul(g, 5) + 0xe6546b64) >>> 0;
  g ^= a3; g = rotl32(g, 19); g = (Math.imul(g, 5) + 0xe6546b64) >>> 0;
  f = (f + a4) >>> 0; f = rotl32(f, 19); f = (f + 113) >>> 0;
  let iters = Math.floor((len - 1) / 20), s = 0;
  do {
    const a = fetch32(s), b = fetch32(s + 4), c = fetch32(s + 8), d = fetch32(s + 12), e = fetch32(s + 16);
    h = (h + a) >>> 0; g = (g + b) >>> 0; f = (f + c) >>> 0;
    h = (mur(d, h) + e) >>> 0; g = (mur(c, g) + a) >>> 0;
    f = (mur(Math.imul(b, C1) >>> 0, f) + d) >>> 0; // b+e*c1 simplified
    f = (f + g) >>> 0; g = (f + g) >>> 0; s += 20;
  } while (--iters !== 0);
  g = Math.imul(rotl32(g, 11), C1) >>> 0; g = Math.imul(rotl32(g, 17), C1) >>> 0;
  f = Math.imul(rotl32(f, 11), C1) >>> 0; f = Math.imul(rotl32(f, 17), C1) >>> 0;
  h = rotl32((h + g) >>> 0, 19); h = (Math.imul(h, 5) + 0xe6546b64) >>> 0; h = Math.imul(rotl32(h, 17), C1) >>> 0;
  h = rotl32((h + f) >>> 0, 19); h = (Math.imul(h, 5) + 0xe6546b64) >>> 0; h = Math.imul(rotl32(h, 17), C1) >>> 0;
  return (h >>> 0).toString(16).padStart(8, '0');
}

// ─── CityHash-64 (Google CityHash reference) ─────────────────────────────────
function _cityHash64BigInt(buf) {
  const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const len = data.length;
  const MASK = 0xFFFFFFFFFFFFFFFFn;
  const K0 = 0xc3a5c85c97cb3127n, K1 = 0xb492b66fbe98f273n, K2 = 0x9ae16a3b2f90404fn, KMUL = 0x9ddfea08eb382d69n;
  const mul64 = (a, b) => BigInt.asUintN(64, a * b);
  const rotl64 = (x, r) => ((x << r) | (x >> (64n - r))) & MASK;
  const shiftMix = x => x ^ (x >> 47n);
  const f64 = pos => data.readBigUInt64LE(pos);
  const f32 = pos => BigInt(data.readUInt32LE(pos));
  const h16 = (u, v, m = KMUL) => {
    let a = (u ^ v) * m & MASK; a ^= a >> 47n; let b = (v ^ a) * m & MASK; b ^= b >> 47n; return b * m & MASK;
  };
  const weakHash32 = (w, x, y, z, a, b) => {
    a = (a + w) & MASK; b = rotl64((b + a + z) & MASK, 21n); const c = a; a = (a + x + y) & MASK; b = (b + rotl64(a, 44n)) & MASK; return [a + z, b + c];
  };
  if (len <= 16) {
    if (len >= 8) { const m = K2 + BigInt(len) * 2n, a = (f64(0) + K2) & MASK, b = f64(len - 8), c = mul64(rotl64(b, 37n), m) + a, d = mul64(rotl64(a, 25n) + b, m); return h16(c, d, m); }
    if (len >= 4) { const m = K2 + BigInt(len) * 2n; return h16(BigInt(len) + (f32(0) << 3n), f32(len - 4), m); }
    if (len > 0) { const a = BigInt(data[0]), b = BigInt(data[len >> 1]), c = BigInt(data[len - 1]), y = a + (b << 8n), z = BigInt(len) + (c << 2n); return shiftMix(mul64(y, K2) ^ mul64(z, K0)) * K2 & MASK; }
    return K2;
  }
  if (len <= 32) {
    const m = K2 + BigInt(len) * 2n, a = mul64(f64(0) + K2, m), b = f64(8), c = mul64(f64(len - 8), m), d = mul64(f64(len - 16), K2);
    return h16(rotl64(a + b, 43n) + rotl64(c, 30n) + d, a + rotl64(b + K2, 18n) + c, m);
  }
  if (len <= 64) {
    const m = K2 + BigInt(len) * 2n;
    const a = mul64(f64(0), K1), b = f64(8), c = mul64(f64(len - 8), m), d = mul64(f64(len - 16), K2);
    const y = rotl64(a + b, 43n) + rotl64(c, 30n) + d, z = h16(y, a + rotl64(b + K2, 18n) + c, m);
    const e = mul64(f64(16), m), ff = f64(24), g = mul64((y + f64(len - 32)) & MASK, m), hv = mul64((z + f64(len - 24)) & MASK, m);
    return h16(rotl64(e + ff, 43n) + rotl64(g, 30n) + hv, e + rotl64(ff + a, 18n) + g, m);
  }
  // len > 64
  const m = K2 + BigInt(len) * 2n;
  let x = f64(len - 40), y = (f64(len - 16) + f64(len - 56)) & MASK, z = h16(f64(len - 48) + BigInt(len), f64(len - 24));
  let [vf, vs] = weakHash32(f64(len - 64), f64(len - 56), f64(len - 48), f64(len - 40), BigInt(len), z);
  let [wf, ws] = weakHash32(f64(len - 32), f64(len - 24), y + K1, x);
  x = mul64(x + f64(0), K1);
  let pos = 0, remaining = (len - 1) & ~63;
  do {
    x = mul64(rotl64((x + y + vf + f64(pos + 8)) & MASK, 37n), K1);
    y = mul64(rotl64((y + vs + f64(pos + 48)) & MASK, 42n), K1);
    x ^= ws; y = (y + vf + f64(pos + 40)) & MASK; z = mul64(rotl64((z + wf) & MASK, 33n), K1);
    [vf, vs] = weakHash32(f64(pos), f64(pos + 8), f64(pos + 16), f64(pos + 24), mul64(vs, K1), x + wf);
    [wf, ws] = weakHash32(f64(pos + 32), f64(pos + 40), y + f64(pos + 16), z);
    [z, x] = [x, z]; pos += 64; remaining -= 64;
  } while (remaining !== 0);
  return h16(h16(vf, wf) + mul64(shiftMix(y), K1) + z, h16(vs, ws) + x);
}

function cityHash64(buf) {
  const result = _cityHash64BigInt(buf);
  // result is BigInt from h16 helper; convert to hex string
  const MASK16 = 0xFFFFFFFFFFFFFFFFn;
  const r = typeof result === 'bigint' ? result : BigInt('0x' + result);
  return (r & MASK16).toString(16).padStart(16, '0');
}

// ─── DJB2 / SDBM ─────────────────────────────────────────────────────────────
const djb2_32 = b => { let h = 5381; for (const x of b) h = (Math.imul(h, 33) ^ x) >>> 0; return (h >>> 0).toString(16).padStart(8,'0'); };
const djb2_64 = b => { const M=0xFFFFFFFFFFFFFFFFn; let h=5381n; for(const x of b) h=((h*33n)^BigInt(x))&M; return h.toString(16).padStart(16,'0'); };
const sdbm    = b => { let h = 0; for (const x of b) h = (x + Math.imul(h, 65599)) >>> 0; return (h >>> 0).toString(16).padStart(8,'0'); };

// ─── Dispatcher ───────────────────────────────────────────────────────────────
function computeNonCrypto(id, buf) {
  switch (id) {
    case 'crc8':         return crc8(buf);
    case 'crc16':        return crc16(buf);
    case 'crc16ccitt':   return crc16ccitt(buf);
    case 'crc32':        return crc32(buf);
    case 'crc32c':       return crc32c(buf);
    case 'adler32':      return adler32(buf);
    case 'fnv1_32':      return fnv1_32(buf);
    case 'fnv1a_32':     return fnv1a_32(buf);
    case 'fnv1_64':      return fnv1_64(buf);
    case 'fnv1a_64':     return fnv1a_64(buf);
    case 'murmur3_32':   return murmur3_32(buf);
    case 'murmur3_128':  return murmur3_128(buf);
    case 'xxhash32':     return xxhash32(buf);
    case 'xxhash64':     return xxhash64(buf);
    case 'siphash24':    return siphash24(buf);
    case 'cityhash32':   return cityHash32(buf);
    case 'cityhash64':   return cityHash64(buf);
    case 'djb2_32':      return djb2_32(buf);
    case 'djb2_64':      return djb2_64(buf);
    case 'sdbm':         return sdbm(buf);
    default:             throw new Error(`Unknown non-crypto algorithm: ${id}`);
  }
}

module.exports = { computeNonCrypto };
