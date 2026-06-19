'use strict';
/* global fetch, FormData */

const API = {
  base: window.location.origin,

  async _post(endpoint, body) {
    const res = await fetch(`${this.base}${endpoint}`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(body)
    });
    const data = await res.json();
    if (!data.success) throw new Error(data.error || 'Unknown server error');
    return data;
  },

  // ── Algorithm list ──────────────────────────────────────────────────────────
  async getAlgorithms() {
    const res  = await fetch(`${this.base}/api/hash/algorithms`);
    const data = await res.json();
    if (!data.success) throw new Error(data.error);
    return data.algorithms;
  },

  // ── Text hash ───────────────────────────────────────────────────────────────
  async hashText(text, algorithms, encoding = 'hex', uppercase = false) {
    return this._post('/api/hash/text', { text, algorithms, encoding, uppercase });
  },

  // ── HMAC ────────────────────────────────────────────────────────────────────
  async computeHMAC(text, key, algorithms, encoding = 'hex', uppercase = false) {
    return this._post('/api/hash/hmac', { text, key, algorithms, encoding, uppercase });
  },

  // ── Bcrypt ──────────────────────────────────────────────────────────────────
  async bcryptHash(text, rounds = 10) {
    return this._post('/api/hash/bcrypt', { text, rounds });
  },
  async bcryptVerify(text, hash) {
    return this._post('/api/hash/bcrypt-verify', { text, hash });
  },

  // ── PBKDF2 ──────────────────────────────────────────────────────────────────
  async pbkdf2(text, salt, iterations, keylen, digest) {
    return this._post('/api/hash/pbkdf2', { text, salt, iterations, keylen, digest });
  },

  // ── File hash (multipart) ───────────────────────────────────────────────────
  async hashFile(file, algorithms, encoding = 'hex', uppercase = false) {
    const form = new FormData();
    form.append('file', file);
    if (algorithms && algorithms !== 'all') {
      form.append('algorithms', JSON.stringify(algorithms));
    }
    form.append('encoding', encoding);
    form.append('uppercase', String(uppercase));

    const res  = await fetch(`${this.base}/api/file/hash`, { method: 'POST', body: form });
    const data = await res.json();
    if (!data.success) throw new Error(data.error || 'File hash failed');
    return data;
  },

  // ── Hash verification ───────────────────────────────────────────────────────
  async verifyHash(computedHash, expectedHash) {
    return this._post('/api/file/verify', { computedHash, expectedHash });
  }
};

window.API = API;
