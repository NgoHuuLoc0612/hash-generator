'use strict';

const express = require('express');
const router  = express.Router();
const {
  hashText, computeHMAC, computeBcrypt, verifyBcrypt,
  computeArgon2, verifyArgon2, computeScrypt, computePBKDF2,
  listAlgorithms, PBKDF2_DIGESTS
} = require('../utils/hashers');

router.get('/algorithms', (_req, res) => {
  try { res.json({ success: true, algorithms: listAlgorithms() }); }
  catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/text', (req, res) => {
  try {
    const { text, algorithms, encoding = 'hex', uppercase = false } = req.body;
    if (text === undefined || text === null) return res.status(400).json({ success: false, error: '"text" is required.' });
    const results = hashText(String(text), algorithms || 'all', encoding, Boolean(uppercase));
    res.json({ success: true, results, inputLength: Buffer.byteLength(String(text), 'utf8'), timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/hmac', (req, res) => {
  try {
    const { text, key, algorithms, encoding = 'hex', uppercase = false } = req.body;
    if (text === undefined) return res.status(400).json({ success: false, error: '"text" is required.' });
    if (!key) return res.status(400).json({ success: false, error: '"key" is required.' });
    const results = computeHMAC(String(text), String(key), algorithms || 'all', encoding, Boolean(uppercase));
    res.json({ success: true, results, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/bcrypt', async (req, res) => {
  try {
    const { text, rounds = 10 } = req.body;
    if (!text) return res.status(400).json({ success: false, error: '"text" is required.' });
    const r = Math.min(Math.max(parseInt(rounds, 10) || 10, 4), 14);
    const result = await computeBcrypt(String(text), r);
    res.json({ success: true, ...result, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/bcrypt-verify', async (req, res) => {
  try {
    const { text, hash } = req.body;
    if (!text || !hash) return res.status(400).json({ success: false, error: '"text" and "hash" are required.' });
    const isValid = await verifyBcrypt(String(text), String(hash));
    res.json({ success: true, isValid, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/argon2', async (req, res) => {
  try {
    const { text, memoryCost = 65536, timeCost = 3, parallelism = 4, outputLen = 32 } = req.body;
    if (!text) return res.status(400).json({ success: false, error: '"text" is required.' });
    const mc = Math.min(Math.max(parseInt(memoryCost, 10) || 65536, 1024), 1048576);
    const tc = Math.min(Math.max(parseInt(timeCost, 10) || 3, 1), 10);
    const pp = Math.min(Math.max(parseInt(parallelism, 10) || 4, 1), 16);
    const ol = Math.min(Math.max(parseInt(outputLen, 10) || 32, 16), 64);
    const hash = await computeArgon2(String(text), { memoryCost: mc, timeCost: tc, parallelism: pp, outputLen: ol });
    res.json({ success: true, hash, memoryCost: mc, timeCost: tc, parallelism: pp, outputLen: ol, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/argon2-verify', async (req, res) => {
  try {
    const { text, hash } = req.body;
    if (!text || !hash) return res.status(400).json({ success: false, error: '"text" and "hash" are required.' });
    const isValid = await verifyArgon2(String(text), String(hash));
    res.json({ success: true, isValid, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/scrypt', async (req, res) => {
  try {
    const { text, salt = 'hashgenpro-salt', N = 16384, r = 8, p = 1, keylen = 64 } = req.body;
    if (!text) return res.status(400).json({ success: false, error: '"text" is required.' });
    const Nv = Math.min(Math.max(parseInt(N, 10) || 16384, 1024), 1048576);
    const kl = Math.min(Math.max(parseInt(keylen, 10) || 64, 16), 512);
    const hash = await computeScrypt(String(text), String(salt), Nv, parseInt(r,10)||8, parseInt(p,10)||1, kl);
    res.json({ success: true, hash, salt, N: Nv, r: parseInt(r,10)||8, p: parseInt(p,10)||1, keylen: kl, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.post('/pbkdf2', async (req, res) => {
  try {
    const { text, salt = 'hashgenpro-salt', iterations = 100000, keylen = 64, digest = 'sha256' } = req.body;
    if (!text) return res.status(400).json({ success: false, error: '"text" is required.' });
    const iter = Math.min(Math.max(parseInt(iterations, 10) || 100000, 1000), 10_000_000);
    const klen = Math.min(Math.max(parseInt(keylen, 10) || 64, 16), 512);
    const hash = await computePBKDF2(String(text), String(salt), iter, klen, digest);
    res.json({ success: true, hash, salt, iterations: iter, keylen: klen, digest, timestamp: new Date().toISOString() });
  } catch (e) { res.status(500).json({ success: false, error: e.message }); }
});

router.get('/pbkdf2-options', (_req, res) => res.json({ success: true, digests: PBKDF2_DIGESTS }));

module.exports = router;
