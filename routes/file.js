'use strict';

const express = require('express');
const multer  = require('multer');
const path    = require('path');
const os      = require('os');
const fs      = require('fs');
const router  = express.Router();
const { hashBuffer } = require('../utils/hashers');

// ── Multer: store uploads in OS temp dir, limit 500 MB ───────────────────────
const storage = multer.diskStorage({
  destination: os.tmpdir(),
  filename: (_req, file, cb) => {
    const unique = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    cb(null, `hashgen-${unique}${path.extname(file.originalname)}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 500 * 1024 * 1024 } // 500 MB
});

// ─── POST /api/file/hash ─────────────────────────────────────────────────────
router.post('/hash', upload.single('file'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ success: false, error: 'No file uploaded.' });
  }

  const filePath  = req.file.path;
  const origName  = req.file.originalname;
  const fileSize  = req.file.size;
  const mimeType  = req.file.mimetype;

  let   algorithms = req.body.algorithms;
  const encoding   = req.body.encoding  || 'hex';
  const uppercase  = req.body.uppercase === 'true';

  if (algorithms && typeof algorithms === 'string') {
    try { algorithms = JSON.parse(algorithms); } catch { algorithms = [algorithms]; }
  }

  try {
    const fileData = fs.readFileSync(filePath);
    const results  = hashBuffer(fileData, algorithms || 'all', encoding, uppercase);

    res.json({
      success:      true,
      filename:     origName,
      fileSize,
      mimeType,
      sizeFormatted: formatBytes(fileSize),
      results,
      timestamp:    new Date().toISOString()
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  } finally {
    fs.unlink(filePath, () => {}); // clean up temp file
  }
});

// ─── POST /api/file/verify ───────────────────────────────────────────────────
// Compare a computed hash against an expected hash (case-insensitive)
router.post('/verify', (req, res) => {
  try {
    const { computedHash, expectedHash } = req.body;
    if (!computedHash || !expectedHash)
      return res.status(400).json({
        success: false,
        error: 'Fields "computedHash" and "expectedHash" are required.'
      });

    const a = String(computedHash).trim().toLowerCase();
    const b = String(expectedHash).trim().toLowerCase();
    const match = (a === b);

    // Provide similarity score for partial mismatches
    let diffPositions = [];
    if (!match && a.length === b.length) {
      for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) diffPositions.push(i);
      }
    }

    res.json({ success: true, match, diffPositions, timestamp: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

function formatBytes(bytes) {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

module.exports = router;
