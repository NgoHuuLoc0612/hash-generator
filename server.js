'use strict';

const express    = require('express');
const bodyParser = require('body-parser');
const cors       = require('cors');
const path       = require('path');
const net        = require('net');

const hashRoutes = require('./routes/hash');
const fileRoutes = require('./routes/file');

const app           = express();
const PREFERRED_PORT = parseInt(process.env.PORT, 10) || 3000;

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── API Routes ───────────────────────────────────────────────────────────────
app.use('/api/hash', hashRoutes);
app.use('/api/file', fileRoutes);

// ─── Health check ─────────────────────────────────────────────────────────────
app.get('/api/ping', (_req, res) => res.json({ ok: true, ts: Date.now() }));

// ─── Catch-all: serve SPA ─────────────────────────────────────────────────────
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── Global error handler ────────────────────────────────────────────────────
app.use((err, _req, res, _next) => {
  console.error('[server error]', err);
  res.status(500).json({ success: false, error: err.message });
});

// ─── Find a free port, then start ────────────────────────────────────────────
function isPortFree(port) {
  return new Promise((resolve) => {
    const tester = net.createServer()
      .once('error', () => resolve(false))
      .once('listening', () => tester.close(() => resolve(true)))
      .listen(port, '127.0.0.1');
  });
}

async function findFreePort(start, maxTries = 10) {
  for (let i = 0; i < maxTries; i++) {
    const port = start + i;
    if (await isPortFree(port)) return port;
  }
  throw new Error(`No free port found in range ${start}–${start + maxTries - 1}`);
}

async function startServer() {
  let port;
  try {
    port = await findFreePort(PREFERRED_PORT);
  } catch (err) {
    console.error('\n  ✗ ' + err.message);
    console.error('  Set a different port:  PORT=4000 npm start\n');
    process.exit(1);
  }

  if (port !== PREFERRED_PORT) {
    console.log(`\n  ⚠  Port ${PREFERRED_PORT} is in use — switching to ${port}`);
  }

  app.listen(port, () => {
    console.log('\n  ╔══════════════════════════════════════════╗');
    console.log(`  ║  ⚡ HashGen Pro  →  http://localhost:${port}  ║`);
    console.log('  ╚══════════════════════════════════════════╝\n');
    console.log('  Press Ctrl+C to stop.\n');
  });
}

startServer();

module.exports = app;
