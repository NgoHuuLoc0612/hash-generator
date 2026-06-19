'use strict';
/* global document, navigator, URL, Blob */

// ─── Toast Notifications ──────────────────────────────────────────────────────
const Toast = {
  _container: null,

  _getContainer() {
    if (!this._container) {
      this._container = document.getElementById('toast-container');
    }
    return this._container;
  },

  show(message, type = 'info', duration = 3000) {
    const c   = this._getContainer();
    const el  = document.createElement('div');
    el.className = `toast toast--${type}`;
    const icons = { success: '✓', error: '✗', info: 'ℹ', warning: '⚠' };
    el.innerHTML = `<span class="toast__icon">${icons[type] || icons.info}</span><span class="toast__msg">${message}</span>`;
    c.appendChild(el);

    requestAnimationFrame(() => el.classList.add('toast--visible'));

    setTimeout(() => {
      el.classList.remove('toast--visible');
      el.addEventListener('transitionend', () => el.remove(), { once: true });
    }, duration);
  },

  success(msg, d) { this.show(msg, 'success', d); },
  error(msg, d)   { this.show(msg, 'error',   d || 5000); },
  info(msg, d)    { this.show(msg, 'info',    d); },
  warn(msg, d)    { this.show(msg, 'warning', d); }
};

// ─── Clipboard ────────────────────────────────────────────────────────────────
const Clipboard = {
  async copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fallback
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    }
  }
};

// ─── Export ───────────────────────────────────────────────────────────────────
const Exporter = {
  _download(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  },

  toJSON(results, meta = {}) {
    const payload = {
      generator: 'HashGen Pro',
      timestamp: new Date().toISOString(),
      ...meta,
      results: results.map(r => ({
        algorithm: r.name,
        category:  r.category,
        bits:      r.bits,
        hash:      r.hash,
        encoding:  r.encoding,
        timeMs:    r.timeMs
      }))
    };
    this._download(JSON.stringify(payload, null, 2), `hashes-${Date.now()}.json`, 'application/json');
  },

  toCSV(results, meta = {}) {
    const lines = [
      `# HashGen Pro — ${new Date().toISOString()}`,
      meta.input !== undefined ? `# Input: "${meta.input}"` : '',
      meta.filename ? `# File: ${meta.filename} (${meta.sizeFormatted})` : '',
      '',
      'Algorithm,Category,Bits,Encoding,Hash,Time(ms)'
    ].filter(l => l !== null);

    results.forEach(r => {
      if (!r.hash) return;
      const safe = (s) => `"${String(s).replace(/"/g, '""')}"`;
      lines.push([safe(r.name), safe(r.category), r.bits, safe(r.encoding), safe(r.hash || ''), r.timeMs].join(','));
    });

    this._download(lines.join('\n'), `hashes-${Date.now()}.csv`, 'text/csv');
  },

  toTXT(results, meta = {}) {
    const maxName = Math.max(...results.map(r => r.name.length), 15);
    const lines   = [
      '╔══════════════════════════════════════════════════════╗',
      '║              HashGen Pro — Hash Report               ║',
      '╚══════════════════════════════════════════════════════╝',
      `  Generated : ${new Date().toLocaleString()}`,
    ];
    if (meta.input !== undefined) lines.push(`  Input     : "${meta.input}"`);
    if (meta.filename) {
      lines.push(`  File      : ${meta.filename}`);
      lines.push(`  Size      : ${meta.sizeFormatted}`);
    }
    lines.push('  ' + '─'.repeat(54));
    results.forEach(r => {
      if (!r.hash) return;
      lines.push(`  ${r.name.padEnd(maxName)}  ${r.hash}`);
    });
    lines.push('  ' + '─'.repeat(54));
    this._download(lines.join('\n'), `hashes-${Date.now()}.txt`, 'text/plain');
  }
};

// ─── DOM helpers ──────────────────────────────────────────────────────────────
function $(sel, ctx = document) { return ctx.querySelector(sel); }
function $$(sel, ctx = document) { return [...ctx.querySelectorAll(sel)]; }

function setLoading(el, active) {
  if (!el) return;
  if (active) el.classList.add('loading');
  else el.classList.remove('loading');
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 Bytes';
  const k = 1024, s = ['Bytes', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${s[i]}`;
}

function formatTime(ms) {
  if (ms < 1) return `${(ms * 1000).toFixed(0)} μs`;
  if (ms < 1000) return `${ms.toFixed(2)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function escapeHTML(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function debounce(fn, ms) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

// ─── Result Renderer ──────────────────────────────────────────────────────────
const Renderer = {
  // Renders an array of hash result objects into a container element
  render(container, results, meta = {}) {
    if (!results || results.length === 0) {
      container.innerHTML = `<div class="empty-state"><span class="empty-icon">⊘</span><p>No results yet</p></div>`;
      return;
    }

    const successCount = results.filter(r => r.hash).length;
    const totalTime    = results.reduce((acc, r) => acc + (r.timeMs || 0), 0);

    container.innerHTML = `
      <div class="results-header">
        <div class="results-meta">
          <span class="results-count">${successCount} hashes</span>
          <span class="results-time">computed in ${formatTime(totalTime)}</span>
          ${meta.inputLength !== undefined ? `<span class="results-bytes">${meta.inputLength} bytes input</span>` : ''}
          ${meta.sizeFormatted ? `<span class="results-bytes">${meta.sizeFormatted} file</span>` : ''}
        </div>
        <div class="results-actions">
          <button class="btn btn--sm btn--ghost" id="copy-all-btn" title="Copy all as JSON">⧉ Copy All</button>
          <div class="export-dropdown">
            <button class="btn btn--sm btn--ghost export-trigger" title="Export results">↓ Export</button>
            <div class="export-menu">
              <button class="export-opt" data-fmt="json">JSON</button>
              <button class="export-opt" data-fmt="csv">CSV</button>
              <button class="export-opt" data-fmt="txt">TXT</button>
            </div>
          </div>
        </div>
      </div>
      <div class="results-table-wrap">
        <table class="results-table">
          <thead>
            <tr>
              <th class="col-name">Algorithm</th>
              <th class="col-bits">Bits</th>
              <th class="col-hash">Hash Value</th>
              <th class="col-time">Time</th>
              <th class="col-actions"></th>
            </tr>
          </thead>
          <tbody>
            ${results.map(r => this._row(r)).join('')}
          </tbody>
        </table>
      </div>
    `;

    // Wire up copy-all
    const copyAllBtn = container.querySelector('#copy-all-btn');
    if (copyAllBtn) {
      copyAllBtn.addEventListener('click', async () => {
        const payload = results
          .filter(r => r.hash)
          .reduce((acc, r) => { acc[r.name] = r.hash; return acc; }, {});
        const ok = await Clipboard.copy(JSON.stringify(payload, null, 2));
        if (ok) Toast.success('All hashes copied as JSON');
        else    Toast.error('Clipboard write failed');
      });
    }

    // Wire up per-row copy buttons
    container.querySelectorAll('.copy-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const hash = btn.dataset.hash;
        const ok   = await Clipboard.copy(hash);
        if (ok) {
          btn.textContent = '✓';
          btn.classList.add('copied');
          setTimeout(() => { btn.textContent = '⧉'; btn.classList.remove('copied'); }, 1500);
          Toast.success(`${btn.dataset.name} copied`);
        }
      });
    });

    // Wire up export dropdown
    const trigger = container.querySelector('.export-trigger');
    const menu    = container.querySelector('.export-menu');
    if (trigger && menu) {
      trigger.addEventListener('click', (e) => { e.stopPropagation(); menu.classList.toggle('open'); });
      document.addEventListener('click', () => menu.classList.remove('open'));
      menu.querySelectorAll('.export-opt').forEach(opt => {
        opt.addEventListener('click', () => {
          const fmt = opt.dataset.fmt;
          if (fmt === 'json') Exporter.toJSON(results, meta);
          if (fmt === 'csv')  Exporter.toCSV(results, meta);
          if (fmt === 'txt')  Exporter.toTXT(results, meta);
          menu.classList.remove('open');
        });
      });
    }
  },

  _row(r) {
    if (r.error) {
      return `
        <tr class="row--error">
          <td class="col-name"><span class="algo-name">${escapeHTML(r.name)}</span><span class="algo-cat cat--${escapeHTML(r.category)}">${escapeHTML(r.category)}</span></td>
          <td class="col-bits"><span class="bits-badge">${r.bits}</span></td>
          <td class="col-hash col-hash--error" colspan="2"><span class="err-msg">⚠ ${escapeHTML(r.error)}</span></td>
          <td class="col-actions"></td>
        </tr>`;
    }
    return `
      <tr class="row--ok">
        <td class="col-name">
          <span class="algo-name">${escapeHTML(r.name)}</span>
          <span class="algo-cat cat--${escapeHTML(r.category)}">${escapeHTML(r.category)}</span>
        </td>
        <td class="col-bits"><span class="bits-badge">${r.bits}</span></td>
        <td class="col-hash">
          <code class="hash-value" title="${escapeHTML(r.hash || '')}">${escapeHTML(r.hash || '')}</code>
        </td>
        <td class="col-time"><span class="time-val">${formatTime(r.timeMs)}</span></td>
        <td class="col-actions">
          <button class="copy-btn icon-btn" data-hash="${escapeHTML(r.hash || '')}" data-name="${escapeHTML(r.name)}" title="Copy hash">⧉</button>
        </td>
      </tr>`;
  }
};

// History store (session-scoped)
const History = {
  _key:   'hashgen_history',
  _limit: 30,

  load() {
    try { return JSON.parse(sessionStorage.getItem(this._key) || '[]'); }
    catch { return []; }
  },

  save(entry) {
    const all = this.load();
    all.unshift({ id: Date.now(), ...entry });
    if (all.length > this._limit) all.length = this._limit;
    try { sessionStorage.setItem(this._key, JSON.stringify(all)); }
    catch { /* storage full */ }
  },

  clear() { sessionStorage.removeItem(this._key); }
};

window.Toast    = Toast;
window.Clipboard = Clipboard;
window.Exporter  = Exporter;
window.Renderer  = Renderer;
window.History   = History;
window.$         = $;
window.$$        = $$;
window.setLoading = setLoading;
window.debounce   = debounce;
window.formatBytes = formatBytes;
