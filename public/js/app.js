'use strict';
/* global API, Toast, Clipboard, Renderer, History, $, $$, debounce, formatBytes */

// ─── App State ────────────────────────────────────────────────────────────────
const State = {
  algorithms:       [],           // full list from server
  selectedAlgos:    new Set(),    // active selection
  encoding:         'hex',
  uppercase:        false,
  activeTab:        'text',
  lastTextResults:  null,
  lastFileResults:  null,
  lastFileMeta:     null,
  lastHMACResults:  null,
  isDark:           true
};

// ─── Category colour map (CSS class suffix) ───────────────────────────────────
const CATEGORY_TYPE = {
  md: 'legacy', sha1: 'legacy', sha2: 'sha2', sha3: 'sha3',
  keccak: 'keccak', blake: 'blake', ripemd: 'ripemd',
  'other-crypto': 'other', checksum: 'csum', fnv: 'fnv',
  murmur: 'murmur', xxhash: 'xxh', 'other-noncrypto': 'other'
};

// ─── Initialise ───────────────────────────────────────────────────────────────
async function init() {
  try {
    State.algorithms = await API.getAlgorithms();
  } catch (err) {
    Toast.error(`Failed to load algorithms: ${err.message}`);
    State.algorithms = [];
  }

  buildAlgoSelector('#algo-selector', State.algorithms);
  buildAlgoSelector('#hmac-algo-selector', State.algorithms.filter(a => a.hmacCapable && a.engine === 'crypto'));
  selectAllAlgos(true);

  wireTabNav();
  wireTextTab();
  wireFileTab();
  wireHMACTab();
  wirePasswordTab();
  wireCompareTab();
  wireHistoryTab();
  wireGlobalControls();
  wireKeyboard();

  // Restore theme preference
  const saved = localStorage.getItem('hashgen_theme');
  if (saved === 'light') applyTheme(false);

  renderHistory();
}

// ─── Algorithm Selector Builder ───────────────────────────────────────────────
function buildAlgoSelector(containerSel, algos) {
  const container = $(containerSel);
  if (!container) return;

  // Group by category
  const groups = {};
  algos.forEach(a => {
    const cat = a.category;
    if (!groups[cat]) groups[cat] = { algos: [], type: a.engine === 'crypto' ? 'crypto' : 'noncrypto' };
    groups[cat].algos.push(a);
  });

  const categoryLabels = {
    md: 'MD', sha1: 'SHA-1', sha2: 'SHA-2', sha3: 'SHA-3 / SHAKE',
    keccak: 'Keccak', blake: 'BLAKE2', ripemd: 'RIPEMD',
    'other-crypto': 'Other Crypto', checksum: 'Checksums',
    fnv: 'FNV', murmur: 'MurmurHash', xxhash: 'xxHash',
    'other-noncrypto': 'Other'
  };

  let html = '';
  for (const [cat, { algos: catAlgos, type }] of Object.entries(groups)) {
    const label = categoryLabels[cat] || cat;
    html += `
      <div class="algo-group" data-cat="${cat}">
        <div class="algo-group-header">
          <label class="algo-group-toggle">
            <input type="checkbox" class="group-check" data-cat="${cat}" checked>
            <span class="group-label">${label}</span>
          </label>
          <span class="group-type-badge badge--${type}">${type === 'crypto' ? 'crypto' : 'non-crypto'}</span>
        </div>
        <div class="algo-items">
          ${catAlgos.map(a => `
            <label class="algo-item ${!a.available ? 'algo-item--unavailable' : ''}" title="${a.description}">
              <input type="checkbox" class="algo-check" data-id="${a.id}" data-cat="${a.category}"
                ${!a.available ? 'disabled' : 'checked'}>
              <span class="algo-label">${a.name}</span>
              <span class="algo-bits">${a.bits}b</span>
            </label>
          `).join('')}
        </div>
      </div>`;
  }

  container.innerHTML = html;

  // Group toggle → check/uncheck all in group
  container.querySelectorAll('.group-check').forEach(cb => {
    cb.addEventListener('change', () => {
      const cat = cb.dataset.cat;
      container.querySelectorAll(`.algo-check[data-cat="${cat}"]`).forEach(ac => {
        if (!ac.disabled) ac.checked = cb.checked;
      });
      syncAlgoSelection(container);
    });
  });

  // Individual algo toggle → update group master checkbox
  container.querySelectorAll('.algo-check').forEach(cb => {
    cb.addEventListener('change', () => {
      const cat = cb.dataset.cat;
      const groupCb = container.querySelector(`.group-check[data-cat="${cat}"]`);
      const all     = [...container.querySelectorAll(`.algo-check[data-cat="${cat}"]`)].filter(c => !c.disabled);
      const checked = all.filter(c => c.checked);
      if (groupCb) {
        groupCb.checked       = checked.length > 0;
        groupCb.indeterminate = checked.length > 0 && checked.length < all.length;
      }
      syncAlgoSelection(container);
    });
  });

  syncAlgoSelection(container);
}

function syncAlgoSelection(container) {
  State.selectedAlgos = new Set(
    [...container.querySelectorAll('.algo-check:checked')].map(c => c.dataset.id)
  );
  updateAlgoCount();
}

function selectAllAlgos(checked) {
  $$('.algo-check:not(:disabled)').forEach(c => { c.checked = checked; });
  $$('.group-check').forEach(c => { c.checked = checked; c.indeterminate = false; });
  syncAlgoSelection($('#algo-selector'));
}

function updateAlgoCount() {
  const el = $('#algo-count');
  if (el) el.textContent = `${State.selectedAlgos.size} selected`;
}

// ─── Tab Navigation ───────────────────────────────────────────────────────────
function wireTabNav() {
  $$('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      activateTab(tab);
    });
  });
}

function activateTab(tab) {
  State.activeTab = tab;
  $$('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  $$('.tab-pane').forEach(p => p.classList.toggle('active', p.id === `tab-${tab}`));
  if (tab === 'history') renderHistory();
}

// ─── Global Controls ──────────────────────────────────────────────────────────
function wireGlobalControls() {
  // Encoding selector
  $$('.encoding-select').forEach(sel => {
    sel.addEventListener('change', (e) => {
      State.encoding = e.target.value;
      $$('.encoding-select').forEach(s => { s.value = State.encoding; });
    });
  });

  // Uppercase toggle
  $$('.uppercase-toggle').forEach(cb => {
    cb.addEventListener('change', (e) => {
      State.uppercase = e.target.checked;
      $$('.uppercase-toggle').forEach(t => { t.checked = State.uppercase; });
    });
  });

  // Select all / none
  $('#select-all-btn')?.addEventListener('click',  () => selectAllAlgos(true));
  $('#select-none-btn')?.addEventListener('click', () => selectAllAlgos(false));

  // Theme toggle
  $('#theme-toggle')?.addEventListener('click', () => applyTheme(!State.isDark));
}

function applyTheme(dark) {
  State.isDark = dark;
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  const btn = $('#theme-toggle');
  if (btn) btn.textContent = dark ? '☀' : '☽';
  localStorage.setItem('hashgen_theme', dark ? 'dark' : 'light');
}

// ─── TEXT TAB ─────────────────────────────────────────────────────────────────
function wireTextTab() {
  const textInput    = $('#text-input');
  const hashBtn      = $('#hash-text-btn');
  const clearBtn     = $('#clear-text-btn');
  const charCount    = $('#char-count');
  const byteCount    = $('#byte-count');
  const resultsEl    = $('#text-results');
  const realtimeToggle = $('#realtime-toggle');

  let realtimeEnabled = true;

  const doHash = debounce(async () => {
    const text = textInput?.value ?? '';
    const algos = [...State.selectedAlgos];
    if (algos.length === 0) { Toast.warn('Select at least one algorithm'); return; }

    setLoading(resultsEl, true);
    try {
      const data = await API.hashText(text, algos, State.encoding, State.uppercase);
      State.lastTextResults = data.results;
      Renderer.render(resultsEl, data.results, { input: text, inputLength: data.inputLength });
      History.save({ type: 'text', input: text.slice(0, 80), results: data.results, timestamp: data.timestamp });
    } catch (err) {
      Toast.error(err.message);
    } finally {
      setLoading(resultsEl, false);
    }
  }, 400);

  textInput?.addEventListener('input', () => {
    const text = textInput.value;
    if (charCount) charCount.textContent = `${text.length} chars`;
    if (byteCount) byteCount.textContent = `${new TextEncoder().encode(text).length} bytes`;
    if (realtimeEnabled) doHash();
  });

  hashBtn?.addEventListener('click', doHash);

  clearBtn?.addEventListener('click', () => {
    if (textInput) textInput.value = '';
    if (charCount) charCount.textContent = '0 chars';
    if (byteCount) byteCount.textContent = '0 bytes';
    if (resultsEl) resultsEl.innerHTML = '<div class="empty-state"><span class="empty-icon">⊘</span><p>Enter text above to compute hashes</p></div>';
  });

  realtimeToggle?.addEventListener('change', () => {
    realtimeEnabled = realtimeToggle.checked;
  });

  // Also re-hash when encoding/uppercase/selection changes
  document.addEventListener('algo-selection-changed', doHash);
}

// ─── FILE TAB ─────────────────────────────────────────────────────────────────
function wireFileTab() {
  const dropZone    = $('#drop-zone');
  const fileInput   = $('#file-input');
  const hashBtn     = $('#hash-file-btn');
  const clearBtn    = $('#clear-file-btn');
  const fileInfo    = $('#file-info');
  const resultsEl   = $('#file-results');
  let   currentFile = null;

  const showFile = (file) => {
    currentFile = file;
    if (fileInfo) {
      fileInfo.innerHTML = `
        <div class="file-card">
          <span class="file-icon">${getFileIcon(file.type)}</span>
          <div class="file-details">
            <div class="file-name">${file.name}</div>
            <div class="file-meta">${formatBytes(file.size)} · ${file.type || 'unknown type'}</div>
          </div>
          <button class="icon-btn remove-file-btn" title="Remove file">✕</button>
        </div>`;
      fileInfo.querySelector('.remove-file-btn')?.addEventListener('click', () => {
        currentFile = null;
        fileInfo.innerHTML = '';
        if (fileInput) fileInput.value = '';
        if (resultsEl) resultsEl.innerHTML = '<div class="empty-state"><span class="empty-icon">⊘</span><p>Drop a file or click Browse</p></div>';
      });
    }
    hashBtn && (hashBtn.disabled = false);
  };

  dropZone?.addEventListener('dragover', (e) => { e.preventDefault(); dropZone.classList.add('drag-over'); });
  dropZone?.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
  dropZone?.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file) showFile(file);
  });
  dropZone?.addEventListener('click', () => fileInput?.click());
  fileInput?.addEventListener('change', () => { if (fileInput.files[0]) showFile(fileInput.files[0]); });

  hashBtn?.addEventListener('click', async () => {
    if (!currentFile) { Toast.warn('Please select a file first'); return; }
    const algos = [...State.selectedAlgos];
    if (algos.length === 0) { Toast.warn('Select at least one algorithm'); return; }

    setLoading(resultsEl, true);
    hashBtn.disabled = true;
    try {
      const data = await API.hashFile(currentFile, algos, State.encoding, State.uppercase);
      State.lastFileResults = data.results;
      State.lastFileMeta    = { filename: data.filename, sizeFormatted: data.sizeFormatted };
      Renderer.render(resultsEl, data.results, { filename: data.filename, sizeFormatted: data.sizeFormatted });
      History.save({ type: 'file', input: data.filename, results: data.results, timestamp: data.timestamp });
    } catch (err) {
      Toast.error(err.message);
    } finally {
      setLoading(resultsEl, false);
      hashBtn.disabled = false;
    }
  });

  clearBtn?.addEventListener('click', () => {
    currentFile = null;
    if (fileInput) fileInput.value = '';
    if (fileInfo) fileInfo.innerHTML = '';
    if (resultsEl) resultsEl.innerHTML = '<div class="empty-state"><span class="empty-icon">⊘</span><p>Drop a file or click Browse</p></div>';
    hashBtn && (hashBtn.disabled = true);
  });
}

function getFileIcon(mime) {
  if (!mime) return '📄';
  if (mime.startsWith('image/'))       return '🖼';
  if (mime.startsWith('video/'))       return '🎬';
  if (mime.startsWith('audio/'))       return '🎵';
  if (mime.startsWith('text/'))        return '📝';
  if (mime.includes('pdf'))            return '📕';
  if (mime.includes('zip') || mime.includes('tar') || mime.includes('gz')) return '🗜';
  if (mime.includes('javascript') || mime.includes('json')) return '⚙';
  return '📄';
}

// ─── HMAC TAB ─────────────────────────────────────────────────────────────────
function wireHMACTab() {
  const textInput  = $('#hmac-text-input');
  const keyInput   = $('#hmac-key-input');
  const computeBtn = $('#compute-hmac-btn');
  const clearBtn   = $('#clear-hmac-btn');
  const resultsEl  = $('#hmac-results');
  const showKeyBtn = $('#toggle-key-visibility');

  showKeyBtn?.addEventListener('click', () => {
    const isPass = keyInput?.type === 'password';
    if (keyInput) keyInput.type = isPass ? 'text' : 'password';
    showKeyBtn.textContent = isPass ? '🙈' : '👁';
  });

  const doHMAC = async () => {
    const text = textInput?.value ?? '';
    const key  = keyInput?.value ?? '';
    if (!key) { Toast.warn('HMAC key is required'); return; }

    const algos = State.algorithms
      .filter(a => a.hmacCapable && a.engine === 'crypto')
      .map(a => `hmac_${a.id}`);

    setLoading(resultsEl, true);
    try {
      const data = await API.computeHMAC(text, key, 'all', State.encoding, State.uppercase);
      State.lastHMACResults = data.results;
      Renderer.render(resultsEl, data.results, { input: text });
    } catch (err) {
      Toast.error(err.message);
    } finally {
      setLoading(resultsEl, false);
    }
  };

  computeBtn?.addEventListener('click', doHMAC);
  clearBtn?.addEventListener('click', () => {
    if (textInput) textInput.value = '';
    if (keyInput)  keyInput.value  = '';
    if (resultsEl) resultsEl.innerHTML = '<div class="empty-state"><span class="empty-icon">⊘</span><p>Enter text and key above</p></div>';
  });

  // Generate random key button
  $('#gen-hmac-key')?.addEventListener('click', () => {
    const arr = new Uint8Array(32);
    crypto.getRandomValues(arr);
    if (keyInput) keyInput.value = [...arr].map(b => b.toString(16).padStart(2,'0')).join('');
  });
}

// ─── PASSWORD TAB ─────────────────────────────────────────────────────────────
function wirePasswordTab() {
  // ── Bcrypt ──
  const bcryptInput  = $('#bcrypt-input');
  const bcryptRounds = $('#bcrypt-rounds');
  const bcryptBtn    = $('#compute-bcrypt-btn');
  const bcryptOut    = $('#bcrypt-output');
  const bcryptVerify = $('#bcrypt-verify-btn');
  const bcryptVInput = $('#bcrypt-verify-input');
  const bcryptVHash  = $('#bcrypt-verify-hash');
  const bcryptVOut   = $('#bcrypt-verify-output');
  const roundsLabel  = $('#rounds-label');

  bcryptRounds?.addEventListener('input', () => {
    if (roundsLabel) roundsLabel.textContent = `Cost factor: ${bcryptRounds.value} (${Math.pow(2, bcryptRounds.value)} iterations)`;
  });

  bcryptBtn?.addEventListener('click', async () => {
    const text   = bcryptInput?.value;
    const rounds = parseInt(bcryptRounds?.value || '10', 10);
    if (!text) { Toast.warn('Enter a password'); return; }
    bcryptBtn.disabled = true;
    bcryptBtn.textContent = '⏳ Hashing…';
    try {
      const data = await API.bcryptHash(text, rounds);
      if (bcryptOut) {
        bcryptOut.innerHTML = `
          <div class="pw-result">
            <div class="pw-result-label">Bcrypt Hash</div>
            <code class="pw-hash-value">${data.hash}</code>
            <div class="pw-meta">Cost factor: ${data.rounds} · Salt embedded in hash</div>
            <button class="btn btn--sm btn--ghost pw-copy-btn" data-hash="${data.hash}">⧉ Copy</button>
          </div>`;
        bcryptOut.querySelector('.pw-copy-btn')?.addEventListener('click', async (e) => {
          await Clipboard.copy(e.target.dataset.hash);
          Toast.success('Bcrypt hash copied');
        });
      }
    } catch (err) {
      Toast.error(err.message);
    } finally {
      bcryptBtn.disabled = false;
      bcryptBtn.textContent = '⚙ Compute Bcrypt';
    }
  });

  bcryptVerify?.addEventListener('click', async () => {
    const text = bcryptVInput?.value;
    const hash = bcryptVHash?.value;
    if (!text || !hash) { Toast.warn('Enter both password and hash'); return; }
    bcryptVerify.disabled = true;
    try {
      const data = await API.bcryptVerify(text, hash);
      if (bcryptVOut) {
        bcryptVOut.innerHTML = data.isValid
          ? `<div class="verify-result verify-result--ok">✓ Password matches the hash</div>`
          : `<div class="verify-result verify-result--fail">✗ Password does NOT match the hash</div>`;
      }
    } catch (err) {
      if (bcryptVOut) bcryptVOut.innerHTML = `<div class="verify-result verify-result--fail">✗ ${err.message}</div>`;
    } finally {
      bcryptVerify.disabled = false;
    }
  });


  // ── Argon2id ──────────────────────────────────────────────────────────────
  const argon2Input   = $('#argon2-input');
  const argon2Memory  = $('#argon2-memory');
  const argon2Time    = $('#argon2-time');
  const argon2Parallel= $('#argon2-parallel');
  const argon2Btn     = $('#compute-argon2-btn');
  const argon2Out     = $('#argon2-output');
  const argon2VerBtn  = $('#argon2-verify-btn');
  const argon2VerIn   = $('#argon2-verify-input');
  const argon2VerHash = $('#argon2-verify-hash');
  const argon2VerOut  = $('#argon2-verify-output');

  argon2Btn?.addEventListener('click', async () => {
    const text   = argon2Input?.value;
    if (!text) { Toast.warn('Enter a password'); return; }
    argon2Btn.disabled = true;
    argon2Btn.textContent = '⏳ Hashing…';
    try {
      const data = await API._post('/api/hash/argon2', {
        text,
        memoryCost: parseInt(argon2Memory?.value || '65536', 10),
        timeCost:   parseInt(argon2Time?.value   || '3',     10),
        parallelism:parseInt(argon2Parallel?.value|| '4',   10)
      });
      if (argon2Out) {
        argon2Out.innerHTML = `
          <div class="pw-result">
            <div class="pw-result-label">Argon2id Hash</div>
            <code class="pw-hash-value">${data.hash}</code>
            <div class="pw-meta">Memory: ${(data.memoryCost/1024).toFixed(0)} MiB · Iterations: ${data.timeCost} · Parallelism: ${data.parallelism}</div>
            <button class="btn btn--sm btn--ghost pw-copy-btn" data-hash="${data.hash}">⧉ Copy</button>
          </div>`;
        argon2Out.querySelector('.pw-copy-btn')?.addEventListener('click', async e => {
          await Clipboard.copy(e.target.dataset.hash); Toast.success('Argon2id hash copied');
        });
      }
    } catch (err) { Toast.error(err.message); }
    finally { argon2Btn.disabled = false; argon2Btn.textContent = '⚙ Hash Argon2id'; }
  });

  argon2VerBtn?.addEventListener('click', async () => {
    const text = argon2VerIn?.value, hash = argon2VerHash?.value;
    if (!text || !hash) { Toast.warn('Enter both password and hash'); return; }
    argon2VerBtn.disabled = true;
    try {
      const data = await API._post('/api/hash/argon2-verify', { text, hash });
      if (argon2VerOut) {
        argon2VerOut.innerHTML = data.isValid
          ? `<div class="verify-result verify-result--ok">✓ Password matches the Argon2id hash</div>`
          : `<div class="verify-result verify-result--fail">✗ Password does NOT match the hash</div>`;
      }
    } catch (err) {
      if (argon2VerOut) argon2VerOut.innerHTML = `<div class="verify-result verify-result--fail">✗ ${err.message}</div>`;
    } finally { argon2VerBtn.disabled = false; }
  });

  // ── Scrypt ────────────────────────────────────────────────────────────────
  const scryptInput  = $('#scrypt-input');
  const scryptSalt   = $('#scrypt-salt');
  const scryptN      = $('#scrypt-n');
  const scryptKlen   = $('#scrypt-klen');
  const scryptBtn    = $('#compute-scrypt-btn');
  const scryptOut    = $('#scrypt-output');
  const genScryptBtn = $('#gen-scrypt-salt');

  genScryptBtn?.addEventListener('click', () => {
    const arr = new Uint8Array(16); crypto.getRandomValues(arr);
    if (scryptSalt) scryptSalt.value = [...arr].map(b => b.toString(16).padStart(2,'0')).join('');
  });

  scryptBtn?.addEventListener('click', async () => {
    const text = scryptInput?.value;
    if (!text) { Toast.warn('Enter a password'); return; }
    scryptBtn.disabled = true;
    scryptBtn.textContent = '⏳ Deriving…';
    try {
      const data = await API._post('/api/hash/scrypt', {
        text, salt: scryptSalt?.value || 'hashgenpro-salt',
        N: parseInt(scryptN?.value || '16384', 10),
        keylen: parseInt(scryptKlen?.value || '64', 10)
      });
      if (scryptOut) {
        scryptOut.innerHTML = `
          <div class="pw-result">
            <div class="pw-result-label">Scrypt Key</div>
            <code class="pw-hash-value">${data.hash}</code>
            <div class="pw-meta">Salt: ${data.salt} · N=${data.N} · r=${data.r} · p=${data.p} · keylen=${data.keylen * 8} bits</div>
            <button class="btn btn--sm btn--ghost pw-copy-btn" data-hash="${data.hash}">⧉ Copy</button>
          </div>`;
        scryptOut.querySelector('.pw-copy-btn')?.addEventListener('click', async e => {
          await Clipboard.copy(e.target.dataset.hash); Toast.success('Scrypt key copied');
        });
      }
    } catch (err) { Toast.error(err.message); }
    finally { scryptBtn.disabled = false; scryptBtn.textContent = '⚙ Derive Scrypt'; }
  });

  // ── PBKDF2 ──
  const pbkdf2Input  = $('#pbkdf2-input');
  const pbkdf2Salt   = $('#pbkdf2-salt');
  const pbkdf2Iter   = $('#pbkdf2-iter');
  const pbkdf2Klen   = $('#pbkdf2-klen');
  const pbkdf2Digest = $('#pbkdf2-digest');
  const pbkdf2Btn    = $('#compute-pbkdf2-btn');
  const pbkdf2Out    = $('#pbkdf2-output');
  const genSaltBtn   = $('#gen-pbkdf2-salt');

  genSaltBtn?.addEventListener('click', () => {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    if (pbkdf2Salt) pbkdf2Salt.value = [...arr].map(b => b.toString(16).padStart(2,'0')).join('');
  });

  pbkdf2Btn?.addEventListener('click', async () => {
    const text       = pbkdf2Input?.value;
    const salt       = pbkdf2Salt?.value || 'hashgenpro-salt';
    const iterations = parseInt(pbkdf2Iter?.value || '100000', 10);
    const keylen     = parseInt(pbkdf2Klen?.value || '64', 10);
    const digest     = pbkdf2Digest?.value || 'sha256';
    if (!text) { Toast.warn('Enter a password'); return; }
    pbkdf2Btn.disabled = true;
    pbkdf2Btn.textContent = '⏳ Deriving…';
    try {
      const data = await API.pbkdf2(text, salt, iterations, keylen, digest);
      if (pbkdf2Out) {
        pbkdf2Out.innerHTML = `
          <div class="pw-result">
            <div class="pw-result-label">PBKDF2 Key</div>
            <code class="pw-hash-value">${data.hash}</code>
            <div class="pw-meta">Salt: ${data.salt} · Iterations: ${data.iterations.toLocaleString()} · Key length: ${data.keylen * 8} bits · Digest: ${data.digest.toUpperCase()}</div>
            <button class="btn btn--sm btn--ghost pw-copy-btn" data-hash="${data.hash}">⧉ Copy</button>
          </div>`;
        pbkdf2Out.querySelector('.pw-copy-btn')?.addEventListener('click', async (e) => {
          await Clipboard.copy(e.target.dataset.hash);
          Toast.success('PBKDF2 key copied');
        });
      }
    } catch (err) {
      Toast.error(err.message);
    } finally {
      pbkdf2Btn.disabled = false;
      pbkdf2Btn.textContent = '⚙ Derive Key';
    }
  });
}

// ─── COMPARE TAB ─────────────────────────────────────────────────────────────
function wireCompareTab() {
  const hashA    = $('#compare-hash-a');
  const hashB    = $('#compare-hash-b');
  const cmpBtn   = $('#compare-btn');
  const cmpOut   = $('#compare-output');
  const clearBtn = $('#clear-compare-btn');

  const doCompare = async () => {
    const a = hashA?.value.trim();
    const b = hashB?.value.trim();
    if (!a || !b) { Toast.warn('Enter both hashes to compare'); return; }

    try {
      const data  = await API.verifyHash(a, b);
      const match = data.match;

      let diffHTML = '';
      if (!match && a.length === b.length) {
        let aAnnot = '', bAnnot = '';
        for (let i = 0; i < a.length; i++) {
          if (data.diffPositions.includes(i)) {
            aAnnot += `<mark class="diff-char diff-char--a">${a[i]}</mark>`;
            bAnnot += `<mark class="diff-char diff-char--b">${b[i]}</mark>`;
          } else {
            aAnnot += a[i];
            bAnnot += b[i];
          }
        }
        diffHTML = `
          <div class="diff-view">
            <div class="diff-row"><span class="diff-label">A:</span><code class="diff-hash">${aAnnot}</code></div>
            <div class="diff-row"><span class="diff-label">B:</span><code class="diff-hash">${bAnnot}</code></div>
            <div class="diff-stats">${data.diffPositions.length} character(s) differ out of ${a.length}</div>
          </div>`;
      }

      if (cmpOut) {
        cmpOut.innerHTML = `
          <div class="compare-result compare-result--${match ? 'ok' : 'fail'}">
            <div class="compare-icon">${match ? '✓' : '✗'}</div>
            <div class="compare-msg">${match ? 'Hashes are identical' : 'Hashes do NOT match'}</div>
            ${match ? '' : `<div class="compare-detail">Lengths: A=${a.length} / B=${b.length}</div>`}
          </div>
          ${diffHTML}`;
      }
    } catch (err) {
      Toast.error(err.message);
    }
  };

  cmpBtn?.addEventListener('click', doCompare);
  hashA?.addEventListener('input', doCompare);
  hashB?.addEventListener('input', doCompare);

  clearBtn?.addEventListener('click', () => {
    if (hashA) hashA.value = '';
    if (hashB) hashB.value = '';
    if (cmpOut) cmpOut.innerHTML = '';
  });

  // Paste from last result buttons
  $('#paste-from-text-a')?.addEventListener('click', () => {
    if (State.lastTextResults?.[0]?.hash && hashA) hashA.value = State.lastTextResults[0].hash;
  });
  $('#paste-from-file-a')?.addEventListener('click', () => {
    if (State.lastFileResults?.[0]?.hash && hashA) hashA.value = State.lastFileResults[0].hash;
  });
}

// ─── HISTORY TAB ─────────────────────────────────────────────────────────────
function wireHistoryTab() {
  $('#clear-history-btn')?.addEventListener('click', () => {
    History.clear();
    renderHistory();
    Toast.info('History cleared');
  });
}

function renderHistory() {
  const container = $('#history-list');
  if (!container) return;
  const entries = History.load();

  if (entries.length === 0) {
    container.innerHTML = '<div class="empty-state"><span class="empty-icon">⊘</span><p>No history yet</p></div>';
    return;
  }

  container.innerHTML = entries.map(entry => {
    const results = (entry.results || []).filter(r => r.hash).slice(0, 4);
    return `
      <div class="history-card">
        <div class="history-card-header">
          <span class="history-type-badge">${entry.type}</span>
          <span class="history-input">${entry.input || '(empty)'}</span>
          <span class="history-time">${new Date(entry.timestamp || entry.id).toLocaleTimeString()}</span>
        </div>
        <div class="history-hashes">
          ${results.map(r => `
            <div class="history-hash-row">
              <span class="history-algo">${r.name}</span>
              <code class="history-hash-val">${r.hash.slice(0, 32)}${r.hash.length > 32 ? '…' : ''}</code>
              <button class="icon-btn history-copy-btn" data-hash="${r.hash}" title="Copy">⧉</button>
            </div>`).join('')}
          ${entry.results.length > 4 ? `<div class="history-more">+${entry.results.length - 4} more</div>` : ''}
        </div>
      </div>`;
  }).join('');

  container.querySelectorAll('.history-copy-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      await Clipboard.copy(btn.dataset.hash);
      Toast.success('Copied');
    });
  });
}

// ─── Keyboard Shortcuts ───────────────────────────────────────────────────────
function wireKeyboard() {
  const modal = $('#shortcuts-modal');
  document.addEventListener('keydown', (e) => {
    if (e.key === '?' && !e.target.matches('input, textarea')) {
      modal?.classList.toggle('open');
      return;
    }
    if (e.key === 'Escape') {
      modal?.classList.remove('open');
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      switch (e.key) {
        case '1': e.preventDefault(); activateTab('text');     break;
        case '2': e.preventDefault(); activateTab('file');     break;
        case '3': e.preventDefault(); activateTab('hmac');     break;
        case '4': e.preventDefault(); activateTab('password'); break;
        case '5': e.preventDefault(); activateTab('compare');  break;
        case '6': e.preventDefault(); activateTab('history');  break;
      }
    }
  });

  $('#shortcuts-btn')?.addEventListener('click', () => modal?.classList.toggle('open'));
  modal?.querySelector('.modal-close')?.addEventListener('click', () => modal.classList.remove('open'));
  modal?.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('open'); });
}

// ─── Boot ────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', init);
