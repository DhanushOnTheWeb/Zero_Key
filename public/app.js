'use strict';

const ALLOWED_EXTS = new Set(['jpg','jpeg','png','webp','gif','pdf','docx','txt','csv','zip']);
const ALLOWED_LIST = ['.JPG','.PNG','.WEBP','.GIF','.PDF','.DOCX','.TXT','.CSV','.ZIP'];
const SAFE_IMG_MIME = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
};
const DEFAULT_MIME = {
  ...SAFE_IMG_MIME,
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  txt: 'text/plain',
  csv: 'text/csv',
  zip: 'application/zip',
};

const MAX_FILE_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB per file
const CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB plaintext chunks
const MAX_PREVIEW_BYTES = 100 * 1024 * 1024; // 100 MiB inline image preview cap
const STREAM_SAVE_THRESHOLD = 50 * 1024 * 1024; // use showSaveFilePicker above 50 MiB
const FALLBACK_BLOB_MAX = 512 * 1024 * 1024; // cap in-memory Blob fallback
const PBKDF2_ITERS = 600000;
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const enc = new TextEncoder();
const dec = new TextDecoder();

let vaultId = null;
let authTokenB64 = null;
let aesKey = null;
let layer2Enabled = false;
let layer2TokenB64 = null;
let layer2Mode = 'enable'; // 'enable' | 'change' | 'disable'
let pendingLayer2 = null; // { creds, kdfSaltB64 } while waiting for Layer-2 login input
let vaultVersion = 0;
let files = []; // { id, name, mime, category, size, chunkCount, chunkSize, saved, addedAt, fileHandle? }
let pendingDeletes = [];
let deletedSavedBackup = []; // allows instant DISCARD of staged removals
let activeFilter = 'ALL';
let searchQuery = '';
let sortMode = 'recent';
let previewUrl = null;
let busy = false;
let transferAbort = false;
let dragDepth = 0;

const $ = (id) => document.getElementById(id);

function updateClock() {
  const d = new Date();
  $('clock').textContent = d.toTimeString().slice(0, 8);
}
updateClock();
setInterval(updateClock, 1000);

function pendingCount() {
  return pendingDeletes.length + files.filter(f => !f.saved).length;
}

function isDirty() {
  return pendingCount() > 0;
}

function setBusy(flag) {
  busy = flag;
  ['enterBtn','genKeyBtn','toggleMaskBtn','passInput','lockBtn','saveBtn','saveExitBtn','discardBtn','quickAddBtn','addL2Btn','changeL2Btn','removeL2Btn','l2UnlockSubmitBtn','l2ConfigSaveBtn']
    .forEach(id => { const el = $(id); if (el) el.disabled = flag; });
}

function generateLayer2Key() {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_=+?';
  const all = upper + lower + digits + symbols;
  const pick = (pool) => pool[crypto.getRandomValues(new Uint32Array(1))[0] % pool.length];
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  while (chars.length < 16) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
  }
  return chars.join('');
}

function validateLayer2Key(k) {
  return {
    len: k.length >= 8 && k.length <= 128,
    alpha: /[A-Za-z]/.test(k),
    num: /[0-9]/.test(k),
    sym: /[^A-Za-z0-9\s]/.test(k),
  };
}

async function deriveLayer2Token(pass2, saltBytes) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(pass2), 'PBKDF2', false, ['deriveBits']
  );
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: PBKDF2_ITERS,
      hash: 'SHA-256',
    },
    baseKey,
    256
  ));
  return bufToB64(bits);
}

function updateLayer2UI() {
  const active = Boolean(layer2Enabled);
  $('secCard').classList.toggle('active', active);
  $('l2StateLabel').textContent = active ? 'L2: ACTIVE' : 'L2: OFF';
  $('l2StateLabel').style.color = active ? 'var(--green)' : 'var(--muted)';
  $('secNote').textContent = active
    ? 'Layer-2 alphanumeric + symbol key is active and required on every login and file operation.'
    : 'Add an optional 2nd key (letters + digits + symbol) required on unlock and file operations.';
  $('secOffActions').classList.toggle('hidden', active);
  $('secOnActions').classList.toggle('hidden', !active);
}

function updateLayer2Checks() {
  const k = $('l2NewInput').value;
  const c = $('l2ConfirmInput').value;
  const v = validateLayer2Key(k);
  const match = k.length > 0 && k === c;
  const apply = (id, ok, text) => {
    const el = $(id);
    el.classList.toggle('ok', ok);
    el.textContent = (ok ? '[✓] ' : '[ ] ') + text;
  };
  apply('chkLen', v.len, '8+ characters');
  apply('chkAlpha', v.alpha, 'letter (A-Z / a-z)');
  apply('chkNum', v.num, 'digit (0-9)');
  apply('chkSym', v.sym, 'symbol (!@#$...)');
  apply('chkMatch', match, 'keys match');
  return v.len && v.alpha && v.num && v.sym && match;
}

function openLayer2Config(mode) {
  if (busy || !vaultId) return;
  layer2Mode = mode;
  $('l2CurrentInput').value = '';
  $('l2NewInput').value = '';
  $('l2ConfirmInput').value = '';
  $('l2NewInput').type = 'password';
  $('l2NewEyeBtn').textContent = 'SHOW';
  $('l2ConfigErr').textContent = '';

  if (mode === 'enable') {
    $('l2ConfigTitle').textContent = 'LAYER_2 // ENABLE_OPTIONAL_KEY';
    $('l2ConfigDesc').textContent = 'Set an optional second key containing letters, digits, and a special symbol. Keep it safe—you will need both keys to unlock this vault.';
    $('l2CurrentWrap').classList.add('hidden');
    $('l2NewWrap').classList.remove('hidden');
    $('l2ConfigSaveBtn').textContent = 'ENABLE_LAYER_2()';
    $('l2ConfigSaveBtn').className = 'btn-primary';
  } else if (mode === 'change') {
    $('l2ConfigTitle').textContent = 'LAYER_2 // CHANGE_KEY';
    $('l2ConfigDesc').textContent = 'Confirm your current Layer-2 key and enter a new alphanumeric + special symbol key.';
    $('l2CurrentWrap').classList.remove('hidden');
    $('l2NewWrap').classList.remove('hidden');
    $('l2ConfigSaveBtn').textContent = 'UPDATE_KEY()';
    $('l2ConfigSaveBtn').className = 'btn-primary';
  } else {
    $('l2ConfigTitle').textContent = 'LAYER_2 // REMOVE_PROTECTION';
    $('l2ConfigDesc').textContent = 'Enter your current Layer-2 key to remove the extra lock layer. Your vault will remain protected by your main key.';
    $('l2CurrentWrap').classList.remove('hidden');
    $('l2NewWrap').classList.add('hidden');
    $('l2ConfigSaveBtn').textContent = 'REMOVE_LAYER_2()';
    $('l2ConfigSaveBtn').className = 'btn-danger';
  }
  updateLayer2Checks();
  $('l2ConfigModal').classList.remove('hidden');
  (mode === 'enable' ? $('l2NewInput') : $('l2CurrentInput')).focus();
}

function closeLayer2Config() {
  $('l2ConfigModal').classList.add('hidden');
  $('l2CurrentInput').value = '';
  $('l2NewInput').value = '';
  $('l2ConfirmInput').value = '';
  $('l2ConfigErr').textContent = '';
}

async function submitLayer2Config() {
  if (busy || !vaultId) return;
  const errEl = $('l2ConfigErr');
  errEl.textContent = '';

  if (layer2Mode === 'disable') {
    const curPass = $('l2CurrentInput').value;
    if (!curPass) { errEl.textContent = '[ERR] Enter current Layer-2 key.'; return; }
    if (!layer2TokenB64) { errEl.textContent = '[ERR] Missing active Layer-2 session token.'; return; }
    setBusy(true);
    try {
      const saltRes = await fetch('/api/vault/open', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64 }),
      });
      if (!saltRes.ok) { errEl.textContent = '[ERR] Could not verify current vault.'; return; }
      const saltData = await saltRes.json();
      if (!saltData.layer2_required || !saltData.layer2_kdf_salt) {
        layer2Enabled = false;
        layer2TokenB64 = null;
        updateLayer2UI();
        closeLayer2Config();
        return;
      }
      const curTok = await deriveLayer2Token(curPass, b64ToBytes(saltData.layer2_kdf_salt));
      const res = await fetch('/api/vault/layer2/disable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64, current_layer2_token: curTok }),
      });
      if (!res.ok) {
        errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
        return;
      }
      layer2Enabled = false;
      layer2TokenB64 = null;
      updateLayer2UI();
      closeLayer2Config();
      logStatus('Layer-2 protection removed. Vault uses main key only.', 'ok');
    } catch (_) {
      errEl.textContent = '[ERR] Backend unreachable.';
    } finally {
      setBusy(false);
    }
    return;
  }

  // enable or change
  if (!updateLayer2Checks()) {
    errEl.textContent = '[ERR] Meet all Layer-2 key requirements above.';
    return;
  }
  const newPass = $('l2NewInput').value;
  setBusy(true);
  try {
    let curTok = null;
    if (layer2Mode === 'change') {
      const curPass = $('l2CurrentInput').value;
      if (!curPass) { errEl.textContent = '[ERR] Enter current Layer-2 key.'; return; }
      const saltRes = await fetch('/api/vault/open', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vault_id: vaultId, auth_token: authTokenB64 }),
      });
      if (!saltRes.ok) { errEl.textContent = '[ERR] Could not fetch Layer-2 salt.'; return; }
      const saltData = await saltRes.json();
      curTok = await deriveLayer2Token(curPass, b64ToBytes(saltData.layer2_kdf_salt));
    }

    const kdfSalt = crypto.getRandomValues(new Uint8Array(16));
    const newTok = await deriveLayer2Token(newPass, kdfSalt);
    const payload = {
      vault_id: vaultId,
      auth_token: authTokenB64,
      layer2_kdf_salt: bufToB64(kdfSalt),
      layer2_token: newTok,
    };
    if (curTok) payload.current_layer2_token = curTok;

    const res = await fetch('/api/vault/layer2/set', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
      return;
    }
    layer2Enabled = true;
    layer2TokenB64 = newTok;
    updateLayer2UI();
    closeLayer2Config();
    logStatus(
      layer2Mode === 'change'
        ? 'Layer-2 key updated successfully.'
        : 'Optional Layer-2 protection enabled!',
      'ok'
    );
  } catch (_) {
    errEl.textContent = '[ERR] Backend unreachable.';
  } finally {
    setBusy(false);
  }
}

function closeLayer2Unlock() {
  pendingLayer2 = null;
  $('l2UnlockModal').classList.add('hidden');
  $('l2UnlockInput').value = '';
  $('l2UnlockInput').type = 'password';
  $('l2UnlockEyeBtn').textContent = 'SHOW';
  $('l2UnlockErr').textContent = '';
}

async function submitLayer2Unlock() {
  if (busy || !pendingLayer2) return;
  const errEl = $('l2UnlockErr');
  errEl.textContent = '';
  const pass2 = $('l2UnlockInput').value;
  if (!pass2) { errEl.textContent = '[ERR] Enter your Layer-2 key.'; return; }

  setBusy(true);
  try {
    const { creds, kdfSaltB64 } = pendingLayer2;
    const tok2 = await deriveLayer2Token(pass2, b64ToBytes(kdfSaltB64));
    const res = await fetch('/api/vault/unlock-layer2', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vault_id: creds.vaultId,
        auth_token: creds.authTokenB64,
        layer2_token: tok2,
      }),
    });
    if (!res.ok) {
      errEl.textContent = `[ERR] ${await readErrorMessage(res, `HTTP ${res.status}`)}`;
      return;
    }
    const data = await res.json();
    closeLayer2Unlock();
    await finalizeVaultOpen(creds, data, true, tok2);
  } catch (_) {
    errEl.textContent = '[ERR] Backend unreachable.';
  } finally {
    setBusy(false);
  }
}

function updateKeyStrength() {
  const val = $('passInput').value;
  const fill = $('strengthFill');
  const label = $('strengthLabel');
  if (!val) {
    fill.style.width = '0%';
    label.textContent = 'ENTROPY: --';
    label.style.color = 'var(--muted)';
    return;
  }
  let score = 0;
  if (val.length >= 3) score += 1;
  if (val.length >= 8) score += 1;
  if (val.length >= 14) score += 1;
  if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 1;
  if (/\d/.test(val)) score += 1;
  if (/[^a-zA-Z0-9]/.test(val)) score += 1;

  if (score <= 2) {
    fill.style.width = '28%';
    fill.style.background = 'var(--danger)';
    label.textContent = 'STRENGTH: WEAK';
    label.style.color = 'var(--danger)';
  } else if (score <= 4) {
    fill.style.width = '62%';
    fill.style.background = 'var(--warn)';
    label.textContent = 'STRENGTH: MODERATE';
    label.style.color = 'var(--warn)';
  } else {
    fill.style.width = '100%';
    fill.style.background = 'var(--green)';
    label.textContent = 'STRENGTH: STRONG';
    label.style.color = 'var(--green)';
  }
}

function showTransfer(label, doneBytes, totalBytes, startedAt) {
  $('transferBox').classList.remove('hidden');
  $('transferLabel').textContent = label;
  const pct = totalBytes > 0 ? Math.min(100, (doneBytes / totalBytes) * 100) : 100;
  $('transferFill').style.width = `${pct.toFixed(1)}%`;
  $('transferBytes').textContent = `${fmtBytes(doneBytes)} / ${fmtBytes(totalBytes)}`;
  const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
  const speed = fmtBytes(doneBytes / elapsedSec) + '/s';
  $('transferStats').textContent = `${pct.toFixed(1)}% · ${speed}`;
}

function hideTransfer() {
  $('transferBox').classList.add('hidden');
  $('transferFill').style.width = '0%';
}

function bufToB64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  const chunk = 0x4000;
  for (let i = 0; i < arr.length; i += chunk) {
    bin += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function deriveCredentials(pass) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']
  );
  const masterBits = new Uint8Array(await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode('ZERO_KEY_MASTER_V2'),
      iterations: PBKDF2_ITERS,
      hash: 'SHA-256',
    },
    baseKey,
    512
  ));

  const authHalf = masterBits.subarray(0, 32);
  const encHalf = masterBits.subarray(32, 64);

  const idBytes = await sha256Bytes(concatBytes(enc.encode('vault_id:'), authHalf));
  const authBytes = await sha256Bytes(concatBytes(enc.encode('auth:'), authHalf));
  const key = await crypto.subtle.importKey(
    'raw', encHalf, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );

  masterBits.fill(0);

  return {
    vaultId: bytesToHex(idBytes),
    authTokenB64: bufToB64(authBytes),
    aesKey: key,
  };
}

function getExt(name) {
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot === name.length - 1) return '';
  return name.slice(dot + 1).toLowerCase();
}

function catOf(ext) {
  if (Object.prototype.hasOwnProperty.call(SAFE_IMG_MIME, ext)) return 'IMG';
  return ext === 'zip' ? 'ZIP' : 'DOC';
}

function safeMimeFor(name, declared) {
  const ext = getExt(name);
  if (Object.prototype.hasOwnProperty.call(SAFE_IMG_MIME, ext)) return SAFE_IMG_MIME[ext];
  if (Object.prototype.hasOwnProperty.call(DEFAULT_MIME, ext)) return DEFAULT_MIME[ext];
  return declared || 'application/octet-stream';
}

function fmtBytes(b) {
  const n = Number(b) || 0;
  if (n < 1024) return Math.round(n) + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MB';
  return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function logStatus(msg, cls = '') {
  const el = $('status');
  el.textContent = '> ' + msg;
  el.className = 'console-log ' + cls;
}

function toggleMask() {
  const el = $('passInput');
  const show = el.type === 'password';
  el.type = show ? 'text' : 'password';
  $('toggleMaskBtn').textContent = show ? 'HIDE' : 'SHOW';
}

function genKey() {
  const rand = crypto.getRandomValues(new Uint8Array(25));
  const chars = Array.from(rand, b => KEY_ALPHABET[b & 31]).join('');
  const el = $('passInput');
  el.type = 'text';
  $('toggleMaskBtn').textContent = 'HIDE';
  el.value = chars.match(/.{1,5}/g).join('-');
  $('err').textContent = '';
  updateKeyStrength();
}

async function copyVaultId() {
  if (!vaultId) return;
  try {
    await navigator.clipboard.writeText(vaultId);
    const btn = $('copyIdBtn');
    const old = btn.textContent;
    btn.textContent = 'COPIED!';
    logStatus('Copied full Vault ID to clipboard.', 'ok');
    setTimeout(() => { if (vaultId) btn.textContent = old; }, 1200);
  } catch (_) {
    logStatus('Clipboard copy unavailable.', 'dirty');
  }
}

async function encryptWithAad(key, plaintextBytes, aadString) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aadString) },
    key,
    plaintextBytes
  ));
  return { iv, ct };
}

async function decryptWithAad(key, iv, ct, aadString) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aadString) },
    key,
    ct
  ));
}

async function readErrorMessage(res, fallback) {
  try {
    const data = await res.json();
    if (data && typeof data.error === 'string') return data.error;
  } catch (_) {}
  return fallback;
}

// ---------- Binary rain unlock screen (min 15s) ----------
let matrixRaf = null;
let matrixLastFrame = 0;
let matrixStartAt = 0;
let matrixDrops = [];
let matrixOnResize = null;
let matrixCycleTimer = null;
let matrixCompleting = false;
const MATRIX_FONT_SIZE = 16;
const MATRIX_MIN_MS = 15000;
const MATRIX_PHASES = [
  'VERIFYING CHECKSUMS // SHA-256',
  'MOUNTING ENCRYPTED BLOCKS',
  'ESTABLISHING ZERO-KNOWLEDGE SESSION',
  'SYNCHRONIZING VAULT INDEX',
  'VALIDATING GCM AUTH TAGS',
  'PREPARING SECURE WORKSPACE',
];

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function initMatrixColumns(canvas) {
  const w = window.innerWidth;
  const h = window.innerHeight;
  canvas.width = w;
  canvas.height = h;
  const cols = Math.max(1, Math.ceil(w / MATRIX_FONT_SIZE));
  const maxRow = Math.ceil(h / MATRIX_FONT_SIZE);
  matrixDrops = Array.from({ length: cols }, () => Math.floor(Math.random() * maxRow) - maxRow);
}

function startMatrixRain(message = 'DERIVING KEY // PBKDF2-SHA256') {
  stopMatrixRain();
  const overlay = $('matrixOverlay');
  const canvas = $('matrixCanvas');
  const ctx = canvas.getContext('2d');
  const barEl = $('matrixBar');
  const pctEl = $('matrixPct');
  const timerEl = $('matrixTimer');

  $('matrixStatus').textContent = message;
  barEl.style.width = '0%';
  pctEl.textContent = '0%';
  timerEl.textContent = `${Math.ceil(MATRIX_MIN_MS / 1000)}s`;
  overlay.classList.remove('hidden');

  initMatrixColumns(canvas);
  ctx.fillStyle = '#000000';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  matrixOnResize = () => {
    initMatrixColumns(canvas);
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
  };
  window.addEventListener('resize', matrixOnResize);
  matrixStartAt = performance.now();
  matrixLastFrame = 0;
  matrixCompleting = false;

  const draw = (ts) => {
    if (!matrixRaf) return;
    if (!matrixCompleting) {
      const elapsed = performance.now() - matrixStartAt;
      const ratio = Math.min(0.99, elapsed / MATRIX_MIN_MS);
      const pct = Math.floor(ratio * 100);
      const secsLeft = Math.max(0, Math.ceil((MATRIX_MIN_MS - elapsed) / 1000));
      barEl.style.width = `${(ratio * 100).toFixed(1)}%`;
      pctEl.textContent = `${pct}%`;
      timerEl.textContent = secsLeft > 0 ? `${secsLeft}s` : 'FINALIZING...';
    }

    if (ts - matrixLastFrame >= 38) {
      matrixLastFrame = ts;
      ctx.fillStyle = 'rgba(0, 0, 0, 0.09)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `700 ${MATRIX_FONT_SIZE}px "JetBrains Mono", "Fira Code", Consolas, monospace`;

      for (let i = 0; i < matrixDrops.length; i++) {
        const y = matrixDrops[i] * MATRIX_FONT_SIZE;
        if (y >= 0) {
          const x = i * MATRIX_FONT_SIZE;
          const prevY = y - MATRIX_FONT_SIZE;
          if (prevY >= 0) {
            ctx.fillStyle = Math.random() > 0.2 ? '#00ff41' : '#00cc33';
            ctx.fillText(Math.random() < 0.5 ? '0' : '1', x, prevY);
          }
          ctx.fillStyle = '#d7ffe8';
          ctx.fillText(Math.random() < 0.5 ? '0' : '1', x, y);
        }
        if (y > canvas.height && Math.random() > 0.965) {
          matrixDrops[i] = Math.floor(Math.random() * -12);
        } else {
          matrixDrops[i]++;
        }
      }
    }
    matrixRaf = requestAnimationFrame(draw);
  };

  matrixRaf = requestAnimationFrame(draw);
}

function stopMatrixRain() {
  if (matrixCycleTimer !== null) {
    clearInterval(matrixCycleTimer);
    matrixCycleTimer = null;
  }
  if (matrixRaf !== null) {
    cancelAnimationFrame(matrixRaf);
    matrixRaf = null;
  }
  if (matrixOnResize) {
    window.removeEventListener('resize', matrixOnResize);
    matrixOnResize = null;
  }
  $('matrixOverlay').classList.add('hidden');
}

// ---------- Welcome typewriter popup ----------
let welcomeTimer = null;
const WELCOME_MESSAGE = '> welcome to zero_key.\nkeep it locked, keep it yours.';

function showWelcomePopup() {
  closeWelcomePopup();
  const msgEl = $('welcomeMsg');
  const subEl = $('welcomeSub');
  msgEl.textContent = '';
  subEl.textContent = '> session secured // ready.';
  $('welcomeModal').classList.remove('hidden');

  let i = 0;
  welcomeTimer = setInterval(() => {
    i++;
    msgEl.textContent = WELCOME_MESSAGE.slice(0, i);
    if (i >= WELCOME_MESSAGE.length) {
      clearInterval(welcomeTimer);
      welcomeTimer = null;
    }
  }, 44);
}

function closeWelcomePopup() {
  if (welcomeTimer !== null) {
    clearInterval(welcomeTimer);
    welcomeTimer = null;
  }
  $('welcomeModal').classList.add('hidden');
}

// ---------- Vault lifecycle ----------
async function enterVault() {
  if (busy) return;
  const err = $('err');
  err.textContent = '';

  if (!window.crypto || !window.crypto.subtle || !window.crypto.randomUUID) {
    err.textContent = '[ERR] Web Crypto requires http://127.0.0.1, localhost, or HTTPS.';
    return;
  }

  const pass = $('passInput').value;
  if (pass.length < 3) {
    err.textContent = '[ERR] Key must be at least 3 characters.';
    return;
  }

  setBusy(true);
  const startedAt = performance.now();
  startMatrixRain('DERIVING KEY // PBKDF2-SHA256');
  try {
    await new Promise(resolve => requestAnimationFrame(resolve));
    const creds = await deriveCredentials(pass);
    $('matrixStatus').textContent = 'AUTHENTICATING // LOADING VAULT';

    const res = await fetch('/api/vault/open', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vault_id: creds.vaultId, auth_token: creds.authTokenB64 }),
    });
    if (!res.ok) {
      const msg = await readErrorMessage(res, `HTTP ${res.status}`);
      err.textContent = `[ERR] ${msg}`;
      return;
    }

    const data = await res.json();

    const remaining = MATRIX_MIN_MS - (performance.now() - startedAt);
    if (remaining > 0) {
      let phaseIdx = 0;
      $('matrixStatus').textContent = MATRIX_PHASES[phaseIdx];
      matrixCycleTimer = setInterval(() => {
        phaseIdx = (phaseIdx + 1) % MATRIX_PHASES.length;
        $('matrixStatus').textContent = MATRIX_PHASES[phaseIdx];
      }, 3200);
      await sleep(remaining);
      clearInterval(matrixCycleTimer);
      matrixCycleTimer = null;
    }
    matrixCompleting = true;
    $('matrixBar').style.width = '100%';
    $('matrixPct').textContent = '100%';
    $('matrixTimer').textContent = '0s';
    $('matrixStatus').textContent = data.layer2_required ? 'LAYER-2 CHECK REQUIRED' : 'ACCESS GRANTED';
    await sleep(300);

    if (data.layer2_required) {
      pendingLayer2 = { creds, kdfSaltB64: data.layer2_kdf_salt };
      stopMatrixRain();
      $('l2UnlockErr').textContent = '';
      $('l2UnlockInput').value = '';
      $('l2UnlockModal').classList.remove('hidden');
      $('l2UnlockInput').focus();
      return;
    }

    await finalizeVaultOpen(creds, data, false, null);
  } catch (e) {
    err.textContent = '[ERR] Backend unreachable or request failed.';
  } finally {
    stopMatrixRain();
    setBusy(false);
  }
}

async function finalizeVaultOpen(creds, data, l2Active, l2Tok) {
  const loadedFiles = [];
  let corruptCount = 0;
  let idx = 0;

  for (const row of (data.files || [])) {
    try {
      const metaIv = b64ToBytes(row.meta_iv);
      const metaCt = b64ToBytes(row.meta_ct);
      const metaBytes = await decryptWithAad(
        creds.aesKey, metaIv, metaCt, `${creds.vaultId}:${row.id}:meta`
      );
      const meta = JSON.parse(dec.decode(metaBytes));
      const ext = getExt(String(meta.name || ''));
      loadedFiles.push({
        id: String(row.id),
        name: String(meta.name || 'unnamed'),
        mime: safeMimeFor(String(meta.name || ''), String(meta.mime || '')),
        category: catOf(ext),
        size: Number(meta.size) || 0,
        chunkCount: Number(row.chunk_count) || Number(meta.chunkCount) || 1,
        chunkSize: Number(meta.chunkSize) || CHUNK_SIZE,
        saved: true,
        addedAt: idx++,
      });
    } catch (_) {
      corruptCount++;
    }
  }

  vaultId = creds.vaultId;
  authTokenB64 = creds.authTokenB64;
  aesKey = creds.aesKey;
  layer2Enabled = Boolean(l2Active);
  layer2TokenB64 = l2Tok || null;
  vaultVersion = Number(data.version) || 1;
  files = loadedFiles;
  pendingDeletes = [];
  deletedSavedBackup = [];
  activeFilter = 'ALL';
  searchQuery = '';
  sortMode = 'recent';
  $('searchInput').value = '';
  $('sortSelect').value = 'recent';

  $('copyIdBtn').textContent = 'ID: ' + vaultId.slice(0, 12).toUpperCase();
  $('copyIdBtn').classList.remove('hidden');
  $('lockBtn').classList.remove('hidden');
  $('hudDot').classList.remove('locked');
  $('shell').classList.add('wide');
  $('loginView').classList.add('hidden');
  $('vaultView').classList.remove('hidden');
  $('passInput').value = '';
  updateKeyStrength();
  updateLayer2UI();

  render();
  if (corruptCount > 0) {
    logStatus(`Loaded ${files.length} item(s); skipped ${corruptCount} corrupted entry(ies).`, 'dirty');
  } else if (files.length > 0) {
    logStatus(`Session active · ${files.length} payload(s) decrypted.`, 'ok');
  } else {
    logStatus('Initialized empty vault.', 'ok');
  }
  showWelcomePopup();
}

function ingestFiles(fileList) {
  if (busy || !aesKey) return;
  let added = 0;
  const skipped = [];

  for (const f of fileList) {
    const ext = getExt(f.name);
    if (!ext || !ALLOWED_EXTS.has(ext)) {
      skipped.push(`${f.name} (unsupported)`);
      continue;
    }
    if (f.size > MAX_FILE_BYTES) {
      skipped.push(`${f.name} (> 5 GB)`);
      continue;
    }

    const id = crypto.randomUUID();
    const mime = safeMimeFor(f.name, f.type);
    const category = catOf(ext);
    const chunkCount = Math.max(1, Math.ceil(f.size / CHUNK_SIZE));

    files.push({
      id,
      name: f.name,
      mime,
      category,
      size: f.size,
      chunkCount,
      chunkSize: CHUNK_SIZE,
      saved: false,
      addedAt: Date.now() + added,
      fileHandle: f,
    });
    added++;
  }

  render();
  if (added > 0 && skipped.length > 0) {
    logStatus(`Staged +${added}; skipped ${skipped.length}: ${skipped.join(', ')}`, 'dirty');
  } else if (added > 0) {
    logStatus(`Staged +${added} file(s). Click SAVE to encrypt & upload.`, 'dirty');
  } else if (skipped.length > 0) {
    logStatus(`Skipped: ${skipped.join(', ')}`, 'dirty');
  }
}

function getVisibleFiles() {
  const q = searchQuery.trim().toLowerCase();
  const filtered = files.filter(f => {
    if (activeFilter === 'STAGED' && f.saved) return false;
    if (activeFilter !== 'ALL' && activeFilter !== 'STAGED' && f.category !== activeFilter) return false;
    if (q && !f.name.toLowerCase().includes(q)) return false;
    return true;
  });

  if (sortMode === 'name') {
    filtered.sort((a, b) => a.name.localeCompare(b.name));
  } else if (sortMode === 'size-desc') {
    filtered.sort((a, b) => b.size - a.size);
  } else if (sortMode === 'size-asc') {
    filtered.sort((a, b) => a.size - b.size);
  } else {
    filtered.sort((a, b) => (b.addedAt || 0) - (a.addedAt || 0));
  }
  return filtered;
}

function render() {
  const totalBytes = files.reduce((a, f) => a + (Number(f.size) || 0), 0);
  const imgCount = files.filter(f => f.category === 'IMG').length;
  const zipCount = files.filter(f => f.category === 'ZIP').length;
  const docCount = files.filter(f => f.category === 'DOC').length;
  const stagedFiles = files.filter(f => !f.saved).length;
  const dirtyTotal = pendingDeletes.length + stagedFiles;

  $('countVal').textContent = String(files.length);
  $('sizeVal').textContent = fmtBytes(totalBytes);
  $('verVal').textContent = 'v' + vaultVersion;
  $('stagedVal').textContent = String(dirtyTotal);
  $('stagedVal').className = dirtyTotal > 0 ? 'metric-val warn' : 'metric-val';

  $('syncDotLabel').textContent = dirtyTotal > 0 ? 'DIRTY' : 'SYNCED';
  $('syncDotLabel').style.color = dirtyTotal > 0 ? 'var(--warn)' : 'var(--green)';

  $('fcAll').textContent = String(files.length);
  $('fcImg').textContent = String(imgCount);
  $('fcZip').textContent = String(zipCount);
  $('fcDoc').textContent = String(docCount);
  $('fcStaged').textContent = String(stagedFiles);

  $('filterNav').querySelectorAll('button[data-filter]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.filter === activeFilter);
    if (btn.dataset.filter === 'STAGED') {
      btn.classList.toggle('has-warn', stagedFiles > 0);
    }
  });

  $('dirtyBadge').textContent = `UNSAVED (${dirtyTotal})`;
  $('dirtyBadge').classList.toggle('hidden', dirtyTotal === 0);
  $('discardBtn').classList.toggle('hidden', dirtyTotal === 0);

  const visible = getVisibleFiles();
  $('listHead').classList.toggle('hidden', visible.length === 0);

  const listEl = $('fileList');
  listEl.replaceChildren();

  if (!visible.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';

    const title = document.createElement('div');
    title.className = 'empty-title';
    title.textContent = files.length === 0
      ? '[ EMPTY_VAULT :: NO_PAYLOADS_STORED ]'
      : '[ NO_MATCHING_PAYLOADS ]';

    const sub = document.createElement('div');
    sub.className = 'empty-sub';
    sub.textContent = files.length === 0
      ? 'Drop files anywhere in this deck or click below to stage them for 16 MB chunked AES-256-GCM encryption.'
      : 'Try clearing your search query or switching the active filter.';

    empty.append(title, sub);

    if (files.length === 0) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-cyan btn-sm';
      btn.textContent = '+ SELECT_FILES_TO_STAGE';
      btn.addEventListener('click', () => { if (!busy) $('fileInput').click(); });

      const chips = document.createElement('div');
      chips.className = 'type-chips';
      for (const t of ALLOWED_LIST) {
        const c = document.createElement('span');
        c.className = 'type-chip';
        c.textContent = t;
        chips.appendChild(c);
      }
      empty.append(btn, chips);
    }

    listEl.appendChild(empty);
    return;
  }

  for (const f of visible) {
    const item = document.createElement('div');
    item.className = `item cat-${f.category}${f.saved ? '' : ' staged'}`;

    const ext = getExt(f.name).toUpperCase() || f.category;
    const badge = document.createElement('div');
    badge.className = 'ext-badge';
    badge.textContent = '.' + ext.slice(0, 4);

    const meta = document.createElement('div');
    meta.className = 'item-meta';

    const nameEl = document.createElement('div');
    nameEl.className = 'item-name';
    nameEl.textContent = f.name;
    nameEl.title = f.name;

    const subEl = document.createElement('div');
    subEl.className = 'item-sub';

    const catPill = document.createElement('span');
    catPill.className = 'pill';
    catPill.textContent = f.category;
    subEl.appendChild(catPill);

    const statePill = document.createElement('span');
    statePill.className = f.saved ? 'pill' : 'pill warn';
    statePill.textContent = f.saved ? 'ENCRYPTED' : 'STAGED';
    subEl.appendChild(statePill);

    const chunkSpan = document.createElement('span');
    chunkSpan.textContent = f.chunkCount > 1 ? `${f.chunkCount} chunks · AES-GCM` : 'AES-256-GCM';
    subEl.appendChild(chunkSpan);

    meta.append(nameEl, subEl);

    const sizeEl = document.createElement('div');
    sizeEl.className = 'item-size';
    sizeEl.textContent = fmtBytes(f.size);

    const actions = document.createElement('div');
    actions.className = 'item-actions';

    if (f.category === 'IMG' && f.size <= MAX_PREVIEW_BYTES) {
      const viewBtn = document.createElement('button');
      viewBtn.type = 'button';
      viewBtn.className = 'btn-ghost btn-sm';
      viewBtn.textContent = 'VIEW';
      viewBtn.dataset.action = 'view';
      viewBtn.dataset.id = f.id;
      actions.appendChild(viewBtn);
    }

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.className = 'btn-cyan btn-sm';
    dlBtn.textContent = 'GET';
    dlBtn.dataset.action = 'get';
    dlBtn.dataset.id = f.id;

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-danger btn-sm';
    delBtn.textContent = 'DEL';
    delBtn.dataset.action = 'del';
    delBtn.dataset.id = f.id;

    actions.append(dlBtn, delBtn);
    item.append(badge, meta, sizeEl, actions);
    listEl.appendChild(item);
  }
}

async function fetchAndDecryptChunk(f, index) {
  const payload = {
    vault_id: vaultId,
    auth_token: authTokenB64,
    id: f.id,
    index,
  };
  if (layer2TokenB64) payload.layer2_token = layer2TokenB64;
  const signRes = await fetch('/api/file/chunk/sign', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!signRes.ok) {
    throw new Error(await readErrorMessage(signRes, `HTTP ${signRes.status}`));
  }
  const { url } = await signRes.json();
  const res = await fetch(url, { method: 'GET' });
  if (!res.ok) {
    throw new Error(`Storage download failed (HTTP ${res.status})`);
  }
  const raw = new Uint8Array(await res.arrayBuffer());
  if (raw.length < IV_BYTES + TAG_BYTES) {
    throw new Error(`Corrupted chunk ${index}`);
  }
  const iv = raw.subarray(0, IV_BYTES);
  const ct = raw.subarray(IV_BYTES);
  const isFinal = index === f.chunkCount - 1 ? 1 : 0;
  return decryptWithAad(aesKey, iv, ct, `${vaultId}:${f.id}:chunk:${index}:${isFinal}`);
}

async function previewFile(id) {
  if (busy) return;
  const f = files.find(x => x.id === id);
  if (!f || f.category !== 'IMG') return;
  if (f.size > MAX_PREVIEW_BYTES) {
    logStatus('Image is larger than 100 MB preview limit; use GET instead.', 'dirty');
    return;
  }

  setBusy(true);
  transferAbort = false;
  try {
    let blob;
    if (!f.saved && f.fileHandle) {
      blob = f.fileHandle;
    } else {
      const startedAt = performance.now();
      const parts = [];
      let done = 0;
      for (let i = 0; i < f.chunkCount; i++) {
        if (transferAbort) {
          logStatus('Preview cancelled.', 'dirty');
          return;
        }
        showTransfer(`Decrypting preview: ${f.name}`, done, f.size, startedAt);
        const plain = await fetchAndDecryptChunk(f, i);
        parts.push(plain);
        done += plain.byteLength;
      }
      const imgMime = SAFE_IMG_MIME[getExt(f.name)] || 'application/octet-stream';
      blob = new Blob(parts, { type: imgMime });
    }
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = URL.createObjectURL(blob);
    $('previewImg').src = previewUrl;
    $('previewModal').classList.remove('hidden');
    logStatus(`Previewing: ${f.name}`, 'ok');
  } catch (e) {
    logStatus(`Preview failed: ${e.message || 'Decryption error.'}`, 'err');
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

function closePreview() {
  $('previewModal').classList.add('hidden');
  $('previewImg').removeAttribute('src');
  if (previewUrl) {
    URL.revokeObjectURL(previewUrl);
    previewUrl = null;
  }
}

async function downloadFile(id) {
  if (busy) return;
  const f = files.find(x => x.id === id);
  if (!f) return;

  if (!f.saved && f.fileHandle) {
    const url = URL.createObjectURL(f.fileHandle);
    const a = document.createElement('a');
    a.href = url;
    a.download = f.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    logStatus(`Downloaded staged file: ${f.name}`, 'ok');
    return;
  }

  const canStream = typeof window.showSaveFilePicker === 'function';
  const useStream = canStream && f.size > STREAM_SAVE_THRESHOLD;

  if (!canStream && f.size > FALLBACK_BLOB_MAX) {
    logStatus('Files over 512 MB need Chrome or Edge for streaming save to disk.', 'err');
    return;
  }

  let writable = null;
  if (useStream) {
    try {
      const handle = await window.showSaveFilePicker({ suggestedName: f.name });
      writable = await handle.createWritable();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      logStatus(`Could not open destination file: ${e.message || 'Permission denied.'}`, 'err');
      return;
    }
  }

  setBusy(true);
  transferAbort = false;
  const startedAt = performance.now();
  try {
    let done = 0;
    const parts = writable ? null : [];
    showTransfer(`Downloading: ${f.name}`, 0, f.size, startedAt);

    for (let i = 0; i < f.chunkCount; i++) {
      if (transferAbort) {
        if (writable) await writable.abort();
        logStatus(`Download cancelled: ${f.name}`, 'dirty');
        return;
      }
      const plain = await fetchAndDecryptChunk(f, i);
      if (writable) {
        await writable.write(plain);
      } else {
        parts.push(plain);
      }
      done += plain.byteLength;
      showTransfer(`Downloading: ${f.name} (chunk ${i + 1}/${f.chunkCount})`, done, f.size, startedAt);
    }

    if (writable) {
      await writable.close();
      writable = null;
    } else {
      const url = URL.createObjectURL(new Blob(parts, { type: f.mime }));
      const a = document.createElement('a');
      a.href = url;
      a.download = f.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
    }
    logStatus(`Decrypted & saved: ${f.name} (${fmtBytes(f.size)})`, 'ok');
  } catch (e) {
    if (writable) {
      try { await writable.abort(); } catch (_) {}
    }
    logStatus(`Download failed: ${e.message || 'Decryption error.'}`, 'err');
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

function deleteFile(id) {
  if (busy) return;
  const idx = files.findIndex(x => x.id === id);
  if (idx === -1) return;
  const [removed] = files.splice(idx, 1);
  if (removed.saved && !pendingDeletes.includes(removed.id)) {
    pendingDeletes.push(removed.id);
    deletedSavedBackup.push(removed);
  }
  render();
  if (isDirty()) {
    logStatus(`Marked "${removed.name}" for removal. Commit with SAVE.`, 'dirty');
  } else {
    logStatus(`Removed unsaved "${removed.name}".`, 'ok');
  }
}

function discardPendingChanges() {
  if (busy || !isDirty()) return;
  if (!confirm('Discard all unsaved additions and removals?')) return;
  files = files.filter(f => f.saved).concat(deletedSavedBackup);
  pendingDeletes = [];
  deletedSavedBackup = [];
  render();
  logStatus('Discarded all pending changes.', 'ok');
}

async function abortStagingUpload(fileId) {
  try {
    const payload = { vault_id: vaultId, auth_token: authTokenB64, id: fileId };
    if (layer2TokenB64) payload.layer2_token = layer2TokenB64;
    await fetch('/api/file/upload/abort', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch (_) {}
}

async function saveVault() {
  if (busy) return false;
  const toUpload = files.filter(f => !f.saved);
  const toDelete = [...pendingDeletes];

  if (!toUpload.length && !toDelete.length) {
    logStatus('No pending changes.', 'ok');
    return true;
  }

  setBusy(true);
  transferAbort = false;
  try {
    let completed = 0;
    const totalOps = toDelete.length + toUpload.length;

    for (const delId of toDelete) {
      if (transferAbort) {
        logStatus('Save cancelled.', 'dirty');
        render();
        return false;
      }
      logStatus(`Deleting staged removal (${completed + 1}/${totalOps})...`);
      const delPayload = {
        vault_id: vaultId,
        auth_token: authTokenB64,
        id: delId,
        expected_version: vaultVersion,
      };
      if (layer2TokenB64) delPayload.layer2_token = layer2TokenB64;
      const res = await fetch('/api/file/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(delPayload),
      });
      if (!res.ok) {
        const msg = await readErrorMessage(res, `HTTP ${res.status}`);
        logStatus(`Save stopped: ${msg}`, 'err');
        render();
        return false;
      }
      const data = await res.json();
      vaultVersion = Number(data.version) || (vaultVersion + 1);
      pendingDeletes = pendingDeletes.filter(x => x !== delId);
      deletedSavedBackup = deletedSavedBackup.filter(x => x.id !== delId);
      completed++;
    }

    for (const f of toUpload) {
      const fileObj = f.fileHandle;
      if (!fileObj) {
        logStatus(`Save stopped: missing file handle for "${f.name}".`, 'err');
        render();
        return false;
      }
      const chunkCount = Math.max(1, Math.ceil(fileObj.size / CHUNK_SIZE));
      const startedAt = performance.now();
      let sentBytes = 0;

      showTransfer(`Encrypting & uploading: ${f.name}`, 0, fileObj.size, startedAt);
      let signedUrls = {};
      const SIGN_BATCH = 16;

      for (let i = 0; i < chunkCount; i++) {
        if (transferAbort) {
          await abortStagingUpload(f.id);
          logStatus(`Upload cancelled: "${f.name}" left staged.`, 'dirty');
          render();
          return false;
        }
        if (!signedUrls[i]) {
          const indices = [];
          for (let j = i; j < Math.min(chunkCount, i + SIGN_BATCH); j++) indices.push(j);
          const signBody = { vault_id: vaultId, auth_token: authTokenB64, id: f.id, indices };
          if (layer2TokenB64) signBody.layer2_token = layer2TokenB64;
          const signRes = await fetch('/api/file/upload/sign', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(signBody),
          });
          if (!signRes.ok) {
            await abortStagingUpload(f.id);
            const msg = await readErrorMessage(signRes, `HTTP ${signRes.status}`);
            logStatus(`Save stopped signing "${f.name}": ${msg}`, 'err');
            render();
            return false;
          }
          const signData = await signRes.json();
          signedUrls = { ...signedUrls, ...(signData.urls || {}) };
        }

        const start = i * CHUNK_SIZE;
        const end = Math.min(fileObj.size, start + CHUNK_SIZE);
        const plainBytes = new Uint8Array(await fileObj.slice(start, end).arrayBuffer());
        const isFinal = i === chunkCount - 1 ? 1 : 0;
        const { iv, ct } = await encryptWithAad(
          aesKey, plainBytes, `${vaultId}:${f.id}:chunk:${i}:${isFinal}`
        );
        const framed = concatBytes(iv, ct);

        const res = await fetch(signedUrls[i], {
          method: 'PUT',
          headers: { 'Content-Type': 'application/octet-stream' },
          body: framed,
        });
        if (!res.ok) {
          await abortStagingUpload(f.id);
          logStatus(`Save stopped on "${f.name}" chunk ${i + 1}: Storage HTTP ${res.status}`, 'err');
          render();
          return false;
        }
        sentBytes += plainBytes.byteLength;
        showTransfer(
          `Uploading: ${f.name} (chunk ${i + 1}/${chunkCount})`,
          sentBytes,
          fileObj.size,
          startedAt
        );
      }

      const metaObj = {
        name: f.name,
        mime: f.mime,
        category: f.category,
        size: fileObj.size,
        chunkSize: CHUNK_SIZE,
        chunkCount,
      };
      const metaEnc = await encryptWithAad(
        aesKey, enc.encode(JSON.stringify(metaObj)), `${vaultId}:${f.id}:meta`
      );

      logStatus(`Committing "${f.name}" (${completed + 1}/${totalOps})...`);
      const commitPayload = {
        vault_id: vaultId,
        auth_token: authTokenB64,
        id: f.id,
        expected_version: vaultVersion,
        chunk_count: chunkCount,
        meta_iv: bufToB64(metaEnc.iv),
        meta_ct: bufToB64(metaEnc.ct),
      };
      if (layer2TokenB64) commitPayload.layer2_token = layer2TokenB64;
      const commitRes = await fetch('/api/file/upload/commit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(commitPayload),
      });
      if (!commitRes.ok) {
        await abortStagingUpload(f.id);
        const msg = await readErrorMessage(commitRes, `HTTP ${commitRes.status}`);
        logStatus(`Commit failed on "${f.name}": ${msg}`, 'err');
        render();
        return false;
      }

      const commitData = await commitRes.json();
      vaultVersion = Number(commitData.version) || (vaultVersion + 1);
      f.size = fileObj.size;
      f.chunkCount = chunkCount;
      f.saved = true;
      delete f.fileHandle;
      completed++;
    }

    render();
    logStatus(`Committed ${completed} change(s) to cloud vault (v${vaultVersion}).`, 'ok');
    return true;
  } catch (e) {
    render();
    logStatus(`Save failed: ${e.message || 'backend unreachable.'}`, 'err');
    return false;
  } finally {
    hideTransfer();
    setBusy(false);
  }
}

async function saveAndExit() {
  const ok = await saveVault();
  if (ok) exitVault(true);
}

function exitVault(skipConfirm = false) {
  if (!skipConfirm && isDirty() && !confirm('Discard uncommitted changes?')) return;
  vaultId = null;
  authTokenB64 = null;
  aesKey = null;
  layer2Enabled = false;
  layer2TokenB64 = null;
  vaultVersion = 0;
  files = [];
  pendingDeletes = [];
  deletedSavedBackup = [];
  activeFilter = 'ALL';
  searchQuery = '';
  transferAbort = true;
  dragDepth = 0;
  hideTransfer();
  closePreview();
  closeWelcomePopup();
  closeLayer2Config();
  closeLayer2Unlock();
  updateLayer2UI();
  $('passInput').value = '';
  $('passInput').type = 'password';
  $('toggleMaskBtn').textContent = 'SHOW';
  updateKeyStrength();
  $('err').textContent = '';
  $('status').textContent = '> Ready.';
  $('status').className = 'console-log';
  $('copyIdBtn').classList.add('hidden');
  $('lockBtn').classList.add('hidden');
  $('hudDot').classList.add('locked');
  $('shell').classList.remove('wide', 'drag-active');
  $('vaultView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
}

// Event bindings (no inline handlers)
$('toggleMaskBtn').addEventListener('click', toggleMask);
$('genKeyBtn').addEventListener('click', genKey);
$('passInput').addEventListener('input', updateKeyStrength);
$('enterBtn').addEventListener('click', enterVault);
$('copyIdBtn').addEventListener('click', copyVaultId);
$('lockBtn').addEventListener('click', () => exitVault(false));
$('quickAddBtn').addEventListener('click', () => { if (!busy) $('fileInput').click(); });
$('discardBtn').addEventListener('click', discardPendingChanges);
$('saveBtn').addEventListener('click', saveVault);
$('saveExitBtn').addEventListener('click', saveAndExit);
$('cancelTransferBtn').addEventListener('click', () => { transferAbort = true; });
$('closePreviewBtn').addEventListener('click', closePreview);
$('previewModal').addEventListener('click', closePreview);
$('previewBox').addEventListener('click', (e) => e.stopPropagation());
$('welcomeOkBtn').addEventListener('click', closeWelcomePopup);
$('welcomeModal').addEventListener('click', closeWelcomePopup);
$('welcomeBox').addEventListener('click', (e) => e.stopPropagation());

// Layer-2 optional security bindings
$('addL2Btn').addEventListener('click', () => openLayer2Config('enable'));
$('changeL2Btn').addEventListener('click', () => openLayer2Config('change'));
$('removeL2Btn').addEventListener('click', () => openLayer2Config('disable'));
$('l2ConfigCancelBtn').addEventListener('click', closeLayer2Config);
$('l2ConfigSaveBtn').addEventListener('click', submitLayer2Config);
$('l2ConfigBox').addEventListener('click', (e) => e.stopPropagation());
$('l2NewInput').addEventListener('input', updateLayer2Checks);
$('l2ConfirmInput').addEventListener('input', updateLayer2Checks);
$('l2NewEyeBtn').addEventListener('click', () => {
  const inp = $('l2NewInput');
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  $('l2ConfirmInput').type = inp.type;
  $('l2NewEyeBtn').textContent = show ? 'HIDE' : 'SHOW';
});
$('l2GenBtn').addEventListener('click', () => {
  const k = generateLayer2Key();
  $('l2NewInput').type = 'text';
  $('l2ConfirmInput').type = 'text';
  $('l2NewEyeBtn').textContent = 'HIDE';
  $('l2NewInput').value = k;
  $('l2ConfirmInput').value = k;
  updateLayer2Checks();
});
$('l2UnlockCancelBtn').addEventListener('click', closeLayer2Unlock);
$('l2UnlockSubmitBtn').addEventListener('click', submitLayer2Unlock);
$('l2UnlockInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') submitLayer2Unlock();
});
$('l2UnlockEyeBtn').addEventListener('click', () => {
  const inp = $('l2UnlockInput');
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  $('l2UnlockEyeBtn').textContent = show ? 'HIDE' : 'SHOW';
});

$('filterNav').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-filter]');
  if (!btn) return;
  activeFilter = btn.dataset.filter;
  render();
});

$('searchInput').addEventListener('input', (e) => {
  searchQuery = e.target.value;
  render();
});

$('sortSelect').addEventListener('change', (e) => {
  sortMode = e.target.value;
  render();
});

$('fileList').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn || busy) return;
  const { action, id } = btn.dataset;
  if (action === 'view') previewFile(id);
  else if (action === 'get') downloadFile(id);
  else if (action === 'del') deleteFile(id);
});

$('dropZone').addEventListener('click', () => { if (!busy) $('fileInput').click(); });

// Drag-and-drop anywhere on the active vault shell
const shellEl = $('shell');
shellEl.addEventListener('dragenter', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
  dragDepth++;
  shellEl.classList.add('drag-active');
  $('dropZone').classList.add('drag');
});
shellEl.addEventListener('dragover', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
});
shellEl.addEventListener('dragleave', () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) {
    shellEl.classList.remove('drag-active');
    $('dropZone').classList.remove('drag');
  }
});
shellEl.addEventListener('drop', (e) => {
  if (!aesKey || busy) return;
  e.preventDefault();
  dragDepth = 0;
  shellEl.classList.remove('drag-active');
  $('dropZone').classList.remove('drag');
  if (e.dataTransfer?.files?.length) ingestFiles(e.dataTransfer.files);
});

$('fileInput').addEventListener('change', (e) => {
  if (e.target.files?.length) ingestFiles(e.target.files);
  e.target.value = '';
});

$('passInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') enterVault();
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('previewModal').classList.contains('hidden')) {
    closePreview();
  }
  if ((e.key === 'Escape' || e.key === 'Enter') && !$('welcomeModal').classList.contains('hidden')) {
    closeWelcomePopup();
  }
});

window.addEventListener('beforeunload', (e) => {
  if (vaultId && isDirty()) {
    e.preventDefault();
    e.returnValue = '';
  }
});
