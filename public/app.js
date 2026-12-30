import {
  MAX_ENVELOPE_BYTES,
  validateUsername,
} from '../src/protocol.js';
import {
  buildPayloadWeb,
  computeSafetyNumberWeb,
  createEnvelopeWeb,
  decryptPrivateKeyVault,
  deriveAuthAndVaultKeys,
  derivePublicKeyFromPrivatePemWeb,
  encryptPrivateKeyVault,
  generateKeyPairWeb,
  generateRandomSaltBase64,
  openEnvelopeWeb,
  sha256HexWeb,
} from './webCryptoEngine.js';

const SESSION_KEY = 'cipherrelay.session.v1';
const ACTIVE_PEER_KEY = 'cipherrelay.activePeer.v1';
const PREFS_KEY_PREFIX = 'cipherrelay.prefs.v1.';
const MAX_RAW_FILE_BYTES = 11 * 1024 * 1024;
const SVG_NS = 'http://www.w3.org/2000/svg';

const IMAGE_MIME_BY_EXT = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  avif: 'image/avif',
  bmp: 'image/bmp',
};

const AUDIO_EXTS = new Set(['webm', 'ogg', 'opus', 'mp3', 'wav', 'm4a', 'aac']);

const ICON_PATHS = {
  'message-circle': ['M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z'],
  message: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'],
  settings: ['M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z', 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.84 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.67 0-1.25.4-1.51 1z'],
  shield: ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
  search: ['M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z', 'M21 21l-4.35-4.35'],
  plus: ['M12 5v14', 'M5 12h14'],
  edit: ['M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7', 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z'],
  'arrow-left': ['M19 12H5', 'M12 19l-7-7 7-7'],
  lock: ['M5 11h14v10H5z', 'M7 11V7a5 5 0 0 1 10 0v4'],
  file: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z', 'M14 2v6h6'],
  image: ['M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5z', 'M8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z', 'M21 15l-5-5L5 21'],
  mic: ['M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z', 'M19 10v2a7 7 0 0 1-14 0v-2', 'M12 19v4', 'M8 23h8'],
  play: ['M6 4l14 8-14 8V4z'],
  pause: ['M6 4h4v16H6z', 'M14 4h4v16h-4z'],
  paperclip: ['M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48'],
  send: ['M22 2L11 13', 'M22 2l-7 20-4-9-9-4 20-7z'],
  download: ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M7 10l5 5 5-5', 'M12 15V3'],
  x: ['M18 6L6 18', 'M6 6l12 12'],
  check: ['M20 6L9 17l-5-5'],
  'check-double': ['M18 6L7 17l-5-5', 'M22 10l-7.5 7.5L13 16'],
  clock: ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z', 'M12 6v6l4 2'],
  'alert-circle': ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z', 'M12 8v4', 'M12 16h.01'],
  smartphone: ['M17 2H7a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2z', 'M12 18h.01'],
  terminal: ['M4 17l6-6-6-6', 'M12 19h8'],
  'chevron-right': ['M9 18l6-6-6-6'],
  'chevron-down': ['M6 9l6 6 6-6'],
  info: ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z', 'M12 16v-4', 'M12 8h.01'],
  pin: ['M12 17v5', 'M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z'],
  'bell-off': ['M13.73 21a2 2 0 0 1-3.46 0', 'M18.63 13A17.89 17.89 0 0 1 18 8', 'M6.26 6.26A5.86 5.86 0 0 0 6 8c0 7-3 9-3 9h14', 'M18 8a6 6 0 0 0-9.33-5', 'M1 1l22 22'],
  reply: ['M9 17l-5-5 5-5', 'M4 12h11a4 4 0 0 1 4 4v1'],
  copy: ['M9 9h13v13H9z', 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'],
  forward: ['M15 14l5-5-5-5', 'M4 20v-7a4 4 0 0 1 4-4h12'],
  key: ['M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4'],
  refresh: ['M23 4v6h-6', 'M1 20v-6h6', 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10', 'M1 14l4.64 4.36A9 9 0 0 0 20.49 15'],
};

const defaultPrefs = () => ({
  pinnedPeers: [],
  mutedPeers: [],
  verifiedFingerprints: {},
  enterToSend: true,
  soundAlerts: true,
});

const state = {
  session: null,
  prefs: defaultPrefs(),
  directory: new Map(),
  rawMessages: [],
  decodedById: new Map(),
  seenNonces: new Map(),
  draftPeers: new Set(),
  pendingMessages: [],

  isLoadingMessages: false,
  loadError: null,
  directoryError: null,
  isSending: false,
  isSubmittingAuth: false,
  activeNav: 'chats',
  activePeer: '',
  renderedPeer: '',
  scrollStateByPeer: new Map(),
  searchQuery: '',
  newChatQuery: '',
  forwardQuery: '',
  sharedMediaTab: 'all',

  composeFile: null,
  replyTo: null,
  forwardSource: null,
  eventSource: null,

  blobUrlCache: new Map(),
  voiceRecorder: null,
  voicePlayback: null,
  audioCtx: null,

  modalStack: [],
  lastFocusByModal: new Map(),
  confirmResolver: null,
  lightboxAsset: null,
};

const $ = (id) => document.getElementById(id);

function clearEl(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function icon(name, cls = '') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.9');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', cls ? `ico ${cls}` : 'ico');
  for (const d of ICON_PATHS[name] || ICON_PATHS.lock) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.appendChild(p);
  }
  return svg;
}

function hydrateIcons() {
  for (const host of document.querySelectorAll('[data-icon]')) {
    clearEl(host);
    host.appendChild(icon(host.dataset.icon));
  }
}

function announce(message) {
  const region = $('srAnnouncer');
  if (!region) return;
  region.textContent = '';
  requestAnimationFrame(() => {
    region.textContent = message;
  });
}

function showToast(kind, message) {
  const container = $('toastContainer');
  if (kind === 'ok') {
    for (const prev of container.querySelectorAll('.toast-ok')) prev.remove();
  }
  while (container.children.length >= 2) {
    container.removeChild(container.firstChild);
  }
  const toast = el('div', `toast toast-${kind}`);
  toast.appendChild(el('span', '', message));
  const closeBtn = el('button', 'toast-close');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Dismiss notification');
  closeBtn.appendChild(icon('x'));
  closeBtn.addEventListener('click', () => toast.remove());
  toast.appendChild(closeBtn);
  container.appendChild(toast);
  setTimeout(() => {
    if (toast.isConnected) toast.remove();
  }, kind === 'err' ? 5000 : 3200);
}

function createContactRow({ username, subtitle, onClick }) {
  const isSelf = username === state.session?.username;
  const btn = el('button', 'switcher-row');
  btn.type = 'button';
  btn.setAttribute('role', 'listitem');
  btn.appendChild(el('span', `avatar avatar-sm ${avatarColorClass(username)}`, initials(username)));
  const meta = el('div', 'switcher-row-meta');
  meta.appendChild(el('strong', '', isSelf ? `${username} (You)` : username));
  meta.appendChild(el('small', '', isSelf ? 'Save notes and files to yourself' : subtitle));
  btn.appendChild(meta);
  btn.addEventListener('click', onClick);
  return btn;
}

function exportSessionKeyPem(kind) {
  if (!state.session) return;
  const isPrivate = kind === 'private';
  triggerDownload(
    `${state.session.username}_${isPrivate ? 'private' : 'public'}.pem`,
    isPrivate ? state.session.privatePem : state.session.publicPem
  );
  showToast('ok', isPrivate ? 'Private key exported' : 'Public key exported');
}

// Formatting & File Helpers --------------------------------------------------

function avatarColorClass(username) {
  let h = 0;
  for (let i = 0; i < String(username || '').length; i += 1) {
    h = ((h << 5) - h + username.charCodeAt(i)) | 0;
  }
  return `avatar-c${Math.abs(h) % 8}`;
}

function initials(username) {
  const clean = String(username || '').replace(/[^a-zA-Z0-9]/g, '');
  return (clean.slice(0, 2) || '?').toUpperCase();
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDuration(sec) {
  const total = Math.max(0, Math.floor(sec || 0));
  const mins = Math.floor(total / 60);
  const rem = total % 60;
  return `${mins}:${String(rem).padStart(2, '0')}`;
}

function formatTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatListTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return formatTime(iso);
  const y = new Date(now);
  y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

function formatDateDivider(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return 'Today';
  const y = new Date(now);
  y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
}

function getFileExtension(filename) {
  const parts = String(filename || '').toLowerCase().split('.');
  return parts.length > 1 ? parts.pop() : '';
}

function getFileCategory(filename) {
  const ext = getFileExtension(filename);
  if (IMAGE_MIME_BY_EXT[ext]) return 'image';
  if (AUDIO_EXTS.has(ext)) return 'audio';
  return 'file';
}

function getImageMime(filename) {
  return IMAGE_MIME_BY_EXT[getFileExtension(filename)] || 'application/octet-stream';
}

function getCachedBlobUrl(cacheKey, bytes, mime = 'application/octet-stream') {
  if (state.blobUrlCache.has(cacheKey)) {
    return state.blobUrlCache.get(cacheKey);
  }
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  state.blobUrlCache.set(cacheKey, url);
  return url;
}

function revokeBlobUrl(cacheKey) {
  const url = state.blobUrlCache.get(cacheKey);
  if (url) {
    URL.revokeObjectURL(url);
    state.blobUrlCache.delete(cacheKey);
  }
}

function revokeAllBlobUrls() {
  for (const url of state.blobUrlCache.values()) {
    URL.revokeObjectURL(url);
  }
  state.blobUrlCache.clear();
}

function triggerDownload(filename, contentOrBytes, mime = 'application/octet-stream') {
  const blob = contentOrBytes instanceof Uint8Array
    ? new Blob([contentOrBytes], { type: mime })
    : new Blob([String(contentOrBytes)], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below
    }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'sr-only';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  return ok;
}

// API & Persistence ----------------------------------------------------------

async function apiJson(method, endpoint, body, useAuth = true) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json; charset=utf-8';
  if (useAuth && state.session?.token) {
    headers.Authorization = `Bearer ${state.session.token}`;
  }
  const res = await fetch(endpoint, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = {};
  }
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.statusCode = res.status;
    throw err;
  }
  return data;
}

function saveSessionStorage(sess) {
  window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(sess));
}

function loadSessionStorage() {
  try {
    const raw = window.sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed?.token && parsed?.username && parsed?.privatePem && parsed?.publicPem) {
      return parsed;
    }
  } catch {
    // Ignore malformed session data.
  }
  return null;
}

function clearSessionStorage() {
  window.sessionStorage.removeItem(SESSION_KEY);
  window.sessionStorage.removeItem(ACTIVE_PEER_KEY);
}

function saveActivePeerStorage(peer) {
  if (peer) {
    window.sessionStorage.setItem(ACTIVE_PEER_KEY, peer);
  } else {
    window.sessionStorage.removeItem(ACTIVE_PEER_KEY);
  }
}

function loadActivePeerStorage() {
  return window.sessionStorage.getItem(ACTIVE_PEER_KEY) || '';
}

function loadUserPrefs(username) {
  try {
    const raw = window.localStorage.getItem(`${PREFS_KEY_PREFIX}${username}`);
    if (!raw) return defaultPrefs();
    const parsed = JSON.parse(raw);
    return {
      pinnedPeers: Array.isArray(parsed.pinnedPeers) ? parsed.pinnedPeers : [],
      mutedPeers: Array.isArray(parsed.mutedPeers) ? parsed.mutedPeers : [],
      verifiedFingerprints: parsed.verifiedFingerprints && typeof parsed.verifiedFingerprints === 'object'
        ? parsed.verifiedFingerprints
        : {},
      enterToSend: parsed.enterToSend !== false,
      soundAlerts: parsed.soundAlerts !== false,
    };
  } catch {
    return defaultPrefs();
  }
}

function saveUserPrefs() {
  if (!state.session?.username) return;
  try {
    window.localStorage.setItem(
      `${PREFS_KEY_PREFIX}${state.session.username}`,
      JSON.stringify(state.prefs)
    );
  } catch {
    // Ignore storage quota issues.
  }
}

function isPeerPinned(peer) {
  return state.prefs.pinnedPeers.includes(peer);
}

function isPeerMuted(peer) {
  return state.prefs.mutedPeers.includes(peer);
}

function togglePeerPin(peer) {
  const idx = state.prefs.pinnedPeers.indexOf(peer);
  if (idx === -1) {
    state.prefs.pinnedPeers.push(peer);
    showToast('ok', `Pinned ${peer}`);
  } else {
    state.prefs.pinnedPeers.splice(idx, 1);
    showToast('ok', `Unpinned ${peer}`);
  }
  saveUserPrefs();
  updateChatHeaderFlags();
  renderChatList();
  if (state.activeNav === 'contact') renderContactProfile();
}

function togglePeerMute(peer) {
  const idx = state.prefs.mutedPeers.indexOf(peer);
  if (idx === -1) {
    state.prefs.mutedPeers.push(peer);
    showToast('ok', `Muted notifications for ${peer}`);
  } else {
    state.prefs.mutedPeers.splice(idx, 1);
    showToast('ok', `Unmuted notifications for ${peer}`);
  }
  saveUserPrefs();
  updateChatHeaderFlags();
  renderChatList();
  if (state.activeNav === 'contact') renderContactProfile();
}

// Accessible Modals & Confirmation Dialog ------------------------------------

function getFocusableElements(container) {
  return [...container.querySelectorAll(
    'button:not([disabled]), [href], input:not([disabled]), textarea:not([disabled]), select:not([disabled]), details > summary, [tabindex]:not([tabindex="-1"])'
  )].filter((node) => !node.classList.contains('hidden') && node.offsetParent !== null);
}

function openModal(id) {
  const modal = $(id);
  if (!modal) return;
  if (!state.modalStack.includes(id)) {
    state.lastFocusByModal.set(id, document.activeElement);
    state.modalStack.push(id);
  }
  modal.classList.remove('hidden');

  requestAnimationFrame(() => {
    const focusables = getFocusableElements(modal);
    const preferred = focusables.find((node) =>
      node.matches('input[type="search"], input[type="text"], #btnConfirmCancel')
    ) || focusables[0];
    if (preferred) preferred.focus();
  });
}

function closeModal(id) {
  const modal = $(id);
  if (!modal || modal.classList.contains('hidden')) return;
  modal.classList.add('hidden');
  state.modalStack = state.modalStack.filter((mId) => mId !== id);

  if (id === 'modalConfirm' && state.confirmResolver) {
    const resolve = state.confirmResolver;
    state.confirmResolver = null;
    resolve(false);
  }

  const prevFocus = state.lastFocusByModal.get(id);
  state.lastFocusByModal.delete(id);
  if (prevFocus && typeof prevFocus.focus === 'function' && prevFocus.isConnected) {
    prevFocus.focus();
  }
}

function closeTopModal() {
  if (state.modalStack.length === 0) return false;
  const topId = state.modalStack[state.modalStack.length - 1];
  closeModal(topId);
  return true;
}

function confirmAction({ title, message, confirmLabel = 'Confirm', danger = true }) {
  return new Promise((resolve) => {
    if (state.confirmResolver) {
      state.confirmResolver(false);
    }
    state.confirmResolver = resolve;
    $('confirmTitle').textContent = title;
    $('confirmMessage').textContent = message;
    const proceedBtn = $('btnConfirmProceed');
    proceedBtn.textContent = confirmLabel;
    proceedBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
    openModal('modalConfirm');
  });
}

// Sound Notification & Voice Audio Playback ----------------------------------

function getAudioContext() {
  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) return null;
  if (!state.audioCtx) {
    state.audioCtx = new Ctx();
  }
  if (state.audioCtx.state === 'suspended') {
    state.audioCtx.resume().catch(() => {});
  }
  return state.audioCtx;
}

function playIncomingChime() {
  if (!state.prefs.soundAlerts) return;
  try {
    const ctx = getAudioContext();
    if (!ctx) return;
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(660, now);
    osc.frequency.exponentialRampToValueAtTime(880, now + 0.08);
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(0.06, now + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.16);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.17);
  } catch {
    // Ignore audio context restrictions before user interaction.
  }
}

function stopActiveVoicePlayback() {
  const pb = state.voicePlayback;
  if (!pb) return;
  if (pb.rafId) cancelAnimationFrame(pb.rafId);
  try {
    pb.source.onended = null;
    pb.source.stop();
  } catch {
    // Ignore already stopped source.
  }
  if (pb.buttonEl?.isConnected) {
    clearEl(pb.buttonEl);
    pb.buttonEl.appendChild(icon('play'));
    pb.buttonEl.setAttribute('aria-label', 'Play voice message');
  }
  if (pb.fillEl?.isConnected) pb.fillEl.style.width = '0%';
  if (pb.timeEl?.isConnected) pb.timeEl.textContent = formatDuration(pb.duration);
  state.voicePlayback = null;
}

async function toggleVoicePlayback(msgId, bytes, buttonEl, fillEl, timeEl) {
  if (state.voicePlayback?.msgId === msgId) {
    stopActiveVoicePlayback();
    return;
  }
  stopActiveVoicePlayback();

  const ctx = getAudioContext();
  if (!ctx) {
    showToast('err', 'Audio playback is not supported in this browser. Use Download instead.');
    return;
  }

  try {
    const bufferCopy = bytes.slice().buffer;
    const audioBuffer = await ctx.decodeAudioData(bufferCopy);
    const source = ctx.createBufferSource();
    source.buffer = audioBuffer;
    source.connect(ctx.destination);

    const duration = audioBuffer.duration || 0;
    const startedAt = ctx.currentTime;

    clearEl(buttonEl);
    buttonEl.appendChild(icon('pause'));
    buttonEl.setAttribute('aria-label', 'Pause voice message');

    const pb = { msgId, source, startedAt, duration, rafId: null, buttonEl, fillEl, timeEl };
    state.voicePlayback = pb;

    const tick = () => {
      if (state.voicePlayback !== pb) return;
      const elapsed = Math.min(duration, ctx.currentTime - startedAt);
      const pct = duration > 0 ? Math.min(100, (elapsed / duration) * 100) : 0;
      if (fillEl.isConnected) fillEl.style.width = `${pct}%`;
      if (timeEl.isConnected) timeEl.textContent = formatDuration(elapsed);
      if (elapsed < duration) {
        pb.rafId = requestAnimationFrame(tick);
      }
    };
    pb.rafId = requestAnimationFrame(tick);

    source.onended = () => {
      if (state.voicePlayback === pb) {
        stopActiveVoicePlayback();
      }
    };
    source.start(0);
  } catch {
    stopActiveVoicePlayback();
    showToast('err', 'Could not play this audio format. Tap Download to save it.');
  }
}

function isVoiceRecordingSupported() {
  return Boolean(navigator.mediaDevices?.getUserMedia && typeof window.MediaRecorder !== 'undefined');
}

function pickRecorderMimeType() {
  if (typeof MediaRecorder.isTypeSupported !== 'function') return { mimeType: '', ext: 'webm' };
  const candidates = [
    { mimeType: 'audio/webm;codecs=opus', ext: 'webm' },
    { mimeType: 'audio/webm', ext: 'webm' },
    { mimeType: 'audio/ogg;codecs=opus', ext: 'ogg' },
    { mimeType: 'audio/mp4', ext: 'm4a' },
  ];
  for (const c of candidates) {
    if (MediaRecorder.isTypeSupported(c.mimeType)) return c;
  }
  return { mimeType: '', ext: 'webm' };
}

async function startVoiceRecording() {
  closeAttachmentMenu();
  if (!isVoiceRecordingSupported()) {
    showToast('err', 'Voice recording is not supported in this browser.');
    return;
  }
  if (state.voiceRecorder) return;

  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const { mimeType, ext } = pickRecorderMimeType();
    const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    const chunks = [];
    const startedAt = Date.now();

    recorder.addEventListener('dataavailable', (e) => {
      if (e.data && e.data.size > 0) chunks.push(e.data);
    });

    const timerId = setInterval(() => {
      $('voiceRecordTimer').textContent = formatDuration((Date.now() - startedAt) / 1000);
    }, 250);

    state.voiceRecorder = { recorder, stream, chunks, ext, timerId, cancelled: false };

    recorder.addEventListener('stop', async () => {
      clearInterval(timerId);
      for (const track of stream.getTracks()) track.stop();
      const active = state.voiceRecorder;
      state.voiceRecorder = null;

      $('composerVoiceBar').classList.add('hidden');
      $('formSendMessage').classList.remove('hidden');

      if (!active || active.cancelled || chunks.length === 0) return;

      const blob = new Blob(chunks, { type: recorder.mimeType || 'audio/webm' });
      if (blob.size > MAX_RAW_FILE_BYTES) {
        showToast('err', 'Voice message exceeds 11 MB limit.');
        return;
      }
      const bytes = new Uint8Array(await blob.arrayBuffer());
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      await attachFileBytes(`voice-${stamp}.${ext}`, bytes);
    });

    $('voiceRecordTimer').textContent = '0:00';
    $('formSendMessage').classList.add('hidden');
    $('composerVoiceBar').classList.remove('hidden');
    recorder.start();
  } catch {
    showToast('err', 'Microphone access is needed to record a voice message.');
  }
}

function stopVoiceRecording(cancel = false) {
  if (!state.voiceRecorder) return;
  state.voiceRecorder.cancelled = cancel;
  if (state.voiceRecorder.recorder.state !== 'inactive') {
    state.voiceRecorder.recorder.stop();
  }
}

// Navigation & Shell Visibility ----------------------------------------------

function closeAttachmentMenu() {
  $('attachmentMenu').classList.add('hidden');
  $('btnAttachMenu').setAttribute('aria-expanded', 'false');
}

function updateShellVisibility() {
  const shell = $('appShell');
  shell.dataset.nav = state.activeNav;
  shell.classList.toggle('is-chat-open', Boolean(state.activePeer));

  for (const btn of document.querySelectorAll('.rail-btn, .bottom-nav-btn')) {
    const isChatsNav = state.activeNav === 'chats' || state.activeNav === 'contact';
    const isSettingsNav = state.activeNav === 'settings' || state.activeNav === 'developer';
    const matches = (btn.dataset.nav === 'chats' && isChatsNav) ||
      (btn.dataset.nav === 'settings' && isSettingsNav);
    btn.classList.toggle('active', matches);
  }

  const showChat = Boolean(state.activePeer) && state.activeNav === 'chats';
  const showContact = Boolean(state.activePeer) && state.activeNav === 'contact';
  $('stageSettings').classList.toggle('active', state.activeNav === 'settings');
  $('stageDeveloper').classList.toggle('active', state.activeNav === 'developer');
  $('stageContact').classList.toggle('active', showContact);
  $('stageChat').classList.toggle('active', showChat);
  $('stageEmpty').classList.toggle('active', !showChat && !showContact && state.activeNav === 'chats');
}

function setNav(nav) {
  closeAttachmentMenu();
  stopActiveVoicePlayback();
  state.activeNav = nav;
  if (nav !== 'chats' && nav !== 'contact' && window.innerWidth < 768) {
    state.activePeer = '';
  }
  updateShellVisibility();
  if (nav === 'contact' && state.activePeer) {
    renderContactProfile().catch((err) => showToast('err', err.message));
  }
  if (nav === 'developer') {
    refreshInspector().catch((err) => showToast('err', err.message));
  }
}

function showAuthScreen(mode = 'login') {
  $('appShell').classList.add('hidden');
  $('authScreen').classList.remove('hidden');
  const isLogin = mode === 'login';
  $('tabLogIn').classList.toggle('active', isLogin);
  $('tabLogIn').setAttribute('aria-selected', String(isLogin));
  $('tabSignUp').classList.toggle('active', !isLogin);
  $('tabSignUp').setAttribute('aria-selected', String(!isLogin));
  $('formLogIn').classList.toggle('hidden', !isLogin);
  $('formSignUp').classList.toggle('hidden', isLogin);
  $('loginError').classList.add('hidden');
  $('signupError').classList.add('hidden');
}

// Authentication -------------------------------------------------------------

async function handleSignUp(e) {
  e.preventDefault();
  if (state.isSubmittingAuth) return;

  const errEl = $('signupError');
  errEl.classList.add('hidden');
  const btn = $('btnSignUp');
  state.isSubmittingAuth = true;
  btn.disabled = true;
  btn.textContent = 'Creating account...';

  try {
    const username = validateUsername($('signupUsername').value.trim());
    const password = $('signupPassword').value;
    if (password.length < 8) throw new Error('Password must be at least 8 characters.');
    if (password !== $('signupConfirm').value) throw new Error('Passwords do not match.');

    const authSalt = generateRandomSaltBase64(16);
    const vaultSalt = generateRandomSaltBase64(16);
    const { authHash, vaultKey } = await deriveAuthAndVaultKeys(password, authSalt, vaultSalt);

    const kp = await generateKeyPairWeb(username);
    const encryptedKeyVault = await encryptPrivateKeyVault(kp.privateKeyPem, vaultKey, vaultSalt);

    const res = await apiJson(
      'POST',
      '/api/auth/register',
      {
        username,
        authHash,
        authSalt,
        publicKeyPem: kp.publicKeyPem,
        fingerprint: kp.fingerprint,
        encryptedKeyVault,
      },
      false
    );

    const sess = {
      token: res.token,
      username: res.username,
      privatePem: kp.privateKeyPem,
      publicPem: res.publicKeyPem,
      fingerprint: res.fingerprint,
    };
    saveSessionStorage(sess);
    $('formSignUp').reset();
    await bootAuthenticatedSession(sess);
    showToast('ok', `Welcome, ${sess.username}`);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  } finally {
    state.isSubmittingAuth = false;
    btn.disabled = false;
    btn.textContent = 'Create Account';
  }
}

async function handleLogIn(e) {
  e.preventDefault();
  if (state.isSubmittingAuth) return;

  const errEl = $('loginError');
  errEl.classList.add('hidden');
  const btn = $('btnLogIn');
  state.isSubmittingAuth = true;
  btn.disabled = true;
  btn.textContent = 'Signing in...';

  try {
    const username = validateUsername($('loginUsername').value.trim());
    const password = $('loginPassword').value;
    if (!password) throw new Error('Password is required.');

    const { authSalt } = await apiJson(
      'GET',
      `/api/auth/salt/${encodeURIComponent(username)}`,
      undefined,
      false
    );
    const { authHash } = await deriveAuthAndVaultKeys(password, authSalt, null);

    const loginRes = await apiJson(
      'POST',
      '/api/auth/login',
      { username, authHash },
      false
    );

    const vault = loginRes.encryptedKeyVault;
    if (!vault?.vaultSalt) {
      throw new Error('Encrypted key backup is missing salt.');
    }
    const { vaultKey } = await deriveAuthAndVaultKeys(password, authSalt, vault.vaultSalt);
    const privatePem = await decryptPrivateKeyVault(vault, vaultKey);

    const sess = {
      token: loginRes.token,
      username: loginRes.username,
      privatePem,
      publicPem: loginRes.publicKeyPem,
      fingerprint: loginRes.fingerprint,
    };
    saveSessionStorage(sess);
    $('formLogIn').reset();
    await bootAuthenticatedSession(sess);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  } finally {
    state.isSubmittingAuth = false;
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
}

async function handleLogOutWithConfirm() {
  const confirmed = await confirmAction({
    title: 'Sign out of CipherRelay?',
    message: 'You will need your username and password to sign back in and unlock your messages.',
    confirmLabel: 'Sign out',
    danger: true,
  });
  if (!confirmed) return;

  if (state.session?.token) {
    await apiJson('POST', '/api/auth/logout', {}).catch(() => {});
  }
  teardownSession();
  clearSessionStorage();
  showAuthScreen('login');
}

function teardownSession() {
  stopActiveVoicePlayback();
  stopVoiceRecording(true);
  revokeAllBlobUrls();
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  state.session = null;
  state.prefs = defaultPrefs();
  state.directory.clear();
  state.rawMessages = [];
  state.decodedById.clear();
  state.seenNonces.clear();
  state.draftPeers.clear();
  state.pendingMessages = [];
  state.loadError = null;
  state.directoryError = null;
  state.activePeer = '';
  state.renderedPeer = '';
  state.scrollStateByPeer.clear();
  state.activeNav = 'chats';
  state.searchQuery = '';
  state.replyTo = null;
  state.composeFile = null;
  state.forwardSource = null;
}

// Directory, Decryption & Live SSE -------------------------------------------

async function refreshDirectory() {
  state.directoryError = null;
  try {
    const data = await apiJson('GET', '/keys', undefined, false);
    state.directory.clear();
    for (const k of data.keys || []) {
      state.directory.set(k.username, k);
    }
  } catch (err) {
    state.directoryError = err.message;
    throw err;
  }
}

async function resolvePublicKey(username) {
  if (state.directory.has(username)) return state.directory.get(username);
  try {
    const rec = await apiJson('GET', `/keys/${encodeURIComponent(username)}`, undefined, false);
    state.directory.set(username, rec);
    return rec;
  } catch {
    return null;
  }
}

async function decodeEnvelope(msg) {
  const me = state.session?.username;
  if (!me) return null;

  const isOutgoing = msg.from === me;
  const isSelf = msg.from === me && msg.to === me;

  if (isOutgoing && !isSelf && msg.mode !== 'auth' && !msg.senderEncryptedKey) {
    return {
      ok: false,
      unavailableSenderCopy: true,
      text: 'Sent from another device',
    };
  }

  const senderRec = isOutgoing
    ? { publicKeyPem: state.session.publicPem, fingerprint: state.session.fingerprint }
    : await resolvePublicKey(msg.from);

  try {
    const res = await openEnvelopeWeb({
      envelope: msg,
      currentReceiver: msg.to,
      claimedSender: msg.from,
      receiverPrivateKeyPem: state.session.privatePem,
      senderPublicKeyPem: senderRec?.publicKeyPem,
      seenNonces: state.seenNonces,
      messageId: msg.id,
      throwOnAuthFailure: true,
      asSenderCopy: isOutgoing && !isSelf,
    });
    return { ok: true, result: res };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

async function loadInitialMessages({ silent = false } = {}) {
  state.loadError = null;
  if (!silent) {
    state.isLoadingMessages = true;
    $('chatLoadingState').classList.remove('hidden');
    $('chatList').classList.add('hidden');
  }

  let changed = !silent;
  try {
    const prevSnapshot = silent
      ? state.rawMessages.map((m) => `${m.id}:${m.readAt || ''}:${m.ciphertext || ''}:${m.payload?.dataBase64 || ''}`).join('|')
      : '';

    const data = await apiJson('GET', '/api/messages');
    const incoming = (data.messages || []).sort(
      (a, b) => Date.parse(a.receivedAt || 0) - Date.parse(b.receivedAt || 0)
    );

    const nextSnapshot = silent
      ? incoming.map((m) => `${m.id}:${m.readAt || ''}:${m.ciphertext || ''}:${m.payload?.dataBase64 || ''}`).join('|')
      : '';

    if (silent && nextSnapshot === prevSnapshot) {
      changed = false;
      return;
    }

    const prevSigById = new Map(
      state.rawMessages.map((m) => [m.id, `${m.ciphertext || ''}:${m.payload?.dataBase64 || ''}`])
    );

    changed = true;
    state.rawMessages = incoming;
    if (!silent) {
      state.decodedById.clear();
      state.seenNonces.clear();
    }
    for (const msg of state.rawMessages) {
      const nextSig = `${msg.ciphertext || ''}:${msg.payload?.dataBase64 || ''}`;
      if (!silent || !state.decodedById.has(msg.id) || prevSigById.get(msg.id) !== nextSig) {
        state.decodedById.set(msg.id, await decodeEnvelope(msg));
      }
    }
  } catch (err) {
    state.loadError = err.message || 'Could not load messages.';
    if (silent) {
      showToast('err', `Could not sync messages: ${state.loadError}`);
    }
  } finally {
    if (!silent) {
      state.isLoadingMessages = false;
      $('chatLoadingState').classList.add('hidden');
      $('chatList').classList.remove('hidden');
    }
    if (changed || state.loadError) {
      renderChatList();
      updateUnreadBadges();
      if (state.activePeer && state.activeNav === 'chats') {
        renderActiveChatMessages(false);
      }
    }
  }
}

function setConnectionStatus(connected, label = 'Reconnecting...', isOffline = false) {
  const pill = $('connectionStatus');
  pill.classList.toggle('hidden', connected);
  pill.classList.toggle('is-offline', Boolean(isOffline));
  $('connectionStatusText').textContent = label;
}

function connectSse() {
  if (!state.session?.token) return;
  if (state.eventSource) {
    state.eventSource.close();
  }
  let hadDisconnect = false;
  const es = new EventSource(`/api/events?token=${encodeURIComponent(state.session.token)}`);
  state.eventSource = es;

  es.addEventListener('connected', () => {
    setConnectionStatus(true);
    if (hadDisconnect) {
      hadDisconnect = false;
      refreshDirectory().catch(() => {});
      loadInitialMessages({ silent: true }).catch(() => {});
    }
  });

  es.onerror = () => {
    hadDisconnect = true;
    if (navigator.onLine === false) {
      setConnectionStatus(false, 'Offline', true);
    } else {
      setConnectionStatus(false, 'Reconnecting...', false);
    }
  };

  es.addEventListener('user_joined', (e) => {
    try {
      const user = JSON.parse(e.data);
      state.directory.set(user.username, user);
    } catch {
      // Ignore malformed SSE payload.
    }
  });

  es.addEventListener('new_message', async (e) => {
    try {
      const msg = JSON.parse(e.data);
      if (state.rawMessages.some((m) => m.id === msg.id)) return;
      state.rawMessages.push(msg);
      state.rawMessages.sort((a, b) => Date.parse(a.receivedAt || 0) - Date.parse(b.receivedAt || 0));
      state.decodedById.set(msg.id, await decodeEnvelope(msg));

      const peer = msg.from === state.session.username ? msg.to : msg.from;
      const isIncoming = msg.to === state.session.username && msg.from !== state.session.username;

      if (state.activePeer === peer && state.activeNav === 'chats' && msg.to === state.session.username && !document.hidden) {
        await markPeerRead(peer);
      } else if (isIncoming && !isPeerMuted(peer)) {
        playIncomingChime();
      }

      if (isIncoming) {
        announce(`New message from ${peer}`);
      }

      renderChatList();
      updateUnreadBadges();
      if (state.activePeer === peer && state.activeNav === 'chats') {
        renderActiveChatMessages(false);
      } else if (state.activePeer === peer && state.activeNav === 'contact') {
        renderContactProfile();
      }
    } catch {
      // Ignore malformed SSE payload.
    }
  });

  es.addEventListener('message_updated', async (e) => {
    try {
      const updated = JSON.parse(e.data);
      const idx = state.rawMessages.findIndex((m) => m.id === updated.id);
      if (idx !== -1) state.rawMessages[idx] = updated;
      state.decodedById.set(updated.id, await decodeEnvelope(updated));
      renderChatList();
      if (state.activePeer && state.activeNav === 'chats') renderActiveChatMessages(false);
    } catch {
      // Ignore malformed SSE payload.
    }
  });

  es.addEventListener('messages_read', (e) => {
    try {
      const evt = JSON.parse(e.data);
      const ids = new Set(evt.messageIds || []);
      for (const msg of state.rawMessages) {
        if (ids.has(msg.id)) {
          msg.readAt = evt.readAt;
        }
      }
      renderChatList();
      updateUnreadBadges();
      if (state.activePeer && state.activeNav === 'chats') renderActiveChatMessages(false);
    } catch {
      // Ignore malformed SSE payload.
    }
  });
}

async function markPeerRead(peer) {
  const me = state.session?.username;
  if (!me || !peer) return;
  const hasUnread = state.rawMessages.some((m) => m.to === me && m.from === peer && !m.readAt);
  if (!hasUnread) return;

  const now = new Date().toISOString();
  for (const m of state.rawMessages) {
    if (m.to === me && m.from === peer && !m.readAt) {
      m.readAt = now;
    }
  }
  renderChatList();
  updateUnreadBadges();

  await apiJson('POST', '/api/messages/read', { peer }).catch(() => {});
}

// Chats List & Global Search (Contacts + Messages) ---------------------------

function buildThreads() {
  const me = state.session?.username;
  if (!me) return [];

  const map = new Map();
  const ensure = (peer) => {
    if (!map.has(peer)) {
      map.set(peer, { peer, messages: [], unreadCount: 0 });
    }
    return map.get(peer);
  };

  for (const msg of state.rawMessages) {
    const peer = msg.from === me ? msg.to : msg.from;
    const thread = ensure(peer);
    thread.messages.push(msg);
    if (msg.to === me && !msg.readAt) {
      thread.unreadCount += 1;
    }
  }

  for (const peer of state.draftPeers) {
    ensure(peer);
  }

  const threads = [...map.values()].map((t) => {
    const last = t.messages[t.messages.length - 1] || null;
    return {
      ...t,
      last,
      pinned: isPeerPinned(t.peer),
      muted: isPeerMuted(t.peer),
      sortTs: last ? Date.parse(last.receivedAt || 0) : 0,
    };
  });

  threads.sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (b.sortTs !== a.sortTs) return b.sortTs - a.sortTs;
    return a.peer.localeCompare(b.peer);
  });

  return threads;
}

function updateUnreadBadges() {
  const me = state.session?.username;
  const total = me
    ? state.rawMessages.filter((m) => m.to === me && !m.readAt).length
    : 0;

  for (const id of ['railUnreadBadge', 'mobileUnreadBadge']) {
    const b = $(id);
    b.textContent = total > 99 ? '99+' : String(total);
    b.classList.toggle('hidden', total === 0);
  }
}

function summarizeMessagePreview(msg) {
  if (!msg) return 'Start a conversation';
  const dec = state.decodedById.get(msg.id);
  if (!dec) return 'Message';
  if (!dec.ok) {
    return dec.unavailableSenderCopy ? dec.text : "Couldn't verify message";
  }
  const p = dec.result.payload;
  if (p.type === 'file') {
    const cat = getFileCategory(p.filename);
    if (cat === 'image') return `Photo: ${p.filename}`;
    if (cat === 'audio') return 'Voice message';
    return `File: ${p.filename}`;
  }
  return dec.result.decodedText || '';
}

function searchMessages(query) {
  const q = query.trim().toLowerCase();
  const me = state.session?.username;
  if (!q || !me) return [];

  const hits = [];
  for (let i = state.rawMessages.length - 1; i >= 0; i -= 1) {
    const m = state.rawMessages[i];
    const dec = state.decodedById.get(m.id);
    if (!dec?.ok) continue;

    const p = dec.result.payload;
    const text = p.type === 'file' ? (p.filename || '') : (dec.result.decodedText || '');
    if (text.toLowerCase().includes(q)) {
      const peer = m.from === me ? m.to : m.from;
      hits.push({ msg: m, peer, snippet: text });
      if (hits.length >= 40) break;
    }
  }
  return hits;
}

function renderThreadRow(t) {
  const me = state.session.username;
  const btn = el('button', `chat-item${state.activePeer === t.peer ? ' active' : ''}`);
  btn.type = 'button';
  btn.setAttribute('role', 'listitem');
  btn.appendChild(el('span', `avatar avatar-md ${avatarColorClass(t.peer)}`, initials(t.peer)));

  const main = el('div', 'chat-item-main');
  const top = el('div', 'chat-item-top');

  const nameWrap = el('div', 'chat-item-name-wrap');
  const displayPeer = t.peer === me ? `${t.peer} (You)` : t.peer;
  nameWrap.appendChild(el('span', 'chat-item-name', displayPeer));
  top.appendChild(nameWrap);

  const metaIcons = el('div', 'chat-item-meta-icons');
  if (t.pinned) {
    const pIcon = el('span', 'icon-xs chat-flag-icon');
    pIcon.title = 'Pinned';
    pIcon.appendChild(icon('pin'));
    metaIcons.appendChild(pIcon);
  }
  if (t.muted) {
    const mIcon = el('span', 'icon-xs chat-flag-icon');
    mIcon.title = 'Muted';
    mIcon.appendChild(icon('bell-off'));
    metaIcons.appendChild(mIcon);
  }
  metaIcons.appendChild(
    el(
      'span',
      `chat-item-time${t.unreadCount ? ' has-unread' : ''}`,
      t.last ? formatListTime(t.last.receivedAt) : ''
    )
  );
  top.appendChild(metaIcons);
  main.appendChild(top);

  const bottom = el('div', 'chat-item-bottom');
  const preview = el('span', `chat-item-preview${t.unreadCount ? ' is-unread' : ''}`);
  if (t.last && t.last.from === me) {
    const rSpan = el('span', `icon-xs receipt-icon${t.last.readAt ? ' is-read' : ''}`);
    rSpan.appendChild(icon(t.last.readAt ? 'check-double' : 'check'));
    preview.appendChild(rSpan);
  }
  preview.appendChild(el('span', 'chat-item-preview-text', summarizeMessagePreview(t.last)));
  bottom.appendChild(preview);

  if (t.unreadCount > 0) {
    bottom.appendChild(el('span', 'chat-item-badge', String(t.unreadCount)));
  }
  main.appendChild(bottom);

  btn.appendChild(main);
  btn.addEventListener('click', () => openChat(t.peer));
  return btn;
}

function renderChatList() {
  if (state.isLoadingMessages) return;
  const container = $('chatList');
  clearEl(container);

  const q = state.searchQuery.trim().toLowerCase();
  const threads = buildThreads();

  if (!q) {
    if (state.loadError && threads.length === 0) {
      const errBox = el('div', 'sidebar-empty');
      const iconBox = el('div', 'sidebar-empty-icon');
      iconBox.appendChild(icon('alert-circle'));
      errBox.appendChild(iconBox);
      errBox.appendChild(el('strong', '', "Couldn't load conversations"));
      errBox.appendChild(el('p', '', state.loadError));
      const retryBtn = el('button', 'btn btn-primary btn-sm', 'Try again');
      retryBtn.type = 'button';
      retryBtn.addEventListener('click', () => {
        refreshDirectory().catch(() => {});
        loadInitialMessages();
      });
      errBox.appendChild(retryBtn);
      container.appendChild(errBox);
      return;
    }

    if (threads.length === 0) {
      const empty = el('div', 'sidebar-empty');
      const iconBox = el('div', 'sidebar-empty-icon');
      iconBox.appendChild(icon('message-circle'));
      empty.appendChild(iconBox);
      empty.appendChild(el('strong', '', 'No conversations yet'));
      empty.appendChild(el('p', '', 'Start an encrypted chat with any registered contact.'));
      const cta = el('button', 'btn btn-primary btn-sm', 'Start a conversation');
      cta.type = 'button';
      cta.addEventListener('click', openNewChatModal);
      empty.appendChild(cta);
      container.appendChild(empty);
      return;
    }

    for (const t of threads) {
      container.appendChild(renderThreadRow(t));
    }
    return;
  }

  // Search mode: matching threads + matching directory contacts + matching messages
  const threadPeers = new Set(threads.map((t) => t.peer));
  const matchingThreads = threads.filter((t) => t.peer.toLowerCase().includes(q));
  const matchingDirectory = [...state.directory.values()]
    .filter((u) => !threadPeers.has(u.username) && u.username.toLowerCase().includes(q))
    .sort((a, b) => a.username.localeCompare(b.username));
  const messageHits = searchMessages(q);

  if (matchingThreads.length === 0 && matchingDirectory.length === 0 && messageHits.length === 0) {
    const empty = el('div', 'sidebar-empty');
    empty.appendChild(el('strong', '', 'No matches found'));
    empty.appendChild(el('p', '', `No contacts or messages match "${state.searchQuery.trim()}".`));
    const clearBtn = el('button', 'btn btn-secondary btn-sm', 'Clear search');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', clearSearchInput);
    empty.appendChild(clearBtn);
    container.appendChild(empty);
    return;
  }

  if (matchingThreads.length > 0 || matchingDirectory.length > 0) {
    container.appendChild(el('div', 'chat-section-label', 'Conversations & Contacts'));
    for (const t of matchingThreads) {
      container.appendChild(renderThreadRow(t));
    }
    for (const u of matchingDirectory) {
      container.appendChild(
        createContactRow({
          username: u.username,
          subtitle: 'Start a new conversation',
          onClick: () => openChat(u.username),
        })
      );
    }
  }

  if (messageHits.length > 0) {
    container.appendChild(el('div', 'chat-section-label', `Messages (${messageHits.length})`));
    for (const hit of messageHits) {
      const btn = el('button', 'chat-item');
      btn.type = 'button';
      btn.setAttribute('role', 'listitem');
      btn.appendChild(el('span', `avatar avatar-md ${avatarColorClass(hit.peer)}`, initials(hit.peer)));
      const main = el('div', 'chat-item-main');
      const top = el('div', 'chat-item-top');
      top.appendChild(el('span', 'chat-item-name', hit.peer === state.session.username ? `${hit.peer} (You)` : hit.peer));
      top.appendChild(el('span', 'chat-item-time', formatListTime(hit.msg.receivedAt)));
      main.appendChild(top);
      const bottom = el('div', 'chat-item-bottom');
      const prefix = hit.msg.from === state.session.username ? 'You: ' : '';
      bottom.appendChild(el('span', 'chat-item-preview', ''));
      bottom.lastChild.appendChild(el('span', 'chat-item-preview-text', `${prefix}${hit.snippet}`));
      main.appendChild(bottom);
      btn.appendChild(main);
      btn.addEventListener('click', () => openChat(hit.peer, hit.msg.id));
      container.appendChild(btn);
    }
  }
}

function clearSearchInput() {
  state.searchQuery = '';
  $('chatSearchInput').value = '';
  $('btnClearSearch').classList.add('hidden');
  renderChatList();
}

// Individual Conversation & Rendering ----------------------------------------

function updateChatHeaderFlags() {
  const peer = state.activePeer;
  if (!peer) return;
  $('chatPeerPinBadge').classList.toggle('hidden', !isPeerPinned(peer));
  $('chatPeerMuteBadge').classList.toggle('hidden', !isPeerMuted(peer));

  const peerRec = state.directory.get(peer);
  const verifiedFp = state.prefs.verifiedFingerprints[peer];
  const isVerified = Boolean(peerRec && verifiedFp && verifiedFp === peerRec.fingerprint);
  $('chatPeerStatusText').textContent = isVerified ? 'Verified · Encrypted' : 'End-to-end encrypted';
}

async function openChat(peer, focusMsgId = null) {
  stopActiveVoicePlayback();
  const prevPeer = state.activePeer;
  if (prevPeer && prevPeer === state.renderedPeer) {
    const msgContainer = $('chatMessages');
    const atBottom = msgContainer.scrollHeight - msgContainer.scrollTop - msgContainer.clientHeight < 140;
    state.scrollStateByPeer.set(prevPeer, { atBottom, scrollTop: msgContainer.scrollTop });
  }

  state.activePeer = peer;
  saveActivePeerStorage(peer);
  state.draftPeers.add(peer);
  state.activeNav = 'chats';
  updateShellVisibility();

  $('chatPeerAvatar').className = `avatar avatar-md ${avatarColorClass(peer)}`;
  $('chatPeerAvatar').textContent = initials(peer);
  $('chatPeerName').textContent = peer === state.session.username ? `${peer} (You)` : peer;
  updateChatHeaderFlags();

  await markPeerRead(peer);
  renderChatList();
  renderActiveChatMessages(false);

  if (focusMsgId) {
    scrollToAndHighlightMessage(focusMsgId);
  } else if (window.innerWidth >= 768) {
    $('composerInput').focus();
  }
  updateSendButton();
}

function scrollToAndHighlightMessage(msgId) {
  const container = $('chatMessages');
  const bubble = [...container.querySelectorAll('[data-msg-id]')].find((n) => n.dataset.msgId === msgId);
  if (!bubble) return;
  bubble.scrollIntoView({ behavior: 'smooth', block: 'center' });
  bubble.classList.add('is-highlighted');
  setTimeout(() => bubble.classList.remove('is-highlighted'), 1800);
}

function updateScrollBottomButton() {
  const container = $('chatMessages');
  const distFromBottom = container.scrollHeight - container.scrollTop - container.clientHeight;
  $('btnScrollBottom').classList.toggle('hidden', distFromBottom < 140);
  if (state.activePeer && state.renderedPeer === state.activePeer) {
    state.scrollStateByPeer.set(state.activePeer, {
      atBottom: distFromBottom < 140,
      scrollTop: container.scrollTop,
    });
  }
}

function renderReplyQuoteBlock(replyTo) {
  const quote = el('button', 'msg-reply-quote');
  quote.type = 'button';
  quote.appendChild(el('strong', '', replyTo.from === state.session.username ? 'You' : replyTo.from));
  quote.appendChild(el('span', '', replyTo.preview || 'Message'));
  quote.addEventListener('click', (e) => {
    e.stopPropagation();
    if (replyTo.id) scrollToAndHighlightMessage(replyTo.id);
  });
  return quote;
}

function renderAttachmentBubbleContent(m, dec) {
  const p = dec.result.payload;
  const bytes = dec.result.decodedBytes;
  const cat = getFileCategory(p.filename);

  if (cat === 'image') {
    const url = getCachedBlobUrl(`msg:${m.id}`, bytes, getImageMime(p.filename));
    const wrap = el('div', 'msg-image-wrap');
    const imgBtn = el('button', 'msg-image-btn');
    imgBtn.type = 'button';
    imgBtn.setAttribute('aria-label', `Preview image ${p.filename}`);
    const img = document.createElement('img');
    img.className = 'msg-image-thumb';
    img.src = url;
    img.alt = p.filename;
    imgBtn.appendChild(img);
    imgBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      openImageLightbox(p.filename, url, bytes);
    });
    wrap.appendChild(imgBtn);

    const meta = el('div', 'msg-image-meta');
    meta.appendChild(el('span', '', formatBytes(bytes.length)));
    const dlBtn = el('button', 'icon-btn');
    dlBtn.type = 'button';
    dlBtn.title = 'Download image';
    dlBtn.setAttribute('aria-label', `Download ${p.filename}`);
    dlBtn.appendChild(icon('download'));
    dlBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      triggerDownload(p.filename, bytes, getImageMime(p.filename));
    });
    meta.appendChild(dlBtn);
    wrap.appendChild(meta);
    return wrap;
  }

  if (cat === 'audio') {
    const card = el('div', 'msg-voice-card');
    const playBtn = el('button', 'voice-play-btn');
    playBtn.type = 'button';
    playBtn.title = 'Play voice message';
    playBtn.setAttribute('aria-label', 'Play voice message');
    playBtn.appendChild(icon('play'));

    const trackCol = el('div', 'voice-track-col');
    const bar = el('div', 'voice-progress-bar');
    const fill = el('div', 'voice-progress-fill');
    bar.appendChild(fill);
    trackCol.appendChild(bar);

    const metaRow = el('div', 'voice-meta-row');
    metaRow.appendChild(el('span', '', 'Voice message'));
    const timeEl = el('span', 'mono', formatBytes(bytes.length));
    metaRow.appendChild(timeEl);
    trackCol.appendChild(metaRow);

    playBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleVoicePlayback(m.id, bytes, playBtn, fill, timeEl);
    });

    const dlBtn = el('button', 'icon-btn');
    dlBtn.type = 'button';
    dlBtn.title = 'Download audio';
    dlBtn.setAttribute('aria-label', `Download ${p.filename}`);
    dlBtn.appendChild(icon('download'));
    dlBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      triggerDownload(p.filename, bytes);
    });

    card.appendChild(playBtn);
    card.appendChild(trackCol);
    card.appendChild(dlBtn);
    return card;
  }

  const card = el('div', 'msg-file-card');
  const ext = getFileExtension(p.filename).toUpperCase().slice(0, 4);
  const fIcon = el('div', 'msg-file-icon');
  if (ext) {
    fIcon.textContent = ext;
  } else {
    fIcon.appendChild(icon('file'));
  }
  card.appendChild(fIcon);

  const fInfo = el('div', 'msg-file-info');
  fInfo.appendChild(el('strong', '', p.filename));
  fInfo.appendChild(el('small', '', formatBytes(bytes.length)));
  card.appendChild(fInfo);

  const dlBtn = el('button', 'icon-btn');
  dlBtn.type = 'button';
  dlBtn.title = 'Download file';
  dlBtn.setAttribute('aria-label', `Download ${p.filename}`);
  dlBtn.appendChild(icon('download'));
  dlBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    triggerDownload(p.filename, bytes);
  });
  card.appendChild(dlBtn);
  return card;
}

function renderPendingBubble(item) {
  const row = el('div', 'msg-row outgoing is-single');
  const bubble = el('div', `msg-bubble ${item.status === 'failed' ? 'is-error' : 'is-pending'}`);

  if (item.replyTo) {
    bubble.appendChild(renderReplyQuoteBlock(item.replyTo));
  }
  if (item.file) {
    const card = el('div', 'msg-file-card');
    const fIcon = el('div', 'msg-file-icon');
    fIcon.appendChild(icon(getFileCategory(item.file.filename) === 'image' ? 'image' : 'file'));
    card.appendChild(fIcon);
    const fInfo = el('div', 'msg-file-info');
    fInfo.appendChild(el('strong', '', item.file.filename));
    fInfo.appendChild(el('small', '', formatBytes(item.file.bytes.length)));
    card.appendChild(fInfo);
    bubble.appendChild(card);
  } else {
    bubble.appendChild(el('p', 'msg-text', item.text));
  }

  if (item.status === 'failed') {
    const actions = el('div', 'msg-failed-bar');
    const retryBtn = el('button', 'btn btn-secondary btn-sm', 'Retry');
    retryBtn.type = 'button';
    retryBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      retryPendingMessage(item.localId);
    });
    const discardBtn = el('button', 'btn btn-danger btn-sm', 'Discard');
    discardBtn.type = 'button';
    discardBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const ok = await confirmAction({
        title: 'Discard unsent message?',
        message: 'This message could not be sent and will be removed from your draft queue.',
        confirmLabel: 'Discard',
        danger: true,
      });
      if (ok) {
        state.pendingMessages = state.pendingMessages.filter((p) => p.localId !== item.localId);
        renderActiveChatMessages(false);
      }
    });
    actions.appendChild(retryBtn);
    actions.appendChild(discardBtn);
    bubble.appendChild(actions);
  }

  const footer = el('div', 'msg-footer');
  footer.appendChild(el('span', '', item.status === 'failed' ? 'Not delivered' : 'Sending...'));
  const iconSpan = el('span', 'icon-xs receipt-icon');
  iconSpan.appendChild(icon(item.status === 'failed' ? 'alert-circle' : 'clock'));
  footer.appendChild(iconSpan);
  bubble.appendChild(footer);

  row.appendChild(bubble);
  return row;
}

function renderActiveChatMessages(forceScrollBottom = false) {
  const container = $('chatMessages');
  const peer = state.activePeer;
  const me = state.session?.username;
  if (!peer || !me) return;

  const isSameRenderedPeer = state.renderedPeer === peer;
  const prevScrollTop = container.scrollTop;
  const wasNearBottom = isSameRenderedPeer
    ? container.scrollHeight - container.scrollTop - container.clientHeight < 140
    : (state.scrollStateByPeer.get(peer)?.atBottom ?? true);

  clearEl(container);
  state.renderedPeer = peer;

  const msgs = state.rawMessages.filter(
    (m) => (m.from === me && m.to === peer) || (m.from === peer && m.to === me)
  );
  const pendingForPeer = state.pendingMessages.filter((p) => p.to === peer && p.from === me);

  if (msgs.length === 0 && pendingForPeer.length === 0) {
    const empty = el('div', 'thread-empty');
    const emIcon = el('div', 'thread-empty-icon');
    emIcon.appendChild(icon('lock'));
    empty.appendChild(emIcon);
    empty.appendChild(el('strong', '', `Encrypted chat with ${peer}`));
    empty.appendChild(el('p', '', 'Messages are encrypted on your device before leaving it. Say hello below!'));
    container.appendChild(empty);
    updateScrollBottomButton();
    return;
  }

  let lastDate = '';
  for (let i = 0; i < msgs.length; i += 1) {
    const m = msgs[i];
    const dateKey = new Date(m.receivedAt).toDateString();
    if (dateKey && dateKey !== lastDate) {
      lastDate = dateKey;
      const div = el('div', 'date-divider');
      div.appendChild(el('span', 'date-pill', formatDateDivider(m.receivedAt)));
      container.appendChild(div);
    }

    const prev = msgs[i - 1];
    const next = msgs[i + 1];
    const ts = Date.parse(m.receivedAt || 0);
    const samePrev = prev && prev.from === m.from && new Date(prev.receivedAt).toDateString() === dateKey && Math.abs(ts - Date.parse(prev.receivedAt)) < 300000;
    const sameNext = next && next.from === m.from && new Date(next.receivedAt).toDateString() === dateKey && Math.abs(Date.parse(next.receivedAt) - ts) < 300000;

    const isOut = m.from === me;
    const rowCls = [
      'msg-row',
      isOut ? 'outgoing' : 'incoming',
      !samePrev ? 'is-group-start' : '',
      samePrev && !sameNext ? 'is-last' : '',
      !samePrev && !sameNext ? 'is-single' : '',
    ].filter(Boolean).join(' ');

    const row = el('div', rowCls);
    const dec = state.decodedById.get(m.id);
    const isErr = dec && !dec.ok && !dec.unavailableSenderCopy;
    const bubble = el('div', `msg-bubble${isErr ? ' is-error' : ''}`);
    bubble.dataset.msgId = m.id;
    bubble.tabIndex = 0;
    bubble.setAttribute('role', 'button');
    bubble.setAttribute('aria-label', `${isOut ? 'You' : peer}: ${summarizeMessagePreview(m)}. Open message options`);

    if (dec?.ok && dec.result.payload?.replyTo) {
      bubble.appendChild(renderReplyQuoteBlock(dec.result.payload.replyTo));
    }

    if (!dec || !dec.ok) {
      bubble.appendChild(
        el(
          'p',
          'msg-text',
          dec?.unavailableSenderCopy ? dec.text : "Couldn't verify this message."
        )
      );
    } else if (dec.result.payload.type === 'file') {
      bubble.appendChild(renderAttachmentBubbleContent(m, dec));
    } else {
      bubble.appendChild(el('p', 'msg-text', dec.result.decodedText || ''));
    }

    const footer = el('div', 'msg-footer');
    footer.appendChild(el('span', '', formatTime(m.receivedAt)));
    if (isOut) {
      const rSpan = el('span', `icon-xs receipt-icon${m.readAt ? ' is-read' : ''}`);
      rSpan.title = m.readAt ? `Read at ${formatTime(m.readAt)}` : 'Sent';
      rSpan.appendChild(icon(m.readAt ? 'check-double' : 'check'));
      footer.appendChild(rSpan);
    }
    bubble.appendChild(footer);

    bubble.addEventListener('click', () => openMessageInfoModal(m, dec));
    bubble.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMessageInfoModal(m, dec);
      }
    });

    row.appendChild(bubble);
    container.appendChild(row);
  }

  for (const item of pendingForPeer) {
    container.appendChild(renderPendingBubble(item));
  }

  if (forceScrollBottom || wasNearBottom) {
    container.scrollTop = container.scrollHeight;
  } else if (isSameRenderedPeer) {
    container.scrollTop = prevScrollTop;
  } else {
    const saved = state.scrollStateByPeer.get(peer);
    if (saved) container.scrollTop = saved.scrollTop;
  }
  updateScrollBottomButton();
}

// Sending, Reply, Attachments & Duplicate Prevention -----------------------

function setReplyTarget(msg, dec) {
  const preview = dec?.ok
    ? (dec.result.payload.type === 'file' ? dec.result.payload.filename : (dec.result.decodedText || '').slice(0, 110))
    : 'Message';
  state.replyTo = {
    id: msg.id,
    from: msg.from,
    preview,
  };
  $('replyTargetSender').textContent = msg.from === state.session.username ? 'Replying to yourself' : `Replying to ${msg.from}`;
  $('replyTargetPreview').textContent = preview;
  $('composerReplyBar').classList.remove('hidden');
  $('composerInput').focus();
}

function clearReplyTarget() {
  state.replyTo = null;
  $('composerReplyBar').classList.add('hidden');
}

function clearAttachment() {
  state.composeFile = null;
  revokeBlobUrl('composer-preview');
  $('composerImageInput').value = '';
  $('composerFileInput').value = '';
  $('composerAttachmentBar').classList.add('hidden');
  $('composerInput').disabled = false;
  updateSendButton();
}

async function attachFileBytes(filename, bytes) {
  if (bytes.length > MAX_RAW_FILE_BYTES) {
    showToast('err', 'File must be 11 MB or smaller.');
    return;
  }
  revokeBlobUrl('composer-preview');
  state.composeFile = {
    filename,
    bytes,
    size: bytes.length,
    sha256: await sha256HexWeb(bytes),
  };

  const thumbWrap = $('attachmentThumbWrap');
  clearEl(thumbWrap);
  const cat = getFileCategory(filename);
  if (cat === 'image') {
    const img = document.createElement('img');
    img.src = getCachedBlobUrl('composer-preview', bytes, getImageMime(filename));
    img.alt = filename;
    thumbWrap.appendChild(img);
  } else {
    thumbWrap.appendChild(icon(cat === 'audio' ? 'mic' : 'file'));
  }

  $('attachmentName').textContent = filename;
  $('attachmentSize').textContent = formatBytes(bytes.length);
  $('composerAttachmentBar').classList.remove('hidden');
  $('composerInput').value = '';
  $('composerInput').disabled = true;
  updateSendButton();
}

function updateSendButton() {
  const hasText = $('composerInput').value.trim().length > 0;
  const hasFile = Boolean(state.composeFile);
  const canSend = Boolean(state.activePeer && !state.isSending && (hasText || hasFile));
  $('btnSendMsg').disabled = !canSend;
}

async function dispatchEnvelopeSend({ to, from, text, file, replyTo }) {
  const peerRec = await resolvePublicKey(to);
  if (!peerRec?.publicKeyPem) {
    throw new Error(`Could not find public key for "${to}".`);
  }

  const payload = file
    ? buildPayloadWeb({
        from,
        to,
        type: 'file',
        filename: file.filename,
        dataBytes: file.bytes,
      })
    : buildPayloadWeb({ from, to, type: 'text', text });

  if (replyTo) {
    payload.replyTo = {
      id: replyTo.id,
      from: replyTo.from,
      preview: replyTo.preview,
    };
  }

  const envelope = await createEnvelopeWeb({
    mode: 'both',
    payload,
    senderPrivateKeyPem: state.session.privatePem,
    receiverPublicKeyPem: peerRec.publicKeyPem,
    senderPublicKeyPem: state.session.publicPem,
  });

  const encodedLen = new TextEncoder().encode(JSON.stringify(envelope)).length;
  if (encodedLen > MAX_ENVELOPE_BYTES) {
    throw new Error('Message exceeds maximum attachment size.');
  }

  const stored = await apiJson('POST', '/messages', envelope);
  const fullMsg = {
    ...envelope,
    id: stored.id,
    receivedAt: stored.receivedAt,
    readAt: stored.readAt ?? null,
  };

  if (!state.rawMessages.some((m) => m.id === fullMsg.id)) {
    state.rawMessages.push(fullMsg);
    state.decodedById.set(fullMsg.id, await decodeEnvelope(fullMsg));
  }
  if (to === from) {
    await markPeerRead(to);
  }
  return fullMsg;
}

async function handleSendSubmit(e) {
  e.preventDefault();
  if (state.isSending) return;

  const to = state.activePeer;
  const from = state.session?.username;
  if (!to || !from) return;

  const file = state.composeFile ? { ...state.composeFile } : null;
  const text = file ? '' : $('composerInput').value.trim();
  if (!file && !text) return;

  const replyTo = state.replyTo ? { ...state.replyTo } : null;
  const localId = `pending_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

  state.isSending = true;
  $('btnSendMsg').setAttribute('aria-busy', 'true');
  updateSendButton();

  // Clear composer immediately to prevent accidental double submission
  $('composerInput').value = '';
  $('composerInput').style.height = 'auto';
  clearAttachment();
  clearReplyTarget();

  const pendingItem = {
    localId,
    to,
    from,
    text,
    file,
    replyTo,
    status: 'sending',
    error: null,
  };
  state.pendingMessages.push(pendingItem);
  renderActiveChatMessages(true);

  try {
    await dispatchEnvelopeSend({ to, from, text, file, replyTo });
    state.pendingMessages = state.pendingMessages.filter((p) => p.localId !== localId);
    renderChatList();
    renderActiveChatMessages(true);
    announce('Message sent');
  } catch (err) {
    pendingItem.status = 'failed';
    pendingItem.error = err.message;
    showToast('err', `Could not send message: ${err.message}`);
    renderActiveChatMessages(true);
  } finally {
    state.isSending = false;
    $('btnSendMsg').removeAttribute('aria-busy');
    updateSendButton();
  }
}

async function retryPendingMessage(localId) {
  const item = state.pendingMessages.find((p) => p.localId === localId);
  if (!item || item.status === 'sending') return;

  item.status = 'sending';
  item.error = null;
  renderActiveChatMessages(false);

  try {
    await dispatchEnvelopeSend(item);
    state.pendingMessages = state.pendingMessages.filter((p) => p.localId !== localId);
    renderChatList();
    renderActiveChatMessages(true);
    showToast('ok', 'Message sent');
  } catch (err) {
    item.status = 'failed';
    item.error = err.message;
    showToast('err', `Still couldn't send: ${err.message}`);
    renderActiveChatMessages(false);
  }
}

// Contact Profile Screen -----------------------------------------------------

async function renderContactProfile() {
  const peer = state.activePeer;
  const me = state.session?.username;
  if (!peer || !me) return;

  $('contactProfileAvatar').className = `avatar avatar-xl ${avatarColorClass(peer)}`;
  $('contactProfileAvatar').textContent = initials(peer);
  $('contactProfileName').textContent = peer === me ? `${peer} (You)` : peer;
  $('contactProfileSub').textContent = peer === me ? 'Your personal notes & saved files' : 'Private end-to-end encrypted chat';

  const pinned = isPeerPinned(peer);
  const muted = isPeerMuted(peer);
  $('btnContactPin').classList.toggle('is-active', pinned);
  $('contactPinLabel').textContent = pinned ? 'Unpin chat' : 'Pin chat';
  $('btnContactMute').classList.toggle('is-active', muted);
  $('contactMuteLabel').textContent = muted ? 'Unmute' : 'Mute';

  const peerRec = await resolvePublicKey(peer);
  const pill = $('contactVerifiedPill');
  const pillText = $('contactVerifiedText');
  const toggleVerifyBtn = $('btnToggleVerifyContact');
  const grid = $('contactSafetyGrid');
  clearEl(grid);

  if (!peerRec) {
    pill.className = 'verified-pill';
    pillText.textContent = 'Safety number unavailable';
    $('contactFingerprintBox').textContent = 'Unavailable';
    toggleVerifyBtn.classList.add('hidden');
  } else {
    toggleVerifyBtn.classList.remove('hidden');
    const savedFp = state.prefs.verifiedFingerprints[peer];
    if (savedFp && savedFp === peerRec.fingerprint) {
      pill.className = 'verified-pill is-verified';
      pillText.textContent = 'Safety number verified';
      toggleVerifyBtn.textContent = 'Remove verification';
      toggleVerifyBtn.className = 'btn btn-secondary';
    } else if (savedFp && savedFp !== peerRec.fingerprint) {
      pill.className = 'verified-pill is-warning';
      pillText.textContent = 'Security key changed — verify again';
      toggleVerifyBtn.textContent = 'Mark new number as verified';
      toggleVerifyBtn.className = 'btn btn-primary';
    } else {
      pill.className = 'verified-pill';
      pillText.textContent = 'Not verified yet';
      toggleVerifyBtn.textContent = 'Mark as verified';
      toggleVerifyBtn.className = 'btn btn-primary';
    }

    const blocks = await computeSafetyNumberWeb(state.session.fingerprint, peerRec.fingerprint);
    for (const b of blocks) {
      grid.appendChild(el('div', 'safety-block', b));
    }
    $('contactFingerprintBox').textContent = peerRec.fingerprint;
  }

  renderContactSharedMedia();
}

function renderContactSharedMedia() {
  const peer = state.activePeer;
  const me = state.session?.username;
  const list = $('contactSharedList');
  clearEl(list);
  if (!peer || !me) return;

  for (const tabId of ['tabSharedAll', 'tabSharedMedia', 'tabSharedFiles']) {
    const tab = $(tabId);
    const matches = (tabId === 'tabSharedAll' && state.sharedMediaTab === 'all') ||
      (tabId === 'tabSharedMedia' && state.sharedMediaTab === 'media') ||
      (tabId === 'tabSharedFiles' && state.sharedMediaTab === 'files');
    tab.classList.toggle('active', matches);
    tab.setAttribute('aria-selected', String(matches));
  }

  const shared = state.rawMessages
    .filter((m) => (m.from === me && m.to === peer) || (m.from === peer && m.to === me))
    .map((m) => ({ m, dec: state.decodedById.get(m.id) }))
    .filter(({ dec }) => dec?.ok && dec.result.payload.type === 'file')
    .reverse();

  const items = shared.filter(({ dec }) => {
    const cat = getFileCategory(dec.result.payload.filename);
    if (state.sharedMediaTab === 'media') return cat === 'image';
    if (state.sharedMediaTab === 'files') return cat !== 'image';
    return true;
  });

  if (items.length === 0) {
    list.appendChild(el('p', 'helper-text', 'No shared media or files in this conversation yet.'));
    return;
  }

  if (state.sharedMediaTab === 'media') {
    const grid = el('div', 'shared-media-grid');
    for (const { m, dec } of items) {
      const p = dec.result.payload;
      const bytes = dec.result.decodedBytes;
      const url = getCachedBlobUrl(`msg:${m.id}`, bytes, getImageMime(p.filename));
      const tile = el('button', 'shared-media-tile');
      tile.type = 'button';
      tile.setAttribute('aria-label', `Open ${p.filename}`);
      const img = document.createElement('img');
      img.src = url;
      img.alt = p.filename;
      tile.appendChild(img);
      tile.addEventListener('click', () => openImageLightbox(p.filename, url, bytes));
      grid.appendChild(tile);
    }
    list.appendChild(grid);
    return;
  }

  for (const { m, dec } of items) {
    const p = dec.result.payload;
    const bytes = dec.result.decodedBytes;
    const cat = getFileCategory(p.filename);
    const row = el('div', 'shared-file-row');

    const meta = el('div', 'shared-file-meta');
    meta.appendChild(el('strong', '', cat === 'audio' ? `Voice note (${p.filename})` : p.filename));
    meta.appendChild(el('small', '', `${formatBytes(bytes.length)} · ${formatListTime(m.receivedAt)}`));
    row.appendChild(meta);

    if (cat === 'image') {
      const viewBtn = el('button', 'btn btn-secondary btn-sm', 'View');
      viewBtn.type = 'button';
      viewBtn.addEventListener('click', () => {
        const url = getCachedBlobUrl(`msg:${m.id}`, bytes, getImageMime(p.filename));
        openImageLightbox(p.filename, url, bytes);
      });
      row.appendChild(viewBtn);
    } else {
      const dlBtn = el('button', 'icon-btn');
      dlBtn.type = 'button';
      dlBtn.title = 'Download';
      dlBtn.setAttribute('aria-label', `Download ${p.filename}`);
      dlBtn.appendChild(icon('download'));
      dlBtn.addEventListener('click', () => triggerDownload(p.filename, bytes));
      row.appendChild(dlBtn);
    }
    list.appendChild(row);
  }
}

// Modals: New Chat, Forward, Message Actions, Lightbox, Invite, Key Backup --

function renderNewChatList() {
  const list = $('newChatList');
  clearEl(list);
  const q = state.newChatQuery.trim().toLowerCase();

  if (state.directoryError && state.directory.size === 0) {
    list.appendChild(el('p', 'helper-text', `Couldn't load contacts: ${state.directoryError}`));
    const retry = el('button', 'btn btn-secondary btn-sm', 'Retry');
    retry.type = 'button';
    retry.addEventListener('click', () => openNewChatModal());
    list.appendChild(retry);
    return;
  }

  const users = [...state.directory.values()]
    .filter((u) => !q || u.username.toLowerCase().includes(q))
    .sort((a, b) => a.username.localeCompare(b.username));

  if (users.length === 0) {
    list.appendChild(
      el(
        'p',
        'helper-text',
        q ? `No contacts match "${state.newChatQuery.trim()}".` : 'No registered contacts found yet. Connect another device from Settings to add someone.'
      )
    );
    return;
  }

  for (const u of users) {
    list.appendChild(
      createContactRow({
        username: u.username,
        subtitle: 'Start private chat',
        onClick: () => {
          closeModal('modalNewChat');
          openChat(u.username);
        },
      })
    );
  }
}

async function openNewChatModal() {
  state.newChatQuery = '';
  $('newChatSearchInput').value = '';
  const list = $('newChatList');
  clearEl(list);
  list.appendChild(el('p', 'helper-text', 'Loading contacts...'));
  openModal('modalNewChat');
  await refreshDirectory().catch(() => {});
  renderNewChatList();
}

function renderForwardList() {
  const list = $('forwardContactList');
  clearEl(list);
  const q = state.forwardQuery.trim().toLowerCase();

  const users = [...state.directory.values()]
    .filter((u) => !q || u.username.toLowerCase().includes(q))
    .sort((a, b) => a.username.localeCompare(b.username));

  if (users.length === 0) {
    list.appendChild(el('p', 'helper-text', 'No matching contacts.'));
    return;
  }

  for (const u of users) {
    const btn = createContactRow({
      username: u.username,
      subtitle: 'Send encrypted copy',
      onClick: async () => {
        if (!state.forwardSource) return;
        btn.disabled = true;
        try {
          const src = state.forwardSource;
          await dispatchEnvelopeSend({
            to: u.username,
            from: state.session.username,
            text: src.text,
            file: src.file,
            replyTo: null,
          });
          closeModal('modalForward');
          showToast('ok', `Forwarded to ${u.username}`);
          await openChat(u.username);
        } catch (err) {
          btn.disabled = false;
          showToast('err', err.message);
        }
      },
    });
    list.appendChild(btn);
  }
}

function openForwardModal(msg, dec) {
  if (!dec?.ok) return;
  const p = dec.result.payload;
  state.forwardSource = p.type === 'file'
    ? { text: '', file: { filename: p.filename, bytes: dec.result.decodedBytes } }
    : { text: dec.result.decodedText || '', file: null };

  $('forwardPreviewBox').textContent = p.type === 'file'
    ? `Attachment: ${p.filename} (${formatBytes(dec.result.decodedBytes.length)})`
    : (dec.result.decodedText || '').slice(0, 140);

  state.forwardQuery = '';
  $('forwardSearchInput').value = '';
  renderForwardList();
  openModal('modalForward');
}

function openImageLightbox(filename, url, bytes) {
  state.lightboxAsset = { filename, bytes };
  $('modalImageTitle').textContent = filename;
  const img = $('lightboxImage');
  img.src = url;
  img.alt = filename;
  openModal('modalImagePreview');
}

function openMessageInfoModal(msg, dec) {
  const body = $('messageInfoBody');
  clearEl(body);

  const isOut = msg.from === state.session.username;

  // Quick message actions list
  const actions = el('div', 'action-sheet-list');

  if (dec?.ok) {
    const replyBtn = el('button', 'action-sheet-btn');
    replyBtn.type = 'button';
    replyBtn.appendChild(icon('reply'));
    replyBtn.appendChild(el('span', '', 'Reply'));
    replyBtn.addEventListener('click', () => {
      closeModal('modalMessageInfo');
      setReplyTarget(msg, dec);
    });
    actions.appendChild(replyBtn);

    if (dec.result.payload.type === 'text') {
      const copyBtn = el('button', 'action-sheet-btn');
      copyBtn.type = 'button';
      copyBtn.appendChild(icon('copy'));
      copyBtn.appendChild(el('span', '', 'Copy text'));
      copyBtn.addEventListener('click', async () => {
        const ok = await copyTextToClipboard(dec.result.decodedText || '');
        closeModal('modalMessageInfo');
        showToast(ok ? 'ok' : 'err', ok ? 'Message copied' : 'Could not copy message');
      });
      actions.appendChild(copyBtn);
    }

    if (dec.result.payload.type === 'file') {
      const dlBtn = el('button', 'action-sheet-btn');
      dlBtn.type = 'button';
      dlBtn.appendChild(icon('download'));
      dlBtn.appendChild(el('span', '', `Download ${dec.result.payload.filename}`));
      dlBtn.addEventListener('click', () => {
        triggerDownload(dec.result.payload.filename, dec.result.decodedBytes);
      });
      actions.appendChild(dlBtn);
    }

    const fwdBtn = el('button', 'action-sheet-btn');
    fwdBtn.type = 'button';
    fwdBtn.appendChild(icon('forward'));
    fwdBtn.appendChild(el('span', '', 'Forward to another contact'));
    fwdBtn.addEventListener('click', () => {
      closeModal('modalMessageInfo');
      openForwardModal(msg, dec);
    });
    actions.appendChild(fwdBtn);
  }

  if (actions.children.length > 0) {
    body.appendChild(actions);
  }

  // Truthful Delivery & Verification Summary
  const meta = el('div', 'meta-card');
  meta.appendChild(el('div', '', `From: ${isOut ? 'You' : msg.from}`));
  meta.appendChild(el('div', '', `Sent: ${new Date(msg.receivedAt).toLocaleString()}`));
  if (isOut) {
    meta.appendChild(
      el(
        'div',
        '',
        msg.readAt
          ? `Delivery status: Read (${new Date(msg.readAt).toLocaleString()})`
          : 'Delivery status: Sent to relay (not read yet)'
      )
    );
  } else {
    meta.appendChild(
      el(
        'div',
        '',
        `Verification: ${dec?.ok ? 'Verified (authentic and unmodified)' : 'Could not verify integrity'}`
      )
    );
  }
  body.appendChild(meta);

  // Collapsed Technical Details (with confirmed Tamper Demo)
  const details = document.createElement('details');
  details.className = 'details-card';
  const summary = document.createElement('summary');
  summary.textContent = 'Technical details';
  details.appendChild(summary);

  const inner = el('div', 'stack-sm mt-sm');
  const btnTamper = el('button', 'btn btn-danger btn-sm', 'Simulate 1-bit tampering on server');
  btnTamper.type = 'button';
  btnTamper.addEventListener('click', async () => {
    const confirmed = await confirmAction({
      title: 'Simulate message tampering?',
      message: 'This flips 1 bit in the stored server envelope so verification permanently fails for this message.',
      confirmLabel: 'Flip 1 bit',
      danger: true,
    });
    if (!confirmed) return;

    btnTamper.disabled = true;
    try {
      const res = await apiJson(
        'POST',
        `/debug/tamper/${encodeURIComponent(msg.to)}/${encodeURIComponent(msg.id)}`,
        undefined,
        false
      );
      showToast('warn', `Flipped 1 bit (${res.targetField}, δ=${res.hammingDistance}).`);
      const updated = await apiJson(
        'GET',
        `/messages/${encodeURIComponent(msg.to)}/${encodeURIComponent(msg.id)}`,
        undefined,
        false
      );
      const idx = state.rawMessages.findIndex((m) => m.id === updated.id);
      if (idx !== -1) state.rawMessages[idx] = updated;
      const newDec = await decodeEnvelope(updated);
      state.decodedById.set(updated.id, newDec);
      renderChatList();
      renderActiveChatMessages(false);
      openMessageInfoModal(updated, newDec);
    } catch (err) {
      showToast('err', err.message);
      btnTamper.disabled = false;
    }
  });
  inner.appendChild(btnTamper);
  inner.appendChild(el('pre', 'code-box mono', JSON.stringify(msg, null, 2)));
  details.appendChild(inner);
  body.appendChild(details);

  openModal('modalMessageInfo');
}

async function openInviteModal() {
  const body = $('inviteDeviceBody');
  clearEl(body);
  body.appendChild(el('p', 'helper-text', 'Open one of these secure links on another phone or computer connected to the same Wi-Fi network:'));

  try {
    const net = await apiJson('GET', '/api/network', undefined, false);
    const urls = net.lanHttpsUrls?.length ? net.lanHttpsUrls : [`${window.location.origin}`];
    for (const url of urls) {
      body.appendChild(el('div', 'url-box', url));
      const copyBtn = el('button', 'btn btn-secondary btn-sm', 'Copy link');
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', async () => {
        const ok = await copyTextToClipboard(url);
        showToast(ok ? 'ok' : 'err', ok ? 'Link copied' : 'Could not copy link');
      });
      body.appendChild(copyBtn);
    }
  } catch {
    body.appendChild(el('div', 'url-box', window.location.origin));
  }
  openModal('modalInviteDevice');
}

function openKeyBackupModal() {
  const body = $('keyBackupBody');
  clearEl(body);
  if (!state.session) return;

  body.appendChild(el('p', 'helper-text', 'Your private encryption key unlocks your messages. Keep backups safe and never share your private key file.'));

  const fpCard = el('div', 'meta-card');
  fpCard.appendChild(el('strong', '', 'Your public key fingerprint'));
  fpCard.appendChild(el('code', 'mono', state.session.fingerprint));
  body.appendChild(fpCard);

  const btnRow = el('div', 'btn-row');
  const exportPriv = el('button', 'btn btn-secondary btn-sm', 'Download private key (.pem)');
  exportPriv.type = 'button';
  exportPriv.addEventListener('click', () => exportSessionKeyPem('private'));
  const exportPub = el('button', 'btn btn-secondary btn-sm', 'Download public key (.pem)');
  exportPub.type = 'button';
  exportPub.addEventListener('click', () => exportSessionKeyPem('public'));
  btnRow.appendChild(exportPriv);
  btnRow.appendChild(exportPub);
  body.appendChild(btnRow);

  const form = el('form', 'stack-sm');
  const lbl = el('label', 'input-label', 'Restore private key (.pem)');
  lbl.htmlFor = 'backupImportFile';
  const fileIn = document.createElement('input');
  fileIn.id = 'backupImportFile';
  fileIn.type = 'file';
  fileIn.accept = '.pem,.key,.txt';
  const ta = document.createElement('textarea');
  ta.rows = 3;
  ta.className = 'mono';
  ta.placeholder = 'Paste PKCS#8 PRIVATE KEY PEM...';
  ta.setAttribute('aria-label', 'Private key PEM text');
  fileIn.addEventListener('change', async (e) => {
    const f = e.target.files?.[0];
    if (f) ta.value = await f.text();
  });

  const submitBtn = el('button', 'btn btn-primary', 'Load private key into session');
  submitBtn.type = 'submit';
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    await importPrivateKeyPemIntoSession(ta.value);
  });
  form.appendChild(lbl);
  form.appendChild(fileIn);
  form.appendChild(ta);
  form.appendChild(submitBtn);
  body.appendChild(form);

  openModal('modalKeyBackup');
}

async function importPrivateKeyPemIntoSession(rawPem) {
  try {
    const pem = String(rawPem || '').trim();
    const derived = await derivePublicKeyFromPrivatePemWeb(pem);
    if (derived.fingerprint !== state.session.fingerprint) {
      throw new Error('This private key does not match your account public key.');
    }
    const confirmed = await confirmAction({
      title: 'Replace active session key?',
      message: 'Your current session will reload messages using the imported private key.',
      confirmLabel: 'Replace key',
      danger: false,
    });
    if (!confirmed) return;

    state.session.privatePem = `${pem}\n`;
    saveSessionStorage(state.session);
    await loadInitialMessages();
    showToast('ok', 'Private key loaded into session.');
  } catch (err) {
    showToast('err', err.message);
  }
}

async function refreshInspector() {
  const data = await apiJson('GET', '/inspect', undefined, false);
  const stats = $('inspectStats');
  clearEl(stats);
  for (const [k, v] of [
    ['Users', String(data.stats?.registeredUsers ?? 0)],
    ['Messages', String(data.stats?.totalMessages ?? 0)],
  ]) {
    const card = el('div', 'stat-card');
    card.appendChild(el('div', 'stat-label', k));
    card.appendChild(el('div', 'stat-value mono', v));
    stats.appendChild(card);
  }

  const list = $('inspectMessagesList');
  clearEl(list);
  for (const m of [...(data.messages || [])].reverse()) {
    const row = el('div', 'inspect-row mono');
    row.textContent = m.serverCanReadPlaintext
      ? `${m.id} (${m.from} -> ${m.to}) [PLAINTEXT]: ${m.readablePlaintext}`
      : `${m.id} (${m.from} -> ${m.to}) [${m.mode}]: ${m.serverVisiblePreview}`;
    list.appendChild(row);
  }
  $('inspectRawStore').textContent = JSON.stringify(data.rawStore ?? data, null, 2);
}

// Boot & Event Wiring --------------------------------------------------------

async function bootAuthenticatedSession(sess) {
  state.session = sess;
  try {
    await apiJson('GET', '/api/me');
  } catch {
    clearSessionStorage();
    state.session = null;
    showAuthScreen('login');
    return;
  }

  state.prefs = loadUserPrefs(sess.username);
  $('toggleEnterSend').checked = state.prefs.enterToSend;
  $('toggleSoundAlerts').checked = state.prefs.soundAlerts;

  const avatarCls = avatarColorClass(sess.username);
  const initText = initials(sess.username);
  $('settingsAvatar').className = `avatar avatar-lg ${avatarCls}`;
  $('settingsAvatar').textContent = initText;
  $('railUserAvatar').className = `avatar avatar-sm ${avatarCls}`;
  $('railUserAvatar').textContent = initText;
  $('settingsUsername').textContent = sess.username;

  $('authScreen').classList.add('hidden');
  $('appShell').classList.remove('hidden');
  state.activeNav = 'chats';
  updateShellVisibility();

  await refreshDirectory().catch(() => {});
  await loadInitialMessages().catch(() => {});
  connectSse();

  const savedPeer = loadActivePeerStorage();
  if (savedPeer && (state.directory.has(savedPeer) || state.rawMessages.some((m) => m.from === savedPeer || m.to === savedPeer))) {
    await openChat(savedPeer);
  }
}

function handleArrowListNavigation(e, containerSelector, itemSelector) {
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
  const container = document.querySelector(containerSelector);
  if (!container || !container.contains(document.activeElement)) return;
  const items = [...container.querySelectorAll(itemSelector)];
  const idx = items.indexOf(document.activeElement);
  if (idx === -1) return;
  e.preventDefault();
  const nextIdx = e.key === 'ArrowDown'
    ? (idx + 1) % items.length
    : (idx - 1 + items.length) % items.length;
  items[nextIdx]?.focus();
}

function bindEvents() {
  $('tabLogIn').addEventListener('click', () => showAuthScreen('login'));
  $('tabSignUp').addEventListener('click', () => showAuthScreen('signup'));
  $('formLogIn').addEventListener('submit', handleLogIn);
  $('formSignUp').addEventListener('submit', handleSignUp);

  for (const btn of document.querySelectorAll('.rail-btn, .bottom-nav-btn')) {
    btn.addEventListener('click', () => setNav(btn.dataset.nav));
  }
  $('railProfileBtn').addEventListener('click', () => setNav('settings'));
  $('btnSettingsBack').addEventListener('click', () => setNav('chats'));
  $('btnDevBack').addEventListener('click', () => setNav('settings'));
  $('btnContactBack').addEventListener('click', () => setNav('chats'));

  $('btnLogOut').addEventListener('click', handleLogOutWithConfirm);
  $('btnMenuInvite').addEventListener('click', openInviteModal);
  $('btnMenuKeyBackup').addEventListener('click', openKeyBackupModal);
  $('btnMenuDeveloper').addEventListener('click', () => setNav('developer'));
  $('btnRefreshInspect').addEventListener('click', () => refreshInspector().catch((err) => showToast('err', err.message)));

  $('toggleEnterSend').addEventListener('change', (e) => {
    state.prefs.enterToSend = e.target.checked;
    saveUserPrefs();
  });
  $('toggleSoundAlerts').addEventListener('change', (e) => {
    state.prefs.soundAlerts = e.target.checked;
    saveUserPrefs();
  });

  $('btnExportPrivatePem').addEventListener('click', () => exportSessionKeyPem('private'));
  $('btnExportPublicPem').addEventListener('click', () => exportSessionKeyPem('public'));

  $('importPemFile').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (file) $('importPemText').value = await file.text();
  });
  $('formImportPem').addEventListener('submit', async (e) => {
    e.preventDefault();
    await importPrivateKeyPemIntoSession($('importPemText').value);
  });

  $('btnFloatingCompose').addEventListener('click', openNewChatModal);
  $('btnEmptyNewChat').addEventListener('click', openNewChatModal);
  $('btnRefreshContacts').addEventListener('click', async () => {
    await refreshDirectory().catch(() => {});
    renderNewChatList();
    showToast('ok', 'Contacts refreshed');
  });

  $('btnChatBack').addEventListener('click', () => {
    stopActiveVoicePlayback();
    state.activePeer = '';
    saveActivePeerStorage('');
    state.activeNav = 'chats';
    updateShellVisibility();
    renderChatList();
  });
  $('btnChatPeerHeader').addEventListener('click', () => setNav('contact'));
  $('btnOpenContactProfile').addEventListener('click', () => setNav('contact'));

  // Contact Profile actions
  $('btnContactMessage').addEventListener('click', () => {
    setNav('chats');
    $('composerInput').focus();
  });
  $('btnContactPin').addEventListener('click', () => state.activePeer && togglePeerPin(state.activePeer));
  $('btnContactMute').addEventListener('click', () => state.activePeer && togglePeerMute(state.activePeer));
  $('tabSharedAll').addEventListener('click', () => {
    state.sharedMediaTab = 'all';
    renderContactSharedMedia();
  });
  $('tabSharedMedia').addEventListener('click', () => {
    state.sharedMediaTab = 'media';
    renderContactSharedMedia();
  });
  $('tabSharedFiles').addEventListener('click', () => {
    state.sharedMediaTab = 'files';
    renderContactSharedMedia();
  });
  $('btnToggleVerifyContact').addEventListener('click', async () => {
    const peer = state.activePeer;
    const peerRec = peer ? await resolvePublicKey(peer) : null;
    if (!peer || !peerRec) return;
    const current = state.prefs.verifiedFingerprints[peer];
    if (current === peerRec.fingerprint) {
      delete state.prefs.verifiedFingerprints[peer];
      showToast('ok', `Removed verification for ${peer}`);
    } else {
      state.prefs.verifiedFingerprints[peer] = peerRec.fingerprint;
      showToast('ok', `${peer} marked as verified`);
    }
    saveUserPrefs();
    updateChatHeaderFlags();
    await renderContactProfile();
  });

  // Search
  $('chatSearchInput').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    $('btnClearSearch').classList.toggle('hidden', !state.searchQuery);
    renderChatList();
  });
  $('btnClearSearch').addEventListener('click', clearSearchInput);

  $('newChatSearchInput').addEventListener('input', (e) => {
    state.newChatQuery = e.target.value;
    renderNewChatList();
  });
  $('forwardSearchInput').addEventListener('input', (e) => {
    state.forwardQuery = e.target.value;
    renderForwardList();
  });

  // Scroll & Jump to Latest
  $('chatMessages').addEventListener('scroll', updateScrollBottomButton);
  $('btnScrollBottom').addEventListener('click', () => {
    const c = $('chatMessages');
    c.scrollTo({ top: c.scrollHeight, behavior: 'smooth' });
  });

  // Attachments, Voice & Composer
  $('btnRecordVoice').classList.toggle('hidden', !isVoiceRecordingSupported());

  $('btnAttachMenu').addEventListener('click', (e) => {
    e.stopPropagation();
    const menu = $('attachmentMenu');
    const opening = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !opening);
    $('btnAttachMenu').setAttribute('aria-expanded', String(opening));
    if (opening) {
      menu.querySelector('button:not(.hidden)')?.focus();
    }
  });
  $('btnPickImage').addEventListener('click', () => {
    closeAttachmentMenu();
    $('composerImageInput').click();
  });
  $('btnPickFile').addEventListener('click', () => {
    closeAttachmentMenu();
    $('composerFileInput').click();
  });
  $('btnRecordVoice').addEventListener('click', startVoiceRecording);
  $('btnCancelVoice').addEventListener('click', () => stopVoiceRecording(true));
  $('btnFinishVoice').addEventListener('click', () => stopVoiceRecording(false));

  const onFileSelected = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_RAW_FILE_BYTES) {
      e.target.value = '';
      showToast('err', 'File must be 11 MB or smaller.');
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    await attachFileBytes(file.name, bytes);
  };
  $('composerImageInput').addEventListener('change', onFileSelected);
  $('composerFileInput').addEventListener('change', onFileSelected);
  $('btnRemoveAttachment').addEventListener('click', clearAttachment);
  $('btnCancelReply').addEventListener('click', clearReplyTarget);

  $('composerInput').addEventListener('input', () => {
    const ta = $('composerInput');
    ta.style.height = 'auto';
    ta.style.height = `${Math.min(ta.scrollHeight, 120)}px`;
    updateSendButton();
  });
  $('composerInput').addEventListener('keydown', (e) => {
    const canSubmitWithEnter =
      !window.matchMedia('(pointer: coarse)').matches ||
      window.matchMedia('(any-pointer: fine)').matches;
    if (
      e.key === 'Enter' &&
      !e.shiftKey &&
      state.prefs.enterToSend &&
      canSubmitWithEnter
    ) {
      e.preventDefault();
      if (!$('btnSendMsg').disabled && !state.isSending) {
        $('formSendMessage').requestSubmit();
      }
    }
  });
  $('formSendMessage').addEventListener('submit', handleSendSubmit);

  // Lightbox download
  $('btnLightboxDownload').addEventListener('click', () => {
    if (state.lightboxAsset) {
      triggerDownload(
        state.lightboxAsset.filename,
        state.lightboxAsset.bytes,
        getImageMime(state.lightboxAsset.filename)
      );
    }
  });

  // Confirmation dialog buttons
  $('btnConfirmCancel').addEventListener('click', () => {
    if (state.confirmResolver) {
      const r = state.confirmResolver;
      state.confirmResolver = null;
      r(false);
    }
    closeModal('modalConfirm');
  });
  $('btnConfirmProceed').addEventListener('click', () => {
    if (state.confirmResolver) {
      const r = state.confirmResolver;
      state.confirmResolver = null;
      r(true);
    }
    closeModal('modalConfirm');
  });

  // Modal close buttons & backdrop clicks
  for (const closeBtn of document.querySelectorAll('[data-close-modal]')) {
    closeBtn.addEventListener('click', () => closeModal(closeBtn.dataset.closeModal));
  }
  for (const backdrop of document.querySelectorAll('.modal-backdrop')) {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  }

  // Global keyboard & click handlers
  document.addEventListener('click', (e) => {
    const menu = $('attachmentMenu');
    if (!menu.classList.contains('hidden') && !menu.contains(e.target) && !$('btnAttachMenu').contains(e.target)) {
      closeAttachmentMenu();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!$('attachmentMenu').classList.contains('hidden')) {
        closeAttachmentMenu();
        $('btnAttachMenu').focus();
        return;
      }
      if (closeTopModal()) return;
      if (state.activeNav === 'contact') {
        setNav('chats');
        return;
      }
      if (state.activeNav === 'developer') {
        setNav('settings');
      }
      return;
    }

    // Focus trap inside active top modal
    if (e.key === 'Tab' && state.modalStack.length > 0) {
      const topModal = $(state.modalStack[state.modalStack.length - 1]);
      if (topModal) {
        const focusables = getFocusableElements(topModal);
        if (focusables.length > 0) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }
    }

    handleArrowListNavigation(e, '#chatList', '.chat-item');
    handleArrowListNavigation(e, '#newChatList', '.switcher-row');
    handleArrowListNavigation(e, '#forwardContactList', '.switcher-row');
    handleArrowListNavigation(e, '#attachmentMenu', '.attachment-menu-item:not(.hidden)');
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.activePeer && state.activeNav === 'chats') {
      markPeerRead(state.activePeer);
    }
  });

  // Keep layout clear of mobile software keyboards
  const syncViewportHeight = () => {
    const h = window.visualViewport ? window.visualViewport.height : window.innerHeight;
    const msgContainer = $('chatMessages');
    const wasAtBottom = state.activePeer && msgContainer
      ? msgContainer.scrollHeight - msgContainer.scrollTop - msgContainer.clientHeight < 140
      : false;
    document.documentElement.style.setProperty('--app-height', `${Math.round(h)}px`);
    if (wasAtBottom && msgContainer) {
      requestAnimationFrame(() => {
        msgContainer.scrollTop = msgContainer.scrollHeight;
      });
    }
  };
  syncViewportHeight();
  window.visualViewport?.addEventListener('resize', syncViewportHeight);
  window.visualViewport?.addEventListener('scroll', syncViewportHeight);
  window.addEventListener('resize', syncViewportHeight);

  // Offline / online network awareness
  window.addEventListener('offline', () => {
    setConnectionStatus(false, 'Offline', true);
  });
  window.addEventListener('online', () => {
    if (state.session?.token) {
      setConnectionStatus(false, 'Reconnecting...', false);
      connectSse();
      refreshDirectory().catch(() => {});
      loadInitialMessages({ silent: true }).catch(() => {});
    }
  });
  if (navigator.onLine === false) {
    setConnectionStatus(false, 'Offline', true);
  }
}

async function init() {
  hydrateIcons();

  if (!globalThis.crypto?.subtle || typeof globalThis.crypto.getRandomValues !== 'function') {
    $('insecureScreen').classList.remove('hidden');
    try {
      const net = await apiJson('GET', '/api/network', undefined, false);
      if (net.httpsPort) {
        const httpsTarget = `https://${window.location.hostname}:${net.httpsPort}`;
        $('btnOpenHttps').classList.remove('hidden');
        $('btnOpenHttps').addEventListener('click', () => {
          window.location.href = httpsTarget;
        });
        $('insecureHint').textContent = httpsTarget;
      }
    } catch {
      // Ignore network discovery error.
    }
    return;
  }

  bindEvents();
  const saved = loadSessionStorage();
  if (saved) {
    await bootAuthenticatedSession(saved);
  } else {
    showAuthScreen('login');
  }
}

init();
