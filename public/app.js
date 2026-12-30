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

import {
  clearEl,
  createAvatarElement,
  el,
  icon,
} from './components/icons.js';
import {
  computeChatCounts,
  filterAndSortChats,
  formatChatTimestamp,
  hasAnyPresenceData,
  normalizeChatItem,
} from './components/chatAdapter.js';
import { createChatsHeader } from './components/ChatsHeader.js';
import { createChatFilterTabs } from './components/ChatFilterTabs.js';
import { createChatSearchControls } from './components/ChatSearchControls.js';
import { renderChatListItem } from './components/ChatListItem.js';
import { wireComposeFab } from './components/ComposeFab.js';
import { createBottomNav } from './components/BottomNav.js';

const SESSION_KEY = 'cipherrelay.session.v1';
const ACTIVE_PEER_KEY = 'cipherrelay.activePeer.v1';
const PREFS_KEY_PREFIX = 'cipherrelay.prefs.v1.';
const SERVER_URL_KEY = 'cipherrelay.serverUrl.v1';
const MAX_RAW_FILE_BYTES = 11 * 1024 * 1024;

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

const defaultPrefs = () => ({
  pinnedPeers: [],
  mutedPeers: [],
  favoritePeers: [],
  archivedPeers: [],
  verifiedFingerprints: {},
  sortBy: 'newest',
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

  activeTab: 'all',
  sortBy: 'newest',
  searchExpanded: true,
  viewArchived: false,
  searchQuery: '',
  newChatQuery: '',
  forwardQuery: '',
  sharedMediaTab: 'all',

  composeFile: null,
  replyTo: null,
  forwardSource: null,
  eventSource: null,
  timestampTickTimer: null,

  blobUrlCache: new Map(),
  voiceRecorder: null,
  voicePlayback: null,
  audioCtx: null,

  modalStack: [],
  lastFocusByModal: new Map(),
  confirmResolver: null,
  lightboxAsset: null,
};

let chatsHeaderUI = null;
let chatFilterTabsUI = null;
let chatSearchControlsUI = null;
let bottomNavUI = null;
let contextMenuOpenPeer = '';
let contextMenuReturnFocusEl = null;

const $ = (id) => document.getElementById(id);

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
  return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', hour12: true });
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

function normalizeServerUrl(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Enter a valid http:// or https:// server URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Server URL must start with http:// or https://.');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

function getDefaultServerUrl() {
  try {
    return normalizeServerUrl(globalThis.__CIPHER_RELAY_DEFAULT_SERVER__ || '');
  } catch {
    return '';
  }
}

function getConfiguredServerUrl() {
  try {
    const saved = window.localStorage.getItem(SERVER_URL_KEY);
    if (saved) return normalizeServerUrl(saved);
  } catch {
    // Ignore storage access or malformed saved URL.
  }
  return getDefaultServerUrl();
}

function isNativeMobileApp() {
  return Boolean(
    globalThis.Capacitor?.isNativePlatform?.() ||
    window.location.protocol === 'capacitor:' ||
    window.location.protocol === 'ionic:'
  );
}

function apiUrl(endpoint) {
  if (/^https?:\/\//i.test(endpoint)) return endpoint;
  const base = getConfiguredServerUrl();
  return base ? `${base}${endpoint}` : endpoint;
}

function syncServerUrlUI() {
  const current = getConfiguredServerUrl();
  const display = current || (isNativeMobileApp() ? 'Not configured' : 'Same origin (browser)');
  const authSummary = $('authServerUrlSummary');
  if (authSummary) authSummary.textContent = current ? current.replace(/^https?:\/\//, '') : (isNativeMobileApp() ? 'Required' : 'Same origin');
  const authInput = $('authServerUrlInput');
  if (authInput && authInput !== document.activeElement) {
    authInput.value = current;
  }
  const settingsVal = $('settingsServerUrlValue');
  if (settingsVal) settingsVal.textContent = display;

  const details = $('serverConfigDetails');
  if (details && isNativeMobileApp() && !current) {
    details.open = true;
  }
}

function saveServerUrlPreference(raw) {
  const normalized = normalizeServerUrl(raw);
  try {
    if (normalized) {
      window.localStorage.setItem(SERVER_URL_KEY, normalized);
    } else {
      window.localStorage.removeItem(SERVER_URL_KEY);
    }
  } catch {
    // Ignore storage quota errors.
  }
  syncServerUrlUI();
  return getConfiguredServerUrl();
}

function openServerUrlModal() {
  const errEl = $('modalServerUrlError');
  errEl.classList.add('hidden');
  $('modalServerUrlInput').value = getConfiguredServerUrl();
  openModal('modalServerUrl');
}

function ensureMobileServerUrlConfigured() {
  if (isNativeMobileApp() && !getConfiguredServerUrl()) {
    const details = $('serverConfigDetails');
    if (details) details.open = true;
    $('authServerUrlInput')?.focus();
    throw new Error('Configure your Relay server URL below before signing in.');
  }
}

async function apiJson(method, endpoint, body, useAuth = true) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json; charset=utf-8';
  if (useAuth && state.session?.token) {
    headers.Authorization = `Bearer ${state.session.token}`;
  }
  const res = await fetch(apiUrl(endpoint), {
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
    const validSorts = new Set(['newest', 'unread', 'online', 'name']);
    return {
      pinnedPeers: Array.isArray(parsed.pinnedPeers) ? parsed.pinnedPeers : [],
      mutedPeers: Array.isArray(parsed.mutedPeers) ? parsed.mutedPeers : [],
      favoritePeers: Array.isArray(parsed.favoritePeers) ? parsed.favoritePeers : [],
      archivedPeers: Array.isArray(parsed.archivedPeers) ? parsed.archivedPeers : [],
      verifiedFingerprints: parsed.verifiedFingerprints && typeof parsed.verifiedFingerprints === 'object'
        ? parsed.verifiedFingerprints
        : {},
      sortBy: validSorts.has(parsed.sortBy) ? parsed.sortBy : 'newest',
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

function isPeerFavorite(peer) {
  return state.prefs.favoritePeers.includes(peer);
}

function isPeerArchived(peer) {
  return state.prefs.archivedPeers.includes(peer);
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

function togglePeerFavorite(peer) {
  const idx = state.prefs.favoritePeers.indexOf(peer);
  if (idx === -1) {
    state.prefs.favoritePeers.push(peer);
    showToast('ok', `Added ${peer} to Favorites`);
  } else {
    state.prefs.favoritePeers.splice(idx, 1);
    showToast('ok', `Removed ${peer} from Favorites`);
  }
  saveUserPrefs();
  renderChatList();
  if (!$('modalManageFavorites')?.classList.contains('hidden')) {
    renderManageFavoritesList();
  }
}

function togglePeerArchive(peer) {
  const idx = state.prefs.archivedPeers.indexOf(peer);
  if (idx === -1) {
    state.prefs.archivedPeers.push(peer);
    showToast('ok', `Archived ${peer}`);
  } else {
    state.prefs.archivedPeers.splice(idx, 1);
    showToast('ok', `Unarchived ${peer}`);
  }
  saveUserPrefs();
  renderChatList();
  updateUnreadBadges();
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

  for (const btn of document.querySelectorAll('.rail-btn')) {
    const isChatsNav = state.activeNav === 'chats' || state.activeNav === 'contact';
    const isSettingsNav = state.activeNav === 'settings' || state.activeNav === 'developer';
    const matches = (btn.dataset.nav === 'chats' && isChatsNav) ||
      (btn.dataset.nav === 'settings' && isSettingsNav);
    btn.classList.toggle('active', matches);
  }
  bottomNavUI?.update({
    activeNav: state.activeNav,
    totalUnread: getTotalUnreadCount(),
  });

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
  closeChatContextMenu();
  chatsHeaderUI?.closeMenu();
  chatSearchControlsUI?.closeMenus();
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
    ensureMobileServerUrlConfigured();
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
    ensureMobileServerUrlConfigured();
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
  closeChatContextMenu();
  chatsHeaderUI?.closeMenu();
  chatSearchControlsUI?.closeMenus();
  if (state.timestampTickTimer) {
    clearInterval(state.timestampTickTimer);
    state.timestampTickTimer = null;
  }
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
  state.activeTab = 'all';
  state.sortBy = 'newest';
  state.viewArchived = false;
  state.searchExpanded = true;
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
  const es = new EventSource(apiUrl(`/api/events?token=${encodeURIComponent(state.session.token)}`));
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
      if (state.searchQuery.trim()) {
        renderChatList();
      }
      if (!$('modalManageFavorites')?.classList.contains('hidden')) {
        renderManageFavoritesList();
      }
      if (!$('modalNewChat')?.classList.contains('hidden')) {
        renderNewChatList();
      }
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

function getTotalUnreadCount({ archivedOnly = false, includeArchived = false } = {}) {
  const me = state.session?.username;
  if (!me) return 0;
  return state.rawMessages.filter((m) => {
    if (m.to !== me || m.readAt) return false;
    const archived = isPeerArchived(m.from);
    if (archivedOnly) return archived;
    if (includeArchived) return true;
    return !archived;
  }).length;
}

async function markPeerRead(peer) {
  const me = state.session?.username;
  if (!me || !peer) return;
  const unreadMsgs = state.rawMessages.filter((m) => m.to === me && m.from === peer && !m.readAt);
  if (unreadMsgs.length === 0) return;

  const snapshot = unreadMsgs.map((m) => ({ msg: m, prevReadAt: m.readAt }));
  const now = new Date().toISOString();
  for (const m of unreadMsgs) {
    m.readAt = now;
  }
  renderChatList();
  updateUnreadBadges();

  try {
    await apiJson('POST', '/api/messages/read', { peer });
  } catch (err) {
    for (const item of snapshot) {
      item.msg.readAt = item.prevReadAt;
    }
    renderChatList();
    updateUnreadBadges();
    showToast('err', err.message || `Could not mark messages from ${peer} as read`);
  }
}

async function markAllAsRead() {
  const me = state.session?.username;
  if (!me) return;
  const targetArchived = state.viewArchived;
  const unreadMsgs = state.rawMessages.filter((m) => {
    if (m.to !== me || m.readAt) return false;
    return targetArchived ? isPeerArchived(m.from) : !isPeerArchived(m.from);
  });
  if (unreadMsgs.length === 0) {
    showToast('ok', targetArchived ? 'All archived messages are already read' : 'All messages are already read');
    return;
  }

  const snapshot = unreadMsgs.map((m) => ({ msg: m, prevReadAt: m.readAt }));
  const messageIds = unreadMsgs.map((m) => m.id);
  const now = new Date().toISOString();
  for (const m of unreadMsgs) {
    m.readAt = now;
  }
  renderChatList();
  updateUnreadBadges();

  try {
    await apiJson('POST', '/api/messages/read', { messageIds });
    showToast('ok', `Marked ${unreadMsgs.length} message${unreadMsgs.length === 1 ? '' : 's'} as read`);
  } catch (err) {
    for (const item of snapshot) {
      item.msg.readAt = item.prevReadAt;
    }
    renderChatList();
    updateUnreadBadges();
    showToast('err', err.message || 'Could not mark messages as read');
  }
}

// Chats List, Filter/Sort Pipeline & Global Search ---------------------------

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

  return [...map.values()].map((t) => {
    const last = t.messages[t.messages.length - 1] || null;
    return {
      ...t,
      last,
      pinned: isPeerPinned(t.peer),
      muted: isPeerMuted(t.peer),
      sortTs: last ? Date.parse(last.receivedAt || 0) : 0,
    };
  });
}

function getNormalizedChats() {
  const me = state.session?.username || '';
  return buildThreads().map((t) => {
    const corpusParts = [];
    for (const m of t.messages) {
      const dec = state.decodedById.get(m.id);
      if (!dec?.ok) continue;
      const p = dec.result.payload;
      corpusParts.push(p.type === 'file' ? (p.filename || '') : (dec.result.decodedText || ''));
    }

    return normalizeChatItem(t, {
      me,
      directoryEntry: state.directory.get(t.peer) || null,
      favoritePeers: state.prefs.favoritePeers,
      pinnedPeers: state.prefs.pinnedPeers,
      mutedPeers: state.prefs.mutedPeers,
      archivedPeers: state.prefs.archivedPeers,
      verifiedFingerprints: state.prefs.verifiedFingerprints,
      previewText: summarizeMessagePreview(t.last),
      searchCorpus: corpusParts.join('\n').toLowerCase(),
    });
  });
}

function syncChatsHeader(counts = { favoritesCount: 0, archivedCount: 0, archivedUnreadCount: 0 }) {
  const sess = state.session;
  const userDir = sess?.username ? state.directory.get(sess.username) : null;
  chatsHeaderUI?.update({
    username: sess?.username || '',
    avatarUrl: userDir?.avatarUrl || null,
    colorClass: avatarColorClass(sess?.username || ''),
    initialsText: initials(sess?.username || ''),
    searchExpanded: state.searchExpanded,
    markReadCount: getTotalUnreadCount({ archivedOnly: state.viewArchived }),
    favoritesCount: counts.favoritesCount ?? 0,
    archivedCount: counts.archivedCount ?? 0,
    archivedUnreadCount: counts.archivedUnreadCount ?? 0,
    viewArchived: state.viewArchived,
  });
}

function updateUnreadBadges() {
  const total = getTotalUnreadCount();
  const railBadge = $('railUnreadBadge');
  if (railBadge) {
    railBadge.textContent = total > 99 ? '99+' : String(total);
    railBadge.classList.toggle('hidden', total === 0);
  }
  bottomNavUI?.update({
    activeNav: state.activeNav,
    totalUnread: total,
  });
  const chats = getNormalizedChats();
  syncChatsHeader(computeChatCounts(chats));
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

function closeChatContextMenu({ restoreFocus = false } = {}) {
  const menu = $('chatContextMenu');
  if (!menu || menu.classList.contains('hidden')) return;
  menu.classList.add('hidden');
  clearEl(menu);
  contextMenuOpenPeer = '';
  const target = contextMenuReturnFocusEl;
  contextMenuReturnFocusEl = null;
  if (restoreFocus && target && typeof target.focus === 'function' && target.isConnected) {
    target.focus();
  }
}

function openChatContextMenu(chat, { x = 0, y = 0, returnFocusEl = null } = {}) {
  const menu = $('chatContextMenu');
  if (!menu || !chat) return;
  chatsHeaderUI?.closeMenu();
  chatSearchControlsUI?.closeMenus();

  clearEl(menu);
  contextMenuOpenPeer = chat.peer;
  contextMenuReturnFocusEl = returnFocusEl || document.activeElement;

  const addAction = (iconName, label, onClick, { disabled = false } = {}) => {
    const btn = el('button', 'popover-item');
    btn.type = 'button';
    btn.disabled = disabled;
    btn.setAttribute('role', 'menuitem');
    btn.appendChild(icon(iconName));
    btn.appendChild(el('span', 'popover-item-label', label));
    btn.addEventListener('click', () => {
      closeChatContextMenu();
      onClick();
    });
    menu.appendChild(btn);
  };

  addAction('star', chat.isFavorite ? 'Remove from favorites' : 'Add to favorites', () => togglePeerFavorite(chat.peer));
  addAction('pin', chat.isPinned ? 'Unpin chat' : 'Pin chat', () => togglePeerPin(chat.peer));
  addAction('bell-off', chat.muted ? 'Unmute notifications' : 'Mute notifications', () => togglePeerMute(chat.peer));
  if (chat.unreadCount > 0) {
    addAction('check-circle', 'Mark as read', () => markPeerRead(chat.peer));
  }
  const sep = el('div', 'popover-divider');
  sep.setAttribute('role', 'separator');
  menu.appendChild(sep);
  addAction('archive', chat.isArchived ? 'Unarchive chat' : 'Archive chat', () => togglePeerArchive(chat.peer));

  menu.classList.remove('hidden');
  const rect = menu.getBoundingClientRect();
  const maxX = Math.max(8, window.innerWidth - rect.width - 8);
  const maxY = Math.max(8, window.innerHeight - rect.height - 8);
  menu.style.left = `${Math.max(8, Math.min(x, maxX))}px`;
  menu.style.top = `${Math.max(8, Math.min(y, maxY))}px`;
  menu.querySelector('button')?.focus();
}

function renderManageFavoritesList() {
  const list = $('manageFavoritesList');
  if (!list) return;
  clearEl(list);

  const me = state.session?.username || '';
  const seen = new Set();
  const entries = [];

  for (const chat of getNormalizedChats()) {
    seen.add(chat.peer);
    entries.push({ peer: chat.peer, displayName: chat.displayName, isFavorite: chat.isFavorite, subtitle: chat.lastMessage || 'Conversation' });
  }
  for (const u of state.directory.values()) {
    if (seen.has(u.username)) continue;
    entries.push({
      peer: u.username,
      displayName: u.username === me ? `${u.username} (You)` : u.username,
      isFavorite: isPeerFavorite(u.username),
      subtitle: 'Contact',
    });
  }
  entries.sort((a, b) => {
    if (a.isFavorite !== b.isFavorite) return a.isFavorite ? -1 : 1;
    return a.peer.localeCompare(b.peer);
  });

  if (entries.length === 0) {
    list.appendChild(el('p', 'helper-text', 'No conversations or contacts available yet.'));
    return;
  }

  for (const item of entries) {
    const row = el('div', 'fav-manage-row');
    row.setAttribute('role', 'listitem');
    row.appendChild(
      createAvatarElement({
        name: item.peer,
        avatarUrl: state.directory.get(item.peer)?.avatarUrl || null,
        sizeClass: 'avatar-sm',
        colorClass: avatarColorClass(item.peer),
        initialsText: initials(item.peer),
      })
    );
    const meta = el('div', 'fav-manage-meta');
    meta.appendChild(el('strong', '', item.displayName));
    meta.appendChild(el('small', '', item.subtitle));
    row.appendChild(meta);

    const starBtn = el('button', `fav-toggle-pill${item.isFavorite ? ' is-favorite' : ''}`);
    starBtn.type = 'button';
    starBtn.setAttribute('aria-pressed', String(item.isFavorite));
    starBtn.setAttribute('aria-label', item.isFavorite ? `Remove ${item.displayName} from favorites` : `Add ${item.displayName} to favorites`);
    starBtn.appendChild(icon('star', 'fav-star-ico', { filled: item.isFavorite }));
    starBtn.addEventListener('click', () => togglePeerFavorite(item.peer));
    row.appendChild(starBtn);
    list.appendChild(row);
  }
}

function openManageFavoritesModal() {
  renderManageFavoritesList();
  openModal('modalManageFavorites');
}

function buildEmptyState({ iconName, title, description, ctaLabel, ctaClass = 'btn btn-primary btn-sm', onCta }) {
  const empty = el('div', 'sidebar-empty');
  const iconBox = el('div', 'sidebar-empty-icon');
  iconBox.appendChild(icon(iconName));
  empty.appendChild(iconBox);
  empty.appendChild(el('strong', '', title));
  empty.appendChild(el('p', '', description));
  if (ctaLabel && onCta) {
    const btn = el('button', ctaClass, ctaLabel);
    btn.type = 'button';
    btn.addEventListener('click', onCta);
    empty.appendChild(btn);
  }
  return empty;
}

function renderChatList() {
  const allChats = getNormalizedChats();
  const counts = computeChatCounts(allChats);
  const hasPresenceData = hasAnyPresenceData(allChats);

  if (state.activeTab === 'groups' && !counts.hasGroups) {
    state.activeTab = 'all';
  }

  const q = state.searchQuery.trim().toLowerCase();
  const filteredChats = filterAndSortChats(allChats, {
    activeTab: state.activeTab,
    searchQuery: state.searchQuery,
    sortBy: state.sortBy,
    viewArchived: state.viewArchived,
  });

  const threadPeers = new Set(allChats.map((c) => c.peer));
  const showDirectoryAndHits = Boolean(q) && !state.viewArchived && state.activeTab === 'all';
  const matchingDirectory = showDirectoryAndHits
    ? [...state.directory.values()]
        .filter((u) => !threadPeers.has(u.username) && u.username.toLowerCase().includes(q))
        .sort((a, b) => a.username.localeCompare(b.username))
    : [];
  const messageHits = showDirectoryAndHits ? searchMessages(q) : [];
  const headingCount = showDirectoryAndHits
    ? filteredChats.length + matchingDirectory.length + messageHits.length
    : filteredChats.length;

  syncChatsHeader(counts);
  chatFilterTabsUI?.update({
    activeTab: state.activeTab,
    counts,
    viewArchived: state.viewArchived,
  });
  chatSearchControlsUI?.update({
    count: headingCount,
    sortBy: state.sortBy,
    searchQuery: state.searchQuery,
    searchExpanded: state.searchExpanded,
    viewArchived: state.viewArchived,
    activeTab: state.activeTab,
    headingLabel: showDirectoryAndHits ? 'Results' : '',
    hasPresenceData,
  });

  if (state.isLoadingMessages) return;

  const container = $('chatList');
  clearEl(container);
  const me = state.session?.username || '';

  // Error state when initial fetch fails
  if (state.loadError && allChats.length === 0) {
    container.appendChild(
      buildEmptyState({
        iconName: 'alert-circle',
        title: "Couldn't load conversations",
        description: state.loadError,
        ctaLabel: 'Try again',
        onCta: () => {
          refreshDirectory().catch(() => {});
          loadInitialMessages();
        },
      })
    );
    return;
  }

  const appendChatRow = (chat) => {
    container.appendChild(
      renderChatListItem({
        chat,
        isActive: state.activePeer === chat.peer,
        me,
        avatarColorClass: avatarColorClass(chat.peer),
        initialsText: initials(chat.peer),
        onOpenChat: (peer) => openChat(peer),
        onToggleFavorite: (peer) => togglePeerFavorite(peer),
        onOpenContextMenu: (c, pos) => openChatContextMenu(c, pos),
      })
    );
  };

  if (!q) {
    if (filteredChats.length === 0) {
      if (state.viewArchived) {
        container.appendChild(
          buildEmptyState({
            iconName: 'archive',
            title: 'No archived chats',
            description: 'Right-click or press and hold any chat to archive it here.',
            ctaLabel: 'Back to Chats',
            ctaClass: 'btn btn-secondary btn-sm',
            onCta: () => {
              state.viewArchived = false;
              renderChatList();
            },
          })
        );
        return;
      }
      if (state.activeTab === 'favorites') {
        container.appendChild(
          buildEmptyState({
            iconName: 'star',
            title: 'No favorite chats yet',
            description: 'Star your closest contacts to keep them one tap away.',
            ctaLabel: 'Manage favorites',
            ctaClass: 'btn btn-secondary btn-sm',
            onCta: openManageFavoritesModal,
          })
        );
        return;
      }
      if (state.activeTab === 'unread') {
        container.appendChild(
          buildEmptyState({
            iconName: 'inbox-zero',
            title: 'No unread messages',
            description: "You're all caught up on every conversation.",
            ctaLabel: 'View all chats',
            ctaClass: 'btn btn-secondary btn-sm',
            onCta: () => {
              state.activeTab = 'all';
              renderChatList();
            },
          })
        );
        return;
      }
      container.appendChild(
        buildEmptyState({
          iconName: 'message-circle',
          title: 'No conversations yet',
          description: 'Start an end-to-end encrypted chat with any registered contact.',
          ctaLabel: 'Start a conversation',
          onCta: openNewChatModal,
        })
      );
      return;
    }

    for (const chat of filteredChats) {
      appendChatRow(chat);
    }
    return;
  }

  // Search mode: filtered chats + matching directory contacts + matching message hits
  if (filteredChats.length === 0 && matchingDirectory.length === 0 && messageHits.length === 0) {
    container.appendChild(
      buildEmptyState({
        iconName: 'search',
        title: 'No chats match your search',
        description: `Nothing matched "${state.searchQuery.trim()}". Try a different name, keyword, or tag.`,
        ctaLabel: 'Clear filter',
        ctaClass: 'btn btn-secondary btn-sm',
        onCta: clearSearchInput,
      })
    );
    return;
  }

  if (filteredChats.length > 0 || matchingDirectory.length > 0) {
    if (showDirectoryAndHits && messageHits.length > 0) {
      const labelEl = el('div', 'chat-section-label', 'Conversations & Contacts');
      labelEl.setAttribute('role', 'presentation');
      container.appendChild(labelEl);
    }
    for (const chat of filteredChats) {
      appendChatRow(chat);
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
    const labelEl = el('div', 'chat-section-label', `Message matches (${messageHits.length})`);
    labelEl.setAttribute('role', 'presentation');
    container.appendChild(labelEl);
    for (const hit of messageHits) {
      const row = el('div', 'chat-item');
      row.setAttribute('role', 'listitem');
      const btn = el('button', 'chat-item-trigger');
      btn.type = 'button';

      const avCol = el('div', 'chat-avatar-col');
      avCol.appendChild(
        createAvatarElement({
          name: hit.peer,
          avatarUrl: state.directory.get(hit.peer)?.avatarUrl || null,
          sizeClass: 'avatar-chat',
          colorClass: avatarColorClass(hit.peer),
          initialsText: initials(hit.peer),
        })
      );
      const content = el('div', 'chat-item-content');
      const nameRow = el('div', 'chat-item-name-row');
      nameRow.appendChild(el('span', 'chat-item-name', hit.peer === me ? `${hit.peer} (You)` : hit.peer));
      content.appendChild(nameRow);
      const preview = el('div', 'chat-item-preview');
      const prefix = hit.msg.from === me ? 'You: ' : '';
      preview.appendChild(el('span', 'chat-item-preview-text', `${prefix}${hit.snippet}`));
      content.appendChild(preview);

      const meta = el('div', 'chat-item-meta');
      meta.appendChild(el('span', 'chat-item-time tabular-nums', formatChatTimestamp(hit.msg.receivedAt)));

      btn.appendChild(avCol);
      btn.appendChild(content);
      btn.appendChild(meta);
      btn.addEventListener('click', () => openChat(hit.peer, hit.msg.id));
      row.appendChild(btn);
      container.appendChild(row);
    }
  }
}

function clearSearchInput() {
  state.searchQuery = '';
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
  state.sortBy = state.prefs.sortBy || 'newest';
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
  renderChatList();

  if (state.timestampTickTimer) clearInterval(state.timestampTickTimer);
  state.timestampTickTimer = setInterval(() => {
    if (state.session && !document.hidden && state.activeNav === 'chats') {
      renderChatList();
    }
  }, 60_000);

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
  chatsHeaderUI = createChatsHeader({
    container: $('chatsHeaderMount'),
    onOpenProfile: () => setNav('settings'),
    onMenuOpen: () => {
      chatSearchControlsUI?.closeMenus();
      closeChatContextMenu();
    },
    onToggleSearch: () => {
      chatSearchControlsUI?.closeMenus();
      closeChatContextMenu();
      state.searchExpanded = !state.searchExpanded;
      if (!state.searchExpanded && state.searchQuery) {
        state.searchQuery = '';
      }
      renderChatList();
      if (state.searchExpanded) {
        requestAnimationFrame(() => chatSearchControlsUI?.focusInput());
      }
    },
    onMarkAllRead: () => {
      markAllAsRead();
    },
    onManageFavorites: openManageFavoritesModal,
    onToggleArchived: () => {
      state.viewArchived = !state.viewArchived;
      state.searchQuery = '';
      renderChatList();
    },
  });

  chatFilterTabsUI = createChatFilterTabs({
    container: $('chatFilterTabsMount'),
    onSelectTab: (tab) => {
      state.activeTab = tab;
      state.viewArchived = false;
      renderChatList();
    },
  });

  chatSearchControlsUI = createChatSearchControls({
    container: $('chatSearchControlsMount'),
    initialSort: state.sortBy,
    onSearchChange: (val) => {
      state.searchQuery = val;
      renderChatList();
    },
    onClearSearch: clearSearchInput,
    onSortMenuOpen: () => {
      chatsHeaderUI?.closeMenu();
      closeChatContextMenu();
    },
    onSelectSort: (sortBy) => {
      state.sortBy = sortBy;
      state.prefs.sortBy = sortBy;
      saveUserPrefs();
      renderChatList();
    },
    onExitArchived: () => {
      state.viewArchived = false;
      renderChatList();
    },
  });

  bottomNavUI = createBottomNav({
    container: $('bottomNav'),
    onSelectNav: setNav,
  });

  wireComposeFab($('btnFloatingCompose'), {
    onCompose: openNewChatModal,
  });

  $('tabLogIn').addEventListener('click', () => showAuthScreen('login'));
  $('tabSignUp').addEventListener('click', () => showAuthScreen('signup'));
  $('formLogIn').addEventListener('submit', handleLogIn);
  $('formSignUp').addEventListener('submit', handleSignUp);

  for (const btn of document.querySelectorAll('.rail-btn')) {
    btn.addEventListener('click', () => setNav(btn.dataset.nav));
  }
  $('railProfileBtn').addEventListener('click', () => setNav('settings'));
  $('btnSettingsBack').addEventListener('click', () => setNav('chats'));
  $('btnDevBack').addEventListener('click', () => setNav('settings'));
  $('btnContactBack').addEventListener('click', () => setNav('chats'));

  $('btnLogOut').addEventListener('click', handleLogOutWithConfirm);
  $('btnMenuInvite').addEventListener('click', openInviteModal);
  $('btnMenuServerUrl').addEventListener('click', openServerUrlModal);
  $('btnSaveAuthServerUrl').addEventListener('click', () => {
    const errEl = $('authServerUrlError');
    errEl.classList.add('hidden');
    try {
      const saved = saveServerUrlPreference($('authServerUrlInput').value);
      showToast('ok', saved ? `Relay server set to ${saved}` : 'Using default server origin');
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
  $('btnResetAuthServerUrl').addEventListener('click', () => {
    $('authServerUrlError').classList.add('hidden');
    const saved = saveServerUrlPreference('');
    $('authServerUrlInput').value = saved;
    showToast('ok', saved ? `Reset to ${saved}` : 'Reset to same origin');
  });
  $('formServerUrl').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('modalServerUrlError');
    errEl.classList.add('hidden');
    try {
      const prev = getConfiguredServerUrl();
      const next = normalizeServerUrl($('modalServerUrlInput').value);
      if (next !== prev && state.session) {
        const ok = await confirmAction({
          title: 'Switch relay server?',
          message: 'Switching servers signs you out of this session so your keys and token stay isolated per server.',
          confirmLabel: 'Switch server',
          danger: false,
        });
        if (!ok) return;
      }
      saveServerUrlPreference(next);
      closeModal('modalServerUrl');
      if (next !== prev && state.session) {
        teardownSession();
        clearSessionStorage();
        showAuthScreen('login');
      } else {
        showToast('ok', next ? `Relay server set to ${next}` : 'Using default server origin');
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
  $('btnResetModalServerUrl').addEventListener('click', () => {
    $('modalServerUrlError').classList.add('hidden');
    $('modalServerUrlInput').value = getDefaultServerUrl();
  });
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
    renderChatList();
    await renderContactProfile();
  });

  // Contact & forward modal search (main chat search is wired in ChatSearchControls)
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
  $('chatSidebarBody').addEventListener('scroll', closeChatContextMenu, { passive: true });
  document.addEventListener('click', (e) => {
    const menu = $('attachmentMenu');
    if (!menu.classList.contains('hidden') && !menu.contains(e.target) && !$('btnAttachMenu').contains(e.target)) {
      closeAttachmentMenu();
    }
    const ctxMenu = $('chatContextMenu');
    if (ctxMenu && !ctxMenu.classList.contains('hidden') && !ctxMenu.contains(e.target)) {
      closeChatContextMenu();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (contextMenuOpenPeer) {
        closeChatContextMenu({ restoreFocus: true });
        return;
      }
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

    handleArrowListNavigation(e, '#chatList', '.chat-item-trigger');
    handleArrowListNavigation(e, '#newChatList', '.switcher-row');
    handleArrowListNavigation(e, '#forwardContactList', '.switcher-row');
    handleArrowListNavigation(e, '#attachmentMenu', '.attachment-menu-item:not(.hidden)');
    handleArrowListNavigation(e, '#chatContextMenu', '.popover-item:not([disabled])');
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
  syncServerUrlUI();
  const saved = loadSessionStorage();
  if (saved) {
    await bootAuthenticatedSession(saved);
  } else {
    showAuthScreen('login');
  }
}

init();
