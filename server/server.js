import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  SECURITY_MODES,
  computePublicKeyFingerprint,
  hammingDistanceHex,
  validateUsername,
} from '../src/cryptoEngine.js';
import { ensureServerTlsCredentials, getLocalLanIpv4Addresses } from './tls.js';

const scryptAsync = promisify(crypto.scrypt);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

export const DEFAULT_HOST = process.env.HOST || '0.0.0.0';
export const DEFAULT_PORT = 4040;
export const DEFAULT_HTTPS_PORT = 4443;
export const DEFAULT_STORE_PATH = path.join(__dirname, 'store.json');
export const DEFAULT_CERTS_DIR = path.join(PROJECT_ROOT, 'certs');
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const PRIVATE_KEY_HEADER_RE = /PRIVATE\s+KEY/i;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const SSE_HEARTBEAT_MS = 20_000;

const STATIC_UI_ROUTES = new Map([
  ['/', { filePath: path.join(PROJECT_ROOT, 'public', 'index.html'), contentType: 'text/html; charset=utf-8', isHtml: true }],
  ['/index.html', { filePath: path.join(PROJECT_ROOT, 'public', 'index.html'), contentType: 'text/html; charset=utf-8', isHtml: true }],
  ['/styles.css', { filePath: path.join(PROJECT_ROOT, 'public', 'styles.css'), contentType: 'text/css; charset=utf-8', isHtml: false }],
  ['/app.js', { filePath: path.join(PROJECT_ROOT, 'public', 'app.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/webCryptoEngine.js', { filePath: path.join(PROJECT_ROOT, 'public', 'webCryptoEngine.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/src/protocol.js', { filePath: path.join(PROJECT_ROOT, 'src', 'protocol.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/icons.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'icons.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/chatAdapter.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'chatAdapter.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/ChatsHeader.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'ChatsHeader.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/ChatFilterTabs.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'ChatFilterTabs.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/SortDropdown.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'SortDropdown.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/ChatSearchControls.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'ChatSearchControls.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/ChatListItem.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'ChatListItem.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/ComposeFab.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'ComposeFab.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
  ['/components/BottomNav.js', { filePath: path.join(PROJECT_ROOT, 'public', 'components', 'BottomNav.js'), contentType: 'text/javascript; charset=utf-8', isHtml: false }],
]);

const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

async function hashAuthSecret(authHash, serverSaltB64) {
  const buf = await scryptAsync(
    Buffer.from(String(authHash), 'utf8'),
    Buffer.from(serverSaltB64, 'base64'),
    32
  );
  return Buffer.from(buf).toString('hex');
}

function timingSafeHexEqual(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string' || hexA.length !== hexB.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(hexA, 'hex'), Buffer.from(hexB, 'hex'));
}

/**
 * Concurrency-safe JSON file persistence backed by atomic temp-file + rename writes.
 */
class JsonStore {
  constructor(storePath) {
    this.storePath = storePath;
    this.writeQueue = Promise.resolve();
  }

  async ensureInitialized() {
    await fs.mkdir(path.dirname(this.storePath), { recursive: true });
    try {
      await fs.access(this.storePath);
    } catch {
      await this._writeAtomic({ keys: {}, users: {}, sessions: {}, messages: [] });
    }
  }

  async read() {
    await this.ensureInitialized();
    const raw = await fs.readFile(this.storePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') {
      return { keys: {}, users: {}, sessions: {}, messages: [] };
    }
    return {
      keys: parsed.keys && typeof parsed.keys === 'object' ? parsed.keys : {},
      users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
      sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
      messages: Array.isArray(parsed.messages) ? parsed.messages : [],
    };
  }

  async update(mutator) {
    const run = this.writeQueue.then(async () => {
      const store = await this.read();
      const result = await mutator(store);
      await this._writeAtomic(store);
      return result;
    });
    this.writeQueue = run.catch(() => {});
    return run;
  }

  async _writeAtomic(data) {
    const dir = path.dirname(this.storePath);
    const tmpName = `${path.basename(this.storePath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const tmpPath = path.join(dir, tmpName);
    const serialized = `${JSON.stringify(data, null, 2)}\n`;
    try {
      await fs.writeFile(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
      await fs.rename(tmpPath, this.storePath);
    } catch (err) {
      await fs.rm(tmpPath, { force: true }).catch(() => {});
      throw err;
    }
  }
}

/**
 * Server-Sent Events hub pushing live messages, user registrations, and read receipts.
 */
class SseHub {
  constructor() {
    this.streamsByUser = new Map();
    this.heartbeatTimer = setInterval(() => {
      for (const set of this.streamsByUser.values()) {
        for (const entry of set) {
          if (!entry.res.writableEnded) {
            entry.res.write(': ping\n\n');
          }
        }
      }
    }, SSE_HEARTBEAT_MS);
    this.heartbeatTimer.unref();
  }

  addStream(username, tokenHash, res) {
    if (!this.streamsByUser.has(username)) {
      this.streamsByUser.set(username, new Set());
    }
    const entry = { username, tokenHash, res };
    this.streamsByUser.get(username).add(entry);

    res.write(`event: connected\ndata: ${JSON.stringify({ username })}\n\n`);

    return () => {
      const set = this.streamsByUser.get(username);
      if (set) {
        set.delete(entry);
        if (set.size === 0) this.streamsByUser.delete(username);
      }
    };
  }

  sendToUser(username, eventName, payload) {
    const set = this.streamsByUser.get(username);
    if (!set) return;
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const entry of set) {
      if (!entry.res.writableEnded) {
        entry.res.write(frame);
      }
    }
  }

  broadcastAll(eventName, payload) {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const set of this.streamsByUser.values()) {
      for (const entry of set) {
        if (!entry.res.writableEnded) {
          entry.res.write(frame);
        }
      }
    }
  }

  closeByTokenHash(tokenHash) {
    for (const [username, set] of this.streamsByUser.entries()) {
      for (const entry of [...set]) {
        if (entry.tokenHash === tokenHash) {
          if (!entry.res.writableEnded) {
            entry.res.end();
          }
          set.delete(entry);
        }
      }
      if (set.size === 0) this.streamsByUser.delete(username);
    }
  }

  closeAll() {
    clearInterval(this.heartbeatTimer);
    for (const set of this.streamsByUser.values()) {
      for (const entry of set) {
        if (!entry.res.writableEnded) {
          entry.res.end();
        }
      }
    }
    this.streamsByUser.clear();
  }
}

async function readJsonBody(req) {
  const chunks = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    totalBytes += chunk.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new HttpError(413, `Request body exceeds ${MAX_BODY_BYTES} bytes limit.`);
    }
    chunks.push(chunk);
  }

  const rawText = Buffer.concat(chunks).toString('utf8');
  if (!rawText.trim()) {
    throw new HttpError(400, 'Request JSON body is required.');
  }
  try {
    return { rawText, body: JSON.parse(rawText) };
  } catch {
    throw new HttpError(400, 'Invalid JSON request body.');
  }
}

function sendJson(res, statusCode, payload) {
  const body = `${JSON.stringify(payload, null, 2)}\n`;
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

async function sendStaticAsset(res, asset) {
  let content;
  try {
    content = await fs.readFile(asset.filePath);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      throw new HttpError(404, 'Web UI asset not found.');
    }
    throw err;
  }

  const headers = {
    'Content-Type': asset.contentType,
    'Content-Length': content.length,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  };
  if (asset.isHtml) {
    headers['Content-Security-Policy'] = HTML_CSP;
    headers['X-Frame-Options'] = 'DENY';
  }
  res.writeHead(200, headers);
  res.end(content);
}

function decodeRouteParam(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new HttpError(400, 'Malformed URL path parameter.');
  }
}

function safeUsernameParam(raw) {
  try {
    return validateUsername(raw);
  } catch (err) {
    throw new HttpError(400, err.message);
  }
}

function extractBearerToken(req) {
  const hdr = req.headers.authorization;
  if (typeof hdr === 'string' && hdr.startsWith('Bearer ')) {
    return hdr.slice(7).trim();
  }
  return null;
}

async function authenticateToken(store, rawToken) {
  if (!rawToken) return null;
  const tokenHash = hashToken(rawToken);
  const data = await store.read();
  const sess = data.sessions[tokenHash];
  if (!sess) return null;
  if (Date.parse(sess.expiresAt) <= Date.now()) {
    await store.update((s) => {
      delete s.sessions[tokenHash];
    });
    return null;
  }
  const user = data.users[sess.username];
  if (!user) return null;
  return { tokenHash, username: user.username, user };
}

async function requireAuth(req, store) {
  const token = extractBearerToken(req);
  const auth = await authenticateToken(store, token);
  if (!auth) {
    throw new HttpError(401, 'Authentication required.');
  }
  return auth;
}

function validateIncomingEnvelope(envelope, rawText) {
  if (PRIVATE_KEY_HEADER_RE.test(rawText)) {
    throw new HttpError(400, 'Rejected: private key material must never be uploaded to the relay.');
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new HttpError(400, 'Envelope must be a JSON object.');
  }

  let from;
  let to;
  try {
    from = validateUsername(envelope.from);
    to = validateUsername(envelope.to);
  } catch (err) {
    throw new HttpError(400, err.message);
  }

  const { mode } = envelope;
  if (!SECURITY_MODES.includes(mode)) {
    throw new HttpError(400, `Invalid mode "${String(mode)}". Expected: ${SECURITY_MODES.join(', ')}.`);
  }

  if (mode === 'confidentiality' || mode === 'both') {
    for (const field of ['encryptedKey', 'iv', 'authTag', 'ciphertext']) {
      if (typeof envelope[field] !== 'string' || !envelope[field].trim()) {
        throw new HttpError(400, `Envelope in "${mode}" mode requires non-empty Base64 field "${field}".`);
      }
    }
    if (envelope.payload !== undefined || envelope.signature !== undefined) {
      throw new HttpError(400, `Envelope in "${mode}" mode must not expose plaintext payload or signature.`);
    }
    const clean = {
      version: 1,
      mode,
      from,
      to,
      encryptedKey: envelope.encryptedKey,
      iv: envelope.iv,
      authTag: envelope.authTag,
      ciphertext: envelope.ciphertext,
    };
    if (typeof envelope.senderEncryptedKey === 'string' && envelope.senderEncryptedKey.trim()) {
      clean.senderEncryptedKey = envelope.senderEncryptedKey;
    }
    return clean;
  }

  if (!envelope.payload || typeof envelope.payload !== 'object' || Array.isArray(envelope.payload)) {
    throw new HttpError(400, 'Envelope in "auth" mode requires a payload object.');
  }
  if (typeof envelope.signature !== 'string' || !envelope.signature.trim()) {
    throw new HttpError(400, 'Envelope in "auth" mode requires a Base64 signature.');
  }
  return {
    version: 1,
    mode,
    from,
    to,
    payload: envelope.payload,
    signature: envelope.signature,
  };
}

function summarizeMessageForEavesdropper(msg) {
  if (msg.mode === 'auth') {
    const type = msg.payload?.type ?? 'unknown';
    const rawB64 = msg.payload?.dataBase64 ?? '';
    let readablePreview = '[UNREADABLE]';
    try {
      const buf = Buffer.from(rawB64, 'base64');
      readablePreview = type === 'file'
        ? `[FILE: ${msg.payload?.filename ?? 'unknown'}, ${buf.length} bytes — PLAINTEXT EXPOSED IN BASE64]`
        : buf.toString('utf8');
    } catch {
      readablePreview = '[INVALID BASE64]';
    }
    return {
      id: msg.id,
      from: msg.from,
      to: msg.to,
      mode: msg.mode,
      receivedAt: msg.receivedAt,
      confidentiality: false,
      serverCanReadPlaintext: true,
      readablePlaintext: readablePreview,
      rawPayload: msg.payload,
    };
  }

  const ciphertextBytes = typeof msg.ciphertext === 'string'
    ? Buffer.from(msg.ciphertext, 'base64').length
    : 0;

  return {
    id: msg.id,
    from: msg.from,
    to: msg.to,
    mode: msg.mode,
    receivedAt: msg.receivedAt,
    confidentiality: true,
    serverCanReadPlaintext: false,
    readablePlaintext: null,
    serverVisiblePreview: `<OPAQUE ENCRYPTED BLOB (${ciphertextBytes} bytes ciphertext)>`,
    ciphertextBytes,
    iv: msg.iv,
    authTag: msg.authTag,
    encryptedKeyPreview: typeof msg.encryptedKey === 'string' ? `${msg.encryptedKey.slice(0, 28)}...` : null,
    ciphertextPreview: typeof msg.ciphertext === 'string' ? `${msg.ciphertext.slice(0, 44)}...` : null,
  };
}

const DEFAULT_MOBILE_CORS_ORIGINS = new Set([
  'https://localhost',
  'http://localhost',
  'capacitor://localhost',
  'ionic://localhost',
]);

const LOCALHOST_ORIGIN_RE = /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d{1,5})?$/i;

function resolveAllowedCorsOrigin(origin) {
  if (!origin || typeof origin !== 'string') return null;
  const envOrigins = String(process.env.CORS_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (envOrigins.includes('*')) return '*';
  if (envOrigins.includes(origin)) return origin;
  if (DEFAULT_MOBILE_CORS_ORIGINS.has(origin) || LOCALHOST_ORIGIN_RE.test(origin)) {
    return origin;
  }
  return null;
}

function applyCorsHeaders(req, res) {
  const allowed = resolveAllowedCorsOrigin(req.headers.origin);
  if (!allowed) return;
  res.setHeader('Access-Control-Allow-Origin', allowed);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Max-Age', '86400');
  if (allowed !== '*') {
    res.setHeader('Vary', 'Origin');
  }
}

function createRequestHandler(store, sseHub, meta) {
  return async (req, res) => {
    try {
      const reqUrl = new URL(req.url ?? '/', `http://${req.headers.host || '127.0.0.1'}`);
      const segments = reqUrl.pathname.split('/').filter(Boolean).map(decodeRouteParam);
      const method = (req.method ?? 'GET').toUpperCase();

      // Static UI routes (same-origin, strict CSP)
      if (method === 'GET') {
        const asset = STATIC_UI_ROUTES.get(reqUrl.pathname);
        if (asset) {
          return await sendStaticAsset(res, asset);
        }
        if (reqUrl.pathname === '/favicon.ico') {
          res.writeHead(204);
          res.end();
          return;
        }
      }

      // Apply CORS headers for API/relay endpoints accessed by mobile WebViews (Capacitor)
      applyCorsHeaders(req, res);
      if (method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      // Network discovery for "Invite / Connect Another Device"
      if (method === 'GET' && reqUrl.pathname === '/api/network') {
        const lanIps = getLocalLanIpv4Addresses();
        return sendJson(res, 200, {
          httpPort: meta.httpPort,
          httpsPort: meta.httpsPort,
          lanIps,
          localUrl: `http://127.0.0.1:${meta.httpPort}`,
          lanHttpsUrls: meta.httpsPort ? lanIps.map((ip) => `https://${ip}:${meta.httpsPort}`) : [],
        });
      }

      // -------------------------------------------------------------------
      // Zero-Knowledge Authentication & Session Endpoints
      // -------------------------------------------------------------------

      // GET /api/auth/salt/:username
      if (method === 'GET' && segments.length === 4 && segments[0] === 'api' && segments[1] === 'auth' && segments[2] === 'salt') {
        const username = safeUsernameParam(segments[3]);
        const data = await store.read();
        const user = data.users[username];
        if (user) {
          return sendJson(res, 200, { authSalt: user.authSalt });
        }
        // Deterministic fake salt when username is unknown
        const fakeSalt = crypto
          .createHash('sha256')
          .update(`CipherRelay:fakeAuthSalt:${username}`)
          .digest()
          .subarray(0, 16)
          .toString('base64');
        return sendJson(res, 200, { authSalt: fakeSalt });
      }

      // POST /api/auth/register
      if (method === 'POST' && reqUrl.pathname === '/api/auth/register') {
        const { rawText, body } = await readJsonBody(req);
        if (PRIVATE_KEY_HEADER_RE.test(rawText)) {
          throw new HttpError(400, 'Rejected: private key material cannot be uploaded unencrypted.');
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          throw new HttpError(400, 'Invalid registration payload.');
        }

        let username;
        try {
          username = validateUsername(body.username);
        } catch (err) {
          throw new HttpError(400, err.message);
        }

        const { authHash, authSalt, publicKeyPem, fingerprint, encryptedKeyVault } = body;
        if (typeof authHash !== 'string' || authHash.length < 16) {
          throw new HttpError(400, 'authHash is required.');
        }
        if (typeof authSalt !== 'string' || authSalt.length < 8) {
          throw new HttpError(400, 'authSalt is required.');
        }
        if (typeof publicKeyPem !== 'string' || PRIVATE_KEY_HEADER_RE.test(publicKeyPem)) {
          throw new HttpError(400, 'Invalid publicKeyPem.');
        }
        if (!encryptedKeyVault || typeof encryptedKeyVault !== 'object') {
          throw new HttpError(400, 'encryptedKeyVault is required.');
        }

        let computedFingerprint;
        try {
          computedFingerprint = computePublicKeyFingerprint(publicKeyPem);
        } catch (err) {
          throw new HttpError(400, `Invalid RSA public key PEM: ${err.message}`);
        }
        if (typeof fingerprint !== 'string' || fingerprint.toLowerCase() !== computedFingerprint) {
          throw new HttpError(400, 'Public key fingerprint mismatch.');
        }

        const serverSalt = crypto.randomBytes(16).toString('base64');
        const scryptHash = await hashAuthSecret(authHash, serverSalt);
        const sessionToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = hashToken(sessionToken);
        const now = new Date().toISOString();
        const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();

        await store.update((data) => {
          const existsCaseInsensitive = Object.keys(data.users).some(
            (u) => u.toLowerCase() === username.toLowerCase()
          );
          if (existsCaseInsensitive) {
            throw new HttpError(409, `Username "${username}" is already registered.`);
          }

          data.users[username] = {
            username,
            authSalt,
            serverSalt,
            scryptHash,
            publicKeyPem,
            fingerprint: computedFingerprint,
            encryptedKeyVault,
            createdAt: now,
          };

          data.keys[username] = {
            username,
            publicKeyPem,
            fingerprint: computedFingerprint,
            registeredAt: now,
          };

          data.sessions[tokenHash] = {
            username,
            createdAt: now,
            expiresAt,
          };
        });

        sseHub.broadcastAll('user_joined', {
          username,
          publicKeyPem,
          fingerprint: computedFingerprint,
          registeredAt: now,
        });

        return sendJson(res, 201, {
          ok: true,
          token: sessionToken,
          username,
          publicKeyPem,
          fingerprint: computedFingerprint,
        });
      }

      // POST /api/auth/login
      if (method === 'POST' && reqUrl.pathname === '/api/auth/login') {
        const { body } = await readJsonBody(req);
        if (!body || typeof body !== 'object') {
          throw new HttpError(400, 'Invalid login payload.');
        }

        let username;
        try {
          username = validateUsername(body.username);
        } catch {
          throw new HttpError(401, 'Invalid username or password.');
        }

        const authHash = typeof body.authHash === 'string' ? body.authHash : '';
        if (!authHash) {
          throw new HttpError(401, 'Invalid username or password.');
        }

        const data = await store.read();
        const user = data.users[username];
        if (!user) {
          await hashAuthSecret(authHash, crypto.randomBytes(16).toString('base64'));
          throw new HttpError(401, 'Invalid username or password.');
        }

        const candidateHex = await hashAuthSecret(authHash, user.serverSalt);
        if (!timingSafeHexEqual(candidateHex, user.scryptHash)) {
          throw new HttpError(401, 'Invalid username or password.');
        }

        const sessionToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = hashToken(sessionToken);
        const now = new Date().toISOString();
        const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();

        await store.update((s) => {
          s.sessions[tokenHash] = {
            username: user.username,
            createdAt: now,
            expiresAt,
          };
        });

        return sendJson(res, 200, {
          ok: true,
          token: sessionToken,
          username: user.username,
          publicKeyPem: user.publicKeyPem,
          fingerprint: user.fingerprint,
          encryptedKeyVault: user.encryptedKeyVault,
        });
      }

      // POST /api/auth/logout
      if (method === 'POST' && reqUrl.pathname === '/api/auth/logout') {
        const auth = await requireAuth(req, store);
        await store.update((data) => {
          delete data.sessions[auth.tokenHash];
        });
        sseHub.closeByTokenHash(auth.tokenHash);
        return sendJson(res, 200, { ok: true });
      }

      // GET /api/me
      if (method === 'GET' && reqUrl.pathname === '/api/me') {
        const auth = await requireAuth(req, store);
        return sendJson(res, 200, {
          username: auth.user.username,
          publicKeyPem: auth.user.publicKeyPem,
          fingerprint: auth.user.fingerprint,
          createdAt: auth.user.createdAt,
        });
      }

      // GET /api/events?token=<sessionToken>
      if (method === 'GET' && reqUrl.pathname === '/api/events') {
        const queryToken = reqUrl.searchParams.get('token') || extractBearerToken(req);
        const auth = await authenticateToken(store, queryToken);
        if (!auth) {
          throw new HttpError(401, 'Invalid or missing session token for event stream.');
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff',
          'X-Accel-Buffering': 'no',
        });

        const remove = sseHub.addStream(auth.username, auth.tokenHash, res);
        req.on('close', remove);
        req.on('error', remove);
        return;
      }

      // GET /api/messages — Authenticated conversation messages for current user (sent + received)
      if (method === 'GET' && reqUrl.pathname === '/api/messages') {
        const auth = await requireAuth(req, store);
        const data = await store.read();
        const messages = data.messages.filter(
          (m) => m.to === auth.username || m.from === auth.username
        );
        return sendJson(res, 200, {
          username: auth.username,
          count: messages.length,
          messages,
        });
      }

      // POST /api/messages/read — Mark incoming messages read for authenticated user
      if (method === 'POST' && reqUrl.pathname === '/api/messages/read') {
        const auth = await requireAuth(req, store);
        const { body } = await readJsonBody(req);
        const peer = body?.peer ? safeUsernameParam(body.peer) : null;
        const idsSet = Array.isArray(body?.messageIds) ? new Set(body.messageIds) : null;
        const now = new Date().toISOString();

        const result = await store.update((data) => {
          const updatedIds = [];
          const affectedSenders = new Set();

          for (const msg of data.messages) {
            if (msg.to !== auth.username) continue;
            if (msg.readAt) continue;
            if (peer && msg.from !== peer) continue;
            if (idsSet && !idsSet.has(msg.id)) continue;
            msg.readAt = now;
            updatedIds.push(msg.id);
            affectedSenders.add(msg.from);
          }

          return { updatedIds, affectedSenders: [...affectedSenders] };
        });

        if (result.updatedIds.length > 0) {
          const eventPayload = {
            by: auth.username,
            peer,
            messageIds: result.updatedIds,
            readAt: now,
          };
          sseHub.sendToUser(auth.username, 'messages_read', eventPayload);
          for (const sender of result.affectedSenders) {
            if (sender !== auth.username) {
              sseHub.sendToUser(sender, 'messages_read', eventPayload);
            }
          }
        }

        return sendJson(res, 200, {
          ok: true,
          updatedCount: result.updatedIds.length,
          messageIds: result.updatedIds,
        });
      }

      // -------------------------------------------------------------------
      // Existing Relay / CLI Endpoints (100% Backward Compatible)
      // -------------------------------------------------------------------

      // GET /keys
      if (method === 'GET' && segments.length === 1 && segments[0] === 'keys') {
        const data = await store.read();
        const keys = Object.values(data.keys).map((k) => ({
          username: k.username,
          fingerprint: k.fingerprint,
          registeredAt: k.registeredAt,
          keyType: 'PUBLIC_ONLY',
          publicKeyPem: k.publicKeyPem,
        }));
        return sendJson(res, 200, { count: keys.length, keys });
      }

      // POST /keys
      if (method === 'POST' && segments.length === 1 && segments[0] === 'keys') {
        const { rawText, body } = await readJsonBody(req);
        if (PRIVATE_KEY_HEADER_RE.test(rawText)) {
          throw new HttpError(400, 'Rejected: PRIVATE KEY material must never be sent to /keys.');
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          throw new HttpError(400, 'Expected JSON object { username, publicKeyPem, fingerprint }.');
        }

        let username;
        try {
          username = validateUsername(body.username);
        } catch (err) {
          throw new HttpError(400, err.message);
        }

        const { publicKeyPem, fingerprint } = body;
        if (typeof publicKeyPem !== 'string' || PRIVATE_KEY_HEADER_RE.test(publicKeyPem)) {
          throw new HttpError(400, 'Invalid publicKeyPem (or contains PRIVATE KEY header).');
        }

        let computedFingerprint;
        try {
          computedFingerprint = computePublicKeyFingerprint(publicKeyPem);
        } catch (err) {
          throw new HttpError(400, `Invalid RSA public key PEM: ${err.message}`);
        }

        if (typeof fingerprint !== 'string' || fingerprint.toLowerCase() !== computedFingerprint) {
          throw new HttpError(400, 'Public key fingerprint mismatch or missing SHA-256 fingerprint.');
        }

        const record = {
          username,
          publicKeyPem,
          fingerprint: computedFingerprint,
          registeredAt: new Date().toISOString(),
        };

        await store.update((data) => {
          data.keys[username] = record;
        });

        sseHub.broadcastAll('user_joined', record);

        return sendJson(res, 201, {
          ok: true,
          username: record.username,
          fingerprint: record.fingerprint,
          registeredAt: record.registeredAt,
        });
      }

      // GET /keys/:username
      if (method === 'GET' && segments.length === 2 && segments[0] === 'keys') {
        const username = safeUsernameParam(segments[1]);
        const data = await store.read();
        const keyRecord = data.keys[username];
        if (!keyRecord) {
          throw new HttpError(404, `No registered public key for "${username}".`);
        }
        return sendJson(res, 200, keyRecord);
      }

      // POST /messages
      if (method === 'POST' && segments.length === 1 && segments[0] === 'messages') {
        const bearerToken = extractBearerToken(req);
        let authenticatedUser = null;
        if (bearerToken) {
          authenticatedUser = await authenticateToken(store, bearerToken);
          if (!authenticatedUser) {
            throw new HttpError(401, 'Invalid or expired session token.');
          }
        }

        const { rawText, body } = await readJsonBody(req);
        const sanitizedEnvelope = validateIncomingEnvelope(body, rawText);

        if (authenticatedUser && sanitizedEnvelope.from !== authenticatedUser.username) {
          throw new HttpError(403, 'Cannot send messages on behalf of another user.');
        }

        const storedMessage = {
          id: `msg_${crypto.randomBytes(6).toString('hex')}`,
          receivedAt: new Date().toISOString(),
          readAt: null,
          ...sanitizedEnvelope,
        };

        await store.update((data) => {
          data.messages.push(storedMessage);
        });

        // Push real-time SSE event to recipient AND sender (multi-device sync).
        sseHub.sendToUser(storedMessage.to, 'new_message', storedMessage);
        if (storedMessage.from !== storedMessage.to) {
          sseHub.sendToUser(storedMessage.from, 'new_message', storedMessage);
        }

        return sendJson(res, 201, {
          ok: true,
          id: storedMessage.id,
          receivedAt: storedMessage.receivedAt,
          from: storedMessage.from,
          to: storedMessage.to,
          mode: storedMessage.mode,
          readAt: storedMessage.readAt,
        });
      }

      // GET /messages/:username
      if (method === 'GET' && segments.length === 2 && segments[0] === 'messages') {
        const username = safeUsernameParam(segments[1]);
        const data = await store.read();
        const messages = data.messages.filter((m) => m.to === username);
        return sendJson(res, 200, {
          username,
          count: messages.length,
          messages,
        });
      }

      // GET /messages/:username/:id
      if (method === 'GET' && segments.length === 3 && segments[0] === 'messages') {
        const username = safeUsernameParam(segments[1]);
        const msgId = segments[2];
        const data = await store.read();
        const message = data.messages.find((m) => m.to === username && m.id === msgId);
        if (!message) {
          throw new HttpError(404, `Message "${msgId}" not found for "${username}".`);
        }
        return sendJson(res, 200, message);
      }

      // POST /debug/tamper/:username/:id
      if (method === 'POST' && segments.length === 4 && segments[0] === 'debug' && segments[1] === 'tamper') {
        const username = safeUsernameParam(segments[2]);
        const msgId = segments[3];

        const tamperResult = await store.update((data) => {
          const message = data.messages.find((m) => m.to === username && m.id === msgId);
          if (!message) {
            throw new HttpError(404, `Message "${msgId}" not found for "${username}".`);
          }

          if (message.mode === 'confidentiality' || message.mode === 'both') {
            const origBuf = Buffer.from(message.ciphertext || '', 'base64');
            if (origBuf.length === 0) {
              throw new HttpError(400, 'Cannot tamper empty ciphertext.');
            }
            const tamperedBuf = Buffer.from(origBuf);
            tamperedBuf[0] ^= 0x01;
            const distance = hammingDistanceHex(origBuf.toString('hex'), tamperedBuf.toString('hex'));
            message.ciphertext = tamperedBuf.toString('base64');
            return {
              tampered: true,
              id: message.id,
              mode: message.mode,
              targetField: 'ciphertext',
              hammingDistance: distance,
              updatedMessage: message,
            };
          }

          const origDataBuf = Buffer.from(message.payload?.dataBase64 || '', 'base64');
          if (origDataBuf.length > 0) {
            const tamperedDataBuf = Buffer.from(origDataBuf);
            tamperedDataBuf[0] ^= 0x01;
            const distance = hammingDistanceHex(origDataBuf.toString('hex'), tamperedDataBuf.toString('hex'));
            message.payload.dataBase64 = tamperedDataBuf.toString('base64');
            return {
              tampered: true,
              id: message.id,
              mode: message.mode,
              targetField: 'payload.dataBase64',
              hammingDistance: distance,
              updatedMessage: message,
            };
          }

          const origNonceBuf = Buffer.from(String(message.payload?.nonce || ''), 'utf8');
          if (origNonceBuf.length === 0) {
            throw new HttpError(400, 'Cannot tamper empty auth payload.');
          }
          const tamperedNonceBuf = Buffer.from(origNonceBuf);
          tamperedNonceBuf[0] ^= 0x01;
          const distance = hammingDistanceHex(origNonceBuf.toString('hex'), tamperedNonceBuf.toString('hex'));
          message.payload.nonce = tamperedNonceBuf.toString('utf8');
          return {
            tampered: true,
            id: message.id,
            mode: message.mode,
            targetField: 'payload.nonce',
            hammingDistance: distance,
            updatedMessage: message,
          };
        });

        const { updatedMessage, ...publicResponse } = tamperResult;
        if (updatedMessage) {
          sseHub.sendToUser(updatedMessage.to, 'message_updated', updatedMessage);
        }

        return sendJson(res, 200, publicResponse);
      }

      // GET /inspect
      if (method === 'GET' && segments.length === 1 && segments[0] === 'inspect') {
        const data = await store.read();
        const sanitizedRawStore = {
          keys: data.keys,
          messages: data.messages,
        };
        return sendJson(res, 200, {
          host: meta.host,
          storePath: store.storePath,
          inspectedAt: new Date().toISOString(),
          stats: {
            registeredUsers: Object.keys(data.keys).length,
            totalMessages: data.messages.length,
          },
          keys: Object.values(data.keys).map((k) => ({
            username: k.username,
            fingerprint: k.fingerprint,
            registeredAt: k.registeredAt,
            keyType: 'PUBLIC_ONLY',
            publicKeyPem: k.publicKeyPem,
          })),
          messages: data.messages.map(summarizeMessageForEavesdropper),
          rawStore: sanitizedRawStore,
        });
      }

      throw new HttpError(404, `Route not found: ${method} ${reqUrl.pathname}`);
    } catch (err) {
      if (err instanceof HttpError) {
        return sendJson(res, err.statusCode, { error: err.message });
      }
      return sendJson(res, 500, { error: err?.message || 'Internal server error' });
    }
  };
}

/**
 * Start the CipherRelay HTTP (+ optional HTTPS) server.
 * Default HTTP binds 0.0.0.0:4040 and HTTPS binds 0.0.0.0:4443.
 * @param {number} [port]
 * @param {object} [options]
 */
export async function startServer(port, options = {}) {
  const resolvedPort = port ?? (process.env.PORT !== undefined ? Number(process.env.PORT) : DEFAULT_PORT);
  if (!Number.isInteger(resolvedPort) || resolvedPort < 0 || resolvedPort > 65535) {
    throw new Error(`Invalid port "${String(resolvedPort)}". Must be an integer between 0 and 65535.`);
  }

  const host = options.host ?? DEFAULT_HOST;
  const storePath = options.storePath ?? DEFAULT_STORE_PATH;
  const certsDir = options.certsDir ?? DEFAULT_CERTS_DIR;

  let resolvedHttpsPort;
  if (options.httpsPort !== undefined) {
    resolvedHttpsPort = options.httpsPort;
  } else if (process.env.HTTPS_PORT !== undefined) {
    resolvedHttpsPort = Number(process.env.HTTPS_PORT);
  } else if (resolvedPort === 0) {
    resolvedHttpsPort = null;
  } else {
    resolvedHttpsPort = DEFAULT_HTTPS_PORT;
  }

  const store = new JsonStore(storePath);
  await store.ensureInitialized();
  const sseHub = new SseHub();

  const meta = { host, httpPort: resolvedPort, httpsPort: null };
  const handler = createRequestHandler(store, sseHub, meta);

  const server = http.createServer(handler);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(resolvedPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : resolvedPort;
  meta.httpPort = actualPort;

  let httpsServer = null;
  let actualHttpsPort = null;
  let certPem = null;
  let tlsGeneratedBy = null;

  if (resolvedHttpsPort !== null && resolvedHttpsPort !== false) {
    const creds = await ensureServerTlsCredentials(certsDir);
    certPem = creds.certPem;
    tlsGeneratedBy = creds.generatedBy;
    httpsServer = https.createServer({ key: creds.keyPem, cert: creds.certPem }, handler);
    await new Promise((resolve, reject) => {
      httpsServer.once('error', reject);
      httpsServer.listen(resolvedHttpsPort, host, () => {
        httpsServer.removeListener('error', reject);
        resolve();
      });
    });
    const httpsAddr = httpsServer.address();
    actualHttpsPort = typeof httpsAddr === 'object' && httpsAddr ? httpsAddr.port : resolvedHttpsPort;
    meta.httpsPort = actualHttpsPort;
  }

  const localHost = host === '0.0.0.0' ? '127.0.0.1' : host;
  const url = `http://${localHost}:${actualPort}`;
  const httpsUrl = actualHttpsPort !== null ? `https://${localHost}:${actualHttpsPort}` : null;

  const close = async () => {
    sseHub.closeAll();
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    if (httpsServer) {
      await new Promise((resolve, reject) => httpsServer.close((err) => (err ? reject(err) : resolve())));
    }
  };

  return {
    server,
    httpsServer,
    host,
    port: actualPort,
    httpsPort: actualHttpsPort,
    url,
    httpsUrl,
    certPem,
    tlsGeneratedBy,
    storePath,
    close,
  };
}

const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMainModule) {
  const port = process.env.PORT !== undefined ? Number(process.env.PORT) : DEFAULT_PORT;
  startServer(port)
    .then((instance) => {
      const lanIps = getLocalLanIpv4Addresses();
      console.log(`CipherRelay Server Running (Store: ${instance.storePath})`);
      console.log(`  This device                 : ${instance.url}`);
      if (instance.httpsUrl) {
        console.log(`  This device (HTTPS)         : ${instance.httpsUrl}`);
      }
      if (lanIps.length > 0 && instance.httpsPort) {
        for (const ip of lanIps) {
          console.log(`  Other devices (Wi-Fi/LAN)   : https://${ip}:${instance.httpsPort}`);
        }
      } else if (instance.httpsPort) {
        console.log(`  Other devices (Wi-Fi/LAN)   : https://<your-lan-ip>:${instance.httpsPort}`);
      }

      const shutdown = async () => {
        await instance.close();
        process.exit(0);
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    })
    .catch((err) => {
      console.error(`Failed to start CipherRelay server: ${err.message}`);
      process.exit(1);
    });
}
