import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import {
  buildPayloadWeb,
  createEnvelopeWeb,
  decryptPrivateKeyVault,
  deriveAuthAndVaultKeys,
  encryptPrivateKeyVault,
  generateKeyPairWeb,
  generateRandomSaltBase64,
  openEnvelopeWeb,
} from '../public/webCryptoEngine.js';
import { startServer } from '../server/server.js';

const ansi = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
};

const logSection = (n, title) => console.log(`\n${ansi.cyan}${ansi.bold}[Auth/SSE Test ${n}/6] ${title}${ansi.reset}`);
const logPass = (msg) => console.log(`  ${ansi.green}PASS${ansi.reset} ${msg}`);

async function apiJson(baseUrl, method, endpoint, body, token = null) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json; charset=utf-8';
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.statusCode = res.status;
    throw err;
  }
  return data;
}

/**
 * Open a streaming async SSE reader over fetch() without blocking the event loop.
 */
async function openSseClient(baseUrl, token) {
  const controller = new AbortController();
  const res = await fetch(`${baseUrl}/api/events?token=${encodeURIComponent(token)}`, {
    signal: controller.signal,
  });
  assert.strictEqual(res.status, 200, 'SSE connection must succeed with HTTP 200');
  assert.match(res.headers.get('content-type') || '', /text\/event-stream/);

  const events = [];
  const waiters = [];
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  const dispatchFrame = (rawFrame) => {
    const lines = rawFrame.split('\n');
    let eventName = 'message';
    const dataLines = [];
    for (const line of lines) {
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) eventName = line.slice(6).trim();
      if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
    }
    if (dataLines.length === 0) return;
    const evt = { event: eventName, data: JSON.parse(dataLines.join('\n')) };
    const idx = waiters.findIndex((w) => w.predicate(evt));
    if (idx !== -1) {
      const [w] = waiters.splice(idx, 1);
      w.resolve(evt);
    } else {
      events.push(evt);
    }
  };

  (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let sepIdx;
        while ((sepIdx = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, sepIdx);
          buffer = buffer.slice(sepIdx + 2);
          if (frame.trim()) dispatchFrame(frame);
        }
      }
    } catch {
      // Stream aborted cleanly on cleanup.
    }
  })();

  const waitFor = (predicate, timeoutMs = 4000) => {
    const idx = events.findIndex(predicate);
    if (idx !== -1) {
      return Promise.resolve(events.splice(idx, 1)[0]);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for SSE event')), timeoutMs);
      waiters.push({
        predicate,
        resolve: (evt) => {
          clearTimeout(timer);
          resolve(evt);
        },
      });
    });
  };

  await waitFor((e) => e.event === 'connected');
  return {
    waitFor,
    close: () => controller.abort(),
  };
}

async function registerZeroKnowledgeUser(baseUrl, username, password) {
  const authSalt = generateRandomSaltBase64(16);
  const vaultSalt = generateRandomSaltBase64(16);
  const { authHash, vaultKey } = await deriveAuthAndVaultKeys(password, authSalt, vaultSalt);
  const kp = await generateKeyPairWeb(username);
  const encryptedKeyVault = await encryptPrivateKeyVault(kp.privateKeyPem, vaultKey, vaultSalt);

  const res = await apiJson(baseUrl, 'POST', '/api/auth/register', {
    username,
    authHash,
    authSalt,
    publicKeyPem: kp.publicKeyPem,
    fingerprint: kp.fingerprint,
    encryptedKeyVault,
  });

  return {
    ...res,
    privatePem: kp.privateKeyPem,
    password,
  };
}

async function main() {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'cipher-relay-auth-sse-'));
  const storePath = path.join(tmpRoot, 'store.json');
  const certsDir = path.join(tmpRoot, 'certs');
  let srv = null;
  const sseClients = [];

  try {
    console.log(`${ansi.bold}=== CipherRelay Zero-Knowledge Auth, SSE & Multi-Device Test Suite ===${ansi.reset}`);
    srv = await startServer(0, { host: '127.0.0.1', storePath, certsDir, httpsPort: 0 });
    const baseUrl = srv.url;

    // 1. Clean UI Verification & Dual HTTP + HTTPS TLS Server
    logSection(1, 'Clean 2-Tab UI & Self-Signed HTTPS Server Verification');
    const html = await (await fetch(`${baseUrl}/`)).text();
    assert.ok(html.includes('CipherRelay'));
    assert.strictEqual(html.includes('accountSwitcher'), false);
    assert.ok(srv.httpsPort > 0 && srv.certPem, 'HTTPS server must start and provide certificate');

    const httpsBody = await new Promise((resolve, reject) => {
      https.get(
        { host: '127.0.0.1', port: srv.httpsPort, path: '/api/network', ca: srv.certPem },
        (res) => {
          let raw = '';
          res.on('data', (c) => { raw += c; });
          res.on('end', () => resolve({ status: res.statusCode, data: JSON.parse(raw) }));
        }
      ).on('error', reject);
    });
    assert.strictEqual(httpsBody.status, 200);
    assert.strictEqual(httpsBody.data.httpsPort, srv.httpsPort);
    logPass(`HTTP (${baseUrl}) and HTTPS (${srv.httpsUrl}, cert via ${srv.tlsGeneratedBy}) verified`);

    // 2. Register bonaa & caaltuu -> Log Out -> Log Back In + Decrypt Vault
    logSection(2, 'Zero-Knowledge Registration, Logout & Vault Login Recovery');
    const bonaa = await registerZeroKnowledgeUser(baseUrl, 'bonaa', 'BonaaPassword!2026');
    const caaltuu = await registerZeroKnowledgeUser(baseUrl, 'caaltuu', 'CaaltuuPassword!2026');

    const rawStore = await fs.readFile(storePath, 'utf8');
    assert.strictEqual(rawStore.includes('BonaaPassword!2026'), false, 'Password leaked to disk!');
    assert.strictEqual(rawStore.includes('BEGIN PRIVATE KEY'), false, 'Unencrypted private key leaked to disk!');

    await assert.rejects(
      () => registerZeroKnowledgeUser(baseUrl, 'Bonaa', 'Duplicate!999'),
      (err) => err.statusCode === 409
    );

    const meBefore = await apiJson(baseUrl, 'GET', '/api/me', undefined, bonaa.token);
    assert.strictEqual(meBefore.username, 'bonaa');

    await apiJson(baseUrl, 'POST', '/api/auth/logout', {}, bonaa.token);
    await assert.rejects(
      () => apiJson(baseUrl, 'GET', '/api/me', undefined, bonaa.token),
      (err) => err.statusCode === 401
    );

    // Log back in via /api/auth/salt + /api/auth/login + local vault decryption
    const { authSalt } = await apiJson(baseUrl, 'GET', '/api/auth/salt/bonaa');
    const { authHash } = await deriveAuthAndVaultKeys('BonaaPassword!2026', authSalt, null);
    const login1 = await apiJson(baseUrl, 'POST', '/api/auth/login', { username: 'bonaa', authHash });
    const { vaultKey } = await deriveAuthAndVaultKeys(
      'BonaaPassword!2026',
      authSalt,
      login1.encryptedKeyVault.vaultSalt
    );
    const recoveredPem = await decryptPrivateKeyVault(login1.encryptedKeyVault, vaultKey);
    assert.strictEqual(recoveredPem, bonaa.privatePem, 'Decrypted vault must match original private key');
    bonaa.token = login1.token;

    // Second concurrent session for bonaa (multi-device login)
    const login2 = await apiJson(baseUrl, 'POST', '/api/auth/login', { username: 'bonaa', authHash });
    const bonaaDev2Token = login2.token;

    // Wrong password rejected
    const bad = await deriveAuthAndVaultKeys('WrongPassword!1', authSalt, null);
    await assert.rejects(
      () => apiJson(baseUrl, 'POST', '/api/auth/login', { username: 'bonaa', authHash: bad.authHash }),
      (err) => err.statusCode === 401
    );
    logPass('Zero-knowledge register, logout, multi-device login, and vault decryption verified');

    // 3. Session Isolation & Auth Guards
    logSection(3, 'Isolated Session Authorization Guards');
    await assert.rejects(() => apiJson(baseUrl, 'GET', '/api/me'), (err) => err.statusCode === 401);
    await assert.rejects(() => apiJson(baseUrl, 'GET', '/api/messages'), (err) => err.statusCode === 401);
    const unauthSse = await fetch(`${baseUrl}/api/events?token=invalid_token`);
    assert.strictEqual(unauthSse.status, 401);
    logPass('Unauthenticated /api/me, /api/messages, and /api/events rejected with 401');

    // 4. Real-Time SSE Streams (user_joined + new_message across sender & receiver devices)
    logSection(4, 'Real-Time SSE Delivery (user_joined & Multi-Device new_message)');
    const sseBonaa1 = await openSseClient(baseUrl, bonaa.token);
    const sseBonaa2 = await openSseClient(baseUrl, bonaaDev2Token);
    const sseCaaltuu = await openSseClient(baseUrl, caaltuu.token);
    sseClients.push(sseBonaa1, sseBonaa2, sseCaaltuu);

    const userJoinedWait = sseCaaltuu.waitFor((e) => e.event === 'user_joined' && e.data.username === 'eve');
    const eve = await registerZeroKnowledgeUser(baseUrl, 'eve', 'EvePassword!2026');
    const joinedEvt = await userJoinedWait;
    assert.strictEqual(joinedEvt.data.username, 'eve');

    const secretText = 'Hello Caaltuu! Instant SSE E2EE delivery.';
    const env = await createEnvelopeWeb({
      mode: 'both',
      payload: buildPayloadWeb({ from: 'bonaa', to: 'caaltuu', type: 'text', text: secretText }),
      senderPrivateKeyPem: bonaa.privatePem,
      receiverPublicKeyPem: caaltuu.publicKeyPem,
      senderPublicKeyPem: bonaa.publicKeyPem,
    });

    // Spoofing sender with bonaa's token must fail 403
    await assert.rejects(
      () => apiJson(baseUrl, 'POST', '/messages', { ...env, from: 'eve' }, bonaa.token),
      (err) => err.statusCode === 403
    );

    const caaltuuMsgWait = sseCaaltuu.waitFor((e) => e.event === 'new_message' && e.data.from === 'bonaa');
    const bonaa2MsgWait = sseBonaa2.waitFor((e) => e.event === 'new_message' && e.data.to === 'caaltuu');

    const posted = await apiJson(baseUrl, 'POST', '/messages', env, bonaa.token);
    const [caaltuuSseEvt, bonaa2SseEvt] = await Promise.all([caaltuuMsgWait, bonaa2MsgWait]);
    assert.strictEqual(caaltuuSseEvt.data.id, posted.id);
    assert.strictEqual(bonaa2SseEvt.data.id, posted.id);

    const decReceiver = await openEnvelopeWeb({
      envelope: caaltuuSseEvt.data,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      receiverPrivateKeyPem: caaltuu.privatePem,
      senderPublicKeyPem: bonaa.publicKeyPem,
    });
    assert.strictEqual(decReceiver.decodedText, secretText);

    const decSenderDevice2 = await openEnvelopeWeb({
      envelope: bonaa2SseEvt.data,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      receiverPrivateKeyPem: bonaa.privatePem,
      senderPublicKeyPem: bonaa.publicKeyPem,
      asSenderCopy: true,
    });
    assert.strictEqual(decSenderDevice2.decodedText, secretText);
    logPass('SSE pushed user_joined and decrypted new_message in real time on both receiver and sender Device 2');

    // 5. Accurate Unread Count & POST /api/messages/read
    logSection(5, 'Accurate Unread Tracking & Real-Time Read Receipts');
    const bonaaFeed = await apiJson(baseUrl, 'GET', '/api/messages', undefined, bonaa.token);
    const caaltuuFeed = await apiJson(baseUrl, 'GET', '/api/messages', undefined, caaltuu.token);
    const eveFeed = await apiJson(baseUrl, 'GET', '/api/messages', undefined, eve.token);

    const bonaaUnread = bonaaFeed.messages.filter((m) => m.to === 'bonaa' && !m.readAt).length;
    const caaltuuUnread = caaltuuFeed.messages.filter((m) => m.to === 'caaltuu' && !m.readAt).length;
    assert.strictEqual(bonaaUnread, 0, 'Sender must have 0 unread messages for their own sent message');
    assert.strictEqual(caaltuuUnread, 1, 'Receiver must have exactly 1 unread message');
    assert.strictEqual(eveFeed.messages.length, 0, 'Eve must not see messages between bonaa and caaltuu');

    const readReceiptWait = sseBonaa1.waitFor((e) => e.event === 'messages_read');
    const readRes = await apiJson(baseUrl, 'POST', '/api/messages/read', { peer: 'bonaa' }, caaltuu.token);
    assert.strictEqual(readRes.updatedCount, 1);

    const readEvt = await readReceiptWait;
    assert.strictEqual(readEvt.data.by, 'caaltuu');
    assert.ok(readEvt.data.messageIds.includes(posted.id));

    const caaltuuFeedAfter = await apiJson(baseUrl, 'GET', '/api/messages', undefined, caaltuu.token);
    const caaltuuUnreadAfter = caaltuuFeedAfter.messages.filter((m) => m.to === 'caaltuu' && !m.readAt).length;
    assert.strictEqual(caaltuuUnreadAfter, 0, 'Unread count must clear after POST /api/messages/read');
    logPass('Unread count incremented only on receiver and cleared via POST /api/messages/read with live SSE receipt');

    // 6. Clean Shutdown & Logout Verification
    logSection(6, 'Session Cleanup on Logout');
    await apiJson(baseUrl, 'POST', '/api/auth/logout', {}, caaltuu.token);
    await assert.rejects(
      () => apiJson(baseUrl, 'POST', '/api/messages/read', { peer: 'bonaa' }, caaltuu.token),
      (err) => err.statusCode === 401
    );
    logPass('Logged-out session invalidated cleanly');

    console.log(`\n${ansi.green}${ansi.bold}✔ ALL 6 AUTH, SSE & MULTI-DEVICE TESTS PASSED!${ansi.reset}\n`);
  } finally {
    for (const c of sseClients) c.close();
    if (srv) await srv.close().catch(() => {});
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`\n✖ Auth/SSE test failed: ${err.stack || err.message}`);
  process.exit(1);
});
