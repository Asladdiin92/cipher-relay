import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  buildPayload,
  computePublicKeyFingerprint,
  createEnvelope,
  generateKeyPair,
  loadPrivateKey,
  loadPublicKey,
  openEnvelope,
  sha256Hex,
} from '../src/cryptoEngine.js';
import { startServer } from '../server/server.js';
import {
  buildPayloadWeb,
  computePublicKeyFingerprintWeb,
  createEnvelopeWeb,
  derivePublicKeyFromPrivatePemWeb,
  generateKeyPairWeb,
  hammingDistanceHex,
  openEnvelopeWeb,
  sha256HexWeb,
} from '../public/webCryptoEngine.js';
import { base64ToBytes, bytesToBase64, bytesToHex } from '../src/protocol.js';

const execFileAsync = promisify(execFile);

const ansi = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
};

const logSection = (n, title) => console.log(`\n${ansi.cyan}${ansi.bold}[Test ${n}/7] ${title}${ansi.reset}`);
const logPass = (msg) => console.log(`  ${ansi.green}PASS${ansi.reset} ${msg}`);
const logInfo = (msg) => console.log(`  ${ansi.dim}INFO${ansi.reset} ${msg}`);

async function fetchJson(baseUrl, endpointPath, init = {}) {
  const res = await fetch(`${baseUrl}${endpointPath}`, init);
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.statusCode = res.status;
    throw err;
  }
  return data;
}

async function runCli(args, env) {
  return execFileAsync(process.execPath, ['bin/relay.js', ...args], {
    cwd: process.cwd(),
    env: { ...process.env, NO_COLOR: '1', ...env },
  });
}

async function main() {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'cipher-relay-web-interop-'));
  const keysDir = path.join(tmpRoot, 'keys');
  const storePath = path.join(tmpRoot, 'store.json');
  let serverInstance = null;

  try {
    console.log(`${ansi.bold}=== CipherRelay WebCrypto <-> Node/CLI Interoperability Suite ===${ansi.reset}`);
    serverInstance = await startServer(0, { storePath, httpsPort: null });
    const baseUrl = serverInstance.url;
    logInfo(`Isolated relay + Web UI running at ${baseUrl}`);

    logSection(1, 'Static Web UI Assets & Security Headers');
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.strictEqual(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-type') || '', /text\/html/);
    assert.match(htmlRes.headers.get('content-security-policy') || '', /script-src 'self'/);
    assert.strictEqual(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.strictEqual(htmlRes.headers.get('x-frame-options'), 'DENY');
    const htmlBody = await htmlRes.text();
    assert.ok(htmlBody.includes('CipherRelay'), 'HTML must serve CipherRelay UI');

    for (const [assetPath, expectedType] of [
      ['/styles.css', /text\/css/],
      ['/app.js', /text\/javascript/],
      ['/webCryptoEngine.js', /text\/javascript/],
      ['/src/protocol.js', /text\/javascript/],
    ]) {
      const r = await fetch(`${baseUrl}${assetPath}`);
      assert.strictEqual(r.status, 200, `${assetPath} must return 200`);
      assert.match(r.headers.get('content-type') || '', expectedType);
      assert.strictEqual(r.headers.get('x-content-type-options'), 'nosniff');
    }

    for (const forbiddenPath of [
      '/server/store.json',
      '/bin/relay.js',
      '/keys/bonaa_private.pem',
      '/../package.json',
      '/public/../package.json',
    ]) {
      const r = await fetch(`${baseUrl}${forbiddenPath}`);
      assert.strictEqual(r.status, 404, `Must not expose ${forbiddenPath}`);
    }
    logPass('All public/ assets served with strict CSP & zero path-traversal exposure');

    logSection(2, 'Bidirectional RSA-2048 Keypair & Fingerprint Parity');
    const cliUser = await generateKeyPair('cliuser', keysDir);
    const webUser = await generateKeyPairWeb('webuser');
    const eveUser = await generateKeyPairWeb('eve');

    await fs.writeFile(path.join(keysDir, 'webuser_private.pem'), webUser.privateKeyPem, { mode: 0o600 });
    await fs.writeFile(path.join(keysDir, 'webuser_public.pem'), webUser.publicKeyPem, { mode: 0o644 });
    const loadedPriv = await loadPrivateKey('webuser', keysDir);
    const loadedPub = await loadPublicKey('webuser', keysDir);
    assert.strictEqual(loadedPub.fingerprint, webUser.fingerprint);
    assert.strictEqual(loadedPriv.privateKeyPem, webUser.privateKeyPem);

    assert.strictEqual(await computePublicKeyFingerprintWeb(cliUser.publicKeyPem), cliUser.fingerprint);
    const derived = await derivePublicKeyFromPrivatePemWeb(cliUser.privateKeyPem);
    assert.strictEqual(derived.fingerprint, cliUser.fingerprint);
    assert.strictEqual(computePublicKeyFingerprint(derived.publicKeyPem), cliUser.fingerprint);

    await assert.rejects(() => computePublicKeyFingerprintWeb(webUser.privateKeyPem), /Refusing private key/);

    for (const u of [cliUser, webUser, eveUser]) {
      await fetchJson(baseUrl, '/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: u.username,
          publicKeyPem: u.publicKeyPem,
          fingerprint: u.fingerprint,
        }),
      });
    }
    const directory = await fetchJson(baseUrl, '/keys');
    assert.strictEqual(directory.count, 3);
    logPass('WebCrypto and Node RSA-2048 SPKI/PKCS#8 PEMs & SHA-256 fingerprints match identically');

    logSection(3, 'Node cryptoEngine -> WebCrypto Decryption & Verification');
    const utf8Text = 'Akkam! Cross-runtime UTF-8 test — 100% interoperable.';

    for (const mode of ['confidentiality', 'auth', 'both']) {
      const env = createEnvelope({
        mode,
        payload: buildPayload({ from: 'cliuser', to: 'webuser', type: 'text', text: utf8Text }),
        senderPrivateKeyPem: cliUser.privateKeyPem,
        receiverPublicKeyPem: webUser.publicKeyPem,
      });
      const posted = await fetchJson(baseUrl, '/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(env),
      });
      const fetched = await fetchJson(baseUrl, `/messages/webuser/${posted.id}`);
      const opened = await openEnvelopeWeb({
        envelope: fetched,
        currentReceiver: 'webuser',
        claimedSender: 'cliuser',
        receiverPrivateKeyPem: webUser.privateKeyPem,
        senderPublicKeyPem: cliUser.publicKeyPem,
      });
      assert.strictEqual(opened.decodedText, utf8Text);
      assert.strictEqual(opened.confidential, mode !== 'auth');
      assert.strictEqual(opened.authStatus, mode === 'confidentiality' ? 'UNVERIFIED' : 'VERIFIED');
    }

    const largeBinNode = crypto.randomBytes(128 * 1024 + 77);
    const largeNodeSha = sha256Hex(largeBinNode);
    const fileEnvNode = createEnvelope({
      mode: 'both',
      payload: buildPayload({
        from: 'cliuser',
        to: 'webuser',
        type: 'file',
        filename: 'node-to-web-128k.bin',
        dataBuffer: largeBinNode,
      }),
      senderPrivateKeyPem: cliUser.privateKeyPem,
      receiverPublicKeyPem: webUser.publicKeyPem,
    });
    const openedLargeWeb = await openEnvelopeWeb({
      envelope: fileEnvNode,
      currentReceiver: 'webuser',
      claimedSender: 'cliuser',
      receiverPrivateKeyPem: webUser.privateKeyPem,
      senderPublicKeyPem: cliUser.publicKeyPem,
    });
    assert.strictEqual(openedLargeWeb.sha256, largeNodeSha);
    assert.strictEqual(openedLargeWeb.decodedBytes.length, largeBinNode.length);
    logPass('All 3 modes + UTF-8 + 128 KiB binary file encrypted/signed in Node opened cleanly in WebCrypto');

    logSection(4, 'WebCrypto -> Node cryptoEngine Decryption & Verification');
    for (const mode of ['confidentiality', 'auth', 'both']) {
      const env = await createEnvelopeWeb({
        mode,
        payload: buildPayloadWeb({ from: 'webuser', to: 'cliuser', type: 'text', text: utf8Text }),
        senderPrivateKeyPem: webUser.privateKeyPem,
        receiverPublicKeyPem: cliUser.publicKeyPem,
      });
      const posted = await fetchJson(baseUrl, '/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(env),
      });
      const fetched = await fetchJson(baseUrl, `/messages/cliuser/${posted.id}`);
      const opened = openEnvelope({
        envelope: fetched,
        currentReceiver: 'cliuser',
        claimedSender: 'webuser',
        receiverPrivateKeyPem: cliUser.privateKeyPem,
        senderPublicKeyPem: webUser.publicKeyPem,
      });
      assert.strictEqual(opened.decodedText, utf8Text);
      assert.strictEqual(opened.confidential, mode !== 'auth');
      assert.strictEqual(opened.authStatus, mode === 'confidentiality' ? 'UNVERIFIED' : 'VERIFIED');
    }

    const largeBinWeb = new Uint8Array(crypto.randomBytes(128 * 1024 + 33));
    const largeWebSha = await sha256HexWeb(largeBinWeb);
    const fileEnvWeb = await createEnvelopeWeb({
      mode: 'both',
      payload: buildPayloadWeb({
        from: 'webuser',
        to: 'cliuser',
        type: 'file',
        filename: 'web-to-node-128k.bin',
        dataBytes: largeBinWeb,
      }),
      senderPrivateKeyPem: webUser.privateKeyPem,
      receiverPublicKeyPem: cliUser.publicKeyPem,
    });
    const openedLargeNode = openEnvelope({
      envelope: fileEnvWeb,
      currentReceiver: 'cliuser',
      claimedSender: 'webuser',
      receiverPrivateKeyPem: cliUser.privateKeyPem,
      senderPublicKeyPem: webUser.publicKeyPem,
    });
    assert.strictEqual(openedLargeNode.sha256, largeWebSha);
    assert.strictEqual(Buffer.compare(openedLargeNode.decodedBuffer, Buffer.from(largeBinWeb)), 0);
    logPass('All 3 modes + UTF-8 + 128 KiB binary file encrypted/signed in WebCrypto opened cleanly in Node');

    logSection(5, 'Server Debug 1-Bit Tamper Endpoint (/debug/tamper/:username/:id)');
    for (const mode of ['confidentiality', 'auth', 'both']) {
      const freshEnv = await createEnvelopeWeb({
        mode,
        payload: buildPayloadWeb({ from: 'webuser', to: 'cliuser', type: 'text', text: `Tamper target (${mode})` }),
        senderPrivateKeyPem: webUser.privateKeyPem,
        receiverPublicKeyPem: cliUser.publicKeyPem,
      });
      const posted = await fetchJson(baseUrl, '/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(freshEnv),
      });

      const tamperRes = await fetchJson(baseUrl, `/debug/tamper/cliuser/${posted.id}`, {
        method: 'POST',
      });
      assert.strictEqual(tamperRes.tampered, true);
      assert.strictEqual(tamperRes.hammingDistance, 1);
      assert.strictEqual(
        tamperRes.targetField,
        mode === 'auth' ? 'payload.dataBase64' : 'ciphertext'
      );

      const tamperedFetched = await fetchJson(baseUrl, `/messages/cliuser/${posted.id}`);
      const expectedErrCode = mode === 'auth' ? 'ERR_SIGNATURE_INVALID' : 'ERR_GCM_AUTH_FAILED';

      await assert.rejects(
        () =>
          openEnvelopeWeb({
            envelope: tamperedFetched,
            currentReceiver: 'cliuser',
            claimedSender: 'webuser',
            receiverPrivateKeyPem: cliUser.privateKeyPem,
            senderPublicKeyPem: webUser.publicKeyPem,
          }),
        (err) => err.code === expectedErrCode
      );
      assert.throws(
        () =>
          openEnvelope({
            envelope: tamperedFetched,
            currentReceiver: 'cliuser',
            claimedSender: 'webuser',
            receiverPrivateKeyPem: cliUser.privateKeyPem,
            senderPublicKeyPem: webUser.publicKeyPem,
          }),
        (err) => err.code === expectedErrCode
      );
    }

    await assert.rejects(
      () => fetchJson(baseUrl, '/debug/tamper/cliuser/msg_nonexistent', { method: 'POST' }),
      (err) => err.statusCode === 404
    );
    logPass('POST /debug/tamper/:username/:id flipped 1 bit and broke both WebCrypto & Node verification');

    logSection(6, 'WebCrypto Security & Attack Detection Parity');
    const tamperedBoth = structuredClone(fileEnvWeb);
    const ctBytes = base64ToBytes(tamperedBoth.ciphertext);
    const flipped = new Uint8Array(ctBytes);
    flipped[0] ^= 0x01;
    assert.strictEqual(hammingDistanceHex(bytesToHex(ctBytes), bytesToHex(flipped)), 1);
    tamperedBoth.ciphertext = bytesToBase64(flipped);
    await assert.rejects(
      () =>
        openEnvelopeWeb({
          envelope: tamperedBoth,
          currentReceiver: 'cliuser',
          claimedSender: 'webuser',
          receiverPrivateKeyPem: cliUser.privateKeyPem,
          senderPublicKeyPem: webUser.publicKeyPem,
        }),
      (err) => err.code === 'ERR_GCM_AUTH_FAILED'
    );

    await assert.rejects(
      () =>
        openEnvelopeWeb({
          envelope: fileEnvWeb,
          currentReceiver: 'cliuser',
          claimedSender: 'webuser',
          receiverPrivateKeyPem: eveUser.privateKeyPem,
          senderPublicKeyPem: webUser.publicKeyPem,
        }),
      (err) => err.code === 'ERR_RSA_UNWRAP_FAILED'
    );

    const authEnv = await createEnvelopeWeb({
      mode: 'auth',
      payload: buildPayloadWeb({ from: 'webuser', to: 'cliuser', type: 'text', text: 'Send 100 units' }),
      senderPrivateKeyPem: webUser.privateKeyPem,
    });
    const seenMap = new Map();
    await openEnvelopeWeb({
      envelope: authEnv,
      currentReceiver: 'cliuser',
      claimedSender: 'webuser',
      senderPublicKeyPem: webUser.publicKeyPem,
      seenNonces: seenMap,
      messageId: 'msg_1',
    });
    await openEnvelopeWeb({
      envelope: authEnv,
      currentReceiver: 'cliuser',
      claimedSender: 'webuser',
      senderPublicKeyPem: webUser.publicKeyPem,
      seenNonces: seenMap,
      messageId: 'msg_1',
    });
    await assert.rejects(
      () =>
        openEnvelopeWeb({
          envelope: authEnv,
          currentReceiver: 'cliuser',
          claimedSender: 'webuser',
          senderPublicKeyPem: webUser.publicKeyPem,
          seenNonces: seenMap,
          messageId: 'msg_2',
        }),
      (err) => err.code === 'ERR_REPLAY_NONCE'
    );

    const redirected = structuredClone(authEnv);
    redirected.to = 'eve';
    await assert.rejects(
      () =>
        openEnvelopeWeb({
          envelope: redirected,
          currentReceiver: 'eve',
          claimedSender: 'webuser',
          senderPublicKeyPem: webUser.publicKeyPem,
        }),
      (err) => err.code === 'ERR_METADATA_MISMATCH'
    );
    logPass('1-bit GCM rejection, RSA-OAEP rejection, redirect, and replay checks passed');

    logSection(7, 'Live Subprocess bin/relay.js CLI <-> WebCrypto Interop');
    const cliEnv = { RELAY_URL: baseUrl, KEYS_DIR: keysDir };

    await runCli(['keygen', 'bonaa2'], cliEnv);
    await runCli(['register', 'bonaa2'], cliEnv);
    const bonaa2Pub = await fetchJson(baseUrl, '/keys/bonaa2');

    for (const mode of ['confidentiality', 'auth', 'both']) {
      const cliSecret = `Live CLI->Web (${mode})`;
      await runCli(['send', '--from', 'bonaa2', '--to', 'webuser', '--mode', mode, '--msg', cliSecret], cliEnv);
      const webInbox = await fetchJson(baseUrl, '/messages/webuser');
      const latestForWeb = webInbox.messages[webInbox.messages.length - 1];
      const webReadCli = await openEnvelopeWeb({
        envelope: latestForWeb,
        currentReceiver: 'webuser',
        claimedSender: 'bonaa2',
        receiverPrivateKeyPem: webUser.privateKeyPem,
        senderPublicKeyPem: bonaa2Pub.publicKeyPem,
      });
      assert.strictEqual(webReadCli.decodedText, cliSecret);

      const webSecret = `Live Web->CLI (${mode})`;
      const replyEnv = await createEnvelopeWeb({
        mode,
        payload: buildPayloadWeb({ from: 'webuser', to: 'bonaa2', type: 'text', text: webSecret }),
        senderPrivateKeyPem: webUser.privateKeyPem,
        receiverPublicKeyPem: bonaa2Pub.publicKeyPem,
      });
      const replyPosted = await fetchJson(baseUrl, '/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(replyEnv),
      });
      const { stdout } = await runCli(['read', 'bonaa2', replyPosted.id], cliEnv);
      assert.ok(stdout.includes(webSecret), `CLI read must decode ${mode} message`);
      if (mode === 'both') {
        assert.ok(stdout.includes('CONFIDENTIAL: YES'));
        assert.ok(stdout.includes('AUTHENTICATED: VERIFIED'));
      }
    }
    logPass('bin/relay.js CLI <-> WebCrypto verified cleanly across confidentiality, auth, and both modes');

    console.log(`\n${ansi.green}${ansi.bold}✔ ALL 7 WEBCRYPTO <-> CLI INTEROPERABILITY SCENARIOS PASSED!${ansi.reset}\n`);
  } finally {
    if (serverInstance) {
      await serverInstance.close().catch(() => {});
    }
    await fs.rm(tmpRoot, { recursive: true, force: true });
    logInfo(`Cleaned up temporary test directory: ${tmpRoot}`);
  }
}

main().catch((err) => {
  console.error(`\n${ansi.red}${ansi.bold}✖ Web interop test failed:${ansi.reset} ${err.stack || err.message}`);
  process.exit(1);
});
