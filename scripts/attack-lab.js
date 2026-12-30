import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  buildPayload,
  createEnvelope,
  generateKeyPair,
  hammingDistanceHex,
  openEnvelope,
  sha256Hex,
} from '../src/cryptoEngine.js';
import { startServer } from '../server/server.js';

const ansi = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

const logTitle = (n, title) => {
  console.log(`\n${ansi.cyan}${ansi.bold}[Scenario ${n}/6] ${title}${ansi.reset}`);
};
const logPass = (msg) => console.log(`  ${ansi.green}PASS${ansi.reset} ${msg}`);
const logInfo = (msg) => console.log(`  ${ansi.dim}INFO${ansi.reset} ${msg}`);

function httpJson(method, baseUrl, endpointPath, body) {
  const targetUrl = new URL(endpointPath, baseUrl);
  const payloadStr = body !== undefined ? JSON.stringify(body) : null;

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: targetUrl.hostname,
        port: targetUrl.port,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method,
        headers: payloadStr
          ? {
              'Content-Type': 'application/json; charset=utf-8',
              'Content-Length': Buffer.byteLength(payloadStr),
            }
          : {},
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const parsed = raw ? JSON.parse(raw) : {};
          if (res.statusCode >= 400) {
            const err = new Error(parsed.error || `HTTP ${res.statusCode}`);
            err.statusCode = res.statusCode;
            reject(err);
            return;
          }
          resolve(parsed);
        });
      }
    );
    req.on('error', reject);
    if (payloadStr) req.write(payloadStr);
    req.end();
  });
}

async function registerUser(baseUrl, keys) {
  return httpJson('POST', baseUrl, '/keys', {
    username: keys.username,
    publicKeyPem: keys.publicKeyPem,
    fingerprint: keys.fingerprint,
  });
}

async function runAttackLab() {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'cipher-relay-attack-lab-'));
  const keysDir = path.join(tmpRoot, 'keys');
  const storePath = path.join(tmpRoot, 'store.json');

  let serverInstance = null;

  try {
    console.log(`${ansi.bold}=== CipherRelay Automated Attack & Verification Lab ===${ansi.reset}`);
    logInfo(`Isolated workspace: ${tmpRoot}`);

    serverInstance = await startServer(0, { storePath, httpsPort: null });
    const baseUrl = serverInstance.url;
    logInfo(`Isolated relay running at ${baseUrl}`);

    const bonaa = await generateKeyPair('bonaa', keysDir);
    const caaltuu = await generateKeyPair('caaltuu', keysDir);
    const eve = await generateKeyPair('eve', keysDir);

    const bonaaMode = (await fs.stat(bonaa.privateKeyPath)).mode & 0o777;
    assert.strictEqual(bonaaMode, 0o600, 'Private key file must have 0o600 permissions');

    await registerUser(baseUrl, bonaa);
    await registerUser(baseUrl, caaltuu);
    await registerUser(baseUrl, eve);

    await assert.rejects(
      () =>
        httpJson('POST', baseUrl, '/keys', {
          username: 'bonaa',
          publicKeyPem: bonaa.privateKeyPem,
          fingerprint: bonaa.fingerprint,
        }),
      (err) => err.statusCode === 400 && /PRIVATE KEY/i.test(err.message)
    );
    logInfo('Users bonaa, caaltuu, and eve initialized (private keys 0o600, relay rejects private key uploads)');

    // Scenario 1: Confidentiality Mode
    logTitle(1, 'Confidentiality Mode (bonaa -> caaltuu)');
    const secretText = 'TopSecret-Oromia-Coordinates-482910';
    const secretB64 = Buffer.from(secretText, 'utf8').toString('base64');

    const confPayload = buildPayload({
      from: 'bonaa',
      to: 'caaltuu',
      type: 'text',
      text: secretText,
    });
    const confEnv = createEnvelope({
      mode: 'confidentiality',
      payload: confPayload,
      receiverPublicKeyPem: caaltuu.publicKeyPem,
    });
    const confPost = await httpJson('POST', baseUrl, '/messages', confEnv);

    const rawDisk1 = await fs.readFile(storePath, 'utf8');
    assert.strictEqual(rawDisk1.includes(secretText), false, 'Plaintext leaked to store.json!');
    assert.strictEqual(rawDisk1.includes(secretB64), false, 'Base64 plaintext leaked to store.json!');
    const inspect1 = await httpJson('GET', baseUrl, '/inspect');
    const inspectedConf = inspect1.messages.find((m) => m.id === confPost.id);
    assert.strictEqual(inspectedConf.serverCanReadPlaintext, false);
    logPass('Server store.json & /inspect contain zero plaintext (opaque ciphertext only)');

    const fetchedConf = await httpJson('GET', baseUrl, `/messages/caaltuu/${confPost.id}`);
    assert.throws(
      () =>
        openEnvelope({
          envelope: fetchedConf,
          currentReceiver: 'caaltuu',
          claimedSender: 'bonaa',
          receiverPrivateKeyPem: eve.privateKeyPem,
        }),
      (err) => err.code === 'ERR_RSA_UNWRAP_FAILED'
    );
    logPass('Attacker eve failed to decrypt with eve_private.pem (RSA-OAEP rejected)');

    const decConf = openEnvelope({
      envelope: fetchedConf,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      receiverPrivateKeyPem: caaltuu.privateKeyPem,
    });
    assert.strictEqual(decConf.confidential, true);
    assert.strictEqual(decConf.authStatus, 'UNVERIFIED');
    assert.strictEqual(decConf.decodedText, secretText);
    logPass(`caaltuu decrypted secret cleanly: "${decConf.decodedText}"`);

    // Scenario 2: Authentication-Only Mode
    logTitle(2, 'Authentication-Only Mode (bonaa -> caaltuu)');
    const publicAnnouncement = 'Signed meeting notice at 14:00 UTC';
    const authPayload = buildPayload({
      from: 'bonaa',
      to: 'caaltuu',
      type: 'text',
      text: publicAnnouncement,
    });
    const authEnv = createEnvelope({
      mode: 'auth',
      payload: authPayload,
      senderPrivateKeyPem: bonaa.privateKeyPem,
    });
    const authPost = await httpJson('POST', baseUrl, '/messages', authEnv);

    const inspect2 = await httpJson('GET', baseUrl, '/inspect');
    const inspectedAuth = inspect2.messages.find((m) => m.id === authPost.id);
    assert.strictEqual(inspectedAuth.serverCanReadPlaintext, true);
    assert.strictEqual(inspectedAuth.readablePlaintext, publicAnnouncement);
    logPass(`Server/eavesdropper directly read plaintext: "${inspectedAuth.readablePlaintext}"`);

    const fetchedAuth = await httpJson('GET', baseUrl, `/messages/caaltuu/${authPost.id}`);
    const verifiedAuth = openEnvelope({
      envelope: fetchedAuth,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      senderPublicKeyPem: bonaa.publicKeyPem,
    });
    assert.strictEqual(verifiedAuth.confidential, false);
    assert.strictEqual(verifiedAuth.authenticated, true);
    assert.strictEqual(verifiedAuth.authStatus, 'VERIFIED');
    assert.strictEqual(verifiedAuth.decodedText, publicAnnouncement);
    logPass('caaltuu verified RSA-PSS signature as VALID');

    const storeObj2 = JSON.parse(await fs.readFile(storePath, 'utf8'));
    const storedAuthMsg = storeObj2.messages.find((m) => m.id === authPost.id);
    const mutatedText = publicAnnouncement.replace('14:00', '15:00');
    storedAuthMsg.payload.dataBase64 = Buffer.from(mutatedText, 'utf8').toString('base64');
    await fs.writeFile(storePath, JSON.stringify(storeObj2, null, 2));

    const tamperedAuth = await httpJson('GET', baseUrl, `/messages/caaltuu/${authPost.id}`);
    assert.throws(
      () =>
        openEnvelope({
          envelope: tamperedAuth,
          currentReceiver: 'caaltuu',
          claimedSender: 'bonaa',
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_SIGNATURE_INVALID'
    );
    const diagAuth = openEnvelope({
      envelope: tamperedAuth,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      senderPublicKeyPem: bonaa.publicKeyPem,
      throwOnAuthFailure: false,
    });
    assert.strictEqual(diagAuth.authStatus, 'FAILED');
    logPass('Mutating 1 character ("14:00" -> "15:00") caused RSA-PSS verification to FAIL');

    // Scenario 3: Both Mode (Sign-then-Encrypt)
    logTitle(3, 'Both Mode — Sign-then-Encrypt (bonaa -> caaltuu)');
    const bothSecret = 'Classified-Release-Code-991827';
    const bothPayload = buildPayload({
      from: 'bonaa',
      to: 'caaltuu',
      type: 'text',
      text: bothSecret,
    });
    const bothEnv = createEnvelope({
      mode: 'both',
      payload: bothPayload,
      senderPrivateKeyPem: bonaa.privateKeyPem,
      receiverPublicKeyPem: caaltuu.publicKeyPem,
    });
    const bothPost = await httpJson('POST', baseUrl, '/messages', bothEnv);

    const rawDisk3 = await fs.readFile(storePath, 'utf8');
    assert.strictEqual(rawDisk3.includes(bothSecret), false);
    assert.strictEqual(rawDisk3.includes(Buffer.from(bothSecret, 'utf8').toString('base64')), false);
    const fetchedBoth = await httpJson('GET', baseUrl, `/messages/caaltuu/${bothPost.id}`);
    assert.strictEqual(fetchedBoth.payload, undefined);
    assert.strictEqual(fetchedBoth.signature, undefined);
    logPass('Server sees only encrypted envelope (neither plaintext nor inner signature exposed)');

    const openedBoth = openEnvelope({
      envelope: fetchedBoth,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      receiverPrivateKeyPem: caaltuu.privateKeyPem,
      senderPublicKeyPem: bonaa.publicKeyPem,
    });
    assert.strictEqual(openedBoth.confidential, true);
    assert.strictEqual(openedBoth.authenticated, true);
    assert.strictEqual(openedBoth.authStatus, 'VERIFIED');
    assert.strictEqual(openedBoth.decodedText, bothSecret);
    logPass(`caaltuu decrypted & verified bonaa's signature: "${openedBoth.decodedText}"`);

    assert.throws(
      () =>
        openEnvelope({
          envelope: fetchedBoth,
          currentReceiver: 'caaltuu',
          claimedSender: 'bonaa',
          receiverPrivateKeyPem: eve.privateKeyPem,
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_RSA_UNWRAP_FAILED'
    );
    const forgedPayload = buildPayload({
      from: 'bonaa',
      to: 'caaltuu',
      type: 'text',
      text: 'Wire $50,000 to eve immediately',
    });
    const forgedEnv = createEnvelope({
      mode: 'both',
      payload: forgedPayload,
      senderPrivateKeyPem: eve.privateKeyPem,
      receiverPublicKeyPem: caaltuu.publicKeyPem,
    });
    assert.throws(
      () =>
        openEnvelope({
          envelope: forgedEnv,
          currentReceiver: 'caaltuu',
          claimedSender: 'bonaa',
          receiverPrivateKeyPem: caaltuu.privateKeyPem,
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_SIGNATURE_INVALID'
    );
    logPass('eve cannot read bonaa->caaltuu envelope and cannot forge bonaa signature');

    // Scenario 4: 1-Bit Ciphertext Tamper Test
    logTitle(4, '1-Bit Ciphertext Tamper Test & AES-256-GCM Rejection');
    const storeObj4 = JSON.parse(await fs.readFile(storePath, 'utf8'));
    const targetBothMsg = storeObj4.messages.find((m) => m.id === bothPost.id);

    const origCipherBuf = Buffer.from(targetBothMsg.ciphertext, 'base64');
    const tamperedCipherBuf = Buffer.from(origCipherBuf);
    tamperedCipherBuf[0] ^= 0x01;

    const origHex = origCipherBuf.toString('hex');
    const tamperedHex = tamperedCipherBuf.toString('hex');
    const bitDiff = hammingDistanceHex(origHex, tamperedHex);
    assert.strictEqual(bitDiff, 1, 'Expected exact 1-bit Hamming distance');
    logInfo(`Measured ciphertext Hamming distance: δ = ${bitDiff} bit flipped`);

    targetBothMsg.ciphertext = tamperedCipherBuf.toString('base64');
    await fs.writeFile(storePath, JSON.stringify(storeObj4, null, 2));

    const fetchedTampered = await httpJson('GET', baseUrl, `/messages/caaltuu/${bothPost.id}`);
    assert.throws(
      () =>
        openEnvelope({
          envelope: fetchedTampered,
          currentReceiver: 'caaltuu',
          claimedSender: 'bonaa',
          receiverPrivateKeyPem: caaltuu.privateKeyPem,
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_GCM_AUTH_FAILED'
    );
    logPass('AES-256-GCM authTag verification immediately rejected the 1-bit tampered ciphertext');

    // Scenario 5: Sender Impersonation & Redirect Attack
    logTitle(5, 'Sender Impersonation & Redirect Attack');
    const validForRedirect = createEnvelope({
      mode: 'auth',
      payload: buildPayload({
        from: 'bonaa',
        to: 'caaltuu',
        type: 'text',
        text: 'Authorize release batch #77',
      }),
      senderPrivateKeyPem: bonaa.privateKeyPem,
    });

    const redirectedOuter = structuredClone(validForRedirect);
    redirectedOuter.to = 'eve';
    await httpJson('POST', baseUrl, '/messages', redirectedOuter);
    const eveInbox = await httpJson('GET', baseUrl, '/messages/eve');
    const redirectedMsg = eveInbox.messages[eveInbox.messages.length - 1];
    assert.throws(
      () =>
        openEnvelope({
          envelope: redirectedMsg,
          currentReceiver: 'eve',
          claimedSender: 'bonaa',
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_METADATA_MISMATCH'
    );
    logPass('Redirect attack (outer envelope to="eve") rejected by signed payload.to binding');

    const redirectedInner = structuredClone(validForRedirect);
    redirectedInner.to = 'eve';
    redirectedInner.payload.to = 'eve';
    assert.throws(
      () =>
        openEnvelope({
          envelope: redirectedInner,
          currentReceiver: 'eve',
          claimedSender: 'bonaa',
          senderPublicKeyPem: bonaa.publicKeyPem,
        }),
      (err) => err.code === 'ERR_SIGNATURE_INVALID'
    );
    logPass('Redirect attack (inner payload.to="eve") rejected by RSA-PSS signature check');

    const impersonatedFromOuter = structuredClone(validForRedirect);
    impersonatedFromOuter.from = 'eve';
    assert.throws(
      () =>
        openEnvelope({
          envelope: impersonatedFromOuter,
          currentReceiver: 'caaltuu',
          claimedSender: 'eve',
          senderPublicKeyPem: eve.publicKeyPem,
        }),
      (err) => err.code === 'ERR_SIGNATURE_INVALID'
    );

    const impersonatedFromInner = structuredClone(validForRedirect);
    impersonatedFromInner.from = 'eve';
    impersonatedFromInner.payload.from = 'eve';
    assert.throws(
      () =>
        openEnvelope({
          envelope: impersonatedFromInner,
          currentReceiver: 'caaltuu',
          claimedSender: 'eve',
          senderPublicKeyPem: eve.publicKeyPem,
        }),
      (err) => err.code === 'ERR_SIGNATURE_INVALID'
    );
    logPass('Sender impersonation (from="eve") rejected on both outer and signed payload metadata');

    // Scenario 6: Real File Transfer (both mode) + Byte-for-Byte SHA-256
    logTitle(6, 'Real File Transfer (both mode, SHA-256 byte-for-byte integrity)');
    const srcFilePath = path.join(tmpRoot, 'cipher-sample.bin');
    const dstFilePath = path.join(tmpRoot, 'cipher-received.bin');

    const headerBytes = Buffer.from('CipherRelay Binary+UTF8 Sample Payload\n', 'utf8');
    const randomBody = crypto.randomBytes(4096);
    const originalFileBytes = Buffer.concat([headerBytes, randomBody]);
    await fs.writeFile(srcFilePath, originalFileBytes);
    const expectedSha256 = sha256Hex(originalFileBytes);

    const filePayload = buildPayload({
      from: 'bonaa',
      to: 'caaltuu',
      type: 'file',
      filename: path.basename(srcFilePath),
      dataBuffer: await fs.readFile(srcFilePath),
    });
    const fileEnv = createEnvelope({
      mode: 'both',
      payload: filePayload,
      senderPrivateKeyPem: bonaa.privateKeyPem,
      receiverPublicKeyPem: caaltuu.publicKeyPem,
    });
    const filePost = await httpJson('POST', baseUrl, '/messages', fileEnv);

    const fetchedFileEnv = await httpJson('GET', baseUrl, `/messages/caaltuu/${filePost.id}`);
    const openedFile = openEnvelope({
      envelope: fetchedFileEnv,
      currentReceiver: 'caaltuu',
      claimedSender: 'bonaa',
      receiverPrivateKeyPem: caaltuu.privateKeyPem,
      senderPublicKeyPem: bonaa.publicKeyPem,
    });

    assert.strictEqual(openedFile.confidential, true);
    assert.strictEqual(openedFile.authenticated, true);
    assert.strictEqual(openedFile.payload.filename, 'cipher-sample.bin');

    await fs.writeFile(dstFilePath, openedFile.decodedBuffer);
    const receivedBytes = await fs.readFile(dstFilePath);
    const actualSha256 = sha256Hex(receivedBytes);

    assert.strictEqual(actualSha256, expectedSha256, 'Decrypted file SHA-256 must match source');
    assert.strictEqual(Buffer.compare(originalFileBytes, receivedBytes), 0, 'File bytes must match exactly');
    logPass(`Transferred ${receivedBytes.length} bytes cleanly (SHA-256=${actualSha256})`);

    console.log(`\n${ansi.green}${ansi.bold}✔ ALL 6 ATTACK & VERIFICATION SCENARIOS PASSED!${ansi.reset}\n`);
  } finally {
    if (serverInstance) {
      await serverInstance.close().catch(() => {});
    }
    await fs.rm(tmpRoot, { recursive: true, force: true });
    logInfo(`Cleaned up temporary test directory: ${tmpRoot}`);
  }
}

runAttackLab().catch((err) => {
  console.error(`\n${ansi.red}${ansi.bold}✖ Attack lab failed:${ansi.reset} ${err.stack || err.message}`);
  process.exit(1);
});
