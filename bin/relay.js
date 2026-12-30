#!/usr/bin/env node
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SECURITY_MODES,
  buildPayload,
  createEnvelope,
  generateKeyPair,
  loadPrivateKey,
  loadPublicKey,
  openEnvelope,
  sha256Hex,
  validateUsername,
} from '../src/cryptoEngine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

const DEFAULT_RELAY_URL = process.env.RELAY_URL || `http://127.0.0.1:${process.env.PORT || 4040}`;
const DEFAULT_KEYS_DIR = process.env.KEYS_DIR
  ? path.resolve(process.env.KEYS_DIR)
  : path.join(PROJECT_ROOT, 'keys');

const USE_COLOR = process.env.NO_COLOR === undefined;
const ansi = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  bold: USE_COLOR ? '\x1b[1m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
  red: USE_COLOR ? '\x1b[31m' : '',
  green: USE_COLOR ? '\x1b[32m' : '',
  yellow: USE_COLOR ? '\x1b[33m' : '',
  blue: USE_COLOR ? '\x1b[34m' : '',
  magenta: USE_COLOR ? '\x1b[35m' : '',
  cyan: USE_COLOR ? '\x1b[36m' : '',
};

const paint = (color, text) => `${color}${text}${ansi.reset}`;

function parseArgs(argv) {
  const positionals = [];
  const flags = {};

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
      continue;
    }
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(2, eqIdx);
        flags[key] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('--')) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i += 1;
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags };
}

function httpJson(method, baseUrl, endpointPath, body) {
  const targetUrl = new URL(endpointPath, baseUrl);
  const payloadStr = body !== undefined ? JSON.stringify(body) : null;

  const options = {
    hostname: targetUrl.hostname,
    port: targetUrl.port || 80,
    path: `${targetUrl.pathname}${targetUrl.search}`,
    method,
    headers: payloadStr
      ? {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(payloadStr),
        }
      : {},
  };

  return new Promise((resolve, reject) => {
    const req = http.request(options, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try {
          parsed = raw ? JSON.parse(raw) : {};
        } catch {
          parsed = { raw };
        }
        if (res.statusCode >= 400) {
          const msg = parsed?.error || `HTTP ${res.statusCode} from ${method} ${endpointPath}`;
          const err = new Error(msg);
          err.statusCode = res.statusCode;
          reject(err);
          return;
        }
        resolve(parsed);
      });
    });

    req.on('error', (err) => {
      reject(new Error(`Could not reach relay at ${baseUrl} (${err.message}). Is the server running?`));
    });

    if (payloadStr) {
      req.write(payloadStr);
    }
    req.end();
  });
}

function truncate(text, maxLen) {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, Math.max(0, maxLen - 3))}...`;
}

function padCell(text, width) {
  const str = String(text);
  if (str.length >= width) return str.slice(0, width);
  return str + ' '.repeat(width - str.length);
}

function printUsage() {
  console.log(`
${paint(ansi.bold + ansi.cyan, 'CipherRelay CLI')} ${paint(ansi.dim, '(RSA-2048 OAEP/PSS + AES-256-GCM)')}

${paint(ansi.bold, 'Usage:')}
  node bin/relay.js keygen <username>
  node bin/relay.js register <username>
  node bin/relay.js send --from <sender> --to <receiver> --mode <confidentiality|auth|both> --msg "<text>"
  node bin/relay.js send --from <sender> --to <receiver> --mode <confidentiality|auth|both> --file <path>
  node bin/relay.js inbox <username>
  node bin/relay.js read <username> <msgId> [--out <path>]
  node bin/relay.js server-view

${paint(ansi.bold, 'Optional Flags / Env:')}
  --url <url>        Relay server URL (default: ${DEFAULT_RELAY_URL})
  --keys-dir <dir>   Local keys folder (default: ${DEFAULT_KEYS_DIR})
`);
}

async function cmdKeygen(positionals, keysDir) {
  if (!positionals[1]) {
    throw new Error('Usage: node bin/relay.js keygen <username>');
  }
  const username = validateUsername(positionals[1]);
  const res = await generateKeyPair(username, keysDir);

  console.log(paint(ansi.green + ansi.bold, `\n✔ RSA-2048 keypair generated for "${res.username}"`));
  console.log(`  Private Key : ${paint(ansi.yellow, res.privateKeyPath)} ${paint(ansi.dim, '(chmod 0600 — NEVER share)')}`);
  console.log(`  Public Key  : ${paint(ansi.cyan, res.publicKeyPath)}`);
  console.log(`  Fingerprint : ${paint(ansi.bold, res.fingerprint)} ${paint(ansi.dim, '(SHA-256 SPKI)')}\n`);
}

async function cmdRegister(positionals, relayUrl, keysDir) {
  if (!positionals[1]) {
    throw new Error('Usage: node bin/relay.js register <username>');
  }
  const username = validateUsername(positionals[1]);
  const { publicKeyPath, publicKeyPem, fingerprint } = await loadPublicKey(username, keysDir);

  const result = await httpJson('POST', relayUrl, '/keys', {
    username,
    publicKeyPem,
    fingerprint,
  });

  console.log(paint(ansi.green + ansi.bold, `\n✔ Registered public key for "${result.username}" on relay`));
  console.log(`  Uploaded    : ${paint(ansi.cyan, publicKeyPath)} ${paint(ansi.dim, '(PUBLIC KEY ONLY)')}`);
  console.log(`  Fingerprint : ${paint(ansi.bold, result.fingerprint)}`);
  console.log(`  Relay URL   : ${relayUrl}\n`);
}

async function cmdSend(flags, relayUrl, keysDir) {
  const from = validateUsername(flags.from);
  const to = validateUsername(flags.to);
  const mode = flags.mode;

  if (!SECURITY_MODES.includes(mode)) {
    throw new Error(`--mode must be one of: ${SECURITY_MODES.join(', ')}`);
  }

  const hasMsg = typeof flags.msg === 'string';
  const hasFile = typeof flags.file === 'string';
  if (hasMsg === hasFile) {
    throw new Error('Specify exactly one of --msg "<text>" or --file <path>.');
  }

  let payload;
  let fileDigest = null;
  let fileBytes = null;

  if (hasMsg) {
    payload = buildPayload({ from, to, type: 'text', text: flags.msg });
  } else {
    const filePath = path.resolve(process.cwd(), flags.file);
    const dataBuffer = await fs.readFile(filePath);
    fileDigest = sha256Hex(dataBuffer);
    fileBytes = dataBuffer.length;
    payload = buildPayload({
      from,
      to,
      type: 'file',
      filename: path.basename(filePath),
      dataBuffer,
    });
  }

  let senderPrivateKeyPem;
  let receiverPublicKeyPem;

  if (mode === 'auth' || mode === 'both') {
    ({ privateKeyPem: senderPrivateKeyPem } = await loadPrivateKey(from, keysDir));
  }
  if (mode === 'confidentiality' || mode === 'both') {
    const receiverKeyRecord = await httpJson('GET', relayUrl, `/keys/${encodeURIComponent(to)}`);
    receiverPublicKeyPem = receiverKeyRecord.publicKeyPem;
  }

  const envelope = createEnvelope({
    mode,
    payload,
    senderPrivateKeyPem,
    receiverPublicKeyPem,
  });

  const stored = await httpJson('POST', relayUrl, '/messages', envelope);

  console.log(paint(ansi.green + ansi.bold, `\n✔ Envelope relayed (${mode.toUpperCase()} mode)`));
  console.log(`  Message ID  : ${paint(ansi.cyan + ansi.bold, stored.id)}`);
  console.log(`  Route       : ${from} -> ${to}`);
  console.log(`  Payload     : ${payload.type}${payload.filename ? ` (${payload.filename}, ${fileBytes} bytes)` : ''}`);
  if (fileDigest) {
    console.log(`  File SHA256 : ${fileDigest}`);
  }
  console.log(`  Nonce       : ${payload.nonce}`);
  console.log(`  Timestamp   : ${payload.timestamp}\n`);
}

function formatServerVisibleState(msg) {
  if (msg.mode === 'auth') {
    const b64 = msg.payload?.dataBase64 || '';
    try {
      const buf = Buffer.from(b64, 'base64');
      if (msg.payload?.type === 'file') {
        return `PLAINTEXT FILE: ${msg.payload.filename} (${buf.length}B)`;
      }
      return `PLAINTEXT: "${truncate(buf.toString('utf8').replace(/\s+/g, ' '), 28)}"`;
    } catch {
      return 'PLAINTEXT (invalid base64)';
    }
  }
  const ctBytes = typeof msg.ciphertext === 'string' ? Buffer.from(msg.ciphertext, 'base64').length : 0;
  return `ENCRYPTED (${ctBytes}B ciphertext)`;
}

async function cmdInbox(positionals, relayUrl) {
  if (!positionals[1]) {
    throw new Error('Usage: node bin/relay.js inbox <username>');
  }
  const username = validateUsername(positionals[1]);
  const res = await httpJson('GET', relayUrl, `/messages/${encodeURIComponent(username)}`);

  console.log(paint(ansi.bold + ansi.cyan, `\nInbox for "${username}" (${res.count} message${res.count === 1 ? '' : 's'})`));
  if (res.count === 0) {
    console.log(paint(ansi.dim, '  No messages waiting on relay.\n'));
    return;
  }

  const header = `${padCell('ID', 18)} ${padCell('FROM', 12)} ${padCell('MODE', 16)} ${padCell('RECEIVED AT', 25)} SERVER-VISIBLE STATE`;
  console.log(paint(ansi.bold, header));
  console.log(paint(ansi.dim, '-'.repeat(header.length + 14)));

  for (const msg of res.messages) {
    const preview = formatServerVisibleState(msg);
    const modeColor = msg.mode === 'both' ? ansi.green : msg.mode === 'confidentiality' ? ansi.cyan : ansi.yellow;
    console.log(
      `${padCell(msg.id, 18)} ${padCell(msg.from, 12)} ${paint(modeColor, padCell(msg.mode, 16))} ${padCell(msg.receivedAt, 25)} ${preview}`
    );
  }
  console.log('');
}

async function cmdRead(positionals, flags, relayUrl, keysDir) {
  const username = validateUsername(positionals[1]);
  const msgId = positionals[2];
  if (!msgId) {
    throw new Error('Usage: node bin/relay.js read <username> <msgId> [--out <path>]');
  }

  const envelope = await httpJson(
    'GET',
    relayUrl,
    `/messages/${encodeURIComponent(username)}/${encodeURIComponent(msgId)}`
  );

  let receiverPrivateKeyPem;
  let senderPublicKeyPem;
  let senderFingerprint = null;

  if (envelope.mode === 'confidentiality' || envelope.mode === 'both') {
    ({ privateKeyPem: receiverPrivateKeyPem } = await loadPrivateKey(username, keysDir));
  }
  if (envelope.mode === 'auth' || envelope.mode === 'both') {
    const senderRecord = await httpJson('GET', relayUrl, `/keys/${encodeURIComponent(envelope.from)}`);
    senderPublicKeyPem = senderRecord.publicKeyPem;
    senderFingerprint = senderRecord.fingerprint;
  }

  console.log(paint(ansi.bold + ansi.cyan, `\n=== CipherRelay Local Cryptographic Trace (${envelope.id}) ===`));
  console.log(`  Envelope Mode : ${paint(ansi.bold, envelope.mode)}`);
  console.log(`  Claimed Route : ${envelope.from} -> ${envelope.to}`);

  let result;
  try {
    result = openEnvelope({
      envelope,
      currentReceiver: username,
      claimedSender: envelope.from,
      receiverPrivateKeyPem,
      senderPublicKeyPem,
      throwOnAuthFailure: false,
    });
  } catch (err) {
    console.log(paint(ansi.red, `  1. Key Decryption : FAILED with Receiver Private Key (${username}_private.pem)`));
    console.log(paint(ansi.dim, `     Reason         : ${err.message}`));
    console.log(`  2. Signature Check: ${paint(ansi.dim, 'Aborted (decryption/GCM authentication failed)')}`);
    console.log(`\n  Badges: ${paint(ansi.cyan + ansi.bold, 'CONFIDENTIAL: YES')}  ${paint(ansi.red + ansi.bold, 'AUTHENTICATED: FAILED')}\n`);
    process.exitCode = 1;
    return;
  }

  const keyStepText = envelope.mode === 'auth'
    ? 'N/A (not encrypted — payload read directly in plaintext)'
    : `Receiver Private Key (${username}_private.pem) -> RSA-OAEP unwrapped AES key + AES-256-GCM decrypted`;

  const sigStepText = envelope.mode === 'confidentiality'
    ? 'N/A (unsigned confidentiality mode)'
    : `Sender Public Key (${envelope.from}, fp: ${senderFingerprint.slice(0, 16)}...) -> RSA-PSS SHA-256`;

  console.log(`  1. Key Decryption : ${envelope.mode === 'auth' ? paint(ansi.yellow, keyStepText) : paint(ansi.green, keyStepText)}`);
  console.log(`  2. Signature Check: ${envelope.mode === 'confidentiality' ? paint(ansi.yellow, sigStepText) : result.authenticated ? paint(ansi.green, sigStepText) : paint(ansi.red, sigStepText)}`);

  const confBadge = result.confidential
    ? paint(ansi.green + ansi.bold, 'CONFIDENTIAL: YES')
    : paint(ansi.yellow + ansi.bold, 'CONFIDENTIAL: NO');

  const authBadgeColor = result.authStatus === 'VERIFIED'
    ? ansi.green
    : result.authStatus === 'UNVERIFIED'
      ? ansi.yellow
      : ansi.red;
  const authBadge = paint(`${authBadgeColor}${ansi.bold}`, `AUTHENTICATED: ${result.authStatus}`);

  console.log(`\n  Badges: ${confBadge}  ${authBadge}`);

  if (result.failureReason) {
    console.log(paint(ansi.red + ansi.bold, `  Security Alert: ${result.failureReason}`));
    console.log('');
    process.exitCode = 1;
    return;
  }

  console.log(`  Metadata : from=${result.payload.from} to=${result.payload.to} timestamp=${result.payload.timestamp}`);
  console.log(`  Nonce    : ${result.payload.nonce}`);

  if (result.payload.type === 'text') {
    console.log(paint(ansi.bold, '\n  Decoded Message:'));
    console.log(`  ${result.decodedText}\n`);
    return;
  }

  console.log(paint(ansi.bold, `\n  Decoded File: ${result.payload.filename} (${result.decodedBuffer.length} bytes)`));
  console.log(`  SHA-256 Checksum : ${result.sha256}`);

  if (typeof flags.out === 'string') {
    let targetPath = path.resolve(process.cwd(), flags.out);
    try {
      const stat = await fs.stat(targetPath);
      if (stat.isDirectory()) {
        targetPath = path.join(targetPath, result.payload.filename);
      }
    } catch {
      // Destination file does not exist yet.
    }
    await fs.mkdir(path.dirname(targetPath), { recursive: true });
    await fs.writeFile(targetPath, result.decodedBuffer);
    console.log(paint(ansi.green, `  Saved To         : ${targetPath}\n`));
  } else {
    console.log(paint(ansi.dim, '  Tip: pass --out <path> to write the decrypted file to disk.\n'));
  }
}

async function cmdServerView(relayUrl) {
  const inspection = await httpJson('GET', relayUrl, '/inspect');

  console.log(paint(ansi.bold + ansi.magenta, '\n=== Untrusted Relay Server Disk View (/inspect) ==='));
  console.log(`  Store File       : ${inspection.storePath}`);
  console.log(`  Registered Users : ${inspection.stats.registeredUsers}`);
  console.log(`  Stored Envelopes : ${inspection.stats.totalMessages}`);

  console.log(paint(ansi.bold, '\n[Registered Public Keys on Relay]'));
  if (inspection.keys.length === 0) {
    console.log(paint(ansi.dim, '  (none)'));
  } else {
    for (const key of inspection.keys) {
      console.log(`  - ${paint(ansi.cyan, key.username)} | ${key.keyType} | fp=${key.fingerprint}`);
    }
  }

  console.log(paint(ansi.bold, '\n[Stored Message Envelopes on Relay]'));
  if (inspection.messages.length === 0) {
    console.log(paint(ansi.dim, '  (none)\n'));
    return;
  }

  for (const msg of inspection.messages) {
    console.log(`\n  ID: ${paint(ansi.bold, msg.id)} | ${msg.from} -> ${msg.to} | mode=${msg.mode} | at=${msg.receivedAt}`);
    if (msg.serverCanReadPlaintext) {
      console.log(paint(ansi.yellow, `    CONFIDENTIALITY: NO — Server CAN read plaintext: ${msg.readablePlaintext}`));
    } else {
      console.log(paint(ansi.green, `    CONFIDENTIALITY: YES — ${msg.serverVisiblePreview}`));
      console.log(paint(ansi.dim, `    iv=${msg.iv} authTag=${msg.authTag}`));
      console.log(paint(ansi.dim, `    encryptedKey=${msg.encryptedKeyPreview}`));
    }
  }
  console.log('');
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const command = positionals[0];

  if (!command || flags.help) {
    printUsage();
    process.exit(command ? 0 : 1);
  }

  const relayUrl = typeof flags.url === 'string' ? flags.url : DEFAULT_RELAY_URL;
  const keysDir = typeof flags['keys-dir'] === 'string'
    ? path.resolve(process.cwd(), flags['keys-dir'])
    : DEFAULT_KEYS_DIR;

  switch (command) {
    case 'keygen':
      await cmdKeygen(positionals, keysDir);
      break;
    case 'register':
      await cmdRegister(positionals, relayUrl, keysDir);
      break;
    case 'send':
      await cmdSend(flags, relayUrl, keysDir);
      break;
    case 'inbox':
      await cmdInbox(positionals, relayUrl);
      break;
    case 'read':
      await cmdRead(positionals, flags, relayUrl, keysDir);
      break;
    case 'server-view':
      await cmdServerView(relayUrl);
      break;
    default:
      console.error(paint(ansi.red, `Unknown command "${command}".`));
      printUsage();
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(paint(ansi.red + ansi.bold, `\n✖ Error: ${err.message}\n`));
  process.exit(1);
});
