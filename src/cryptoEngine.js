import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  AES_KEY_BYTES,
  GCM_IV_BYTES,
  GCM_TAG_BYTES,
  NONCE_BYTES,
  PSS_SALT_LENGTH,
  RSA_MODULUS_BITS,
  SECURITY_MODES,
  assertPayloadStructure,
  canonicalStringify,
  hammingDistanceHex,
  validateUsername,
} from './protocol.js';

const generateKeyPairAsync = promisify(crypto.generateKeyPair);

export {
  AES_KEY_BYTES,
  GCM_IV_BYTES,
  GCM_TAG_BYTES,
  NONCE_BYTES,
  PSS_SALT_LENGTH,
  RSA_MODULUS_BITS,
  SECURITY_MODES,
  canonicalStringify,
  hammingDistanceHex,
  validateUsername,
};

/**
 * Compute SHA-256 hex digest of a Buffer or UTF-8 string.
 * @param {Buffer|string} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Compute the SHA-256 hex fingerprint of an RSA public key from its canonical SPKI DER encoding.
 * @param {string} publicKeyPem
 * @returns {string}
 */
export function computePublicKeyFingerprint(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || !publicKeyPem.trim()) {
    throw new Error('Public key PEM is required.');
  }
  if (publicKeyPem.includes('PRIVATE KEY')) {
    throw new Error('Refusing private key where a public key PEM is expected.');
  }
  const keyObj = crypto.createPublicKey(publicKeyPem);
  if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'rsa') {
    throw new Error('Expected an RSA public key.');
  }
  const spkiDer = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(spkiDer);
}

/**
 * Generate a 2048-bit RSA keypair (PKCS#8 private PEM, SPKI public PEM),
 * save both to keysDir with 0o600 permissions on the private key, and return fingerprint metadata.
 * @param {string} username
 * @param {string} keysDir
 * @returns {Promise<{username: string, publicKeyPath: string, privateKeyPath: string, publicKeyPem: string, privateKeyPem: string, fingerprint: string}>}
 */
export async function generateKeyPair(username, keysDir) {
  const safeUser = validateUsername(username);
  if (!keysDir) {
    throw new Error('keysDir is required.');
  }

  await fs.mkdir(keysDir, { recursive: true });

  const { publicKey, privateKey } = await generateKeyPairAsync('rsa', {
    modulusLength: RSA_MODULUS_BITS,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const privateKeyPath = path.join(keysDir, `${safeUser}_private.pem`);
  const publicKeyPath = path.join(keysDir, `${safeUser}_public.pem`);

  await fs.writeFile(privateKeyPath, privateKey, { encoding: 'utf8', mode: 0o600 });
  await fs.chmod(privateKeyPath, 0o600);
  await fs.writeFile(publicKeyPath, publicKey, { encoding: 'utf8', mode: 0o644 });

  const fingerprint = computePublicKeyFingerprint(publicKey);

  return {
    username: safeUser,
    publicKeyPath,
    privateKeyPath,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    fingerprint,
  };
}

/**
 * Load a user's private key PEM from keysDir.
 * @param {string} username
 * @param {string} keysDir
 * @returns {Promise<{privateKeyPath: string, privateKeyPem: string}>}
 */
export async function loadPrivateKey(username, keysDir) {
  const safeUser = validateUsername(username);
  const privateKeyPath = path.join(keysDir, `${safeUser}_private.pem`);
  const privateKeyPem = await fs.readFile(privateKeyPath, 'utf8');
  return { privateKeyPath, privateKeyPem };
}

/**
 * Load a user's public key PEM from keysDir.
 * @param {string} username
 * @param {string} keysDir
 * @returns {Promise<{publicKeyPath: string, publicKeyPem: string, fingerprint: string}>}
 */
export async function loadPublicKey(username, keysDir) {
  const safeUser = validateUsername(username);
  const publicKeyPath = path.join(keysDir, `${safeUser}_public.pem`);
  const publicKeyPem = await fs.readFile(publicKeyPath, 'utf8');
  const fingerprint = computePublicKeyFingerprint(publicKeyPem);
  return { publicKeyPath, publicKeyPem, fingerprint };
}

/**
 * Build a canonical message or file payload containing anti-replay metadata (timestamp + 128-bit CSPRNG nonce).
 */
export function buildPayload({
  from,
  to,
  type = 'text',
  text,
  dataBuffer,
  filename,
  timestamp,
  nonce,
}) {
  const safeFrom = validateUsername(from);
  const safeTo = validateUsername(to);

  if (type !== 'text' && type !== 'file') {
    throw new Error(`Invalid payload type "${String(type)}". Expected "text" or "file".`);
  }

  let dataBase64;
  if (type === 'text') {
    const rawBuf = Buffer.isBuffer(dataBuffer) ? dataBuffer : Buffer.from(String(text ?? ''), 'utf8');
    dataBase64 = rawBuf.toString('base64');
  } else {
    if (!filename || typeof filename !== 'string') {
      throw new Error('filename is required for file payloads.');
    }
    if (!Buffer.isBuffer(dataBuffer)) {
      throw new Error('dataBuffer (Buffer) is required for file payloads.');
    }
    dataBase64 = dataBuffer.toString('base64');
  }

  const safeNonce = nonce ?? crypto.randomBytes(NONCE_BYTES).toString('hex');
  const safeTimestamp = timestamp ?? new Date().toISOString();

  const payload = {
    from: safeFrom,
    to: safeTo,
    timestamp: safeTimestamp,
    nonce: safeNonce,
    type,
    dataBase64,
  };

  if (type === 'file') {
    payload.filename = path.basename(filename);
  }

  return payload;
}

/**
 * Hybrid-encrypt arbitrary plaintext bytes with AES-256-GCM and wrap the ephemeral AES key with RSA-OAEP (SHA-256).
 */
export function hybridEncryptBuffer(plaintextBuffer, receiverPublicKeyPem) {
  if (!Buffer.isBuffer(plaintextBuffer)) {
    throw new Error('plaintextBuffer must be a Buffer.');
  }
  if (typeof receiverPublicKeyPem !== 'string' || !receiverPublicKeyPem.trim()) {
    throw new Error('receiverPublicKeyPem is required.');
  }

  const aesKey = crypto.randomBytes(AES_KEY_BYTES);
  const iv = crypto.randomBytes(GCM_IV_BYTES);

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const encryptedKey = crypto.publicEncrypt(
      {
        key: receiverPublicKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      aesKey
    );

    return {
      encryptedKey: encryptedKey.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    aesKey.fill(0);
  }
}

/**
 * Hybrid-decrypt an envelope using the receiver's RSA private key (RSA-OAEP SHA-256) and AES-256-GCM.
 */
export function hybridDecryptBuffer(encryptedEnvelope, receiverPrivateKeyPem) {
  const { encryptedKey, iv, authTag, ciphertext } = encryptedEnvelope ?? {};
  if (!encryptedKey || !iv || !authTag || ciphertext === undefined) {
    throw new Error('Encrypted envelope must contain encryptedKey, iv, authTag, and ciphertext.');
  }
  if (typeof receiverPrivateKeyPem !== 'string' || !receiverPrivateKeyPem.trim()) {
    throw new Error('receiverPrivateKeyPem is required for decryption.');
  }

  const encryptedKeyBuf = Buffer.from(encryptedKey, 'base64');
  const ivBuf = Buffer.from(iv, 'base64');
  const authTagBuf = Buffer.from(authTag, 'base64');
  const ciphertextBuf = Buffer.from(ciphertext, 'base64');

  if (ivBuf.length !== GCM_IV_BYTES) {
    throw new Error(`Invalid AES-GCM IV length: expected ${GCM_IV_BYTES} bytes, got ${ivBuf.length}.`);
  }
  if (authTagBuf.length !== GCM_TAG_BYTES) {
    throw new Error(`Invalid AES-GCM authTag length: expected ${GCM_TAG_BYTES} bytes, got ${authTagBuf.length}.`);
  }

  let aesKey;
  try {
    aesKey = crypto.privateDecrypt(
      {
        key: receiverPrivateKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      encryptedKeyBuf
    );
  } catch (err) {
    const wrapped = new Error(`RSA-OAEP key unwrap failed: ${err.message}`);
    wrapped.code = 'ERR_RSA_UNWRAP_FAILED';
    throw wrapped;
  }

  try {
    if (aesKey.length !== AES_KEY_BYTES) {
      throw new Error(`Unwrapped AES key has unexpected length ${aesKey.length}.`);
    }
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, ivBuf, {
      authTagLength: GCM_TAG_BYTES,
    });
    decipher.setAuthTag(authTagBuf);
    return Buffer.concat([decipher.update(ciphertextBuf), decipher.final()]);
  } catch (err) {
    const wrapped = new Error(`AES-256-GCM authentication/decryption failed: ${err.message}`);
    wrapped.code = 'ERR_GCM_AUTH_FAILED';
    throw wrapped;
  } finally {
    aesKey.fill(0);
  }
}

/**
 * Sign a canonicalized payload object with the sender's RSA private key using RSA-PSS (SHA-256, saltLength=32).
 */
export function signPayload(payload, senderPrivateKeyPem) {
  assertPayloadStructure(payload);
  if (typeof senderPrivateKeyPem !== 'string' || !senderPrivateKeyPem.trim()) {
    throw new Error('senderPrivateKeyPem is required for signing.');
  }
  const canonicalJson = canonicalStringify(payload);
  const signatureBuf = crypto.sign('sha256', Buffer.from(canonicalJson, 'utf8'), {
    key: senderPrivateKeyPem,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: PSS_SALT_LENGTH,
  });
  return signatureBuf.toString('base64');
}

/**
 * Verify an RSA-PSS (SHA-256, saltLength=32) signature over a canonicalized payload object.
 */
export function verifyPayloadSignature(payload, signatureBase64, senderPublicKeyPem) {
  if (!payload || typeof payload !== 'object' || typeof signatureBase64 !== 'string' || !senderPublicKeyPem) {
    return false;
  }
  try {
    const canonicalJson = canonicalStringify(payload);
    return crypto.verify(
      'sha256',
      Buffer.from(canonicalJson, 'utf8'),
      {
        key: senderPublicKeyPem,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: PSS_SALT_LENGTH,
      },
      Buffer.from(signatureBase64, 'base64')
    );
  } catch {
    return false;
  }
}

/**
 * Create a relay-ready envelope for confidentiality, auth, or both.
 */
export function createEnvelope({ mode, payload, senderPrivateKeyPem, receiverPublicKeyPem }) {
  if (!SECURITY_MODES.includes(mode)) {
    throw new Error(`Unsupported mode "${String(mode)}". Expected one of: ${SECURITY_MODES.join(', ')}.`);
  }
  assertPayloadStructure(payload);

  const baseEnvelope = {
    version: 1,
    mode,
    from: payload.from,
    to: payload.to,
  };

  if (mode === 'confidentiality') {
    const plaintextBytes = Buffer.from(canonicalStringify(payload), 'utf8');
    const encrypted = hybridEncryptBuffer(plaintextBytes, receiverPublicKeyPem);
    return { ...baseEnvelope, ...encrypted };
  }

  const signature = signPayload(payload, senderPrivateKeyPem);

  if (mode === 'auth') {
    return {
      ...baseEnvelope,
      payload,
      signature,
    };
  }

  const signedBundleBytes = Buffer.from(canonicalStringify({ payload, signature }), 'utf8');
  const encrypted = hybridEncryptBuffer(signedBundleBytes, receiverPublicKeyPem);
  return { ...baseEnvelope, ...encrypted };
}

/**
 * Open, decrypt (if encrypted), and verify (if signed) a relay envelope.
 */
export function openEnvelope({
  envelope,
  currentReceiver,
  claimedSender,
  receiverPrivateKeyPem,
  senderPublicKeyPem,
  seenNonces,
  throwOnAuthFailure = true,
}) {
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Envelope object is required.');
  }
  const mode = envelope.mode;
  if (!SECURITY_MODES.includes(mode)) {
    throw new Error(`Unsupported envelope mode "${String(mode)}".`);
  }

  const safeReceiver = validateUsername(currentReceiver);
  const expectedSender = claimedSender ? validateUsername(claimedSender) : validateUsername(envelope.from);

  const trace = {
    mode,
    keyDecryptionStep: 'N/A (plaintext mode — no AES session key used)',
    signatureVerificationStep: 'N/A (unsigned mode)',
  };

  let payload;
  let signature = null;
  let confidential = false;

  if (mode === 'confidentiality' || mode === 'both') {
    confidential = true;
    const decryptedBytes = hybridDecryptBuffer(envelope, receiverPrivateKeyPem);
    trace.keyDecryptionStep = `Receiver Private Key (${safeReceiver}_private.pem) unwrapped AES-256 session key via RSA-OAEP (SHA-256) and verified AES-256-GCM tag`;

    let parsed;
    try {
      parsed = JSON.parse(decryptedBytes.toString('utf8'));
    } catch (err) {
      const parseErr = new Error(`Decrypted JSON is malformed: ${err.message}`);
      parseErr.code = 'ERR_MALFORMED_PLAINTEXT';
      throw parseErr;
    }

    if (mode === 'both') {
      if (!parsed || typeof parsed !== 'object' || !parsed.payload || typeof parsed.signature !== 'string') {
        const bundleErr = new Error('Decrypted Sign-then-Encrypt bundle is missing { payload, signature }.');
        bundleErr.code = 'ERR_MALFORMED_BUNDLE';
        throw bundleErr;
      }
      payload = parsed.payload;
      signature = parsed.signature;
    } else {
      payload = parsed;
    }
  } else {
    payload = envelope.payload;
    signature = envelope.signature;
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Payload must be a JSON object.');
  }

  let authenticated = false;
  let authStatus = 'UNVERIFIED';
  let failureReason = null;

  if (mode === 'confidentiality') {
    assertPayloadStructure(payload);
    if (seenNonces instanceof Set) {
      if (seenNonces.has(payload.nonce)) {
        const replayErr = new Error(`Replay detected: duplicate nonce "${payload.nonce}".`);
        replayErr.code = 'ERR_REPLAY_NONCE';
        throw replayErr;
      }
      seenNonces.add(payload.nonce);
    }
    if (payload.to !== safeReceiver || envelope.to !== safeReceiver) {
      failureReason = `Receiver mismatch: payload.to="${payload.to}", envelope.to="${envelope.to}", expected="${safeReceiver}"`;
    } else if (payload.from !== expectedSender) {
      failureReason = `Sender mismatch: payload.from="${payload.from}", claimedSender="${expectedSender}"`;
    }
    if (failureReason && throwOnAuthFailure) {
      const err = new Error(failureReason);
      err.code = 'ERR_METADATA_MISMATCH';
      throw err;
    }
  } else {
    const sigValid = verifyPayloadSignature(payload, signature, senderPublicKeyPem);
    trace.signatureVerificationStep = `Sender Public Key (${expectedSender}_public.pem) checked RSA-PSS (SHA-256, saltLength=32)`;

    if (!sigValid) {
      authStatus = 'FAILED';
      failureReason = 'RSA-PSS digital signature verification failed (payload altered or wrong sender key).';
      if (throwOnAuthFailure) {
        const err = new Error(failureReason);
        err.code = 'ERR_SIGNATURE_INVALID';
        throw err;
      }
    } else {
      assertPayloadStructure(payload);
      if (seenNonces instanceof Set) {
        if (seenNonces.has(payload.nonce)) {
          const replayErr = new Error(`Replay detected: duplicate nonce "${payload.nonce}".`);
          replayErr.code = 'ERR_REPLAY_NONCE';
          throw replayErr;
        }
        seenNonces.add(payload.nonce);
      }

      if (payload.to !== safeReceiver || envelope.to !== safeReceiver) {
        authStatus = 'FAILED';
        failureReason = `Redirect/recipient mismatch: signed payload.to="${payload.to}", envelope.to="${envelope.to}", currentReceiver="${safeReceiver}"`;
        if (throwOnAuthFailure) {
          const err = new Error(failureReason);
          err.code = 'ERR_METADATA_MISMATCH';
          throw err;
        }
      } else if (payload.from !== expectedSender || envelope.from !== expectedSender) {
        authStatus = 'FAILED';
        failureReason = `Sender impersonation mismatch: signed payload.from="${payload.from}", envelope.from="${envelope.from}", claimedSender="${expectedSender}"`;
        if (throwOnAuthFailure) {
          const err = new Error(failureReason);
          err.code = 'ERR_METADATA_MISMATCH';
          throw err;
        }
      } else {
        authenticated = true;
        authStatus = 'VERIFIED';
      }
    }
  }

  const decodedBuffer = typeof payload.dataBase64 === 'string'
    ? Buffer.from(payload.dataBase64, 'base64')
    : Buffer.alloc(0);
  const decodedText = payload.type === 'text' ? decodedBuffer.toString('utf8') : null;

  return {
    confidential,
    authenticated,
    authStatus,
    failureReason,
    payload,
    decodedBuffer,
    decodedText,
    sha256: sha256Hex(decodedBuffer),
    trace,
  };
}
