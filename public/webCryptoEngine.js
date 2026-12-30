import {
  AES_KEY_BYTES,
  GCM_IV_BYTES,
  GCM_TAG_BYTES,
  NONCE_BYTES,
  PSS_SALT_LENGTH,
  RSA_MODULUS_BITS,
  SECURITY_MODES,
  assertPayloadStructure,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  canonicalStringify,
  derToPem,
  hammingDistanceHex,
  pemToDer,
  safeBasename,
  utf8ToBytes,
  validateUsername,
} from '../src/protocol.js';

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

export const PBKDF2_ITERATIONS = 150_000;

function getWebCrypto() {
  const webCrypto = globalThis.crypto;
  if (!webCrypto || !webCrypto.subtle || typeof webCrypto.getRandomValues !== 'function') {
    throw new Error(
      'Web Crypto API (crypto.subtle) is unavailable. Open CipherRelay over https:// or http://localhost.'
    );
  }
  return webCrypto;
}

function toSaltBytes(salt) {
  if (salt instanceof Uint8Array) return salt;
  if (salt instanceof ArrayBuffer) return new Uint8Array(salt);
  if (typeof salt === 'string' && salt.length > 0) return base64ToBytes(salt);
  throw new Error('Salt must be a non-empty Base64 string or Uint8Array.');
}

/**
 * Generate cryptographically random Base64 salt.
 * @param {number} [byteLength=16]
 * @returns {string}
 */
export function generateRandomSaltBase64(byteLength = 16) {
  const webCrypto = getWebCrypto();
  const bytes = new Uint8Array(byteLength);
  webCrypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

/**
 * Derive two independent password-based secrets purely client-side via PBKDF2-SHA-256 (150,000 iterations):
 * 1. authHash: sent to server for authentication (server hashes again with scrypt)
 * 2. vaultKey: non-extractable AES-256-GCM CryptoKey that stays strictly in browser memory
 *
 * @param {string} password
 * @param {string|Uint8Array} authSalt
 * @param {string|Uint8Array|null} [vaultSalt]
 * @returns {Promise<{authHash: string, vaultKey: CryptoKey|null}>}
 */
export async function deriveAuthAndVaultKeys(password, authSalt, vaultSalt = null) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password is required.');
  }
  const { subtle } = getWebCrypto();
  const baseKey = await subtle.importKey(
    'raw',
    utf8ToBytes(password),
    'PBKDF2',
    false,
    ['deriveBits', 'deriveKey']
  );

  const authSaltBytes = toSaltBytes(authSalt);
  const domainAuthSalt = new Uint8Array(5 + authSaltBytes.length);
  domainAuthSalt.set(utf8ToBytes('auth:'), 0);
  domainAuthSalt.set(authSaltBytes, 5);

  const authBits = await subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: domainAuthSalt,
      iterations: PBKDF2_ITERATIONS,
    },
    baseKey,
    256
  );
  const authHash = bytesToBase64(authBits);

  let vaultKey = null;
  if (vaultSalt) {
    const vaultSaltBytes = toSaltBytes(vaultSalt);
    const domainVaultSalt = new Uint8Array(6 + vaultSaltBytes.length);
    domainVaultSalt.set(utf8ToBytes('vault:'), 0);
    domainVaultSalt.set(vaultSaltBytes, 6);

    vaultKey = await subtle.deriveKey(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: domainVaultSalt,
        iterations: PBKDF2_ITERATIONS,
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  return { authHash, vaultKey };
}

/**
 * Encrypt the user's PKCS#8 private key PEM locally with their password-derived AES-256-GCM vaultKey.
 * @param {string} privatePem
 * @param {CryptoKey} vaultKey
 * @param {string|null} [vaultSalt]
 * @returns {Promise<{version: number, iv: string, ciphertext: string, vaultSalt?: string}>}
 */
export async function encryptPrivateKeyVault(privatePem, vaultKey, vaultSalt = null) {
  if (typeof privatePem !== 'string' || !privatePem.includes('BEGIN PRIVATE KEY')) {
    throw new Error('Expected a valid PKCS#8 private key PEM.');
  }
  const webCrypto = getWebCrypto();
  const iv = new Uint8Array(GCM_IV_BYTES);
  webCrypto.getRandomValues(iv);

  const ctBuf = await webCrypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: GCM_TAG_BYTES * 8 },
    vaultKey,
    utf8ToBytes(privatePem)
  );

  const vault = {
    version: 1,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ctBuf),
  };
  if (vaultSalt) {
    vault.vaultSalt = vaultSalt;
  }
  return vault;
}

/**
 * Decrypt an encrypted private key vault using the client-side AES-256-GCM vaultKey.
 * @param {string|object} vaultInput
 * @param {CryptoKey} vaultKey
 * @returns {Promise<string>}
 */
export async function decryptPrivateKeyVault(vaultInput, vaultKey) {
  const { subtle } = getWebCrypto();
  const vault = typeof vaultInput === 'string' ? JSON.parse(vaultInput) : vaultInput;
  if (!vault || typeof vault.iv !== 'string' || typeof vault.ciphertext !== 'string') {
    throw new Error('Invalid encrypted key vault.');
  }
  try {
    const ptBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBytes(vault.iv), tagLength: GCM_TAG_BYTES * 8 },
      vaultKey,
      base64ToBytes(vault.ciphertext)
    );
    const pem = bytesToUtf8(ptBuf);
    if (!pem.includes('BEGIN PRIVATE KEY')) {
      throw new Error('Decrypted key is invalid.');
    }
    return pem;
  } catch {
    throw new Error('Incorrect password or unable to unlock private key.');
  }
}

/**
 * Compute a symmetric 60-digit Signal-style safety number (12 blocks of 5 digits)
 * from two users' public key fingerprints.
 * @param {string} fpA
 * @param {string} fpB
 * @returns {Promise<string[]>}
 */
export async function computeSafetyNumberWeb(fpA, fpB) {
  const { subtle } = getWebCrypto();
  const sorted = [String(fpA || '').toLowerCase(), String(fpB || '').toLowerCase()].sort();
  let digest = new Uint8Array(await subtle.digest('SHA-256', utf8ToBytes(`CR-SN:${sorted[0]}:${sorted[1]}`)));
  for (let i = 0; i < 64; i += 1) {
    digest = new Uint8Array(await subtle.digest('SHA-256', digest));
  }
  let digits = '';
  for (let i = 0; i < 12; i += 1) {
    const off = (i * 2) % (digest.length - 3);
    const val =
      ((digest[off] << 24) >>> 0) +
      ((digest[off + 1] << 16) | (digest[off + 2] << 8) | digest[off + 3]);
    digits += String(val % 100000).padStart(5, '0');
  }
  const blocks = [];
  for (let i = 0; i < 60; i += 5) {
    blocks.push(digits.slice(i, i + 5));
  }
  return blocks;
}

/**
 * Compute SHA-256 hex digest using Web Crypto API.
 * @param {Uint8Array|ArrayBuffer|string} data
 * @returns {Promise<string>}
 */
export async function sha256HexWeb(data) {
  const { subtle } = getWebCrypto();
  const bytes = typeof data === 'string'
    ? utf8ToBytes(data)
    : data instanceof Uint8Array
      ? data
      : new Uint8Array(data);
  const digest = await subtle.digest('SHA-256', bytes);
  return bytesToHex(digest);
}

/**
 * Compute SHA-256 hex fingerprint over canonical SPKI DER bytes of an RSA public key PEM.
 * @param {string} publicKeyPem
 * @returns {Promise<string>}
 */
export async function computePublicKeyFingerprintWeb(publicKeyPem) {
  const { subtle } = getWebCrypto();
  const spkiDer = pemToDer(publicKeyPem, 'PUBLIC KEY');
  let key;
  try {
    key = await subtle.importKey(
      'spki',
      spkiDer,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt']
    );
  } catch (err) {
    throw new Error(`Invalid RSA SPKI public key: ${err.message}`);
  }
  if (key.type !== 'public' || key.algorithm?.name !== 'RSA-OAEP') {
    throw new Error('Expected an RSA public key.');
  }
  const canonicalSpki = await subtle.exportKey('spki', key);
  return sha256HexWeb(canonicalSpki);
}

/**
 * Validate a PKCS#8 RSA private key PEM and derive its matching SPKI public key PEM and SHA-256 fingerprint.
 * @param {string} privateKeyPem
 * @returns {Promise<{publicKeyPem: string, fingerprint: string, modulusLength: number|null}>}
 */
export async function derivePublicKeyFromPrivatePemWeb(privateKeyPem) {
  const { subtle } = getWebCrypto();
  const pkcs8Der = pemToDer(privateKeyPem, 'PRIVATE KEY');

  let privKey;
  try {
    privKey = await subtle.importKey(
      'pkcs8',
      pkcs8Der,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['decrypt']
    );
  } catch (err) {
    throw new Error(`Invalid RSA PKCS#8 private key: ${err.message}`);
  }

  const jwk = await subtle.exportKey('jwk', privKey);
  const publicJwk = {
    kty: jwk.kty,
    n: jwk.n,
    e: jwk.e,
    ext: true,
  };

  const pubKey = await subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    true,
    ['encrypt']
  );

  const spkiDer = await subtle.exportKey('spki', pubKey);
  const publicKeyPem = derToPem(spkiDer, 'PUBLIC KEY');
  const fingerprint = await sha256HexWeb(spkiDer);

  return {
    publicKeyPem,
    fingerprint,
    modulusLength: privKey.algorithm?.modulusLength ?? null,
  };
}

/**
 * Generate a 2048-bit RSA keypair purely in client-side Web Crypto (PKCS#8 private PEM, SPKI public PEM).
 * @param {string} username
 * @returns {Promise<{username: string, publicKeyPem: string, privateKeyPem: string, fingerprint: string}>}
 */
export async function generateKeyPairWeb(username) {
  const safeUser = validateUsername(username);
  const { subtle } = getWebCrypto();

  const keyPair = await subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: RSA_MODULUS_BITS,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  );

  const spkiDer = await subtle.exportKey('spki', keyPair.publicKey);
  const pkcs8Der = await subtle.exportKey('pkcs8', keyPair.privateKey);

  const publicKeyPem = derToPem(spkiDer, 'PUBLIC KEY');
  const privateKeyPem = derToPem(pkcs8Der, 'PRIVATE KEY');
  const fingerprint = await sha256HexWeb(spkiDer);

  return {
    username: safeUser,
    publicKeyPem,
    privateKeyPem,
    fingerprint,
  };
}

/**
 * Build a canonical message or file payload matching src/cryptoEngine.js buildPayload().
 */
export function buildPayloadWeb({
  from,
  to,
  type = 'text',
  text,
  dataBytes,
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
    const rawBytes = dataBytes instanceof Uint8Array
      ? dataBytes
      : dataBytes instanceof ArrayBuffer
        ? new Uint8Array(dataBytes)
        : utf8ToBytes(text ?? '');
    dataBase64 = bytesToBase64(rawBytes);
  } else {
    if (!filename || typeof filename !== 'string') {
      throw new Error('filename is required for file payloads.');
    }
    if (!(dataBytes instanceof Uint8Array) && !(dataBytes instanceof ArrayBuffer)) {
      throw new Error('dataBytes (Uint8Array or ArrayBuffer) is required for file payloads.');
    }
    const rawBytes = dataBytes instanceof Uint8Array ? dataBytes : new Uint8Array(dataBytes);
    dataBase64 = bytesToBase64(rawBytes);
  }

  const webCrypto = getWebCrypto();
  const nonceBytes = new Uint8Array(NONCE_BYTES);
  webCrypto.getRandomValues(nonceBytes);

  const safeNonce = nonce ?? bytesToHex(nonceBytes);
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
    payload.filename = safeBasename(filename);
  }

  return payload;
}

/**
 * Hybrid-encrypt plaintext bytes with AES-256-GCM and wrap the ephemeral AES-256 key
 * with RSA-OAEP (SHA-256) for receiver (and optionally sender for multi-device sync).
 */
export async function hybridEncryptBytesWeb(plaintextBytes, receiverPublicKeyPem, senderPublicKeyPem = null) {
  const webCrypto = getWebCrypto();
  const { subtle } = webCrypto;

  const rawPlaintext = plaintextBytes instanceof Uint8Array
    ? plaintextBytes
    : new Uint8Array(plaintextBytes);

  if (typeof receiverPublicKeyPem !== 'string' || !receiverPublicKeyPem.trim()) {
    throw new Error('receiverPublicKeyPem is required.');
  }

  const spkiDer = pemToDer(receiverPublicKeyPem, 'PUBLIC KEY');
  const rsaPubKey = await subtle.importKey(
    'spki',
    spkiDer,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );

  const aesKeyBytes = new Uint8Array(AES_KEY_BYTES);
  const iv = new Uint8Array(GCM_IV_BYTES);
  webCrypto.getRandomValues(aesKeyBytes);
  webCrypto.getRandomValues(iv);

  try {
    const aesKey = await subtle.importKey(
      'raw',
      aesKeyBytes,
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );

    const encryptedWithTagBuf = await subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: GCM_TAG_BYTES * 8 },
      aesKey,
      rawPlaintext
    );
    const encryptedWithTag = new Uint8Array(encryptedWithTagBuf);
    const splitAt = encryptedWithTag.length - GCM_TAG_BYTES;
    const ciphertext = encryptedWithTag.subarray(0, splitAt);
    const authTag = encryptedWithTag.subarray(splitAt);

    const wrappedKeyBuf = await subtle.encrypt(
      { name: 'RSA-OAEP' },
      rsaPubKey,
      aesKeyBytes
    );

    const out = {
      encryptedKey: bytesToBase64(wrappedKeyBuf),
      iv: bytesToBase64(iv),
      authTag: bytesToBase64(authTag),
      ciphertext: bytesToBase64(ciphertext),
    };

    if (typeof senderPublicKeyPem === 'string' && senderPublicKeyPem.trim()) {
      const senderDer = pemToDer(senderPublicKeyPem, 'PUBLIC KEY');
      const senderPub = await subtle.importKey(
        'spki',
        senderDer,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt']
      );
      const senderWrappedBuf = await subtle.encrypt({ name: 'RSA-OAEP' }, senderPub, aesKeyBytes);
      out.senderEncryptedKey = bytesToBase64(senderWrappedBuf);
    }

    return out;
  } finally {
    aesKeyBytes.fill(0);
  }
}

/**
 * Hybrid-decrypt an envelope using RSA-OAEP (SHA-256) and AES-256-GCM.
 */
export async function hybridDecryptBytesWeb(encryptedEnvelope, receiverPrivateKeyPem, useSenderCopy = false) {
  const { subtle } = getWebCrypto();
  const { encryptedKey, senderEncryptedKey, iv, authTag, ciphertext } = encryptedEnvelope ?? {};
  const wrappedKeyB64 = useSenderCopy ? senderEncryptedKey : encryptedKey;
  if (!wrappedKeyB64 || !iv || !authTag || ciphertext === undefined) {
    throw new Error('Encrypted envelope is missing required decryption fields.');
  }
  if (typeof receiverPrivateKeyPem !== 'string' || !receiverPrivateKeyPem.trim()) {
    throw new Error('receiverPrivateKeyPem is required for decryption.');
  }

  const pkcs8Der = pemToDer(receiverPrivateKeyPem, 'PRIVATE KEY');
  const rsaPrivKey = await subtle.importKey(
    'pkcs8',
    pkcs8Der,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt']
  );

  const ivBytes = base64ToBytes(iv);
  const authTagBytes = base64ToBytes(authTag);

  if (ivBytes.length !== GCM_IV_BYTES) {
    throw new Error(`Invalid AES-GCM IV length: expected ${GCM_IV_BYTES} bytes, got ${ivBytes.length}.`);
  }
  if (authTagBytes.length !== GCM_TAG_BYTES) {
    throw new Error(`Invalid AES-GCM authTag length: expected ${GCM_TAG_BYTES} bytes, got ${authTagBytes.length}.`);
  }

  let aesKeyBytes;
  try {
    const encryptedKeyBytes = base64ToBytes(wrappedKeyB64);
    const unwrappedBuf = await subtle.decrypt(
      { name: 'RSA-OAEP' },
      rsaPrivKey,
      encryptedKeyBytes
    );
    aesKeyBytes = new Uint8Array(unwrappedBuf);
  } catch (err) {
    const wrapped = new Error(`RSA-OAEP key unwrap failed: ${err.message || 'decryption error'}`);
    wrapped.code = 'ERR_RSA_UNWRAP_FAILED';
    throw wrapped;
  }

  try {
    if (aesKeyBytes.length !== AES_KEY_BYTES) {
      throw new Error(`Unwrapped AES key has unexpected length ${aesKeyBytes.length}.`);
    }

    const ciphertextBytes = base64ToBytes(ciphertext);
    const combined = new Uint8Array(ciphertextBytes.length + authTagBytes.length);
    combined.set(ciphertextBytes, 0);
    combined.set(authTagBytes, ciphertextBytes.length);

    const aesKey = await subtle.importKey(
      'raw',
      aesKeyBytes,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    );

    const plaintextBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv: ivBytes, tagLength: GCM_TAG_BYTES * 8 },
      aesKey,
      combined
    );
    return new Uint8Array(plaintextBuf);
  } catch (err) {
    const wrapped = new Error(`AES-256-GCM authentication/decryption failed: ${err.message || 'authentication tag mismatch'}`);
    wrapped.code = 'ERR_GCM_AUTH_FAILED';
    throw wrapped;
  } finally {
    aesKeyBytes.fill(0);
  }
}

export async function signPayloadWeb(payload, senderPrivateKeyPem) {
  assertPayloadStructure(payload);
  const { subtle } = getWebCrypto();
  const pkcs8Der = pemToDer(senderPrivateKeyPem, 'PRIVATE KEY');

  const rsaSignKey = await subtle.importKey(
    'pkcs8',
    pkcs8Der,
    { name: 'RSA-PSS', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const canonicalJson = canonicalStringify(payload);
  const sigBuf = await subtle.sign(
    { name: 'RSA-PSS', saltLength: PSS_SALT_LENGTH },
    rsaSignKey,
    utf8ToBytes(canonicalJson)
  );
  return bytesToBase64(sigBuf);
}

export async function verifyPayloadSignatureWeb(payload, signatureBase64, senderPublicKeyPem) {
  if (!payload || typeof payload !== 'object' || typeof signatureBase64 !== 'string' || !senderPublicKeyPem) {
    return false;
  }
  try {
    const { subtle } = getWebCrypto();
    const spkiDer = pemToDer(senderPublicKeyPem, 'PUBLIC KEY');
    const rsaVerifyKey = await subtle.importKey(
      'spki',
      spkiDer,
      { name: 'RSA-PSS', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const canonicalJson = canonicalStringify(payload);
    return await subtle.verify(
      { name: 'RSA-PSS', saltLength: PSS_SALT_LENGTH },
      rsaVerifyKey,
      base64ToBytes(signatureBase64),
      utf8ToBytes(canonicalJson)
    );
  } catch {
    return false;
  }
}

export async function createEnvelopeWeb({
  mode,
  payload,
  senderPrivateKeyPem,
  receiverPublicKeyPem,
  senderPublicKeyPem = null,
}) {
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
    const plaintextBytes = utf8ToBytes(canonicalStringify(payload));
    const encrypted = await hybridEncryptBytesWeb(plaintextBytes, receiverPublicKeyPem, senderPublicKeyPem);
    return { ...baseEnvelope, ...encrypted };
  }

  const signature = await signPayloadWeb(payload, senderPrivateKeyPem);

  if (mode === 'auth') {
    return {
      ...baseEnvelope,
      payload,
      signature,
    };
  }

  const signedBundleBytes = utf8ToBytes(canonicalStringify({ payload, signature }));
  const encrypted = await hybridEncryptBytesWeb(signedBundleBytes, receiverPublicKeyPem, senderPublicKeyPem);
  return { ...baseEnvelope, ...encrypted };
}

function checkReplayNonce(seenNonces, nonce, messageId) {
  if (seenNonces instanceof Set) {
    if (seenNonces.has(nonce)) {
      const replayErr = new Error(`Replay detected: duplicate nonce "${nonce}".`);
      replayErr.code = 'ERR_REPLAY_NONCE';
      throw replayErr;
    }
    seenNonces.add(nonce);
    return;
  }
  if (seenNonces instanceof Map) {
    const existingId = seenNonces.get(nonce);
    if (existingId !== undefined && existingId !== (messageId ?? '__no_id__')) {
      const replayErr = new Error(
        `Replay detected: duplicate nonce "${nonce}" already used by message ${existingId}.`
      );
      replayErr.code = 'ERR_REPLAY_NONCE';
      throw replayErr;
    }
    seenNonces.set(nonce, messageId ?? '__no_id__');
  }
}

export async function openEnvelopeWeb({
  envelope,
  currentReceiver,
  claimedSender,
  receiverPrivateKeyPem,
  senderPublicKeyPem,
  seenNonces,
  messageId,
  throwOnAuthFailure = true,
  asSenderCopy = false,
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
    const useSenderWrap = Boolean(asSenderCopy && envelope.senderEncryptedKey);
    const decryptedBytes = await hybridDecryptBytesWeb(envelope, receiverPrivateKeyPem, useSenderWrap);
    trace.keyDecryptionStep = `Private Key unwrapped AES-256 session key via RSA-OAEP (SHA-256) and verified AES-256-GCM tag`;

    let parsed;
    try {
      parsed = JSON.parse(bytesToUtf8(decryptedBytes));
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
    checkReplayNonce(seenNonces, payload.nonce, messageId ?? envelope.id);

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
    const sigValid = await verifyPayloadSignatureWeb(payload, signature, senderPublicKeyPem);
    trace.signatureVerificationStep = `Sender Public Key (${expectedSender}) checked RSA-PSS (SHA-256, saltLength=32)`;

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
      checkReplayNonce(seenNonces, payload.nonce, messageId ?? envelope.id);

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

  let decodedBytes = new Uint8Array(0);
  if (typeof payload.dataBase64 === 'string') {
    try {
      decodedBytes = base64ToBytes(payload.dataBase64);
    } catch {
      decodedBytes = new Uint8Array(0);
    }
  }
  const decodedText = payload.type === 'text' ? bytesToUtf8(decodedBytes) : null;
  const sha256 = await sha256HexWeb(decodedBytes);

  return {
    confidential,
    authenticated,
    authStatus,
    failureReason,
    payload,
    signature,
    decodedBytes,
    decodedText,
    sha256,
    trace,
  };
}
