export const SECURITY_MODES = Object.freeze(['confidentiality', 'auth', 'both']);
export const RSA_MODULUS_BITS = 2048;
export const AES_KEY_BYTES = 32;
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const PSS_SALT_LENGTH = 32;
export const NONCE_BYTES = 16;
export const MAX_ENVELOPE_BYTES = 16 * 1024 * 1024;

const USERNAME_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const HEX_PATTERN = /^[0-9a-fA-F]+$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

/**
 * Validate a username to prevent empty values or path traversal in key paths.
 * @param {string} username
 * @returns {string}
 */
export function validateUsername(username) {
  if (typeof username !== 'string' || !USERNAME_PATTERN.test(username) || username === '.' || username === '..') {
    throw new Error(`Invalid username "${String(username)}". Use 1-64 characters from [a-zA-Z0-9._-].`);
  }
  return username;
}

/**
 * Extract a safe filename basename without relying on node:path.
 * @param {string} filepath
 * @returns {string}
 */
export function safeBasename(filepath) {
  const parts = String(filepath ?? '').split(/[\\/]/);
  const raw = parts[parts.length - 1] || '';
  if (!raw || raw === '.' || raw === '..') {
    return 'file.bin';
  }
  return raw;
}

/**
 * Convert UTF-8 string to Uint8Array.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function utf8ToBytes(text) {
  return textEncoder.encode(String(text ?? ''));
}

/**
 * Convert Uint8Array to UTF-8 string.
 * @param {Uint8Array|ArrayBuffer} bytes
 * @returns {string}
 */
export function bytesToUtf8(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return textDecoder.decode(arr);
}

/**
 * Convert byte array to lowercase hex string.
 * @param {Uint8Array|ArrayBuffer} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i += 1) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Convert hex string to Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  const clean = String(hex ?? '').trim();
  if (clean.length === 0 || clean.length % 2 !== 0 || !HEX_PATTERN.test(clean)) {
    throw new Error('Expected a valid non-empty even-length hex string.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Encode arbitrary bytes to Base64 without stack overflow on large buffers.
 * @param {Uint8Array|ArrayBuffer} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (arr.length === 0) return '';
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < arr.length; i += chunkSize) {
    parts.push(String.fromCharCode.apply(null, arr.subarray(i, i + chunkSize)));
  }
  return btoa(parts.join(''));
}

/**
 * Decode a Base64 string into a Uint8Array.
 * @param {string} base64
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64) {
  if (typeof base64 !== 'string') {
    throw new Error('Base64 input must be a string.');
  }
  const clean = base64.replace(/\s+/g, '');
  if (clean === '') return new Uint8Array(0);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Encode DER bytes into standard 64-char line-wrapped PEM format.
 * @param {Uint8Array|ArrayBuffer} derBytes
 * @param {'PUBLIC KEY'|'PRIVATE KEY'} label
 * @returns {string}
 */
export function derToPem(derBytes, label) {
  const b64 = bytesToBase64(derBytes);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Parse a PEM block and return the decoded DER Uint8Array.
 * @param {string} pem
 * @param {'PUBLIC KEY'|'PRIVATE KEY'} expectedLabel
 * @returns {Uint8Array}
 */
export function pemToDer(pem, expectedLabel) {
  if (typeof pem !== 'string' || !pem.trim()) {
    throw new Error(`${expectedLabel} PEM is required.`);
  }
  if (expectedLabel === 'PUBLIC KEY' && /PRIVATE\s+KEY/i.test(pem)) {
    throw new Error('Refusing private key where a public key PEM is expected.');
  }
  if (expectedLabel === 'PRIVATE KEY' && /RSA\s+PRIVATE\s+KEY/i.test(pem)) {
    throw new Error('Expected PKCS#8 "BEGIN PRIVATE KEY" PEM (not PKCS#1 "RSA PRIVATE KEY").');
  }
  if (expectedLabel === 'PUBLIC KEY' && /RSA\s+PUBLIC\s+KEY/i.test(pem)) {
    throw new Error('Expected SPKI "BEGIN PUBLIC KEY" PEM (not PKCS#1 "RSA PUBLIC KEY").');
  }

  const normalized = pem.replace(/\r\n/g, '\n');
  const beginMarker = `-----BEGIN ${expectedLabel}-----`;
  const endMarker = `-----END ${expectedLabel}-----`;
  const startIdx = normalized.indexOf(beginMarker);
  const endIdx = normalized.indexOf(endMarker);

  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new Error(`Invalid PEM: missing "${beginMarker}" / "${endMarker}" boundaries.`);
  }

  const body = normalized.slice(startIdx + beginMarker.length, endIdx).replace(/\s+/g, '');
  if (!body) {
    throw new Error(`Invalid PEM: empty ${expectedLabel} payload.`);
  }

  try {
    return base64ToBytes(body);
  } catch {
    throw new Error(`Invalid PEM: malformed Base64 in ${expectedLabel}.`);
  }
}

/**
 * Deterministically serialize any JSON-compatible value by sorting object keys lexicographically.
 * Guarantees identical byte representation across runtimes so signatures break on any field mutation.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalStringify(item)));
    return `[${items.join(',')}]`;
  }
  const sortedKeys = Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort();
  const entries = sortedKeys.map((key) => `${JSON.stringify(key)}:${canonicalStringify(value[key])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Validate structural integrity of a decoded payload object.
 * @param {unknown} payload
 */
export function assertPayloadStructure(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Payload must be a JSON object.');
  }
  validateUsername(payload.from);
  validateUsername(payload.to);
  if (typeof payload.timestamp !== 'string' || Number.isNaN(Date.parse(payload.timestamp))) {
    throw new Error('Payload timestamp must be a valid ISO-8601 date string.');
  }
  if (typeof payload.nonce !== 'string' || payload.nonce.length < 16) {
    throw new Error('Payload nonce must be a non-empty cryptographic hex string.');
  }
  if (payload.type !== 'text' && payload.type !== 'file') {
    throw new Error('Payload type must be "text" or "file".');
  }
  if (typeof payload.dataBase64 !== 'string') {
    throw new Error('Payload dataBase64 must be a Base64 string.');
  }
  if (payload.type === 'file' && (typeof payload.filename !== 'string' || !payload.filename.trim())) {
    throw new Error('File payload must include a valid filename.');
  }
}

/**
 * Count exact differing bits (Hamming distance δ) between two equal-length hex strings.
 * Demonstrates tamper sensitivity and the avalanche effect on cryptographic buffers.
 * @param {string} hexA
 * @param {string} hexB
 * @returns {number}
 */
export function hammingDistanceHex(hexA, hexB) {
  if (typeof hexA !== 'string' || typeof hexB !== 'string') {
    throw new Error('hammingDistanceHex requires two hex strings.');
  }
  const cleanA = hexA.trim();
  const cleanB = hexB.trim();

  if (cleanA.length === 0 || cleanA.length % 2 !== 0 || !HEX_PATTERN.test(cleanA)) {
    throw new Error('First argument must be a valid even-length hex string.');
  }
  if (cleanB.length === 0 || cleanB.length % 2 !== 0 || !HEX_PATTERN.test(cleanB)) {
    throw new Error('Second argument must be a valid even-length hex string.');
  }
  if (cleanA.length !== cleanB.length) {
    throw new Error(`Hex inputs must have equal length (got ${cleanA.length} and ${cleanB.length}).`);
  }

  const bufA = hexToBytes(cleanA);
  const bufB = hexToBytes(cleanB);

  let bitDiffCount = 0;
  for (let i = 0; i < bufA.length; i += 1) {
    let xor = bufA[i] ^ bufB[i];
    while (xor !== 0) {
      bitDiffCount += xor & 1;
      xor >>>= 1;
    }
  }
  return bitDiffCount;
}
