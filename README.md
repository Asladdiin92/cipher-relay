# CipherRelay

**CipherRelay** is a zero-dependency Node.js (ES Modules) **multi-device, real-time End-to-End Encrypted Messenger** built with **RSA-2048 (OAEP & PSS)**, **AES-256-GCM**, client-side **PBKDF2** key vaults, and **Server-Sent Events (SSE)**.

## Architecture

- `src/protocol.js` — Shared zero-dependency cryptographic helpers (`canonicalStringify`, payload validation, Base64/Hex/PEM helpers, `hammingDistanceHex`).
- `src/cryptoEngine.js` — Node `crypto` RSA-2048 (`pkcs8` / `spki`) + AES-256-GCM engine used by the CLI and automated attack suite.
- `public/webCryptoEngine.js` — Client-side `window.crypto.subtle` E2EE engine + PBKDF2-SHA-256 (150,000 iterations) zero-knowledge password vault (`deriveAuthAndVaultKeys`, `encryptPrivateKeyVault`, `decryptPrivateKeyVault`).
- `public/` (`index.html`, `styles.css`, `app.js`) — Clean dark-mode Signal/WhatsApp-style 2-tab UI (`Chats` | `Settings`) using isolated per-tab `sessionStorage` and live SSE push.
- `server/tls.js` — Auto-generates self-signed SAN TLS certificates in `certs/` (via `openssl` when installed, or built-in `node:crypto` fallback) for LAN multi-device HTTPS.
- `server/server.js` — Dual HTTP (`0.0.0.0:4040`) + HTTPS (`0.0.0.0:4443`) server with zero-knowledge auth (`/api/auth/*`, `/api/me`), SSE (`/api/events`), read receipts (`/api/messages/read`), and CLI/lab endpoints (`/keys`, `/messages`, `/inspect`, `/debug/tamper/:username/:id`).
- `bin/relay.js` — Zero-dependency ANSI CLI client (`keygen`, `register`, `send`, `inbox`, `read`, `server-view`).

## Quickstart

```bash
cd ~/projects/cipher-relay
npm run server
```

This prints:
- **This device**: `http://127.0.0.1:4040`
- **Other devices on same Wi-Fi/Hotspot**: `https://<LAN-IP>:4443`

## Automated Tests

```bash
npm test
```

Runs all three suites sequentially:
1. `npm run test:attacks` (`scripts/attack-lab.js`)
2. `npm run test:web` (`scripts/web-interop-test.js`)
3. `npm run test:auth` (`scripts/auth-sse-test.js`)
