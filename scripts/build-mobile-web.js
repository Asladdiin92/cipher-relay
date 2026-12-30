import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const PROTOCOL_SRC = path.join(ROOT, 'src', 'protocol.js');
const OUT_DIR = path.join(ROOT, 'dist-mobile');

function sanitizeDefaultServerUrl(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid RELAY_SERVER_URL "${trimmed}". Must be an http:// or https:// URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid RELAY_SERVER_URL protocol "${parsed.protocol}". Use http:// or https://.`);
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

async function rewriteFile(filePath, replacer) {
  const src = await fs.readFile(filePath, 'utf8');
  const next = replacer(src);
  await fs.writeFile(filePath, next, 'utf8');
}

async function assertNoBrokenRefs(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await assertNoBrokenRefs(full);
      continue;
    }
    if (!entry.name.endsWith('.js') && !entry.name.endsWith('.html')) continue;
    const text = await fs.readFile(full, 'utf8');
    if (entry.name.endsWith('.js') && /from\s+['"]\.\.\/src\//.test(text)) {
      throw new Error(`Unrewritten ../src/ import found in ${path.relative(ROOT, full)}`);
    }
    if (entry.name === 'index.html' && /(?:href|src)="\/(?!\/)/.test(text)) {
      throw new Error(`Root-relative asset path found in ${path.relative(ROOT, full)}`);
    }
  }
}

async function main() {
  const defaultServerUrl = sanitizeDefaultServerUrl(process.env.RELAY_SERVER_URL || '');

  await fs.rm(OUT_DIR, { recursive: true, force: true });
  await fs.mkdir(OUT_DIR, { recursive: true });

  await fs.cp(PUBLIC_DIR, OUT_DIR, { recursive: true });
  await fs.mkdir(path.join(OUT_DIR, 'src'), { recursive: true });
  await fs.copyFile(PROTOCOL_SRC, path.join(OUT_DIR, 'src', 'protocol.js'));

  // Rewrite ES module imports from ../src/protocol.js to ./src/protocol.js for WebView packaging.
  for (const rel of ['app.js', 'webCryptoEngine.js']) {
    await rewriteFile(path.join(OUT_DIR, rel), (src) =>
      src.replace(/(['"])\.\.\/src\/protocol\.js\1/g, '$1./src/protocol.js$1')
    );
  }

  // Generate mobile-config.js with optional build-time default relay URL (CSP-safe external script).
  const configJs = `window.__CIPHER_RELAY_DEFAULT_SERVER__ = ${JSON.stringify(defaultServerUrl)};\n`;
  await fs.writeFile(path.join(OUT_DIR, 'mobile-config.js'), configJs, 'utf8');

  // Rewrite root-relative asset paths to relative paths and inject mobile-config.js before app.js.
  await rewriteFile(path.join(OUT_DIR, 'index.html'), (html) => {
    let out = html
      .replaceAll('href="/styles.css"', 'href="./styles.css"')
      .replaceAll('src="/app.js"', 'src="./app.js"');
    const marker = '<script type="module" src="./app.js"></script>';
    if (!out.includes(marker)) {
      throw new Error('Could not find app.js module script tag in index.html');
    }
    out = out.replace(
      marker,
      `<script src="./mobile-config.js"></script>\n  ${marker}`
    );
    return out;
  });

  await assertNoBrokenRefs(OUT_DIR);
  console.log(
    `Built dist-mobile/ cleanly${defaultServerUrl ? ` (default relay: ${defaultServerUrl})` : ' (user-configurable relay URL)'}.`
  );
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
