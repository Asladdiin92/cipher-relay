import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const ANDROID_DIR = path.join(ROOT, 'android');
const MANIFEST_PATH = path.join(ANDROID_DIR, 'app', 'src', 'main', 'AndroidManifest.xml');
const STYLES_PATH = path.join(ANDROID_DIR, 'app', 'src', 'main', 'res', 'values', 'styles.xml');

async function exists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function patchManifest() {
  if (!(await exists(MANIFEST_PATH))) {
    throw new Error('AndroidManifest.xml not found. Run `npx cap add android` first.');
  }
  let xml = await fs.readFile(MANIFEST_PATH, 'utf8');

  // Enable cleartext HTTP so users can connect to local LAN http://<IP>:4040 relays during testing.
  if (!/android:usesCleartextTraffic=/.test(xml)) {
    xml = xml.replace('<application', '<application\n        android:usesCleartextTraffic="true"');
  } else {
    xml = xml.replace(/android:usesCleartextTraffic="false"/g, 'android:usesCleartextTraffic="true"');
  }

  // Ensure INTERNET and RECORD_AUDIO permissions are declared (idempotent).
  const permissions = [
    'android.permission.INTERNET',
    'android.permission.RECORD_AUDIO',
    'android.permission.MODIFY_AUDIO_SETTINGS',
  ];
  for (const perm of permissions) {
    if (!xml.includes(`android:name="${perm}"`)) {
      xml = xml.replace(
        '</manifest>',
        `    <uses-permission android:name="${perm}" />\n</manifest>`
      );
    }
  }

  await fs.writeFile(MANIFEST_PATH, xml, 'utf8');
  console.log('Patched AndroidManifest.xml (cleartext HTTP for LAN relays + audio/internet permissions).');
}

async function patchTheme() {
  if (!(await exists(STYLES_PATH))) return;
  let xml = await fs.readFile(STYLES_PATH, 'utf8');
  if (!xml.includes('android:windowBackground')) {
    xml = xml.replace(
      /<style name="AppTheme\.NoActionBarLaunch"[^>]*>/,
      (match) => `${match}\n        <item name="android:windowBackground">#0D0D12</item>`
    );
  }
  await fs.writeFile(STYLES_PATH, xml, 'utf8');
}

async function main() {
  await patchManifest();
  await patchTheme();
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
