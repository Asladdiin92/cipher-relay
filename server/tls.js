import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

const derSeq = (...items) => derTag(0x30, Buffer.concat(items));
const derSet = (...items) => derTag(0x31, Buffer.concat(items));
const derCtx = (num, content) => derTag(0xa0 | num, content);
const derInt = (val) => {
  let buf;
  if (typeof val === 'number') {
    if (val === 0) return derTag(0x02, Buffer.from([0]));
    const arr = [];
    let n = val;
    while (n > 0) {
      arr.unshift(n & 0xff);
      n >>>= 8;
    }
    buf = Buffer.from(arr);
  } else {
    buf = Buffer.from(val);
  }
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
};
const derBitString = (bytes) => derTag(0x03, Buffer.concat([Buffer.from([0x00]), bytes]));
const derOctetString = (bytes) => derTag(0x04, bytes);
const derBool = (v) => derTag(0x01, Buffer.from([v ? 0xff : 0x00]));
const derUtf8 = (str) => derTag(0x0c, Buffer.from(str, 'utf8'));

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let n = parts[i];
    const enc = [n & 0x7f];
    n >>>= 7;
    while (n > 0) {
      enc.unshift((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = String(date.getUTCFullYear()).slice(-2);
  const s = `${yy}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(s, 'ascii'));
}

function ipv4ToBytes(ip) {
  return Buffer.from(ip.split('.').map(Number));
}

export function getLocalLanIpv4Addresses() {
  const ifaces = os.networkInterfaces();
  const ips = [];
  for (const list of Object.values(ifaces)) {
    for (const info of list || []) {
      if (info.family === 'IPv4' && !info.internal) {
        ips.push(info.address);
      }
    }
  }
  return [...new Set(ips)].sort();
}

function derToPemCert(derBuf) {
  const b64 = derBuf.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

export function generateSelfSignedCertPureNode({ dnsNames = ['localhost'], ipAddresses = ['127.0.0.1'] } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2'));
  const name = derSeq(
    derSet(derSeq(derOid('2.5.4.3'), derUtf8('CipherRelay Local'))),
    derSet(derSeq(derOid('2.5.4.10'), derUtf8('CipherRelay')))
  );

  const notBefore = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const notAfter = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);
  const validity = derSeq(derUtcTime(notBefore), derUtcTime(notAfter));

  const sanItems = [
    ...dnsNames.map((dns) => derTag(0x82, Buffer.from(dns, 'ascii'))),
    ...ipAddresses.map((ip) => derTag(0x87, ipv4ToBytes(ip))),
  ];
  const sanExt = derSeq(derOid('2.5.29.17'), derOctetString(derSeq(...sanItems)));
  const basicConstraintsExt = derSeq(derOid('2.5.29.19'), derBool(true), derOctetString(derSeq()));
  const extKeyUsageExt = derSeq(derOid('2.5.29.37'), derOctetString(derSeq(derOid('1.3.6.1.5.5.7.3.1'))));

  const extensions = derCtx(3, derSeq(basicConstraintsExt, sanExt, extKeyUsageExt));
  const tbsCertificate = derSeq(
    derCtx(0, derInt(2)),
    derInt(serial),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
    extensions
  );

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const fullCertDer = derSeq(tbsCertificate, sigAlg, derBitString(signature));
  const certPem = derToPemCert(fullCertDer);

  return { keyPem, certPem };
}

async function tryGenerateWithOpenSsl(certsDir, keyPath, certPath, ipAddresses) {
  const cnfPath = path.join(certsDir, `openssl-${process.pid}.cnf`);
  const altLines = [
    'DNS.1 = localhost',
    ...ipAddresses.map((ip, idx) => `IP.${idx + 1} = ${ip}`),
  ].join('\n');

  const cnf = `[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
CN = CipherRelay Local
O = CipherRelay

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
${altLines}
`;

  await fs.writeFile(cnfPath, cnf, { encoding: 'utf8', mode: 0o600 });
  try {
    await execFileAsync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '365',
      '-config',
      cnfPath,
    ]);
    await fs.chmod(keyPath, 0o600);
    const [keyPem, certPem] = await Promise.all([
      fs.readFile(keyPath, 'utf8'),
      fs.readFile(certPath, 'utf8'),
    ]);
    return { keyPem, certPem, generatedBy: 'openssl' };
  } finally {
    await fs.rm(cnfPath, { force: true }).catch(() => {});
  }
}

export async function ensureServerTlsCredentials(certsDir) {
  await fs.mkdir(certsDir, { recursive: true });
  const keyPath = path.join(certsDir, 'key.pem');
  const certPath = path.join(certsDir, 'cert.pem');
  const sanPath = path.join(certsDir, 'san.json');

  const lanIps = getLocalLanIpv4Addresses();
  const ipAddresses = ['127.0.0.1', ...lanIps];
  const desiredSanKey = JSON.stringify({ dns: ['localhost'], ips: ipAddresses });

  try {
    const [keyPem, certPem, sanSaved] = await Promise.all([
      fs.readFile(keyPath, 'utf8'),
      fs.readFile(certPath, 'utf8'),
      fs.readFile(sanPath, 'utf8'),
    ]);
    if (sanSaved.trim() === desiredSanKey) {
      const x509 = new crypto.X509Certificate(certPem);
      if (Date.parse(x509.validTo) > Date.now() + 7 * 24 * 3600 * 1000) {
        return { keyPem, certPem, keyPath, certPath, lanIps, generatedBy: 'cached' };
      }
    }
  } catch {
    // Generate fresh certificate below.
  }

  let creds;
  try {
    creds = await tryGenerateWithOpenSsl(certsDir, keyPath, certPath, ipAddresses);
  } catch {
    creds = {
      ...generateSelfSignedCertPureNode({ dnsNames: ['localhost'], ipAddresses }),
      generatedBy: 'node:crypto',
    };
    await Promise.all([
      fs.writeFile(keyPath, creds.keyPem, { encoding: 'utf8', mode: 0o600 }),
      fs.writeFile(certPath, creds.certPem, { encoding: 'utf8', mode: 0o644 }),
    ]);
  }

  await fs.writeFile(sanPath, `${desiredSanKey}\n`, { encoding: 'utf8', mode: 0o644 });

  return {
    keyPem: creds.keyPem,
    certPem: creds.certPem,
    keyPath,
    certPath,
    lanIps,
    generatedBy: creds.generatedBy,
  };
}
