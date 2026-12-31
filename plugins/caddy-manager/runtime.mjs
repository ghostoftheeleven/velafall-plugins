import { nodeScript } from '../../scripts/lib/deployments.mjs';
import crypto from 'node:crypto';
import { resolve4, resolve6 } from 'node:dns/promises';
import { isIP } from 'node:net';
import { gzipSync, inflateRawSync } from 'node:zlib';

/**
 * Caddy Manager — серверный ESM-модуль плагина для Velafall Panel Runtime v2.
 * Управляет reverse proxy Caddy на локальных нодах через агент или SSH.
 */

const DEFAULT_HTTPS_PORT = 443;
const DEFAULT_HTTP_PORT = 80;
const CONTAINER = 'dementia-caddy';
const STATUS_START = '---DEMENTIA_CADDY_STATUS---';
const STATUS_END = '---END_DEMENTIA_CADDY_STATUS---';
const INSTALL_OK = '---DEMENTIA_CADDY_INSTALLED---';
const CONFIG_OK = '---DEMENTIA_CADDY_CONFIG_OK---';
const REMOVE_OK = '---DEMENTIA_CADDY_REMOVED---';
const RESTART_OK = '---DEMENTIA_CADDY_RESTARTED---';
const SITE_DEPLOY_OK = '---DEMENTIA_CADDY_SITE_OK---';
const RENEW_INTERVAL_MS = 12 * 60 * 60 * 1000;
const RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_CONFIG_BYTES = 160 * 1024;
const MAX_ZIP_BYTES = 50 * 1024 * 1024;
const MAX_SITE_UNCOMPRESSED_BYTES = 120 * 1024 * 1024;
const MAX_SITE_FILES = 5000;
const MAX_UPLOAD_CHUNKS = 150;
const MAX_UPLOAD_CHUNK_B64 = 900 * 1024;
const UPLOAD_SESSION_TTL_MS = 5 * 60 * 1000;
const MAX_CONCURRENT_UPLOADS = 4;

export const DEPLOY_SCRIPT = nodeScript(import.meta.url, 'deploy.sh');

function parsePort(value, fallback = null) {
  if (value === undefined || value === null || value === '') return fallback;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return port;
}

function normalizeEmail(value) {
  if (value === undefined || value === null || String(value).trim() === '') return null;
  const email = String(value).trim().toLowerCase();
  if (email.length > 254 || !/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}$/.test(email)) return null;
  return email;
}

function normalizeDomain(raw) {
  const domain = String(raw ?? '').trim().toLowerCase();
  if (!domain || domain.length > 253 || domain.includes('..')) return null;
  const wildcard = domain.startsWith('*.');
  const body = wildcard ? domain.slice(2) : domain;
  if (!body || body.length > 249) return null;
  const labels = body.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  return wildcard ? `*.${body}` : body;
}

function validHostName(host) {
  if (host === 'localhost') return true;
  if (isIP(host) !== 0) return true;
  if (host.length > 253 || host.includes('..')) return false;
  return host.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function parseUpstreamInput(raw) {
  const value = String(raw ?? '').trim();
  if (!value || value.length > 255 || /[\s"'`\\{}]/.test(value)) return null;
  let scheme = 'http';
  let host = '';
  let portText = '';
  if (/^https?:\/\//i.test(value)) {
    let url;
    try {
      url = new URL(value);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null;
    scheme = url.protocol.slice(0, -1).toLowerCase();
    host = url.hostname;
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    portText = url.port;
  } else {
    const match = value.match(/^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*|localhost):(\d{1,5})$/);
    if (!match) return null;
    host = match[1];
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    portText = match[2];
  }
  const port = Number(portText);
  const normalizedHost = String(host || '').toLowerCase();
  if (!normalizedHost || !Number.isInteger(port) || port < 1 || port > 65535 || !validHostName(normalizedHost)) return null;
  return { scheme, host: normalizedHost, port };
}

function expandIpv6(ip) {
  let value = String(ip || '').trim().toLowerCase().replace(/%.*$/, '');
  if (!value || isIP(value) !== 6) return null;
  const ipv4Match = value.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (ipv4Match) {
    const parts = ipv4Match[1].split('.').map(Number);
    if (parts.some((part) => part < 0 || part > 255)) return null;
    const high = ((parts[0] << 8) | parts[1]).toString(16);
    const low = ((parts[2] << 8) | parts[3]).toString(16);
    value = `${value.slice(0, -ipv4Match[1].length)}${high}:${low}`;
  }
  const halves = value.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (left.length + right.length > 8) return null;
  const missing = 8 - left.length - right.length;
  const parts = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (parts.length !== 8 || parts.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  return parts.map((part) => Number.parseInt(part, 16));
}

function isForbiddenUpstreamHost(host) {
  const value = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!value) return false;
  if (
    value === 'metadata.google.internal' || value.endsWith('.metadata.google.internal')
    || value === 'metadata.goog' || value.endsWith('.metadata.goog')
  ) return true;
  if (isIP(value) === 4) {
    const parts = value.split('.').map(Number);
    if (parts[0] === 169 && parts[1] === 254) return true;
    // 100.64/10 (CGNAT): в этой сети живут метаданные облаков, например Alibaba Cloud 100.100.100.200
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  }
  const hextets = expandIpv6(value);
  if (!hextets) return false;
  if ((hextets[0] & 0xffc0) === 0xfe80) return true;
  if (hextets[0] === 0xfd00 && hextets[1] === 0xec2 && hextets.slice(2, 7).every((part) => part === 0) && hextets[7] === 0x254) return true;
  if (hextets.slice(0, 5).every((part) => part === 0) && hextets[5] === 0xffff) {
    const a = (hextets[6] >> 8) & 0xff;
    const b = hextets[6] & 0xff;
    if (a === 169 && b === 254) return true;
  }
  return false;
}

function normalizeUpstream(raw) {
  const parsed = parseUpstreamInput(raw);
  if (!parsed || isForbiddenUpstreamHost(parsed.host)) return null;
  const formattedHost = isIP(parsed.host) === 6 ? `[${parsed.host}]` : parsed.host;
  return `${parsed.scheme}://${formattedHost}:${parsed.port}`;
}

function normalizeIpAllowlist(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const items = Array.isArray(raw) ? raw : String(raw).split(/[\s,]+/);
  const result = [];
  const seen = new Set();
  for (const item of items) {
    const value = String(item ?? '').trim();
    if (!value) continue;
    let ip = value;
    let prefix = null;
    if (value.includes('/')) {
      const parts = value.split('/');
      if (parts.length !== 2) return null;
      [ip, prefix] = parts;
    }
    const family = isIP(ip);
    if (family === 0) return null;
    if (prefix !== null) {
      if (!/^\d{1,3}$/.test(prefix)) return null;
      const bits = Number(prefix);
      if (bits < 0 || bits > (family === 4 ? 32 : 128)) return null;
    }
    const normalized = prefix === null ? ip : `${ip}/${Number(prefix)}`;
    const key = normalized.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(normalized);
    }
    if (result.length > 100) return null;
  }
  return result.length ? result.join(',') : null;
}

function splitIpAllowlist(value) {
  return String(value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
}

function normalizeBasicAuthUser(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const user = String(raw).trim();
  if (!/^[A-Za-z0-9._@-]{1,64}$/.test(user)) return null;
  return user;
}

function normalizeBasicAuthPassword(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string' || raw.length > 256 || /[\r\n\0]/.test(raw)) return null;
  return raw;
}

function normalizeTlsMode(raw) {
  return raw === 'dns01' ? 'dns01' : raw === 'alpn' ? 'alpn' : null;
}

function normalizeRouteType(raw) {
  if (raw === undefined || raw === null || raw === '') return 'proxy';
  return raw === 'static' ? 'static' : raw === 'proxy' ? 'proxy' : null;
}

function siteDirName(domain) {
  const safe = normalizeDomain(domain);
  if (!safe) return null;
  const name = safe.startsWith('*.') ? `_wildcard_.${safe.slice(2)}` : safe;
  if (!/^[a-z0-9._-]+$/.test(name) || name.includes('..')) return null;
  return name;
}

function normalizeZipEntryPath(rawPath) {
  let cleaned = String(rawPath ?? '').replace(/\\/g, '/');
  if (!cleaned || cleaned.includes('\0') || /[\x00-\x1f\x7f]/.test(cleaned)) return null;
  if (cleaned.startsWith('/') || /^[A-Za-z]:/.test(cleaned)) return null;
  while (cleaned.startsWith('./')) cleaned = cleaned.slice(2);
  cleaned = cleaned.replace(/\/+$/, '');
  if (!cleaned) return '';
  const parts = cleaned.split('/');
  if (parts.length > 64) return null;
  for (const part of parts) {
    if (!part || part === '.' || part === '..') return null;
  }
  const base = parts[parts.length - 1];
  if (parts[0] === '__MACOSX' || base === '.DS_Store' || base === 'Thumbs.db') return '';
  return parts.join('/');
}

export function extractZipEntries(zipBuffer) {
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error('Файл не является корректным ZIP-архивом');
  }
  if (zipBuffer.length > MAX_ZIP_BYTES) {
    throw new Error(`Размер ZIP-архива превышает предел ${Math.round(MAX_ZIP_BYTES / (1024 * 1024))} МБ`);
  }

  // Поиск End of Central Directory (0x06054b50) с конца буфера
  const minOffset = Math.max(0, zipBuffer.length - 65557);
  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= minOffset; i -= 1) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      const commentLen = zipBuffer.readUInt16LE(i + 20);
      if (i + 22 + commentLen === zipBuffer.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset < 0) throw new Error('Не найден заголовок ZIP-архива (EOCD)');

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error('Архивы формата ZIP64 не поддерживаются; уменьшите размер архива');
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error('Повреждена структура ZIP-архива');
  }

  const rawFiles = [];
  let totalBytes = 0;
  let offset = cdOffset;
  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (offset + 46 > cdOffset + cdSize) throw new Error('Повреждён центральный каталог ZIP');
    if (zipBuffer.readUInt32LE(offset) !== 0x02014b50) throw new Error('Некорректная запись в ZIP-архиве');

    const flags = zipBuffer.readUInt16LE(offset + 8);
    const method = zipBuffer.readUInt16LE(offset + 10);
    const compressedSize = zipBuffer.readUInt32LE(offset + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(offset + 24);
    const nameLen = zipBuffer.readUInt16LE(offset + 28);
    const extraLen = zipBuffer.readUInt16LE(offset + 30);
    const commentLen = zipBuffer.readUInt16LE(offset + 32);
    const extAttr = zipBuffer.readUInt32LE(offset + 38);
    const localHeaderOffset = zipBuffer.readUInt32LE(offset + 42);
    const nameEnd = offset + 46 + nameLen;
    if (nameEnd + extraLen + commentLen > cdOffset + cdSize) throw new Error('Повреждена длина записи ZIP');

    const rawName = zipBuffer.subarray(offset + 46, nameEnd).toString('utf8');
    offset = nameEnd + extraLen + commentLen;

    if (flags & 0x0001) throw new Error('Зашифрованные ZIP-архивы с паролем не поддерживаются');

    const unixMode = (extAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) throw new Error(`Симлинки в ZIP-архиве запрещены: ${rawName}`);

    const isDir = rawName.endsWith('/') || unixMode === 0o040000;
    const safePath = normalizeZipEntryPath(rawName);
    if (safePath === null) throw new Error(`Недопустимый путь файла в ZIP-архиве: ${rawName}`);
    if (!safePath || isDir) continue;

    if (rawFiles.length >= MAX_SITE_FILES) {
      throw new Error(`Слишком много файлов в архиве (максимум ${MAX_SITE_FILES})`);
    }
    if (uncompressedSize > MAX_SITE_UNCOMPRESSED_BYTES || totalBytes + uncompressedSize > MAX_SITE_UNCOMPRESSED_BYTES) {
      throw new Error(`Распакованный размер сайта превышает ${Math.round(MAX_SITE_UNCOMPRESSED_BYTES / (1024 * 1024))} МБ`);
    }

    if (localHeaderOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Повреждён локальный заголовок файла ${safePath}`);
    }
    const localNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBuffer.length) throw new Error(`Неожиданный конец ZIP-архива в файле ${safePath}`);

    const compressed = zipBuffer.subarray(dataStart, dataEnd);
    let data;
    if (method === 0) {
      data = Buffer.from(compressed);
    } else if (method === 8) {
      const remaining = MAX_SITE_UNCOMPRESSED_BYTES - totalBytes;
      try {
        data = inflateRawSync(compressed, { maxOutputLength: remaining });
      } catch {
        throw new Error(`Не удалось распаковать файл ${safePath} (повреждён или превышен лимит размера)`);
      }
    } else {
      throw new Error(`Неподдерживаемый метод сжатия ZIP (${method}) для файла ${safePath}`);
    }

    totalBytes += data.length;
    if (totalBytes > MAX_SITE_UNCOMPRESSED_BYTES) {
      throw new Error(`Распакованный размер сайта превышает ${Math.round(MAX_SITE_UNCOMPRESSED_BYTES / (1024 * 1024))} МБ`);
    }
    rawFiles.push({ path: safePath, data });
  }

  if (rawFiles.length === 0) {
    throw new Error('ZIP-архив не содержит файлов сайта');
  }

  // Автоматически снимаем единую корневую папку (например dist/index.html → index.html)
  const firstSegments = new Set(rawFiles.map((f) => (f.path.includes('/') ? f.path.slice(0, f.path.indexOf('/')) : '')));
  let files = rawFiles;
  if (firstSegments.size === 1) {
    const [onlyRoot] = firstSegments;
    if (onlyRoot) {
      const prefix = `${onlyRoot}/`;
      files = rawFiles.map((f) => ({ path: f.path.slice(prefix.length), data: f.data }));
    }
  }

  // Дедупликация по пути (последняя запись побеждает, как при обычной распаковке)
  const dedup = new Map();
  for (const file of files) {
    dedup.set(file.path, file);
  }
  const finalFiles = [...dedup.values()];
  const finalBytes = finalFiles.reduce((sum, f) => sum + f.data.length, 0);
  return { files: finalFiles, totalBytes: finalBytes };
}

function makeTarHeader(name, size, typeflag = '0', mode = 0o644) {
  const header = Buffer.alloc(512, 0);
  const nameBuf = Buffer.from(name, 'utf8');
  nameBuf.copy(header, 0, 0, Math.min(nameBuf.length, 100));
  header.write(`${mode.toString(8).padStart(7, '0')}\0`, 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  const mtime = Math.floor(Date.now() / 1000);
  header.write(`${mtime.toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write(typeflag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  let checksum = 0;
  for (let i = 0; i < 512; i += 1) checksum += header[i];
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function padTarBlock(buf) {
  const rem = buf.length % 512;
  return rem === 0 ? buf : Buffer.concat([buf, Buffer.alloc(512 - rem, 0)]);
}

function makePaxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  let len = Buffer.byteLength(body, 'utf8') + 1;
  while (true) {
    const candidate = `${len}${body}`;
    const actual = Buffer.byteLength(candidate, 'utf8');
    if (actual === len) return Buffer.from(candidate, 'utf8');
    len = actual;
  }
}

export function buildTarGz(files) {
  const chunks = [];
  let paxIndex = 0;
  for (const file of files) {
    const pathBuf = Buffer.from(file.path, 'utf8');
    const needsPax = pathBuf.length > 99 || /[^\x20-\x7e]/.test(file.path);
    if (needsPax) {
      paxIndex += 1;
      const paxPayload = makePaxRecord('path', file.path);
      chunks.push(makeTarHeader(`PaxHeaders/${paxIndex}`, paxPayload.length, 'x', 0o644));
      chunks.push(padTarBlock(paxPayload));
    }
    const shortName = needsPax ? `f_${paxIndex}` : file.path;
    chunks.push(makeTarHeader(shortName, file.data.length, '0', 0o644));
    if (file.data.length > 0) chunks.push(padTarBlock(file.data));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(chunks), { level: 6 });
}

function normalizeCfToken(raw) {
  if (raw === undefined || raw === null || raw === '') return '';
  const token = String(raw).trim();
  if (!/^[A-Za-z0-9_-]{20,256}$/.test(token)) return null;
  return token;
}

function safeJsonParse(raw) {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function validPortNumber(value) {
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function buildCaddyfile(instance, routes) {
  const httpPort = instance?.http_port ? Number(instance.http_port) : null;
  const httpsPort = Number(instance?.https_port) || DEFAULT_HTTPS_PORT;
  const email = normalizeEmail(instance?.email);
  const lines = ['{'];
  if (email) lines.push(`    email ${email}`);
  lines.push(`    https_port ${httpsPort}`);
  if (httpPort) lines.push(`    http_port ${httpPort}`);
  if (!httpPort) lines.push('    auto_https disable_redirects');
  lines.push('}', '');

  for (const route of routes) {
    if (!route.enabled) continue;
    const domain = normalizeDomain(route.domain);
    const routeType = normalizeRouteType(route.route_type) || 'proxy';
    if (!domain) continue;
    let upstream = null;
    let dirName = null;
    if (routeType === 'static') {
      dirName = siteDirName(domain);
      if (!dirName) continue;
    } else {
      upstream = normalizeUpstream(route.upstream);
      if (!upstream) continue;
    }
    lines.push(`${domain} {`);
    if (route.tls_mode === 'dns01') {
      lines.push(`    tls /certs/${domain}/fullchain.pem /certs/${domain}/privkey.pem`);
    }
    const allowlist = splitIpAllowlist(route.ip_allowlist);
    if (allowlist.length > 0) {
      lines.push(`    @blocked not remote_ip ${allowlist.join(' ')}`);
      lines.push('    respond @blocked "Forbidden" 403');
    }
    if (route.basic_auth_user && route.basic_auth_hash) {
      lines.push('    basic_auth {');
      lines.push(`        ${route.basic_auth_user} ${route.basic_auth_hash}`);
      lines.push('    }');
    }
    lines.push('    encode zstd gzip');
    lines.push('    header {');
    lines.push('        -Server');
    lines.push('        Strict-Transport-Security "max-age=31536000; includeSubDomains"');
    lines.push('        X-Content-Type-Options "nosniff"');
    lines.push('        X-Frame-Options "DENY"');
    lines.push('        Referrer-Policy "strict-origin-when-cross-origin"');
    lines.push('    }');
    if (routeType === 'static') {
      lines.push(`    root * /sites/${dirName}`);
      if (route.spa_mode) {
        lines.push('    try_files {path} /index.html');
      } else {
        lines.push('    handle_errors {');
        lines.push('        @404 expression {err.status_code} == 404');
        lines.push('        handle @404 {');
        lines.push('            @has404 file /404.html');
        lines.push('            handle @has404 {');
        lines.push('                rewrite * /404.html');
        lines.push('                file_server');
        lines.push('            }');
        lines.push('        }');
        lines.push('    }');
      }
      lines.push('    file_server');
    } else if (/^https:\/\/(127\.0\.0\.1|localhost|\[::1\]):/i.test(upstream)) {
      lines.push(`    reverse_proxy ${upstream} {`);
      lines.push('        transport http {');
      if (!domain.startsWith('*.')) {
        lines.push(`            tls_server_name ${domain}`);
      }
      lines.push('            tls_insecure_skip_verify');
      lines.push('        }');
      lines.push('    }');
    } else {
      lines.push(`    reverse_proxy ${upstream}`);
    }
    lines.push('}', '');
  }
  return lines.join('\n');
}

function parseBlock(output, startMarker, endMarker) {
  const start = output.indexOf(startMarker);
  const end = output.indexOf(endMarker, start + startMarker.length);
  if (start < 0 || end < 0) return null;
  const values = new Map();
  for (const line of output.slice(start + startMarker.length, end).trim().split(/\r?\n/)) {
    const sep = line.indexOf('=');
    if (sep > 0) values.set(line.slice(0, sep), line.slice(sep + 1));
  }
  return values;
}

function extractCertificateBundle(bundle) {
  const certPem = bundle?.certPem ?? bundle?.cert_pem ?? bundle?.certificatePem ?? bundle?.certificate ?? bundle?.fullchainPem ?? bundle?.fullchain;
  const keyPem = bundle?.keyPem ?? bundle?.key_pem ?? bundle?.privateKeyPem ?? bundle?.privateKey ?? bundle?.privkeyPem ?? bundle?.privkey;
  const rawExpiry = bundle?.expiresAt ?? bundle?.expires_at ?? bundle?.notAfter ?? bundle?.not_after ?? null;
  if (typeof certPem !== 'string' || !certPem.includes('-----BEGIN CERTIFICATE-----')) {
    throw new Error('ctx.tls.issueDns01Cert не вернул PEM-сертификат');
  }
  if (typeof keyPem !== 'string' || !keyPem.includes('PRIVATE KEY-----')) {
    throw new Error('ctx.tls.issueDns01Cert не вернул PEM-ключ сертификата');
  }
  let expiresAt = null;
  const parsed = Date.parse(rawExpiry || '');
  if (Number.isFinite(parsed)) expiresAt = new Date(parsed).toISOString();
  return { certPem, keyPem, expiresAt };
}

function routeRow(row) {
  return {
    id: row.id,
    server_id: row.server_id,
    domain: row.domain,
    route_type: row.route_type === 'static' ? 'static' : 'proxy',
    upstream: row.upstream || '',
    spa_mode: Boolean(row.spa_mode),
    site_files_count: Number(row.site_files_count || 0),
    site_size_bytes: Number(row.site_size_bytes || 0),
    site_updated_at: row.site_updated_at || null,
    tls_mode: row.tls_mode,
    basic_auth_user: row.basic_auth_user || null,
    has_basic_auth: Boolean(row.basic_auth_user && row.basic_auth_hash),
    ip_allowlist: splitIpAllowlist(row.ip_allowlist),
    cert_expires_at: row.cert_expires_at || null,
    enabled: Boolean(row.enabled),
    created_at: row.created_at,
  };
}

function tableExists(db, table) {
  try {
    return Boolean(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
  } catch {
    return false;
  }
}

function addDetectedService(map, { id, name, port, source, scheme = 'http' }) {
  const validPort = validPortNumber(port);
  if (!validPort) return;
  const proto = scheme === 'https' ? 'https' : 'http';
  const upstream = `${proto}://127.0.0.1:${validPort}`;
  const key = `${id}:${upstream}`;
  if (map.has(key)) return;
  map.set(key, {
    id,
    name,
    label: `${name} (${proto}://127.0.0.1:${validPort})`,
    upstream,
    port: validPort,
    source,
  });
}

function collectConfigPorts(value, output = new Set()) {
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === 'string') {
        const match = item.match(/^(?:\d{1,3}\.){3}\d{1,3}:(\d{1,5}):\d{1,5}(?:\/tcp)?$/) || item.match(/^(\d{1,5}):\d{1,5}(?:\/tcp)?$/);
        if (match) {
          const port = validPortNumber(match[1]);
          if (port) output.add(port);
        }
      } else if (item && typeof item === 'object') {
        const port = validPortNumber(item.host ?? item.host_port ?? item.hostPort ?? item.published);
        if (port) output.add(port);
        collectConfigPorts(item, output);
      }
    }
    return output;
  }
  if (!value || typeof value !== 'object') return output;
  for (const [key, item] of Object.entries(value)) {
    if (['port', 'host_port', 'hostPort', 'web_port', 'admin_port', 'listen_port'].includes(key)) {
      const port = validPortNumber(item);
      if (port) output.add(port);
    }
    if (item && typeof item === 'object') collectConfigPorts(item, output);
  }
  return output;
}

function prettifyPluginId(id) {
  return String(id || 'service').split(/[-_]/).filter(Boolean).map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ') || 'Service';
}

function readStalwartForServer(db, serverId) {
  if (!tableExists(db, 'plugin_stalwart_instances')) return null;
  let row = null;
  try {
    row = db.prepare('SELECT mail_domain, mail_host, admin_port, webmail_enabled, webmail_port, behind_caddy FROM plugin_stalwart_instances WHERE server_id = ?').get(serverId);
  } catch {
    try {
      row = db.prepare('SELECT mail_domain, mail_host, admin_port, webmail_enabled, webmail_port FROM plugin_stalwart_instances WHERE server_id = ?').get(serverId);
    } catch {
      return null;
    }
  }
  if (!row) return null;
  const mailHost = normalizeDomain(row.mail_host || (row.mail_domain ? `mail.${row.mail_domain}` : ''));
  const adminPort = validPortNumber(row.admin_port);
  return {
    mail_domain: row.mail_domain || '',
    mail_host: mailHost || '',
    admin_port: adminPort,
    webmail_enabled: Boolean(row.webmail_enabled),
    webmail_port: validPortNumber(row.webmail_port),
    behind_caddy: Boolean(row.behind_caddy),
  };
}

function detectedServices(db, serverId, inventory) {
  const services = new Map();
  const providers = new Set(inventory?.providers ?? []);
  for (const endpoint of inventory?.services ?? []) addDetectedService(services, endpoint);
  // Older providers remain readable until their own catalog update.
  const knownDocker = {
    privatebin: ['PrivateBin', 8088],
    librespeed: ['LibreSpeed', 8089],
  };

  if (tableExists(db, 'server_plugin_instances')) {
    let rows = [];
    try {
      rows = db.prepare('SELECT * FROM server_plugin_instances WHERE server_id = ?').all(serverId);
    } catch {
      rows = [];
    }
    for (const row of rows) {
      const pluginId = String(row.plugin_id ?? row.plugin ?? '').trim();
      if (!pluginId || pluginId === 'caddy-manager' || providers.has(pluginId)) continue;
      // Only a successful deployment commits published_port. Failed replacements keep the old port.
      const published = validPortNumber(row.published_port);
      const known = knownDocker[pluginId];
      const name = known?.[0] || prettifyPluginId(pluginId);
      if (published) {
        addDetectedService(services, { id: pluginId, name, port: published, source: 'docker' });
        continue;
      }
      if (row.status === 'error') continue;
      const config = safeJsonParse(row.config_json ?? row.config ?? null) || {};
      const ports = collectConfigPorts(config);
      for (const key of ['port', 'host_port', 'hostPort', 'web_port']) {
        const port = validPortNumber(row[key]);
        if (port) ports.add(port);
      }
      if (known) {
        ports.delete(8080);
        if (!ports.size) ports.add(known[1]);
      }
      for (const port of ports) {
        addDetectedService(services, { id: pluginId, name, port, source: 'docker' });
      }
    }
  }

  if (!providers.has('adguard-home') && tableExists(db, 'plugin_adguard_instances')) {
    try {
      const row = db.prepare('SELECT web_port FROM plugin_adguard_instances WHERE server_id = ?').get(serverId);
      addDetectedService(services, { id: 'adguard-home', name: 'AdGuard Home', port: row?.web_port, source: 'runtime' });
    } catch {
    }
  }
  if (!providers.has('midnight-protocol') && tableExists(db, 'plugin_midnight_instances')) {
    try {
      const row = db.prepare('SELECT web_port FROM plugin_midnight_instances WHERE server_id = ?').get(serverId);
      addDetectedService(services, { id: 'midnight-protocol', name: 'Midnight Protocol', port: row?.web_port, source: 'runtime' });
    } catch {
    }
  }
  const stalwart = providers.has('stalwart-mail') ? null : readStalwartForServer(db, serverId);
  if (stalwart) {
    addDetectedService(services, {
      id: 'stalwart-admin',
      name: stalwart.mail_host ? `Stalwart (${stalwart.mail_host})` : 'Stalwart Admin',
      port: stalwart.behind_caddy ? 8443 : stalwart.admin_port,
      scheme: stalwart.behind_caddy ? 'https' : 'http',
      source: 'runtime',
    });
    if (stalwart.webmail_enabled) {
      addDetectedService(services, { id: 'stalwart-webmail', name: 'SnappyMail', port: stalwart.webmail_port, source: 'runtime' });
    }
  }
  return [...services.values()].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
}

async function resolveHostAddresses(host) {
  const direct = isIP(host);
  if (direct !== 0) return [host];
  const result = new Set();
  try {
    for (const ip of await resolve4(host)) result.add(ip);
  } catch {
  }
  try {
    for (const ip of await resolve6(host)) result.add(ip);
  } catch {
  }
  return [...result];
}

export function register(ctx) {
  const { router, db, transaction, asyncHandler, HttpError, parseId, ssh, events, live, encryptSecret, decryptSecret } = ctx;
  const deletingNodes = new Set();

  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_caddy_instances (
      server_id INTEGER PRIMARY KEY,
      https_port INTEGER NOT NULL DEFAULT 443,
      http_port INTEGER,
      tls_mode TEXT NOT NULL DEFAULT 'alpn',
      email TEXT,
      installed_at TEXT NOT NULL
    )
  `);
  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_caddy_routes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      server_id INTEGER NOT NULL,
      domain TEXT NOT NULL,
      upstream TEXT NOT NULL,
      tls_mode TEXT NOT NULL DEFAULT 'alpn',
      basic_auth_user TEXT,
      basic_auth_hash TEXT,
      ip_allowlist TEXT,
      cert_expires_at TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      UNIQUE(server_id, domain)
    )
  `);
  db.exec('CREATE INDEX IF NOT EXISTS plugin_caddy_routes_server_idx ON plugin_caddy_routes(server_id)');
  db.exec(`
    CREATE TABLE IF NOT EXISTS plugin_caddy_route_secrets (
      route_id INTEGER PRIMARY KEY,
      cf_token_enc TEXT,
      updated_at TEXT
    )
  `);

  const routeColumns = new Set(db.prepare('PRAGMA table_info(plugin_caddy_routes)').all().map((col) => col.name));
  for (const [col, def] of [
    ['route_type', "TEXT NOT NULL DEFAULT 'proxy'"],
    ['spa_mode', 'INTEGER NOT NULL DEFAULT 0'],
    ['site_files_count', 'INTEGER NOT NULL DEFAULT 0'],
    ['site_size_bytes', 'INTEGER NOT NULL DEFAULT 0'],
    ['site_updated_at', 'TEXT'],
  ]) {
    if (!routeColumns.has(col)) {
      db.exec(`ALTER TABLE plugin_caddy_routes ADD COLUMN ${col} ${def}`);
    }
  }

  const uploadSessions = new Map();
  function pruneUploadSessions() {
    const now = Date.now();
    for (const [key, session] of uploadSessions.entries()) {
      if (now - session.updatedAt > UPLOAD_SESSION_TTL_MS) uploadSessions.delete(key);
    }
  }

  const inTransaction = (fn) => (typeof transaction === 'function' ? transaction(fn) : fn());

  function readInstance(serverId) {
    return db.prepare('SELECT server_id, https_port, http_port, tls_mode, email, installed_at FROM plugin_caddy_instances WHERE server_id = ?').get(serverId);
  }

  function writeInstance(serverId, { httpsPort, httpPort, email }) {
    const previous = readInstance(serverId);
    if (previous) {
      db.prepare('UPDATE plugin_caddy_instances SET https_port = ?, http_port = ?, email = ? WHERE server_id = ?')
        .run(httpsPort, httpPort, email, serverId);
    } else {
      db.prepare("INSERT INTO plugin_caddy_instances (server_id, https_port, http_port, tls_mode, email, installed_at) VALUES (?, ?, ?, 'alpn', ?, datetime('now'))")
        .run(serverId, httpsPort, httpPort, email);
    }
    return !previous || previous.https_port !== httpsPort || previous.http_port !== httpPort || previous.email !== email;
  }

  function deleteInstanceAndRoutes(serverId) {
    inTransaction(() => {
      db.prepare('DELETE FROM plugin_caddy_route_secrets WHERE route_id IN (SELECT id FROM plugin_caddy_routes WHERE server_id = ?)').run(serverId);
      db.prepare('DELETE FROM plugin_caddy_routes WHERE server_id = ?').run(serverId);
      db.prepare('DELETE FROM plugin_caddy_instances WHERE server_id = ?').run(serverId);
    });
  }

  function saveRouteCfToken(routeId, token) {
    if (!token || typeof encryptSecret !== 'function') {
      db.prepare('DELETE FROM plugin_caddy_route_secrets WHERE route_id = ?').run(routeId);
      return;
    }
    db.prepare(`
      INSERT INTO plugin_caddy_route_secrets (route_id, cf_token_enc, updated_at)
      VALUES (?, ?, datetime('now'))
      ON CONFLICT(route_id) DO UPDATE SET cf_token_enc = excluded.cf_token_enc, updated_at = datetime('now')
    `).run(routeId, encryptSecret(token));
  }

  function readRouteCfToken(routeId) {
    if (typeof decryptSecret !== 'function') return '';
    try {
      const row = db.prepare('SELECT cf_token_enc FROM plugin_caddy_route_secrets WHERE route_id = ?').get(routeId);
      return row?.cf_token_enc ? String(decryptSecret(row.cf_token_enc) || '') : '';
    } catch {
      return '';
    }
  }

  function deleteRouteCfToken(routeId) {
    try {
      db.prepare('DELETE FROM plugin_caddy_route_secrets WHERE route_id = ?').run(routeId);
    } catch {
    }
  }

  function restoreRouteCfToken(routeId, encryptedToken) {
    try {
      if (!encryptedToken) {
        db.prepare('DELETE FROM plugin_caddy_route_secrets WHERE route_id = ?').run(routeId);
      } else {
        db.prepare(`
          INSERT INTO plugin_caddy_route_secrets (route_id, cf_token_enc, updated_at)
          VALUES (?, ?, datetime('now'))
          ON CONFLICT(route_id) DO UPDATE SET cf_token_enc = excluded.cf_token_enc, updated_at = datetime('now')
        `).run(routeId, encryptedToken);
      }
    } catch {
    }
  }

  function listRoutes(serverId, includeSecrets = false) {
    const rows = db.prepare(`
      SELECT id, server_id, domain, route_type, upstream, spa_mode, site_files_count, site_size_bytes, site_updated_at,
             tls_mode, basic_auth_user, basic_auth_hash, ip_allowlist, cert_expires_at, enabled, created_at
      FROM plugin_caddy_routes
      WHERE server_id = ?
      ORDER BY domain ASC
    `).all(serverId);
    return includeSecrets ? rows : rows.map(routeRow);
  }

  function readRoute(serverId, routeId, includeSecrets = false) {
    const row = db.prepare(`
      SELECT id, server_id, domain, route_type, upstream, spa_mode, site_files_count, site_size_bytes, site_updated_at,
             tls_mode, basic_auth_user, basic_auth_hash, ip_allowlist, cert_expires_at, enabled, created_at
      FROM plugin_caddy_routes WHERE server_id = ? AND id = ?
    `).get(serverId, routeId);
    if (!row) return null;
    return includeSecrets ? row : routeRow(row);
  }

  function loadServer(serverId) {
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
    if (!server) throw new HttpError(404, `Сервер #${serverId} не найден`);
    if (server.remote_panel_id) throw new HttpError(400, 'Это нода партнёра: у неё нет SSH-доступа');
    return server;
  }

  function ensureNotMigrating() {
    if (ctx.migration?.isBackgroundPaused?.()) {
      throw new HttpError(423, 'Операции с нодами приостановлены на время переноса панели');
    }
  }

  function ensureNodeNotDeleting(serverId) {
    if (deletingNodes.has(serverId)) throw new HttpError(409, 'Нода удаляется из панели');
  }

  function logEvent(level, type, message, serverId) {
    try {
      events.log(level, type, message, { kind: 'server', id: serverId });
    } catch {
    }
  }

  function assertPortsFree(server, httpsPort, httpPort, existing = null) {
    if (typeof ctx.getUsedPorts !== 'function') return;
    const used = ctx.getUsedPorts(server);
    const desired = [httpsPort, ...(httpPort ? [httpPort] : [])];
    const own = new Set(existing ? [existing.https_port, existing.http_port].filter(Boolean) : []);
    const conflicts = desired.filter((port) => used?.has?.(port) && !own.has(port));
    if (conflicts.length > 0) {
      throw new HttpError(409, `Порты Caddy на ноде уже заняты другими сервисами: ${conflicts.join(', ')}`);
    }
  }

  // Только явный null означает, что для ноды выбран SSH. Ошибка агента
  // не должна повторить операцию другим транспортом.
  async function worker(server, operation, payload) {
    if (!ctx.agent?.run) return null;
    const result = await ctx.agent.run(server, operation, payload);
    if (result !== null && result?.code !== 0) throw new HttpError(502, 'Агент не выполнил операцию Caddy');
    return result;
  }

  async function runScript(server, mode, { httpsPort = DEFAULT_HTTPS_PORT, httpPort = null, caddyfile = '', logLines = 160 } = {}) {
    const operation = mode === 'install' ? (readInstance(server.id) ? 'update' : 'install')
      : mode === 'remove' ? 'remove' : ['status', 'logs'].includes(mode) ? 'inspect' : 'apply';
    const result = await worker(server, operation, { mode, httpsPort, httpPort, caddyfile, logLines });
    if (result !== null) return result;
    return runSshScript(server, mode, { httpsPort, httpPort, caddyfile, logLines });
  }

  async function runSshScript(server, mode, { httpsPort, httpPort, caddyfile, logLines }) {
    const credentials = ssh.getCredentials(server);
    const envParts = [
      `CADDY_MODE=${ssh.shellQuote(mode)}`,
      `CADDY_HTTPS_PORT=${ssh.shellQuote(String(httpsPort))}`,
      `CADDY_HTTP_PORT=${ssh.shellQuote(httpPort ? String(httpPort) : '')}`,
      `CADDY_LOG_LINES=${ssh.shellQuote(String(logLines))}`,
    ];
    const encodedConfig = caddyfile ? Buffer.from(caddyfile, 'utf8').toString('base64') : '';
    const input = `${DEPLOY_SCRIPT}\n@@DEMENTIA_CADDYFILE_B64@@\n${encodedConfig}\n`;
    const command = `${ssh.sudo(credentials)}env ${envParts.join(' ')} bash -c 'input=$(cat); script="\${input%%@@DEMENTIA_CADDYFILE_B64@@*}"; CADDYFILE_B64="\${input#*@@DEMENTIA_CADDYFILE_B64@@}"; eval "$script"'`;
    let result;
    try {
      result = await ssh.executeCommand(credentials, command, {
        stdin: input,
        input,
        timeoutMs: mode === 'install' ? 12 * 60 * 1000 : 90 * 1000,
      });
    } catch {
      throw new HttpError(502, `Не удалось подключиться по SSH для операции Caddy (${mode})`);
    }
    if (result.code !== 0) {
      const detail = result.stderr.trim().slice(0, 500) || result.stdout.trim().slice(-500);
      const verb = mode === 'install'
        ? 'установить'
        : mode === 'remove'
          ? 'удалить'
          : mode === 'config'
            ? 'применить конфигурацию'
            : mode === 'restart'
              ? 'перезапустить'
              : mode === 'logs'
                ? 'получить логи'
                : 'проверить';
      throw new HttpError(502, `Не удалось ${verb} Caddy${detail ? `: ${detail}` : ` (код ${result.code})`}`);
    }
    return result;
  }

  async function hashPasswordOnNode(server, password) {
    let result = await worker(server, 'apply', { mode: 'hash', password });
    if (result === null) {
      const credentials = ssh.getCredentials(server);
      const command = `${ssh.sudo(credentials)}docker exec -i ${CONTAINER} caddy hash-password --algorithm bcrypt`;
      try {
        result = await ssh.executeCommand(credentials, command, {
          stdin: `${password}\n`,
          input: `${password}\n`,
          timeoutMs: 30 * 1000,
        });
      } catch {
        throw new HttpError(502, 'Не удалось подключиться к ноде для хэширования пароля Basic Auth');
      }
    }
    const hash = result.stdout.trim().split(/\r?\n/).pop()?.trim() || '';
    if (result.code !== 0 || !/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(hash)) {
      throw new HttpError(502, 'Caddy не вернул корректный bcrypt-хэш пароля');
    }
    return hash;
  }

  function runForServer(serverId, fn) {
    ensureNodeNotDeleting(serverId);
    return ssh.runExclusive(serverId, async () => {
      ensureNodeNotDeleting(serverId);
      ensureNotMigrating();
      const server = loadServer(serverId);
      return fn(server);
    });
  }

  function tlsAvailable() {
    return Boolean(ctx.tls && typeof ctx.tls.issueDns01Cert === 'function' && typeof ctx.tls.deployCertToNode === 'function');
  }

  async function ensureCertAliases(server, domain) {
    const targetDir = `/opt/dementia-caddy/certs/${domain}`;
    const script = [
      `dir=${targetDir}`,
      'cd "$dir" || exit 1',
      'if [ -f cert.pem ] && [ ! -f fullchain.pem ]; then cp -a cert.pem fullchain.pem; fi',
      'if [ -f key.pem ] && [ ! -f privkey.pem ]; then cp -a key.pem privkey.pem; fi',
      'if [ -f certificate.pem ] && [ ! -f fullchain.pem ]; then cp -a certificate.pem fullchain.pem; fi',
      'if [ -f private.pem ] && [ ! -f privkey.pem ]; then cp -a private.pem privkey.pem; fi',
      '[ -s fullchain.pem ] && [ -s privkey.pem ]',
    ].join('; ');
    const credentials = ssh.getCredentials(server);
    const command = `${ssh.sudo(credentials)}sh -c ${ssh.shellQuote(script)}`;
    try {
      const result = await ssh.executeCommand(credentials, command, { timeoutMs: 20 * 1000 });
      if (result.code !== 0) throw new Error('missing cert files');
    } catch {
      throw new HttpError(502, `Сертификат ${domain} развёрнут, но файлы fullchain.pem/privkey.pem не найдены в ${targetDir}`);
    }
  }

  async function issueAndDeployDns01(server, domain, cfToken = '') {
    if (!tlsAvailable()) {
      throw new HttpError(501, 'DNS-01 сертификаты требуют Runtime API ctx.tls (issueDns01Cert/deployCertToNode), который недоступен в этой версии панели');
    }
    let bundle;
    try {
      bundle = extractCertificateBundle(await ctx.tls.issueDns01Cert({ domain, cfToken: cfToken || undefined }));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(error?.statusCode || 502, error?.message || `Не удалось выпустить DNS-01 сертификат для ${domain}`);
    }
    const targetDir = `/opt/dementia-caddy/certs/${domain}`;
    if (await worker(server, 'apply', { mode: 'certificate', domain, certPem: bundle.certPem, keyPem: bundle.keyPem }) !== null) return bundle;
    try {
      await ctx.tls.deployCertToNode(server, targetDir, bundle.certPem, bundle.keyPem);
    } catch (error) {
      throw new HttpError(error?.statusCode || 502, error?.message || `Не удалось развернуть сертификат ${domain} на ноде`);
    }
    await ensureCertAliases(server, domain);
    return bundle;
  }

  async function cleanupUnusedDns01Certificate(serverId, domain) {
    const safeDomain = normalizeDomain(domain);
    if (!safeDomain || safeDomain.includes('/') || safeDomain.includes('..')) return;
    const stillUsed = db.prepare(`
      SELECT id FROM plugin_caddy_routes
      WHERE server_id = ? AND domain = ? AND tls_mode = 'dns01'
      LIMIT 1
    `).get(serverId, safeDomain);
    if (stillUsed) return;

    const targetDir = `/opt/dementia-caddy/certs/${safeDomain}`;
    const cleanup = async () => {
      const server = loadServer(serverId);
      if (await worker(server, 'apply', { mode: 'removeCertificate', domain: safeDomain }) !== null) return;
      const credentials = ssh.getCredentials(server);
      const script = [
        `CERT_DIR=${ssh.shellQuote(targetDir)}`,
        'case "$CERT_DIR" in',
        '  /opt/dementia-caddy/certs/*) ;;',
        '  *) echo "Некорректный путь сертификата" >&2; exit 1 ;;',
        'esac',
        'rm -rf -- "$CERT_DIR"',
      ].join('\n');
      const result = await ssh.executeCommand(credentials, `${ssh.sudo(credentials)}sh -c ${ssh.shellQuote(script)}`, {
        timeoutMs: 30 * 1000,
        maxOutputBytes: 16 * 1024,
      });
      if (result.code !== 0) {
        throw new Error(result.stderr.trim().slice(0, 200) || `код ${result.code}`);
      }
    };

    try {
      if (typeof ssh.runExclusive === 'function') await ssh.runExclusive(serverId, cleanup);
      else await cleanup();
      logEvent('info', 'caddy.dns01_cert_removed', `Удалены файлы DNS-01 сертификата ${safeDomain} на ноде #${serverId}`, serverId);
    } catch (error) {
      logEvent('warning', 'caddy.dns01_cert_cleanup_failed', `Не удалось удалить файлы DNS-01 сертификата ${safeDomain} на ноде #${serverId}: ${error instanceof Error ? error.message : 'неизвестная ошибка'}`, serverId);
    }
  }

  async function deploySiteArchiveToNode(server, domain, tarGzBuffer) {
    const dirName = siteDirName(domain);
    if (!dirName) throw new HttpError(400, 'Некорректное имя каталога сайта');
    // Пакеты меньше лимита WSS. Один сервер удерживает общую очередь
    // на всё время загрузки. Финальная операция проверяет хэш архива.
    if (ctx.agent?.run) {
      const digest = crypto.createHash('sha256').update(tarGzBuffer).digest('hex');
      const chunk = 2 * 1024 * 1024;
      for (let offset = 0; offset < tarGzBuffer.length; offset += chunk) {
        const part = tarGzBuffer.subarray(offset, offset + chunk);
        const final = offset + part.length === tarGzBuffer.length;
        const result = await worker(server, 'apply', {
          mode: 'site', domain, offset, final, digest, content: part.toString('base64'),
        });
        if (result === null) {
          if (offset > 0) throw new HttpError(409, 'Способ управления изменился во время загрузки');
          break;
        }
        if (final) {
          if (!result.stdout.includes(SITE_DEPLOY_OK)) throw new HttpError(502, 'Агент не подтвердил публикацию сайта');
          return;
        }
      }
    }
    const targetDir = `/opt/dementia-caddy/sites/${dirName}`;
    const credentials = ssh.getCredentials(server);
    const script = [
      'set -euo pipefail',
      'umask 022',
      'SITES_ROOT=/opt/dementia-caddy/sites',
      `TARGET_DIR=${ssh.shellQuote(targetDir)}`,
      'case "$TARGET_DIR" in',
      '  /opt/dementia-caddy/sites/*) ;;',
      '  *) echo "Некорректный путь сайта" >&2; exit 1 ;;',
      'esac',
      'mkdir -p "$SITES_ROOT"',
      `STAGE_DIR="$SITES_ROOT/.stage-${dirName}-$$"`,
      `OLD_DIR="$SITES_ROOT/.old-${dirName}-$$"`,
      'rm -rf -- "$STAGE_DIR" "$OLD_DIR"',
      'mkdir -p "$STAGE_DIR"',
      'if ! base64 -d | tar -xzf - -C "$STAGE_DIR"; then',
      '  rm -rf -- "$STAGE_DIR"',
      '  echo "Ошибка распаковки архива сайта на ноде" >&2',
      '  exit 1',
      'fi',
      'chmod -R u=rwX,go=rX "$STAGE_DIR" 2>/dev/null || true',
      'if [ -d "$TARGET_DIR" ]; then mv -f "$TARGET_DIR" "$OLD_DIR"; fi',
      'if ! mv -f "$STAGE_DIR" "$TARGET_DIR"; then',
      '  if [ -d "$OLD_DIR" ]; then mv -f "$OLD_DIR" "$TARGET_DIR" || true; fi',
      '  rm -rf -- "$STAGE_DIR"',
      '  echo "Не удалось заменить каталог сайта" >&2',
      '  exit 1',
      'fi',
      'rm -rf -- "$OLD_DIR"',
      `echo ${ssh.shellQuote(SITE_DEPLOY_OK)}`,
    ].join('\n');
    const b64 = tarGzBuffer.toString('base64');
    let result;
    try {
      result = await ssh.executeCommand(credentials, `${ssh.sudo(credentials)}bash -c ${ssh.shellQuote(script)}`, {
        stdin: b64,
        input: b64,
        timeoutMs: 3 * 60 * 1000,
      });
    } catch {
      throw new HttpError(502, 'Не удалось подключиться к ноде для развёртывания файлов сайта');
    }
    if (result.code !== 0 || !result.stdout.includes(SITE_DEPLOY_OK)) {
      const detail = result.stderr.trim().slice(0, 400) || result.stdout.trim().slice(-400);
      throw new HttpError(502, `Не удалось развернуть файлы сайта на ноде${detail ? `: ${detail}` : ''}`);
    }
  }

  async function renameSiteFilesOnNode(server, oldDomain, newDomain) {
    const oldDirName = siteDirName(oldDomain);
    const newDirName = siteDirName(newDomain);
    if (!oldDirName || !newDirName || oldDirName === newDirName) return;
    const oldDir = `/opt/dementia-caddy/sites/${oldDirName}`;
    const newDir = `/opt/dementia-caddy/sites/${newDirName}`;
    if (await worker(server, 'apply', { mode: 'renameSite', oldDomain, newDomain }) !== null) return;
    const credentials = ssh.getCredentials(server);
    const script = [
      'set -euo pipefail',
      `OLD_DIR=${ssh.shellQuote(oldDir)}`,
      `NEW_DIR=${ssh.shellQuote(newDir)}`,
      'case "$OLD_DIR" in /opt/dementia-caddy/sites/*) ;; *) exit 1 ;; esac',
      'case "$NEW_DIR" in /opt/dementia-caddy/sites/*) ;; *) exit 1 ;; esac',
      'if [ -d "$OLD_DIR" ]; then',
      '  rm -rf -- "$NEW_DIR"',
      '  mv -f "$OLD_DIR" "$NEW_DIR"',
      'fi',
    ].join('\n');
    const result = await ssh.executeCommand(credentials, `${ssh.sudo(credentials)}sh -c ${ssh.shellQuote(script)}`, {
      timeoutMs: 30 * 1000,
      maxOutputBytes: 16 * 1024,
    });
    if (result.code !== 0) {
      throw new HttpError(502, 'Не удалось переименовать каталог статического сайта на ноде');
    }
  }

  async function cleanupUnusedSiteFiles(serverId, domain) {
    const dirName = siteDirName(domain);
    if (!dirName) return;
    const stillUsed = db.prepare(`
      SELECT id FROM plugin_caddy_routes
      WHERE server_id = ? AND route_type = 'static'
    `).all(serverId).some((row) => {
      const r = db.prepare('SELECT domain FROM plugin_caddy_routes WHERE id = ?').get(row.id);
      return r && siteDirName(r.domain) === dirName;
    });
    if (stillUsed) return;
    const targetDir = `/opt/dementia-caddy/sites/${dirName}`;
    const cleanup = async () => {
      const server = loadServer(serverId);
      if (await worker(server, 'apply', { mode: 'removeSite', domain: domain }) !== null) return;
      const credentials = ssh.getCredentials(server);
      const script = [
        `SITE_DIR=${ssh.shellQuote(targetDir)}`,
        'case "$SITE_DIR" in',
        '  /opt/dementia-caddy/sites/*) ;;',
        '  *) echo "Некорректный путь сайта" >&2; exit 1 ;;',
        'esac',
        'rm -rf -- "$SITE_DIR"',
      ].join('\n');
      const result = await ssh.executeCommand(credentials, `${ssh.sudo(credentials)}sh -c ${ssh.shellQuote(script)}`, {
        timeoutMs: 30 * 1000,
        maxOutputBytes: 16 * 1024,
      });
      if (result.code !== 0) {
        throw new Error(result.stderr.trim().slice(0, 200) || `код ${result.code}`);
      }
    };
    try {
      if (typeof ssh.runExclusive === 'function') await ssh.runExclusive(serverId, cleanup);
      else await cleanup();
      logEvent('info', 'caddy.site_removed', `Удалены файлы статического сайта ${domain} на ноде #${serverId}`, serverId);
    } catch (error) {
      logEvent('warning', 'caddy.site_cleanup_failed', `Не удалось удалить файлы сайта ${domain} на ноде #${serverId}: ${error instanceof Error ? error.message : 'неизвестная ошибка'}`, serverId);
    }
  }

  async function regenerateAndReload(server, instance) {
    ensureStalwartMailRoute(server);
    const routes = listRoutes(server.id, true);
    const caddyfile = buildCaddyfile(instance, routes);
    if (Buffer.byteLength(caddyfile, 'utf8') > MAX_CONFIG_BYTES) throw new HttpError(400, 'Слишком много маршрутов: Caddyfile превышает 160 КБ');
    const result = await runScript(server, 'config', {
      httpsPort: instance.https_port,
      httpPort: instance.http_port,
      caddyfile,
    });
    if (!result.stdout.includes(CONFIG_OK)) {
      throw new HttpError(502, 'Скрипт не подтвердил применение конфигурации Caddy');
    }
  }

  function parseStatus(output, server, saved) {
    const values = parseBlock(output, STATUS_START, STATUS_END);
    if (!values) throw new HttpError(502, 'Скрипт не вернул состояние Caddy');
    const container = values.get('container') || 'missing';
    if (!['running', 'stopped', 'missing'].includes(container)) throw new HttpError(502, 'Скрипт вернул некорректное состояние контейнера Caddy');
    const httpsPort = parsePort(values.get('https_port'), saved?.https_port ?? DEFAULT_HTTPS_PORT) ?? DEFAULT_HTTPS_PORT;
    const rawHttpPort = values.get('http_port') || '';
    const httpPort = parsePort(rawHttpPort, saved?.http_port ?? null);
    return {
      status: container === 'missing' ? 'not_installed' : container,
      container,
      https_port: httpsPort,
      http_port: httpPort,
      enable_http: Boolean(httpPort),
      version: values.get('version') || null,
      started_at: values.get('started_at') || null,
      installed_at: saved?.installed_at ?? null,
      routes: listRoutes(server.id),
    };
  }

  async function removeCaddy(serverId, server) {
    const saved = readInstance(serverId);
    if (!saved) throw new HttpError(404, 'Caddy не установлен на этой ноде');
    const result = await runScript(server, 'remove', { httpsPort: saved.https_port, httpPort: saved.http_port });
    if (!result.stdout.includes(REMOVE_OK)) throw new HttpError(502, 'Скрипт не подтвердил удаление Caddy');
    deleteInstanceAndRoutes(serverId);
    logEvent('info', 'caddy.removed', `Caddy удалён с ноды «${server.name}»`, serverId);
  }

  function validateRouteInput(body, existing = null, partial = false) {
    const next = {};
    if (!partial || body.domain !== undefined) {
      const domain = normalizeDomain(body.domain);
      if (!domain) throw new HttpError(400, 'Домен должен быть корректным DNS-именем (например app.example.com); для wildcard используйте *.example.com');
      next.domain = domain;
    }
    if (!partial || body.route_type !== undefined) {
      const routeType = normalizeRouteType(body.route_type ?? existing?.route_type ?? 'proxy');
      if (!routeType) throw new HttpError(400, 'route_type должен быть proxy или static');
      next.route_type = routeType;
    }
    const effectiveRouteType = next.route_type ?? existing?.route_type ?? 'proxy';
    if (effectiveRouteType === 'static') {
      next.upstream = '';
    } else if (!partial || body.upstream !== undefined || (existing?.route_type === 'static' && effectiveRouteType === 'proxy')) {
      const upstream = normalizeUpstream(body.upstream);
      if (!upstream) {
        const parsed = parseUpstreamInput(body.upstream);
        if (parsed && isForbiddenUpstreamHost(parsed.host)) {
          throw new HttpError(400, 'Upstream указывает на служебный metadata/link-local адрес облачного провайдера. Такие адреса запрещены; используйте обычный локальный или внутренний сервис');
        }
        throw new HttpError(400, 'Upstream должен быть host:port или http(s)://host:port без пути, query и учётных данных');
      }
      next.upstream = upstream;
    }
    if (!partial || body.spa_mode !== undefined) {
      if (body.spa_mode !== undefined && typeof body.spa_mode !== 'boolean') {
        throw new HttpError(400, 'Поле spa_mode должно быть логическим (true/false)');
      }
      next.spa_mode = body.spa_mode === undefined ? Boolean(existing?.spa_mode) : body.spa_mode;
    }
    if (!partial || body.tls_mode !== undefined) {
      const tlsMode = normalizeTlsMode(body.tls_mode ?? 'alpn');
      if (!tlsMode) throw new HttpError(400, 'tls_mode должен быть alpn или dns01');
      next.tls_mode = tlsMode;
    }
    const effectiveDomain = next.domain ?? existing?.domain ?? '';
    const effectiveTlsMode = next.tls_mode ?? existing?.tls_mode ?? 'alpn';
    if (effectiveTlsMode === 'alpn' && String(effectiveDomain).startsWith('*.')) {
      throw new HttpError(400, 'Wildcard-домены требуют режим DNS-01: TLS-ALPN-01 не может выпустить wildcard-сертификат');
    }

    const authTouched = body.basic_auth_user !== undefined || body.basic_auth_password !== undefined;
    if (!partial || authTouched) {
      const userRaw = body.basic_auth_user;
      const passRaw = body.basic_auth_password;
      const userProvided = typeof userRaw === 'string' && userRaw.trim() !== '';
      const passProvided = typeof passRaw === 'string' && passRaw !== '';
      if (!userProvided && !passProvided) {
        next.basic_auth_user = null;
        next.basic_auth_password = null;
        next._clear_basic_auth = true;
      } else {
        const effectiveUserRaw = userProvided ? userRaw : existing?.basic_auth_user;
        const user = normalizeBasicAuthUser(effectiveUserRaw);
        if (!user) throw new HttpError(400, 'Логин Basic Auth может содержать только латиницу, цифры и символы . _ @ - (1–64 символа)');
        let password = null;
        if (passProvided) {
          password = normalizeBasicAuthPassword(passRaw);
          if (!password) throw new HttpError(400, 'Пароль Basic Auth не должен содержать переводы строк и NUL');
        } else if (!existing?.basic_auth_hash) {
          throw new HttpError(400, 'Для включения Basic Auth укажите пароль (1–256 символов, без перевода строки)');
        }
        next.basic_auth_user = user;
        next.basic_auth_password = password;
        next._clear_basic_auth = false;
      }
    }

    if (!partial || body.ip_allowlist !== undefined) {
      const allowlist = normalizeIpAllowlist(body.ip_allowlist);
      if (body.ip_allowlist !== undefined && body.ip_allowlist !== null && body.ip_allowlist !== '' && !allowlist) {
        throw new HttpError(400, 'IP allowlist должен содержать только IP или CIDR (не более 100 записей)');
      }
      next.ip_allowlist = allowlist;
    }
    if (!partial || body.enabled !== undefined) {
      if (body.enabled !== undefined && typeof body.enabled !== 'boolean') throw new HttpError(400, 'Поле enabled должно быть логическим (true/false)');
      next.enabled = body.enabled === undefined ? true : body.enabled;
    }
    const cfToken = normalizeCfToken(body.cf_token);
    if (cfToken === null) throw new HttpError(400, 'Cloudflare API token должен содержать только латиницу, цифры, дефис и подчёркивание');
    next.cf_token = cfToken;
    return next;
  }

  function insertRoute(serverId, route, certExpiresAt = null, basicAuthHash = null) {
    const info = db.prepare(`
      INSERT INTO plugin_caddy_routes
        (server_id, domain, route_type, upstream, spa_mode, tls_mode, basic_auth_user, basic_auth_hash, ip_allowlist, cert_expires_at, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
    `).run(
      serverId,
      route.domain,
      route.route_type || 'proxy',
      route.upstream || '',
      route.spa_mode ? 1 : 0,
      route.tls_mode,
      route._clear_basic_auth ? null : (route.basic_auth_user ?? null),
      route._clear_basic_auth ? null : (basicAuthHash ?? null),
      route.ip_allowlist ?? null,
      certExpiresAt ?? null,
      route.enabled ? 1 : 0,
    );
    return Number(info.lastInsertRowid);
  }

  function ensureStalwartMailRoute(server) {
    const stalwart = readStalwartForServer(db, server.id);
    if (!stalwart || !stalwart.mail_host || !stalwart.admin_port) return null;
    const targetUpstream = stalwart.behind_caddy ? 'https://127.0.0.1:8443' : `http://127.0.0.1:${stalwart.admin_port}`;
    const existingRef = readRouteByDomain(server.id, stalwart.mail_host);
    if (existingRef) {
      const existingRoute = readRoute(server.id, existingRef.id);
      const legacyAdminUpstream = `http://127.0.0.1:${stalwart.admin_port}`;
      if (stalwart.behind_caddy && existingRoute?.upstream === legacyAdminUpstream) {
        db.prepare('UPDATE plugin_caddy_routes SET upstream = ? WHERE server_id = ? AND id = ?').run(targetUpstream, server.id, existingRef.id);
        return { route: readRoute(server.id, existingRef.id), created: false, updated: true, mail_host: stalwart.mail_host, routeId: existingRef.id };
      }
      return { route: existingRoute, created: false, updated: false, mail_host: stalwart.mail_host };
    }
    const routeId = insertRoute(server.id, {
      domain: stalwart.mail_host,
      route_type: 'proxy',
      upstream: targetUpstream,
      spa_mode: false,
      tls_mode: 'alpn',
      basic_auth_user: null,
      ip_allowlist: null,
      enabled: true,
    }, null, null);
    return { route: readRoute(server.id, routeId), created: true, updated: false, mail_host: stalwart.mail_host, routeId };
  }

  router.get('/servers', asyncHandler(async (_req, res) => {
    const rows = db.prepare(`
      SELECT s.id, s.name, s.host, s.status,
             i.server_id AS caddy_server_id, i.https_port, i.http_port, i.tls_mode, i.email, i.installed_at
      FROM servers s
      LEFT JOIN plugin_caddy_instances i ON i.server_id = s.id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all();
    res.json({
      tls: { dns01_available: tlsAvailable() },
      servers: rows.map((row) => {
        const installed = row.caddy_server_id !== null && row.caddy_server_id !== undefined;
        const routes = installed ? listRoutes(row.id) : [];
        const st = readStalwartForServer(db, row.id);
        return {
          id: row.id,
          name: row.name,
          host: row.host,
          status: row.status,
          installed,
          https_port: row.https_port ?? DEFAULT_HTTPS_PORT,
          http_port: row.http_port ?? null,
          enable_http: Boolean(row.http_port),
          email: row.email || null,
          installed_at: row.installed_at || null,
          routes,
          detected_services: detectedServices(db, row.id, ctx.getLocalEndpoints?.(row.id)),
          stalwart: st && st.mail_host && st.admin_port
            ? {
                mail_host: st.mail_host,
                admin_port: st.admin_port,
                behind_caddy: st.behind_caddy,
                route_configured: routes.some((r) => r.domain === st.mail_host && r.enabled),
              }
            : null,
        };
      }),
    });
  }));

  router.post('/servers/:id/ensure-stalwart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const instance = readInstance(id);
      if (!instance) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const ensured = ensureStalwartMailRoute(server);
      if (!ensured) throw new HttpError(404, 'Stalwart Mail не найден на этой ноде или не указан mail_host');
      if (ensured.created || ensured.updated) {
        try {
          await regenerateAndReload(server, instance);
        } catch (error) {
          if (ensured.created) {
            db.prepare('DELETE FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').run(id, ensured.routeId);
          }
          throw error;
        }
        logEvent('info', 'caddy.stalwart_route_created', `${ensured.created ? 'Добавлен' : 'Обновлён'} маршрут и выпуск TLS-сертификата для Stalwart (${ensured.mail_host}) на ноде «${server.name}»`, id);
      }
      return { route: ensured.route, created: ensured.created };
    });
    res.json(outcome);
  }));

  router.post('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const requestedPort = req.body?.https_port === undefined ? null : parsePort(req.body?.https_port);
    if (req.body?.https_port !== undefined && !requestedPort) throw new HttpError(400, 'HTTPS-порт должен быть числом от 1 до 65535');
    if (req.body?.enable_http !== undefined && typeof req.body.enable_http !== 'boolean') {
      throw new HttpError(400, 'Поле enable_http должно быть логическим (true/false)');
    }
    if (req.body?.email !== undefined && req.body.email !== null && req.body.email !== '' && !normalizeEmail(req.body.email)) {
      throw new HttpError(400, 'Укажите корректный email для Let\'s Encrypt или оставьте поле пустым');
    }
    const outcome = await runForServer(id, async (server) => {
      const existing = readInstance(id);
      const httpsPort = requestedPort ?? existing?.https_port ?? DEFAULT_HTTPS_PORT;
      const enableHttp = req.body?.enable_http === undefined ? Boolean(existing?.http_port) : req.body.enable_http;
      const httpPort = enableHttp ? DEFAULT_HTTP_PORT : null;
      if (httpPort === httpsPort) throw new HttpError(400, 'HTTP- и HTTPS-порты должны различаться');
      const email = req.body?.email === undefined ? (existing?.email ?? null) : normalizeEmail(req.body.email);
      assertPortsFree(server, httpsPort, httpPort, existing);
      const ensuredStalwart = ensureStalwartMailRoute(server);
      const caddyfile = buildCaddyfile({ https_port: httpsPort, http_port: httpPort, email }, listRoutes(id, true));
      let result;
      try {
        result = await runScript(server, 'install', { httpsPort, httpPort, caddyfile });
        if (!result.stdout.includes(INSTALL_OK)) throw new HttpError(502, 'Скрипт не подтвердил установку Caddy');
      } catch (error) {
        if (ensuredStalwart?.created && ensuredStalwart.routeId) {
          db.prepare('DELETE FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').run(id, ensuredStalwart.routeId);
        }
        throw error;
      }
      if (ensuredStalwart?.created) {
        logEvent('info', 'caddy.stalwart_route_created', `Автоматически добавлен маршрут и выпуск TLS-сертификата для Stalwart (${ensuredStalwart.mail_host}) на ноде «${server.name}»`, id);
      }
      writeInstance(id, { httpsPort, httpPort, email });
      const saved = readInstance(id);
      let status;
      try {
        status = parseStatus((await runScript(server, 'status', { httpsPort, httpPort })).stdout, server, saved);
      } catch {
        status = {
          status: 'running',
          container: 'running',
          https_port: httpsPort,
          http_port: httpPort,
          enable_http: Boolean(httpPort),
          version: null,
          started_at: null,
          installed_at: saved?.installed_at ?? null,
          routes: listRoutes(id),
        };
      }
      logEvent('info', 'caddy.installed', `Caddy установлен на ноде «${server.name}» (HTTPS-порт ${httpsPort})`, id);
      return status;
    });
    live.notify(['servers']);
    res.json(outcome);
  }));

  router.delete('/servers/:id', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    await runForServer(id, async (server) => {
      await removeCaddy(id, server);
    });
    live.notify(['servers']);
    res.json({ success: true });
  }));

  router.get('/servers/:id/status', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const status = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (saved) {
        const reconciled = ensureStalwartMailRoute(server);
        if (reconciled?.created || reconciled?.updated) {
          try {
            await regenerateAndReload(server, saved);
            logEvent('info', 'caddy.stalwart_route_created', `Автоматически ${reconciled.created ? 'добавлен' : 'обновлён'} маршрут Stalwart (${reconciled.mail_host}) на ноде «${server.name}»`, id);
          } catch {
            // Не ломаем проверку статуса, если перезагрузка временно не удалась
          }
        }
      }
      const result = await runScript(server, 'status', {
        httpsPort: saved?.https_port ?? DEFAULT_HTTPS_PORT,
        httpPort: saved?.http_port ?? null,
      });
      return parseStatus(result.stdout, server, saved);
    });
    res.json(status);
  }));

  router.post('/servers/:id/restart', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const outcome = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const result = await runScript(server, 'restart', { httpsPort: saved.https_port, httpPort: saved.http_port });
      if (!result.stdout.includes(RESTART_OK)) throw new HttpError(502, 'Скрипт не подтвердил перезапуск Caddy');
      logEvent('info', 'caddy.restarted', `Caddy перезапущен на ноде «${server.name}»`, id);
      const statusResult = await runScript(server, 'status', { httpsPort: saved.https_port, httpPort: saved.http_port });
      return parseStatus(statusResult.stdout, server, saved);
    });
    res.json(outcome);
  }));

  router.get('/servers/:id/logs', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const logs = await runForServer(id, async (server) => {
      const saved = readInstance(id);
      if (!saved) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const result = await runScript(server, 'logs', { httpsPort: saved.https_port, httpPort: saved.http_port, logLines: 200 });
      return result.stdout.slice(-200000);
    });
    res.json({ logs });
  }));

  router.post('/servers/:id/routes', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const input = validateRouteInput(req.body || {});
    const outcome = await runForServer(id, async (server) => {
      const instance = readInstance(id);
      if (!instance) throw new HttpError(404, 'Сначала установите Caddy на этой ноде');
      if (readRouteByDomain(id, input.domain)) throw new HttpError(409, `Маршрут для домена ${input.domain} уже существует`);
      const basicAuthHash = input._clear_basic_auth ? null : input.basic_auth_password ? await hashPasswordOnNode(server, input.basic_auth_password) : null;
      let certExpiresAt = null;
      if (input.tls_mode === 'dns01') {
        certExpiresAt = (await issueAndDeployDns01(server, input.domain, input.cf_token)).expiresAt;
      }
      const routeId = insertRoute(id, input, certExpiresAt, basicAuthHash);
      saveRouteCfToken(routeId, input.tls_mode === 'dns01' ? input.cf_token : '');
      try {
        await regenerateAndReload(server, instance);
      } catch (error) {
        deleteRouteCfToken(routeId);
        db.prepare('DELETE FROM plugin_caddy_routes WHERE id = ?').run(routeId);
        throw error;
      }
      const created = readRoute(id, routeId);
      const targetDesc = input.route_type === 'static' ? 'статический сайт' : input.upstream;
      logEvent('info', 'caddy.route_added', `Добавлен маршрут ${input.domain} → ${targetDesc} на ноде «${server.name}»`, id);
      return created;
    });
    res.status(201).json(outcome);
  }));

  function readRouteByDomain(serverId, domain) {
    return db.prepare('SELECT id FROM plugin_caddy_routes WHERE server_id = ? AND domain = ?').get(serverId, domain);
  }

  router.put('/servers/:id/routes/:routeId', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const routeId = parseId(req.params.routeId);
    let cleanupDomain = null;
    let cleanupSiteDomain = null;
    const outcome = await runForServer(id, async (server) => {
      const instance = readInstance(id);
      if (!instance) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const previous = db.prepare('SELECT * FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').get(id, routeId);
      if (!previous) throw new HttpError(404, 'Маршрут не найден');
      const previousSecret = db.prepare('SELECT cf_token_enc FROM plugin_caddy_route_secrets WHERE route_id = ?').get(routeId)?.cf_token_enc ?? null;
      const patch = validateRouteInput(req.body || {}, previous, true);
      const nextDomain = patch.domain ?? previous.domain;
      const nextRouteType = patch.route_type ?? previous.route_type ?? 'proxy';
      const nextSpaMode = patch.spa_mode !== undefined ? patch.spa_mode : Boolean(previous.spa_mode);
      const duplicate = readRouteByDomain(id, nextDomain);
      if (duplicate && duplicate.id !== routeId) throw new HttpError(409, `Маршрут для домена ${nextDomain} уже существует`);

      let certExpiresAt = previous.cert_expires_at;
      const nextTlsMode = patch.tls_mode ?? previous.tls_mode;
      const certificateNeeded = nextTlsMode === 'dns01' && (nextTlsMode !== previous.tls_mode || nextDomain !== previous.domain || !certExpiresAt || req.body?.cf_token);
      if (certificateNeeded) {
        const effectiveCfToken = patch.cf_token || readRouteCfToken(routeId);
        certExpiresAt = (await issueAndDeployDns01(server, nextDomain, effectiveCfToken)).expiresAt;
      }
      if (nextTlsMode === 'alpn') certExpiresAt = null;

      let nextHash = previous.basic_auth_hash;
      let nextUser = previous.basic_auth_user;
      if (patch._clear_basic_auth === true) {
        nextHash = null;
        nextUser = null;
      } else if (patch.basic_auth_user !== undefined || patch.basic_auth_password) {
        nextUser = patch.basic_auth_user !== undefined ? patch.basic_auth_user : previous.basic_auth_user;
        if (patch.basic_auth_password) nextHash = await hashPasswordOnNode(server, patch.basic_auth_password);
      }

      const prevRouteType = previous.route_type === 'static' ? 'static' : 'proxy';
      const renamedSite = prevRouteType === 'static' && nextRouteType === 'static' && nextDomain !== previous.domain;
      if (renamedSite) {
        await renameSiteFilesOnNode(server, previous.domain, nextDomain);
      }

      const resetSiteMeta = nextRouteType !== 'static';
      db.prepare(`
        UPDATE plugin_caddy_routes
        SET domain = ?, route_type = ?, upstream = ?, spa_mode = ?, tls_mode = ?, basic_auth_user = ?, basic_auth_hash = ?, ip_allowlist = ?, cert_expires_at = ?, enabled = ?,
            site_files_count = ?, site_size_bytes = ?, site_updated_at = ?
        WHERE server_id = ? AND id = ?
      `).run(
        nextDomain,
        nextRouteType,
        nextRouteType === 'static' ? '' : (patch.upstream ?? previous.upstream),
        nextRouteType === 'static' && nextSpaMode ? 1 : 0,
        nextTlsMode,
        nextUser,
        nextHash,
        patch.ip_allowlist !== undefined ? patch.ip_allowlist : previous.ip_allowlist,
        certExpiresAt,
        (patch.enabled !== undefined ? patch.enabled : Boolean(previous.enabled)) ? 1 : 0,
        resetSiteMeta ? 0 : (previous.site_files_count || 0),
        resetSiteMeta ? 0 : (previous.site_size_bytes || 0),
        resetSiteMeta ? null : (previous.site_updated_at || null),
        id,
        routeId,
      );
      if (nextTlsMode === 'alpn') deleteRouteCfToken(routeId);
      else if (patch.cf_token) saveRouteCfToken(routeId, patch.cf_token);
      try {
        await regenerateAndReload(server, instance);
      } catch (error) {
        db.prepare(`
          UPDATE plugin_caddy_routes
          SET domain = ?, route_type = ?, upstream = ?, spa_mode = ?, tls_mode = ?, basic_auth_user = ?, basic_auth_hash = ?, ip_allowlist = ?, cert_expires_at = ?, enabled = ?,
              site_files_count = ?, site_size_bytes = ?, site_updated_at = ?
          WHERE server_id = ? AND id = ?
        `).run(
          previous.domain, previous.route_type || 'proxy', previous.upstream, previous.spa_mode || 0, previous.tls_mode,
          previous.basic_auth_user, previous.basic_auth_hash, previous.ip_allowlist, previous.cert_expires_at, previous.enabled,
          previous.site_files_count || 0, previous.site_size_bytes || 0, previous.site_updated_at || null,
          id, routeId,
        );
        restoreRouteCfToken(routeId, previousSecret);
        if (renamedSite) {
          try { await renameSiteFilesOnNode(server, nextDomain, previous.domain); } catch {}
        }
        try {
          await regenerateAndReload(server, instance);
        } catch {
        }
        throw error;
      }
      if (previous.tls_mode === 'dns01' && (nextTlsMode === 'alpn' || nextDomain !== previous.domain)) {
        cleanupDomain = previous.domain;
      }
      if (prevRouteType === 'static' && nextRouteType !== 'static') {
        cleanupSiteDomain = previous.domain;
      }
      logEvent('info', 'caddy.route_updated', `Обновлён маршрут ${nextDomain} на ноде «${server.name}»`, id);
      return readRoute(id, routeId);
    });
    if (cleanupDomain) await cleanupUnusedDns01Certificate(id, cleanupDomain);
    if (cleanupSiteDomain) await cleanupUnusedSiteFiles(id, cleanupSiteDomain);
    res.json(outcome);
  }));

  router.delete('/servers/:id/routes/:routeId', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const routeId = parseId(req.params.routeId);
    let cleanupDomain = null;
    let cleanupSiteDomain = null;
    await runForServer(id, async (server) => {
      const instance = readInstance(id);
      if (!instance) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const previous = db.prepare('SELECT * FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').get(id, routeId);
      if (!previous) throw new HttpError(404, 'Маршрут не найден');
      const previousSecret = db.prepare('SELECT cf_token_enc FROM plugin_caddy_route_secrets WHERE route_id = ?').get(routeId)?.cf_token_enc ?? null;
      deleteRouteCfToken(routeId);
      db.prepare('DELETE FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').run(id, routeId);
      try {
        await regenerateAndReload(server, instance);
      } catch (error) {
        db.prepare(`
          INSERT INTO plugin_caddy_routes
            (id, server_id, domain, route_type, upstream, spa_mode, site_files_count, site_size_bytes, site_updated_at, tls_mode, basic_auth_user, basic_auth_hash, ip_allowlist, cert_expires_at, enabled, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          previous.id, id, previous.domain, previous.route_type || 'proxy', previous.upstream, previous.spa_mode || 0,
          previous.site_files_count || 0, previous.site_size_bytes || 0, previous.site_updated_at || null,
          previous.tls_mode, previous.basic_auth_user, previous.basic_auth_hash, previous.ip_allowlist, previous.cert_expires_at, previous.enabled, previous.created_at,
        );
        restoreRouteCfToken(routeId, previousSecret);
        try {
          await regenerateAndReload(server, instance);
        } catch {
        }
        throw error;
      }
      if (previous.tls_mode === 'dns01') cleanupDomain = previous.domain;
      if (previous.route_type === 'static') cleanupSiteDomain = previous.domain;
      logEvent('info', 'caddy.route_deleted', `Удалён маршрут ${previous.domain} на ноде «${server.name}»`, id);
    });
    if (cleanupDomain) await cleanupUnusedDns01Certificate(id, cleanupDomain);
    if (cleanupSiteDomain) await cleanupUnusedSiteFiles(id, cleanupSiteDomain);
    res.json({ success: true });
  }));

  router.post('/servers/:id/routes/:routeId/site/upload', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const routeId = parseId(req.params.routeId);
    pruneUploadSessions();

    const instance = readInstance(id);
    if (!instance) throw new HttpError(404, 'Caddy не установлен на этой ноде');
    const route = db.prepare('SELECT * FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').get(id, routeId);
    if (!route) throw new HttpError(404, 'Маршрут не найден');
    if (route.route_type !== 'static') {
      throw new HttpError(400, 'Загрузка ZIP-архива доступна только для маршрутов типа «Статический сайт»');
    }

    const body = req.body || {};
    const chunkIndex = Number(body.chunk_index ?? 0);
    const totalChunks = Number(body.total_chunks ?? 1);
    const dataB64 = typeof body.data_b64 === 'string' ? body.data_b64.trim() : '';
    if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_UPLOAD_CHUNKS) {
      throw new HttpError(400, `Некорректное число частей архива (от 1 до ${MAX_UPLOAD_CHUNKS})`);
    }
    if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
      throw new HttpError(400, 'Некорректный индекс части архива');
    }
    if (!dataB64 || dataB64.length > MAX_UPLOAD_CHUNK_B64 || !/^[A-Za-z0-9+/=]+$/.test(dataB64)) {
      throw new HttpError(400, 'Некорректные base64-данные части архива');
    }
    const chunkBuf = Buffer.from(dataB64, 'base64');
    if (chunkBuf.length === 0) throw new HttpError(400, 'Пустая часть архива');

    let uploadId = typeof body.upload_id === 'string' ? body.upload_id.trim() : '';
    let session;
    if (chunkIndex === 0) {
      if (uploadSessions.size >= MAX_CONCURRENT_UPLOADS) {
        throw new HttpError(429, 'Слишком много одновременных загрузок сайтов; повторите через минуту');
      }
      uploadId = crypto.randomUUID();
      session = {
        uploadId,
        serverId: id,
        routeId,
        totalChunks,
        chunks: new Array(totalChunks).fill(null),
        receivedCount: 0,
        totalBytes: 0,
        updatedAt: Date.now(),
      };
      uploadSessions.set(uploadId, session);
    } else {
      if (!uploadId) throw new HttpError(400, 'Для продолжения загрузки укажите upload_id');
      session = uploadSessions.get(uploadId);
      if (!session || session.serverId !== id || session.routeId !== routeId || session.totalChunks !== totalChunks) {
        throw new HttpError(404, 'Сессия загрузки не найдена или истекла; начните загрузку заново');
      }
    }

    if (session.chunks[chunkIndex] === null) {
      session.totalBytes += chunkBuf.length;
      if (session.totalBytes > MAX_ZIP_BYTES) {
        uploadSessions.delete(uploadId);
        throw new HttpError(400, `Размер ZIP-архива превышает предел ${Math.round(MAX_ZIP_BYTES / (1024 * 1024))} МБ`);
      }
      session.chunks[chunkIndex] = chunkBuf;
      session.receivedCount += 1;
      session.updatedAt = Date.now();
    }

    if (session.receivedCount < totalChunks) {
      res.json({
        upload_id: uploadId,
        received_chunks: session.receivedCount,
        total_chunks: totalChunks,
        completed: false,
      });
      return;
    }

    uploadSessions.delete(uploadId);
    const zipBuffer = Buffer.concat(session.chunks);
    let extracted;
    try {
      extracted = extractZipEntries(zipBuffer);
    } catch (error) {
      throw new HttpError(400, error instanceof Error ? error.message : 'Не удалось разобрать ZIP-архив');
    }
    const tarGz = buildTarGz(extracted.files);

    const updatedRoute = await runForServer(id, async (server) => {
      const freshInstance = readInstance(id);
      if (!freshInstance) throw new HttpError(404, 'Caddy не установлен на этой ноде');
      const freshRoute = db.prepare('SELECT * FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').get(id, routeId);
      if (!freshRoute || freshRoute.route_type !== 'static') throw new HttpError(404, 'Статический маршрут не найден');

      await deploySiteArchiveToNode(server, freshRoute.domain, tarGz);
      const nowIso = new Date().toISOString();
      db.prepare(`
        UPDATE plugin_caddy_routes
        SET site_files_count = ?, site_size_bytes = ?, site_updated_at = ?
        WHERE server_id = ? AND id = ?
      `).run(extracted.files.length, extracted.totalBytes, nowIso, id, routeId);
      await regenerateAndReload(server, freshInstance);
      logEvent(
        'info',
        'caddy.site_deployed',
        `Развёрнут статический сайт ${freshRoute.domain} (${extracted.files.length} файлов, ${(extracted.totalBytes / (1024 * 1024)).toFixed(2)} МБ) на ноде «${server.name}»`,
        id,
      );
      return readRoute(id, routeId);
    });

    res.json({
      upload_id: uploadId,
      received_chunks: totalChunks,
      total_chunks: totalChunks,
      completed: true,
      route: updatedRoute,
    });
  }));

  router.post('/servers/:id/dns-check', asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const rawDomain = normalizeDomain(req.body?.domain);
    if (!rawDomain) throw new HttpError(400, 'Укажите корректный домен для DNS-проверки');
    const server = loadServer(id);
    const lookupDomain = rawDomain.startsWith('*.') ? rawDomain.slice(2) : rawDomain;
    const domainIps = await resolveHostAddresses(lookupDomain);
    const nodeIps = await resolveHostAddresses(String(server.host || '').trim());
    const nodeSet = new Set(nodeIps);
    const matches = domainIps.filter((ip) => nodeSet.has(ip));
    res.json({
      domain: rawDomain,
      lookup_domain: lookupDomain,
      domain_ips: domainIps,
      node_ips: nodeIps,
      matches,
      ok: matches.length > 0,
      wildcard: rawDomain.startsWith('*.'),
    });
  }));

  function dnsCertificateDue(row) {
    const expiresAt = Date.parse(row?.cert_expires_at || '');
    return !Number.isFinite(expiresAt) || expiresAt - Date.now() < RENEW_BEFORE_MS;
  }

  let renewalRunning = false;

  async function renewRouteCertificate(row) {
    const serverId = Number(row.server_id);
    if (!Number.isInteger(serverId) || serverId <= 0 || deletingNodes.has(serverId)) return;
    await ssh.runExclusive(serverId, async () => {
      if (deletingNodes.has(serverId)) return;
      ensureNotMigrating();
      const server = loadServer(serverId);
      const instance = readInstance(serverId);
      const current = db.prepare('SELECT * FROM plugin_caddy_routes WHERE server_id = ? AND id = ?').get(serverId, row.id);
      if (!instance || !current || current.tls_mode !== 'dns01' || !current.enabled || !dnsCertificateDue(current)) return;
      const bundle = await issueAndDeployDns01(server, current.domain, readRouteCfToken(current.id));
      db.prepare('UPDATE plugin_caddy_routes SET cert_expires_at = ? WHERE server_id = ? AND id = ?')
        .run(bundle.expiresAt, serverId, current.id);
      await regenerateAndReload(server, instance);
      logEvent('info', 'caddy.cert_renewed', `DNS-01 сертификат ${current.domain} на ноде «${server.name}» продлён${bundle.expiresAt ? ` до ${bundle.expiresAt.slice(0, 10)}` : ''}`, serverId);
    });
  }

  async function renewDnsCertificates() {
    if (renewalRunning || !tlsAvailable()) return;
    renewalRunning = true;
    try {
      let rows = [];
      try {
        rows = db.prepare(`
          SELECT r.id, r.server_id, r.domain, r.cert_expires_at
          FROM plugin_caddy_routes r
          JOIN servers s ON s.id = r.server_id
          WHERE r.tls_mode = 'dns01' AND r.enabled = 1 AND s.remote_panel_id IS NULL
        `).all();
      } catch {
        return;
      }
      for (const row of rows) {
        if (!dnsCertificateDue(row)) continue;
        try {
          await renewRouteCertificate(row);
        } catch (error) {
          const serverName = db.prepare('SELECT name FROM servers WHERE id = ?').get(row.server_id)?.name || `нода #${row.server_id}`;
          const message = `Не удалось продлить DNS-01 сертификат ${row.domain} на ноде «${serverName}»: ${error?.message || 'неизвестная ошибка'}`;
          logEvent('warning', 'caddy.cert_renew_failed', message, Number(row.server_id));
          try {
            ctx.telegram?.notify?.(message, 'warning');
          } catch {
          }
        }
      }
    } finally {
      renewalRunning = false;
    }
  }

  if (typeof ctx.scheduleInterval === 'function') {
    ctx.scheduleInterval(() => renewDnsCertificates(), RENEW_INTERVAL_MS);
  }

  if (typeof ctx.registerNodeTeardown === 'function') {
    ctx.registerNodeTeardown(async (server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return;
      if (deletingNodes.has(serverId)) throw new HttpError(409, 'Удаление ноды уже выполняется');
      deletingNodes.add(serverId);
      try {
        await ssh.runExclusive(serverId, async () => {
          ensureNotMigrating();
          const fresh = loadServer(serverId);
          if (!readInstance(serverId)) return;
          await removeCaddy(serverId, fresh);
        });
      } finally {
        deletingNodes.delete(serverId);
      }
    });
  }

  if (typeof ctx.registerReservedPorts === 'function') {
    ctx.registerReservedPorts((server) => {
      const serverId = Number(server?.id);
      if (!Number.isInteger(serverId) || serverId <= 0) return [];
      const row = readInstance(serverId);
      return row ? [row.https_port, row.http_port].filter((port) => Number.isInteger(port) && port > 0) : [];
    });
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT s.id AS serverId, s.name AS name
      FROM plugin_caddy_instances i
      JOIN servers s ON s.id = i.server_id
      WHERE s.remote_panel_id IS NULL
      ORDER BY s.id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  ctx.registerAgentServices?.((serverId) => {
    const row = readInstance(serverId);
    return row ? [CONTAINER] : [];
  });

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => {
      const serverId = Number(server?.id);
      return Number.isInteger(serverId) && serverId > 0 && readInstance(serverId) ? ['Caddy'] : [];
    });
  }

  if (typeof ctx.registerDashboardWidget === 'function') {
    ctx.registerDashboardWidget({
      id: 'caddy-proxy',
      title: 'Caddy Proxy',
      load: async () => {
        const inst = db.prepare(`
          SELECT COUNT(*) AS cnt
          FROM plugin_caddy_instances i
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL
        `).get();
        const instances = Number(inst?.cnt || 0);
        if (instances === 0) return { value: '0', detail: 'не развёрнут', tone: 'info' };
        const routes = db.prepare(`
          SELECT r.cert_expires_at
          FROM plugin_caddy_routes r
          JOIN plugin_caddy_instances i ON i.server_id = r.server_id
          JOIN servers s ON s.id = i.server_id
          WHERE s.remote_panel_id IS NULL AND r.enabled = 1
        `).all();
        const nowMs = Date.now();
        const soonMs = 14 * 86400 * 1000;
        let expiring = 0;
        for (const r of routes) {
          if (!r.cert_expires_at) continue;
          const expMs = Date.parse(String(r.cert_expires_at));
          if (Number.isFinite(expMs) && expMs - nowMs <= soonMs) expiring += 1;
        }
        if (expiring > 0) {
          return { value: String(routes.length), detail: `маршрутов · истекает TLS: ${expiring}`, tone: 'warn' };
        }
        return {
          value: String(routes.length),
          detail: `маршрутов · нод: ${instances}`,
          tone: 'ok',
        };
      },
    });
  }
}
