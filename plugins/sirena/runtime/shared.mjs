import { isIP } from 'node:net';

export const STATUS_START = '---DEMENTIA_SIRENA_STATUS---';
export const STATUS_END = '---END_DEMENTIA_SIRENA_STATUS---';
export const PULL_START = '---DEMENTIA_SIRENA_PULL---';
export const PULL_END = '---END_DEMENTIA_SIRENA_PULL---';
export const LOGS_START = '---DEMENTIA_SIRENA_LOGS---';
export const LOGS_END = '---END_DEMENTIA_SIRENA_LOGS---';
export const PORTS_START = '---DEMENTIA_SIRENA_PORTS---';
export const PORTS_END = '---END_DEMENTIA_SIRENA_PORTS---';
export const FAIL2BAN_START = '---DEMENTIA_SIRENA_FAIL2BAN---';
export const FAIL2BAN_END = '---END_DEMENTIA_SIRENA_FAIL2BAN---';
export const TRIAGE_START = '---DEMENTIA_SIRENA_TRIAGE---';
export const TRIAGE_END = '---END_DEMENTIA_SIRENA_TRIAGE---';
export const HYGIENE_START = '---DEMENTIA_SIRENA_HYGIENE---';
export const HYGIENE_END = '---END_DEMENTIA_SIRENA_HYGIENE---';

export const SETTINGS_KEY = 'plg_sirena_config';
export const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
export const VALID_ALERT_STATUSES = new Set(['open', 'ack', 'investigating', 'contained', 'resolved', 'false_positive']);
export const VALID_CATEGORIES = new Set([
  'ssh', 'auth', 'exec', 'network', 'fim', 'docker', 'systemd', 'firewall',
  'anomaly', 'web', 'wordpress', 'database', 'mail',
  'vpn', 'dns', 'ftp', 'waf', 'malware', 'kernel', 'panel', 'windows',
]);
export const MAX_ALERTS_PER_SERVER = 1000;
export const CLOSED_ALERT_STATUSES = ['resolved', 'false_positive', 'dismissed'];
export const ANALYTICS_ALLOWED_DAYS = new Set([1, 7, 30]);
export const MAX_AUDIT_ACTIONS = 10000;

export const DEFAULT_MODULES = {
  ssh: true,
  auditd: true,
  network: true,
  fim: true,
  docker: true,
  systemd: true,
  web: true,
  services: true,
  vpn: true,
  docker_logs: true,
};
// Keep the legacy defaults for saved partial configurations. A first
// installation opts into the costlier sources explicitly.
export const INITIAL_MODULES=Object.fromEntries(Object.keys(DEFAULT_MODULES).map(k=>[k,['ssh','fim','systemd'].includes(k)]));

export const DEFAULT_SETTINGS = {
  poll_interval_sec: 30,
  retention_days: 14,
  max_events: 100000,
  telegram_min_severity: 'high',
  ssh_bruteforce_threshold: 6,
  port_scan_threshold: 15,
  allowlist_ips: [],
  ignore_panel_ssh: true,
  fail2ban_autoclose: true,
};

export function nowIso() {
  return new Date().toISOString();
}

export function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function parseJsonSafe(raw, fallback) {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : fallback;
  } catch {
    return fallback;
  }
}

export function extractMarked(output, startMarker, endMarker) {
  const s = String(output || '');
  const i1 = s.indexOf(startMarker);
  if (i1 === -1) return null;
  const from = i1 + startMarker.length;
  const i2 = s.indexOf(endMarker, from);
  if (i2 === -1) return null;
  return s.slice(from, i2).trim();
}

export function isNonPublicIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

export function isProtectedIp(ip, allowlist = []) {
  const clean = String(ip || '').trim().toLowerCase();
  const ver = isIP(clean);
  if (!ver) return true;
  if (ver === 4) {
    if (isNonPublicIpv4(clean)) return true;
  } else {
    if (clean === '::' || clean === '::1') return true;
    const mapped = clean.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) {
      if (isNonPublicIpv4(mapped[1])) return true;
    } else {
      const hexMapped = clean.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
      if (hexMapped) {
        const hi = parseInt(hexMapped[1], 16);
        const lo = parseInt(hexMapped[2], 16);
        const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        if (isNonPublicIpv4(v4)) return true;
      } else {
        const firstHextet = parseInt(clean.split(':')[0] || '0', 16);
        // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
        if ((firstHextet & 0xfe00) === 0xfc00) return true;
        if ((firstHextet & 0xffc0) === 0xfe80) return true;
        if ((firstHextet & 0xff00) === 0xff00) return true;
      }
    }
  }
  const canonical = ip => isIP(ip) === 6 && !ip.includes('%') ? new URL(`http://[${ip}]/`).hostname : ip;
  const normalized = canonical(clean);
  return allowlist.some(a => canonical(String(a).trim().toLowerCase()) === normalized);
}

export function normalizeModules(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return Object.fromEntries(Object.keys(DEFAULT_MODULES).map(key => [key, src[key] !== false]));
}

export function sanitizeSingleLine(value, maxLen = 260) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
}

export function normalizeEventIp(rawIp) {
  if (!rawIp) return null;
  const clean = String(rawIp).trim().slice(0, 64);
  return isIP(clean) ? clean : null;
}

export function csvEscape(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}
