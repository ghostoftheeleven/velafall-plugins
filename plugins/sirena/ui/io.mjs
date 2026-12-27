import { catLabel, evTs, fmtTime } from './components.mjs';

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'sirena')}`;
}

export function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

export function apiPost(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

export function apiPatch(ctx, path, body) {
  return apiFetch(ctx, path, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
}

export function errText(err, fallback) {
  const msg = err?.message || err?.error || '';
  return msg ? `${fallback}: ${msg}` : fallback;
}

export function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
}

export function toCsv(rows) {
  const cols = ['ts', 'severity', 'category', 'server', 'title', 'src_ip', 'username', 'process_name', 'pid', 'cmdline'];
  const cell = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const lines = [cols.map(cell).join(',')];
  for (const ev of rows) {
    lines.push([
      fmtTime(evTs(ev)),
      ev.severity || '',
      catLabel(ev.category),
      ev.server_name || ev.node_name || ev.server_id || '',
      ev.title || ev.summary || '',
      ev.src_ip || '',
      ev.username || '',
      ev.process_name || '',
      ev.pid ?? '',
      ev.cmdline || '',
    ].map(cell).join(','));
  }
  return `﻿${lines.join('\n')}`;
}

export function downloadBinary(data,filename,mime='application/octet-stream') {
  if (!data || typeof data !== 'string') throw new Error('Пустой файл.');
  const raw = atob(data);
  const bytes = new Uint8Array(raw.length);
  for (let i=0;i<raw.length;i++) bytes[i] = raw.charCodeAt(i);
  downloadBlob(filename,bytes,mime);
}

export function bytesAsBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let raw = '';
  for (let i=0;i<bytes.length;i+=0x4000) raw += String.fromCharCode(...bytes.subarray(i,i+0x4000));
  return btoa(raw);
}
