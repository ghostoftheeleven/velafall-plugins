/**
 * RustDesk Server — самодостаточный клиентский ESM-модуль плагина для Velafall Panel Runtime v2.
 * Все запросы выполняются только в API плагина /api/p/rustdesk.
 */

const STATUS_LABEL = {
  running: 'Работает',
  stopped: 'Остановлен',
  partial: 'Запущен не полностью',
  not_installed: 'Не установлен',
};

const STATUS_CLASS = {
  running: 'bg-ok-soft text-ok',
  stopped: 'bg-warn-soft text-warn',
  partial: 'bg-warn-soft text-warn',
  not_installed: 'bg-soft text-muted',
};

const BUSY_LABEL = {
  refresh: 'Проверка RustDesk…',
  install: 'Установка или перенастройка RustDesk…',
  remove: 'Удаление RustDesk…',
  restart: 'Перезапуск RustDesk…',
  update: 'Обновление образа RustDesk…',
  logs: 'Загрузка журналов RustDesk…',
  rotate: 'Ротация ключа RustDesk…',
};

const SETTING_KEYS = ['encrypted_only', 'always_use_relay', 'enable_ws'];

const ICONS = {
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>',
};

const QR_BLOCK_SPECS = {
  L: [null, [7, 1, 19, 0, 0], [10, 1, 34, 0, 0], [15, 1, 55, 0, 0], [20, 1, 80, 0, 0], [26, 1, 108, 0, 0], [18, 2, 68, 0, 0], [20, 2, 78, 0, 0], [24, 2, 97, 0, 0], [30, 2, 116, 0, 0], [18, 2, 68, 2, 69]],
  M: [null, [10, 1, 16, 0, 0], [16, 1, 28, 0, 0], [26, 1, 44, 0, 0], [18, 2, 32, 0, 0], [24, 2, 43, 0, 0], [16, 4, 27, 0, 0], [18, 4, 31, 0, 0], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44]],
};

const QR_ALIGNMENT = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
const QR_FORMAT_BITS = { L: 1, M: 0 };
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function base64UrlNoPad(bytes) {
  let output = '';
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index];
    const second = index + 1 < bytes.length ? bytes[index + 1] : 0;
    const third = index + 2 < bytes.length ? bytes[index + 2] : 0;
    output += BASE64_ALPHABET[first >> 2] + BASE64_ALPHABET[((first & 3) << 4) | (second >> 4)];
    if (index + 1 < bytes.length) output += BASE64_ALPHABET[((second & 15) << 2) | (third >> 6)];
    if (index + 2 < bytes.length) output += BASE64_ALPHABET[third & 63];
  }
  return output;
}

function qrDataCodewords(spec) {
  return spec[1] * spec[2] + spec[3] * spec[4];
}

function qrAppendBits(bits, value, length) {
  for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
}

function qrMultiply(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11D);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function qrGeneratorPolynomial(degree) {
  let polynomial = [1];
  let root = 1;
  for (let i = 0; i < degree; i++) {
    const next = Array(polynomial.length + 1).fill(0);
    for (let j = 0; j < polynomial.length; j++) {
      next[j] ^= polynomial[j];
      next[j + 1] ^= qrMultiply(polynomial[j], root);
    }
    polynomial = next;
    root = qrMultiply(root, 2);
  }
  return polynomial;
}

function qrRemainder(data, generator) {
  const degree = generator.length - 1;
  const result = Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift();
    result.push(0);
    for (let i = 0; i < degree; i++) result[i] ^= qrMultiply(generator[i + 1], factor);
  }
  return result;
}

function qrMakeDataCodewords(bytes, version, ecc) {
  const spec = QR_BLOCK_SPECS[ecc][version];
  const capacityBits = qrDataCodewords(spec) * 8;
  const countBits = version < 10 ? 8 : 16;
  const bits = [];
  qrAppendBits(bits, 4, 4);
  qrAppendBits(bits, bytes.length, countBits);
  for (const byte of bytes) qrAppendBits(bits, byte, 8);
  qrAppendBits(bits, 0, Math.min(4, capacityBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  for (let pad = 0xEC; bits.length < capacityBits; pad ^= 0xEC ^ 0x11) qrAppendBits(bits, pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  return data;
}

function utf8Bytes(text) {
  return Array.from(new TextEncoder().encode(text));
}

function qrChooseData(text, ecc) {
  const bytes = utf8Bytes(text);
  for (let version = 1; version <= 10; version++) {
    const spec = QR_BLOCK_SPECS[ecc][version];
    const countBits = version < 10 ? 8 : 16;
    if (bytes.length >= (1 << countBits)) continue;
    if (4 + countBits + bytes.length * 8 <= qrDataCodewords(spec) * 8) {
      return { version, data: qrMakeDataCodewords(bytes, version, ecc) };
    }
  }
  return null;
}

function qrAddEccAndInterleave(data, version, ecc) {
  const spec = QR_BLOCK_SPECS[ecc][version];
  const [ecPerBlock, group1Blocks, group1Data, group2Blocks, group2Data] = spec;
  const generator = qrGeneratorPolynomial(ecPerBlock);
  const blocks = [];
  let offset = 0;
  for (const [count, size] of [[group1Blocks, group1Data], [group2Blocks, group2Data]]) {
    for (let i = 0; i < count; i++) {
      const blockData = data.slice(offset, offset + size);
      offset += size;
      blocks.push({ data: blockData, ecc: qrRemainder(blockData, generator) });
    }
  }
  const result = [];
  const maxDataLength = Math.max(...blocks.map((block) => block.data.length));
  for (let i = 0; i < maxDataLength; i++) {
    for (const block of blocks) if (i < block.data.length) result.push(block.data[i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const block of blocks) result.push(block.ecc[i]);
  }
  return result;
}

function qrBit(value, index) {
  return ((value >>> index) & 1) !== 0;
}

function qrDrawFormatBits(modules, functions, version, ecc, mask) {
  const size = modules.length;
  const set = (x, y, black) => {
    modules[y][x] = black;
    functions[y][x] = true;
  };
  const data = (QR_FORMAT_BITS[ecc] << 3) | mask;
  let remainder = data;
  for (let i = 0; i < 10; i++) remainder = (remainder << 1) ^ ((remainder >>> 9) * 0x537);
  const bits = ((data << 10) | remainder) ^ 0x5412;
  for (let i = 0; i <= 5; i++) set(8, i, qrBit(bits, i));
  set(8, 7, qrBit(bits, 6));
  set(8, 8, qrBit(bits, 7));
  set(7, 8, qrBit(bits, 8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, qrBit(bits, i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, qrBit(bits, i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, qrBit(bits, i));
  set(8, size - 8, true);
}

function qrDrawVersion(modules, functions, version) {
  if (version < 7) return;
  const size = modules.length;
  let remainder = version;
  for (let i = 0; i < 12; i++) remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1F25);
  const bits = (version << 12) | remainder;
  for (let i = 0; i < 18; i++) {
    const bit = qrBit(bits, i);
    const a = size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    modules[b][a] = bit;
    functions[b][a] = true;
    modules[a][b] = bit;
    functions[a][b] = true;
  }
}

function qrDrawFunctionPatterns(modules, functions, version, ecc) {
  const size = modules.length;
  const set = (x, y, black) => {
    modules[y][x] = black;
    functions[y][x] = true;
  };
  const drawFinder = (centerX, centerY) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const x = centerX + dx;
        const y = centerY + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        const distance = Math.max(Math.abs(dx), Math.abs(dy));
        set(x, y, distance !== 2 && distance !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  for (let i = 0; i < size; i++) {
    if (!functions[i][6]) set(6, i, i % 2 === 0);
    if (!functions[6][i]) set(i, 6, i % 2 === 0);
  }

  const positions = QR_ALIGNMENT[version];
  for (let row = 0; row < positions.length; row++) {
    for (let column = 0; column < positions.length; column++) {
      const atTopLeft = row === 0 && column === 0;
      const atTopRight = row === 0 && column === positions.length - 1;
      const atBottomLeft = row === positions.length - 1 && column === 0;
      if (atTopLeft || atTopRight || atBottomLeft) continue;
      const centerX = positions[column];
      const centerY = positions[row];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(centerX + dx, centerY + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  qrDrawFormatBits(modules, functions, version, ecc, 0);
  qrDrawVersion(modules, functions, version);
}

function qrDrawCodewords(modules, functions, data) {
  const size = modules.length;
  let bitIndex = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vertical = 0; vertical < size; vertical++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vertical : vertical;
        if (!functions[y][x] && bitIndex < data.length * 8) {
          modules[y][x] = qrBit(data[bitIndex >>> 3], 7 - (bitIndex & 7));
          bitIndex++;
        }
      }
    }
  }
}

function qrMaskCondition(mask, x, y) {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
    case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    case 7: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
    default: return false;
  }
}

function qrApplyMask(modules, functions, mask) {
  const size = modules.length;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!functions[y][x] && qrMaskCondition(mask, x, y)) modules[y][x] = !modules[y][x];
    }
  }
}

function qrPenalty(modules) {
  const size = modules.length;
  let penalty = 0;
  for (const horizontal of [true, false]) {
    for (let outer = 0; outer < size; outer++) {
      let runColor = horizontal ? modules[outer][0] : modules[0][outer];
      let runLength = 1;
      for (let inner = 1; inner < size; inner++) {
        const color = horizontal ? modules[outer][inner] : modules[inner][outer];
        if (color === runColor) {
          runLength++;
        } else {
          if (runLength >= 5) penalty += runLength - 2;
          runColor = color;
          runLength = 1;
        }
      }
      if (runLength >= 5) penalty += runLength - 2;
    }
  }
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const color = modules[y][x];
      if (modules[y][x + 1] === color && modules[y + 1][x] === color && modules[y + 1][x + 1] === color) penalty += 3;
    }
  }
  const patterns = [
    [true, false, true, true, true, false, true, false, false, false, false],
    [false, false, false, false, true, false, true, true, true, false, true],
  ];
  const matchesAt = (row, start, pattern) => pattern.every((bit, index) => row[start + index] === bit);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x <= size - 11; x++) {
      if (patterns.some((pattern) => matchesAt(modules[y], x, pattern))) penalty += 40;
    }
  }
  for (let x = 0; x < size; x++) {
    const column = modules.map((row) => row[x]);
    for (let y = 0; y <= size - 11; y++) {
      if (patterns.some((pattern) => matchesAt(column, y, pattern))) penalty += 40;
    }
  }
  const dark = modules.flat().filter(Boolean).length;
  penalty += Math.floor(Math.abs((dark * 100) / (size * size) - 50) / 5) * 10;
  return penalty;
}

function qrMakeMatrix(text, ecc) {
  const encoded = qrChooseData(text, ecc);
  if (!encoded) return null;
  const codewords = qrAddEccAndInterleave(encoded.data, encoded.version, ecc);
  const size = encoded.version * 4 + 17;
  const baseModules = Array.from({ length: size }, () => Array(size).fill(false));
  const functions = Array.from({ length: size }, () => Array(size).fill(false));
  qrDrawFunctionPatterns(baseModules, functions, encoded.version, ecc);
  qrDrawCodewords(baseModules, functions, codewords);

  let bestModules = null;
  let bestPenalty = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = baseModules.map((row) => row.slice());
    qrApplyMask(candidate, functions, mask);
    qrDrawFormatBits(candidate, functions, encoded.version, ecc, mask);
    const penalty = qrPenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = candidate;
    }
  }
  return bestModules;
}

function qrSvg(text) {
  const matrix = qrMakeMatrix(text, 'M') || qrMakeMatrix(text, 'L');
  if (!matrix) return '';
  const quiet = 4;
  const size = matrix.length + quiet * 2;
  let path = '';
  for (let y = 0; y < matrix.length; y++) {
    for (let x = 0; x < matrix.length; x++) {
      if (matrix[y][x]) path += `M${x + quiet},${y + quiet}h1v1h-1z`;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="232" height="232" role="img" aria-label="QR-код конфигурации RustDesk"><rect width="100%" height="100%" fill="#ffffff"/><path d="${path}" fill="#000000"/></svg>`;
}

// Один автономный ESM-бандл. При перерисовке переносим только состояние раскрытия.
function disclosure(root, key, label, content, initiallyOpen = false) {
  if (!content.trim()) return '';
  const open = root.querySelector?.(`details[data-panel="${key}"]`)?.open ?? initiallyOpen;
  return `<details data-panel="${key}" ${open ? 'open' : ''} class="min-w-0 rounded-lg bg-paper px-3 text-sm">
    <summary class="cursor-pointer min-h-10 py-2.5 text-sm font-medium text-brand">${esc(label)}</summary>
    <div class="space-y-2 pb-3">${content}</div>
  </details>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function relayAddress(host) {
  const value = String(host ?? '');
  return `${value.includes(':') && !value.startsWith('[') ? `[${value}]` : value}:21117`;
}

function pluginBase(ctx) {
  return ctx.apiBase || `/api/p/${encodeURIComponent(ctx.pluginId || 'rustdesk')}`;
}

function apiFetch(ctx, path, init = {}) {
  return ctx.apiFetch(`${pluginBase(ctx)}${path}`, init);
}

function allServers(ctx) {
  const list = typeof ctx.getServers === 'function' ? ctx.getServers() : ctx.servers;
  return Array.isArray(list) ? list : [];
}

function isRemote(server) {
  return Boolean(server?.remote_panel_id);
}

function icon(name, className) {
  return ICONS[name].replace('<svg ', `<svg class="${className}" `);
}

function normalizeSettings(source) {
  return {
    encrypted_only: source?.encrypted_only === undefined || source?.encrypted_only === null ? 1 : source.encrypted_only ? 1 : 0,
    always_use_relay: source?.always_use_relay ? 1 : 0,
    enable_ws: source?.enable_ws ? 1 : 0,
  };
}

function extractSettings(...sources) {
  for (const source of sources) {
    const value = source?.settings ?? source;
    if (value && SETTING_KEYS.some((key) => value[key] !== undefined && value[key] !== null)) return normalizeSettings(value);
  }
  return normalizeSettings();
}

function settingsPayload(settings) {
  return {
    encrypted_only: Boolean(settings.encrypted_only),
    always_use_relay: Boolean(settings.always_use_relay),
    enable_ws: Boolean(settings.enable_ws),
  };
}

function actionLabel(state, mismatch) {
  if (mismatch) return 'Переустановить';
  if (state?.status === 'not_installed' || !state) return 'Установить RustDesk';
  return 'Применить настройки';
}

async function copyValue(ctx, label, value) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    ctx.toast?.(`${label}: скопировано`, 'success');
  } catch {
    ctx.toast?.('Не удалось скопировать в буфер обмена', 'error');
  }
}

function connectionFields(idServer, relayServer, publicKey) {
  return [
    ['ID-сервер', idServer],
    ['Relay-сервер', relayServer],
    ['Публичный ключ', publicKey],
  ];
}

function mismatchWarning(state) {
  if (!state?.relay_mismatch) return '';
  return `<p role="alert" class="rounded-lg border border-line bg-warn-soft px-3 py-2 text-xs text-warn">
    Адрес ноды изменился: контейнер hbbs настроен на <span class="font-mono">${esc(state.configured_relay_server)}</span>. Нажмите «Переустановить», чтобы обновить адрес relay-сервера.
  </p>`;
}

function rustdeskConfigString(idServer, relayServer, publicKey) {
  if (!idServer || !publicKey) return '';
  const payload = {
    host: String(idServer),
    relay: String(relayServer || relayAddress(idServer)),
    api: '',
    key: String(publicKey),
  };
  return base64UrlNoPad(utf8Bytes(JSON.stringify(payload))).split('').reverse().join('');
}

function settingsBox(settings, disabled) {
  const checkbox = (key, label) => `<label class="flex items-center gap-2 text-xs text-ink">
    <input type="checkbox" data-setting="${key}" ${settings[key] ? 'checked' : ''} ${disabled ? 'disabled' : ''}>
    <span>${label}</span>
  </label>`;
  return `<div class="rounded-lg border border-line bg-paper px-3 py-2">
    <div class="text-xs text-faint">Параметры безопасности и WebSocket</div>
    <div class="mt-1 grid grid-cols-1 gap-2 sm:grid-cols-2">
      ${checkbox('encrypted_only', 'Только с ключом (ENCRYPTED_ONLY)')}
      ${checkbox('always_use_relay', 'Всегда через Relay')}
      ${checkbox('enable_ws', 'WebSocket (21118–21119)')}
    </div>
    <p class="mt-1 text-xs text-muted">Изменения применяются после нажатия «Установить RustDesk» или «Применить настройки»; контейнеры будут пересозданы.</p>
  </div>`;
}

function renderQuickConfig(configItems, copyItems, config) {
  if (!config) return '';
  const copyToken = String(copyItems.size);
  copyItems.set(copyToken, { label:'Строка быстрой настройки', value:config });
  const token = String(configItems.size);
  configItems.set(token, { config, link: `rustdesk://config/${config}` });
  return `<div class="space-y-2 min-w-0 border-t border-line pt-4">
    <h3 class="font-semibold text-base text-ink">Подключить устройство</h3>
    <p class="text-sm text-muted">На компьютере откройте «Настройки» → «Сеть» → «Импорт конфигурации сервера». На телефоне отсканируйте QR-код.</p>
    <div class="flex flex-wrap gap-2" data-guest-ok>
      <button type="button" class="min-h-10 inline-flex items-center gap-2 rounded-lg bg-brand text-on-accent px-3 text-sm font-semibold btn-press" data-copy="${copyToken}">
        ${icon('copy','size-4')} Скопировать конфигурацию
      </button>
      <button type="button" data-qr="${token}" class="min-h-10 inline-flex items-center rounded-lg border border-line bg-soft px-3 text-sm text-ink btn-press">QR-код для телефона</button>
    </div>
    <details><summary class="cursor-pointer min-h-10 text-sm text-muted py-2">Строка быстрой настройки</summary>
      <code class="block break-all font-mono text-xs text-ink">${esc(config)}</code>
    </details>
  </div>`;
}

function openDialog(container, title, bodyHtml) {
  container.querySelectorAll('dialog[data-rustdesk-dialog]').forEach((dialog) => dialog.remove());
  const dialog = document.createElement('dialog');
  dialog.setAttribute('data-rustdesk-dialog', '1');
  dialog.className = 'rounded-2xl border border-line bg-card p-4';
  dialog.innerHTML = `<div class="space-y-3">
    <div class="flex items-center gap-2">
      <h3 class="min-w-0 flex-1 font-semibold text-sm text-ink">${esc(title)}</h3>
      <button type="button" data-close-dialog class="min-h-10 inline-flex items-center rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press">Закрыть</button>
    </div>
    ${bodyHtml}
  </div>`;
  dialog.querySelector('[data-close-dialog]')?.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => dialog.remove());
  container.appendChild(dialog);
  dialog.showModal();
}

function openQrDialog(container, ctx, configItem) {
  const svg = qrSvg(configItem.link);
  if (!svg) {
    ctx.toast?.('Строка конфигурации слишком длинная для QR-кода', 'error');
    return;
  }
  openDialog(container, 'QR-код для телефона', `
    <p class="text-xs text-muted">Отсканируйте код в мобильном приложении RustDesk, чтобы применить конфигурацию сервера.</p>
    <div class="flex justify-center">${svg}</div>
    <p class="text-xs text-muted">Если сканирование недоступно, скопируйте строку быстрой настройки и импортируйте её вручную.</p>
  `);
}

function logHtml(value) {
  return esc(value || 'Нет записей').replace(/\r?\n/g, '<br>');
}

function openLogsDialog(container, logs) {
  openDialog(container, 'Журналы RustDesk', `
    <div class="space-y-3">
      <div class="rounded-lg border border-line bg-paper px-3 py-2">
        <div class="text-xs text-faint">hbbs — последние 100 строк</div>
        <div class="mt-1 break-all font-mono text-xs text-ink">${logHtml(logs.hbbs)}</div>
      </div>
      <div class="rounded-lg border border-line bg-paper px-3 py-2">
        <div class="text-xs text-faint">hbbr — последние 100 строк</div>
        <div class="mt-1 break-all font-mono text-xs text-ink">${logHtml(logs.hbbr)}</div>
      </div>
    </div>
  `);
}

function maintenanceButtons(installedLike, busyAction, makeAttribute) {
  if (!installedLike) return '';
  const disabled = busyAction ? 'disabled' : '';
  const attribute = (name) => makeAttribute(name);
  return `
    <button type="button" ${attribute('restart')} ${disabled} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">Перезапустить</button>
    <button type="button" ${attribute('update')} ${disabled} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">Обновить образ</button>
    <button type="button" ${attribute('logs')} ${disabled} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50">Логи</button>
    <button type="button" ${attribute('rotate')} ${disabled} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">Ротация ключа</button>`;
}

export function mount(container, ctx) {
  let destroyed = false;
  const statuses = new Map();
  const overview = new Map();
  const busy = new Map();
  const errors = new Map();
  const copyItems = new Map();
  const configItems = new Map();
  const settingsDrafts = new Map();
  let overviewError = '';
  let lastFingerprint = null;
  let selectedId = ctx.focusServerId ?? null;

  const localServers = () => allServers(ctx).filter((server) => !isRemote(server));

  function fingerprint() {
    return localServers().map((server) => [
      server.id,
      server.name,
      server.host,
      server.status,
      server.rustdesk_public_key ?? '',
    ]).map((parts) => JSON.stringify(parts)).join('|');
  }

  function savedEntry(server) {
    return overview.get(server.id) || null;
  }

  function publicKeyFor(server) {
    const state = statuses.get(server.id);
    if (state) return state.public_key;
    const saved = savedEntry(server);
    return saved?.public_key ?? server.rustdesk_public_key ?? null;
  }

  function currentSettings(server) {
    return settingsDrafts.get(server.id) || extractSettings(statuses.get(server.id), savedEntry(server));
  }

  function statusPresentation(server) {
    const state = statuses.get(server.id);
    if (state) return { label: STATUS_LABEL[state.status] || state.status, className: STATUS_CLASS[state.status] || 'bg-soft text-muted' };
    const known = publicKeyFor(server) || savedEntry(server)?.installed;
    return known
      ? { label: 'Статус не проверен', className: 'bg-warn-soft text-warn' }
      : { label: 'Не установлен', className: 'bg-soft text-muted' };
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value) {
    return `<div class="min-w-0 border-t border-line py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  function updateFromStatus(server, value) {
    statuses.set(server.id, value);
    const settings = extractSettings(value);
    settingsDrafts.set(server.id, settings);
    overview.set(server.id, {
      ...(overview.get(server.id) || {}),
      installed: value.status !== 'not_installed',
      public_key: value.public_key,
      settings,
    });
  }

  async function runAction(server, action, executor, successMessage) {
    if (busy.has(server.id)) return;
    busy.set(server.id, action);
    errors.delete(server.id);
    render();
    try {
      const value = await executor();
      if (destroyed) return;
      if (value?.status) updateFromStatus(server, value);
      if (successMessage) ctx.toast?.(successMessage, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка операции RustDesk';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function checkStatus(server) {
    if (busy.has(server.id)) return;
    const previousKey = publicKeyFor(server);
    busy.set(server.id, 'refresh');
    errors.delete(server.id);
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      updateFromStatus(server, value);
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) errors.set(server.id, err instanceof Error ? err.message : 'Ошибка проверки RustDesk');
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  async function install(server) {
    if (busy.has(server.id)) return;
    const state = statuses.get(server.id);
    if (state ? state.status !== 'not_installed' : savedEntry(server)?.installed || publicKeyFor(server)) {
      const mismatch = Boolean(state?.relay_mismatch);
      const confirmed = await ctx.confirm?.({
        title: mismatch ? 'Переустановить RustDesk Server?' : 'Применить настройки RustDesk?',
        message: 'Контейнеры RustDesk будут пересозданы с выбранными параметрами. Подключения клиентов кратковременно прервутся; ключ сервера сохранится.',
        confirmLabel: mismatch ? 'Переустановить' : 'Применить',
      });
      if (!confirmed) return;
    }
    const settings = currentSettings(server);
    await runAction(server, 'install', async () => apiFetch(ctx, `/servers/${server.id}`, {
      method: 'POST',
      body: JSON.stringify(settingsPayload(settings)),
    }), `RustDesk Server готов к подключению на «${server.name}»`);
  }

  async function restart(server) {
    const confirmed = await ctx.confirm?.({
      title: `Перезапустить RustDesk на «${server.name}»?`,
      message: 'Оба контейнера будут перезапущены. Активные подключения клиентов кратковременно прервутся.',
      confirmLabel: 'Перезапустить',
    });
    if (!confirmed) return;
    await runAction(server, 'restart', () => apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' }), `RustDesk Server перезапущен на «${server.name}»`);
  }

  async function update(server) {
    const confirmed = await ctx.confirm?.({
      title: `Обновить образ RustDesk на «${server.name}»?`,
      message: 'Панель загрузит образ заново и пересоздаст hbbs/hbbr. Ключ и данные в /opt/dementia-rustdesk сохранятся, подключения кратковременно прервутся.',
      confirmLabel: 'Обновить',
    });
    if (!confirmed) return;
    await runAction(server, 'update', () => apiFetch(ctx, `/servers/${server.id}/update`, { method: 'POST' }), `Образ RustDesk Server обновлён на «${server.name}»`);
  }

  async function rotateKey(server) {
    const confirmed = await ctx.confirm?.({
      title: `Выполнить ротацию ключа на «${server.name}»?`,
      message: 'Старый ключ RustDesk перестанет работать. Все клиенты нужно будет перенастроить на новый публичный ключ или строку быстрой настройки.',
      danger: true,
      confirmLabel: 'Выполнить ротацию',
    });
    if (!confirmed) return;
    await runAction(server, 'rotate', () => apiFetch(ctx, `/servers/${server.id}/rotate-key`, { method: 'POST' }), `Ключ RustDesk Server на «${server.name}» обновлён`);
  }

  async function showLogs(server) {
    if (busy.has(server.id)) return;
    busy.set(server.id, 'logs');
    errors.delete(server.id);
    render();
    let loadedLogs = null;
    try {
      loadedLogs = await apiFetch(ctx, `/servers/${server.id}/logs`);
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Не удалось загрузить журналы RustDesk';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
    if (!destroyed && loadedLogs) openLogsDialog(container, loadedLogs);
  }

  async function remove(server) {
    if (busy.has(server.id)) return;
    const confirmed = await ctx.confirm?.({
      title: `Удалить RustDesk с «${server.name}»?`,
      message: 'Контейнеры и ключ RustDesk будут удалены с ноды. Клиенты больше не смогут подключаться. Правила фаервола, созданные панелью, тоже будут удалены.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy.set(server.id, 'remove');
    errors.delete(server.id);
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      statuses.set(server.id, {
        status: 'not_installed',
        hbbs: 'missing',
        hbbr: 'missing',
        id_server: server.host,
        relay_server: relayAddress(server.host),
        public_key: null,
        settings: normalizeSettings(),
      });
      overview.delete(server.id);
      settingsDrafts.delete(server.id);
      ctx.toast?.(`RustDesk Server удалён с «${server.name}»`, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        const message = err instanceof Error ? err.message : 'Ошибка удаления RustDesk';
        errors.set(server.id, message);
        ctx.toast?.(message, 'error');
      }
    } finally {
      if (!destroyed) {
        busy.delete(server.id);
        render();
      }
    }
  }

  function renderCard(server) {
    const state = statuses.get(server.id) || null;
    const saved = savedEntry(server);
    const publicKey = publicKeyFor(server);
    const idServer = state?.id_server ?? server.host;
    const relayServer = state?.relay_server ?? relayAddress(server.host);
    const presentation = statusPresentation(server);
    const action = busy.get(server.id) || null;
    const error = errors.get(server.id) || '';
    const removable = state ? state.status !== 'not_installed' || Boolean(publicKey) : Boolean(publicKey || saved?.installed);
    const mismatch = Boolean(state?.relay_mismatch);
    const fields = connectionFields(idServer, relayServer, publicKey);
    const settings = currentSettings(server);
    const quickConfig = rustdeskConfigString(idServer, relayServer, publicKey);

    const id = Number(server.id);
    const configForm = `${settingsBox(settings, ctx.readOnly || Boolean(action))}
      ${ctx.readOnly ? '' : `
          <button type="button" data-install="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50">
            ${icon('server', 'h-3.5 w-3.5')}
            ${removable && !state ? 'Применить настройки' : esc(actionLabel(state, mismatch))}
          </button>
      `}`;
    return `<section data-server-card="${id}" class="bg-card border border-line rounded-xl p-4 space-y-4 min-w-0" aria-label="RustDesk Server на ноде ${esc(server.name)}">
      <header class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-guest-ok data-open-server="${id}" class="min-w-0 break-all text-base font-semibold text-ink hover:text-brand">${esc(server.name)}</button>
            <span class="rounded-md px-2 py-1 text-xs ${presentation.className}">${esc(presentation.label)}</span>
          </div>
          <div class="mt-1 break-all font-mono text-xs text-faint">${esc(server.host)}</div>
        </div>
        ${ctx.readOnly ? '' : `<button type="button" data-check="${id}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-2 rounded-lg border border-line bg-soft px-3 text-sm text-ink btn-press">
          ${icon('refresh', action === 'refresh' ? 'size-4 animate-spin' : 'size-4')} Проверить
        </button>`}
      </header>
      ${error ? `<p role="alert" class="text-sm text-bad break-all">${esc(error)}</p>` : ''}
      ${action ? `<p role="status" class="text-sm text-muted">${esc(BUSY_LABEL[action] || 'Операция RustDesk…')}</p>` : ''}
      ${mismatchWarning(state)}
      ${!removable ? `<div class="space-y-3"><h3 class="font-medium text-ink">Установка RustDesk</h3>${configForm}</div>` : `
        ${renderQuickConfig(configItems, copyItems, quickConfig) || '<p class="text-sm text-muted">Для импорта конфигурации нужен публичный ключ. Проверьте состояние сервера.</p>'}
        <div class="space-y-2" data-guest-ok>
          <h3 class="text-sm font-medium text-ink">Ручное подключение</h3>
          ${fields.map(([label, value]) => renderField(label, value)).join('')}
        </div>
        ${disclosure(container, 'settings-' + id, 'Параметры подключения', configForm, mismatch)}
        ${ctx.readOnly ? '' : disclosure(container, 'service-' + Number(server.id), 'Обслуживание', `
            <div class="flex flex-wrap gap-2">
              ${maintenanceButtons(removable, action, (name) => `data-${name}="${Number(server.id)}"`)}
              <button type="button" data-remove="${Number(server.id)}" ${action ? 'disabled' : ''} class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50">
                ${icon('trash', 'h-3.5 w-3.5')}
                Удалить
              </button>
            </div>
          `)}
      `}
    </section>`;
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    configItems.clear();
    const servers = localServers();
    lastFingerprint = fingerprint();
    if (servers.length === 0) {
      container.innerHTML = `<div class="bg-card border border-line rounded-2xl p-8 text-center text-xs text-muted">
        Нет подключённых локальных серверов. Добавьте сервер в разделе «Серверы», чтобы установить RustDesk Server.
      </div>`;
      return;
    }
    const selected = servers.find(s => s.id === selectedId) ||
      servers.find(s => publicKeyFor(s) || savedEntry(s)?.installed) || servers[0];
    container.innerHTML = `${overviewError ? `<p role="alert" class="mb-3 rounded-lg border border-line bg-bad-soft px-3 py-2 text-xs text-bad">${esc(overviewError)}</p>` : ''}
      <div class="flex flex-wrap items-center justify-between gap-3 mb-4">
        <h3 class="text-lg font-semibold text-ink">Удалённый доступ</h3>
        <select data-rustdesk-picker data-guest-ok aria-label="Сервер RustDesk" class="min-h-10 min-w-0 max-w-full text-sm" ${busy.size ? 'disabled' : ''}>
          ${servers.map(s => `<option value="${Number(s.id)}" ${s.id === selected.id ? 'selected' : ''}>${esc(s.name)} — ${esc(statusPresentation(s).label)}</option>`).join('')}
        </select>
      </div>
      ${renderCard(selected)}`;
    container.querySelector?.('[data-rustdesk-picker]')?.addEventListener('change', event => {
      selectedId = Number(event.currentTarget.value);
      render();
      container.querySelector('[data-rustdesk-picker]')?.focus();
    });

    const serverByButton = (button, attribute) => localServers().find((item) => item.id === Number(button.getAttribute(attribute)));
    container.querySelectorAll('[data-open-server]').forEach((button) => {
      button.addEventListener('click', () => ctx.onOpenServer?.(Number(button.getAttribute('data-open-server'))));
    });
    container.querySelectorAll('[data-check]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-check');
        if (server) void checkStatus(server);
      });
    });
    container.querySelectorAll('[data-install]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-install');
        if (server) void install(server);
      });
    });
    container.querySelectorAll('[data-remove]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-remove');
        if (server) void remove(server);
      });
    });
    container.querySelectorAll('[data-restart]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-restart');
        if (server) void restart(server);
      });
    });
    container.querySelectorAll('[data-update]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-update');
        if (server) void update(server);
      });
    });
    container.querySelectorAll('[data-logs]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-logs');
        if (server) void showLogs(server);
      });
    });
    container.querySelectorAll('[data-rotate]').forEach((button) => {
      button.addEventListener('click', () => {
        const server = serverByButton(button, 'data-rotate');
        if (server) void rotateKey(server);
      });
    });
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
    container.querySelectorAll('[data-qr]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = configItems.get(button.getAttribute('data-qr'));
        if (item) openQrDialog(container, ctx, item);
      });
    });
    container.querySelectorAll('[data-setting]').forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        const card = checkbox.closest('[data-server-card]');
        const server = localServers().find((item) => item.id === Number(card?.getAttribute('data-server-card')));
        if (!server) return;
        settingsDrafts.set(server.id, {
          ...currentSettings(server),
          [checkbox.getAttribute('data-setting')]: checkbox.checked ? 1 : 0,
        });
      });
    });
  }

  async function loadOverview() {
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      overview.clear();
      for (const row of data.servers || []) {
        overview.set(row.id, row);
        if (!settingsDrafts.has(row.id)) settingsDrafts.set(row.id, extractSettings(row));
      }
      overviewError = '';
    } catch (err) {
      if (!destroyed) overviewError = err instanceof Error ? err.message : 'Не удалось загрузить состояние RustDesk';
    } finally {
      if (!destroyed) render();
    }
  }

  render();
  void loadOverview();
  const timer = setInterval(() => {
    if (!destroyed && fingerprint() !== lastFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}

export function mountServerSlot(container, ctx) {
  let destroyed = false;
  let state = null;
  let saved = null;
  let error = '';
  let lastServerFingerprint = null;
  let settingsDraft = null;
  const copyItems = new Map();
  const configItems = new Map();

  function currentServer() {
    const base = ctx.server || {};
    if (typeof ctx.getServer === 'function') return ctx.getServer() || base;
    const fresh = allServers(ctx).find((item) => item.id === base.id);
    return fresh || base;
  }

  function serverFingerprint() {
    const server = currentServer();
    return JSON.stringify([server.id, server.name, server.host, server.status, server.remote_panel_id ?? '', server.rustdesk_public_key ?? '']);
  }

  const initialServer = currentServer();
  const remote = isRemote(initialServer);
  const canManage = !ctx.readOnly && !remote;
  let busy = canManage ? 'refresh' : null;

  function publicKey() {
    const server = currentServer();
    if (state) return state.public_key;
    return saved?.public_key ?? server.rustdesk_public_key ?? null;
  }

  function currentSettings() {
    return settingsDraft || extractSettings(state, saved);
  }

  function copyButton(label, value) {
    if (!value) {
      return `<button type="button" disabled class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted disabled:opacity-40" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
    }
    const token = String(copyItems.size);
    copyItems.set(token, { label, value });
    return `<button type="button" data-copy="${token}" class="inline-flex min-h-10 min-w-10 flex-shrink-0 items-center justify-center rounded-lg border border-line bg-soft text-muted hover:text-ink" aria-label="Скопировать ${esc(label)}">${icon('copy', 'h-4 w-4')}</button>`;
  }

  function renderField(label, value) {
    return `<div class="min-w-0 border-t border-line py-2">
      <div class="text-xs text-faint">${esc(label)}</div>
      <div class="flex min-w-0 items-center gap-2">
        <code class="min-w-0 flex-1 break-all font-mono text-xs text-ink">${esc(value || '—')}</code>
        ${copyButton(label, value)}
      </div>
    </div>`;
  }

  function updateFromStatus(value) {
    state = value;
    const settings = extractSettings(value);
    settingsDraft = settings;
    saved = {
      ...(saved || {}),
      installed: value.status !== 'not_installed',
      public_key: value.public_key,
      settings,
    };
  }

  async function loadSaved() {
    const server = currentServer();
    try {
      const data = await apiFetch(ctx, '/servers');
      if (destroyed) return;
      saved = (data.servers || []).find((row) => row.id === server.id) || null;
      if (!settingsDraft) settingsDraft = extractSettings(saved);
    } catch (err) {
      if (!destroyed && !canManage) error = err instanceof Error ? err.message : 'Не удалось загрузить состояние RustDesk';
    } finally {
      if (!destroyed) render();
    }
  }

  async function refresh() {
    if (!canManage || busy) return;
    const server = currentServer();
    const previousKey = publicKey();
    busy = 'refresh';
    error = '';
    render();
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      updateFromStatus(value);
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки RustDesk';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function refreshInitial() {
    if (!canManage) return;
    const server = currentServer();
    const previousKey = publicKey();
    error = '';
    try {
      const value = await apiFetch(ctx, `/servers/${server.id}/status`);
      if (destroyed) return;
      updateFromStatus(value);
      if (value.public_key !== previousKey) ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) error = err instanceof Error ? err.message : 'Ошибка проверки RustDesk';
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function runAction(action, executor, successMessage) {
    if (!canManage || busy) return;
    busy = action;
    error = '';
    render();
    try {
      const value = await executor();
      if (destroyed) return;
      if (value?.status) updateFromStatus(value);
      if (successMessage) ctx.toast?.(successMessage, 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка операции RustDesk';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  async function install() {
    if (!canManage || busy) return;
    const server = currentServer();
    if (state && state.status !== 'not_installed') {
      const mismatch = Boolean(state.relay_mismatch);
      const confirmed = await ctx.confirm?.({
        title: mismatch ? 'Переустановить RustDesk Server?' : 'Применить настройки RustDesk?',
        message: 'Контейнеры RustDesk будут пересозданы с выбранными параметрами. Подключения клиентов кратковременно прервутся; ключ сервера сохранится.',
        confirmLabel: mismatch ? 'Переустановить' : 'Применить',
      });
      if (!confirmed) return;
    }
    const settings = currentSettings();
    await runAction('install', () => apiFetch(ctx, `/servers/${server.id}`, {
      method: 'POST',
      body: JSON.stringify(settingsPayload(settings)),
    }), 'RustDesk Server готов к подключению');
  }

  async function restart() {
    const confirmed = await ctx.confirm?.({
      title: 'Перезапустить RustDesk Server?',
      message: 'Оба контейнера будут перезапущены. Активные подключения клиентов кратковременно прервутся.',
      confirmLabel: 'Перезапустить',
    });
    if (!confirmed) return;
    const server = currentServer();
    await runAction('restart', () => apiFetch(ctx, `/servers/${server.id}/restart`, { method: 'POST' }), 'RustDesk Server перезапущен');
  }

  async function update() {
    const confirmed = await ctx.confirm?.({
      title: 'Обновить образ RustDesk Server?',
      message: 'Панель загрузит образ заново и пересоздаст hbbs/hbbr. Ключ и данные в /opt/dementia-rustdesk сохранятся, подключения кратковременно прервутся.',
      confirmLabel: 'Обновить',
    });
    if (!confirmed) return;
    const server = currentServer();
    await runAction('update', () => apiFetch(ctx, `/servers/${server.id}/update`, { method: 'POST' }), 'Образ RustDesk Server обновлён');
  }

  async function rotateKey() {
    const confirmed = await ctx.confirm?.({
      title: 'Выполнить ротацию ключа RustDesk?',
      message: 'Старый ключ RustDesk перестанет работать. Все клиенты нужно будет перенастроить на новый публичный ключ или строку быстрой настройки.',
      danger: true,
      confirmLabel: 'Выполнить ротацию',
    });
    if (!confirmed) return;
    const server = currentServer();
    await runAction('rotate', () => apiFetch(ctx, `/servers/${server.id}/rotate-key`, { method: 'POST' }), 'Ключ RustDesk Server обновлён');
  }

  async function showLogs() {
    if (!canManage || busy) return;
    const server = currentServer();
    busy = 'logs';
    error = '';
    render();
    let loadedLogs = null;
    try {
      loadedLogs = await apiFetch(ctx, `/servers/${server.id}/logs`);
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Не удалось загрузить журналы RustDesk';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
    if (!destroyed && loadedLogs) openLogsDialog(container, loadedLogs);
  }

  async function remove() {
    if (!canManage || busy) return;
    const server = currentServer();
    const confirmed = await ctx.confirm?.({
      title: 'Удалить RustDesk Server?',
      message: 'Контейнеры и ключ RustDesk будут удалены с ноды. Клиенты больше не смогут подключаться. Правила фаервола, созданные панелью, тоже будут удалены.',
      danger: true,
      confirmLabel: 'Удалить',
    });
    if (!confirmed || destroyed) return;
    busy = 'remove';
    error = '';
    render();
    try {
      await apiFetch(ctx, `/servers/${server.id}`, { method: 'DELETE' });
      if (destroyed) return;
      state = {
        status: 'not_installed',
        hbbs: 'missing',
        hbbr: 'missing',
        id_server: server.host,
        relay_server: relayAddress(server.host),
        public_key: null,
        settings: normalizeSettings(),
      };
      saved = null;
      settingsDraft = null;
      ctx.toast?.('RustDesk Server удалён', 'success');
      ctx.onChanged?.();
    } catch (err) {
      if (!destroyed) {
        error = err instanceof Error ? err.message : 'Ошибка удаления RustDesk';
        ctx.toast?.(error, 'error');
      }
    } finally {
      if (!destroyed) {
        busy = null;
        render();
      }
    }
  }

  function render() {
    if (destroyed) return;
    copyItems.clear();
    configItems.clear();
    const server = currentServer();
    lastServerFingerprint = serverFingerprint();
    const key = publicKey();
    const idServer = state?.id_server ?? server.host;
    const relayServer = state?.relay_server ?? relayAddress(server.host);
    const statusLabel = state ? STATUS_LABEL[state.status] : key ? 'Статус не проверен' : 'Не установлен';
    const statusClass = state ? STATUS_CLASS[state.status] : key ? 'bg-warn-soft text-warn' : 'bg-soft text-muted';
    const removable = state ? state.status !== 'not_installed' || Boolean(key) : Boolean(key || saved?.installed);
    const mismatch = Boolean(state?.relay_mismatch);
    const fields = connectionFields(idServer, relayServer, key);
    const settings = currentSettings();
    const quickConfig = rustdeskConfigString(idServer, relayServer, key);

    container.innerHTML = `<section data-server-card="${Number(server.id)}" class="bg-card border border-line rounded-2xl p-4 space-y-3" aria-label="RustDesk Server">
      <div class="flex flex-wrap items-center gap-2">
        <div class="flex items-center gap-2 min-w-0">
          ${icon('server', 'w-4 h-4 text-brand flex-shrink-0')}
          <h3 class="font-semibold text-sm text-ink">RustDesk Server</h3>
        </div>
        <span class="rounded-full px-2.5 py-1 text-xs font-semibold ${statusClass}">${esc(statusLabel)}</span>
        ${ctx.readOnly || remote ? '' : `<div class="flex flex-wrap gap-2 ml-auto">
          <button type="button" data-action="refresh" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-ink btn-press disabled:opacity-50" ${busy ? 'disabled' : ''} aria-label="Проверить статус RustDesk">
            ${icon('refresh', `h-3.5 w-3.5 ${busy === 'refresh' ? 'animate-spin' : ''}`)}
            Проверить
          </button>
          <button type="button" data-action="install" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg bg-brand px-3 text-xs font-bold text-on-accent btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
            ${icon('server', 'h-3.5 w-3.5')}
            ${removable && !state ? 'Применить настройки' : esc(actionLabel(state, mismatch))}
          </button>
          ${removable ? disclosure(container, 'service-' + Number(server.id), 'Обслуживание', `
            <div class="flex flex-wrap gap-2">
              ${maintenanceButtons(removable, busy, (name) => `data-action="${name}"`)}
              <button type="button" data-action="remove" class="min-h-10 inline-flex items-center gap-1.5 rounded-lg border border-line bg-soft px-3 text-xs text-bad btn-press disabled:opacity-50" ${busy ? 'disabled' : ''}>
                ${icon('trash', 'h-3.5 w-3.5')}
                Удалить
              </button>
            </div>
          `) : ''}
        </div>`}
      </div>

      ${remote ? `<p class="text-xs text-muted">Установить RustDesk на ноду партнёра может только её владелец.</p>` : `
        ${disclosure(container, (removable ? 'settings-' : 'setup-') + Number(server.id), 'Настройки сервера', settingsBox(settings, ctx.readOnly || Boolean(busy)), !removable || mismatch)}
        <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
          ${disclosure(container, 'connection-' + Number(server.id), 'Адреса и публичный ключ', fields.map(([label, value]) => renderField(label, value)).join(''))}
        </div>
        ${renderQuickConfig(configItems, copyItems, quickConfig)}
        ${mismatchWarning(state)}
        ${error ? `<p role="alert" class="text-xs text-bad">${esc(error)}</p>` : ''}
        ${busy ? `<p role="status" class="text-xs text-muted">${esc(BUSY_LABEL[busy] || 'Операция RustDesk…')}</p>` : ''}
      `}
    </section>`;

    container.querySelector('[data-action="refresh"]')?.addEventListener('click', () => void refresh());
    container.querySelector('[data-action="install"]')?.addEventListener('click', () => void install());
    container.querySelector('[data-action="remove"]')?.addEventListener('click', () => void remove());
    container.querySelector('[data-action="restart"]')?.addEventListener('click', () => void restart());
    container.querySelector('[data-action="update"]')?.addEventListener('click', () => void update());
    container.querySelector('[data-action="logs"]')?.addEventListener('click', () => void showLogs());
    container.querySelector('[data-action="rotate"]')?.addEventListener('click', () => void rotateKey());
    container.querySelectorAll('[data-copy]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = copyItems.get(button.getAttribute('data-copy'));
        if (item) void copyValue(ctx, item.label, item.value);
      });
    });
    container.querySelectorAll('[data-qr]').forEach((button) => {
      button.addEventListener('click', () => {
        const item = configItems.get(button.getAttribute('data-qr'));
        if (item) openQrDialog(container, ctx, item);
      });
    });
    container.querySelectorAll('[data-setting]').forEach((checkbox) => {
      checkbox.addEventListener('change', () => {
        settingsDraft = {
          ...currentSettings(),
          [checkbox.getAttribute('data-setting')]: checkbox.checked ? 1 : 0,
        };
      });
    });
  }

  render();
  void loadSaved();
  if (canManage) void refreshInitial();
  const timer = setInterval(() => {
    if (!destroyed && serverFingerprint() !== lastServerFingerprint) render();
  }, 2000);

  return () => {
    destroyed = true;
    clearInterval(timer);
  };
}
