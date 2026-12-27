#!/usr/bin/env node
// Закрепление docker-образов по digest (@sha256:…) в каталоге и runtime-плагинах.
//
// Теги образов мутабельны: floating-теги вроде stalwart:v1 и caddy:2-alpine молча
// подставляют новый образ при каждой установке, а даже точные теги реестр может
// перезаписать задним числом. Digest — единственная гарантия, что на ноде пользователя
// разворачивается ровно тот образ, который был проверен при публикации плагина.
//
// Режимы:
//   node scripts/image-pins.mjs check    — проверить, что все образы закреплены (для CI)
//   node scripts/image-pins.mjs resolve  — показать актуальные digest, ничего не меняя
//   node scripts/image-pins.mjs pin      — переписать файлы, подставив актуальные digest
//
// Осознанные исключения:
//   - ghcr.io/ghostoftheeleven/midnight-protocol: образ собирается из этого же
//     репозитория после публикации, digest на момент коммита не существует; согласованность
//     версий проверяет check-midnight-version.mjs, тег всегда точный (__version__).
//   - amneziavpn/amneziawg-go:latest: сознательное исключение — обновление использует
//     immutable image id контейнера, а сама ссылка переопределяется переменной AWG_IMAGE
//     (поэтому сканер её и не находит: она внутри ${AWG_IMAGE:-…}).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

const EXCEPTIONS = [
  {
    pattern: /^ghcr\.io\/ghostoftheeleven\/midnight-protocol:/,
    reason: 'образ собирается из этого репозитория после коммита; версию гарантирует check-midnight-version.mjs',
  },
  {
    pattern: /^amneziavpn\/amneziawg-go:latest$/,
    reason: 'обновление по immutable image id; ссылка переопределяется AWG_IMAGE',
  },
];

const ACCEPT_HEADER = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

const DIGEST_RE = /@sha256:[0-9a-f]{64}/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

/** Разбирает ссылку на образ в registry/repository/tag/digest. Digest, если есть, отбрасывается в отдельное поле. */
export function parseImageRef(ref) {
  const digestMatch = ref.match(DIGEST_RE);
  const digest = digestMatch ? digestMatch[0].slice(1) : null;
  const bare = ref.replace(DIGEST_RE, '');

  const slash = bare.lastIndexOf('/');
  const colon = bare.lastIndexOf(':');
  if (colon === -1 || colon < slash) return null;
  const namePart = bare.slice(0, colon);
  const tag = bare.slice(colon + 1);
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/i.test(tag) || !namePart) return null;

  const components = namePart.split('/');
  const first = components[0];
  let registry = 'registry-1.docker.io';
  let repository = namePart;
  if (components.length > 1 && (first.includes('.') || first.includes(':') || first === 'localhost')) {
    registry = first;
    repository = components.slice(1).join('/');
  }
  if (registry === 'docker.io' || registry === 'index.docker.io') registry = 'registry-1.docker.io';
  if (registry === 'registry-1.docker.io' && !repository.includes('/')) {
    repository = `library/${repository}`;
  }
  if (!/^[a-z0-9]+(?:[._/-][a-z0-9]+)*$/.test(repository)) return null;
  // Чисто числовые «имена» — это порты (443:443) или uid (65534:65534), а не образы.
  const leafName = repository.split('/').pop();
  if (/^\d+$/.test(leafName)) return null;
  return { registry, repository, tag, digest };
}

function parseAuthenticate(header) {
  if (!header || !/^Bearer\s/i.test(header)) return null;
  const params = {};
  for (const match of header.matchAll(/(\w+)="([^"]*)"/g)) params[match[1]] = match[2];
  return params.realm ? params : null;
}

/** Запрашивает digest манифеста (индекса платформ) тега через стандартный OCI token flow. */
export async function resolveImageDigest(ref, { fetchImpl = fetch } = {}) {
  const parsed = parseImageRef(ref);
  if (!parsed) throw new Error(`Некорректная ссылка на образ: ${ref}`);
  const manifestUrl = `https://${parsed.registry}/v2/${parsed.repository}/manifests/${parsed.tag}`;
  const headers = { accept: ACCEPT_HEADER };

  let res = await fetchImpl(manifestUrl, { headers });
  if (res.status === 401) {
    const auth = parseAuthenticate(res.headers.get('www-authenticate'));
    if (!auth) throw new Error(`${ref}: реестр не предложил bearer-авторизацию`);
    const tokenUrl = new URL(auth.realm);
    if (auth.service) tokenUrl.searchParams.set('service', auth.service);
    tokenUrl.searchParams.set('scope', auth.scope || `repository:${parsed.repository}:pull`);
    const tokenRes = await fetchImpl(tokenUrl, {});
    if (!tokenRes.ok) throw new Error(`${ref}: не удалось получить анонимный токен (HTTP ${tokenRes.status})`);
    const tokenBody = await tokenRes.json();
    const token = tokenBody.token ?? tokenBody.access_token;
    if (!token) throw new Error(`${ref}: в ответе реестра нет токена`);
    res = await fetchImpl(manifestUrl, { headers: { ...headers, authorization: `Bearer ${token}` } });
  }
  if (!res.ok) throw new Error(`${ref}: манифест недоступен (HTTP ${res.status})`);
  const digest = res.headers.get('docker-content-digest');
  if (!digest || !SHA256_RE.test(digest)) throw new Error(`${ref}: реестр не вернул sha256 digest`);
  return digest;
}

/** Собирает pinned-ссылку: сохраняет тег для читаемости, digest делает её точной. */
export function pinnedRef(ref, digest) {
  const parsed = parseImageRef(ref);
  if (!parsed) throw new Error(`Некорректная ссылка на образ: ${ref}`);
  return `${ref.replace(DIGEST_RE, '')}@${digest}`;
}

// Извлечение кандидатов только из однозначных синтаксических позиций: свободный поиск
// образоподобных строк тонет в ложных срабатываниях (порты 443:443, uid 65534:65534, IPv6).
const JS_IMAGE_CONST_RE = /(?:const|let|var)\s+[A-Z_]*IMAGE[A-Z_]*\s*=\s*'([^'\\]+)'/g;
const SHELL_IMAGE_ASSIGN_RE = /(?:^|[\s"'])[A-Z_]*IMAGE[A-Z_]*=(?!["'`$\\])([a-z0-9][a-z0-9./:@-]*)/gm;
const DOCKER_PULL_LITERAL_RE = /docker\s+pull\s+(?:--[\w-]+\s+)*(?!["'`$\\])([a-z0-9][a-z0-9./:@-]*)/g;
const DOCKERFILE_FROM_RE = /^FROM\s+(?!scratch(?:\s|$))([\w./:@-]+)\s*(?:AS\s+\w+\s*)?$/gim;

const IMAGE_SHAPE_RE = /^[a-z0-9][a-z0-9./-]*:[a-z0-9][a-z0-9._-]*(@sha256:[0-9a-f]{64})?$/;

function pushRef(out, candidate, source) {
  if (!candidate || candidate.includes('${') || !IMAGE_SHAPE_RE.test(candidate)) return;
  if (!parseImageRef(candidate)) return;
  const key = candidate.replace(DIGEST_RE, '');
  if (!out.has(key)) out.set(key, { ref: candidate, sources: new Set(), digests: new Set(), pinnedOccurrences: 0, unpinnedOccurrences: 0 });
  const entry = out.get(key);
  const digest = candidate.match(DIGEST_RE)?.[0];
  if (digest) {
    entry.digests.add(digest);
    entry.ref = candidate;
    entry.pinnedOccurrences += 1;
  } else {
    entry.unpinnedOccurrences += 1;
  }
  entry.sources.add(source);
}

/** Извлекает ссылки на образы из исходников JS и сценариев установки. */
export function extractPluginImageRefs(text, source = 'plugin', out = new Map()) {
  for (const match of text.matchAll(JS_IMAGE_CONST_RE)) pushRef(out, match[1], source);
  for (const match of text.matchAll(SHELL_IMAGE_ASSIGN_RE)) pushRef(out, match[1], source);
  for (const match of text.matchAll(DOCKER_PULL_LITERAL_RE)) pushRef(out, match[1], source);
  return out;
}

/** Извлекает базовые образы из Dockerfile. */
export function extractDockerfileImageRefs(text, source = 'Dockerfile', out = new Map()) {
  for (const match of text.matchAll(DOCKERFILE_FROM_RE)) pushRef(out, match[1], source);
  return out;
}

export function isException(ref) {
  return EXCEPTIONS.find(({ pattern }) => pattern.test(ref.replace(DIGEST_RE, ''))) ?? null;
}

/**
 * Заменяет вхождения ссылки (с digest или без) на pinned-вариант, но только в позициях,
 * где ссылка является значением: целый строковый литерал ('ref'/"ref"), значение
 * shell-присваивания IMAGE…=ref или базовый образ FROM. Свободные упоминания в прозе
 * (changelog, описания) не трогаем — там тег часто важен как часть текста.
 */
export function pinTextOccurrences(text, bareRef, pinned) {
  const escaped = bareRef.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const digest = '(?:@sha256:[0-9a-f]{64})?';
  const boundary = '(?![\\w@/.-])';
  const patterns = [
    new RegExp(`"${escaped}${digest}"`, 'g'),
    new RegExp(`'${escaped}${digest}'`, 'g'),
    new RegExp(`([A-Z_]*IMAGE[A-Z_]*=)${escaped}${digest}${boundary}`, 'g'),
    new RegExp(`(FROM\\s+)${escaped}${digest}${boundary}`, 'g'),
    new RegExp(`(docker\\s+pull\\s+(?:--[\\w-]+\\s+)*)${escaped}${digest}${boundary}`, 'g'),
  ];
  let out = text;
  for (const re of patterns) {
    out = out.replace(re, (match, prefix = '') => {
      if (match.startsWith('"')) return `"${pinned}"`;
      if (match.startsWith("'")) return `'${pinned}'`;
      return `${prefix}${pinned}`;
    });
  }
  return { text: out };
}

/** Собирает карту образов по каталогу, исходным файлам плагинов и Dockerfile. */
export function collectImageRefs(root = repoRoot) {
  const refs = new Map();
  const catalogPath = path.join(root, 'catalog.json');
  if (fs.existsSync(catalogPath)) {
    const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
    for (const plugin of catalog.plugins ?? []) {
      if (plugin?.docker?.image) pushRef(refs, plugin.docker.image, 'catalog.json');
    }
  }

  for (const file of pluginInputs(root)) {
    const source = path.relative(root, file).split(path.sep).join('/');
    const extract = path.basename(file) === 'Dockerfile' ? extractDockerfileImageRefs : extractPluginImageRefs;
    extract(fs.readFileSync(file, 'utf8'), source, refs);
  }
  return refs;
}

// Pin the same sources that were scanned. build-workers.mjs regenerates the
// runtime bundles and the corresponding WSS workers from those sources.
function* pluginInputs(root) {
  const pluginsDir = path.join(root, 'plugins');
  if (!fs.existsSync(pluginsDir)) return;
  for (const entry of fs.readdirSync(pluginsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const dir = path.join(pluginsDir, entry.name);
    const runtime = path.join(dir, 'runtime.mjs');
    const bundle = path.join(dir, 'server.mjs');
    if (fs.existsSync(runtime)) {
      yield runtime;
      const scripts = path.join(dir, 'scripts');
      if (fs.existsSync(scripts)) {
        for (const name of fs.readdirSync(scripts).sort()) {
          if (name.endsWith('.sh')) yield path.join(scripts, name);
        }
      }
    } else if (fs.existsSync(bundle)) yield bundle;
    const dockerfile = path.join(dir, 'Dockerfile');
    if (fs.existsSync(dockerfile)) yield dockerfile;
  }
}

async function main() {
  const mode = process.argv[2] ?? 'check';
  if (!['check', 'resolve', 'pin', 'preview'].includes(mode)) {
    console.error('Использование: node scripts/image-pins.mjs [check|resolve|pin|preview]');
    process.exit(2);
  }
  const refs = collectImageRefs(repoRoot);
  const unpinned = [];
  const conflicts = [];
  const exceptions = [];
  const pinnedAlready = [];
  const todo = new Map();

  for (const [bare, entry] of refs) {
    const exception = isException(bare);
    if (exception) {
      exceptions.push(`${bare} — ${exception.reason}`);
      continue;
    }
    if (entry.digests.size > 1) {
      conflicts.push(bare + ' (' + [...entry.sources].join(', ') + ')');
    } else if (entry.unpinnedOccurrences > 0 || !entry.digests.size) {
      unpinned.push(bare);
    } else {
      pinnedAlready.push(bare);
    }
    // pin-режим обновляет и устаревшие digest, а не только отсутствующие: проверяем все ссылки.
    if (mode !== 'check') todo.set(bare, entry);
  }

  if (mode === 'check') {
    for (const line of exceptions) console.log(`skip  ${line}`);
    for (const bare of pinnedAlready) console.log(`pin   ${bare}`);
    if (unpinned.length || conflicts.length) {
      for (const label of conflicts) console.error('РАЗНЫЕ DIGEST  ' + label);
      for (const bare of unpinned) console.error(`НЕ ЗАКРЕПЛЁН  ${bare}`);
      console.error(`\n${unpinned.length + conflicts.length} образ(ов) без однозначного digest — выполните: node scripts/image-pins.mjs pin`);
      process.exit(1);
    }
    console.log('все образы закреплены по digest');
    return;
  }

  const resolved = new Map();
  for (const [bare] of mode === 'pin' ? todo : refs) {
    if (isException(bare)) continue;
    const digest = await resolveImageDigest(bare);
    resolved.set(bare, digest);
    console.log(`${bare} -> ${digest}`);
  }

  if (mode === 'resolve') return;

  const changedFiles = updateImageFiles(repoRoot, resolved, mode);
  if (changedFiles.length) {
    console.log(mode === 'preview' ? '\nбудут изменены файлы:' : '\nобновлены файлы:');
    for (const f of changedFiles) console.log(`- ${f}`);
  } else {
    console.log('\nвсе ссылки уже актуальны');
  }
}

export function updateImageFiles(root, resolved, mode) {
  const changedFiles = [];
  for (const file of [path.join(root, 'catalog.json'), ...pluginInputs(root)]) {
    let text = fs.readFileSync(file, 'utf8');
    let changed = false;
    for (const [bare, digest] of resolved) {
      const pinned = pinnedRef(bare, digest);
      const result = pinTextOccurrences(text, bare, pinned);
      if (result.text !== text) {
        text = result.text;
        changed = true;
      }
    }
    if (changed) {
      if (mode === 'pin') fs.writeFileSync(file, text);
      changedFiles.push(path.relative(root, file));
    }
  }
  return changedFiles;
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
