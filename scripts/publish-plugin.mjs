#!/usr/bin/env node
// Публикация плагина в catalog.json: пересчитывает SHA-256 бандлов, закрепляет URL
// на текущий HEAD-коммит, повышает версию и добавляет запись в changelog.
//
// Порядок: сначала коммит с кодом плагина, затем этот скрипт, затем коммит каталога.
//
//   node scripts/publish-plugin.mjs <plugin-id> [--version X.Y.Z] [--date YYYY-MM-DD] --change "текст" [--change ...]
//
// Без --version повышает patch-компонент. Для docker-service плагинов без client.mjs
// обновляются только версия и changelog.
import { publishWorkerIndex } from './publish-extensions.mjs';
import { runtimePath, runtimeUrl } from './lib/runtime.mjs';
import { readCommitted, sha256 } from './lib/artifacts.mjs';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareVersions, SEMVER_RE } from './plugin-version.mjs';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

export function bumpPatch(version) {
  const match = version.match(/^(\d+)\.(\d+)\.(\d+)([-.][a-zA-Z0-9.]+)?$/);
  if (!match) throw new Error(`Некорректная версия ${version}`);
  return `${Number(match[1])}.${Number(match[2])}.${Number(match[3]) + 1}`;
}

/** Применяет публикацию к данным каталога: новая версия, changelog, бандлы по pinCommit. */
export function applyPublish(catalog, pluginId, { version, date, changes, pinCommit, hashes }) {
  const plugin = catalog.plugins.find((p) => p.id === pluginId);
  if (!plugin) throw new Error(`Плагин ${pluginId} не найден в catalog.json`);
  if (!SEMVER_RE.test(version)) throw new Error(`Версия ${version} не соответствует X.Y.Z`);
  if (compareVersions(version, plugin.version) <= 0) {
    throw new Error(`${pluginId}: версия ${version} должна быть выше ${plugin.version}`);
  }
  plugin.version = version;
  if (!Array.isArray(plugin.changelog)) plugin.changelog = [];
  plugin.changelog.unshift({ version, date, changes });
  if (hashes) {
    plugin.runtime ??= {};
    for (const kind of ['server','client']) {
      if (!hashes[kind]) continue;
      plugin.runtime[kind + '_url'] = runtimeUrl(pluginId, kind, pinCommit);
      plugin.runtime[kind + '_sha256'] = hashes[kind];
    }
  }
  return plugin;
}

function main() {
  const args = process.argv.slice(2);
  const pluginId = args[0];
  if (!pluginId || pluginId.startsWith('-')) {
    console.error('Использование: node scripts/publish-plugin.mjs <plugin-id> [--version X.Y.Z] [--date YYYY-MM-DD] --change "текст" [--change ...]');
    process.exit(2);
  }
  const changes = [];
  let version;
  let date;
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === '--change') changes.push(args[++i]);
    else if (args[i] === '--version') version = args[++i];
    else if (args[i] === '--date') date = args[++i];
    else {
      console.error(`Неизвестный аргумент: ${args[i]}`);
      process.exit(2);
    }
  }
  if (!changes.length || changes.some((c) => !c || !c.trim())) {
    console.error('Нужна хотя бы одна непустая запись --change');
    process.exit(2);
  }
  date = date || new Date().toISOString().slice(0, 10);

  const catalogPath = path.join(repoRoot, 'catalog.json');
  const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
  const plugin = catalog.plugins.find((p) => p.id === pluginId);
  if (!plugin) {
    console.error(`Плагин ${pluginId} не найден в catalog.json`);
    process.exit(1);
  }
  version = version || bumpPatch(plugin.version);

  const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();
  if (!/^[0-9a-f]{40}$/.test(head)) {
    console.error('Не удалось определить HEAD-коммит');
    process.exit(1);
  }

  const dockerClient = plugin.kind === 'docker-service' && fs.existsSync(path.join(repoRoot, 'plugins', pluginId, 'client.mjs'));
  let hashes;
  if (plugin.runtime || dockerClient) {
    hashes = {};
    for (const kind of ['server', 'client']) {
      if (kind === 'server' && plugin.kind === 'docker-service') continue;
      if (kind === 'client' && !dockerClient && !plugin.runtime?.client_url) continue;
      const file = runtimePath(pluginId, kind);
      const committed = readCommitted(head, file, repoRoot);
      if (!committed.equals(fs.readFileSync(path.join(repoRoot, file)))) {
        throw new Error(file + ' отличается от HEAD — сначала закоммитьте изменения плагина');
      }
      hashes[kind] = sha256(committed);
    }
  }
  applyPublish(catalog, pluginId, { version, date, changes, pinCommit: head, hashes });
  if (plugin.runtime && fs.existsSync(path.join(repoRoot,'plugins',pluginId,'worker.sh'))) {
    const file = 'plugins/' + pluginId + '/worker.sh';
    const bytes = readCommitted(head, file, repoRoot);
    if (!bytes.equals(fs.readFileSync(path.join(repoRoot,file)))) throw new Error('Сначала зафиксируйте ' + file);
    plugin.runtime.worker = { abi: 1, commit: head, sha256: sha256(bytes) };
  }
  if (['amneziawg','vless-reality'].includes(pluginId)) {
    const dir = 'shared/modules/vpn/';
    const module = JSON.parse(readCommitted(head,dir+'module.json',repoRoot));
    for (const part of ['server','client']) {
      const file = dir+part+'.mjs';
      const committed = readCommitted(head,file,repoRoot);
      if (!committed.equals(fs.readFileSync(path.join(repoRoot,file)))) throw new Error('Сначала зафиксируйте ' + file);
      module[part+'_url'] = 'https://raw.githubusercontent.com/ghostoftheeleven/velafall-plugins/'+head+'/'+file;
      module[part+'_sha256'] = sha256(committed);
    }
    const prior = plugin.runtime.module;
    if (prior && (prior.server_sha256 !== module.server_sha256 || prior.client_sha256 !== module.client_sha256) &&
        compareVersions(module.version,prior.version) <= 0) throw new Error('Поднимите версию общего модуля VPN');
    plugin.runtime.module = module;
    if (!plugin.min_panel_version || compareVersions(plugin.min_panel_version,'0.3.67') < 0) plugin.min_panel_version = '0.3.67';
  }
  if (plugin.runtime?.worker) publishWorkerIndex(head, repoRoot);
  fs.writeFileSync(catalogPath, `${JSON.stringify(catalog, null, 2)}\n`);
  console.log(`${pluginId}: опубликована версия ${version} (коммит ${head.slice(0, 12)})`);
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) main();
