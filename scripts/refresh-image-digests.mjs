#!/usr/bin/env node
// Еженедельное обновление закреплённых digest: перевычисляет digest всех образов,
// коммитит изменения бандлов и публикует затронутые плагины в каталоге.
// Запускается из update-image-digests.yml на отдельной ветке; PR проходит ревью.
//
//   node scripts/refresh-image-digests.mjs          — выполнить и вывести сводку
//   node scripts/refresh-image-digests.mjs --check  — только показать, что изменилось бы
import { execFileSync, execSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractPluginImageRefs } from './image-pins.mjs';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const dryRun = process.argv.includes('--check');

function git(args) {
  return execSync(`git ${args}`, { cwd: repoRoot, encoding: 'utf8' }).trim();
}

function catalogDockerImages(file) {
  if (!fs.existsSync(file)) return {};
  const catalog = JSON.parse(fs.readFileSync(file, 'utf8'));
  const out = {};
  for (const plugin of catalog.plugins ?? []) {
    if (plugin?.docker?.image) out[plugin.id] = plugin.docker.image;
  }
  return out;
}

function main() {
  if (dryRun) {
    execFileSync(process.execPath, [path.join(repoRoot, 'scripts/image-pins.mjs'), 'preview'], { cwd: repoRoot, stdio: 'inherit' });
    return;
  }
  if (git('status --porcelain')) {
    console.error('Рабочее дерево должно быть чистым перед обновлением digest');
    process.exit(2);
  }

  const catalogPath = path.join(repoRoot, 'catalog.json');
  const dockerBefore = catalogDockerImages(catalogPath);

  execSync(`${process.execPath} ${path.join(repoRoot, 'scripts/image-pins.mjs')} pin`, { cwd: repoRoot, stdio: 'inherit' });
  execFileSync(process.execPath, [path.join(repoRoot, 'scripts/build-workers.mjs')], { cwd: repoRoot, stdio: 'inherit' });

  const changed = git('diff --name-only').split('\n').filter(Boolean);
  if (!changed.length) {
    console.log('digest актуальны, обновление не требуется');
    return;
  }
  console.log('\nизменённые файлы:');
  for (const f of changed) console.log(`- ${f}`);
  const dockerAfter = catalogDockerImages(catalogPath);
  const dockerServiceAffected = Object.keys(dockerAfter).filter((id) => dockerBefore[id] !== dockerAfter[id]);
  const pluginDirs = [...new Set(changed.map((f) => f.match(/^plugins\/([^/]+)\//)?.[1]).filter(Boolean))];
  const runtimeAffected = pluginDirs.filter((id) => changed.includes(`plugins/${id}/server.mjs`));

  if (pluginDirs.length) {
    git('add plugins/');
    git('commit -q -m "chore(plugins): refresh pinned image digests"');
    console.log(`\nбандл-коммит: ${git('rev-parse --short HEAD')}`);
  }

  const today = new Date().toISOString().slice(0, 10);
  const published = [];
  const publish = (id, text) => {
    const result = spawnSync(
      process.execPath,
      [path.join(repoRoot, 'scripts/publish-plugin.mjs'), id, '--date', today, '--change', text],
      { cwd: repoRoot, stdio: 'inherit' },
    );
    if (result.status !== 0) throw new Error(`publish-plugin ${id} завершился с ошибкой`);
    published.push(id);
  };
  for (const id of runtimeAffected) {
    const serverText = fs.readFileSync(path.join(repoRoot, 'plugins', id, 'server.mjs'), 'utf8');
    const images = [...extractPluginImageRefs(serverText).keys()].map((ref) => ref.replace(/@sha256:[0-9a-f]{64}/, '')).join(', ');
    publish(id, `Обновлён digest закреплённых Docker-образов (${images}): реестр отдаёт новое содержимое — проверено еженедельной автоматикой.`);
  }
  for (const id of dockerServiceAffected) {
    if (runtimeAffected.includes(id)) continue;
    const image = dockerAfter[id].replace(/@sha256:[0-9a-f]{64}/, '');
    publish(id, `Обновлён digest закреплённого Docker-образа (${image}): реестр отдаёт новое содержимое — проверено еженедельной автоматикой.`);
  }

  if (git('status --porcelain -- catalog.json')) {
    git('add catalog.json extensions.json');
    const ids = published.join(', ') || 'docker-service';
    git(`commit -q -m "chore(catalog): publish digest refresh (${ids})"`);
    console.log(`каталог-коммит: ${git('rev-parse --short HEAD')}`);
  }

  console.log(`\nPUBLISHED=${published.join(',') || 'none'}`);
  console.log(`RUNTIME_BUNDLE=${pluginDirs.length ? 'yes' : 'no'}`);
}

main();
