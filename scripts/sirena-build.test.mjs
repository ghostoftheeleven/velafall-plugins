import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { readText } from './lib/artifacts.mjs';
import { bundleModules } from './lib/esm.mjs';

function temporaryDirectory(t) {
  const directory = mkdtempSync(join(tmpdir(), 'sirena-build-'));
  t.after(() => rmSync(directory, { force: true, recursive: true }));
  return directory;
}

test('сборка сервера без готовых файлов восстанавливает автономную утилиту и бандл', async t => {
  const cwd = temporaryDirectory(t);
  const script = 'scripts/build-sirena.mjs';
  const sources = ['core', 'runtime', 'collector.py', 'deployment.mjs'].map(name => 'plugins/sirena/' + name);
  for (const path of ['scripts/lib', script, ...sources]) {
    cpSync(new URL('../' + path, import.meta.url), join(cwd, path), { recursive: true });
  }
  const build = (...args) => execFileSync(process.execPath, [script, ...args], { cwd, stdio: 'pipe' });
  build();
  build('--check');
  const server = join(cwd, 'plugins/sirena/server.mjs');
  const expected = readText('plugins/sirena/server.mjs');
  assert.equal(readFileSync(server, 'utf8'), expected);
  const api = await import(pathToFileURL(server));
  assert.equal(typeof api.register, 'function');
  assert.equal(api.AGENT_SCRIPT, readText('plugins/sirena/collector.py'));
  assert.equal(api.sirenaToolSource(), readText('plugins/sirena/standalone.mjs'));
  assert.equal(readFileSync(join(cwd, 'plugins/sirena/standalone.mjs'), 'utf8'), api.sirenaToolSource());
  appendFileSync(join(cwd, 'plugins/sirena/runtime/nodes.mjs'), '\n// changed\n');
  assert.throws(() => build('--check'), /Rebuild/);
  assert.equal(readFileSync(server, 'utf8'), expected);
});

test('общий сборщик отклоняет циклы, псевдонимы, отсутствующие имена и импорты за пределами каталога', async t => {
  const dir = temporaryDirectory(t);
  const write = source => writeFileSync(join(dir, 'entry.mjs'), source);
  const build = () => bundleModules(pathToFileURL(dir).href);
  writeFileSync(join(dir, 'view.mjs'), "import { show } from './entry.mjs';\nexport const draw = () => show();");
  write("import { draw } from './view.mjs';\nexport function show() {}");
  await assert.rejects(build, /Circular import/);
  write("import { draw as render } from './view.mjs';");
  await assert.rejects(build, /original binding/);
  write("import { draw } from '../view.mjs';");
  await assert.rejects(build, /Unsupported import/);
  write("import { now } from 'node:perf_hooks';");
  await assert.rejects(build, /Unsupported import/);
  writeFileSync(join(dir, 'view.mjs'), 'export const draw = () => 1;');
  write("import { missing } from './view.mjs';");
  await assert.rejects(build, /does not provide an export/);
});
