import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { compareVersions } from './plugin-version.mjs';
import { checkCatalog, PLUGIN_PERMISSIONS } from './lib/catalog.mjs';

const root = process.argv[2];
if (!root) throw new Error('Укажите каталог Velafall Panel');
const manifest = pathToFileURL(path.resolve(root, 'server/src/services/plugin-manifest.ts'));
const panel = await import(manifest.href);
const official = await import(pathToFileURL(path.resolve(root, 'server/src/plugins/official-catalog.ts')).href);
const raw = JSON.parse(readFileSync(new URL('../catalog.json', import.meta.url), 'utf8'));
const { plugins } = panel.validateCatalog(raw, true);
assert.equal(plugins.length, raw.plugins.length);
assert.deepEqual(PLUGIN_PERMISSIONS.toSorted(), official.PLUGIN_PERMISSIONS.toSorted(), 'Разрешения SDK');
const runtime = raw.plugins.find(plugin => plugin.kind === 'runtime' && !plugin.runtime?.module);
assert.ok(runtime, 'Для сверки SDK нужен хотя бы один runtime-плагин');
for (const sdk_version of [5, 6, 7]) {
  const cases = [undefined, [], ['db', 'db'], ['unknown'], ...PLUGIN_PERMISSIONS.map(key => [key])];
  for (const permissions of cases) {
    const probe = { ...runtime, sdk_version, permissions };
    const local = checkCatalog({ ...raw, plugins: [probe] });
    const validate = () => panel.validateManifest(probe, true);
    const label = `SDK ${sdk_version} permissions=${JSON.stringify(permissions)}`;
    if (local.errors.length) assert.throws(validate, label);
    else assert.doesNotThrow(validate, label);
  }
}
const versions = new Set(['1.0.0-beta', '1.0.0-rc.2', '1.0.0-rc.10', '1.0.0', '1.0.1']);
for (const plugin of raw.plugins) {
  versions.add(plugin.version);
  for (const entry of plugin.changelog ?? []) versions.add(entry.version);
}
for (const a of versions) {
  for (const b of versions) {
    assert.equal(Math.sign(compareVersions(a, b)), Math.sign(panel.compareVersions(a, b)), `${a} vs ${b}`);
  }
}
console.log(`Контракт панели: ${plugins.length} плагинов, ${versions.size} версий, ${PLUGIN_PERMISSIONS.length} разрешений SDK`);
