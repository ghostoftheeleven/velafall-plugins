import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readText, sha256 } from './lib/artifacts.mjs';
import { workers, contract } from './lib/workers.mjs';
import { compareVersions } from './plugin-version.mjs';

test('worker contract describes the generated workers and installed types', () => {
  const catalog = JSON.parse(readText('catalog.json')).plugins;
  const ids = Object.values(workers).flat();
  assert.equal(ids.length, new Set(ids).size);
  for (const id of ids) {
    const file = readText('plugins/' + id + '/worker.sh');
    assert(file.length && sha256(file).length===64, id);
    const p = contract.profiles[id];
    const manifest = catalog.find(m => m.id === id);
    assert.equal(manifest.kind, p.installer === 'docker' ? 'docker-service' : 'runtime');
    assert(['none', 'address', 'domain'].includes(p.input));
    if (p.installer === 'protocol') assert(manifest.permissions.includes('protocols'));
    else assert(compareVersions(manifest.version,p.minimum) >= 0);
  }
});
