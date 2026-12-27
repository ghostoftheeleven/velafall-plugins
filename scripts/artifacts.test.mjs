import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { emit, readText } from './lib/artifacts.mjs';
import { workers } from './lib/workers.mjs';

test('check mode rejects missing and stale files without writing, normal builds skip unchanged files', t => {
  const dir = mkdtempSync(join(tmpdir(), 'plugin-build-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = pathToFileURL(join(dir, 'output.mjs'));
  assert.throws(() => emit(file, 'a', true), /Rebuild/);
  assert.equal(existsSync(file), false);
  emit(file, 'выпуск\n', false);
  const initial = statSync(file, { bigint: true }).mtimeNs;
  emit(file, 'выпуск\n', true);
  emit(file, 'выпуск\n', false);
  assert.throws(() => emit(file, 'выпуск\r\n', true), /Rebuild/);
  assert.equal(statSync(file, { bigint: true }).mtimeNs, initial);
  assert.equal(readFileSync(file, 'utf8'), 'выпуск\n');
  emit(file, 'следующий выпуск\n', false);
  assert.equal(readText(file), 'следующий выпуск\n');
});

test('each shipped worker is built once, included in the release list and is self-contained', () => {
  const root = new URL('../plugins/', import.meta.url);
  const available = readdirSync(root).filter(id => existsSync(new URL(id + '/worker.sh', root))).sort();
  const ids = Object.values(workers).flat().sort();
  assert.deepEqual(ids, available);
  const catalog = JSON.parse(readText('catalog.json')).plugins;
  assert.deepEqual(workers.docker.toSorted(), catalog.filter(p => p.kind === 'docker-service').map(p => p.id).sort());
  for (const id of ids) {
    const body = readText('plugins/' + id + '/worker.sh');
    assert.ok(Buffer.byteLength(body) <= 2 * 1024 * 1024, id);
    assert.equal(body.match(/^exec \/usr\/bin\/python3 -I - "\$1" 3<&0 <<'VELAFALL_WORKER'$/gm)?.length, 1, id);
    assert.equal(body.match(/^VELAFALL_WORKER$/gm)?.length, 1, id);
    assert.ok(body.endsWith('VELAFALL_WORKER\n'), id);
  }
});
