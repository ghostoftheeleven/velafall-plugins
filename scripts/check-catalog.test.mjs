import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkCatalog } from './lib/catalog.mjs';
import { sha256 } from './lib/artifacts.mjs';
import { applyPublish } from './publish-plugin.mjs';
import { checkUpgrade, compareVersions } from './plugin-version.mjs';

const scriptPath = fileURLToPath(new URL('./check-catalog.mjs', import.meta.url));
const fixtureRoot = fileURLToPath(new URL('./fixtures/check-catalog/', import.meta.url));

function runValidator(fixture) {
  return spawnSync(process.execPath, [scriptPath], {
    cwd: path.join(fixtureRoot, fixture),
    env: { ...process.env, CATALOG_BASE_SHA: '' },
    encoding: 'utf8',
  });
}

function errorsFor(catalog) {
  return checkCatalog(catalog).errors.join('\n');
}

function validCatalog() {
  return {
    schema_version: 1,
    name: 'Test catalog',
    plugins: [{
      id: 'test.service',
      name: 'Test Service',
      short_description: 'Тестовый сервис',
      description: 'Полное описание тестового сервиса',
      author: 'tester',
      category: 'service',
      version: '1.0.0',
      kind: 'docker-service',
      changelog: [{ version: '1.0.0', changes: ['initial'] }],
      docker: {
        image: 'python:3.12-alpine@sha256:' + 'f'.repeat(64),
        ports: [{ host: 8080, container: 8080 }],
      },
    }],
  };
}

function mutateCatalog(mutate) {
  const catalog = validCatalog();
  mutate(catalog, catalog.plugins[0], catalog.plugins[0].docker);
  return catalog;
}

test('publication rejects repeats and downgrades without mutating the catalog', () => {
  const catalog = validCatalog();
  for (const version of ['1.0.0', '0.9.9', '1.0.0-rc.1']) {
    assert.throws(() => applyPublish(catalog, 'test.service', { version }), /выше/);
    assert.deepEqual(catalog, validCatalog());
  }
  assert.ok(compareVersions('1.0.0-rc.10', '1.0.0-rc.2') > 0);
  assert.ok(compareVersions('1.0.0', '1.0.0-beta') > 0);
  const previous = catalog.plugins[0];
  assert.doesNotThrow(() => checkUpgrade(previous, structuredClone(previous)));
  assert.throws(() => checkUpgrade(previous, { ...previous, name: 'Changed' }), /выше/);
  assert.doesNotThrow(() => checkUpgrade(previous, { ...previous, version: '1.0.1' }));
});

test('catalog rejects repeated releases in history', () => {
  const catalog = validCatalog();
  catalog.plugins[0].changelog.push({ version: '1.0.0', changes: ['duplicate'] });
  assert.match(errorsFor(catalog), /strictly descending/);
});

function runtimeCatalog({ owner = 'ghostoftheeleven', repo = 'velafall-plugins', mutate } = {}) {
  const catalog = validCatalog();
  const plugin = catalog.plugins[0];
  const url = kind => `https://raw.githubusercontent.com/${owner}/${repo}/${'a'.repeat(40)}/plugins/test-runtime/${kind}.mjs`;
  delete plugin.docker;
  Object.assign(plugin, {
    id: 'test-runtime',
    kind: 'runtime',
    runtime: {
      server_url: url('server'),
      server_sha256: 'b'.repeat(64),
      client_url: url('client'),
      client_sha256: 'c'.repeat(64),
    },
  });
  mutate?.(plugin, catalog);
  return catalog;
}

test('accepts numeric schema_version 1', () => {
  const result = runValidator('schema-version-1');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /catalog\.json validation passed/);
});

const invalidFixtures = [
  ['schema-version-missing', /missing required schema_version; expected numeric value 1/],
  ['schema-version-string', /schema_version must be numeric value 1, got string "1"/],
  ['schema-version-unsupported', /unsupported schema_version 2; expected numeric value 1/],
];

for (const [fixture, expectedError] of invalidFixtures) {
  test(`rejects ${fixture.replaceAll('-', ' ')}`, () => {
    const result = runValidator(fixture);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, expectedError);
  });
}

test('the CLI rejects a canonical runtime URL that does not resolve in Git', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catalog-runtime-url-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(runtimeCatalog()));
  const result = spawnSync(process.execPath, [scriptPath], {
    cwd: dir, encoding: 'utf8', env: { ...process.env, CATALOG_BASE_SHA: '' },
  });
  assert.equal(result.status, 1, result.stdout);
  assert.doesNotMatch(result.stderr, /URL owner\/repo must be/);
  assert.match(result.stderr, /test-runtime.server: ref .* does not resolve to a commit/);
  assert.match(result.stderr, /test-runtime.client: ref .* does not resolve to a commit/);
});

test('the CLI checks the pinned bytes once per bundle even with a newer worktree', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'catalog-pinned-'));
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}));
  const ref = 'a'.repeat(40);
  const catalog = runtimeCatalog();
  const runtime = catalog.plugins[0].runtime;
  const worktree = path.join(dir, 'plugins', 'test-runtime');
  fs.mkdirSync(worktree, { recursive:true });
  for (const kind of ['server', 'client']) {
    const pinned = kind + '\r\n' + 'x'.repeat(1024 * 1024);
    fs.writeFileSync(path.join(dir, kind), pinned);
    fs.writeFileSync(path.join(worktree, kind + '.mjs'), 'local');
    runtime[kind + '_sha256'] = sha256(pinned);
  }
  fs.writeFileSync(path.join(dir, 'git'), `#!/bin/sh
echo "$1" >> calls
case "$1 $2" in
  "rev-parse --verify") test "$4" = "${ref}^{commit}" ;;
  "show ${ref}:plugins/test-runtime/server.mjs") cat server ;;
  "show ${ref}:plugins/test-runtime/client.mjs") cat client ;;
  *) exit 1 ;;
esac
`, {mode:0o755});
  const check = () => {
    fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(catalog));
    return spawnSync(process.execPath, [scriptPath], {
      cwd:dir, encoding:'utf8',
      env:{ ...process.env, CATALOG_BASE_SHA:'', PATH:dir + path.delimiter + process.env.PATH },
    });
  };
  const result = check();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.readFileSync(path.join(dir, 'calls'), 'utf8'), 'rev-parse\nshow\nshow\n');
  runtime.server_sha256 = sha256('local');
  const mismatch = check();
  assert.equal(mismatch.status, 1);
  assert.match(mismatch.stderr, /test-runtime\.server: SHA-256 mismatch/);
});

test('manifest validation is isolated, reports artifacts and leaves both inputs untouched', () => {
  const catalog = runtimeCatalog();
  const snapshot = structuredClone(catalog);
  const old = structuredClone(catalog.plugins);
  old[0].name = 'Older name, unchanged version';
  assert.match(checkCatalog(catalog, old).errors.join('\n'), /должна быть выше/);
  assert.deepEqual(checkCatalog(catalog, snapshot.plugins), {
    errors: [],
    artifacts: ['server', 'client'].map(kind => ({
      ref: 'a'.repeat(40), label: 'test-runtime.' + kind, path: `plugins/test-runtime/${kind}.mjs`,
      expectedHash: (kind === 'server' ? 'b' : 'c').repeat(64),
    })),
  });
  assert.deepEqual(catalog, snapshot);
  assert.equal(old[0].name, 'Older name, unchanged version');
});

test('server and client are pinned to the same commit', () => {
  const catalog = runtimeCatalog();
  const { runtime } = catalog.plugins[0];
  runtime.client_url = runtime.client_url.replace('a'.repeat(40), 'd'.repeat(40));
  assert.match(errorsFor(catalog), /must point to the same commit/);
});

test('invalid inputs do not reach the Git adapter', () => {
  for (const catalog of [null, 1, { plugins: {} }, runtimeCatalog({ owner: 'other' })]) {
    const { errors, artifacts } = checkCatalog(catalog);
    assert.ok(errors.length > 0);
    assert.deepEqual(artifacts, []);
  }
});

for (const [name, override] of [
  ['wrong owner', { owner: 'example' }],
  ['wrong repo', { repo: 'other-plugins' }],
]) {
  test(`rejects runtime URLs with ${name}`, () => {
    assert.match(errorsFor(runtimeCatalog(override)), /URL owner\/repo must be ghostoftheeleven\/velafall-plugins/);
  });
}

function sdkCatalog(version, permissions) {
  return runtimeCatalog({ mutate(plugin) {
    plugin.sdk_version = version;
    if (permissions !== undefined) plugin.permissions = permissions;
  } });
}

const basePermissions = [
  'db', 'ssh', 'telegram', 'settings', 'scheduler', 'lifecycle',
  'tls', 'secrets', 'protocols', 'backups', 'subscriptions',
];
const sdk6Permissions = ['storage:read', 'storage:write', 'tasks:register', 'health:register', 'services:register'];

for (const version of [5, 6, 7]) {
  const valid = version === 5 ? basePermissions : [...basePermissions, ...sdk6Permissions];
  for (const [label, permissions] of [['no', []], ['all declared', valid]]) {
    test(`accepts ${label} permissions for SDK${version} runtime plugins`, () => {
      assert.deepEqual(checkCatalog(sdkCatalog(version, permissions)).errors, []);
    });
  }
  for (const [name, permissions, expectedError] of [
    ['missing permissions', undefined, /require a permissions array/],
    ['non-array permissions', 'db', /permissions must be an array of strings/],
    ['non-string permission', ['db', 42], /permissions entries must be non-empty strings/],
    ['unknown permission', ['db', 'database'], /unknown permission "database"/],
    ['duplicate permission', ['db', 'ssh', 'db'], /duplicate permission "db"/],
  ]) {
    test(`rejects SDK${version} runtime manifest with ${name}`, () => {
      assert.match(errorsFor(sdkCatalog(version, permissions)), expectedError);
    });
  }
}

for (const key of sdk6Permissions) {
  test(`${key} requires SDK6 or later and may appear only once`, () => {
    assert.match(errorsFor(sdkCatalog(5, [key])), /requires SDK 6 or later/);
    assert.deepEqual(checkCatalog(sdkCatalog(6, [key])).errors, []);
    assert.match(errorsFor(sdkCatalog(6, [key, key])), /duplicate permission/);
  });
}

for (const version of [1, 4]) {
  test(`does not require permissions for legacy SDK${version} runtime plugins`, () => {
    assert.deepEqual(checkCatalog(sdkCatalog(version)).errors, []);
  });
}

test('does not require permissions for SDK5 docker-service plugins', () => {
  const catalog = mutateCatalog((_, plugin) => {
    plugin.sdk_version = 5;
  });
  assert.deepEqual(checkCatalog(catalog).errors, []);
});

test('accepts a full docker-service spec with inputs, limits and output', () => {
  const catalog = mutateCatalog((_, plugin, docker) => {
    docker.env = { APP_SECRET: '{{secret:24}}', API_TOKEN: '{{input.API_TOKEN}}' };
    docker.volumes = ['test-data:/data'];
    docker.network_mode = 'bridge';
    docker.command = ['python', '/app/app.py'];
    docker.read_only = true;
    docker.inputs = [
      { key: 'API_TOKEN', label: 'Токен', type: 'password', required: true },
      { key: 'WORKERS', label: 'Воркеры', type: 'number', min: 1, max: 8, default: '2' },
    ];
    docker.memory_limit = '256m';
    docker.cpus = '0.5';
    docker.cap_drop = ['NET_RAW', 'SYS_ADMIN'];
    docker.output = [
      { label: 'Веб-адрес', value: 'http://{{host}}:{{port}}' },
      { label: 'Токен', value: '{{env.APP_SECRET}}' },
    ];
    plugin.sdk_version = 1;
    plugin.min_panel_version = '0.2.0';
  });
  assert.deepEqual(checkCatalog(catalog).errors, []);
});

test('accepts host network mode for official plugins', () => {
  const catalog = mutateCatalog((_, __, docker) => {
    docker.network_mode = 'host';
    delete docker.ports;
  });
  assert.deepEqual(checkCatalog(catalog).errors, []);
});

const invalidCases = [
  ...['ports', 'volumes', 'command', 'output'].map(key =>
    [`non-array docker.${key}`, (_, __, docker) => { docker[key] = {}; }, new RegExp(`docker[.]${key} must be an array`)]),
  ['missing catalog name', (catalog) => { delete catalog.name; }, /missing non-empty string name/],
  ['invalid plugin id', (_, plugin) => { plugin.id = 'Test.Service'; }, /id must match/],
  ['missing short_description', (_, plugin) => { delete plugin.short_description; }, /short_description/],
  ['too long short_description', (_, plugin) => { plugin.short_description = 'x'.repeat(201); }, /short_description/],
  ['invalid category', (_, plugin) => { plugin.category = 'games'; }, /invalid category/],
  ['invalid kind', (_, plugin) => { plugin.kind = 'script'; }, /invalid kind/],
  ['missing changelog entry version format', (_, plugin) => { plugin.changelog = [{ version: '1.0', changes: [] }]; plugin.version = '1.0'; }, /must match X\.Y\.Z/],
  ['changelog entry with invalid version', (_, plugin) => { plugin.changelog.push({ version: 'beta', changes: [] }); }, /changelog entry has invalid version/],
  ['sdk_version out of range', (_, plugin) => { plugin.sdk_version = 0; }, /sdk_version/],
  ['invalid min_panel_version', (_, plugin) => { plugin.min_panel_version = 'soon'; }, /min_panel_version/],
  ['untagged docker image', (_, __, docker) => { docker.image = 'python'; }, /explicit version tag or digest/],
  ['docker image without digest pin', (_, __, docker) => { docker.image = 'python:3.12-alpine'; }, /pinned by digest/],
  ['latest docker image', (_, __, docker) => { docker.image = 'python:latest'; }, /explicit version tag or digest/],
  ['invalid port', (_, __, docker) => { docker.ports = [{ host: 0, container: 8080 }]; }, /invalid host\/container port/],
  ['lowercase env key', (_, __, docker) => { docker.env = { token: 'x' }; }, /docker\.env has invalid variable/],
  ['duplicate input keys', (_, __, docker) => {
    docker.inputs = [
      { key: 'TOKEN', label: 'A', type: 'text' },
      { key: 'TOKEN', label: 'B', type: 'text' },
    ];
  }, /duplicate docker\.inputs key/],
  ['min/max on non-number input', (_, __, docker) => {
    docker.inputs = [{ key: 'TOKEN', label: 'A', type: 'text', min: 1, max: 2 }];
  }, /min\/max are allowed only for number inputs/],
  ['min greater than max', (_, __, docker) => {
    docker.inputs = [{ key: 'WORKERS', label: 'A', type: 'number', min: 5, max: 2 }];
  }, /min is greater than max/],
  ['invalid memory_limit', (_, __, docker) => { docker.memory_limit = '256mb'; }, /memory_limit/],
  ['cpus out of range', (_, __, docker) => { docker.cpus = '64'; }, /cpus/],
  ['duplicate cap_drop', (_, __, docker) => { docker.cap_drop = ['NET_RAW', 'NET_RAW']; }, /duplicate capability/],
  ['lowercase cap_drop', (_, __, docker) => { docker.cap_drop = ['net_raw']; }, /invalid capability/],
  ['non-string command argument', (_, __, docker) => { docker.command = ['python', 42]; }, /command arguments must be strings/],
  ['invalid network_mode', (_, __, docker) => { docker.network_mode = 'host2'; }, /network_mode/],
  ['output entry without value', (_, __, docker) => { docker.output = [{ label: 'A', value: '' }]; }, /docker\.output entries require/],
  ['env references undeclared input', (_, __, docker) => {
    docker.env = { API_TOKEN: '{{input.MISSING}}' };
  }, /references undeclared input MISSING/],
  ['output references undeclared env', (_, __, docker) => {
    docker.output = [{ label: 'A', value: '{{env.MISSING}}' }];
  }, /references undeclared env MISSING/],
  ['script_url without sha256', (_, __, docker) => {
    docker.script_url = 'https://example.com/install.sh';
  }, /script_sha256/],
  ['host bind-mount volume', (_, __, docker) => { docker.volumes = ['/host/path:/data']; }, /named volume/],
];

for (const [name, mutate, expectedError] of invalidCases) {
  test(`rejects ${name}`, () => {
    assert.match(errorsFor(mutateCatalog(mutate)), expectedError);
  });
}

test('Docker-сервис публикует отдельный проверяемый клиент без server.mjs', () => {
  const catalog = validCatalog();
  const plugin = applyPublish(catalog,'test.service',{version:'1.1.0',date:'2026-12-22',changes:['Экран сервиса'],
    pinCommit:'a'.repeat(40), hashes:{client:'b'.repeat(64)}});
  assert.equal(plugin.kind,'docker-service');
  assert.equal(plugin.runtime.server_url,undefined);
  assert.match(plugin.runtime.client_url,/\/a{40}\/plugins\/test\.service\/client\.mjs$/);
  assert.equal(plugin.runtime.client_sha256,'b'.repeat(64));
  assert.deepEqual(checkCatalog(catalog), { errors: [], artifacts: [{
    label: 'test.service.client', ref: 'a'.repeat(40), path: 'plugins/test.service/client.mjs', expectedHash: 'b'.repeat(64),
  }] });
  plugin.runtime.client_url = plugin.runtime.client_url.replace('a'.repeat(40),'main');
  assert.match(errorsFor(catalog),/moving branch/);
  plugin.runtime.server_url = plugin.runtime.client_url;
  assert.match(errorsFor(catalog),/cannot ship server/);
});
