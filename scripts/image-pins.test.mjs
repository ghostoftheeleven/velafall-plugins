import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  collectImageRefs,
  extractDockerfileImageRefs,
  extractPluginImageRefs,
  isException,
  parseImageRef,
  pinTextOccurrences,
  pinnedRef,
  resolveImageDigest,
  updateImageFiles,
} from './image-pins.mjs';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const imagePinsPath = fileURLToPath(new URL('./image-pins.mjs', import.meta.url));

test('preview reports changes without writing to disk', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pins-preview-'));
  try {
    fs.mkdirSync(path.join(root, 'plugins'));
    const file = path.join(root, 'catalog.json');
    const original = '{"image":"caddy:2-alpine"}';
    fs.writeFileSync(file, original);
    const refs = new Map([['caddy:2-alpine', 'sha256:' + 'a'.repeat(64)]]);
    assert.deepEqual(updateImageFiles(root, refs, 'preview'), ['catalog.json']);
    assert.equal(fs.readFileSync(file, 'utf8'), original);
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

function stubResponse({ status, headers = {}, body = {} }) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: (name) => headers[name.toLowerCase()] ?? null },
    json: async () => body,
  };
}

test('parseImageRef normalizes docker hub library images', () => {
  assert.deepEqual(parseImageRef('caddy:2-alpine'), {
    registry: 'registry-1.docker.io',
    repository: 'library/caddy',
    tag: '2-alpine',
    digest: null,
  });
});

test('parseImageRef keeps docker hub namespaces', () => {
  const parsed = parseImageRef('stalwartlabs/stalwart:v1');
  assert.equal(parsed.registry, 'registry-1.docker.io');
  assert.equal(parsed.repository, 'stalwartlabs/stalwart');
  assert.equal(parsed.tag, 'v1');
});

test('parseImageRef detects explicit registries', () => {
  const parsed = parseImageRef('ghcr.io/xtls/xray-core:26.11.9');
  assert.equal(parsed.registry, 'ghcr.io');
  assert.equal(parsed.repository, 'xtls/xray-core');
});

test('parseImageRef strips existing digest', () => {
  const digest = `sha256:${'a'.repeat(64)}`;
  const parsed = parseImageRef(`caddy:2-alpine@${digest}`);
  assert.equal(parsed.tag, '2-alpine');
  assert.equal(parsed.digest, digest);
});

test('parseImageRef rejects non-image strings', () => {
  assert.equal(parseImageRef('no-tag-here'), null);
  assert.equal(parseImageRef('443:443'), null);
  assert.equal(parseImageRef(''), null);
});

test('resolveImageDigest follows the bearer token flow', async () => {
  const digest = `sha256:${'b'.repeat(64)}`;
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    calls.push(String(url));
    if (String(url).includes('auth.docker.io/token')) {
      return stubResponse({ status: 200, body: { token: 'token-123' } });
    }
    if (!options.headers?.authorization) {
      return stubResponse({
        status: 401,
        headers: { 'www-authenticate': 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/caddy:pull"' },
      });
    }
    assert.equal(options.headers.authorization, 'Bearer token-123');
    return stubResponse({ status: 200, headers: { 'docker-content-digest': digest } });
  };
  assert.equal(await resolveImageDigest('caddy:2-alpine', { fetchImpl }), digest);
  assert.ok(calls.some((url) => url.includes('/v2/library/caddy/manifests/2-alpine')));
});

test('resolveImageDigest accepts direct anonymous access', async () => {
  const digest = `sha256:${'c'.repeat(64)}`;
  const fetchImpl = async () => stubResponse({ status: 200, headers: { 'docker-content-digest': digest } });
  assert.equal(await resolveImageDigest('ghcr.io/xtls/xray-core:26.11.9', { fetchImpl }), digest);
});

test('resolveImageDigest fails on missing manifest', async () => {
  const fetchImpl = async () => stubResponse({ status: 404 });
  await assert.rejects(() => resolveImageDigest('caddy:nope', { fetchImpl }), /HTTP 404/);
});

test('resolveImageDigest fails without sha256 digest header', async () => {
  const fetchImpl = async () => stubResponse({ status: 200, headers: { 'docker-content-digest': 'md5:zzz' } });
  await assert.rejects(() => resolveImageDigest('caddy:2-alpine', { fetchImpl }), /sha256/);
});

test('extractPluginImageRefs finds js constants and shell assignments', () => {
  const text = `
const IMAGE = 'ghcr.io/example/app:1.2.3';
const CADDY_IMAGE = 'caddy:2-alpine';
  "IMAGE=ghcr.io/example/app:1.2.3",
  'IMAGE=caddy:2-alpine',
`;
  const refs = extractPluginImageRefs(text);
  assert.ok(refs.has('ghcr.io/example/app:1.2.3'));
  assert.ok(refs.has('caddy:2-alpine'));
});

test('extractPluginImageRefs skips dynamic and command-substituted values', () => {
  const text = `
  "IMAGE_NAME=\\"\${AWG_IMAGE:-amneziavpn/amneziawg-go:latest}\\"",
  '  IMAGE=$(docker inspect -f "{{.Config.Image}}" x)',
  "  docker pull \\"$IMAGE\\"",
`;
  const refs = extractPluginImageRefs(text);
  assert.equal(refs.size, 0);
});

test('extractPluginImageRefs ignores ports and uids', () => {
  const text = `
  "443:443", "65534:65534", "21118:21119",
  "IMAGE=adguard/adguardhome:v0.107.70",
`;
  const refs = extractPluginImageRefs(text);
  assert.deepEqual([...refs.keys()], ['adguard/adguardhome:v0.107.70']);
});

test('extractPluginImageRefs finds literal docker pull but skips variables', () => {
  const text = `
  docker pull example.com/team/app:4.5.6
  timeout -s TERM 30 docker pull --quiet example.com/team/app:4.5.6
  docker pull "$IMAGE"
  docker pull \\"$IMAGE\\"
`;
  const refs = extractPluginImageRefs(text);
  assert.deepEqual([...refs.keys()], ['example.com/team/app:4.5.6']);
});

test('pinTextOccurrences rewrites literal docker pull occurrences', () => {
  const digest = `sha256:${'a'.repeat(64)}`;
  const pinned = `example.com/team/app:4.5.6@${digest}`;
  const text = 'docker pull example.com/team/app:4.5.6\n';
  const { text: out } = pinTextOccurrences(text, 'example.com/team/app:4.5.6', pinned);
  assert.equal(out, `docker pull ${pinned}\n`);
});

test('extractDockerfileImageRefs reads FROM lines', () => {
  const text = 'FROM python:3.12-slim\nRUN echo ok\nFROM scratch\n';
  const refs = extractDockerfileImageRefs(text);
  assert.deepEqual([...refs.keys()], ['python:3.12-slim']);
});

test('pinTextOccurrences rewrites assignment, literal and FROM contexts', () => {
  const digest = `sha256:${'d'.repeat(64)}`;
  const pinned = `caddy:2-alpine@${digest}`;
  const old = `sha256:${'0'.repeat(64)}`;
  const text = [
    'IMAGE=caddy:2-alpine',
    `WEBMAIL_IMAGE=caddy:2-alpine@${old}`,
    'const X = \'caddy:2-alpine\';',
    '"image": "caddy:2-alpine",',
    'FROM caddy:2-alpine',
    'LONGER=caddy:2-alpine3.25',
  ].join('\n');
  const { text: out } = pinTextOccurrences(text, 'caddy:2-alpine', pinned);
  const lines = out.split('\n');
  assert.equal(lines[0], `IMAGE=${pinned}`);
  assert.equal(lines[1], `WEBMAIL_IMAGE=${pinned}`);
  assert.equal(lines[2], `const X = '${pinned}';`);
  assert.equal(lines[3], `"image": "${pinned}",`);
  assert.equal(lines[4], `FROM ${pinned}`);
  assert.equal(lines[5], 'LONGER=caddy:2-alpine3.25');
});

test('pinTextOccurrences never touches prose mentions', () => {
  const digest = `sha256:${'d'.repeat(64)}`;
  const pinned = `caddy:2-alpine@${digest}`;
  const text = '"changes": ["Образ закреплён на теге caddy:2-alpine вместо плавающего latest."]\nОбраз caddy:2-alpine обновлён\n';
  const { text: out } = pinTextOccurrences(text, 'caddy:2-alpine', pinned);
  assert.equal(out, text);
});

test('pinnedRef keeps the tag and appends the digest', () => {
  const digest = `sha256:${'e'.repeat(64)}`;
  assert.equal(pinnedRef('stalwartlabs/stalwart:v1', digest), `stalwartlabs/stalwart:v1@${digest}`);
});

test('exceptions cover self-built and awg images', () => {
  assert.ok(isException('ghcr.io/ghostoftheeleven/midnight-protocol:2.0.6'));
  assert.ok(isException('amneziavpn/amneziawg-go:latest'));
  assert.equal(isException('caddy:2-alpine'), null);
});

test('check mode rejects mixed pinned and unpinned occurrences of one image', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'image-pins-mixed-'));
  try {
    fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
    fs.copyFileSync(imagePinsPath, path.join(dir, 'scripts/image-pins.mjs'));
    fs.mkdirSync(path.join(dir, 'plugins/test-plugin'), { recursive: true });

    const image = 'example.com/team/app:1.0.0';
    const digest = `sha256:${'a'.repeat(64)}`;
    fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify({
      plugins: [{ id: 'test-plugin', docker: { image: `${image}@${digest}` } }],
    }));
    fs.writeFileSync(path.join(dir, 'plugins/test-plugin/server.mjs'), `const IMAGE = '${image}';\n`);

    const result = spawnSync(process.execPath, [path.join(dir, 'scripts/image-pins.mjs'), 'check'], { cwd: dir, encoding: 'utf8' });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.ok(result.stderr.includes(`НЕ ЗАКРЕПЛЁН  ${image}`), result.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('weekly digest workflow keeps refresh.log outside the worktree and preserves pipeline failures', () => {
  const workflow = fs.readFileSync(path.join(repoRoot, '.github/workflows/update-image-digests.yml'), 'utf8');
  assert.ok(workflow.includes('set -o pipefail'));
  assert.ok(workflow.includes('node scripts/refresh-image-digests.mjs 2>&1 | tee "$RUNNER_TEMP/refresh.log"'));
  assert.ok(workflow.includes('grep \'^PUBLISHED=\' "$RUNNER_TEMP/refresh.log"'));
  assert.ok(!workflow.includes('tee refresh.log'));
  assert.ok(workflow.includes("'plugins/*/worker.sh'") && workflow.includes('node scripts/publish-extensions.mjs'));
});

test('real repository scan finds the known image inventory', () => {
  const refs = collectImageRefs(repoRoot);
  const expected = [
    'adguard/adguardhome:v0.107.70',
    'caddy:2-alpine',
    'caddy:2.9.1-alpine',
    'djmaze/snappymail:v3.3.1',
    'ghcr.io/xtls/xray-core:26.11.9',
    'ghcr.io/ghostoftheeleven/midnight-protocol:2.0.6',
    'rustdesk/rustdesk-server:1.1.16',
    'stalwartlabs/stalwart:v1',
    'python:3.12-slim',
    'privatebin/nginx-fpm-alpine:2.1.1-alpine3.25',
    'ghcr.io/librespeed/speedtest:6.3.2-alpine',
  ];
  for (const ref of expected) {
    assert.ok(refs.has(ref), `ожидается образ ${ref}`);
  }
});

test('pin updates both runtime and shell sources, leaving the generated bundle for the builder', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-source-pins-'));
  t.after(() => fs.rmSync(root, { force: true, recursive: true }));
  const plugin = path.join(root, 'plugins', 'sample');
  fs.mkdirSync(path.join(plugin, 'scripts'), { recursive: true });
  const image = 'example.com/team/service:1.0.0';
  const digest = 'sha256:' + 'c'.repeat(64);
  fs.writeFileSync(path.join(root, 'catalog.json'), '{"plugins":[]}');
  fs.writeFileSync(path.join(plugin, 'runtime.mjs'), "const IMAGE = '" + image + "';\n");
  fs.writeFileSync(path.join(plugin, 'scripts', 'deploy.sh'), 'IMAGE=' + image + '\n');
  const old = "const IMAGE = '" + image + "';\n";
  fs.writeFileSync(path.join(plugin, 'server.mjs'), old);
  assert.equal(collectImageRefs(root).get(image).unpinnedOccurrences, 2);
  const files = updateImageFiles(root, new Map([[image, digest]]), 'pin');
  assert.equal(files.length, 2);
  const updated = collectImageRefs(root).get(image);
  assert.equal(updated.unpinnedOccurrences, 0);
  assert.equal(updated.pinnedOccurrences, 2);
  assert.equal(updated.ref, image + '@' + digest);
  assert.equal(fs.readFileSync(path.join(plugin, 'server.mjs'), 'utf8'), old);
  fs.mkdirSync(path.join(root, 'scripts'));
  const cli = path.join(root, 'scripts/image-pins.mjs');
  fs.copyFileSync(imagePinsPath, cli);
  const check = () => spawnSync(process.execPath, [cli, 'check'], { cwd: root, encoding: 'utf8' });
  assert.equal(check().status, 0);
  fs.writeFileSync(path.join(plugin, 'scripts', 'deploy.sh'), 'IMAGE=' + image + '@sha256:' + 'd'.repeat(64) + '\n');
  const conflict = check();
  assert.equal(conflict.status, 1, conflict.stdout + conflict.stderr);
  assert.match(conflict.stderr, /РАЗНЫЕ DIGEST.*runtime\.mjs.*deploy\.sh/);
  updateImageFiles(root, new Map([[image, digest]]), 'pin');
  assert.equal(check().status, 0);
});
