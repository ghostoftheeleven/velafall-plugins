import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, symlinkSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { register, buildTarGz } from '../plugins/caddy-manager/server.mjs';

const worker = new URL('../plugins/caddy-manager/worker.sh', import.meta.url);

test('Caddy agent bundle is reproducible and contains no downloaded installer', () => {
  execFileSync(process.execPath, [fileURLToPath(new URL('build-caddy.mjs', import.meta.url)), '--check']);
  assert.doesNotMatch(readFileSync(worker, 'utf8'), /get\.docker\.com/);
});

// Exercise the actual worker and deployment script with a disposable root and
// an isolated PATH containing no real Docker, package or firewall commands.
function sandbox(t) {
  const dir = mkdtempSync(join(tmpdir(), 'caddy-agent-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const root = join(dir, 'instance');
  const code = readFileSync(worker, 'utf8')
    .replaceAll('/opt/dementia-caddy', root)
    .replace('/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', dir)
    .replace('$EUID', '0');
  assert.ok(code.includes(`ENV = {'PATH': '${dir}'`));
  assert.ok(code.includes('CADDY_DIR=' + root));
  for (const cmd of ['awk', 'base64', 'cat', 'chmod', 'cp', 'date', 'grep', 'head', 'ls', 'mkdir', 'mv', 'rm', 'sed', 'tr']) {
    symlinkSync('/usr/bin/' + cmd, join(dir, cmd));
  }
  writeFileSync(join(dir, 'worker.sh'), code);
  const mock = (name, body) => writeFileSync(join(dir, name), '#!/bin/bash\n' + body, { mode: 0o700 });
  mock('sleep', 'exit 0');
  mock('ss', 'exit 0');
  mock('docker', `
case "$*" in
  "container inspect --format"*) echo caddy-manager;;
  "inspect -f {{.State.Running}}"*) echo true;;
  "inspect --format"*) echo yes;;
  "logs "*) echo test-log;;
  "exec -i dementia-caddy caddy hash-password"*) read -r secret; test "$secret" = 'example' || exit 1; echo '$2a$10$${'a'.repeat(53)}';;
  "exec dementia-caddy caddy version") echo test-version;;
esac`);
  function run(op, payload) {
    const result = spawnSync('/bin/bash', [join(dir, 'worker.sh'), op], {
      // This guard covers the whole local Bash/Python fixture, including the mock processes on a busy CI runner.
      input: JSON.stringify(payload), encoding: 'utf8', timeout: 30_000,
    });
    if (result.error) throw result.error;
    return { code: result.status, stdout: result.stdout, stderr: result.stderr };
  }
  return { dir, root, run };
}

function fixture(t) {
  const { dir, root, run } = sandbox(t);
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1,'agent','localhost','online',NULL);`);
  const actions = [];
  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[method + path] = fn; };
  }
  const ssh = { runExclusive: (_, fn) => fn(), getCredentials: () => assert.fail('Unexpected SSH fallback') };
  const agent = {
    async run(server, op, payload) {
      assert.equal(server.id, 1);
      assert.ok(!['command', 'script', 'env'].some(key => key in payload));
      actions.push(op + ':' + payload.mode);
      return run(op, payload);
    },
  };
  const tls = {
    deployCertToNode() { assert.fail('SSH certificate deployment'); },
    issueDns01Cert() {
      execFileSync('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-x509', '-nodes', '-days', '1', '-subj', '/CN=example.com', '-keyout', 'key', '-out', 'cert'],
      { cwd: dir, stdio: 'ignore' });
      return { certPem: readFileSync(join(dir, 'cert'), 'utf8'), keyPem: readFileSync(join(dir, 'key'), 'utf8') };
    },
  };
  register({ db, ssh, agent, tls, router, asyncHandler: fn => fn, transaction: fn => fn(), parseId: Number,
    HttpError: class extends Error { constructor(code, message) { super(message); this.code = code; } },
    live: { notify() {} }, events: { log() {} },
  });
  async function api(method, path = '', body = {}, routeId = 1) {
    const response = { status() { return this; }, json(value) { this.value = value; } };
    await handlers[method + '/servers/:id' + path]({ params: { id: 1, routeId }, body }, response);
    return response.value;
  }
  return { api, root, actions, run, agent };
}

test('Caddy installs, configures DNS-01 and Basic Auth, updates and removes entirely through agent', async t => {
  const { api, root, actions } = fixture(t);
  assert.equal((await api('post', '', { enable_http: true })).version, 'test-version');
  await api('post', '/routes', { domain: 'example.com', upstream: 'https://localhost:8443', tls_mode: 'dns01',
    basic_auth_user: 'admin', basic_auth_password: 'example', ip_allowlist: '192.0.2.0/24' });
  assert.ok(existsSync(join(root, 'certs/example.com/privkey.pem')));
  await api('post');
  assert.match(readFileSync(join(root, 'Caddyfile'), 'utf8'), /reverse_proxy https:\/\/localhost:8443/);
  assert.equal((await api('get', '/status')).container, 'running');
  await api('post', '/restart');
  assert.match((await api('get', '/logs')).logs, /test-log/);
  await api('delete', '/routes/:routeId');
  assert.ok(!existsSync(join(root, 'certs/example.com')));
  await api('delete');
  assert.ok(!existsSync(root));
  for (const action of ['install:install', 'apply:config', 'apply:certificate', 'apply:hash', 'update:install',
    'inspect:status', 'inspect:logs', 'apply:restart', 'apply:removeCertificate', 'remove:remove']) {
    assert.ok(actions.includes(action), action);
  }
});

test('Caddy site upload validates offsets, digest and entries before replacing a live site', async t => {
  const { api, root, run } = fixture(t);
  await api('post');
  const domain = 'site.example.com';
  await api('post', '/routes', { domain, route_type: 'static' });
  const pack = path => buildTarGz([{ path, data: Buffer.from('Hello') }]);
  const send = (tar, offset, final, content) => run('apply', {
    domain, mode: 'site', offset, final, content: content.toString('base64'),
    digest: createHash('sha256').update(tar).digest('hex'),
  });
  const archive = pack('папка/index.html');
  assert.equal(send(archive, 0, false, archive.subarray(0, 20)).code, 0);
  assert.notEqual(send(archive, 21, true, archive.subarray(20)).code, 0);
  assert.match(send(archive, 20, true, archive.subarray(20)).stdout, /DEMENTIA_CADDY_SITE_OK/);
  assert.notEqual(send(archive, 0, true, pack('bad.html')).code, 0);
  for (const name of ['../test', '/etc/test']) {
    const bad = pack(name);
    assert.notEqual(send(bad, 0, true, bad).code, 0);
  }
  assert.equal(readFileSync(join(root, 'sites', domain, 'папка/index.html'), 'utf8'), 'Hello');
  await api('put', '/routes/:routeId', { domain: 'new.example.com' });
  assert.ok(existsSync(join(root, 'sites/new.example.com/папка/index.html')));
  await api('delete', '/routes/:routeId');
  assert.ok(!existsSync(join(root, 'sites/new.example.com')));
});

test('Caddy rejects malformed requests, skips SSH on agent failure and rolls back a failed route', async t => {
  const { api, run, agent } = fixture(t);
  await api('post');
  assert.notEqual(run('inspect', { mode: 'remove' }).code, 0);
  assert.notEqual(run('apply', { mode: 'removeSite', domain: '../certs' }).code, 0);
  assert.notEqual(run('apply', { mode: 'config', caddyfile: 'import /etc/*', httpsPort: 443, httpPort: null, logLines: 160 }).code, 0);
  assert.notEqual(run('apply', { mode: 'removeSite', domain: 'example.com', env: { PATH: '/tmp' } }).code, 0);
  const original = agent.run;
  agent.run = () => { throw new Error('offline'); };
  await assert.rejects(api('post', '/routes', { domain: 'test.example.org', upstream: 'localhost:3000' }), /offline/);
  agent.run = original;
  assert.deepEqual((await api('get', '/status')).routes, []);
});
