import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { deflateRawSync } from 'node:zlib';
import { buildTarGz, extractZipEntries, register } from '../plugins/caddy-manager/server.mjs';

const CONFIG_OK = '---DEMENTIA_CADDY_CONFIG_OK---';
const INSTALL_OK = '---DEMENTIA_CADDY_INSTALLED---';
const SITE_DEPLOY_OK = '---DEMENTIA_CADDY_SITE_OK---';

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makeZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? '', 'utf8');
    const method = entry.method ?? 8;
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const crc = crc32(raw);
    const extAttr = entry.extAttr ?? 0;

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compressed);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(0x0314, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(compressed.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt32LE(extAttr, 38);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += local.length + nameBuf.length + compressed.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function fixture(t, { preCreateLegacyTable = false, getLocalEndpoints } = {}) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  // Эмулируем строгое поведение node:sqlite в Node 22.x (запрет undefined в параметрах)
  const origPrepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    const stmt = origPrepare(sql);
    for (const method of ['run', 'get', 'all']) {
      const orig = stmt[method].bind(stmt);
      stmt[method] = (...params) => {
        if (params.some((p) => p === undefined)) {
          throw new TypeError(`Provided value cannot be bound to SQLite parameter (undefined in: ${sql.slice(0, 80)})`);
        }
        return orig(...params);
      };
    }
    return stmt;
  };
  db.exec(`
    CREATE TABLE servers(id INTEGER, name TEXT, host TEXT, status TEXT, remote_panel_id INTEGER);
    INSERT INTO servers VALUES (1,'local','localhost','online',NULL);
  `);
  if (preCreateLegacyTable) {
    db.exec(`
      CREATE TABLE plugin_caddy_routes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        server_id INTEGER NOT NULL,
        domain TEXT NOT NULL,
        upstream TEXT NOT NULL,
        tls_mode TEXT NOT NULL DEFAULT 'alpn',
        basic_auth_user TEXT,
        basic_auth_hash TEXT,
        ip_allowlist TEXT,
        cert_expires_at TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        UNIQUE(server_id, domain)
      );
    `);
  }

  const handlers = {};
  const router = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
    router[method] = (path, fn) => { handlers[method + path] = fn; };
  }

  const issued = [];
  const sshCalls = [];
  const ssh = {
    runExclusive: (_, fn) => fn(),
    getCredentials: (server) => server,
    sudo: () => '',
    shellQuote: (value) => `'${String(value).replace(/'/g, `'\\''`)}'`,
    executeCommand(_credentials, command, opts = {}) {
      sshCalls.push({ command, input: opts.input ?? opts.stdin ?? '' });
      if (command.includes("CADDY_MODE='install'")) return { code: 0, stdout: INSTALL_OK, stderr: '' };
      if (command.includes("CADDY_MODE='config'")) return { code: 0, stdout: CONFIG_OK, stderr: '' };
      if (command.includes('DEMENTIA_CADDY_SITE_OK')) return { code: 0, stdout: SITE_DEPLOY_OK, stderr: '' };
      return { code: 0, stdout: '', stderr: '' };
    },
  };

  register({
    db, getLocalEndpoints,
    ssh,
    router,
    asyncHandler: (fn) => fn,
    transaction: (fn) => fn(),
    parseId: Number,
    HttpError: class extends Error {
      constructor(code, message) {
        super(message);
        this.status = code;
      }
    },
    events: { log: () => {} },
    live: { notify: () => {} },
    migration: { isBackgroundPaused: () => false },
    encryptSecret: (value) => `enc:${value}`,
    decryptSecret: (value) => String(value).startsWith('enc:') ? String(value).slice(4) : '',
    tls: {
      async issueDns01Cert({ domain, cfToken }) {
        issued.push({ domain, cfToken });
        return {
          certPem: '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
          keyPem: '-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----',
          expiresAt: '2027-06-01T00:00:00.000Z',
        };
      },
      async deployCertToNode() {},
    },
  });

  db.prepare("INSERT INTO plugin_caddy_instances (server_id, https_port, http_port, tls_mode, email, installed_at) VALUES (1, 443, NULL, 'alpn', NULL, datetime('now'))").run();

  async function api(method, path, body = {}, params = {}) {
    const handler = handlers[method + path];
    assert.ok(handler, `no handler for ${method}${path}`);
    const res = {
      statusCode: 200,
      body: undefined,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(value) {
        this.body = value;
        return this;
      },
    };
    await handler({ params, query: {}, body }, res);
    return res;
  }

  return { db, api, issued, sshCalls };
}

function decodeLastCaddyfile(sshCalls) {
  const call = [...sshCalls].reverse().find((c) => c.command.includes("CADDY_MODE='config'") || c.command.includes("CADDY_MODE='install'"));
  assert.ok(call, 'expected a config SSH call');
  const marker = '@@DEMENTIA_CADDYFILE_B64@@\n';
  const idx = call.input.indexOf(marker);
  assert.ok(idx >= 0, 'expected Caddyfile marker in SSH stdin');
  return Buffer.from(call.input.slice(idx + marker.length).trim(), 'base64').toString('utf8');
}

test('DNS-01 route update reuses stored Cloudflare token when patch omits cf_token', async (t) => {
  const { db, api, issued } = fixture(t);
  const token = 'cfToken_1234567890abcdef';

  const created = await api('post', '/servers/:id/routes', {
    domain: 'app.example.com',
    upstream: '127.0.0.1:8080',
    tls_mode: 'dns01',
    cf_token: token,
  }, { id: '1' });
  assert.equal(created.statusCode, 201);
  assert.equal(issued.length, 1);
  assert.equal(issued[0].cfToken, token);

  const updated = await api('put', '/servers/:id/routes/:routeId', {
    domain: 'new.example.com',
  }, { id: '1', routeId: String(created.body.id) });

  assert.equal(updated.statusCode, 200);
  assert.equal(issued.length, 2);
  assert.equal(issued[1].domain, 'new.example.com');
  assert.equal(issued[1].cfToken, token);
  assert.equal(db.prepare('SELECT cf_token_enc FROM plugin_caddy_route_secrets WHERE route_id = ?').get(created.body.id)?.cf_token_enc, `enc:${token}`);
});

test('extractZipEntries unwraps single root dir, strips macOS junk, and supports STORE + DEFLATE', () => {
  const zip = makeZip([
    { name: 'dist/', data: '', method: 0 },
    { name: 'dist/index.html', data: '<h1>Привет</h1>', method: 8 },
    { name: 'dist/404.html', data: '<h1>404</h1>', method: 0 },
    { name: 'dist/assets/app.js', data: 'console.log(1);', method: 8 },
    { name: '__MACOSX/._index.html', data: 'junk', method: 0 },
    { name: 'dist/.DS_Store', data: 'junk', method: 0 },
  ]);
  const res = extractZipEntries(zip);
  assert.deepEqual(res.files.map((f) => f.path).sort(), ['404.html', 'assets/app.js', 'index.html']);
  assert.equal(res.files.find((f) => f.path === 'index.html').data.toString('utf8'), '<h1>Привет</h1>');
});

test('extractZipEntries rejects path traversal and symlinks', () => {
  const traversalZip = makeZip([{ name: '../etc/passwd', data: 'root:x:0:0', method: 0 }]);
  assert.throws(() => extractZipEntries(traversalZip), /Недопустимый путь/);

  const symlinkZip = makeZip([{ name: 'link', data: '/etc/passwd', method: 0, extAttr: (0o120777 << 16) >>> 0 }]);
  assert.throws(() => extractZipEntries(symlinkZip), /Симлинки/);
});

test('buildTarGz produces valid archive readable by system tar including UTF-8 and long paths', () => {
  const longDir = 'a'.repeat(80) + '/' + 'b'.repeat(40);
  const tarGz = buildTarGz([
    { path: 'index.html', data: Buffer.from('hello') },
    { path: `${longDir}/документ.txt`, data: Buffer.from('тест') },
  ]);
  const listing = execFileSync('tar', ['-tzf', '-'], { input: tarGz, encoding: 'utf8' });
  const names = listing.trim().split('\n');
  assert.ok(names.includes('index.html'));
  assert.ok(names.includes(`${longDir}/документ.txt`));
});

test('static site route: creation, Caddyfile generation, chunked ZIP deploy, rename, and cleanup on delete', async (t) => {
  const { api, sshCalls } = fixture(t, { preCreateLegacyTable: true });

  const created = await api('post', '/servers/:id/routes', {
    route_type: 'static',
    domain: 'site.example.com',
    spa_mode: false,
    tls_mode: 'alpn',
  }, { id: '1' });
  assert.equal(created.statusCode, 201);
  assert.equal(created.body.route_type, 'static');
  assert.equal(created.body.spa_mode, false);
  assert.equal(created.body.site_files_count, 0);

  const caddyfile = decodeLastCaddyfile(sshCalls);
  assert.match(caddyfile, /root \* \/sites\/site\.example\.com/);
  assert.match(caddyfile, /@has404 file \/404\.html/);
  assert.match(caddyfile, /file_server/);
  assert.doesNotMatch(caddyfile, /reverse_proxy/);

  // Включаем SPA-режим и проверяем try_files
  const spaUpdated = await api('put', '/servers/:id/routes/:routeId', {
    spa_mode: true,
  }, { id: '1', routeId: String(created.body.id) });
  assert.equal(spaUpdated.statusCode, 200);
  assert.equal(spaUpdated.body.spa_mode, true);
  assert.match(decodeLastCaddyfile(sshCalls), /try_files \{path\} \/index\.html/);

  // Чанковая загрузка ZIP (2 части)
  const zip = makeZip([
    { name: 'dist/index.html', data: '<html><body>OK</body></html>', method: 8 },
    { name: 'dist/404.html', data: '<html><body>Not Found</body></html>', method: 8 },
  ]);
  const half = Math.ceil(zip.length / 2);
  const part1 = await api('post', '/servers/:id/routes/:routeId/site/upload', {
    chunk_index: 0,
    total_chunks: 2,
    data_b64: zip.subarray(0, half).toString('base64'),
  }, { id: '1', routeId: String(created.body.id) });
  assert.equal(part1.statusCode, 200);
  assert.equal(part1.body.completed, false);
  assert.ok(part1.body.upload_id);

  const part2 = await api('post', '/servers/:id/routes/:routeId/site/upload', {
    upload_id: part1.body.upload_id,
    chunk_index: 1,
    total_chunks: 2,
    data_b64: zip.subarray(half).toString('base64'),
  }, { id: '1', routeId: String(created.body.id) });
  assert.equal(part2.statusCode, 200);
  assert.equal(part2.body.completed, true);
  assert.equal(part2.body.route.site_files_count, 2);
  assert.ok(part2.body.route.site_size_bytes > 0);
  assert.ok(part2.body.route.site_updated_at);
  assert.ok(sshCalls.some((c) => c.command.includes('/opt/dementia-caddy/sites/site.example.com')));

  // Переименование домена переносит каталог сайта
  const renamed = await api('put', '/servers/:id/routes/:routeId', {
    domain: 'newsite.example.com',
  }, { id: '1', routeId: String(created.body.id) });
  assert.equal(renamed.statusCode, 200);
  assert.ok(sshCalls.some((c) => c.command.includes('/opt/dementia-caddy/sites/site.example.com') && c.command.includes('/opt/dementia-caddy/sites/newsite.example.com')));

  // Удаление маршрута очищает каталог сайта на ноде
  const deleted = await api('delete', '/servers/:id/routes/:routeId', {}, { id: '1', routeId: String(created.body.id) });
  assert.equal(deleted.statusCode, 200);
  assert.ok(sshCalls.some((c) => c.command.includes('rm -rf -- "$SITE_DIR"') && c.command.includes('/opt/dementia-caddy/sites/newsite.example.com')));
});

test('ZIP upload is rejected for reverse proxy routes', async (t) => {
  const { api } = fixture(t);
  const proxyRoute = await api('post', '/servers/:id/routes', {
    domain: 'api.example.com',
    upstream: '127.0.0.1:8080',
  }, { id: '1' });
  await assert.rejects(
    () => api('post', '/servers/:id/routes/:routeId/site/upload', {
      chunk_index: 0,
      total_chunks: 1,
      data_b64: Buffer.from('test').toString('base64'),
    }, { id: '1', routeId: String(proxyRoute.body.id) }),
    (err) => err.status === 400,
  );
});

test('Caddy install automatically includes mail.<domain> route and cert for Stalwart nodes', async (t) => {
  const { api, db, sshCalls } = fixture(t);
  // Удаляем предсозданный инстанс Caddy из фикстуры, чтобы протестировать свежую установку
  db.exec('DELETE FROM plugin_caddy_instances');
  db.exec(`
    CREATE TABLE plugin_stalwart_instances (
      server_id INTEGER PRIMARY KEY,
      mail_domain TEXT NOT NULL,
      mail_host TEXT NOT NULL,
      admin_port INTEGER NOT NULL DEFAULT 8085,
      webmail_enabled INTEGER NOT NULL DEFAULT 0,
      webmail_port INTEGER NOT NULL DEFAULT 8086,
      behind_caddy INTEGER NOT NULL DEFAULT 1
    );
    INSERT INTO plugin_stalwart_instances (server_id, mail_domain, mail_host, admin_port, behind_caddy)
    VALUES (1, 'company.example', 'mail.company.example', 8085, 1);
  `);

  // Проверяем обзор до установки Caddy
  const before = await api('get', '/servers');
  assert.equal(before.statusCode, 200);
  assert.deepEqual(before.body.servers[0].stalwart, {
    mail_host: 'mail.company.example',
    admin_port: 8085,
    behind_caddy: true,
    route_configured: false,
  });

  // Проверяем свежую установку Caddy: маршрут mail.company.example создаётся автоматически на https://127.0.0.1:8443
  const installed = await api('post', '/servers/:id', { https_port: 443, enable_http: false }, { id: '1' });
  assert.equal(installed.statusCode, 200);
  assert.ok(installed.body.routes.some((r) => r.domain === 'mail.company.example' && r.upstream === 'https://127.0.0.1:8443'));

  const caddyfile = decodeLastCaddyfile(sshCalls);
  assert.match(caddyfile, /mail\.company\.example \{/);
  assert.match(caddyfile, /reverse_proxy https:\/\/127\.0\.0\.1:8443 \{/);
  assert.match(caddyfile, /tls_server_name mail\.company\.example/);
  assert.match(caddyfile, /tls_insecure_skip_verify/);

  // Повторный ensure-stalwart идемпотентен
  const ensuredAgain = await api('post', '/servers/:id/ensure-stalwart', {}, { id: '1' });
  assert.equal(ensuredAgain.statusCode, 200);
  assert.equal(ensuredAgain.body.created, false);

  // Удаляем маршрут и проверяем ensure-stalwart (сценарий: Stalwart добавлен после Caddy)
  db.exec("DELETE FROM plugin_caddy_routes WHERE domain = 'mail.company.example'");
  const ensured = await api('post', '/servers/:id/ensure-stalwart', {}, { id: '1' });
  assert.equal(ensured.statusCode, 200);
  assert.equal(ensured.body.created, true);
  assert.equal(ensured.body.route.domain, 'mail.company.example');
  assert.equal(ensured.body.route.upstream, 'https://127.0.0.1:8443');
  assert.equal(ensured.body.route.tls_mode, 'alpn');

  // Старый маршрут http://127.0.0.1:8085 автоматически обновляется до https://127.0.0.1:8443
  db.exec("UPDATE plugin_caddy_routes SET upstream = 'http://127.0.0.1:8085' WHERE domain = 'mail.company.example'");
  const reconciled = await api('post', '/servers/:id/ensure-stalwart', {}, { id: '1' });
  assert.equal(reconciled.statusCode, 200);
  assert.equal(reconciled.body.route.upstream, 'https://127.0.0.1:8443');

  const after = await api('get', '/servers');
  assert.equal(after.body.servers[0].stalwart.route_configured, true);
  assert.ok(after.body.servers[0].detected_services.some((s) => s.id === 'stalwart-admin' && s.upstream === 'https://127.0.0.1:8443'));
});

test('Caddy uses the actual published port and omits failed first installations', async t => {
  const { db, api } = fixture(t);
  db.exec("CREATE TABLE server_plugin_instances(server_id INTEGER, plugin_id TEXT, published_port INTEGER, config_json TEXT, status TEXT)");
  const insert = db.prepare("INSERT INTO server_plugin_instances VALUES (1, ?, ?, '{}', ?)");
  insert.run('privatebin', 18088, 'running');
  insert.run('librespeed', 18089, 'running');
  const ports = async () => (await api('get', '/servers')).body.servers[0].detected_services.map(s => s.upstream).sort();
  assert.deepEqual(await ports(), ['http://127.0.0.1:18088', 'http://127.0.0.1:18089']);
  db.exec("UPDATE server_plugin_instances SET published_port=NULL; UPDATE server_plugin_instances SET status='error' WHERE plugin_id='privatebin'");
  assert.deepEqual(await ports(), ['http://127.0.0.1:8089']);
});

test('Caddy takes SDK endpoints before the legacy tables and keeps loopback addressing', async t => {
  const { db, api } = fixture(t, { getLocalEndpoints: id => {
    assert.equal(id, 1);
    return { providers: ['adguard-home','privatebin'], services: [
      {id:'privatebin',name:'PrivateBin',port:18088,scheme:'https',host:'ignored.example',source:'docker'},
      {id:'example',name:'Web',port:12345,source:'runtime'},
    ]};
  }});
  db.exec('CREATE TABLE plugin_adguard_instances(server_id INTEGER, web_port INTEGER); INSERT INTO plugin_adguard_instances VALUES (1, 9090)');
  const reply = (await api('get','/servers')).body.servers[0].detected_services;
  assert.deepEqual(reply.map(s=>s.upstream).sort(), ['http://127.0.0.1:12345','https://127.0.0.1:18088']);
});
