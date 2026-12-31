import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const VALID_TONES = new Set(['ok', 'warn', 'bad', 'info']);

const EXPECTED_PERMISSIONS = {
  amneziawg: ['db', 'ssh', 'lifecycle', 'protocols', 'subscriptions'],
  'vless-reality': ['db', 'ssh', 'telegram', 'scheduler', 'lifecycle', 'protocols'],
  rustdesk: ['db', 'ssh', 'lifecycle', 'services:register', 'health:register'],
  'adguard-home': ['db', 'ssh', 'settings', 'scheduler', 'lifecycle', 'tls', 'secrets'],
  'stalwart-mail': ['db', 'ssh', 'lifecycle', 'secrets', 'scheduler'],
  'midnight-protocol': ['db', 'ssh', 'scheduler', 'lifecycle', 'tls', 'secrets'],
  'caddy-manager': ['db', 'ssh', 'telegram', 'scheduler', 'lifecycle', 'tls', 'secrets'],
};

function createScopedCtx(pluginId, permissions, db) {
  const perms = new Set(permissions);
  const widgets = [];
  const router = {};
  for (const m of ['get', 'post', 'put', 'patch', 'delete']) {
    router[m] = () => {};
  }

  const ctx = {
    pluginId,
    version: 'test',
    router,
    asyncHandler: (fn) => fn,
    HttpError: class extends Error {
      constructor(status, message) {
        super(message);
        this.status = status;
      }
    },
    parseId: Number,
    events: { log: () => {} },
    live: { notify: () => {} },
    migration: { isBackgroundPaused: () => false },
    helpers: {
      paramsFromRow: () => ({}),
      buildClashDirectRules: () => [],
      buildSingboxOutbound: () => ({}),
      buildMihomoProxy: () => ({}),
    },
    registerMenu: () => {},
    registerDashboardWidget: (widget) => widgets.push(widget),
  };

  if (perms.has('db')) {
    ctx.db = db;
    ctx.transaction = (fn) => fn();
  }
  if (perms.has('ssh')) {
    ctx.ssh = {
      executeCommand: async () => ({ code: 0, stdout: '', stderr: '' }),
      sudo: () => '',
      shellQuote: (v) => `'${String(v)}'`,
      getCredentials: (s) => s,
      runExclusive: async (_id, fn) => fn(),
    };
  }
  if (perms.has('telegram')) {
    ctx.telegram = { notify: async () => true };
  }
  if (perms.has('settings')) {
    const store = new Map();
    ctx.getSetting = (k) => store.get(k);
    ctx.setSetting = (k, v) => store.set(k, v);
  }
  if (perms.has('scheduler')) {
    ctx.scheduleInterval = () => {};
  }
  if (perms.has('lifecycle')) {
    ctx.getUsedPorts = () => new Set();
    ctx.registerNodeTeardown = () => {};
    ctx.registerReservedPorts = () => {};
    ctx.registerUninstallBlocker = () => {};
    ctx.registerNodeBadges = () => {};
  }
  if (perms.has('services:register')) ctx.services = { register() {}, unregister() {} };
  if (perms.has('health:register')) ctx.health = { register() {} };
  if (perms.has('tls')) {
    ctx.tls = {
      validateCloudflareToken: async () => ({ ok: true }),
      getPanelCloudflareToken: () => null,
      issueDns01Cert: async () => ({}),
      checkCertExpiry: () => null,
      deployCertToNode: async () => {},
    };
  }
  if (perms.has('secrets')) {
    ctx.encryptSecret = (v) => `enc:${v}`;
    ctx.decryptSecret = (v) => (String(v).startsWith('enc:') ? String(v).slice(4) : '');
  }
  if (perms.has('protocols')) {
    ctx.registerProtocolProvider = () => {};
  }
  if (perms.has('backups')) {
    ctx.registerBackupHook = () => {};
  }
  if (perms.has('subscriptions')) {
    ctx.registerSubscriptionFormatter = () => {};
  }

  return { ctx, widgets };
}

for (const [pluginId, permissions] of Object.entries(EXPECTED_PERMISSIONS)) {
  test(`SDK: ${pluginId} registers under minimal permissions and returns a valid dashboard widget`, async (t) => {
    const db = new DatabaseSync(':memory:');
    t.after(() => db.close());
    db.exec(`
      CREATE TABLE servers (
        id INTEGER PRIMARY KEY,
        name TEXT,
        host TEXT,
        protocol TEXT,
        status TEXT,
        remote_panel_id INTEGER,
        username TEXT,
        ssh_user TEXT,
        rustdesk_public_key TEXT
      );
      INSERT INTO servers VALUES (1, 'edge-1', '203.0.113.10', 'awg', 'online', NULL, 'root', 'root', NULL);
      INSERT INTO servers VALUES (2, 'vless-1', '203.0.113.11', 'vless', 'online', NULL, 'root', 'root', NULL);
    `);

    const mod = await import(`../plugins/${pluginId}/server.mjs`);
    const { ctx, widgets } = createScopedCtx(pluginId, permissions, db);
    let targets;
    ctx.registerAgentServices = (handler) => { targets = handler; };
    await mod.register(ctx);
    assert.equal(typeof targets, 'function');
    db.exec(`ALTER TABLE servers ADD COLUMN deployed_port INTEGER;
      ALTER TABLE servers ADD COLUMN container_name TEXT;
      UPDATE servers SET deployed_port=443, container_name='existing-' || id;`);
    assert.deepEqual(targets(1), pluginId === 'amneziawg' ? ['existing-1'] : []);
    assert.deepEqual(targets(2), pluginId === 'vless-reality' ? ['existing-2'] : []);
    db.exec('UPDATE servers SET deployed_port=NULL');
    assert.deepEqual(targets(1), []);
    assert.deepEqual(targets(2), []);

    assert.equal(widgets.length, 1, `${pluginId} must register exactly one dashboard widget`);
    const [widget] = widgets;
    assert.equal(typeof widget.id, 'string');
    assert.ok(widget.id.length > 0);
    assert.equal(typeof widget.title, 'string');
    assert.ok(widget.title.length > 0);
    assert.equal(typeof widget.load, 'function');

    const result = await widget.load();
    assert.equal(typeof result.value, 'string');
    assert.equal(typeof result.detail, 'string');
    assert.ok(VALID_TONES.has(result.tone), `${pluginId} widget returned invalid tone: ${result.tone}`);
  });
}

test('all official runtime plugins in catalog.json declare their supported SDK and minimal permissions', () => {
  const catalog = JSON.parse(fs.readFileSync(`${repoRoot}/catalog.json`, 'utf8'));
  const runtimePlugins = catalog.plugins.filter((p) => p.kind === 'runtime');
  assert.ok(runtimePlugins.length >= 8);
  for (const plugin of runtimePlugins) {
    assert.equal(plugin.sdk_version, plugin.id === 'rustdesk' ? 6 : 5, plugin.id + ' SDK');
    if (plugin.id === 'rustdesk') assert.equal(plugin.min_panel_version, '0.3.66');
    assert.ok(Array.isArray(plugin.permissions), `${plugin.id} must declare permissions array`);
    if (EXPECTED_PERMISSIONS[plugin.id]) {
      assert.deepEqual(plugin.permissions, EXPECTED_PERMISSIONS[plugin.id], `${plugin.id} permissions mismatch`);
    }
  }
});
