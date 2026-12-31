import { checkUpgrade, compareVersions, SEMVER_RE } from '../plugin-version.mjs';
import { checkDockerService } from './docker-manifest.mjs';
import { checkRuntimeUrl } from './runtime.mjs';

const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const CATEGORIES = new Set(['vpn', 'service', 'network', 'utility']);
const SDK6_PERMISSIONS = [
  'storage:read', 'storage:write', 'tasks:register', 'health:register', 'services:register',
];
export const PLUGIN_PERMISSIONS = Object.freeze([
  'db', 'ssh', 'telegram', 'settings', 'scheduler', 'lifecycle',
  'tls', 'secrets', 'protocols', 'backups', 'subscriptions',
  ...SDK6_PERMISSIONS,
]);

function checkCommonMetadata(plugin, errors) {
  const id = plugin.id;
  if (!PLUGIN_ID_RE.test(id)) {
    errors.push(`${id}: id must match ${PLUGIN_ID_RE}`);
  }
  if (typeof plugin.name !== 'string' || !plugin.name.trim() || plugin.name.trim().length > 80) {
    errors.push(`${id}: missing non-empty string name (up to 80 chars)`);
  }
  if (typeof plugin.short_description !== 'string' || !plugin.short_description.trim() || plugin.short_description.trim().length > 200) {
    errors.push(`${id}: missing non-empty string short_description (up to 200 chars)`);
  }
  if (typeof plugin.description !== 'string' || !plugin.description.trim()) {
    errors.push(`${id}: missing non-empty string description`);
  }
  if (!CATEGORIES.has(plugin.category)) {
    errors.push(`${id}: invalid category "${plugin.category}"`);
  }
  if (typeof plugin.version !== 'string' || !SEMVER_RE.test(plugin.version)) {
    errors.push(`${id}: version "${plugin.version}" must match X.Y.Z`);
  }
  if (!['runtime', 'docker-service', 'builtin'].includes(plugin.kind)) {
    errors.push(`${id}: invalid kind "${plugin.kind}"`);
  }
  if (plugin.sdk_version !== undefined &&
      (!Number.isInteger(plugin.sdk_version) || plugin.sdk_version < 1 || plugin.sdk_version > 100)) {
    errors.push(`${id}: sdk_version must be an integer in range 1–100`);
  }
  if (plugin.min_panel_version !== undefined &&
      (typeof plugin.min_panel_version !== 'string' || !SEMVER_RE.test(plugin.min_panel_version))) {
    errors.push(`${id}: min_panel_version must match X.Y.Z`);
  }
  if (!Array.isArray(plugin.changelog)) return;
  if (!plugin.changelog.length) {
    errors.push(`${id}: changelog must not be empty`);
    return;
  }
  if (plugin.changelog[0]?.version !== plugin.version) {
    errors.push(`${id}: first changelog entry (${plugin.changelog[0]?.version}) does not match plugin version (${plugin.version})`);
  }
  let previous;
  for (const entry of plugin.changelog) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      errors.push(`${id}: changelog entries must be objects`);
      continue;
    }
    if (typeof entry.version !== 'string' || !SEMVER_RE.test(entry.version)) {
      errors.push(`${id}: changelog entry has invalid version "${entry.version}"`);
    } else {
      if (previous && compareVersions(previous, entry.version) <= 0) {
        errors.push(`${id}: changelog versions must be strictly descending`);
      }
      previous = entry.version;
    }
    if (entry.changes !== undefined && !Array.isArray(entry.changes)) {
      errors.push(`${id}: changelog entry changes must be an array`);
    }
  }
}

function checkRuntimePermissions({ id, permissions, sdk_version: version }, errors) {
  if (!Number.isInteger(version) || version < 5) return;
  if (permissions === undefined) {
    errors.push(`${id}: sdk_version ${version} runtime plugins require a permissions array (use [] for no permissions)`);
    return;
  }
  if (!Array.isArray(permissions)) {
    errors.push(`${id}: permissions must be an array of strings`);
    return;
  }
  const seen = new Set();
  for (const permission of permissions) {
    if (typeof permission !== 'string' || !permission) {
      errors.push(`${id}: permissions entries must be non-empty strings`);
      continue;
    }
    if (!PLUGIN_PERMISSIONS.includes(permission)) {
      errors.push(`${id}: unknown permission "${permission}"`);
    } else if (version < 6 && SDK6_PERMISSIONS.includes(permission)) {
      errors.push(`${id}: permission "${permission}" requires SDK 6 or later`);
    }
    if (seen.has(permission)) {
      errors.push(`${id}: duplicate permission "${permission}"`);
    }
    seen.add(permission);
  }
}

// Keep validation stateless: the caller chooses the baseline, the working
// directory and whether to verify the referenced bundles.
export function checkCatalog(catalog, previous = []) {
  const errors = [];
  const artifacts = [];
  if (!catalog || typeof catalog !== 'object' || Array.isArray(catalog)) {
    errors.push('catalog.json: expected a catalog object');
    return { errors, artifacts };
  }
  if (catalog.schema_version === undefined) {
    errors.push('catalog.json: missing required schema_version; expected numeric value 1');
  } else if (typeof catalog.schema_version !== 'number') {
    errors.push(`catalog.json: schema_version must be numeric value 1, got ${typeof catalog.schema_version} ${JSON.stringify(catalog.schema_version)}`);
  } else if (catalog.schema_version !== 1) {
    errors.push(`catalog.json: unsupported schema_version ${catalog.schema_version}; expected numeric value 1`);
  }

  if (typeof catalog.name !== 'string' || !catalog.name.trim() || catalog.name.trim().length > 100) {
    errors.push('catalog.json: missing non-empty string name (up to 100 chars)');
  }

  if (!Array.isArray(catalog.plugins)) {
    errors.push('catalog.json: plugins must be an array');
    return { errors, artifacts };
  }
  if (catalog.plugins.length > 200) {
    errors.push('catalog.json: plugins must contain at most 200 entries');
  }

  const baseline = new Map(previous.map(plugin => [plugin.id, plugin]));
  const seen = new Set();
  const revisions = new Map();
  for (const plugin of catalog.plugins) {
    if (!plugin || typeof plugin !== 'object') {
      errors.push('catalog.json: plugin entries must be objects');
      continue;
    }
    if (typeof plugin.id !== 'string' || !plugin.id) {
      errors.push('catalog.json: every plugin must have a non-empty string id');
      continue;
    }
    if (seen.has(plugin.id)) errors.push(`${plugin.id}: duplicate plugin id`);
    seen.add(plugin.id);
    checkCommonMetadata(plugin, errors);
    if (baseline.has(plugin.id) && SEMVER_RE.test(plugin.version)) {
      try { checkUpgrade(baseline.get(plugin.id), plugin); }
      catch (error) { errors.push(error.message); }
    }
    const pin = plugin.runtime?.worker;
    if (pin !== undefined) {
      if (pin?.abi !== 1 || !/^[a-f0-9]{40}$/.test(pin?.commit) || !/^[a-f0-9]{64}$/.test(pin?.sha256)) {
        errors.push(plugin.id + ': invalid worker pin');
      } else {
        artifacts.push({ ref:pin.commit, path:'plugins/'+plugin.id+'/worker.sh',label:plugin.id+'.worker',expectedHash:pin.sha256 });
      }
    }
    const shared = plugin.runtime?.module;
    if (shared !== undefined) {
      if (!shared || shared.abi !== 1 || shared.id !== 'vpn' || !SEMVER_RE.test(shared.version) ||
          plugin.kind !== 'runtime' || !(plugin.sdk_version >= 5) || !Array.isArray(plugin.permissions) ||
          !['protocols','lifecycle','db','ssh'].every(p=>plugin.permissions.includes(p))) {
        errors.push(plugin.id + ': invalid shared module');
      } else {
        const key = shared.id + '@' + shared.version;
        const fingerprint = shared.server_sha256 + ':' + shared.client_sha256;
        const old = baseline.get(plugin.id)?.runtime?.module;
        if ((revisions.has(key) && revisions.get(key) !== fingerprint) ||
            (old && old.server_sha256 + ':' + old.client_sha256 !== fingerprint &&
              compareVersions(shared.version, old.version) <= 0)) {
          errors.push(plugin.id + ': changed shared module needs a new version');
        }
        revisions.set(key,fingerprint);
        const prefix = 'https://raw.githubusercontent.com/ghostoftheeleven/velafall-plugins/';
        const ref = String(shared.server_url).slice(prefix.length,prefix.length+40);
        for (const kind of ['server','client']) {
          const path = 'shared/modules/'+shared.id+'/'+kind+'.mjs';
          const hash = shared[kind+'_sha256'];
          if (!/^[a-f0-9]{40}$/.test(ref) || shared[kind+'_url'] !== prefix + ref + '/' + path || !/^[a-f0-9]{64}$/.test(hash)) {
            errors.push(plugin.id + ': invalid shared module source or digest');
          } else artifacts.push({ref, path, label:plugin.id+'.module.'+kind, expectedHash:hash});
        }
      }
    }
    if (plugin.kind === 'docker-service') {
      checkDockerService(plugin, errors);
      if (plugin.runtime !== undefined) {
        if (plugin.runtime?.server_url !== undefined || plugin.runtime?.server_sha256 !== undefined) {
          errors.push(plugin.id + ': docker-service cannot ship server.mjs');
        }
        checkRuntimeUrl(plugin, 'client', errors, artifacts);
      }
      continue;
    }
    if (plugin.kind !== 'runtime') continue;
    checkRuntimePermissions(plugin, errors);
    const serverRef = checkRuntimeUrl(plugin, 'server', errors, artifacts);
    const clientRef = checkRuntimeUrl(plugin, 'client', errors, artifacts);
    if (serverRef && clientRef && serverRef !== clientRef) {
      errors.push(`${plugin.id}: server_url and client_url must point to the same commit`);
    }
  }
  return { errors, artifacts };
}
