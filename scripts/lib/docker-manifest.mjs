const VOLUME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}:\/[a-zA-Z0-9._/-]{1,120}$/;
const IMAGE_RE = /^[a-z0-9][a-z0-9._/:@-]{1,180}$/i;
const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const MEMORY_LIMIT_RE = /^\d+[kmg]$/i;
const CPUS_RE = /^\d+(\.\d+)?$/;
const CAP_DROP_RE = /^[A-Z_]{2,32}$/;

function checkDockerInputs(id, raw, errors) {
  if (raw === undefined) return new Set();
  if (!Array.isArray(raw) || raw.length > 16) {
    errors.push(`${id}: docker.inputs must be an array (up to 16 entries)`);
    return new Set();
  }
  const seen = new Set();
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      errors.push(`${id}: docker.inputs entries must be objects`);
      continue;
    }
    const key = typeof item.key === 'string' ? item.key : '';
    if (!ENV_KEY_RE.test(key)) {
      errors.push(`${id}: docker.inputs has invalid key "${key || '(empty)'}"`);
    } else if (seen.has(key)) {
      errors.push(`${id}: duplicate docker.inputs key "${key}"`);
    }
    if (key) seen.add(key);

    const label = typeof item.label === 'string' ? item.label.trim() : '';
    if (!label || label.length > 80) {
      errors.push(`${id}: docker.inputs ${key || '(empty)'} requires a label up to 80 chars`);
    }
    if (!['text', 'number', 'password', 'boolean'].includes(item.type)) {
      errors.push(`${id}: docker.inputs ${key} has invalid type "${item.type}"`);
    }
    if (item.default !== undefined && (typeof item.default !== 'string' || item.default.length > 512)) {
      errors.push(`${id}: docker.inputs ${key} default must be a string up to 512 chars`);
    }
    if (item.placeholder !== undefined && (typeof item.placeholder !== 'string' || item.placeholder.length > 128)) {
      errors.push(`${id}: docker.inputs ${key} placeholder must be a string up to 128 chars`);
    }
    if (item.required !== undefined && typeof item.required !== 'boolean') {
      errors.push(`${id}: docker.inputs ${key} required must be boolean`);
    }
    const hasMin = item.min !== undefined;
    const hasMax = item.max !== undefined;
    if ((hasMin || hasMax) && item.type !== 'number') {
      errors.push(`${id}: docker.inputs ${key} min/max are allowed only for number inputs`);
    }
    const min = hasMin ? Number(item.min) : undefined;
    const max = hasMax ? Number(item.max) : undefined;
    if ((hasMin && !Number.isFinite(min)) || (hasMax && !Number.isFinite(max))) {
      errors.push(`${id}: docker.inputs ${key} min/max must be numeric`);
    }
    if (min !== undefined && max !== undefined && Number.isFinite(min) && Number.isFinite(max) && min > max) {
      errors.push(`${id}: docker.inputs ${key} min is greater than max`);
    }
  }
  return seen;
}

export function checkDockerService({ id, docker: d }, errors) {
  const fail = message => errors.push(`${id}: ${message}`);
  const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  function entries(key) {
    if (d[key] === undefined) return [];
    if (Array.isArray(d[key])) return d[key];
    fail(`docker.${key} must be an array`);
    return [];
  }
  if (!isObject(d)) {
    fail('docker-service must define a docker object');
    return;
  }
  if (typeof d.image !== 'string' || !IMAGE_RE.test(d.image.trim())) {
    fail('docker.image is missing or invalid');
  } else if (/:latest$/i.test(d.image) || (!d.image.includes(':') && !d.image.includes('@sha256:'))) {
    fail(`docker.image (${d.image}) must use an explicit version tag or digest, not latest`);
  } else if (!/@sha256:[0-9a-f]{64}/.test(d.image)) {
    fail(`docker.image (${d.image}) must be pinned by digest (@sha256:…) — run: node scripts/image-pins.mjs pin`);
  }

  const validPort = value => Number.isInteger(value) && value >= 1 && value <= 65535;
  for (const port of entries('ports')) {
    if (!isObject(port)) {
      fail('docker.ports entries must be objects');
      continue;
    }
    if (!validPort(port.host) || !validPort(port.container)) fail('docker.ports entry has invalid host/container port');
    const protocol = port.protocol ?? 'tcp';
    if (!['tcp', 'udp'].includes(protocol)) fail(`docker.ports entry has invalid protocol "${protocol}"`);
  }
  for (const volume of entries('volumes')) {
    if (typeof volume !== 'string' || !VOLUME_RE.test(volume)) {
      fail(`docker.volumes entry "${volume}" must be a named volume (name:/path), not a host bind-mount`);
    }
  }
  if (!['bridge', 'host'].includes(d.network_mode ?? 'bridge')) fail('docker.network_mode must be bridge or host');
  for (const arg of entries('command')) {
    if (typeof arg !== 'string' || arg.length > 256) fail('docker.command arguments must be strings up to 256 chars');
  }

  const inputs = checkDockerInputs(id, d.inputs, errors);
  if (d.env !== undefined && !isObject(d.env)) fail('docker.env must be an object');
  const env = isObject(d.env) ? d.env : {};
  for (const [key, value] of Object.entries(env)) {
    if (!ENV_KEY_RE.test(key) || typeof value !== 'string' || value.length > 512) {
      fail(`docker.env has invalid variable "${key}"`);
    }
    if (typeof value !== 'string') continue;
    for (const [, input] of value.matchAll(/\{\{input\.([A-Z0-9_]+)\}\}/g)) {
      if (!inputs.has(input)) fail(`docker.env ${key} references undeclared input ${input}`);
    }
  }
  for (const item of entries('output')) {
    if (!isObject(item) || typeof item.label !== 'string' || !item.label.trim()
      || typeof item.value !== 'string' || !item.value.trim()) {
      fail('docker.output entries require non-empty label and value');
    }
    if (typeof item?.value !== 'string') continue;
    for (const [, name] of item.value.matchAll(/\{\{env\.([A-Z0-9_]+)\}\}/g)) {
      if (!(name in env)) fail(`docker.output "${item.label}" references undeclared env ${name}`);
    }
  }

  if (d.read_only !== undefined && typeof d.read_only !== 'boolean') fail('docker.read_only must be boolean');
  if (d.memory_limit !== undefined && (typeof d.memory_limit !== 'string' || !MEMORY_LIMIT_RE.test(d.memory_limit.trim()))) {
    fail('docker.memory_limit must use the form 128m, 512k or 2g');
  }
  if (d.cpus !== undefined) {
    const raw = typeof d.cpus === 'string' ? d.cpus.trim() : '';
    if (!CPUS_RE.test(raw) || !Number.isFinite(+raw) || +raw < 0.1 || +raw > 32) fail('docker.cpus must be numeric in range 0.1–32');
  }
  if (d.cap_drop !== undefined) {
    if (!Array.isArray(d.cap_drop) || d.cap_drop.length > 16) {
      fail('docker.cap_drop must be an array (up to 16 capabilities)');
    } else {
      const seen = new Set();
      for (const cap of d.cap_drop) {
        if (typeof cap !== 'string' || !CAP_DROP_RE.test(cap)) {
          fail(`invalid capability in docker.cap_drop: ${String(cap)}`);
          continue;
        }
        if (seen.has(cap)) fail(`duplicate capability in docker.cap_drop: ${cap}`);
        seen.add(cap);
      }
    }
  }

  if (d.script_url !== undefined) {
    if (typeof d.script_url !== 'string' || !d.script_url.startsWith('https://')) fail('docker.script_url must use https://');
    if (!/^[0-9a-f]{64}$/.test(String(d.script_sha256 ?? ''))) fail('docker.script_url requires a lowercase 64-hex docker.script_sha256');
  }
}
