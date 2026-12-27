const REPOSITORY = 'ghostoftheeleven/velafall-plugins';

export const runtimePath = (id, kind) => `plugins/${id}/${kind}.mjs`;
export const runtimeUrl = (id, kind, ref) =>
  `https://raw.githubusercontent.com/${REPOSITORY}/${ref}/${runtimePath(id, kind)}`;

// Parsing the manifest needs no checkout. Only validated commit references
// become requests for the CLI to read bytes from the local object database.
export function checkRuntimeUrl(plugin, kind, errors, artifacts) {
  const id = plugin.id;
  const urlKey = `${kind}_url`;
  const shaKey = `${kind}_sha256`;
  const url = plugin.runtime?.[urlKey];
  const expectedHash = String(plugin.runtime?.[shaKey] ?? '').toLowerCase();
  const label = `${id}.${kind}`;

  if (typeof url !== 'string' || !url) {
    errors.push(`${label}: missing runtime.${urlKey}`);
    return;
  }
  if (!/^[0-9a-f]{64}$/.test(expectedHash)) {
    errors.push(`${label}: runtime.${shaKey} must be a lowercase SHA-256 hex digest`);
  }
  if (url.includes('/main/') || url.includes('/master/')) {
    errors.push(`${label}: URL must not use a moving branch ref (${url})`);
  }

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    errors.push(`${label}: invalid URL`);
    return;
  }
  if (parsed.protocol !== 'https:' || parsed.hostname !== 'raw.githubusercontent.com') {
    errors.push(`${label}: URL must be an https://raw.githubusercontent.com URL`);
    return;
  }

  const parts = parsed.pathname.split('/').filter(Boolean);
  if (parts.length !== 6 || parts[2] === undefined || parts[3] !== 'plugins' || parts[4] !== id || parts[5] !== `${kind}.mjs`) {
    errors.push(`${label}: URL must have the form /:owner/:repo/:commit/plugins/${id}/${kind}.mjs`);
    return;
  }
  if (`${parts[0]}/${parts[1]}` !== REPOSITORY) {
    errors.push(`${label}: URL owner/repo must be ${REPOSITORY}`);
    return;
  }

  const ref = parts[2];
  if (!/^[0-9a-f]{40}$/.test(ref)) {
    errors.push(`${label}: URL ref "${ref}" must be a full lowercase 40-character commit SHA`);
    return null;
  }

  artifacts.push({ label, ref, path: runtimePath(id, kind), expectedHash });
  return ref;
}
