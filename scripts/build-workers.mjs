// Bundle local code only. Neither commands nor deployment scripts arrive via WSS.
import { buildDeployment } from './lib/deployments.mjs';
import { readText } from './lib/artifacts.mjs';
import { dispatch, workers, writeWorker } from './lib/workers.mjs';
import { strict as assert } from 'node:assert';
import {
  MAX_EXTRA_PORTS, buildPortRules, healthScript, installScript, extraPortsRemoveScript,
} from '../plugins/amneziawg/panel/server/utils/extra-ports.ts';

// Build SSH and WSS from the same sources, including on a clean checkout.
for (const id of [...workers.vpn, ...workers.services, ...workers.caddy, ...workers.monitoring]) {
  if (id !== 'sirena') buildDeployment(id);
}

// Generate the exact panel scripts once. At runtime only validated data is substituted.
const portTemplates = {
  rules: Array.from({length: MAX_EXTRA_PORTS + 1}, (_, count) =>
    buildPortRules('AWG_NAME', 65535, Array.from({length:count}, (_, i) => 60000+i))
      .replaceAll('65535', '@TARGET@').replace(/--dport 6000(\d) /g, '--dport @PORT$1@ ')),
  install: installScript('RULES').replace(Buffer.from('RULES').toString('base64'), '@RULES@'),
  health: healthScript('AWG_NAME', 65535).replaceAll('65535', '@TARGET@'),
  remove: extraPortsRemoveScript(),
};
for (const id of workers.vpn) {
  const root = 'plugins/' + id + '/';
  const { workerScripts } = await import('../' + root + 'server.mjs');
  writeWorker(id, 'build-workers.mjs. Edit worker.py, runtime.mjs and scripts/.', [
    'DEPLOY = ' + JSON.stringify(workerScripts.DEPLOY_SCRIPT),
    id === 'vless-reality' ? 'IMAGE = ' + JSON.stringify(workerScripts.XRAY_IMAGE) : '',
    ...(id === 'amneziawg' ? ['PORTS = ' + JSON.stringify(portTemplates), 'UPDATE = ' + JSON.stringify(readText(root + 'panel/scripts/update-awg.sh'))] : []),
    readText('shared/vpn/worker.py'),
    readText(root + 'worker.py'),
    ...dispatch('isinstance(payload, dict)', { catchRecursion: false }),
  ]);
}

const catalog = JSON.parse(readText('catalog.json'));
for (const id of workers.docker) {
  const spec = catalog.plugins.find(p => p.id === id).docker;
  const repo = id === 'privatebin' ? 'privatebin/nginx-fpm-alpine' : 'ghcr.io/librespeed/speedtest';
  assert.ok(spec.image.startsWith(repo + ':') && /^[a-z0-9./:-]+@sha256:[0-9a-f]{64}$/.test(spec.image));
  const options = [];
  if (id === 'privatebin') options.push('-v', 'privatebin_data:/srv/data');
  else options.push('-e', 'MODE=standalone', '-e', 'WEBPORT=8080');
  writeWorker(id, 'build-workers.mjs from shared/docker-worker.py', [
    'plugin = ' + JSON.stringify(id),
    'name = "dementia-plg-" + plugin',
    'image = ' + JSON.stringify(spec.image),
    'options = ' + JSON.stringify(options),
    readText('shared/docker-worker.py'),
  ]);
}

await import('./build-services.mjs');
await import('./build-sirena-midnight.mjs');
await import('./build-caddy.mjs');
