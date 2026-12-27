// Bundle local Docker scripts and their typed worker adapters. The node only
// receives validated data over WSS, never commands or deployment scripts.
import { readText } from './lib/artifacts.mjs';
import { dispatch, workers, writeWorker } from './lib/workers.mjs';

const common = readText('shared/service-worker.py');
for (const id of workers.services) {
  const { workerScripts } = await import('../plugins/' + id + '/server.mjs');
  writeWorker(id, 'build-services.mjs. Edit worker.py, runtime.mjs and scripts/.', [
    common,
    'PLUGIN = ' + JSON.stringify(id),
    'SCRIPTS = ' + JSON.stringify(workerScripts),
    readText('plugins/' + id + '/worker.py'),
    ...dispatch('isinstance(payload, dict) and isinstance(payload["mode"], str)'),
  ]);
}
