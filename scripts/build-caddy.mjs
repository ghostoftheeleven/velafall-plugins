import { readText } from './lib/artifacts.mjs';
import { workers, writeWorker } from './lib/workers.mjs';
import { strict as assert } from 'node:assert';

const [id] = workers.caddy;
const { DEPLOY_SCRIPT } = await import('../plugins/' + id + '/server.mjs');
// The helper runs only local code. Use distro packages instead of downloading
// an installer, and never run status commands in an unrelated container.
const deploy = DEPLOY_SCRIPT.replace('apt-get install -y ca-certificates curl', 'apt-get install -y docker.io iproute2')
  .replace(/(dnf|yum) install -y ca-certificates curl .*$/gm, '$1 install -y docker iproute </dev/null')
  .replace('  curl -fsSL https://get.docker.com | sh', '')
  .replace('  status)\n', '  status)\n    check_container_name\n');
assert(!deploy.includes('curl '));
writeWorker(id, 'build-caddy.mjs. Edit worker.py, runtime.mjs and scripts/.', [
  'DEPLOY = ' + JSON.stringify(deploy),
  readText('plugins/' + id + '/worker.py'),
]);
