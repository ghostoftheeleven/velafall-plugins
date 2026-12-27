// Bundle local scripts only. WSS carries validated data, never the deployment code.
import { readText, sha256 } from './lib/artifacts.mjs';
import { dispatch, workers, writeWorker } from './lib/workers.mjs';
import { strict as assert } from 'node:assert';
for (const id of workers.monitoring) {
  const root = 'plugins/' + id + '/';
  const { DEPLOY_SCRIPT, AGENT_SCRIPT, AGENT_VERSION, LEGACY_COLLECTOR_SHA256 } = await import('../' + root + 'server.mjs');
  const collector = [];
  if (id === 'sirena') {
    // Sirena 1.12.1 sends exactly version 1.4.4. Keep these official bytes available on plugin rollback.
    const previous = readText(root + 'collector-1.4.4.py');
    assert.equal(sha256(previous), LEGACY_COLLECTOR_SHA256, 'Unexpected Sirena 1.4.4 collector');
    collector.push('COLLECTOR = ' + JSON.stringify(AGENT_SCRIPT), 'VERSION = ' + JSON.stringify(AGENT_VERSION),
      'COLLECTOR_SHA256 = ' + JSON.stringify(sha256(AGENT_SCRIPT)), 'LEGACY_COLLECTOR = ' + JSON.stringify(previous),
      'LEGACY_COLLECTOR_SHA256 = ' + JSON.stringify(LEGACY_COLLECTOR_SHA256));
  }
  writeWorker(id, 'build-sirena-midnight.mjs from server.mjs and worker.py.', [
    'import base64, json, os, re, subprocess, sys',
    'DEPLOY = ' + JSON.stringify(DEPLOY_SCRIPT),
    ...collector,
    '',
    'def require(condition):',
    '    if not condition:',
    '        raise ValueError()',
    '',
    readText(root + 'worker.py'),
    ...dispatch('type(payload) is dict'),
  ], { privateFiles: true });
}
