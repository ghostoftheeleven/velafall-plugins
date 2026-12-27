import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import test from 'node:test';
import { readText } from './lib/artifacts.mjs';
import { nodeScript } from './lib/deployments.mjs';
import { workers } from './lib/workers.mjs';

const serviceIds = Object.values(workers).flat().filter(id => !workers.docker.includes(id) && id !== 'sirena');

for (const id of serviceIds) {
  test(id + ' publishes the checked local scripts without a build-time import', async () => {
    const root = 'plugins/' + id + '/';
    const entry = new URL('../' + root + 'runtime.mjs', import.meta.url);
    const source = await import(entry);
    const runtime = await import('../' + root + 'server.mjs');
    const shipped = readText(root + 'server.mjs');
    assert.deepEqual(Object.keys(runtime), Object.keys(source));
    assert.ok(!shipped.includes('nodeScript(') && !shipped.includes('scripts/lib/deployments.mjs'));
    const scripts = runtime.workerScripts ?? runtime;
    const original = source.workerScripts ?? source;
    assert.equal(scripts.DEPLOY_SCRIPT, original.DEPLOY_SCRIPT);
    assert.equal(scripts.DEPLOY_SCRIPT, nodeScript(entry, 'deploy.sh'));
    assert.ok(scripts.DEPLOY_SCRIPT.includes(readText('shared/ufw.sh').trimEnd()));
    assert.ok(readText(root + 'worker.sh').includes('ufw_has_rule()'));
    for (const file of readdirSync(new URL('scripts/', entry)).filter(name => name.endsWith('.sh'))) {
      const text = nodeScript(entry, file);
      assert.doesNotMatch(text, /^# include |ufw status[^\n]*\bgrep\b/m);
      if (text.startsWith('#!/bin/bash')) execFileSync('/bin/bash', ['-n'], { input: text });
      else execFileSync('/bin/sh', ['-n'], { input: text });
      assert.ok(shipped.includes(JSON.stringify(text.split('\n'), null, 2)), file);
    }
  });
}

test('UFW checks consume the whole report, preserve exact ranges and respect command failure', () => {
  const sample = [
    'set -euo pipefail',
    readText('shared/ufw.sh'),
    'ufw() {',
    '  [[ $1 == status ]] || return 2',
    '  printf "%s\\n" "Status: $state" "" "21115:21117/tcp ALLOW Anywhere" "53/udp ALLOW Anywhere"',
    '  awk \'BEGIN { for (i=1; i<=50000; i++) print "443/tcp ALLOW Anywhere" }\'',
    '  return "$code"',
    '}',
    'state=active code=0',
    'ufw_active',
    'ufw_has_rule 21115:21117/tcp',
    'ufw_has_rule 53/udp',
    'if ufw_has_rule 53/tcp || ufw_has_rule 21115/tcp; then exit 10; fi',
    'state=inactive',
    'if ufw_active; then exit 11; fi',
    'state=active code=1',
    'if ufw_active || ufw_has_rule 53/udp; then exit 12; fi',
  ];
  execFileSync('/bin/bash', ['-s'], { input: sample.join('\n') + '\n', timeout: 30000 });
});
