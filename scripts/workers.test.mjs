import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { sha256 } from './lib/artifacts.mjs';
import { previousWorkerPins } from './lib/workers.mjs';

test('extension releases retain only verified changes from one preceding ABI 1 package', () => {
  const commit = 'a'.repeat(40);
  const old = sha256('old');
  const prior = { abi: 1, commit, workers: { service: old, removed: old, same: old }, previous: {} };
  const current = { service: sha256('new'), same: old, added: old };
  const read = (ref, path) => {
    assert.equal(ref, commit);
    assert.equal(path, 'plugins/service/worker.sh');
    return Buffer.from('old');
  };
  assert.deepEqual(previousWorkerPins(prior, current, read), { abi: 1, commit, workers: { service: old } });
  assert.equal(previousWorkerPins(undefined, current, read), undefined);
  assert.equal(previousWorkerPins({ ...prior, abi: 2 }, current, read), undefined);
  assert.equal(previousWorkerPins(prior, { same: old }, read), undefined);
  assert.throws(() => previousWorkerPins(prior, current, () => 'different'), /previous worker/);
  assert.throws(() => previousWorkerPins({ ...prior, commit: 'main' }, current, read));
});

const awg = {
  name: 'amnezia-awg', iface: 'awg0', confPath: '/opt/amnezia/awg/awg0.conf', tool: 'awg',
  conf: '[Interface]\nPrivateKey = ' + 'X'.repeat(43) + '=\nAddress = 10.1.0.1/24\nListenPort = 38961\nH1 = 10-100\n',
  network: '10.1.0.0/24', port: 38961, replaceId: '', managed: true,
};
const vless = {
  port: 38961, cdnPort: null, conf: JSON.stringify({
    log: {loglevel:'warning'}, api:{}, stats:{}, policy:{}, routing:{},
    inbounds:[
      {tag:'api',listen:'127.0.0.1',port:10085,protocol:'dokodemo-door',settings:{address:'127.0.0.1'}},
      {listen:'0.0.0.0',port:38961,protocol:'vless',streamSettings:{network:'tcp',security:'reality',realitySettings:{privateKey:'secret'}}},
    ],
    outbounds:[{protocol:'freedom',tag:'direct'},{protocol:'blackhole',tag:'block'}],
  }),
};

function fixture(t, id) {
  const dir = mkdtempSync(join(tmpdir(), 'worker-'));
  t.after(() => rmSync(dir, {recursive:true,force:true}));
  // Isolate both worker filesystem paths and all Docker invocations. Replace
  // only the bundled deploy body with a probe for the protected descriptor.
  const source = readFileSync(new URL('../plugins/' + id + '/worker.sh', import.meta.url), 'utf8');
  const probe = 'set -eu\nconf=${AWG_CONF_B64:-${XRAY_CONF_B64:-}}\n[ -n "$conf" ]\n! env | grep -q CONF_B64\necho ---DEMENTIA_OK---';
  const file = join(dir,'worker.sh');
  const script = source.replace(/^DEPLOY = .*$/m, () => 'DEPLOY = ' + JSON.stringify(probe))
    .replaceAll("Path('/opt/amnezia/awg')", 'Path(' + JSON.stringify(dir) + ')')
    .replaceAll("Path('/opt/dementia-xray')", 'Path(' + JSON.stringify(dir) + ')');
  assert.ok(script.includes(JSON.stringify(probe)));
  writeFileSync(file,script);
  writeFileSync(join(dir,'demension.env'),'');
  writeFileSync(join(dir,'dementia.env'),'');
  writeFileSync(join(dir,'docker'),`#!/bin/bash
echo "$*" >> "$WORK/calls"
case "$1" in
  inspect) printf '[{"Name":"/%s","Id":"%064d","Config":{"Image":"amneziawg"},"State":{"Running":true},"Image":"sha256:example","Mounts":[{"Source":"%s","Destination":"%s"},{"Source":"%s","Destination":"/etc/xray"}]}]' "$3" 1 "$WORK" "$WORK" "$WORK" ;;
  exec) if [ "$2" = "-i" ]; then cat > "$WORK/written"; else printf 'private\\npeer\\tsecret\\tendpoint\\tip\\t1\\t2\\t3\\n'; fi ;;
  run) test -z "$REJECT" ;;
esac
`, {mode:0o700});
  return {
    dir,
    run(operation, payload, reject = '') {
      return spawnSync('/bin/bash',[file,operation],{input:JSON.stringify(payload).replace('/opt/amnezia/awg/',dir+'/'),encoding:'utf8',
        env:{WORK:dir,PATH:dir+':/usr/bin:/bin', REJECT:reject}});
    },
  };
}

for (const [id, payload] of [['amneziawg', awg], ['vless-reality', vless]]) {
  test(id + ' deploy checks parameters and never echoes private configuration', t => {
    const { run } = fixture(t,id);
    for (const [op, data] of [['exec',payload],['install',{...payload,port:'22;id'}],['install',{...payload,conf:'bad'}]]) {
      const bad = run(op,data);
      assert.equal(bad.status,1);
      assert.doesNotMatch(bad.stdout + bad.stderr,/secret|XXXXXXXXXX/);
    }
    const ok = run('install',payload);
    assert.equal(ok.status,0,ok.stderr);
    assert.equal(ok.stdout,'---DEMENTIA_OK---\n');
  });
  test(id + ' sync and apply preserve protocol-specific lifecycle', t => {
    const { dir,run } = fixture(t,id);
    for (const op of ['sync','apply']) {
      const ok = run(op,payload);
      assert.equal(ok.status,0,ok.stderr);
      const log = readFileSync(join(dir,'calls'),'utf8');
      assert.doesNotMatch(log,/secret|XXXXXXXXXX/);
      assert.equal(readFileSync(join(dir,id === 'amneziawg' ? 'written' : 'config.json'),'utf8'),payload.conf);
      if (id === 'amneziawg') assert.match(log,/syncconf/);
      else assert.match(log,/run -test/);
      assert.equal(log.includes('restart '),id !== 'amneziawg' || op === 'apply');
    }
  });
}

test('AmneziaWG rejects arbitrary paths, tools and hooks and strips secrets from polls', t => {
  const {run} = fixture(t,'amneziawg');
  for (const changes of [{name:'--help'}, {iface:'wg0;id'}, {tool:'bash'}, {confPath:'/etc/test'}, {conf:awg.conf+'PostUp = id\n'}]) {
    assert.equal(run('sync',{...awg,...changes}).status,1);
  }
  const poll = run('poll',awg);
  assert.equal(poll.stdout,'interface\npeer\t-\t-\t-\t1\t2\t3\n');
});

test('VLESS preserves the old file and container when Xray rejects config', t => {
  const {dir,run} = fixture(t,'vless-reality');
  writeFileSync(join(dir,'config.json'),'old');
  assert.equal(run('apply',vless,'failed').status,1);
  assert.equal(readFileSync(join(dir,'config.json'),'utf8'),'old');
  assert.doesNotMatch(readFileSync(join(dir,'calls'),'utf8'),/restart /);
});
