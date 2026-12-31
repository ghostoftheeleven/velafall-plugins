import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { checkCatalog } from './lib/catalog.mjs';
import { sha256 } from './lib/artifacts.mjs';
import { workerIndex } from './publish-extensions.mjs';
import * as client from '../shared/modules/vpn/client.mjs';
import * as server from '../shared/modules/vpn/server.mjs';

const read = file => readFileSync(new URL('../' + file,import.meta.url));
const json = file => JSON.parse(read(file));
const rev = 'a'.repeat(40);

test('the compiled module validates client settings, preserves existing values and supplies its API documentation', () => {
  // No application or data directory. Route registration is inert in this ABI test.
  const host=Object.fromEntries(server.imports.map(k=>[k,{}]));
  const empty=()=>({use(){},get(){},post(){},put(){},patch(){},delete(){}});
  host.express={Router:empty};
  host['utils/http']={HttpError:class extends Error{},asyncHandler:f=>f};
  host['middleware/rate-limit']={FailureLimiter:class {},RequestLimiter:class {}};
  host['db/index']={getSetting:()=>null};
  const module = server.activate(host, id => id === 'amneziawg');
  assert.deepEqual(module.settings.read(), {client_dns:'1.1.1.1, 8.8.8.8',client_mtu:1280});
  assert.deepEqual(module.settings.updates({public_url:'unrelated',client_mtu:1330}), [['client_mtu','1330']]);
  assert.deepEqual(module.settings.updates({client_dns:' 9.9.9.9, ::1 '}), [['client_dns','9.9.9.9, ::1']]);
  assert.throws(() => module.settings.updates({client_mtu:1501}));
  assert.throws(() => module.settings.updates({client_dns:'host.example'}));
  host['db/index'].getSetting = key => ({client_dns:'9.9.9.9',client_mtu:'1400'})[key];
  assert.deepEqual(module.settings.read(), {client_dns:'9.9.9.9',client_mtu:1400});
  const paths = module.apiPaths({operation:s=>s,jsonBody:()=>({})});
  assert.ok(paths['/api/subscribers'].get);
  assert.equal(paths['/api/servers'],undefined);
  assert.equal(module.supports('vless'),false);
  assert.equal(module.supports('awg'),true);
});

function providers() {
  const catalog = json('catalog.json');
  catalog.plugins = catalog.plugins.filter(p => ['amneziawg','vless-reality'].includes(p.id));
  for (const plug of catalog.plugins) {
    const pair = json('shared/modules/vpn/module.json');
    for (const part of ['client','server']) {
      const file = 'shared/modules/vpn/' + part + '.mjs';
      pair[part+'_url'] = 'https://raw.githubusercontent.com/ghostoftheeleven/velafall-plugins/' + rev + '/' + file;
      pair[part+'_sha256'] = sha256(read(file));
    }
    plug.runtime.module = pair;
    plug.runtime.worker = {abi:1,commit:rev,sha256:sha256(read('plugins/'+plug.id+'/worker.sh'))};
  }
  return catalog;
}

test('standalone module artifacts share ABI 1, use the host renderer, and need no TS or npm installation to import', () => {
  for (const entry of [client,server]) {
    assert.equal(entry.abi,1);
    assert.deepEqual(entry.imports,[...new Set(entry.imports)].sort());
    assert.equal(typeof entry.activate,'function');
    assert.throws(() => entry.activate({},()=>true), /Missing host API/);
  }
  assert.ok(client.imports.includes('react'));
  assert.ok(server.imports.includes('express'));
  assert.ok(client.styles.includes('.flex'));
});

test('both providers publish a verified client/server pair and their own worker', () => {
  const catalog = providers();
  const {errors, artifacts} = checkCatalog(catalog);
  assert.deepEqual(errors,[]);
  for (const plugin of catalog.plugins) {
    const pinned = artifacts.filter(a=>a.label.startsWith(plugin.id+'.module.') || a.label===plugin.id+'.worker');
    assert.equal(pinned.length,3);
    for (const object of pinned) {
      assert.equal(object.expectedHash,sha256(read(object.path)));
      assert.equal(object.ref,rev);
    }
  }
});

test('reject mixed revisions, missing grants, changing bytes under one version and invalid worker pins', () => {
  for (const change of [
    p => p.runtime.module.client_url = p.runtime.module.client_url.replace(rev,'main'),
    p => p.runtime.module.server_url = p.runtime.module.server_url.replace(rev,'c'.repeat(40)),
    p => p.runtime.module.client_sha256 = 'f'.repeat(64),
    p => p.runtime.module.abi++,
    p => p.permissions = ['db','protocols','lifecycle'],
    p => p.runtime.worker.commit = 'HEAD',
    p => p.runtime.worker.sha256 = '0',
  ]) {
    const catalog = providers();
    change(catalog.plugins[1]);
    assert.ok(checkCatalog(catalog).errors.length>0);
  }
});

test('an unchanged worker release keeps existing installations intact and changed workers retain one rollback pin', () => {
  const prior = json('extensions.json');
  const bytes = (_ref,file) => read(file);
  assert.equal(workerIndex(rev, prior, bytes),prior);
  const updated = (ref,file) => ref===rev && file==='plugins/amneziawg/worker.sh' ? Buffer.from('new worker') : read(file);
  const next = workerIndex(rev, prior, updated);
  assert.equal(next.abi,1);
  assert.equal(next.workers.amneziawg,sha256('new worker'));
  assert.deepEqual(next.previous,{abi:1,commit:prior.commit,workers:{amneziawg:prior.workers.amneziawg}});
  assert.equal(next.integrity,undefined);
  assert.equal(next.legacy?.commit,prior.legacy?.commit ?? prior.commit);
});
