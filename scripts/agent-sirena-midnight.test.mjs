import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { spawnSync } from 'node:child_process';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as sirena from '../plugins/sirena/server.mjs';
import * as midnight from '../plugins/midnight-protocol/server.mjs';

// Replace only the bundled deployment code. Keep the actual WSS payload parser and validators.
function sandbox(t, id, probe) {
  const dir = mkdtempSync(join(tmpdir(), 'velafall-service-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const deploy = id === 'sirena' ? sirena.DEPLOY_SCRIPT : midnight.DEPLOY_SCRIPT;
  const source = readFileSync(new URL('../plugins/' + id + '/worker.sh', import.meta.url), 'utf8');
  assert.ok(source.includes('DEPLOY = ' + JSON.stringify(deploy)));
  assert.equal(spawnSync('/bin/bash', ['-n'], {input:deploy}).status, 0);
  const script = source.replace(/^DEPLOY = .*$/m, () => 'DEPLOY = ' + JSON.stringify('set -eu\n' + probe));
  assert.ok(!script.includes('DEPLOY = ' + JSON.stringify(deploy)));
  const file = join(dir, 'worker.sh');
  writeFileSync(file, script);
  return (operation, payload) => {
    const result = spawnSync('/bin/bash', [file, operation], {input:JSON.stringify(payload),encoding:'utf8', maxBuffer:4 * 1024 * 1024});
    return {code:result.status, stdout:result.stdout, stderr:result.stderr};
  };
}

function fixture(t, plugin, execute) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE servers(id INTEGER PRIMARY KEY,name TEXT,host TEXT,status TEXT,remote_panel_id INTEGER);
    INSERT INTO servers VALUES(1,'edge','192.0.2.10','online',NULL);`);
  const noop = () => {};
  const identity = x => x;
  const requests = {}, calls = [], timers = [];
  let settings, sshAttempts = 0;
  const agent = {
    enabled: () => true,
    panelUrl: () => 'https://192.0.2.1:8080',
    run(server, operation, payload) {
      assert.equal(server.id, 1);
      const data = JSON.parse(JSON.stringify(payload));
      calls.push({operation, data});
      return execute(operation, data);
    },
  };
  plugin.register({
    db, agent, router:Object.fromEntries(['get','post','put','patch','delete'].map(method =>
      [method, (route, fn) => { requests[method + route] = fn; }])),
    getSetting: () => settings, setSetting: (_, value) => { settings = value; },
    parseId:Number, transaction:fn => fn(), asyncHandler:identity,
    ssh:{ runExclusive:(_, fn) => fn(), getCredentials:() => { sshAttempts++; throw new Error('Unexpected SSH'); } },
    encryptSecret:identity, decryptSecret:identity, events:{log:noop}, live:{notify:noop},
    migration:{isBackgroundPaused:() => false}, scheduleInterval:fn => timers.push(fn),
    registerNodeBadges:noop, registerNodeTeardown:noop, registerUninstallBlocker:noop,
    HttpError:class extends Error { constructor(status, text) { super(text); this.status = status; } },
  });
  t.after(() => assert.equal(sshAttempts, 0));
  return {agent, calls, db, timers, async invoke(route, body = {}, secure = false) {
    let output;
    await requests[route]({secure,params:{id:'1'}, user:{role:'admin', username:'test'}, query:{}, body},
      {json:value => { output = value; }});
    return output;
  }};
}

test('Sirena installs the local collector, reconfigures, upgrades, pulls and removes without SSH', async t => {
  const worker = sandbox(t, 'sirena', `
case "$SIRENA_MODE" in
  install|configure)
    python3 - <<'PY'
import os, json, base64
p = json.loads(base64.b64decode(open(os.environ["SIRENA_PAYLOAD_FILE"], "rb").read()))
assert p["config"]["allowlist_ips"] == ["192.0.2.1"]
if os.environ["SIRENA_MODE"] == "install":
    assert p["agent"].startswith("#!/usr/bin/env python3") and os.environ["SIRENA_MOD_AUDITD"] == "0"
else:
    assert "agent" not in p
PY
    echo ---DEMENTIA_SIRENA_STATUS---
    echo '{"agent_version":"${sirena.AGENT_VERSION}","running":true,"firewall_backend":"none","auditd_mode":"fallback"}'
    echo ---END_DEMENTIA_SIRENA_STATUS--- ;;
  pull)
    echo ---DEMENTIA_SIRENA_PULL---
    echo '{"cursor":0,"events":[],"running":true,"auditd_mode":"fallback"}'
    echo ---END_DEMENTIA_SIRENA_PULL--- ;;
  remove) exit 0 ;;
  *) exit 2 ;;
esac`);
  const { invoke, db, calls, timers, agent } = fixture(t, sirena, worker);
  assert.ok((await invoke('post/nodes/:id/install', {modules:{auditd:false}})).ok);
  assert.deepEqual((await invoke('put/settings', {port_scan_threshold:40})).failed_nodes, []);
  db.exec("UPDATE plg_sirena_nodes SET agent_version='old'");
  await timers[0]();
  assert.equal(db.prepare('SELECT agent_version FROM plg_sirena_nodes').get().agent_version, sirena.AGENT_VERSION);
  await invoke('post/nodes/:id/remove');
  assert.deepEqual(calls.map(c => c.operation), ['install','apply','update','inspect','inspect','remove']);
  const payload = calls[0].data;
  assert.ok(!JSON.stringify(payload).includes('#!'));
  for (const bad of [{...payload,agent:'secret'}, {...payload,config:{...payload.config,modules:{cmd:'secret'}}},
    {...payload,version:'old'}, {...payload,env:{PATH:'/tmp'}}, {mode:'remove'}]) {
    const result = worker('install', bad);
    assert.equal(result.code, 1);
    assert.doesNotMatch(result.stdout + result.stderr, /secret/);
  }
  agent.panelUrl = () => null;
  await assert.rejects(invoke('post/response/block-ip', {server_id:1, ip:'192.0.2.2'}), /адрес панели/);
  assert.equal(calls.length, 6);
  agent.run = () => { throw new Error('offline'); };
  await assert.rejects(invoke('post/nodes/:id/install'), /offline/);
});

test('Midnight deploy, auth, update and teardown use validated data and never fall back to SSH', async t => {
  const worker = sandbox(t, 'midnight-protocol', `
! env | grep -q '^MP_TOKEN='
case "$MP_MODE" in
  install)
    [ -n "$MP_TOKEN" ]
    echo ---DEMENTIA_MIDNIGHT_OK---
    echo web_port=8091
    echo ---END_DEMENTIA_MIDNIGHT_OK--- ;;
  status)
    echo ---DEMENTIA_MIDNIGHT_STATUS---
    echo app=running
    echo healthy=1
    echo ---END_DEMENTIA_MIDNIGHT_STATUS--- ;;
  update) echo ---DEMENTIA_MIDNIGHT_UPDATED--- ;;
  set_auth) echo ---DEMENTIA_MIDNIGHT_AUTH_UPDATED--- ;;
  remove) echo ---DEMENTIA_MIDNIGHT_REMOVED--- ;;
  *) exit 2 ;;
esac`);
  const { invoke, calls, agent } = fixture(t, midnight, worker);
  assert.equal((await invoke('post/servers/:id')).status, 'running');
  await invoke('post/servers/:id/auth', {require_token:true});
  await invoke('post/servers/:id/update');
  await invoke('delete/servers/:id');
  assert.deepEqual(calls.map(c => c.operation), ['install','inspect','apply','inspect','update','inspect','remove']);
  const payload = calls[0].data;
  for (const patch of [{webPort:'8080;id'}, {mode:'remove'}, {command:'secret'}, {domain:'bad\nname'}, {keyPem:'secret'}]) {
    const result = worker('install', {...payload, ...patch});
    assert.equal(result.code, 1);
    assert.doesNotMatch(result.stdout + result.stderr, /secret/);
    assert.ok(!(result.stdout + result.stderr).includes(payload.token));
  }
  agent.run = () => ({code:1, stderr:'secret'});
  await assert.rejects(invoke('post/servers/:id'), e => e.status === 502 && !e.message.includes('secret'));
});

test('Sirena bounds large WSS event batches and resumes from the last transmitted record', t => {
  const dir = mkdtempSync(join(tmpdir(), 'sirena-events-'));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const file = join(dir, 'events.jsonl');
  const batch = Array.from({length:320}, (_, i) => JSON.stringify({id:i + 1, raw_log:'x'.repeat(10000)}));
  writeFileSync(file + '.1', batch.slice(0,200).join('\n'));
  writeFileSync(file, batch.slice(200).join('\n'));
  const deploy = sirena.DEPLOY_SCRIPT;
  const pull = deploy.slice(deploy.indexOf('if [ "$MODE" = "pull" ]'), deploy.indexOf('block_one() {'))
    .replace(/^running = subprocess\.run.*$/m, 'running = True');
  const worker = sandbox(t, 'sirena', `MODE=pull
EVENTS_FILE='${file}'
META_FILE='${dir}/meta'
PULL_START=BEGIN
PULL_END=END
${pull}`);
  let cursor = 0;
  do {
    const result = worker('inspect', {mode:'pull', cursor:String(cursor), limit:'500', lookup:''});
    assert.equal(result.code, 0, result.stderr);
    assert.ok(result.stdout.length < 2 * 1024 * 1024);
    const data = JSON.parse(result.stdout.split('\n')[1]);
    assert.ok(data.events.length > 0);
    for (const event of data.events) assert.equal(event.id, ++cursor);
    assert.equal(data.cursor, cursor);
    assert.equal(data.partial, cursor < batch.length);
  } while (cursor < batch.length);
});

test('Midnight worker validates DNS renewal data without exporting TLS secrets', t => {
  const worker = sandbox(t, 'midnight-protocol', `
[ -n "$MP_CERT_B64" ] && [ -n "$MP_KEY_B64" ] || exit 5
! env | grep -Eq '^MP_(CERT|KEY)_B64='
echo renewed`);
  const data = {
    mode:'renew_cert', webPort:8091, token:'', vtApiKey:'', requireToken:true, webBindLocal:true,
    domain:'mail.example.org', httpsMode:'dns', httpsPort:'auto', excludePorts:'80,443',
    certPem:'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n',
    keyPem:'-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n',
  };
  assert.deepEqual(worker('apply',data), {code:0, stdout:'renewed\n',stderr:''});
  for (const patch of [{domain:'a.org {\n}'}, {httpsPort:'443;id'}, {excludePorts:'80,22;id'}, {certPem:'secret'}]) {
    const result = worker('apply', {...data, ...patch});
    assert.equal(result.code, 1);
    assert.doesNotMatch(result.stdout + result.stderr, /secret|PRIVATE KEY/);
  }
});

test('Sirena · Linux protection accepts no paths and never uses SSH',async t=>{
  const worker=sandbox(t,'sirena','test "$SIRENA_MODE" = protect && echo protected');
  const {invoke,db,calls}=fixture(t,sirena,worker);
  const request={action:'protect',confirm:true};
  const route='post/nodes/:id/protect';
  await assert.rejects(invoke(route,request),{status:403});
  await assert.rejects(invoke(route,request,true),{status:409});
  db.exec("INSERT INTO plg_sirena_nodes(server_id,installed) VALUES(1,1)");
  await assert.rejects(invoke(route,{...request,path:'other'},true),{status:400});
  assert.deepEqual(await invoke(route,request,true),{ok:true});
  assert.deepEqual(calls,[{operation:'apply',data:{mode:'protect'}}]);
  assert.notEqual(worker('apply',{mode:'protect',path:'other'}).code,0);
  assert.notEqual(worker('inspect',{mode:'protect'}).code,0);
});

test('Sirena · Linux protection refuses links and restricts permissions only on known files',t=>{
  const dir=mkdtempSync(join(tmpdir(),'sirena-test-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const code=sirena.DEPLOY_SCRIPT.split("<<'PYPROTECT'\n")[1].split('\nPYPROTECT')[0]
    .replace("'/opt'",'os.getcwd()').replaceAll('.st_uid','.st_uid != os.getuid()');
  const result=spawnSync('python3',['-I','-'],{cwd:dir,encoding:'utf8',input:`
import os,stat
os.mkdir('dementia-sirena')
for name in ['config.json','meta.env','agent.py','unmanaged']:
    p='dementia-sirena/'+name
    open(p,'w').close()
    os.chmod(p,0o644)
${code}
os.chdir('dementia-sirena')
assert stat.S_IMODE(os.stat('config.json').st_mode)==0o600
assert stat.S_IMODE(os.stat('unmanaged').st_mode)==0o644
os.symlink('unmanaged','events.jsonl')
os.chdir('..')
try:
    collector_permissions(True)
    raise AssertionError('accepted symlink')
except OSError:
    pass
os.unlink('dementia-sirena/events.jsonl')
os.link('dementia-sirena/unmanaged','dementia-sirena/events.jsonl')
try:
    collector_permissions(True)
    raise AssertionError('accepted hard link')
except ValueError:
    pass
assert stat.S_IMODE(os.stat('dementia-sirena/unmanaged').st_mode)==0o644
`});
  assert.equal(result.status,0,result.stderr);
});

test('Sirena · collector digest covers the exact installed bytes including trailing newline',t=>{
  const dir=mkdtempSync(join(tmpdir(),'sirena-file-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const script=sirena.DEPLOY_SCRIPT.split(`python3 - "$AGENT_FILE" "$CONFIG_FILE" <<'PY'\n`)[1].split('\nPY')[0];
  const payload=join(dir,'data');
  writeFileSync(payload,Buffer.from(JSON.stringify({agent:sirena.AGENT_SCRIPT,config:{}})).toString('base64'));
  const body=script+`
import hashlib
with open(sys.argv[1],"rb") as fh:
    content=fh.read()
assert content==data['agent'].encode('utf8')
assert hashlib.sha256(content).hexdigest()=="${sirena.DEPLOY_SCRIPT.match(/hexdigest\(\) == '([0-9a-f]{64})'/)[1]}"
`;
  const result=spawnSync('python3',['-I','-','agent.py','config.json'],{
    cwd:dir,input:body,encoding:'utf8',env:{...process.env,SIRENA_PAYLOAD_FILE:payload},
  });
  assert.equal(result.status,0,result.stderr);
});
