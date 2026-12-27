import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { AGENT_SCRIPT, AGENT_VERSION, DEPLOY_SCRIPT, LEGACY_COLLECTOR_SHA256 } from '../plugins/sirena/server.mjs';

const root = new URL('../plugins/sirena/', import.meta.url);
test('the collector shipped by Sirena matches its Python source byte for byte', () => {
  assert.ok(readFileSync(new URL('collector.py', root)).equals(Buffer.from(AGENT_SCRIPT)));
});

const python = (t, body, payload = {}, options = {}) => {
  const cwd = mkdtempSync(join(tmpdir(), 'sirena-collector-'));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  const harness = [
    'import io, json, os, sys, time, types, pathlib, collections, contextlib, threading, random',
    'from unittest.mock import patch, mock_open, MagicMock',
    'from pathlib import Path',
    'payload = json.load(sys.stdin)',
    'agent = types.ModuleType("agent")',
    'exec(compile(payload.pop("source"), "agent.py", "exec"), vars(agent))',
    'agent.BASE_DIR = os.getcwd()',
    'agent.CONFIG_PATH = "config.json"',
    'agent.STATE_PATH = "state.json"',
    'agent.EVENTS_PATH = "events.jsonl"',
    'agent.EVENTS_ROTATED = "events.jsonl.1"',
    'agent.DOCKER_SOCKET = "docker.sock"',
    'class Capture:',
    '    def __init__(self): self.events = []',
    '    def emit(self, item): self.events.append(item)',
    'fake = Capture()',
    'cfg = agent.load_config()',
    'def read_events(): return list(map(json.loads, Path("events.jsonl").read_text().splitlines()))',
    body,
  ].join('\n');
  const result = spawnSync('python3', ['-I', '-B', '-c', harness], {
    input: JSON.stringify({source: AGENT_SCRIPT, ...payload}), cwd, encoding: 'utf8',
    timeout: 20_000, maxBuffer: 8 * 1024 * 1024, ...options,
  });
  assert.equal(result.status, 0, [result.error, result.stdout, result.stderr].join('\n'));
  return result.stdout.trim();
};
const pull = DEPLOY_SCRIPT.split('python3 - "$CURSOR" "$LIMIT" "$EVENTS_FILE" "$META_FILE" <<\'PY\'\n')[1]
  .split('\nPY\n')[0].replace(/^running = subprocess\.run.*$/m, 'running = True');
const pullSetup = [
  'compiled = compile(payload["pull"], "pull.py", "exec")',
  'def read_page(cursor=0, limit=500):',
  '    buf = io.StringIO()',
  '    args = ["-", str(cursor), str(limit), "events.jsonl", "meta.env"]',
  '    with patch.object(sys, "argv", args), contextlib.redirect_stdout(buf):',
  '        exec(compiled, {"__name__":"test"})',
  '    return json.loads(buf.getvalue())',
].join('\n') + '\n';

test('Sirena collector orders SSH by journal time, flushes before success and limits account attribution', t => {
  python(t, String.raw`
writer = agent.EventWriter()
ssh = agent.SshAuthCollector(writer, cfg)
journal = agent.JournalCollector(ssh, None, None, None)
def auth(second, ok=False, user='alice', address='192.0.2.2'):
    journal._consume({'__REALTIME_TIMESTAMP': str(1700000000000000 + second * 1000000 + 123000),
                      '_SYSTEMD_UNIT':'sshd.service', 'SYSLOG_IDENTIFIER':'sshd',
                      'MESSAGE': ('Accepted' if ok else 'Failed') + f' password for {user} from {address} port 10000'})
auth(0)
auth(1)
auth(2, user='bob')
auth(3, address='192.0.2.3')
auth(4, ok=True)
rows = read_events()
assert [e['event_type'] for e in rows] == ['ssh_failed','ssh_login'], rows
failed, login = rows
details = failed['details']
assert failed['count'] == 3 and details['user_counts'] == {'alice':2,'bob':1}
assert not failed.get('username')
assert details['unattributed_count'] == 0 and details['time_source'] == 'journal'
assert details['first_ts'] == '2023-11-14T22:13:20.123Z', details
assert details['last_ts'] == failed['ts'] == '2023-11-14T22:13:22.123Z'
assert login['ts'] == '2023-11-14T22:13:24.123Z'
assert len(ssh._agg) == 1
for n in range(20):
    auth(10+n, user='demo'+str(n), address='192.0.2.3')
ssh._flush_buckets(force=True)
last = read_events()[-1]
assert last['count'] == 21 and len(last['details']['user_counts']) == 12
assert last['details']['unattributed_count'] == 9
writer.flush_state()
`);
});

test('Sirena collector enforces memory budgets and preserves a separate capacity for logins', t => {
  python(t, String.raw`
writer = agent.EventWriter()
for i in range(3000):
    writer.emit({'category':'network','event_type':'net_connect','severity':'info'})
writer.emit({'category':'ssh','event_type':'ssh_login','severity':'info'})
writer.emit({'category':'fim','event_type':'fim_modified','severity':'critical'})
writer.flush_state()
rows = read_events()
assert len(rows) < 150
assert [r['event_type'] for r in rows[-2:]] == ['ssh_login','fim_modified']
assert all(n==row['id'] for n,row in enumerate(rows,1))
stats = json.loads(Path('state.json').read_text())['diagnostics']
assert stats['throttled'] == stats['dropped'] == 3002 - len(rows)
assert stats['write_errors'] == 0
assert stats['sources']['ssh']['last_event_at'] == rows[-2]['ts']
svc = agent.ServiceAuthCollector(fake, cfg)
for n in range(1000):
    svc._record(('db', n), 'database','db_auth_failed','192.0.2.2','x'*1000,'database','title','x'*10000)
assert len(svc._agg) == agent.MAX_BUCKETS
for item in svc._agg.values():
    assert len(item['raw']) <= 512 and len(next(iter(item['users']))) <= 64
net = agent.NetworkCollector(fake, cfg)
for n in range(1000):
    net._kernel(f'[UFW BLOCK] IN=eth0 OUT= SRC=198.51.{n//256}.{n%256} DST=127.0.0.1 DPT=443')
assert len(net._drops) == agent.MAX_BUCKETS
`);
});

test('Sirena collector persists generation, recovers interrupted writes, and reports write errors', t => {
  python(t, pullSetup + String.raw`
Path('state.json').write_text('{"last_id":20}')
Path('events.jsonl').write_text('{"id":21}\n{"id":')
writer = agent.EventWriter()
assert writer._next_id == 22
gen = writer.generation
writer.emit({'title':'after restart'})
writer.flush_state()
reply = read_page(20)
assert reply['generation'] == gen and len(gen) == 32
assert [e['id'] for e in reply['events']] == [21,22]
assert reply['gap_count']==0 and reply['latest_id']==22 and reply['cursor']==22
again = agent.EventWriter()
assert again.generation == gen
with patch.object(again, '_append', side_effect=OSError('full')):
    again.emit({'title':'lost'})
again.emit({'title':'restored'})
again.flush_state()
reply = read_page(22)
assert reply['diagnostics']['dropped'] and reply['diagnostics']['write_errors']
assert reply['events'][0]['title']=='restored'
assert read_page(999)['cursor']==999 and not read_page(999)['events']
`, {pull});
});

test('Sirena pull uses both rotation files, seeks correctly across malformed lines and reports gaps', t => {
  python(t, pullSetup + String.raw`
rand = random.Random(180)
ids = [n for n in range(130, 1700) if n % 17 and n % 53]
lines = []
for n in ids:
    if n%41 == 0: lines.append('{')
    lines.append(json.dumps({'id':n, 'title':'a' * rand.randrange(500), 'count':n}))
Path('events.jsonl.1').write_text('\n'.join(lines[:800]))
Path('events.jsonl').write_text('\n'.join(lines[800:]) + '\n{"id":')
Path('meta.env').write_text('auditd_mode=active\n')
for start in [0,1,129,130,131,810,855,860,905,1450,1668,1698,1699,1700,1800] + rand.sample(ids, 48):
    limit = rand.choice([1, 13, 57, 500])
    page = read_page(start, limit)
    expected = [n for n in ids if n>start][:limit]
    assert [r['id'] for r in page['events']] == expected, start
    assert page['cursor'] == (expected[-1] if expected else start)
    assert page['gap_count'] == page['cursor'] - start - len(expected)
    assert page['oldest_id']==ids[0] and page['latest_id']==ids[-1]
    assert page['partial'] == (page['cursor'] < ids[-1])
    assert page['diagnostics']['buffer_bytes'] == sum(os.stat(p).st_size for p in ('events.jsonl','events.jsonl.1'))
    assert page['auditd_mode']=='active'
`, {pull});
});

test('Sirena pull reads only the head and tail of an idle journal', t => {
  python(t, pullSetup + String.raw`
with open('events.jsonl','wb') as fh:
    for n in range(1,12001):
        fh.write((json.dumps({'id':n,'summary':'a'*496})+'\n').encode())
real_loads=json.loads
with patch.object(json, 'loads', wraps=real_loads) as loads:
    page = read_page(12000)
    assert page['events']==[] and not page['partial']
    assert loads.call_count<=8, loads.call_count
with patch.object(json, 'loads', wraps=real_loads) as loads:
    assert [e['id'] for e in read_page(11997)['events']]==[11998,11999,12000]
    assert loads.call_count<64, loads.call_count
`, {pull});
});

test('Sirena redacts before writing new evidence and before forwarding older records', t => {
  python(t, pullSetup + String.raw`
canary = 's3nsitive-Value-40'
writer = agent.EventWriter()
for value in ['curl -H "Authorization: Bearer '+canary+'"', 'PassWord="'+canary+' 55"', 'Cookie: session='+canary,
              'https://u:'+canary+'@demo/', 'https://demo?access_token='+canary, 'token='+canary,
              'mysql -p'+canary,'--password '+canary,'X-API-Key: '+canary, 'vless://'+canary,
              '{"Authorization":["Bearer '+canary+'"]}',  'PRIVATE_KEY='+canary, 'presharedkey='+canary,
              r'{\"password\":\"'+canary+r'\"}', 'sharedSecret='+canary, 'session_id='+canary,
              'mysql -p'+canary+' token=more', 'token%3D'+canary, '--user=alice:'+canary]:
    writer.emit({'title':'alert', 'raw_log':value,'summary':value,'cmdline':value,
                 'details':{'samples':[value], 'password':canary, 'access_token':canary}})
writer.flush_state()
assert canary not in Path('events.jsonl').read_text(), [row for row in read_events() if canary in str(row)]
with open('events.jsonl','a') as log:
    log.write(json.dumps({'id':300,'cmdline':'--api-key='+canary, 'details':{'secret':canary}})+'\n')
assert canary not in str(read_page()), read_page()
assert agent.redact_text('Failed password for demo from 192.0.2.2') == 'Failed password for demo from 192.0.2.2'
`, {pull});
});

test('Sirena reuses FIM hashes and keeps the previous value while a file is unavailable', t => {
  python(t, String.raw`
path = Path.cwd()/'authorized_keys'
path.write_text('aaa')
link = path.with_name('link')
link.symlink_to(path)
collector = agent.FimCollector(fake, cfg)
collector.WATCH_PATTERNS = [str(path), str(link)]
real_digest = agent.hashlib.sha256
with patch.object(agent.hashlib, 'sha256', wraps=real_digest) as digest:
    first = collector._snapshot()
    assert len(first)==1
    assert collector._snapshot()==first
    assert digest.call_count == 1
    old = path.stat()
    path.write_text('bbb')
    os.utime(path, ns=(old.st_atime_ns,old.st_mtime_ns))
    second = collector._snapshot()
    assert second != first and digest.call_count==2
    with patch.object(agent, 'MAX_FIM_BYTES', 1):
        path.write_text('ccc')
        assert collector._snapshot()==second
        assert collector.hashes.limited
    assert collector._snapshot()!=second
    path.unlink()
    assert not collector._snapshot()
`);
});

test('Sirena performs bounded incremental process sampling, including silent fallback', t => {
  python(t, String.raw`
audit = agent.AuditExecCollector(fake, cfg)
base = Path.cwd()/'proc'
base.mkdir()
audit.proc_path = str(base)
assert not audit.active
audit._scan_processes()
for n in range(1,601):
    (base/str(n)).mkdir()
with patch.object(audit, '_read_process') as read:
    for _ in range(30):
        before = read.call_count
        audit._scan_processes()
        assert 0<=read.call_count-before<=agent.MAX_PROC_READS
        if not audit.proc_scan:
            break
    assert read.call_count == 600, read.call_count
    audit._scan_processes()
    assert read.call_count == 600
    if audit.proc_scan:
        audit.proc_scan.close()
with patch.object(audit,'_emit_exec') as emit:
    command=base/'1'/'cmdline'
    command.write_bytes(b'python3\0'+b'A'*10000)
    audit._read_process(1)
    assert len(emit.call_args.args[1]) <= agent.MAX_PROC_BYTES
`);
});

test('Sirena file tailer tolerates fragments, rotation, truncation and oversized lines', t => {
  python(t, String.raw`
journal = agent.JournalCollector(None,None,None,None)
reader = agent.FileTailer(journal,None,None,None)
lines = []
path = Path('app.log')
path.write_text('historical\n')
reader._open(path,'web',lines.append,True)
def append(s):
    with open(path,'a') as log:
        log.write(s)
    reader._read(path,10)
append('first')
assert lines==[]
append(' part\nsecond\n')
assert lines==['first part','second']
path.rename('rotated')
path.write_text('after rotation\n')
reader._read(path,10)
reader._read(path,10)
assert lines[-1]=='after rotation'
path.write_text('small\n')
reader._read(path,10)
assert lines[-1]=='small'
append('x'*(agent.MAX_LINE*2)+'\nclean\n')
assert lines[-1]=='clean' and len(lines)==5
assert agent.HEALTH.snapshot()['dropped']==1
reader.handles.pop(path)[0].close()
`);
});

test('Sirena reads one journal and bounds Docker followers, frame sizes and identity disclosure', t => {
  python(t, String.raw`
ssh = agent.SshAuthCollector(fake, cfg)
net = agent.NetworkCollector(fake,cfg)
sysd = agent.SystemdCollector(fake,cfg)
svc = agent.ServiceAuthCollector(fake,cfg)
journal = agent.JournalCollector(ssh, net, sysd, svc)
assert '_TRANSPORT=kernel' in journal._matches() and 'SYSLOG_IDENTIFIER=systemd' in journal._matches()
journal._consume({'SYSLOG_IDENTIFIER':'systemd', 'MESSAGE':'Started Test.'})
journal._consume({'_TRANSPORT':'kernel', 'MESSAGE':'Out of memory: Killed process 41 (demo)'})
assert [row['event_type'] for row in fake.events]==['systemd_event','kernel_oom_kill']
def frame(channel, chunk):
    return bytes([channel,0,0,0])+len(chunk).to_bytes(4,'big')+chunk
assert list(agent.docker_log_lines(io.BytesIO(frame(1,b'aaa')+frame(2,b'bbb\n')+frame(1,b'ccc\n'))))==['bbb','aaaccc']
assert list(agent.docker_log_lines(io.BytesIO(b'2024-01-01T12:00:00Z first\n2024-01-01T12:00:01Z second\n')))[0].endswith(' first')
try:
    list(agent.docker_log_lines(io.BytesIO(frame(1,b'a'*70000))))
    raise AssertionError('large frame accepted')
except OSError:
    pass
docker = agent.DockerCollector(fake,cfg)
def record(action):
    docker._parse_event({'Action':action,'Actor':{'ID':'a'*64,'Attributes':{'name':'app','label':'sensitive'}}})
record('exec_start: /bin/sh -c sensitive')
assert fake.events[-1]['event_type']=='docker_exec'
assert fake.events[-1]['details']['program']=='sh'
assert 'sensitive' not in str(fake.events[-1])
for _ in range(3):
    record('start')
assert fake.events[-1]['event_type']=='docker_restart_burst'
assert fake.events[-1]['count']==3
vpn = agent.VpnProxyCollector(fake,cfg)
reader = agent.DockerStreams(docker,vpn,None)
items = [{'Id':format(i,'064x'),'Names':['/xray-app'],'Image':'xray'} for i in range(15)]
with patch.object(agent, 'docker_read', return_value=io.BytesIO(json.dumps(items).encode())), patch.object(agent.threading.Thread,'start') as start:
    reader._discover()
    assert len(reader.workers) == start.call_count == agent.MAX_FOLLOWERS
    assert agent.HEALTH.snapshot()['sources']['docker_logs']['state']=='limited'
`);
});

test('Sirena aggregates authenticated Xray sessions without endpoints, keys or account names', t => {
  python(t, String.raw`
vpn = agent.VpnProxyCollector(fake,cfg)
for addr in ('192.0.2.10', '192.0.2.10', '192.0.2.11'):
    vpn._parse_vpn_line('xray', f'from {addr}:23456 accepted tcp:example.invalid:443 [inbound >> direct] email: hidden-account')
vpn._parse_vpn_line('xray','accepted tcp:192.0.2.20:443 [inbound >> direct] email: hidden-account')
vpn._parse_vpn_line('xray','from 192.0.2.21:23456 accepted tcp:example.invalid:443 [inbound >> direct]')
vpn._flush_buckets(force=True)
success = [e for e in fake.events if e['event_type']=='vpn_auth_success']
changed = [e for e in fake.events if e['event_type']=='vpn_new_source']
assert len(changed)==1 and changed[0]['src_ip']=='192.0.2.11'
assert len(success)==2 and sum(e['count'] for e in success)==3
assert len(set(e['details']['peer_ref'] for e in fake.events)) == 1
assert 'example.invalid' not in str(fake.events) and 'hidden-account' not in str(fake.events)
`);
});

test('Sirena avoids recurring expensive process lookups and never reports a failed socket read as a deletion', t => {
  python(t, String.raw`
net = agent.NetworkCollector(fake,cfg)
listener = "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n"
with patch.object(agent, 'limited_command', side_effect=['', listener, listener, listener, OSError()]) as cmd:
    net._poll_listeners()
    net._poll_listeners()
    net._poll_listeners()
    try:
        net._poll_listeners()
    except OSError:
        pass
    assert [row['event_type'] for row in fake.events]==['listen_added']
    assert [call.args[0][1] for call in cmd.call_args_list]==['-tulnH','-tulnH','-tulnpH','-tulnH','-tulnH']
with patch.object(agent, 'limited_command', side_effect=['', 'tcp ESTAB 0 0 192.0.2.1:30001 192.0.2.2:443\ntcp ESTAB 0 0 192.0.2.1:30002 192.0.2.2:443\n']):
    net._poll_connections()
    net._poll_connections()
    assert fake.events[-1]['count']==2
`);
});

test('Sirena configures only narrow audit watches and removes only owned legacy rules', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'sirena-audit-test-'));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  const fragment = DEPLOY_SCRIPT.slice(DEPLOY_SCRIPT.indexOf('remove_sirena_rules() {'), DEPLOY_SCRIPT.indexOf('read_meta() {'))
    .replace('mkdir -p /etc/audit/rules.d', ':')
    .replace(/for exe in .*; do/, 'for exe in "$PWD/passwd"; do');
  assert.doesNotMatch(fragment, /apt-get|dnf |yum |augenrules --load|auditctl -D/);
  const transfers = [
    'set -eu -o pipefail',
    'AUDIT_RULES="$PWD/rules"',
    'touch passwd',
    'echo "-a always,exit -F arch=b64 -S execve -k sirena_exec" > "$AUDIT_RULES"',
    'auditctl() { echo "$*" >> trace; if [ "$1" = -s ]; then echo "enabled 1"; fi; }',
    'augenrules() { :; }',
    'systemctl() { test "$1" = is-active; }',
    fragment,
    'SIRENA_MOD_AUDITD=1 setup_auditd',
    'cat "$AUDIT_RULES"',
    'SIRENA_MOD_AUDITD=0 setup_auditd',
    'test ! -e "$AUDIT_RULES"',
  ].join('\n');
  const result = spawnSync('/bin/bash', ['-s'], { cwd, input: transfers, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^active-w .*\/passwd -p x -k sirena_exec\ndisabled$/);
  const trace = readFileSync(join(cwd, 'trace'), 'utf8');
  assert.match(trace, /-d always,exit -F arch=b64 -S execve -k sirena_exec/);
  assert.match(trace, /-W .*\/passwd -p x -k sirena_exec/);
  assert.doesNotMatch(trace, /-a always,exit/);
  assert.match(DEPLOY_SCRIPT, /Nice=15\nIOSchedulingClass=idle/);
  assert.match(DEPLOY_SCRIPT, /MemoryHigh=64M\nMemoryMax=96M\nCPUQuota=10%/);
});

test('WSS worker deploys only byte-verified 1.5.0 or official 1.4.4 on plugin rollback', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'sirena-worker-pin-'));
  t.after(() => rmSync(cwd, { force: true, recursive: true }));
  const digest = s => createHash('sha256').update(s).digest('hex');
  const previous = readFileSync(new URL('collector-1.4.4.py',root),'utf8');
  assert.equal(digest(previous), LEGACY_COLLECTOR_SHA256);
  const probe = [
    'python3 -I - <<\'PY\'',
    'import hashlib, base64, json, os',
    'data = json.loads(base64.b64decode(open(os.environ["SIRENA_PAYLOAD_FILE"], "rb").read()))',
    'print(os.environ["SIRENA_INSTALL_VERSION"], hashlib.sha256(data["agent"].encode()).hexdigest())',
    'PY',
  ].join('\n');
  const worker = readFileSync(new URL('worker.sh', root), 'utf8').replace(/^DEPLOY = .*$/m, () => 'DEPLOY = ' + JSON.stringify(probe));
  const modules = Object.fromEntries(['ssh','auditd','network','fim','docker','systemd','web','services','vpn','docker_logs'].map(key => [key, true]));
  const config = { modules, allowlist_ips: [], ssh_bruteforce_threshold: 6, port_scan_threshold: 15, ignore_panel_ssh: true };
  const invoke = (version, script = worker) => {
    writeFileSync(join(cwd,'worker.sh'),script);
    return spawnSync('/bin/bash', ['worker.sh','update'], { cwd, encoding:'utf8', input:JSON.stringify({mode:'install', version, config}) });
  };
  assert.equal(invoke(AGENT_VERSION).stdout.trim(), AGENT_VERSION+' '+digest(AGENT_SCRIPT));
  assert.equal(invoke('1.4.4').stdout.trim(),'1.4.4 '+LEGACY_COLLECTOR_SHA256);
  assert.notEqual(invoke('1.4.3').status,0);
  assert.notEqual(invoke('1.4.4',worker.replace(/^LEGACY_COLLECTOR = .*$/m,'LEGACY_COLLECTOR = "modified"')).status,0);
});

test('Sirena reuses the journal generation after a 1.4.4 rollback and repairs a live partial write', t => {
  python(t, pullSetup + String.raw`
writer = agent.EventWriter()
writer.emit({'title':'initial'})
gen = writer.generation
writer.flush_state()
Path('state.json').write_text('{"last_id":1}')
assert read_page()['generation'] == gen
writer = agent.EventWriter()
assert writer.generation == gen
writer.emit({'title':'resumed'})
real = writer._output
def partial(data):
    return real.write(data[:12])
writer._output = MagicMock(wraps=real)
writer._output.write.side_effect = partial
writer.emit({'title':'incomplete'})
writer.emit({'title':'recovered'})
writer.flush_state()
page = read_page(1)
assert [r['title'] for r in page['events']] == ['resumed','recovered'], page
assert page['gap_count']==0 and page['cursor']==3
assert page['diagnostics']['dropped']==1 and page['diagnostics']['write_errors']==1
`, {pull});
});

test('Sirena rotates with monotonically growing IDs and caps escaped response bytes', t => {
  python(t, pullSetup + String.raw`
writer = agent.EventWriter()
with patch.object(agent, 'MAX_LOG_BYTES', 1536):
    for n in range(50):
        writer.emit({'title':f'row {n}','summary':'a'*240})
writer.flush_state()
page = read_page(2)
assert page['oldest_id']>2 and page['latest_id']==50 and page['cursor']==50
assert page['gap_count']==page['oldest_id']-3
assert [r['id'] for r in page['events']]==list(range(page['oldest_id'],51))
Path('events.jsonl.1').unlink()
with open('events.jsonl','w') as stream:
    for n in range(1,501):
        print(json.dumps({'id':n, 'raw_log':'<>&\\'*500}), file=stream)
ids = []
while len(ids)<500:
    page = read_page(len(ids))
    assert 0<len(page['events'])<500
    escaped = json.dumps(json.dumps(page,ensure_ascii=False), ensure_ascii=False)
    assert len(escaped.encode())+sum(5*escaped.count(c) for c in '<>&')<1100000
    assert page['partial']==(page['cursor']<500)
    ids.extend(row['id'] for row in page['events'])
assert ids==list(range(1,501))
`, {pull});
});

test('Sirena accepts dated file formats and audits while falling back to observation for unknown time', t => {
  python(t, String.raw`
expected = '2023-11-14T22:13:20.000Z'
for record in ['2023-11-14T22:13:20.000000000Z hello', '2023/11/15 01:13:20+0300 xray',
               '192.0.2.1 - - [15/Nov/2023:01:13:20 +0300] "GET /" 200',
               '{"ts":1700000000.00,"request":{}}', '{"StartUTC":"2023-11-14T22:13:20Z"}']:
    assert agent.file_time(record) == expected, record
assert agent.file_time('Nov 14 22:13:20 host sshd[1]') is None
assert agent.file_time('9999-12-01T22:13:20Z') is None
writer = agent.EventWriter()
audit = agent.AuditExecCollector(writer,cfg)
audit._parse_audit('type=SYSCALL msg=audit(1700000000.00:1234): arch=1 uid=1002 pid=4 ppid=1 exe="/usr/bin/passwd" key="sirena_exec"')
audit._parse_audit('type=EXECVE msg=audit(1700000000.00:1234): argc=2 a0="passwd" a1="demo"')
audit._flush_pending(True)
writer.emit({'title':'observed'})
writer.flush_state()
record, other = read_events()
assert record['ts']==expected and record['details']['time_source']=='audit'
assert record['details']['collector']=='auditd' and record['details']['uid']==1002
assert other['ts']!=expected and other['details']['time_source']=='observed'
`);
});

test('Sirena detects account changes and excludes legacy SSH comments or cron commands from evidence', t => {
  python(t, String.raw`
drift = agent.DriftCollector(fake,cfg)
prev = {'users':{'demo':'uid=3 shell=/bin/sh home=/demo'},
        'cron':{'/etc/cron.d/task:1111':'sensitive-old-args'},
        'ssh_keys':{'/root/.ssh/authorized_keys:1234':'sensitive-key-comment'}}
cur = {'users':{'demo':'uid=0 shell=/bin/sh home=/demo'}}
drift._diff_and_emit(prev,cur)
rows={e['event_type']:e for e in fake.events}
assert rows['drift_user_account']['username']=='demo'
assert rows['drift_user_account']['details']['modified']
assert rows['drift_ssh_key']['file_path']=='/root/.ssh/authorized_keys'
assert rows['drift_cron_job']['file_path']=='/etc/cron.d/task'
assert 'sensitive' not in str(rows)
drift._limited = True
fake.events.clear()
partial = {name:{} for name in prev}
drift._diff_and_emit(prev,partial)
assert not fake.events
assert partial['users']==prev['users'] and 'sensitive' not in str(partial)
`);
});

test('Sirena uses a local Unix socket with read-only paths and handles chunked Docker frames', t => {
  python(t, String.raw`
import socket
cid = 'a'*64
received = []
results = []
errors = []
line = b'2023-11-14T22:13:20.123456789Z event\n'
frame = bytes([1,0,0,0])+len(line).to_bytes(4,'big')+line
def serve(server):
    try:
        for response in [b"[]", frame]:
            client,_ = server.accept()
            with client:
                client.settimeout(4)
                data = b''
                while b'\r\n\r\n' not in data:
                    raw = client.recv(4096)
                    assert raw
                    data += raw
                received.append(data.splitlines()[0])
                client.sendall(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n')
                for i in range(0,len(response),3):
                    part = response[i:i+3]
                    client.sendall(b'%x\r\n'%len(part)+part+b'\r\n')
                client.sendall(b'0\r\n\r\n')
    except Exception as exc:
        errors.append(str(exc))
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
    server.settimeout(4)
    server.bind(agent.DOCKER_SOCKET)
    server.listen(2)
    peer = threading.Thread(target=serve,args=(server,),daemon=True)
    peer.start()
    reader = agent.DockerStreams(None,None,None)
    reader._discover()
    def callback(name, msg): results.append((name,msg,agent.event_time()))
    reader._follow(cid,'demo',[('vpn',callback)])
    peer.join(timeout=5)
assert not errors, errors
assert received==[b'GET /containers/json?all=0&limit=128 HTTP/1.1',
                  ('GET /containers/'+cid+'/logs?follow=1&stdout=1&stderr=1&timestamps=1&tail=0 HTTP/1.1').encode()]
assert not reader.failed.is_set()
assert results==[('demo','event','2023-11-14T22:13:20.123Z')], results
`);
});

test('Sirena main flushes remaining aggregates and state during a clean shutdown', t => {
  python(t, pullSetup + String.raw`
settings = {'modules':{name:name=='ssh' for name in cfg['modules']}}
Path('config.json').write_text(json.dumps(settings))
def consume(journal):
    journal._consume({'SYSLOG_IDENTIFIER':'sshd', '_COMM':'sshd',
                      'MESSAGE':'Failed password for demo from 192.0.2.1 port 500'})
    agent.STOP_EVENT.set()
with patch.object(agent.JournalCollector, 'run', consume), \
     patch.object(agent.DriftCollector, '_snapshot', return_value={}), \
     patch.object(agent.FileTailer, '_paths', return_value=[]), \
     patch.object(agent.subprocess, 'Popen', side_effect=AssertionError('unexpected process')):
    agent.main()
page=read_page()
assert {event['event_type'] for event in page['events']}=={'agent_started','ssh_failed'}, page
assert page['diagnostics']['sources']['network']['state']=='disabled'
assert page['diagnostics']['sources']['ssh']['state']=='running'
assert len(page['generation'])==32
`, {pull});
});


test('Sirena bounds detailed SSH rows, preserves success and summarizes overload without inventing users', t => {
  python(t, String.raw`
writer = agent.EventWriter()
writer._budget['failed'] = agent.Budget(0, 2)
for i in range(100):
    writer.emit({'category':'ssh','event_type':'ssh_failed','count':4,'src_ip':'192.0.2.'+str(i),'username':'user'+str(i)})
writer.emit({'category':'ssh','event_type':'ssh_login'})
writer.checkpoint()
writer.flush_state()
rows = read_events()
assert [r['event_type'] for r in rows] == ['ssh_failed','ssh_failed','ssh_login','ssh_overflow']
assert rows[-1]['count']==392 and rows[-1]['details']['reduced']
assert 'src_ip' not in rows[-1] and 'username' not in rows[-1]
assert agent.HEALTH.snapshot()['dropped']==392
`);
});

test('Docker keeps only safe policy fields, image and network changes, at most four GETs per cycle',t=>{
  python(t,String.raw`
docker = agent.DockerCollector(fake, cfg)
reader = agent.DockerStreams(docker,None,None)
ids=[format(i, '064x') for i in range(9)]
items=[dict(Id=cid) for cid in ids]
assert 'network' in reader.EVENTS and 'image' in reader.EVENTS
def inspect(path):
    cid=path.split('/')[2]
    assert path=='/containers/'+cid+'/json' and cid in ids
    return io.BytesIO(json.dumps({'Name':'/app'+str(int(cid,16)), 'Config':{'Env':['password=sensitive']},
        'HostConfig':{'Mounts':['sensitive'], 'CapAdd':['CHOWN','sensitive'],
                      'Privileged':False, 'SecurityOpt':['no-new-privileges','sensitive']}}).encode())
with patch.object(agent,'docker_read',side_effect=inspect) as get:
    reader._inspect(items)
    assert get.call_count==4
    reader._inspect(items)
    assert get.call_count==8
    reader._inspect(items)
    reader._inspect(items)
    assert get.call_count==9
assert all(e['event_type']=='docker_access' for e in fake.events)
assert 'sensitive' not in str(fake.events)
assert fake.events[0]['details']['policy']['cap_add']==['CHOWN']
docker._policy(ids[0],dict(Name='/app0',HostConfig={'Privileged':True,'PidMode':'host'}))
changed=fake.events[-1]
assert changed['event_type']=='docker_access_changed' and changed['severity']=='high'
assert changed['details']['previous']['privileged']==False and changed['details']['policy']['privileged']==True
assert changed['details']['expanded'] and 'privileged' in changed['details']['changed']
docker._parse_event(dict(Type='container',Action='start',Actor=dict(ID=ids[0],Attributes={'name':'app0'})))
docker._parse_event(dict(Type='network',Action='connect',Actor=dict(Attributes={'name':'bridge','container':ids[0],'label':'sensitive'})))
assert fake.events[-1]['event_type']=='docker_network'
assert fake.events[-1]['details']['container']=='app0'
docker._parse_event(dict(Type='image',Action='tag',Actor=dict(Attributes={'name':'app:1','label':'sensitive'})))
assert fake.events[-1]['event_type']=='docker_image' and fake.events[-1]['details']['image']=='app:1'
assert 'sensitive' not in str(fake.events)
`)
});
