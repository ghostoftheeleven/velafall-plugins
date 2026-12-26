// Local, synthetic benchmark. No live logs, network requests, service commands or Docker access.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import * as current from '../plugins/sirena/server.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const baselineCommit = '0c41011dd2c9c583756322160c20992d77924315';
const source = execFileSync('git', ['show', baselineCommit+':plugins/sirena/server.mjs'], { cwd: root });
assert.equal(createHash('sha256').update(source).digest('hex'),
  '45b00cb7bb94bc0a159653fa30dcaac7e37fe17f5632f7633048bda3a871746b');
const baseline = await import('data:text/javascript;base64,'+source.toString('base64'));
assert.equal(baseline.AGENT_VERSION, '1.4.4');
const dir = mkdtempSync(join(tmpdir(), 'sirena-bench-'));
const python = (code, args=[]) => execFileSync('python3', ['-I', '-B', '-c', code, ...args],
  { cwd:dir, encoding:'utf8', timeout:60_000, env:{ PATH:'/usr/bin:/bin', LANG:'C.UTF-8' } }).trim();
const measure = String.raw`
import sys, os, io, contextlib, time, json, statistics, types
from pathlib import Path
os.nice(10)
def read_bytes():
    try:
        with open('/proc/self/io') as fh:
            return int(next(line.split()[1] for line in fh if line.startswith('rchar:')))
    except (OSError,StopIteration):
        return None

def measure(task):
    task()
    samples = []
    for _ in range(5):
        before = read_bytes()
        start = time.process_time_ns()
        count = task()
        cpu_ms = (time.process_time_ns() - start) / 1000000
        after = read_bytes()
        samples.append([cpu_ms, after-before if after is not None else None, count])
    return {'cpu_ms':round(statistics.median(row[0] for row in samples),3),
            'rchar_bytes':statistics.median(row[1] for row in samples) if before is not None else None,
            'records':count}
choice = sys.argv[1]
if choice == 'pull':
    os.environ['SIRENA_WSS'] = '1'
    code = compile(Path('pull.py').read_text(), 'pull.py', 'exec')
    def pull(cursor, expected):
        buf = io.StringIO()
        sys.argv = ['-',str(cursor),'500','events.jsonl','meta.env']
        with contextlib.redirect_stdout(buf):
            exec(code, {'__name__':'fixture'})
        page = json.loads(buf.getvalue())
        assert len(page['events']) == expected and page['cursor'] == cursor+expected, page['cursor']
        return len(page['events'])
    result = {label:measure(lambda:pull(48000-count,count)) for label,count in [('idle',0),('tail',10),('page',500)]}
else:
    agent = types.ModuleType('fixture')
    exec(compile(Path('agent.py').read_text(), 'agent.py', 'exec'), vars(agent))
    collector = agent.FimCollector(None,{})
    collector.WATCH_PATTERNS = [str(Path('files').absolute()/'*')]
    result = {'unchanged_fim':measure(lambda:len(collector._snapshot()))}
    assert result['unchanged_fim']['records']==128
    agent.EVENTS_PATH, agent.EVENTS_ROTATED, agent.STATE_PATH = 'out.jsonl', 'out.jsonl.1', 'checkpoint.json'
    writer = agent.EventWriter()
    for i in range(72):
        writer.emit({'category':'ssh','event_type':'ssh_failed','severity':'medium','count':3,
                     'src_ip':'192.0.2.3','title':'SSH','summary':'demo','username':'demo',
                     'raw_log':'Failed password for demo from 192.0.2.3 port 10000'})
    writer.flush_state()
    assert len(Path('out.jsonl').read_text().splitlines())==72
    result['output_bytes'] = Path('out.jsonl').stat().st_size
    Path('out.jsonl').unlink()
    Path('checkpoint.json').unlink()
# Kernel high-water mark since exec. getrusage.ru_maxrss can include the parent process before exec.
try:
    with open('/proc/self/status') as status:
        usage = {row.split(':')[0]: int(row.split()[1]) for row in status if row.startswith(('VmRSS:', 'VmHWM:'))}
    result.update(rss_kib=usage.get('VmRSS'), peak_rss_kib=usage.get('VmHWM'))
except OSError:
    pass
print(json.dumps(result))
`;

try {
  const shape = JSON.parse(python(String.raw`
import json, pathlib, os
os.nice(10)
for name, first in [('events.jsonl.1',1),('events.jsonl',24001)]:
    with open(name,'w') as stream:
        for i in range(first, first+24000):
            print(json.dumps({'id':i,'ts':'2025-01-01T10:00:00Z','event_type':'ssh_failed',
                              'src_ip':'192.0.2.1','raw_log':'example.'*50}),file=stream)
pathlib.Path('files').mkdir()
for n in range(128):
    pathlib.Path('files',str(n)).write_bytes(b'x'*32768)
print(json.dumps({'rows':48000, 'size_bytes':sum(os.stat(p).st_size for p in ['events.jsonl','events.jsonl.1']),
                  'fim_files':128,'fim_bytes':128*32768}))
`));
  const results = [];
  for (const [module, worker] of [[baseline,execFileSync('git', ['show',baselineCommit+':plugins/sirena/worker.sh'], {cwd:root, encoding:'utf8'})],
    [current,readFileSync(join(root,'plugins/sirena/worker.sh'),'utf8')]]) {
    const {DEPLOY_SCRIPT: deploy, AGENT_SCRIPT: agent, AGENT_VERSION: version} = module;
    const fragment = deploy.slice(deploy.indexOf('if [ "$MODE" = "pull" ]'),deploy.indexOf('block_one() {'))
      .replace(/^running = subprocess\.run.*$/m,'running = True');
    const code = fragment.split('<<\'PY\'\n')[1].split('\nPY\n')[0];
    assert.ok(code.includes('running = True') && !code.includes('systemctl'));
    writeFileSync(join(dir,'pull.py'),code);
    writeFileSync(join(dir,'agent.py'),agent);
    const wrapper = ['set -eu','MODE=pull','EVENTS_FILE=events.jsonl','META_FILE=meta.env','PULL_START=BEGIN','PULL_END=END',fragment].join('\n');
    const sandbox = worker.replace(/^DEPLOY = .*$/m,()=> 'DEPLOY = '+JSON.stringify(wrapper));
    assert.ok(!sandbox.includes('DEPLOY = '+JSON.stringify(deploy)));
    writeFileSync(join(dir,'worker.sh'),sandbox);
    const wall = [];
    for (let i=0;i<6;i++) {
      const start = performance.now();
      const page = execFileSync('/bin/bash',['worker.sh','inspect'], { cwd:dir, encoding:'utf8', timeout:10000,
        input: JSON.stringify({mode:'pull',cursor:'48000',limit:'500',lookup:''}) });
      if (i) wall.push(performance.now()-start);
      assert.equal(JSON.parse(page.split('\n')[1]).cursor,48000);
    }
    const pull = JSON.parse(python(measure,['pull']));
    const collector = JSON.parse(python(measure,['collector']));
    const idle_worker_ms = Number(wall.sort((a,b)=>a-b)[2].toFixed(2));
    results.push({version,pull,collector,idle_worker_ms});
  }
  console.log(JSON.stringify({shape,results},null,2));
} finally {
  rmSync(dir,{recursive:true,force:true});
}
