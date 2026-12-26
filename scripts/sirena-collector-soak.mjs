// Optional Linux integration benchmark, never points the collector at the real host.
// Requirements: unprivileged user namespaces, bwrap, systemd --user and cgroup v2.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { AGENT_SCRIPT, AGENT_VERSION } from '../plugins/sirena/server.mjs';

const root=mkdtempSync(join(tmpdir(),'sirena-cgroup-'));
const read=file=>readFileSync(file,'utf8').trim();
const data=join(root,'data');
const bin=join(root,'bin');
const burst=process.argv.includes('--burst');
const basic=process.argv.includes('--basic');
const seconds=burst?12:process.argv.includes('--long')?300:30;
const idleSeconds=burst?3:20;
const timeoutSeconds=seconds+idleSeconds+16;
const start=performance.now();
mkdirSync(data); mkdirSync(bin);
writeFileSync(join(data,'agent.py'),AGENT_SCRIPT);
if(basic)writeFileSync(join(data,'config.json'),JSON.stringify({modules:{
  ssh:true,fim:true,systemd:true,auditd:false,network:false,docker:false,
  web:false,services:false,vpn:false,docker_logs:false,
}}));
writeFileSync(join(data,'seconds'),String(seconds));
if(burst)writeFileSync(join(data,'burst'),'');
writeFileSync(join(bin,'journalctl'),String.raw`#!/usr/bin/python3 -I
import json,time,sys
from pathlib import Path
path=Path('/opt/dementia-sirena')
def send(msg):
    print(json.dumps({'MESSAGE':msg,'SYSLOG_IDENTIFIER':'sshd','_COMM':'sshd',
                      '_SYSTEMD_UNIT':'sshd.service','__REALTIME_TIMESTAMP':str(time.time_ns()//1000)}))
(path/'ready').touch()
while not (path/'load').exists():
    time.sleep(.1)
start=time.monotonic()
burst=(path/'burst').exists()
for i in range(int((path/'seconds').read_text())*10):
    for j in range(20):
        ip='2001:db8::%x'%(1+20*i+j) if burst else '192.0.2.%d'%(1+(20*i+j)%32)
        send('Failed password for demo from %s port 12345 ssh2'%ip)
    sys.stdout.flush()
    time.sleep(max(0,start+(i+1)/10-time.monotonic()))
send('Accepted publickey for demo from 192.0.2.1 port 12345 ssh2')
sys.stdout.flush()
(path/'done').touch()
time.sleep(60)
`,{mode:0o700});
writeFileSync(join(bin,'ss'),'#!/bin/sh\nexit 0\n',{mode:0o700});

const child=spawn('systemd-run',['--user','--scope','--quiet','-p','CPUQuota=10%','-p','CPUWeight=10',
  '-p','IOWeight=10','-p','MemoryHigh=64M','-p','MemoryMax=96M','--','sh','-eu','-c',
  'cut -d: -f3 /proc/self/cgroup > "$1/cgroup"; shift; exec nice -n 15 "$@"','test',root,
  'bwrap','--unshare-all','--die-with-parent','--clearenv','--setenv','PATH','/bench:/usr/bin',
  '--setenv','LANG','C.UTF-8','--hostname','sirena-test','--ro-bind','/usr','/usr',
  '--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib','/lib64',
  '--ro-bind',bin,'/bench','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--dir','/etc','--dir','/var/log',
  '--bind',data,'/opt/dementia-sirena','--chdir','/opt/dementia-sirena',
  '--','timeout','--preserve-status','-k','5',String(timeoutSeconds),'python3','-I','-B','agent.py'],{stdio:'inherit'});
const finished=new Promise(resolve=>{
  child.on('error',err=>resolve(err));
  child.on('exit',(code,signal)=>resolve(code??signal));
});
const waitFor=async file=>{
  while(!existsSync(join(data,file))){
    if(child.exitCode!==null || child.signalCode!==null || performance.now()-start>timeoutSeconds*1000)
      throw Error('Could not complete fixture phase '+file);
    await delay(100);
  }
};
try{
  await waitFor('ready');
  const scope=join('/sys/fs/cgroup',read(join(root,'cgroup')));
  const stats=name=>Object.fromEntries(read(join(scope,name)).split('\n').map(l=>l.split(' ')).map(([k,v])=>[k,Number(v)]));
  const take=()=>({time:performance.now(),...stats('cpu.stat'),peak:Number(read(join(scope,'memory.peak')))});
  const phase=(before,after)=>({
    wall_s:+((after.time-before.time)/1000).toFixed(2),cpu_ms:(after.usage_usec-before.usage_usec)/1000,
    percent_one_core:+((after.usage_usec-before.usage_usec)/10/(after.time-before.time)).toFixed(3),
    peak_mib:+(after.peak/1048576).toFixed(2),throttled_periods:after.nr_throttled-before.nr_throttled
  });
  assert.equal(read(join(scope,'cpu.max')),'10000 100000');
  assert.equal(Number(read(join(scope,'memory.max'))),96*1048576);
  await delay(2500);
  const a=take();
  await delay(idleSeconds*1000);
  const b=take();
  writeFileSync(join(data,'load'),'');
  await waitFor('done');
  const c=take();
  await delay(4000);
  const d=take();
  const memory=stats('memory.events');
  assert.equal(await finished,0);
  const events=read(join(data,'events.jsonl')).split('\n').map(l=>JSON.parse(l));
  const count=type=>events.filter(e=>e.event_type===type).reduce((n,e)=>n+e.count,0);
  const state=JSON.parse(read(join(data,'state.json')));
  const report={version:AGENT_VERSION,profile:basic?'basic':'full',idle:phase(a,b),load:phase(b,c),drain:phase(c,d),memory,
    rows:events.length,failures:count('ssh_failed'),reduced:count('ssh_overflow'),successes:count('ssh_login'),diagnostics:state.diagnostics};
  console.log(JSON.stringify(report,null,2));
  if(burst) {
    assert.ok(report.diagnostics.dropped>0 && report.diagnostics.throttled>0);
    assert.equal(report.failures+report.diagnostics.dropped,2400);
    assert.equal(report.failures+report.reduced,2400);
  } else {
    assert.equal(report.failures,seconds*200);
    assert.equal(report.diagnostics.dropped,0);
  }
  assert.equal(report.successes,1);
  assert.equal(memory.oom_kill,0);
  assert.equal(memory.max,0);
} finally{
  if(child.exitCode===null && child.signalCode===null) child.kill();
  await finished;
  rmSync(root,{recursive:true,force:true});
}
