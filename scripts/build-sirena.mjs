// Runtime v5 loads a single SHA-256-pinned ESM file. All three entrypoints
// use the same original source, independent of a runtime loader or transpiler.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { strict as assert } from 'node:assert';
const root=new URL('../plugins/sirena/',import.meta.url);
const target=new URL('server.mjs',root);
const read=file=>readFileSync(file,'utf8');
const check=process.argv.includes('--check');
function write(file,data) {
  const prior=existsSync(file)?read(file):null;
  if (check)assert.ok(prior===data,'Run node scripts/build-sirena.mjs for '+file.pathname);
  else if(prior!==data) writeFileSync(file,data);
}
function source(name) {
  const text=read(new URL('core/'+name+'.mjs',root)).trim();
  assert.ok(!/^import /m.test(text),'Inject dependencies into '+name);
  return '// core/'+name+'.mjs\n'+text+'\n';
}
const marker='// BEGIN GENERATED SIRENA CORE';
const shared=['events','detection','hunt','package'];
const files=[...shared,'store','behavior','retention','recheck','fail2ban','alerts','sources','reports','queries','jobs','api'];
const joined=files.map(source).join('\n');
const common=[
  "import {isIP} from 'node:net';",
  "import {createHash} from 'node:crypto';",
  "import {gzipSync,gunzipSync} from 'node:zlib';",
  ...shared.map(source),'',
].join('\n');
const reader=[
  "import {parentPort,workerData} from 'node:worker_threads';",
  "import {DatabaseSync} from 'node:sqlite';",
  source('reports'),source('queries'),source('jobs').split('export function createSirenaJobs(')[0],
  'startSirenaReader();\n',
].join('\n');
const preamble='#!/usr/bin/env node\n// Sirena 2 · generated via scripts/build-sirena.mjs · requires Node.js 22.13+\n';
const offline=source('standalone')+
  "sirenaOffline(process.argv.slice(2)).catch(err=>{console.error('Sirena · '+err.message);process.exitCode=1;});\n";
const next=[
  read(target).split(marker)[0].trimEnd()+'\n',
  marker+' · node scripts/build-sirena.mjs',joined,
  'const SIRENA_SHARED_SOURCE='+JSON.stringify(common)+';',
  'const SIRENA_READER_SOURCE='+JSON.stringify(reader)+';',
  'export function sirenaToolSource(){return '+JSON.stringify(preamble)+'+SIRENA_SHARED_SOURCE+'+JSON.stringify(offline)+';}',
  '',
].join('\n');
assert.ok(Buffer.byteLength(next)<2*1024**2,'Sirena bundle size');
write(target,next);
write(new URL('standalone.mjs',root),preamble+common+offline);
