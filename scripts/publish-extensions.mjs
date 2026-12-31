// The ABI 1 agent still reads extensions.json. Keep its file format and one
// generation of rollback pins. Do not offer new archives to pre-module panels.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { strict as assert } from 'node:assert';
import { isDeepStrictEqual } from 'node:util';
import { workers as groups, previousWorkerPins } from './lib/workers.mjs';
import { readCommitted, sha256 } from './lib/artifacts.mjs';

export function workerIndex(commit, prior, read = readCommitted) {
  assert.match(commit, /^[a-f0-9]{40}$/);
  const workers = {};
  for (const id of Object.values(groups).flat()) {
    workers[id] = sha256(read(commit, 'plugins/' + id + '/worker.sh'));
  }
  if (prior?.abi === 1 && isDeepStrictEqual(prior.workers,workers)) return prior;
  const previous = previousWorkerPins(prior, workers, read);
  // Preserve the last compatible archive for admins upgrading an older service.
  // Never combine its SHA-512 with a new revision of the worker files.
  const legacy = prior?.legacy ?? (prior?.integrity ? {
    abi:prior.abi, version:prior.version, commit:prior.commit, integrity:prior.integrity,
  } : undefined);
  return { abi:1, commit, workers, previous, legacy };
}

export function publishWorkerIndex(commit, root = process.cwd()) {
  const file = resolve(root, 'extensions.json');
  const prior = JSON.parse(readFileSync(file,'utf8'));
  const next = workerIndex(commit, prior, (ref,path) => readCommitted(ref,path,root));
  if (next === prior) return;
  const manifest = JSON.stringify(next,null,2) + '\n';
  assert.ok(Buffer.byteLength(manifest) <= 16 * 1024, 'Worker manifest exceeds the agent limit');
  writeFileSync(file, manifest);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const git = (...args) => execFileSync('git', args, { encoding:'utf8' }).trim();
  assert.equal(git('status','--porcelain','--','plugins','contracts','shared'), '', 'Commit the release sources first');
  execFileSync(process.execPath,['scripts/build-workers.mjs','--check']);
  publishWorkerIndex(git('rev-parse','HEAD'));
}
