import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { compareVersions } from './plugin-version.mjs';
import { strict as assert } from 'node:assert';
import { workers as groups, previousWorkerPins } from './lib/workers.mjs';
import { readCommitted, sha256 } from './lib/artifacts.mjs';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const commit = git('rev-parse', 'HEAD');
assert.equal(git('status', '--porcelain'), '', 'Commit the release sources first');
const {version} = JSON.parse(readFileSync('package.json'));
const prior = existsSync('extensions.json') ? JSON.parse(readFileSync('extensions.json')) : undefined;
if (prior) assert.ok(compareVersions(version, prior.version) > 0, 'Bump package.json version');
execFileSync(process.execPath, ['scripts/build-workers.mjs', '--check']);
const response = await fetch('https://codeload.github.com/ghostoftheeleven/velafall-plugins/tar.gz/' + commit,
  {redirect:'error', signal:AbortSignal.timeout(90000)});
assert.equal(response.status, 200);
const integrity = 'sha512-' + createHash('sha512').update(Buffer.from(await response.arrayBuffer())).digest('base64');
const workers = {};
for (const id of Object.values(groups).flat()) {
  workers[id] = sha256(readCommitted(commit, 'plugins/' + id + '/worker.sh'));
}
const previous = previousWorkerPins(prior, workers);
const manifest = JSON.stringify({ abi: 1, version, commit, integrity, workers, previous }, null, 2) + '\n';
assert.ok(Buffer.byteLength(manifest) <= 16 * 1024, 'Extension manifest exceeds the panel limit');
writeFileSync('extensions.json', manifest);
