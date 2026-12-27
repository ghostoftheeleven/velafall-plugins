import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../../', import.meta.url);

export const sha256 = content => createHash('sha256').update(content).digest('hex');

// Keep Git's bytes intact, including line endings. Large workers and bundles
// can exceed execFileSync's default output limit.
export function readCommitted(ref, path, cwd = process.cwd()) {
  return execFileSync('git', ['show', ref + ':' + path], {
    cwd, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024,
  });
}

export function readText(path) {
  return readFileSync(new URL(path, root), 'utf8');
}

// Compare the exact UTF-8 bytes that are pinned in the catalog. --check never
// creates or replaces files, including when a generated artifact is missing.
export function emit(path, content, check = process.argv.includes('--check')) {
  const file = new URL(path, root);
  if (existsSync(file) && readFileSync(file).equals(Buffer.from(content))) return;
  if (check) throw new Error('Rebuild ' + file.pathname);
  writeFileSync(file, content);
}
