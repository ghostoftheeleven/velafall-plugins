#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { checkCatalog } from './lib/catalog.mjs';
import { readCommitted, sha256 } from './lib/artifacts.mjs';

function baseline(ref) {
  if (!ref || /^0{40}$/.test(ref)) return [];
  if (!/^[0-9a-f]{40}$/.test(ref)) throw new Error('Invalid CATALOG_BASE_SHA');
  return JSON.parse(readCommitted(ref, 'catalog.json')).plugins;
}

function checkBundles(artifacts, errors) {
  const commits = new Map();
  for (const { ref, path, label, expectedHash } of artifacts) {
    if (!commits.has(ref)) {
      try {
        execFileSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { stdio: 'ignore' });
        commits.set(ref, true);
      } catch {
        commits.set(ref, false);
      }
    }
    if (!commits.get(ref)) {
      errors.push(`${label}: ref ${ref} does not resolve to a commit in this repository`);
      continue;
    }
    const objectPath = `${ref}:${path}`;
    let actualHash;
    try {
      actualHash = sha256(readCommitted(ref, path));
    } catch {
      errors.push(`${label}: git show ${objectPath} failed`);
      continue;
    }
    if (/^[0-9a-f]{64}$/.test(expectedHash) && actualHash !== expectedHash) {
      errors.push(`${label}: SHA-256 mismatch: catalog has ${expectedHash}, ${objectPath} has ${actualHash}`);
    }
  }
}

let catalog;
try {
  catalog = JSON.parse(readFileSync('catalog.json', 'utf8'));
} catch (error) {
  console.error(`catalog.json is not valid JSON: ${error.message}`);
  process.exit(1);
}

const { errors, artifacts } = checkCatalog(catalog, baseline(process.env.CATALOG_BASE_SHA));
checkBundles(artifacts, errors);

if (errors.length > 0) {
  console.error(`catalog.json validation failed (${errors.length} error${errors.length === 1 ? '' : 's'}):`);
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

const runtimeCount = (catalog.plugins ?? []).filter((plugin) => plugin?.kind === 'runtime').length;
console.log(`catalog.json validation passed (${runtimeCount} runtime plugins)`);
