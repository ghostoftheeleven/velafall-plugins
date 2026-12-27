import assert from 'node:assert/strict';
import { readText } from './artifacts.mjs';

// The runtime loads a single ESM file. The two Sirena entrypoints use only
// named imports with their original bindings and share one scope per file.
export async function bundleModules(root, allowedBuiltins = []) {
  const sources = new Map();
  const active = new Set();
  const builtins = new Map();
  const label = root.split('/').at(-1);

  function collect(name) {
    if (sources.has(name)) return;
    const file = root + '/' + name + '.mjs';
    assert.ok(!active.has(name), 'Circular import in ' + file);
    active.add(name);
    const body = readText(file)
      .replace(/^import \{([\w\s,]+)\} from '([^']+)';\s*/gm, (_, names, path) => {
        assert.ok(!/\bas\b/.test(names), 'Use the original binding in ' + file);
        if (allowedBuiltins.includes(path)) {
          const bindings = builtins.get(path) ?? new Set();
          for (const id of names.split(',').map(s => s.trim()).filter(Boolean)) bindings.add(id);
          builtins.set(path, bindings);
        } else {
          const local = /^\.\/([\w-]+)\.mjs$/.exec(path);
          assert.ok(local, 'Unsupported import in ' + file + ' from ' + path);
          collect(local[1]);
        }
        return '';
      })
      .replace(/^export (?=(?:function|const) )/gm, '');
    assert.ok(!/^\s*(?:import|export)\b/m.test(body), 'Unsupported module syntax in ' + file);
    active.delete(name);
    sources.set(name, '// ' + label + '/' + name + '.mjs\n' + body.trimEnd());
  }

  collect('entry');
  await import(new URL(root + '/entry.mjs', new URL('../../', import.meta.url))); // Check the native bindings.
  const imports = Array.from(builtins, ([path, ids]) =>
    "import { " + [...ids].join(', ') + " } from '" + path + "';");
  return [...imports, ...sources.values()].join('\n\n');
}
