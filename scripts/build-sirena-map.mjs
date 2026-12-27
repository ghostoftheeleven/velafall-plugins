// Run from the plugin repo with the panel client's dependencies installed.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { emit } from './lib/artifacts.mjs';
import { buildSirenaClient } from './lib/sirena-client.mjs';

const panel = process.argv.slice(2).find(arg => arg !== '--check');
const client = resolve(panel || '../dementia-panel', 'client');
const require = createRequire(resolve(client, 'package.json'));
const { geoNaturalEarth1, geoPath } = await import(pathToFileURL(require.resolve('d3-geo')));
const { feature } = require('topojson-client');
const atlas = require('world-atlas/land-110m.json');
const license = readFileSync(require.resolve('world-atlas/LICENSE'), 'utf8');
const anchors = require('./src/topology/country-anchors.json');
Object.assign(anchors, {
  BV: [3.4, -54.4], CX: [105.6, -10.5], CC: [96.8, -12.2], GF: [-53.1, 4],
  GI: [-5.35, 36.14], GP: [-61.55, 16.2], MQ: [-61, 14.65], YT: [45.15, -12.8],
  RE: [55.53, -21.12], SJ: [18, 78.5], TK: [-172, -9], TV: [179.2, -8.5],
  UM: [-162.1, 6.4], BQ: [-68.25, 12.2], XK: [20.9, 42.6],
});
const projection = geoNaturalEarth1().fitExtent([[10, 10], [790, 390]], { type: 'Sphere' });
const land = geoPath(projection).digits(1)(feature(atlas, atlas.objects.land));
const points = Object.fromEntries(Object.entries(anchors).map(([code, coords]) =>
  [code, projection(coords).map(value => +value.toFixed(1))]));
emit('plugins/sirena/ui/geography.mjs', `// BEGIN GENERATED MAP
/* Natural Earth via world-atlas, generated with scripts/build-sirena-map.mjs
${license}*/
export const WORLD_LAND = '${land}';
export const COUNTRY_POINTS = ${JSON.stringify(points)};
// END GENERATED MAP
`);
await buildSirenaClient();
