import { createRequire } from 'node:module';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const tool = process.env.DS_WEBPACK_PACKAGE ||
  join(import.meta.dirname, 'runtime/webpack/node_modules/webpack/package.json');
const require = createRequire(tool);
const webpack = require('webpack');

export async function buildRelease(root, release) {
  const working = join(root, release);
  const output = join(root, 'public');
  await mkdir(working, { recursive: true });
  await mkdir(output, { recursive: true });
  const points = Array.from({ length: 3000 }, (_, i) => `sample-${(i * 7919) % 99991}`).join(' ');
  const sources = {
    'shared.js': 'export const marker = "Receiver calibrated";',
    'picker.js': "export function describe() {return 'Filter wheel ready';}",
    'beam.js': `import {marker} from './shared'; const e = document.querySelector('#beam'); e.textContent = marker; e.dataset.release = "${release}"; e.dataset.boots=String(Number(e.dataset.boots||0)+1);e.dataset.points=String(${JSON.stringify(points)}.split(' ').filter(x=>x.startsWith(e.dataset.prefix)).length);`,
    'panel.js': 'import {marker} from "./shared"; const e = document.querySelector("#panel"); e.textContent = marker; e.onclick = () => import("./picker").then(m => {e.dataset.picker=m.describe();});',
  };
  for (const [name, content] of Object.entries(sources)) {
    await writeFile(join(working, name), content);
  }
  const compiler = webpack({
    mode: 'production',
    context: working,
    entry: { beam: './beam.js', panel: './panel.js' },
    devtool: 'source-map',
    output: {
      path: output, filename: '[name].[contenthash:8].js',
      chunkFilename: '[name].[contenthash:8].js', publicPath: '/static/',
    },
    optimization: {
      runtimeChunk: 'single',
      splitChunks: { chunks: 'all', minSize: 0 },
    },
  });
  const summary = await new Promise((resolve, reject) => {
    compiler.run((error, stats) => {
      compiler.close(closeError => {
        if (error || closeError) reject(error || closeError);
        else if (stats.hasErrors()) reject(new Error(stats.toString({ errors: true })));
        else resolve(stats.toJson({ all: false, assets: true, entrypoints: true }));
      });
    });
  });
  const assets = Object.fromEntries(
    summary.assets.filter(asset => asset.name.endsWith('.js')).map(asset => [
      asset.name, { name: asset.name, publicPath: '/static/' + asset.name },
    ]),
  );
  const chunks = Object.fromEntries(
    Object.entries(summary.entrypoints).map(([key, entry]) => [key, entry.assets.map(x => x.name)]),
  );
  for (const name of Object.keys(assets)) {
    if (!(await readFile(join(output, name))).length) throw new Error('Empty ' + name);
  }
  await writeFile(join(root, release + '.json'), JSON.stringify({ status: 'done', assets, chunks }));
}

const [output] = process.argv.slice(2);
if (output) {
  await buildRelease(output, 'A');
  await buildRelease(output, 'B');
}
