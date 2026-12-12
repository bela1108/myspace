import { mkdir, readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const output = resolve(process.argv[2]);
const vite = await import(pathToFileURL(resolve(process.argv[3], 'dist/node/index.js')));
for (const release of ['north', 'south']) {
  const home = join(output, release);
  const input = join(home, 'input');
  for (const subdir of ['app/east', 'app/west', 'vendor']) {
    await mkdir(join(input, subdir), { recursive: true });
  }
  await mkdir(join(home, 'offline'), { recursive: true });
  const shim = release === 'north' ? 'parser' : 'adapter';
  await writeFile(join(input, 'vendor', shim + '.ts'),
    'export function invoke(): never {\n' +
    (release === 'south' ? '  globalThis.fixtureReleaseLabel = "Refreshed benign adapter";\n' : '') +
    '  throw new Error("Sample notice");\n}\n');
  for (const side of ['east', 'west']) {
    await writeFile(join(input, 'app', side, 'handler.ts'),
      `import { invoke } from "../../vendor/${shim}";\nexport function go() {\n  return invoke();\n}\n`);
  }
  await writeFile(join(input, 'main.ts'),
    'import { go as east } from "./app/east/handler";\n' +
    'import { go as west } from "./app/west/handler";\n' +
    'const output: Record<string, string> = {};\n' +
    '(window as typeof window & { samples?: Record<string, string> }).samples = output;\n' +
    'for (const [name, action] of [["east", east], ["west", west]] as const) {\n' +
    '  document.querySelector("#" + name)?.addEventListener("click", () => {\n' +
    '    try { action(); } catch (error) {\n' +
    '      if (error instanceof Error && error.stack) output[name] = error.stack;\n' +
    '    }\n' +
    '  });\n}\n');
  await writeFile(join(input, 'index.html'),
    '<!doctype html><meta charset=utf-8><title>Local notice team</title>' +
    '<button id="east">East demo</button><button id="west">West demo</button>' +
    '<script src="/main.ts" type="module"></script>');
  const site = join(home, 'site');
  await vite.build({
    root: input,
    configFile: false,
    base: './',
    logLevel: 'error',
    build: {
      outDir: site, emptyOutDir: true, sourcemap: 'hidden', minify: 'esbuild', target: 'es2020',
      rollupOptions: {
        output: { sourcemapIgnoreList: source => source.includes('/vendor/') },
      },
    },
  });
  const assets = join(site, 'assets');
  const maps = (await readdir(assets)).filter(name => name.endsWith('.js.map'));
  if (maps.length !== 1) throw new Error('Expected one offline map: ' + maps.join(', '));
  const mapFile = maps[0];
  await rename(join(assets, mapFile), join(home, 'offline', 'bundle.js.map'));
  const map = JSON.parse(await readFile(join(home, 'offline', 'bundle.js.map'), 'utf8'));
  console.log(JSON.stringify({ release, mapFile, sources: map.sources, ignored: map.x_google_ignoreList }));
}
