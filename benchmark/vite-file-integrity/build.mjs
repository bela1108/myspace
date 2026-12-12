import { mkdir, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(process.argv[2]);
const tool = await import(pathToFileURL(resolve(process.argv[3], 'dist/node/index.js')));
const src = join(root, 'input');
await mkdir(src, { recursive: true });
await writeFile(join(src, 'index.html'),
  '<!doctype html><meta charset=utf-8><title>Label chart</title><script type="module" src="/main.ts"></script>');
await writeFile(join(src, 'main.ts'),
  'import "./chart.css"; import { describe } from "./shared";\n' +
  'document.querySelector("#state")!.textContent = describe("Chart ready");\n');
await writeFile(join(src, 'shared.ts'),
  'export function describe(name: string) { return name + " with shared palette"; }\n');
await writeFile(join(src, 'chart.css'), '#state{color:rgb(19,101,149);width:200px;height:32px}\n');
await tool.build({
  root: src, configFile: false, base: './', logLevel: 'error',
  build: {
    outDir: join(root, 'site'), emptyOutDir: true, manifest: true, target: 'es2020',
    rollupOptions: { output: { manualChunks: item => item.endsWith('/shared.ts') ? 'shared' : undefined }},
  },
});
