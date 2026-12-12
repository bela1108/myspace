import { mkdir, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(process.argv[2]);
const input = join(root, "app");
await mkdir(input, { recursive: true });
const files = {
  "runtime.ts": 'export function label(value: string) { return "Bundle " + value; }\n' +
    'Object.assign(globalThis,{fixtureBoot:Number((globalThis as any).fixtureBoot ?? 0)+1});\n',
  "alpha.ts": 'import {name} from "theme-data";import {label} from "./runtime";\n' +
    'document.querySelector("#alpha")!.textContent=label(name);\n' +
    'document.querySelector("#inspect")!.addEventListener("click",async()=>{\n' +
    '  const module=await import("./inspector");module.show();\n});\n',
  "beta.ts": 'import {name} from "theme-data";import {label} from "./runtime";\n' +
    'document.querySelector("#beta")!.textContent=label(name);\n',
  "inspector.ts": 'import {name} from "theme-data";\n' +
    'export function show(){document.querySelector("#details")!.textContent="Inspector " + name;}\n',
};
await Promise.all(Object.entries(files).map(([name,text]) => writeFile(join(input,name), text)));
const vite = await import(pathToFileURL(resolve(process.argv[3], 'dist/node/index.js')));
await vite.build({
  root: input, base: './', configFile: false, logLevel: 'error',
  build: {
    outDir: join(root,'site'), manifest: true, emptyOutDir: true,
    rollupOptions: {
      input: {alpha: join(input,'alpha.ts'), beta: join(input,'beta.ts')},
      external: ['theme-data'],
      output: {
        entryFileNames: 'assets/[name]/index-[hash].js',
        chunkFileNames: chunk => chunk.name === 'inspector'
          ? 'assets/alpha/inspector-[hash].js'
          : 'assets/[name]-[hash].js',
      },
    },
  },
});
